//! SSH server (russh + tokio). Thin adapter: each channel hands a
//! line-based session to the std-threaded CLI engine.
//!
//! Authentication is password-only against local users
//! (`username … secret …`; default lab user `admin` / `droneslab` when no
//! users are configured — see `server::build_state`). Public-key auth is
//! NOT IMPLEMENTED in v1 and is rejected.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, Handler, Msg, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec};
use tokio::net::TcpListener;

use crate::cli::CliSession;
use crate::model::verify_secret;
use crate::state::RouterState;

pub struct SshServer {
    pub state: Arc<Mutex<RouterState>>,
    pub data_dir: PathBuf,
}

impl SshServer {
    /// Load the host key from `<data-dir>/host_key` (OpenSSH format), or
    /// generate and save one on first boot.
    fn host_key(&self) -> PrivateKey {
        let path = self.data_dir.join("host_key");
        if let Ok(text) = std::fs::read_to_string(&path) {
            if let Ok(key) = PrivateKey::from_openssh(&text) {
                return key;
            }
        }
        let key = PrivateKey::random(&mut rand_core::OsRng, Algorithm::Ed25519)
            .expect("Ed25519 key generation");
        if let Ok(encoded) = key.to_openssh(russh::keys::ssh_key::LineEnding::LF) {
            let _ = std::fs::write(&path, encoded.as_bytes());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
        }
        key
    }
}

impl russh::server::Server for SshServer {
    type Handler = SshHandler;

    fn new_client(&mut self, _peer: Option<std::net::SocketAddr>) -> SshHandler {
        SshHandler {
            state: Arc::clone(&self.state),
            session: None,
            username: String::new(),
            line_buf: Vec::new(),
            channel: None,
        }
    }

    fn handle_session_error(&mut self, error: <Self::Handler as Handler>::Error) {
        eprintln!("SSH session error: {:?}", error);
    }
}

pub struct SshHandler {
    state: Arc<Mutex<RouterState>>,
    session: Option<CliSession>,
    username: String,
    line_buf: Vec<u8>,
    channel: Option<ChannelId>,
}

impl SshHandler {
    fn flavour(&self) -> crate::flavour::Flavour {
        self.state.lock().unwrap().flavour
    }

    /// Feed one byte stream into the CLI line editor. Returns
    /// (output bytes, close-channel?).
    fn feed_bytes(&mut self, data: &[u8]) -> (Vec<u8>, bool) {
        let mut out: Vec<u8> = Vec::new();
        let mut close = false;
        for &b in data {
            match b {
                b'\r' | b'\n' => {
                    out.extend_from_slice(b"\r\n");
                    let line = String::from_utf8_lossy(&self.line_buf).to_string();
                    self.line_buf.clear();
                    if let Some(sess) = self.session.as_mut() {
                        let resp = sess.handle_line(&line);
                        out.extend_from_slice(resp.as_bytes());
                        // The prompt must start on a fresh line: several
                        // error outputs have no trailing newline, and a
                        // prompt glued to the error text breaks clients
                        // that match the prompt at line start (netmiko).
                        if !resp.is_empty() && !resp.ends_with('\n') {
                            out.extend_from_slice(b"\r\n");
                        }
                        if sess.closed {
                            close = true;
                        } else if sess.awaiting_enable {
                            // Password prompt already printed by the handler;
                            // do not print a prompt.
                        } else {
                            out.extend_from_slice(sess.prompt().as_bytes());
                            out.push(b' ');
                        }
                    }
                }
                0x03 => {
                    // Ctrl-C: discard the line, print a fresh prompt.
                    self.line_buf.clear();
                    out.extend_from_slice(b"^C\r\n");
                    if let Some(sess) = self.session.as_mut() {
                        out.extend_from_slice(sess.prompt().as_bytes());
                        out.push(b' ');
                    }
                }
                0x1a => {
                    // Ctrl-Z: end to privileged EXEC.
                    self.line_buf.clear();
                    if let Some(sess) = self.session.as_mut() {
                        sess.mode = crate::cli::Mode::PrivExec;
                        sess.privilege = 15;
                        out.extend_from_slice(b"\r\n");
                        out.extend_from_slice(sess.prompt().as_bytes());
                        out.push(b' ');
                    }
                }
                0x7f | 0x08 => {
                    // Backspace.
                    if self.line_buf.pop().is_some() {
                        out.extend_from_slice(b"\x08 \x08");
                    }
                }
                0x15 => {
                    // Ctrl-U: kill line.
                    while self.line_buf.pop().is_some() {
                        out.extend_from_slice(b"\x08 \x08");
                    }
                }
                b if b < 0x20 => {
                    // Other control characters: ignore.
                }
                _ => {
                    self.line_buf.push(b);
                    // Echo (unless awaiting an enable password).
                    let hide = self
                        .session
                        .as_ref()
                        .map(|s| s.awaiting_enable)
                        .unwrap_or(false);
                    if !hide {
                        out.push(b);
                    }
                }
            }
        }
        (out, close)
    }
}

impl Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<Auth, Self::Error> {
        let ok = {
            let st = self.state.lock().unwrap();
            match st.config.users.iter().find(|u| u.name == user) {
                Some(u) => match &u.secret {
                    Some(hash) => verify_secret(hash, password),
                    None => password.is_empty(),
                },
                None => false,
            }
        };
        if ok {
            self.username = user.to_string();
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        _key: &russh::keys::ssh_key::PublicKey,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Reject {
            proceed_with_methods: None,
            partial_success: false,
        })
    }

    async fn auth_succeeded(&mut self, _session: &mut Session) -> Result<(), Self::Error> {
        let flavour = self.flavour();
        let mut sess = CliSession::new(Arc::clone(&self.state), flavour, &self.username);
        {
            let st = self.state.lock().unwrap();
            // A user configured with privilege 15 lands in privileged EXEC
            // directly, as on the vendor platforms; anyone else starts at
            // user EXEC and must `enable`.
            if let Some(u) = st.config.users.iter().find(|u| u.name == self.username) {
                if u.privilege >= 15 {
                    sess.privilege = 15;
                    sess.mode = crate::cli::Mode::PrivExec;
                }
            }
        }
        self.session = Some(sess);
        {
            let mut st = self.state.lock().unwrap();
            st.log(
                "SYS",
                6,
                "LOGIN",
                &format!("User {} logged in via SSH", self.username),
            );
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.channel = Some(channel.id());
        Ok(true)
    }

    async fn channel_close(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.session = None;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        // The channel is open now: send the banner and the first prompt.
        if let Some(sess) = self.session.as_mut() {
            let banner = sess.banner();
            let prompt = sess.prompt();
            let handle = session.handle();
            let _ = handle
                .data(
                    channel,
                    CryptoVec::from(format!("{}\r\n{} ", banner, prompt).into_bytes()),
                )
                .await;
        }
        Ok(())
    }

    /// SSH exec channel (`ssh host "show version"`): run one CLI line,
    /// return its output, exit 0, close. Collectors (Molecule) use exec,
    /// not an interactive shell; without this the client hangs.
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(channel)?;
        let command = String::from_utf8_lossy(data).to_string();
        let output = match self.session.as_mut() {
            Some(sess) => sess.handle_line(command.trim()),
            None => String::new(),
        };
        let handle = session.handle();
        if !output.is_empty() {
            let text = format!("{}\n", output.trim_end_matches('\n')).replace('\n', "\r\n");
            let _ = handle.data(channel, CryptoVec::from(text.into_bytes())).await;
        }
        let _ = handle.exit_status_request(channel, 0).await;
        let _ = handle.eof(channel).await;
        let _ = handle.close(channel).await;
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        _channel: ChannelId,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.session.is_none() {
            return Ok(());
        }
        let (out, close) = self.feed_bytes(data);
        if !out.is_empty() {
            let handle = session.handle();
            let _ = handle.data(channel, CryptoVec::from(out)).await;
        }
        if close {
            let handle = session.handle();
            let _ = handle.eof(channel).await;
            let _ = handle.close(channel).await;
            self.session = None;
        }
        Ok(())
    }
}

/// Run the SSH server (blocking inside the tokio runtime).
pub async fn run_ssh_server(
    state: Arc<Mutex<RouterState>>,
    data_dir: PathBuf,
    host: &str,
    port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut server = SshServer {
        state,
        data_dir: data_dir.clone(),
    };
    let host_key = server.host_key();
    let config = russh::server::Config {
        inactivity_timeout: Some(std::time::Duration::from_secs(3600)),
        auth_rejection_time: std::time::Duration::from_secs(1),
        auth_rejection_time_initial: Some(std::time::Duration::from_secs(0)),
        keys: vec![host_key],
        ..Default::default()
    };
    let config = Arc::new(config);
    let socket = TcpListener::bind((host, port)).await?;
    server.run_on_socket(config, &socket).await?;
    Ok(())
}
