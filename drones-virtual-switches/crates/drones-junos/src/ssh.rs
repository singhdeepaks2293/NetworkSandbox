//! SSH server (russh + tokio) for the Drones Junos-flavour router.
//!
//! Fork of the drones-fortigate SSH adapter: same line-editor pattern,
//! bound to `JunSession`. Password auth against the ACTIVE config's
//! `system login user` table (plus `root` via root-authentication).
//! Public-key auth is NOT IMPLEMENTED and is rejected.
//!
//! Prompt bytes are Junos-shaped: operational `user@host> `,
//! configuration `[edit ...]\r\nuser@host# `, and the uncommitted-
//! changes question with no prompt after it (Netmiko's
//! `exit_config_mode` reads for `>` or the question text).
//! Ctrl-Z does NOT discard the candidate (vendor Ctrl-Z exits config
//! mode only after the uncommitted-changes check; here it simply
//! redraws the prompt — documented difference).

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, Handler, Msg, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec, Preferred};
use tokio::net::TcpListener;

use crate::cli::JunSession;
use crate::model::JunState;

pub struct SshServer {
    pub state: Arc<Mutex<JunState>>,
    pub data_dir: PathBuf,
}

impl SshServer {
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
            registered: false,
        }
    }

    fn handle_session_error(&mut self, error: <Self::Handler as Handler>::Error) {
        eprintln!("SSH session error: {:?}", error);
    }
}

pub struct SshHandler {
    state: Arc<Mutex<JunState>>,
    session: Option<JunSession>,
    username: String,
    line_buf: Vec<u8>,
    channel: Option<ChannelId>,
    registered: bool,
}

fn crlf(text: &str) -> Vec<u8> {
    text.replace('\n', "\r\n").into_bytes()
}

impl SshHandler {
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
                        out.extend_from_slice(&crlf(&resp));
                        if !resp.is_empty() && !resp.ends_with('\n') {
                            out.extend_from_slice(b"\r\n");
                        }
                        if sess.closed {
                            close = true;
                        } else {
                            let prompt = sess.prompt();
                            out.extend_from_slice(&crlf(&prompt));
                            if !prompt.is_empty() {
                                out.push(b' ');
                            }
                        }
                    }
                }
                0x03 => {
                    // Ctrl-C: discard the line, print a fresh prompt.
                    self.line_buf.clear();
                    out.extend_from_slice(b"^C\r\n");
                    if let Some(sess) = self.session.as_mut() {
                        let prompt = sess.prompt();
                        out.extend_from_slice(&crlf(&prompt));
                        if !prompt.is_empty() {
                            out.push(b' ');
                        }
                    }
                }
                0x1a => {
                    // Ctrl-Z: redraw prompt only; candidate is kept.
                    self.line_buf.clear();
                    out.extend_from_slice(b"\r\n");
                    if let Some(sess) = self.session.as_mut() {
                        let prompt = sess.prompt();
                        out.extend_from_slice(&crlf(&prompt));
                        if !prompt.is_empty() {
                            out.push(b' ');
                        }
                    }
                }
                0x7f | 0x08 => {
                    if self.line_buf.pop().is_some() {
                        out.extend_from_slice(b"\x08 \x08");
                    }
                }
                0x15 => {
                    while self.line_buf.pop().is_some() {
                        out.extend_from_slice(b"\x08 \x08");
                    }
                }
                b if b < 0x20 => {}
                _ => {
                    self.line_buf.push(b);
                    out.push(b);
                }
            }
        }
        (out, close)
    }

    fn unregister(&mut self) {
        if self.registered {
            let mut st = self.state.lock().unwrap();
            if let Some(pos) = st.sessions.iter().position(|u| u == &self.username) {
                st.sessions.remove(pos);
            }
            self.registered = false;
        }
    }
}

impl Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let ok = {
            let st = self.state.lock().unwrap();
            st.authenticate(user, password)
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
        let sess = JunSession::new(Arc::clone(&self.state), &self.username);
        self.session = Some(sess);
        {
            let mut st = self.state.lock().unwrap();
            st.sessions.push(self.username.clone());
        }
        self.registered = true;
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
        self.unregister();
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
            let _ = handle
                .data(channel, CryptoVec::from(crlf(&format!("{}\n", output))))
                .await;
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
            self.unregister();
        }
        Ok(())
    }
}

/// KEX order: DH group-exchange first (consistent with the other
/// flavours), then the russh defaults.
fn preferred_kex() -> Preferred {
    let mut kex: Vec<russh::kex::Name> = vec![russh::kex::DH_GEX_SHA256, russh::kex::DH_G14_SHA1];
    for k in Preferred::DEFAULT.kex.iter() {
        if !kex.contains(k) {
            kex.push(*k);
        }
    }
    let mut preferred = Preferred::DEFAULT;
    preferred.kex = std::borrow::Cow::Owned(kex);
    preferred
}

pub async fn run_ssh_server(
    state: Arc<Mutex<JunState>>,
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
        preferred: preferred_kex(),
        ..Default::default()
    };
    let config = Arc::new(config);
    let socket = TcpListener::bind((host, port)).await?;
    server.run_on_socket(config, &socket).await?;
    Ok(())
}
