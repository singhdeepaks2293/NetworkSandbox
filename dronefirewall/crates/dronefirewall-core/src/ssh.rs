//! SSH front-end (russh + tokio) for the Drones Firewall, one per flavour.
//!
//! The source engine has no SSH server (plaintext TCP loopback only); this
//! is the Netmiko-facing transport. One SSH session = one CLI session (own
//! style instance, own prompt, own draft/candidate), and every line goes
//! through the same `Style::exec` + `Ctx` the TCP CLI uses — there is no
//! second command parser.
//!
//! Echo is mandatory: Netmiko's session preparation waits on command
//! echoes, not on response text. Each input byte is echoed as typed, so
//! prompt + echoed command appear on one line.
//!
//! FortiGate flavour: plain password auth + the Netmiko `fortinet` KEX
//! restriction (the client only offers four kex algorithms; the server
//! must offer `diffie-hellman-group-exchange-sha256` — see
//! `preferred_kex()`). Palo Alto flavour: keyboard-interactive auth is
//! required (the `paloalto_panos` driver authenticates with
//! `auth_interactive` and answers a prompt containing `ssword`); plain
//! password auth is offered as well. No ANSI escapes are emitted.
//!
//! Lab credential `admin` / `droneslab`, seeded only when no admin store
//! exists yet (see `run()` in `lib.rs`); an operator-set
//! `DRONES_ADMIN_PASSWORD` always wins. Public-key auth is NOT IMPLEMENTED
//! and is rejected.

use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::Arc;

use russh::keys::{Algorithm, PrivateKey};
use russh::server::{Auth, Handler, Msg, Response, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec, Preferred};
use tokio::net::TcpListener;

use crate::auth::Auth as FirewallAuth;
use crate::dataplane::Engine;
use crate::style::{by_name, Style};
use crate::Flavour;

pub struct SshServer {
    pub engine: Arc<Engine>,
    pub auth: Arc<FirewallAuth>,
    pub flavour: Flavour,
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
            engine: Arc::clone(&self.engine),
            auth: Arc::clone(&self.auth),
            flavour: self.flavour,
            username: String::new(),
            can_write: false,
            style: None,
            line_buf: Vec::new(),
            channel: None,
        }
    }

    fn handle_session_error(&mut self, error: <Self::Handler as Handler>::Error) {
        eprintln!("SSH session error: {:?}", error);
    }
}

pub struct SshHandler {
    engine: Arc<Engine>,
    auth: Arc<FirewallAuth>,
    flavour: Flavour,
    username: String,
    can_write: bool,
    style: Option<Box<dyn Style>>,
    line_buf: Vec<u8>,
    channel: Option<ChannelId>,
}

impl SshHandler {
    /// Verify a username/password against the admin store. Returns
    /// `Some(can_write)` on success.
    fn verify(&self, user: &str, password: &str) -> Option<bool> {
        self.auth
            .login(user, password)
            .ok()
            .map(|(_, session)| session.role.can_write())
    }

    fn banner(&self) -> String {
        if self.flavour.style == "panos" {
            format!(
                "Drones Firewall {} {}\r\n{}",
                self.flavour.model, self.flavour.version_label, "Drones OS"
            )
        } else {
            format!(
                "Drones Firewall {} v7.4.1,build2463,230830 (GA.F)",
                self.flavour.model
            )
        }
    }

    fn prompt(&self) -> String {
        let hostname = self.engine.cfg.read().unwrap().settings.hostname.clone();
        match &self.style {
            Some(s) => s.prompt(&hostname),
            None => format!("{hostname} # "),
        }
    }

    /// Run one CLI line through the flavour style. Handles the `| grep`
    /// pipe the `fortinet` driver needs (`get system status | grep Virtual`)
    /// and the session-level `cli-style` switch, which lives outside the
    /// styles themselves.
    fn handle_line(&mut self, line: &str) -> (String, bool) {
        let line = line.trim();
        if line.is_empty() {
            return (String::new(), false);
        }
        // `cmd | grep <pattern>`: run the command, keep matching lines.
        if let Some((base, pattern)) = line.split_once(" | grep ") {
            let pattern = pattern.trim().trim_matches('"');
            let (out, close) = self.handle_line(base.trim());
            let kept: Vec<&str> = out.lines().filter(|l| l.contains(pattern)).collect();
            return (kept.join("\n"), close);
        }
        if let Some(name) = line.strip_prefix("cli-style ") {
            let name = name.trim();
            return match by_name(name) {
                Ok(next) => {
                    self.style = next;
                    (format!("cli style: {name}"), false)
                }
                Err(e) => (format!("error: {e}"), false),
            };
        }
        if line == "cli-style" {
            let name = self
                .style
                .as_ref()
                .map(|s| s.name().to_string())
                .unwrap_or_else(|| "native".to_string());
            return (format!("cli style: {name}"), false);
        }
        let style = match self.style.as_mut() {
            Some(s) => s,
            None => return ("error: no CLI style for this session".into(), false),
        };
        let at_top = style.at_top();
        let ctx = crate::style::Ctx {
            store: self.engine.as_ref(),
            can_write: self.can_write,
        };
        let response = style.exec(line, &ctx);
        self.auth.audit(&self.username, "cli.command", line);
        // `exit` / `quit` at the top level ends the session; inside a
        // config frame / configure mode it just leaves that mode.
        let close = matches!(line, "exit" | "quit") && at_top;
        (response, close)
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
                    if self.style.is_some() {
                        let (resp, should_close) = self.handle_line(&line);
                        out.extend_from_slice(resp.as_bytes());
                        // The prompt must start on a fresh line: several
                        // outputs have no trailing newline, and a prompt
                        // glued to the output breaks clients that match
                        // the prompt at line start (netmiko).
                        if !resp.is_empty() && !resp.ends_with('\n') {
                            out.extend_from_slice(b"\r\n");
                        }
                        if should_close {
                            close = true;
                        } else {
                            out.extend_from_slice(self.prompt().as_bytes());
                        }
                    }
                }
                0x03 => {
                    // Ctrl-C: discard the line, print a fresh prompt.
                    self.line_buf.clear();
                    out.extend_from_slice(b"^C\r\n");
                    if self.style.is_some() {
                        out.extend_from_slice(self.prompt().as_bytes());
                    }
                }
                0x1a => {
                    // Ctrl-Z: discard the line, print a fresh prompt.
                    self.line_buf.clear();
                    out.extend_from_slice(b"\r\n");
                    if self.style.is_some() {
                        out.extend_from_slice(self.prompt().as_bytes());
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
                    out.push(b);
                }
            }
        }
        (out, close)
    }
}

impl Handler for SshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        match self.verify(user, password) {
            Some(can_write) => {
                self.username = user.to_string();
                self.can_write = can_write;
                Ok(Auth::Accept)
            }
            None => Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            }),
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        _submethods: &str,
        response: Option<Response<'a>>,
    ) -> Result<Auth, Self::Error> {
        match response {
            None => Ok(Auth::Partial {
                name: Cow::Borrowed("Drones Firewall authentication"),
                instructions: Cow::Borrowed(""),
                prompts: Cow::Owned(vec![(Cow::Borrowed("Password: "), false)]),
            }),
            Some(mut response) => {
                let password = response
                    .next()
                    .map(|b| String::from_utf8_lossy(&b).to_string())
                    .unwrap_or_default();
                match self.verify(user, &password) {
                    Some(can_write) => {
                        self.username = user.to_string();
                        self.can_write = can_write;
                        Ok(Auth::Accept)
                    }
                    None => Ok(Auth::Reject {
                        proceed_with_methods: None,
                        partial_success: false,
                    }),
                }
            }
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
        // The PAN-OS prompt renders the real logged-in username.
        let style: Box<dyn Style> = if self.flavour.style == "panos" {
            Box::new(crate::style::panos::PanOs::with_user(&self.username))
        } else {
            match by_name(self.flavour.style) {
                Ok(Some(s)) => s,
                _ => Box::new(crate::style::fortios::FortiOs::new()),
            }
        };
        self.style = Some(style);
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
        self.style = None;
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
        // No "to accept" banner: the fortinet driver would answer `a`.
        if self.style.is_some() {
            let banner = self.banner();
            let prompt = self.prompt();
            let handle = session.handle();
            let _ = handle
                .data(
                    channel,
                    CryptoVec::from(format!("{banner}\r\n{prompt}").into_bytes()),
                )
                .await;
        }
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
        if self.style.is_none() {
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
            self.style = None;
        }
        Ok(())
    }
}

/// KEX order for the server: the two Netmiko-allowed algorithms russh
/// supports first, then the russh defaults (deduped). The Netmiko
/// `fortinet` driver restricts the client to four kex algorithms; the
/// intersection with russh defaults is `diffie-hellman-group-exchange-sha256`,
/// and `diffie-hellman-group14-sha1` is the second driver-allowed
/// algorithm russh offers, so the handshake has a fallback.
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

/// Run the SSH server (blocking inside the tokio runtime).
pub async fn run_ssh_server(
    engine: Arc<Engine>,
    auth: Arc<FirewallAuth>,
    flavour: Flavour,
    data_dir: PathBuf,
    host: &str,
    port: u16,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut server = SshServer {
        engine,
        auth,
        flavour,
        data_dir: data_dir.clone(),
    };
    let host_key = server.host_key();
    let mut config = russh::server::Config {
        inactivity_timeout: Some(std::time::Duration::from_secs(3600)),
        auth_rejection_time: std::time::Duration::from_secs(1),
        auth_rejection_time_initial: Some(std::time::Duration::from_secs(0)),
        keys: vec![host_key],
        ..Default::default()
    };
    if flavour.style == "fortios" {
        config.preferred = preferred_kex();
    }
    let config = Arc::new(config);
    let socket = TcpListener::bind((host, port)).await?;
    server.run_on_socket(config, &socket).await?;
    Ok(())
}
