//! Management-plane transports on kernel sockets: SSH server,
//! HTTPS eAPI (Arista command-api), SNMP agent (v2c + v3 USM).
//!
//! Why kernel sockets: the lab management interface (containerlab
//! eth0) is owned by the Linux kernel, not the AF_PACKET dataplane,
//! so Molecule reaching 172.24.23.4:22/443/161 needs real listeners
//! here. All three are off by default and only bind when configured
//! (`management ssh` / `management api http-commands` / SNMP
//! community or v3 user + feature). Listeners are reconciled once a
//! second by the daemon (see `reconcile`).
//!
//! Crypto is pure Rust from existing primitives (ec, aes, gcm, sha,
//! bignum, md5): ECDSA P-256 host/cert keys (signing implemented
//! here), ECDH P-256, AES-256-CTR + HMAC-SHA-256 (SSH), TLS 1.2
//! ECDHE-ECDSA-AES128/256-GCM-SHA256. Honest limits: SSH offers only
//! ecdh-sha2-nistp256 + ecdsa-sha2-nistp256 + aes256-ctr +
//! hmac-sha2-256, password + keyboard-interactive auth (no
//! publickey, no forwarding/agent/X11, one session
//! channel); TLS is 1.2 only, ECDSA cert only, no client certs, no
//! session resumption. Keys persist beside the startup-config
//! (0600) so fingerprints are stable across restarts.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::bignum::BigUint;
use crate::dataplane::Io;
use crate::ec::EcGroup;
use crate::model::Router;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct MgmtState {
    pub ssh_enabled: bool,
    pub ssh_port: u16,
    pub api_enabled: bool,
    pub api_https_port: u16,
    pub snmp_port: u16,
    /// ECDSA P-256 private scalars (32 bytes), loaded/generated on
    /// first enable and persisted beside the startup-config.
    pub ssh_host_key: Option<Vec<u8>>,
    pub tls_key: Option<Vec<u8>>,
    pub ssh_connections: u64,
    pub ssh_auth_attempts: u64,
    pub ssh_auth_failures: u64,
    pub ssh_auth_successes: u64,
    pub ssh_last_auth_user: String,
    pub ssh_last_auth_method: String,
    /// Extra eAPI cert SANs, `ip:<addr>` / `dns:<name>`
    /// (`management api http-commands` / `certificate san ...`).
    pub cert_sans: Vec<String>,
    pub api_requests: u64,
    pub api_auth_failures: u64,
    pub snmp_kernel_requests: u64,
    pub last_error: String,
}

impl Default for MgmtState {
    fn default() -> Self {
        MgmtState {
            ssh_enabled: false,
            ssh_port: 22,
            api_enabled: false,
            api_https_port: 443,
            snmp_port: 161,
            ssh_host_key: None,
            tls_key: None,
            ssh_connections: 0,
            ssh_auth_attempts: 0,
            ssh_auth_failures: 0,
            ssh_auth_successes: 0,
            ssh_last_auth_user: String::new(),
            ssh_last_auth_method: String::new(),
            cert_sans: Vec::new(),
            api_requests: 0,
            api_auth_failures: 0,
            snmp_kernel_requests: 0,
            last_error: String::new(),
        }
    }
}

impl MgmtState {
    pub fn save_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.ssh_enabled || self.ssh_port != 22 {
            out.push("management ssh".to_string());
            if self.ssh_port != 22 {
                out.push(format!("   port {}", self.ssh_port));
            }
            out.push(if self.ssh_enabled {
                "   no shutdown".to_string()
            } else {
                "   shutdown".to_string()
            });
        }
        if self.api_enabled || self.api_https_port != 443 || !self.cert_sans.is_empty() {
            out.push("management api http-commands".to_string());
            if self.api_https_port != 443 {
                out.push(format!("   protocol https port {}", self.api_https_port));
            } else {
                out.push("   protocol https".to_string());
            }
            for san in &self.cert_sans {
                if let Some((kind, value)) = san.split_once(':') {
                    out.push(format!("   certificate san {} {}", kind, value));
                }
            }
            out.push(if self.api_enabled {
                "   no shutdown".to_string()
            } else {
                "   shutdown".to_string()
            });
        }
        if self.snmp_port != 161 {
            out.push(format!("management snmp port {}", self.snmp_port));
        }
        out
    }
}

/// Load or generate a P-256 private key persisted at `path` (hex,
/// 0600). Never regenerates silently over an existing valid key.
fn load_or_generate_key(path: &PathBuf) -> Result<Vec<u8>, String> {
    if let Ok(text) = std::fs::read_to_string(path) {
        let bytes = parse_hex(text.trim());
        if let Some(b) = bytes {
            let g = EcGroup::p256();
            if b.len() == 32 && g.public_key(&b).is_ok() {
                return Ok(b);
            }
        }
        return Err(format!("invalid key file {}", path.display()));
    }
    let key = EcGroup::p256()
        .generate_private()
        .map_err(|e| e.to_string())?;
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    std::fs::write(path, format!("{}\n", hex(&key))).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(key)
}

fn key_path(rt: &Router, name: &str) -> PathBuf {
    let dir = rt
        .config_path
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    dir.join(name)
}

/// Ensure host/TLS keys exist when the transports are enabled.
pub fn ensure_keys(rt: &mut Router) {
    if rt.mgmt.ssh_enabled && rt.mgmt.ssh_host_key.is_none() {
        match load_or_generate_key(&key_path(rt, "mgmt-ssh-host-key")) {
            Ok(k) => rt.mgmt.ssh_host_key = Some(k),
            Err(e) => rt.mgmt.last_error = e,
        }
    }
    if rt.mgmt.api_enabled && rt.mgmt.tls_key.is_none() {
        match load_or_generate_key(&key_path(rt, "mgmt-tls-key")) {
            Ok(k) => rt.mgmt.tls_key = Some(k),
            Err(e) => rt.mgmt.last_error = e,
        }
    }
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
    }
    out
}

pub fn b64decode(s: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::new();
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let v = B64.iter().position(|&x| x == c)? as u32;
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        let mut n: u32 = 0;
        for (i, v) in chunk.iter().enumerate() {
            n |= v << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// Authenticate a local user; returns privilege level.
pub fn authenticate(rt: &Router, user: &str, password: &str) -> Option<u8> {
    let level = rt.users.iter().find(|(n, _)| n == user).map(|(_, l)| *l)?;
    let stored = rt.user_secrets.get(user)?;
    if crate::cli::secret_matches(password, stored) {
        Some(level)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// ECDSA P-256 signing (FIPS 186-4) over ec.rs public-key operation
// ---------------------------------------------------------------------------

pub fn ecdsa_sign_sha256(private: &[u8], message: &[u8]) -> Result<(BigUint, BigUint), String> {
    let g = EcGroup::p256();
    let d = BigUint::from_bytes_be(private);
    let z = BigUint::from_bytes_be(&crate::sha::sha256(message));
    for _ in 0..16 {
        let k_bytes = g.generate_private().map_err(|e| e.to_string())?;
        let k = BigUint::from_bytes_be(&k_bytes);
        let (x, _y) = g.public_key(&k_bytes).map_err(|e| e.to_string())?;
        let r = BigUint::from_bytes_be(&x)
            .rem(&g.n)
            .map_err(|e| e.to_string())?;
        if r.is_zero() {
            continue;
        }
        // s = k^-1 (z + r d) mod n  (n prime: Fermat inverse)
        let kinv = k.mod_inv_prime(&g.n).map_err(|e| e.to_string())?;
        let rd = r.mul_mod(&d, &g.n).map_err(|e| e.to_string())?;
        let sum = z
            .rem(&g.n)
            .map_err(|e| e.to_string())?
            .add_mod(&rd, &g.n)
            .map_err(|e| e.to_string())?;
        let s = kinv.mul_mod(&sum, &g.n).map_err(|e| e.to_string())?;
        if !s.is_zero() {
            return Ok((r, s));
        }
    }
    Err("ecdsa sign failed".to_string())
}

fn der_len(out: &mut Vec<u8>, len: usize) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

fn der_int(v: &BigUint) -> Vec<u8> {
    let mut b = v.to_bytes_be();
    if b.is_empty() {
        b = vec![0];
    }
    if b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    der_tlv(0x02, &b)
}

pub fn ecdsa_sig_der(private: &[u8], message: &[u8]) -> Result<Vec<u8>, String> {
    let (r, s) = ecdsa_sign_sha256(private, message)?;
    let mut body = der_int(&r);
    body.extend(der_int(&s));
    Ok(der_tlv(0x30, &body))
}

fn public_point(private: &[u8]) -> Result<Vec<u8>, String> {
    let g = EcGroup::p256();
    let (x, y) = g.public_key(private).map_err(|e| e.to_string())?;
    let mut q = vec![0x04];
    q.extend(x);
    q.extend(y);
    Ok(q)
}

/// SSH host-key blob + OpenSSH SHA256 fingerprint.
pub fn ssh_host_key_blob(private: &[u8]) -> Result<Vec<u8>, String> {
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ecdsa-sha2-nistp256");
    ssh_string(&mut blob, b"nistp256");
    ssh_string(&mut blob, &public_point(private)?);
    Ok(blob)
}

pub fn ssh_fingerprint(private: &[u8]) -> String {
    match ssh_host_key_blob(private) {
        Ok(blob) => format!(
            "SHA256:{}",
            b64encode(&crate::sha::sha256(&blob)).trim_end_matches('=')
        ),
        Err(_) => "unavailable".to_string(),
    }
}

// ---------------------------------------------------------------------------
// SSH server (RFC 4251-4254, RFC 5656 ECDH/ECDSA)
// ---------------------------------------------------------------------------

fn ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn ssh_mpint(out: &mut Vec<u8>, v: &BigUint) {
    let mut b = v.to_bytes_be();
    if b.is_empty() {
        ssh_string(out, &[]);
        return;
    }
    if b[0] & 0x80 != 0 {
        b.insert(0, 0);
    }
    ssh_string(out, &b);
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Option<u8> {
        let b = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }
    fn u32(&mut self) -> Option<u32> {
        let b = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn string(&mut self) -> Option<Vec<u8>> {
        let len = self.u32()? as usize;
        let b = self.buf.get(self.pos..self.pos + len)?;
        self.pos += len;
        Some(b.to_vec())
    }
    fn boolean(&mut self) -> Option<bool> {
        Some(self.byte()? != 0)
    }
}

struct AesCtr {
    key: Vec<u8>,
    counter: [u8; 16],
    stream: Vec<u8>,
    pos: usize,
}

impl AesCtr {
    fn new(key: Vec<u8>, iv: &[u8]) -> Self {
        let mut counter = [0u8; 16];
        counter.copy_from_slice(&iv[..16]);
        AesCtr { key, counter, stream: Vec::new(), pos: 0 }
    }
    fn apply(&mut self, data: &mut [u8]) {
        for byte in data.iter_mut() {
            if self.pos >= self.stream.len() {
                self.stream = crate::aes::encrypt_block(&self.key, &self.counter)
                    .map(|b| b.to_vec())
                    .unwrap_or_else(|_| vec![0; 16]);
                // increment counter big-endian
                for i in (0..16).rev() {
                    self.counter[i] = self.counter[i].wrapping_add(1);
                    if self.counter[i] != 0 {
                        break;
                    }
                }
                self.pos = 0;
            }
            *byte ^= self.stream[self.pos];
            self.pos += 1;
        }
    }
}

struct SshConn {
    stream: TcpStream,
    send_seq: u32,
    recv_seq: u32,
    enc: Option<(AesCtr, Vec<u8>)>, // cipher, mac key
    dec: Option<(AesCtr, Vec<u8>)>,
}

impl SshConn {
    fn send_packet(&mut self, payload: &[u8]) -> Result<(), String> {
        let block = if self.enc.is_some() { 16 } else { 8 };
        let mut pad_len = block - ((payload.len() + 5) % block);
        if pad_len < 4 {
            pad_len += block;
        }
        let packet_len = payload.len() + pad_len + 1;
        let mut packet = Vec::with_capacity(4 + packet_len);
        packet.extend_from_slice(&(packet_len as u32).to_be_bytes());
        packet.push(pad_len as u8);
        packet.extend_from_slice(payload);
        let pad = crate::dh::read_urandom(pad_len).unwrap_or_else(|_| vec![0; pad_len]);
        packet.extend_from_slice(&pad);
        if let Some((cipher, mac_key)) = &mut self.enc {
            let mut mac_data = self.send_seq.to_be_bytes().to_vec();
            mac_data.extend_from_slice(&packet);
            let mac = crate::sha::hmac_sha256(mac_key, &mac_data);
            cipher.apply(&mut packet);
            packet.extend_from_slice(&mac);
        }
        self.send_seq = self.send_seq.wrapping_add(1);
        self.stream.write_all(&packet).map_err(|e| e.to_string())?;
        self.stream.flush().map_err(|e| e.to_string())
    }

    fn recv_packet(&mut self) -> Result<Vec<u8>, String> {
        let mut first = [0u8; 4];
        self.stream.read_exact(&mut first).map_err(|e| e.to_string())?;
        if let Some((cipher, _)) = &mut self.dec {
            cipher.apply(&mut first);
        }
        let packet_len = u32::from_be_bytes(first) as usize;
        if !(1..=35000).contains(&packet_len) {
            return Err("bad ssh packet length".to_string());
        }
        let mut rest = vec![0u8; packet_len];
        self.stream.read_exact(&mut rest).map_err(|e| e.to_string())?;
        let mut plain = first.to_vec();
        if let Some((cipher, mac_key)) = &mut self.dec {
            let mut mac = [0u8; 32];
            self.stream.read_exact(&mut mac).map_err(|e| e.to_string())?;
            cipher.apply(&mut rest);
            plain.extend_from_slice(&rest);
            let mut mac_data = self.recv_seq.to_be_bytes().to_vec();
            mac_data.extend_from_slice(&plain);
            if crate::sha::hmac_sha256(mac_key, &mac_data) != mac {
                return Err("ssh mac mismatch".to_string());
            }
        } else {
            plain.extend_from_slice(&rest);
        }
        self.recv_seq = self.recv_seq.wrapping_add(1);
        let pad_len = plain[4] as usize;
        if 5 + pad_len > plain.len() {
            return Err("bad ssh padding".to_string());
        }
        Ok(plain[5..plain.len() - pad_len].to_vec())
    }
}

fn kexinit_payload() -> Vec<u8> {
    let mut p = vec![20u8];
    let cookie = crate::dh::read_urandom(16).unwrap_or_else(|_| vec![0; 16]);
    p.extend_from_slice(&cookie);
    for list in [
        "ecdh-sha2-nistp256",
        "ecdsa-sha2-nistp256",
        "aes256-ctr",
        "aes256-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        ssh_string(&mut p, list.as_bytes());
    }
    p.push(0); // first_kex_packet_follows
    p.extend_from_slice(&0u32.to_be_bytes());
    p
}

fn derive_key(k: &BigUint, h: &[u8], letter: u8, session_id: &[u8], len: usize) -> Vec<u8> {
    let mut kb = Vec::new();
    ssh_mpint(&mut kb, k);
    let mut out = Vec::new();
    let mut input = kb.clone();
    input.extend_from_slice(h);
    input.push(letter);
    input.extend_from_slice(session_id);
    out.extend_from_slice(&crate::sha::sha256(&input));
    while out.len() < len {
        let mut input = kb.clone();
        input.extend_from_slice(h);
        input.extend_from_slice(&out);
        out.extend_from_slice(&crate::sha::sha256(&input));
    }
    out.truncate(len);
    out
}

type Shared = Arc<Mutex<Router>>;

fn run_cli_line(rt: &Shared, io: &Arc<Io>, sess: &mut crate::cli::Session, line: &str) -> Vec<String> {
    let mut guard = match rt.lock() {
        Ok(g) => g,
        Err(_) => return vec!["% internal error".to_string()],
    };
    if line.trim().is_empty() {
        Vec::new()
    } else {
        crate::cli::execute_with_session(&mut guard, io, sess, line)
    }
}

fn prompt(rt: &Shared, sess: &crate::cli::Session) -> String {
    match rt.lock() {
        Ok(g) => crate::cli::prompt_with(&g, sess),
        Err(_) => "router#".to_string(),
    }
}

pub fn serve_ssh(stream: TcpStream, rt: Shared, io: Arc<Io>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let (host_key, hostname) = {
        let mut guard = match rt.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        ensure_keys(&mut guard);
        guard.mgmt.ssh_connections += 1;
        (guard.mgmt.ssh_host_key.clone(), guard.hostname.clone())
    };
    let Some(host_key) = host_key else { return };
    let _ = serve_ssh_inner(stream, &rt, &io, &host_key, &hostname);
}

fn serve_ssh_inner(
    mut stream: TcpStream,
    rt: &Shared,
    io: &Arc<Io>,
    host_key: &[u8],
    hostname: &str,
) -> Result<(), String> {
    let server_banner = "SSH-2.0-DronesEOS_1.0";
    stream
        .write_all(format!("{}\r\n", server_banner).as_bytes())
        .map_err(|e| e.to_string())?;
    // Read client banner (skip pre-banner lines).
    let mut client_banner = String::new();
    let mut buf = [0u8; 1];
    loop {
        stream.read_exact(&mut buf).map_err(|e| e.to_string())?;
        if buf[0] == b'\n' {
            let line = client_banner.trim_end_matches('\r').to_string();
            if line.starts_with("SSH-") {
                client_banner = line;
                break;
            }
            client_banner.clear();
        } else {
            client_banner.push(buf[0] as char);
            if client_banner.len() > 255 {
                return Err("banner too long".to_string());
            }
        }
    }
    let mut conn = SshConn { stream, send_seq: 0, recv_seq: 0, enc: None, dec: None };
    let server_kex = kexinit_payload();
    conn.send_packet(&server_kex)?;
    let client_kex = conn.recv_packet()?;
    if client_kex.first() != Some(&20) {
        return Err("expected KEXINIT".to_string());
    }
    // ECDH init
    let init = conn.recv_packet()?;
    if init.first() != Some(&30) {
        return Err("expected KEX_ECDH_INIT".to_string());
    }
    let mut r = Reader { buf: &init[1..], pos: 0 };
    let q_c = r.string().ok_or("bad Q_C")?;
    if q_c.len() != 65 || q_c[0] != 4 {
        return Err("bad client point".to_string());
    }
    let g = EcGroup::p256();
    let eph = g.generate_private().map_err(|e| e.to_string())?;
    let q_s = public_point(&eph)?;
    let shared = g
        .shared_secret(&eph, &q_c[1..33], &q_c[33..65])
        .map_err(|e| e.to_string())?;
    let k = BigUint::from_bytes_be(&shared);
    let host_blob = ssh_host_key_blob(host_key)?;
    // Exchange hash H
    let mut h_input = Vec::new();
    ssh_string(&mut h_input, client_banner.as_bytes());
    ssh_string(&mut h_input, server_banner.as_bytes());
    ssh_string(&mut h_input, &client_kex);
    ssh_string(&mut h_input, &server_kex);
    ssh_string(&mut h_input, &host_blob);
    ssh_string(&mut h_input, &q_c);
    ssh_string(&mut h_input, &q_s);
    ssh_mpint(&mut h_input, &k);
    let h = crate::sha::sha256(&h_input);
    let (sig_r, sig_s) = ecdsa_sign_sha256(host_key, &h)?;
    let mut sig_blob = Vec::new();
    ssh_string(&mut sig_blob, b"ecdsa-sha2-nistp256");
    let mut inner = Vec::new();
    // RFC 5656: r and s as mpint inside strings
    let mut rb = Vec::new();
    ssh_mpint(&mut rb, &sig_r);
    let mut sb = Vec::new();
    ssh_mpint(&mut sb, &sig_s);
    inner.extend_from_slice(&rb);
    inner.extend_from_slice(&sb);
    ssh_string(&mut sig_blob, &inner);
    let mut reply = vec![31u8];
    ssh_string(&mut reply, &host_blob);
    ssh_string(&mut reply, &q_s);
    ssh_string(&mut reply, &sig_blob);
    conn.send_packet(&reply)?;
    conn.send_packet(&[21])?; // NEWKEYS
    let iv_c = derive_key(&k, &h, b'A', &h, 16);
    let iv_s = derive_key(&k, &h, b'B', &h, 16);
    let key_c = derive_key(&k, &h, b'C', &h, 32);
    let key_s = derive_key(&k, &h, b'D', &h, 32);
    let mac_c = derive_key(&k, &h, b'E', &h, 32);
    let mac_s = derive_key(&k, &h, b'F', &h, 32);
    conn.enc = Some((AesCtr::new(key_s, &iv_s), mac_s));
    let newkeys = conn.recv_packet()?;
    if newkeys.first() != Some(&21) {
        return Err("expected NEWKEYS".to_string());
    }
    conn.dec = Some((AesCtr::new(key_c, &iv_c), mac_c));

    // Auth loop
    let mut authed: Option<(String, u8)> = None;
    let mut attempts = 0;
    while authed.is_none() {
        let pkt = conn.recv_packet()?;
        match pkt.first() {
            Some(5) => {
                // service request
                let mut r = Reader { buf: &pkt[1..], pos: 0 };
                let svc = r.string().unwrap_or_default();
                let mut resp = vec![6u8];
                ssh_string(&mut resp, &svc);
                conn.send_packet(&resp)?;
            }
            Some(50) => {
                let mut r = Reader { buf: &pkt[1..], pos: 0 };
                let user = String::from_utf8_lossy(&r.string().unwrap_or_default()).to_string();
                let _svc = r.string();
                let method = String::from_utf8_lossy(&r.string().unwrap_or_default()).to_string();
                let mut ok = None;
                let mut counted = false;
                if method == "password" {
                    let _change = r.boolean();
                    let password =
                        String::from_utf8_lossy(&r.string().unwrap_or_default()).to_string();
                    counted = true;
                    let guard = rt.lock().map_err(|_| "lock")?;
                    ok = authenticate(&guard, &user, &password);
                } else if method == "keyboard-interactive" {
                    // RFC 4256: one Password prompt, echo off.
                    let _lang = r.string();
                    let _submethods = r.string();
                    let mut info = vec![60u8];
                    ssh_string(&mut info, b"");
                    ssh_string(&mut info, b"");
                    ssh_string(&mut info, b"");
                    info.extend_from_slice(&1u32.to_be_bytes());
                    ssh_string(&mut info, b"Password: ");
                    info.push(0);
                    conn.send_packet(&info)?;
                    let resp = conn.recv_packet()?;
                    if resp.first() == Some(&61) {
                        let mut rr = Reader { buf: &resp[1..], pos: 0 };
                        let n = rr.u32().unwrap_or(0);
                        if n >= 1 {
                            let password = String::from_utf8_lossy(
                                &rr.string().unwrap_or_default(),
                            )
                            .to_string();
                            counted = true;
                            let guard = rt.lock().map_err(|_| "lock")?;
                            ok = authenticate(&guard, &user, &password);
                        }
                    }
                }
                // publickey query / none / unknown: plain failure
                // reply, connection stays up for password auth.
                if counted {
                    if let Ok(mut guard) = rt.lock() {
                        guard.mgmt.ssh_auth_attempts += 1;
                        guard.mgmt.ssh_last_auth_user = user.clone();
                        guard.mgmt.ssh_last_auth_method = method.clone();
                        if ok.is_some() {
                            guard.mgmt.ssh_auth_successes += 1;
                        } else {
                            guard.mgmt.ssh_auth_failures += 1;
                        }
                    }
                }
                match ok {
                    Some(level) => {
                        conn.send_packet(&[52])?;
                        authed = Some((user, level));
                    }
                    None => {
                        if counted {
                            attempts += 1;
                        }
                        let mut resp = vec![51u8];
                        ssh_string(&mut resp, b"password,keyboard-interactive");
                        resp.push(0);
                        conn.send_packet(&resp)?;
                        if attempts >= 6 {
                            return Err("too many auth attempts".to_string());
                        }
                    }
                }
            }
            Some(1) => return Ok(()),
            _ => {}
        }
    }
    let (_user, level) = authed.unwrap();
    let mut sess = crate::cli::Session::new();
    if level >= 15 {
        sess.mode = crate::cli::Mode::PrivExec;
        sess.privilege = 15;
    }
    // Channel loop (single session channel)
    let mut client_chan: u32 = 0;
    let mut shell = false;
    let mut line_buf: Vec<u8> = Vec::new();
    let mut prev_cr = false;
    loop {
        let pkt = match conn.recv_packet() {
            Ok(p) => p,
            Err(_) => return Ok(()),
        };
        match pkt.first() {
            Some(90) => {
                let mut r = Reader { buf: &pkt[1..], pos: 0 };
                let kind = String::from_utf8_lossy(&r.string().unwrap_or_default()).to_string();
                client_chan = r.u32().unwrap_or(0);
                let _window = r.u32();
                let _max = r.u32();
                if kind == "session" {
                    let mut resp = vec![91u8];
                    resp.extend_from_slice(&client_chan.to_be_bytes());
                    resp.extend_from_slice(&0u32.to_be_bytes());
                    resp.extend_from_slice(&(1024u32 * 1024).to_be_bytes());
                    resp.extend_from_slice(&32768u32.to_be_bytes());
                    conn.send_packet(&resp)?;
                } else {
                    let mut resp = vec![92u8];
                    resp.extend_from_slice(&client_chan.to_be_bytes());
                    resp.extend_from_slice(&2u32.to_be_bytes());
                    ssh_string(&mut resp, b"only session channels");
                    ssh_string(&mut resp, b"");
                    conn.send_packet(&resp)?;
                }
            }
            Some(98) => {
                let mut r = Reader { buf: &pkt[1..], pos: 0 };
                let _chan = r.u32();
                let kind = String::from_utf8_lossy(&r.string().unwrap_or_default()).to_string();
                let want_reply = r.boolean().unwrap_or(false);
                match kind.as_str() {
                    "pty-req" | "env" | "window-change" | "signal" | "auth-agent-req@openssh.com" => {
                        if want_reply {
                            let mut resp = vec![99u8];
                            resp.extend_from_slice(&client_chan.to_be_bytes());
                            conn.send_packet(&resp)?;
                        }
                    }
                    "shell" => {
                        shell = true;
                        if want_reply {
                            let mut resp = vec![99u8];
                            resp.extend_from_slice(&client_chan.to_be_bytes());
                            conn.send_packet(&resp)?;
                        }
                        let banner = format!(
                            "Drones EOS router ({})\r\n{} ",
                            hostname,
                            prompt(rt, &sess)
                        );
                        send_channel_data(&mut conn, client_chan, banner.as_bytes())?;
                    }
                    "exec" => {
                        let cmd =
                            String::from_utf8_lossy(&r.string().unwrap_or_default()).to_string();
                        if want_reply {
                            let mut resp = vec![99u8];
                            resp.extend_from_slice(&client_chan.to_be_bytes());
                            conn.send_packet(&resp)?;
                        }
                        let mut out = String::new();
                        for line in cmd.lines() {
                            for l in run_cli_line(rt, io, &mut sess, line) {
                                out.push_str(&l);
                                out.push('\n');
                            }
                        }
                        send_channel_data(&mut conn, client_chan, out.as_bytes())?;
                        send_exit_and_close(&mut conn, client_chan)?;
                        // Let the client close its side before the
                        // socket drops (else OpenSSH reports broken pipe).
                        let _ = conn.stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = conn.recv_packet();
                        return Ok(());
                    }
                    _ => {
                        if want_reply {
                            let mut resp = vec![100u8];
                            resp.extend_from_slice(&client_chan.to_be_bytes());
                            conn.send_packet(&resp)?;
                        }
                    }
                }
            }
            Some(94) if shell => {
                let mut r = Reader { buf: &pkt[1..], pos: 0 };
                let _chan = r.u32();
                let data = r.string().unwrap_or_default();
                for &b in &data {
                    match b {
                        b'\r' | b'\n' => {
                            // LF right after CR is the same Enter.
                            // A bare LF (Netmiko RETURN) on an empty
                            // line must re-prompt (find_prompt).
                            if b == b'\n' && prev_cr {
                                prev_cr = false;
                                continue;
                            }
                            prev_cr = b == b'\r';
                            send_channel_data(&mut conn, client_chan, b"\r\n")?;
                            let line = String::from_utf8_lossy(&line_buf).to_string();
                            line_buf.clear();
                            let out = run_cli_line(rt, io, &mut sess, &line);
                            let mut text = String::new();
                            for l in out {
                                text.push_str(&l);
                                text.push_str("\r\n");
                            }
                            if sess.ended {
                                send_channel_data(&mut conn, client_chan, text.as_bytes())?;
                                send_exit_and_close(&mut conn, client_chan)?;
                                return Ok(());
                            }
                            text.push_str(&prompt(rt, &sess));
                            text.push(' ');
                            send_channel_data(&mut conn, client_chan, text.as_bytes())?;
                        }
                        0x03 => {
                            line_buf.clear();
                            let text = format!("^C\r\n{} ", prompt(rt, &sess));
                            send_channel_data(&mut conn, client_chan, text.as_bytes())?;
                        }
                        0x04 => {
                            send_exit_and_close(&mut conn, client_chan)?;
                            return Ok(());
                        }
                        0x7f | 0x08 => {
                            if line_buf.pop().is_some() {
                                send_channel_data(&mut conn, client_chan, b"\x08 \x08")?;
                            }
                        }
                        _ => {
                            prev_cr = false;
                            line_buf.push(b);
                            send_channel_data(&mut conn, client_chan, &[b])?;
                        }
                    }
                }
            }
            Some(96) | Some(97) => {
                if shell {
                    let _ = send_exit_and_close(&mut conn, client_chan);
                }
                return Ok(());
            }
            Some(80) => {
                // global request: refuse if reply wanted
                let mut r = Reader { buf: &pkt[1..], pos: 0 };
                let _name = r.string();
                if r.boolean().unwrap_or(false) {
                    conn.send_packet(&[82])?;
                }
            }
            Some(1) => return Ok(()),
            _ => {}
        }
    }
}

fn send_channel_data(conn: &mut SshConn, chan: u32, data: &[u8]) -> Result<(), String> {
    for chunk in data.chunks(16384) {
        let mut pkt = vec![94u8];
        pkt.extend_from_slice(&chan.to_be_bytes());
        ssh_string(&mut pkt, chunk);
        conn.send_packet(&pkt)?;
    }
    Ok(())
}

fn send_exit_and_close(conn: &mut SshConn, chan: u32) -> Result<(), String> {
    let mut pkt = vec![98u8];
    pkt.extend_from_slice(&chan.to_be_bytes());
    ssh_string(&mut pkt, b"exit-status");
    pkt.push(0);
    pkt.extend_from_slice(&0u32.to_be_bytes());
    conn.send_packet(&pkt)?;
    let mut eof = vec![96u8];
    eof.extend_from_slice(&chan.to_be_bytes());
    conn.send_packet(&eof)?;
    let mut close = vec![97u8];
    close.extend_from_slice(&chan.to_be_bytes());
    conn.send_packet(&close)
}

// ---------------------------------------------------------------------------
// TLS 1.2 server (ECDHE-ECDSA-AES128/256-GCM-SHA256) + eAPI
// ---------------------------------------------------------------------------

fn oid(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, bytes)
}

fn name_cn(cn: &str) -> Vec<u8> {
    // Name ::= SEQUENCE OF SET OF SEQUENCE { OID 2.5.4.3, UTF8String }
    let attr = der_tlv(0x30, &[oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())].concat());
    der_tlv(0x30, &der_tlv(0x31, &attr))
}

/// Local IPv4 addresses for cert SANs: primary egress address via
/// a connected UDP socket (no traffic sent) — in the lab container
/// this is the management IP Molecule dials.
fn local_ipv4s() -> Vec<[u8; 4]> {
    let mut out = vec![[127, 0, 0, 1]];
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:53").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if let std::net::IpAddr::V4(v4) = addr.ip() {
                    let octets = v4.octets();
                    if !out.contains(&octets) {
                        out.push(octets);
                    }
                }
            }
        }
    }
    out
}

pub fn self_signed_cert(private: &[u8], hostname: &str) -> Result<Vec<u8>, String> {
    self_signed_cert_sans(private, hostname, &[])
}

pub fn self_signed_cert_sans(
    private: &[u8],
    hostname: &str,
    extra_sans: &[String],
) -> Result<Vec<u8>, String> {
    let sig_alg = der_tlv(0x30, &oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]));
    let name = name_cn(hostname);
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, b"240101000000Z"),
            der_tlv(0x17, b"340101000000Z"),
        ]
        .concat(),
    );
    let spki_alg = der_tlv(
        0x30,
        &[
            oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]), // ecPublicKey
            oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]), // prime256v1
        ]
        .concat(),
    );
    let mut point_bits = vec![0u8];
    point_bits.extend(public_point(private)?);
    let spki = der_tlv(0x30, &[spki_alg, der_tlv(0x03, &point_bits)].concat());
    // SAN: dNSName hostname + configured SANs + local IPs
    // (incl. 127.0.0.1 and the mgmt egress IP) so tlsVerify=true
    // by IP can succeed.
    let mut san_entries = vec![der_tlv(0x82, hostname.as_bytes())];
    for san in extra_sans {
        if let Some((kind, value)) = san.split_once(':') {
            match kind {
                "ip" => {
                    if let Ok(v4) = value.parse::<std::net::Ipv4Addr>() {
                        san_entries.push(der_tlv(0x87, &v4.octets()));
                    }
                }
                "dns" => san_entries.push(der_tlv(0x82, value.as_bytes())),
                _ => {}
            }
        }
    }
    for ip in local_ipv4s() {
        san_entries.push(der_tlv(0x87, &ip));
    }
    let san_value = der_tlv(0x30, &san_entries.concat());
    let san_ext = der_tlv(
        0x30,
        &[oid(&[0x55, 0x1d, 0x11]), der_tlv(0x04, &san_value)].concat(),
    );
    let extensions = der_tlv(0xa3, &der_tlv(0x30, &san_ext));
    let serial = BigUint::from_bytes_be(&crate::sha::sha256(&public_point(private)?)[..8]);
    let tbs = der_tlv(
        0x30,
        &[
            der_tlv(0xa0, &der_int(&BigUint::from_u32(2))),
            der_int(&serial),
            sig_alg.clone(),
            name.clone(),
            validity,
            name,
            spki,
            extensions,
        ]
        .concat(),
    );
    let sig = ecdsa_sig_der(private, &tbs)?;
    let mut sig_bits = vec![0u8];
    sig_bits.extend(sig);
    Ok(der_tlv(0x30, &[tbs, sig_alg, der_tlv(0x03, &sig_bits)].concat()))
}

fn prf_sha256(secret: &[u8], label: &str, seed: &[u8], len: usize) -> Vec<u8> {
    let mut label_seed = label.as_bytes().to_vec();
    label_seed.extend_from_slice(seed);
    let mut out = Vec::new();
    let mut a = crate::sha::hmac_sha256(secret, &label_seed);
    while out.len() < len {
        let mut data = a.to_vec();
        data.extend_from_slice(&label_seed);
        out.extend_from_slice(&crate::sha::hmac_sha256(secret, &data));
        a = crate::sha::hmac_sha256(secret, &a);
    }
    out.truncate(len);
    out
}

struct TlsConn {
    stream: TcpStream,
    key_len: usize,
    client_key: Vec<u8>,
    server_key: Vec<u8>,
    client_salt: [u8; 4],
    server_salt: [u8; 4],
    read_seq: u64,
    write_seq: u64,
    encrypted_read: bool,
    encrypted_write: bool,
}

impl TlsConn {
    fn send_record(&mut self, typ: u8, payload: &[u8]) -> Result<(), String> {
        let mut out = vec![typ, 0x03, 0x03];
        if self.encrypted_write && typ == 23 || self.encrypted_write && typ == 22 {
            let mut explicit = [0u8; 8];
            explicit.copy_from_slice(&self.write_seq.to_be_bytes());
            let mut nonce = self.server_salt.to_vec();
            nonce.extend_from_slice(&explicit);
            let mut aad = self.write_seq.to_be_bytes().to_vec();
            aad.push(typ);
            aad.extend_from_slice(&[0x03, 0x03]);
            aad.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            let (ct, tag) = crate::gcm::encrypt(&self.server_key, &nonce, payload, &aad)
                .map_err(|e| e.to_string())?;
            let body_len = 8 + ct.len() + 16;
            out.extend_from_slice(&(body_len as u16).to_be_bytes());
            out.extend_from_slice(&explicit);
            out.extend_from_slice(&ct);
            out.extend_from_slice(&tag);
            self.write_seq += 1;
        } else {
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            out.extend_from_slice(payload);
        }
        self.stream.write_all(&out).map_err(|e| e.to_string())?;
        self.stream.flush().map_err(|e| e.to_string())
    }

    fn recv_record(&mut self) -> Result<(u8, Vec<u8>), String> {
        let mut header = [0u8; 5];
        self.stream.read_exact(&mut header).map_err(|e| e.to_string())?;
        let typ = header[0];
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > 18432 {
            return Err("tls record too large".to_string());
        }
        let mut body = vec![0u8; len];
        self.stream.read_exact(&mut body).map_err(|e| e.to_string())?;
        if self.encrypted_read && (typ == 23 || typ == 22) {
            if body.len() < 24 {
                return Err("short encrypted record".to_string());
            }
            let explicit = &body[..8];
            let ct = &body[8..body.len() - 16];
            let tag: [u8; 16] = body[body.len() - 16..].try_into().unwrap();
            let mut nonce = self.client_salt.to_vec();
            nonce.extend_from_slice(explicit);
            let mut aad = self.read_seq.to_be_bytes().to_vec();
            aad.push(typ);
            aad.extend_from_slice(&[header[1], header[2]]);
            aad.extend_from_slice(&(ct.len() as u16).to_be_bytes());
            let pt = crate::gcm::decrypt(&self.client_key, &nonce, ct, &aad, &tag)
                .map_err(|e| e.to_string())?;
            self.read_seq += 1;
            Ok((typ, pt))
        } else {
            Ok((typ, body))
        }
    }
}

fn handshake_msg(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![typ];
    out.push((body.len() >> 16) as u8);
    out.push((body.len() >> 8) as u8);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
    out
}

/// TLS handshake; returns established connection.
fn tls_accept(stream: TcpStream, tls_key: &[u8], hostname: &str, cert_sans: &[String]) -> Result<TlsConn, String> {
    let mut conn = TlsConn {
        stream,
        key_len: 16,
        client_key: Vec::new(),
        server_key: Vec::new(),
        client_salt: [0; 4],
        server_salt: [0; 4],
        read_seq: 0,
        write_seq: 0,
        encrypted_read: false,
        encrypted_write: false,
    };
    let (typ, hello) = conn.recv_record()?;
    if typ != 22 || hello.first() != Some(&1) {
        return Err("expected ClientHello".to_string());
    }
    // Parse ClientHello body (after 4-byte handshake header)
    let body = &hello[4..];
    if body.len() < 34 {
        return Err("short ClientHello".to_string());
    }
    let client_random = body[2..34].to_vec();
    let mut pos = 34;
    let sid_len = *body.get(pos).ok_or("sid")? as usize;
    pos += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*body.get(pos).ok_or("cs")?, *body.get(pos + 1).ok_or("cs")?]) as usize;
    pos += 2;
    let ciphers = &body[pos..pos + cs_len];
    let mut chosen: Option<(u16, usize)> = None;
    for pair in ciphers.chunks(2) {
        if pair.len() == 2 {
            let id = u16::from_be_bytes([pair[0], pair[1]]);
            match id {
                0xc02b => { chosen = Some((id, 16)); break; }
                0xc02c => { chosen = Some((id, 32)); }
                _ => {}
            }
        }
    }
    let (cipher, key_len) = chosen.ok_or("no supported cipher (need ECDHE-ECDSA-AES-GCM)")?;
    conn.key_len = key_len;
    let server_random = crate::dh::read_urandom(32).map_err(|e| e.to_string())?;
    let mut transcript = hello.clone();
    // ServerHello
    let mut sh = vec![0x03, 0x03];
    sh.extend_from_slice(&server_random);
    sh.push(0); // session id
    sh.extend_from_slice(&cipher.to_be_bytes());
    sh.push(0); // compression null
    // extensions: renegotiation_info (empty), ec_point_formats, supported_groups? server may send renegotiation_info only
    let ext = [0x00u8, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00];
    // build properly: total len, then renegotiation_info(ff01 len1 00), ec_point_formats(000b len2 01 00)
    let ext_body: [u8; 12] = [0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0b, 0x00, 0x02, 0x01, 0x00, 0x00];
    let _ = ext;
    sh.extend_from_slice(&(ext_body.len() as u16 - 1).to_be_bytes());
    sh.extend_from_slice(&ext_body[..11]);
    let sh_msg = handshake_msg(2, &sh);
    transcript.extend_from_slice(&sh_msg);
    conn.send_record(22, &sh_msg)?;
    // Certificate
    let cert = self_signed_cert_sans(tls_key, hostname, cert_sans)?;
    let mut cert_body = Vec::new();
    let total = cert.len() + 3;
    cert_body.push((total >> 16) as u8);
    cert_body.push((total >> 8) as u8);
    cert_body.push(total as u8);
    cert_body.push((cert.len() >> 16) as u8);
    cert_body.push((cert.len() >> 8) as u8);
    cert_body.push(cert.len() as u8);
    cert_body.extend_from_slice(&cert);
    let cert_msg = handshake_msg(11, &cert_body);
    transcript.extend_from_slice(&cert_msg);
    conn.send_record(22, &cert_msg)?;
    // ServerKeyExchange
    let g = EcGroup::p256();
    let eph = g.generate_private().map_err(|e| e.to_string())?;
    let point = public_point(&eph)?;
    let mut params = vec![3u8, 0x00, 0x17, point.len() as u8];
    params.extend_from_slice(&point);
    let mut signed = client_random.clone();
    signed.extend_from_slice(&server_random);
    signed.extend_from_slice(&params);
    let sig = ecdsa_sig_der(tls_key, &signed)?;
    let mut ske = params.clone();
    ske.extend_from_slice(&[0x04, 0x03]); // ecdsa_secp256r1_sha256
    ske.extend_from_slice(&(sig.len() as u16).to_be_bytes());
    ske.extend_from_slice(&sig);
    let ske_msg = handshake_msg(12, &ske);
    transcript.extend_from_slice(&ske_msg);
    conn.send_record(22, &ske_msg)?;
    let done_msg = handshake_msg(14, &[]);
    transcript.extend_from_slice(&done_msg);
    conn.send_record(22, &done_msg)?;
    // ClientKeyExchange
    let (typ, cke) = conn.recv_record()?;
    if typ != 22 || cke.first() != Some(&16) {
        return Err("expected ClientKeyExchange".to_string());
    }
    transcript.extend_from_slice(&cke);
    let cke_body = &cke[4..];
    let plen = *cke_body.first().ok_or("cke len")? as usize;
    let cpoint = cke_body.get(1..1 + plen).ok_or("cke point")?;
    if cpoint.len() != 65 || cpoint[0] != 4 {
        return Err("bad client EC point".to_string());
    }
    let premaster = g
        .shared_secret(&eph, &cpoint[1..33], &cpoint[33..65])
        .map_err(|e| e.to_string())?;
    let mut seed = client_random.clone();
    seed.extend_from_slice(&server_random);
    let master = prf_sha256(&premaster, "master secret", &seed, 48);
    let mut seed2 = server_random.clone();
    seed2.extend_from_slice(&client_random);
    let key_block = prf_sha256(&master, "key expansion", &seed2, 2 * key_len + 8);
    conn.client_key = key_block[..key_len].to_vec();
    conn.server_key = key_block[key_len..2 * key_len].to_vec();
    conn.client_salt.copy_from_slice(&key_block[2 * key_len..2 * key_len + 4]);
    conn.server_salt.copy_from_slice(&key_block[2 * key_len + 4..2 * key_len + 8]);
    // ChangeCipherSpec + Finished
    let (typ, _) = conn.recv_record()?;
    if typ != 20 {
        return Err("expected ChangeCipherSpec".to_string());
    }
    conn.encrypted_read = true;
    let (typ, finished) = conn.recv_record()?;
    if typ != 22 || finished.first() != Some(&20) {
        return Err("expected Finished".to_string());
    }
    let verify = prf_sha256(&master, "client finished", &crate::sha::sha256(&transcript), 12);
    if finished[4..] != verify[..] {
        return Err("client Finished verify failed".to_string());
    }
    transcript.extend_from_slice(&finished);
    conn.send_record(20, &[1])?;
    conn.encrypted_write = true;
    let server_verify = prf_sha256(&master, "server finished", &crate::sha::sha256(&transcript), 12);
    let fin_msg = handshake_msg(20, &server_verify);
    conn.send_record(22, &fin_msg)?;
    Ok(conn)
}

fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// One eAPI command: bare string, or {"cmd": ..., "input": ...}.
#[derive(Debug, PartialEq)]
struct EapiCmd {
    cmd: String,
    input: Option<String>,
}

/// Extract the "cmds" array from eAPI JSON. Handles both Arista
/// forms: bare strings and {"cmd": "...", "input": "..."} objects
/// (the enable-with-password form). Object keys/values other than
/// cmd/input are ignored — never executed as commands.
fn parse_eapi(body: &str) -> Option<(Vec<EapiCmd>, String, String)> {
    let cmds_at = body.find("\"cmds\"")?;
    let rest = &body[cmds_at..];
    let start = rest.find('[')?;
    let chars: Vec<char> = rest[start..].chars().collect();
    let mut cmds = Vec::new();
    let mut i = 1;
    fn read_string(chars: &[char], i: &mut usize) -> String {
        // chars[*i] == '"'
        let mut out = String::new();
        *i += 1;
        while *i < chars.len() && chars[*i] != '"' {
            if chars[*i] == '\\' && *i + 1 < chars.len() {
                *i += 1;
                match chars[*i] {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => out.push(other),
                }
            } else {
                out.push(chars[*i]);
            }
            *i += 1;
        }
        *i += 1; // closing quote
        out
    }
    while i < chars.len() {
        match chars[i] {
            ']' => break,
            '"' => {
                let cmd = read_string(&chars, &mut i);
                cmds.push(EapiCmd { cmd, input: None });
            }
            '{' => {
                i += 1;
                let mut cmd = String::new();
                let mut input = None;
                while i < chars.len() && chars[i] != '}' {
                    if chars[i] == '"' {
                        let key = read_string(&chars, &mut i);
                        while i < chars.len() && chars[i] != ':' && chars[i] != '}' {
                            i += 1;
                        }
                        if i < chars.len() && chars[i] == ':' {
                            i += 1;
                            while i < chars.len() && chars[i].is_whitespace() {
                                i += 1;
                            }
                            if i < chars.len() && chars[i] == '"' {
                                let value = read_string(&chars, &mut i);
                                match key.as_str() {
                                    "cmd" => cmd = value,
                                    "input" => input = Some(value),
                                    _ => {}
                                }
                            }
                        }
                    } else {
                        i += 1;
                    }
                }
                i += 1; // '}'
                if !cmd.is_empty() {
                    cmds.push(EapiCmd { cmd, input });
                }
            }
            _ => i += 1,
        }
    }
    let format = if body.contains("\"text\"") && body.find("\"format\"").is_some() {
        let f = &body[body.find("\"format\"").unwrap()..];
        if f[..f.len().min(40)].contains("text") { "text" } else { "json" }
    } else {
        "json"
    }
    .to_string();
    let id = extract_id(body);
    Some((cmds, format, id))
}

/// Structured JSON result for format=json (Arista shape) for the
/// commands collectors parse; other commands return {"output":...}.
fn eapi_json_result(cmd: &str, text: &str, hostname: &str) -> String {
    let norm = cmd.trim().to_ascii_lowercase();
    if norm == "show hostname" {
        return format!(
            "{{\"hostname\":\"{}\",\"fqdn\":\"{}\"}}",
            json_escape(hostname),
            json_escape(hostname)
        );
    }
    if norm == "show version" {
        let field = |label: &str| -> String {
            text.lines()
                .find(|l| l.starts_with(label))
                .map(|l| l[label.len()..].trim().to_string())
                .unwrap_or_default()
        };
        return format!(
            "{{\"modelName\":\"{}\",\"serialNumber\":\"{}\",\"systemMacAddress\":\"{}\",\"version\":\"{}\",\"architecture\":\"{}\",\"internalVersion\":\"{}\",\"output\":\"{}\"}}",
            json_escape(text.lines().next().unwrap_or("")),
            json_escape(&field("Serial number:")),
            json_escape(&field("System MAC address:")),
            json_escape(&field("Software image version:")),
            json_escape(&field("Architecture:")),
            json_escape(&field("Internal build version:")),
            json_escape(text)
        );
    }
    if text.is_empty() {
        "{}".to_string()
    } else {
        format!("{{\"output\":\"{}\"}}", json_escape(text))
    }
}

fn extract_id(body: &str) -> String {
    if let Some(at) = body.find("\"id\"") {
        let rest = body[at + 4..].trim_start_matches([':', ' ', '\t']);
        if let Some(stripped) = rest.strip_prefix('"') {
            if let Some(end) = stripped.find('"') {
                return format!("\"{}\"", json_escape(&stripped[..end]));
            }
        }
        let num: String = rest.chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
        if !num.is_empty() {
            return num;
        }
    }
    "null".to_string()
}

pub fn serve_https(stream: TcpStream, rt: Shared, io: Arc<Io>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let (tls_key, hostname, cert_sans) = {
        let mut guard = match rt.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        ensure_keys(&mut guard);
        (guard.mgmt.tls_key.clone(), guard.hostname.clone(), guard.mgmt.cert_sans.clone())
    };
    let Some(tls_key) = tls_key else { return };
    let mut conn = match tls_accept(stream, &tls_key, &hostname, &cert_sans) {
        Ok(c) => c,
        Err(e) => {
            if let Ok(mut guard) = rt.lock() {
                guard.mgmt.last_error = format!("tls: {}", e);
            }
            return;
        }
    };
    // Read HTTP request (headers + Content-Length body)
    let mut data: Vec<u8> = Vec::new();
    loop {
        match conn.recv_record() {
            Ok((23, chunk)) => {
                data.extend_from_slice(&chunk);
                if let Some(header_end) = find_subslice(&data, b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&data[..header_end]).to_string();
                    let mut content_len = 0usize;
                    for line in headers.lines() {
                        if line.to_ascii_lowercase().starts_with("content-length:") {
                            content_len = line[15..].trim().parse().unwrap_or(0);
                        }
                    }
                    if data.len() >= header_end + 4 + content_len {
                        break;
                    }
                }
                if data.len() > 1_000_000 {
                    return;
                }
            }
            Ok((21, _)) => return,
            Ok(_) => {}
            Err(_) => return,
        }
    }
    let header_end = find_subslice(&data, b"\r\n\r\n").unwrap_or(data.len());
    let headers = String::from_utf8_lossy(&data[..header_end]).to_string();
    let body = String::from_utf8_lossy(&data[header_end + 4..]).to_string();
    let request_line = headers.lines().next().unwrap_or("").to_string();
    // Basic auth
    let mut auth: Option<(String, u8)> = None;
    for line in headers.lines() {
        if line.to_ascii_lowercase().starts_with("authorization:") {
            let value = line[14..].trim();
            if let Some(b64) = value.strip_prefix("Basic ") {
                if let Some(decoded) = b64decode(b64.trim()) {
                    let text = String::from_utf8_lossy(&decoded).to_string();
                    if let Some((user, pass)) = text.split_once(':') {
                        if let Ok(guard) = rt.lock() {
                            if let Some(level) = authenticate(&guard, user, pass) {
                                auth = Some((user.to_string(), level));
                            }
                        }
                    }
                }
            }
        }
    }
    let (status, payload) = if !request_line.starts_with("POST /command-api") {
        ("404 Not Found", "{\"error\":\"only POST /command-api\"}".to_string())
    } else if auth.is_none() {
        if let Ok(mut guard) = rt.lock() {
            guard.mgmt.api_auth_failures += 1;
        }
        ("401 Unauthorized", "{\"error\":\"authentication required\"}".to_string())
    } else {
        let (_user, level) = auth.clone().unwrap();
        if let Ok(mut guard) = rt.lock() {
            guard.mgmt.api_requests += 1;
        }
        match parse_eapi(&body) {
            Some((cmds, format, id)) => {
                let mut sess = crate::cli::Session::new();
                if level >= 15 {
                    sess.mode = crate::cli::Mode::PrivExec;
                    sess.privilege = 15;
                }
                let hostname = {
                    let guard = rt.lock().map(|g| g.hostname.clone()).unwrap_or_default();
                    guard
                };
                let mut results: Vec<String> = Vec::new();
                let mut error: Option<(usize, String, String)> = None;
                for (idx, ecmd) in cmds.iter().enumerate() {
                    let out = if ecmd.cmd.trim() == "enable" && level >= 15 {
                        Vec::new() // already privileged: Arista succeeds silently
                    } else if ecmd.cmd.trim() == "enable" {
                        let mut out = run_cli_line(&rt, &io, &mut sess, "enable");
                        if let Some(input) = &ecmd.input {
                            if sess.pending.is_some() {
                                out = run_cli_line(&rt, &io, &mut sess, input);
                            }
                        }
                        out.into_iter().filter(|l| l != "Password:").collect()
                    } else {
                        run_cli_line(&rt, &io, &mut sess, &ecmd.cmd)
                    };
                    if out.iter().any(|l| l.starts_with('%')) {
                        error = Some((idx, ecmd.cmd.clone(), out.join("\n")));
                        break;
                    }
                    let text = out.join("\n");
                    if format == "text" {
                        results.push(format!("{{\"output\":\"{}\"}}", json_escape(&text)));
                    } else {
                        results.push(eapi_json_result(&ecmd.cmd, &text, &hostname));
                    }
                }
                match error {
                    Some((idx, cmd, e)) => {
                        // Arista shape: data carries per-command
                        // results up to the failure, then errors.
                        let mut data = results.clone();
                        data.push(format!("{{\"errors\":[\"{}\"]}}", json_escape(&e)));
                        (
                            "200 OK",
                            format!(
                                "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":1002,\"message\":\"CLI command {} of {} '{}' failed: {}\",\"data\":[{}]}}}}",
                                id,
                                idx + 1,
                                cmds.len(),
                                json_escape(&cmd),
                                json_escape(&e),
                                data.join(",")
                            ),
                        )
                    }
                    None => (
                        "200 OK",
                        format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":[{}]}}",
                            id,
                            results.join(",")
                        ),
                    ),
                }
            }
            None => ("400 Bad Request", "{\"error\":\"bad eAPI JSON\"}".to_string()),
        }
    };
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nWWW-Authenticate: Basic realm=\"eAPI\"\r\n\r\n{}",
        status,
        payload.len(),
        payload
    );
    let _ = conn.send_record(23, response.as_bytes());
    let _ = conn.send_record(21, &[1, 0]); // close_notify
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------------
// SNMP kernel agent + listener reconciliation
// ---------------------------------------------------------------------------

fn snmp_desired(rt: &Router) -> bool {
    (rt.features.is_enabled("snmp") && rt.snmp.enabled())
        || (rt.features.is_enabled("snmpv3") && !rt.snmpv3.users.is_empty())
}

pub fn handle_snmp_datagram(rt: &mut Router, data: &[u8]) -> Option<Vec<u8>> {
    rt.mgmt.snmp_kernel_requests += 1;
    let is_v3 = crate::snmpv3::decode_message(data)
        .is_some_and(|m| m.version == crate::snmpv3::SNMP_V3);
    if is_v3 && rt.features.is_enabled("snmpv3") {
        rt.snmp.v3_requests += 1;
        let mut mib = crate::wire_w9::build_v3_mib(rt);
        let before = mib.clone();
        let resp = rt.snmpv3.handle_message(data, &mut mib);
        crate::wire_w9::apply_v3_set_effects(rt, &before, &mib);
        resp
    } else if rt.features.is_enabled("snmp") {
        let uptime_cs = rt.started.elapsed().as_millis() as u32 / 10;
        let mib = crate::snmp::mib_from_router(rt, uptime_cs);
        rt.snmp.handle_datagram(data, &mib)
    } else {
        None
    }
}

fn serve_snmp(socket: UdpSocket, rt: Shared, stop: Arc<AtomicBool>) {
    let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf = [0u8; 65535];
    while !stop.load(Ordering::SeqCst) {
        let (n, peer) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let data = buf[..n].to_vec();
        let resp = {
            let mut guard = match rt.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            handle_snmp_datagram(&mut guard, &data)
        };
        if let Some(resp) = resp {
            let _ = socket.send_to(&resp, peer);
        }
    }
}

struct Listener {
    key: String,
    stop: Arc<AtomicBool>,
}

/// Daemon thread: reconcile kernel listeners with configuration
/// every second (enable/disable/port change without restart).
pub fn reconcile_loop(rt: Shared, io: Arc<Io>, stop: &'static AtomicBool) {
    let mut running: Vec<Listener> = Vec::new();
    while !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(500));
        let desired: Vec<String> = {
            let mut guard = match rt.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            ensure_keys(&mut guard);
            let mut d = Vec::new();
            if guard.mgmt.ssh_enabled {
                d.push(format!("ssh:{}", guard.mgmt.ssh_port));
            }
            if guard.mgmt.api_enabled {
                d.push(format!("api:{}", guard.mgmt.api_https_port));
            }
            if snmp_desired(&guard) {
                d.push(format!("snmp:{}", guard.mgmt.snmp_port));
            }
            d
        };
        running.retain(|l| {
            if desired.contains(&l.key) {
                true
            } else {
                l.stop.store(true, Ordering::SeqCst);
                false
            }
        });
        for key in desired {
            if running.iter().any(|l| l.key == key) {
                continue;
            }
            let (kind, port) = key.split_once(':').unwrap();
            let port: u16 = port.parse().unwrap_or(0);
            let stop_flag = Arc::new(AtomicBool::new(false));
            let spawned = spawn_listener(kind, port, &rt, &io, stop_flag.clone());
            match spawned {
                Ok(()) => running.push(Listener { key, stop: stop_flag }),
                Err(e) => {
                    if let Ok(mut guard) = rt.lock() {
                        guard.mgmt.last_error = format!("{}:{} {}", kind, port, e);
                    }
                    // back off via the 500ms loop; retry next pass
                    std::thread::sleep(Duration::from_secs(2));
                }
            }
        }
    }
    for l in running {
        l.stop.store(true, Ordering::SeqCst);
    }
}

fn spawn_listener(
    kind: &str,
    port: u16,
    rt: &Shared,
    io: &Arc<Io>,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    match kind {
        "snmp" => {
            let socket = UdpSocket::bind(("0.0.0.0", port)).map_err(|e| e.to_string())?;
            let rt2 = Arc::clone(rt);
            std::thread::spawn(move || serve_snmp(socket, rt2, stop));
            Ok(())
        }
        "ssh" | "api" => {
            let listener = TcpListener::bind(("0.0.0.0", port)).map_err(|e| e.to_string())?;
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            let rt2 = Arc::clone(rt);
            let io2 = Arc::clone(io);
            let is_ssh = kind == "ssh";
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let rt3 = Arc::clone(&rt2);
                            let io3 = Arc::clone(&io2);
                            std::thread::spawn(move || {
                                if is_ssh {
                                    serve_ssh(stream, rt3, io3);
                                } else {
                                    serve_https(stream, rt3, io3);
                                }
                            });
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        Err(_) => break,
                    }
                }
            });
            Ok(())
        }
        _ => Err("unknown listener".to_string()),
    }
}

/// `show management ssh|api` lines.
pub fn show_lines(rt: &Router, what: &str) -> Vec<String> {
    match what {
        "ssh" => vec![
            format!("SSH server: {}", if rt.mgmt.ssh_enabled { "enabled" } else { "disabled" }),
            format!("Port: {}", rt.mgmt.ssh_port),
            format!(
                "Host key: ecdsa-sha2-nistp256 {}",
                rt.mgmt
                    .ssh_host_key
                    .as_ref()
                    .map(|k| ssh_fingerprint(k))
                    .unwrap_or_else(|| "(generated on first enable)".to_string())
            ),
            "Algorithms: kex ecdh-sha2-nistp256, cipher aes256-ctr, mac hmac-sha2-256, password + keyboard-interactive auth".to_string(),
            format!("Connections: {}, auth attempts: {}, successes: {}, failures: {}", rt.mgmt.ssh_connections, rt.mgmt.ssh_auth_attempts, rt.mgmt.ssh_auth_successes, rt.mgmt.ssh_auth_failures),
            format!("Last auth: user {} via {}", if rt.mgmt.ssh_last_auth_user.is_empty() { "(none)" } else { &rt.mgmt.ssh_last_auth_user }, if rt.mgmt.ssh_last_auth_method.is_empty() { "-" } else { &rt.mgmt.ssh_last_auth_method }),
        ],
        "api" => vec![
            format!("eAPI https: {}", if rt.mgmt.api_enabled { "enabled" } else { "disabled" }),
            format!("Port: {} (POST /command-api, basic auth)", rt.mgmt.api_https_port),
            "TLS: 1.2 ECDHE-ECDSA-AES128/256-GCM-SHA256, self-signed ECDSA P-256".to_string(),
            format!("Requests: {}, auth failures: {}", rt.mgmt.api_requests, rt.mgmt.api_auth_failures),
        ],
        _ => vec![
            format!("ssh: {} port {}", if rt.mgmt.ssh_enabled { "enabled" } else { "disabled" }, rt.mgmt.ssh_port),
            format!("api https: {} port {}", if rt.mgmt.api_enabled { "enabled" } else { "disabled" }, rt.mgmt.api_https_port),
            format!("snmp agent: {} udp {}", if snmp_desired(rt) { "enabled" } else { "disabled" }, rt.mgmt.snmp_port),
            format!("last error: {}", if rt.mgmt.last_error.is_empty() { "none" } else { &rt.mgmt.last_error }),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flavour::Flavour;
    use std::process::Command;

    fn test_router() -> (Shared, Arc<Io>) {
        let mut rt = Router::with_test_ports(Flavour::Eos, 2);
        rt.hostname = "switch1".to_string();
        rt.config_path = std::env::temp_dir().join(format!("mgmt-test-{}/startup-config", std::process::id()));
        let io = Io::new(false);
        // configure via real CLI
        for line in [
            "enable",
            "configure terminal",
            "username molecule privilege 15 secret testpass123",
            "feature snmp",
            "feature snmpv3",
            "snmp-server community public ro",
            "snmp-server view all 1.3.6.1 included",
            "snmp-server group netops v3 priv read all write all",
            "snmp-server user molecule netops v3 auth sha authpass123 priv aes privpass123",
            "management ssh",
            "no shutdown",
            "exit",
            "management api http-commands",
            "protocol https",
            "no shutdown",
            "end",
        ] {
            let out = crate::cli::execute(&mut rt, &io, line);
            assert!(!out.iter().any(|l| l.starts_with('%')), "{} -> {:?}", line, out);
        }
        assert!(rt.mgmt.ssh_enabled && rt.mgmt.api_enabled);
        (Arc::new(Mutex::new(rt)), io)
    }

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    #[test]
    fn config_roundtrip_and_show() {
        let (rt, io) = test_router();
        let mut guard = rt.lock().unwrap();
        let lines = crate::config::save_lines(&guard);
        assert!(lines.iter().any(|l| l == "management ssh"), "{:?}", lines);
        assert!(lines.iter().any(|l| l == "management api http-commands"));
        let show = crate::cli::execute(&mut guard, &io, "show management ssh");
        assert!(show.iter().any(|l| l.contains("enabled")), "{:?}", show);
        assert!(show.iter().any(|l| l.contains("SHA256:")), "{:?}", show);
        let show = crate::cli::execute(&mut guard, &io, "show snmp user");
        assert!(show.iter().any(|l| l.contains("molecule")), "{:?}", show);
    }

    #[test]
    fn ssh_real_openssh_client() {
        if Command::new("ssh").arg("-V").output().is_err() {
            return;
        }
        let (rt, io) = test_router();
        let port = free_port();
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let rt2 = Arc::clone(&rt);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let rt3 = Arc::clone(&rt2);
                let io3 = Arc::clone(&io);
                std::thread::spawn(move || serve_ssh(stream, rt3, io3));
            }
        });
        // password via SSH_ASKPASS
        let dir = std::env::temp_dir().join(format!("mgmt-askpass-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let askpass = dir.join("askpass.sh");
        std::fs::write(&askpass, "#!/bin/sh\necho testpass123\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&askpass, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let out = Command::new("ssh")
            .args([
                "-p", &port.to_string(),
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "PreferredAuthentications=password",
                "-o", "PubkeyAuthentication=no",
                "-o", "NumberOfPasswordPrompts=1",
                "-o", "ConnectTimeout=10",
                "molecule@127.0.0.1",
                "show users",
            ])
            .env("SSH_ASKPASS", &askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .env("DISPLAY", ":0")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "ssh failed: {} {}", stdout, stderr);
        assert!(stdout.contains("molecule"), "stdout: {} stderr: {}", stdout, stderr);
    }

    #[test]
    fn https_eapi_real_curl() {
        if Command::new("curl").arg("--version").output().is_err() {
            return;
        }
        let (rt, io) = test_router();
        let port = free_port();
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let rt2 = Arc::clone(&rt);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let rt3 = Arc::clone(&rt2);
                let io3 = Arc::clone(&io);
                std::thread::spawn(move || serve_https(stream, rt3, io3));
            }
        });
        let out = Command::new("curl")
            .args([
                "-sk", "--tlsv1.2", "--tls-max", "1.2",
                "-u", "molecule:testpass123",
                "-H", "Content-Type: application/json",
                "-d", r#"{"jsonrpc":"2.0","method":"runCmds","params":{"version":1,"cmds":["show users"],"format":"text"},"id":"1"}"#,
                &format!("https://127.0.0.1:{}/command-api", port),
            ])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("molecule"), "curl: {} {}", stdout, String::from_utf8_lossy(&out.stderr));
        // wrong password -> 401 body
        let out = Command::new("curl")
            .args(["-sk", "-u", "molecule:wrong", "-d", "{}", &format!("https://127.0.0.1:{}/command-api", port)])
            .output()
            .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("authentication"));
    }

    #[test]
    fn eapi_parse_cmd_objects_and_collect_payload() {
        // Molecule collect shape: enable object + show commands.
        let body = r#"{"jsonrpc":"2.0","method":"runCmds","params":{"version":1,"cmds":[{"cmd":"enable","input":"secretpw"},"show hostname","show version","show inventory","show ip interface brief"],"format":"text"},"id":"EapiExplorer-1"}"#;
        let (cmds, format, id) = parse_eapi(body).unwrap();
        assert_eq!(format, "text");
        assert_eq!(id, "\"EapiExplorer-1\"");
        assert_eq!(cmds.len(), 5);
        assert_eq!(cmds[0].cmd, "enable");
        assert_eq!(cmds[0].input.as_deref(), Some("secretpw"));
        assert_eq!(cmds[1].cmd, "show hostname");
        // keys/values are never executed as commands
        assert!(!cmds.iter().any(|c| c.cmd == "cmd" || c.cmd == "input" || c.cmd == "secretpw"));
    }

    #[test]
    fn collect_commands_and_terminal_width() {
        let (rt, io) = test_router();
        let mut guard = rt.lock().unwrap();
        for cmd in ["show hostname", "show version", "show inventory", "show ip interface brief"] {
            let out = crate::cli::execute(&mut guard, &io, cmd);
            assert!(!out.iter().any(|l| l.starts_with('%')), "{} -> {:?}", cmd, out);
            assert!(!out.is_empty(), "{}", cmd);
        }
        let out = crate::cli::execute(&mut guard, &io, "show hostname");
        assert!(out.iter().any(|l| l == "Hostname: switch1"), "{:?}", out);
        // Netmiko arista_eos session_preparation waits for this.
        let out = crate::cli::execute(&mut guard, &io, "terminal width 511");
        assert_eq!(out, vec!["Width set to 511".to_string()]);
        // sha512 hash-only secret provisioning
        let hash = crate::sha::sha512(b"vaultpw");
        let hex: String = hash.iter().map(|b| format!("{:02x}", b)).collect();
        crate::cli::execute(&mut guard, &io, "configure terminal");
        let out = crate::cli::execute(
            &mut guard,
            &io,
            &format!("username molecule privilege 15 secret sha512 sha512${}", hex),
        );
        assert!(!out.iter().any(|l| l.starts_with('%')), "{:?}", out);
        crate::cli::execute(&mut guard, &io, "end");
        assert_eq!(authenticate(&guard, "molecule", "vaultpw"), Some(15));
        assert_eq!(authenticate(&guard, "molecule", "droneslab"), None);
        // cert SAN: configured IP present in DER
        let key = EcGroup::p256().generate_private().unwrap();
        let cert = self_signed_cert_sans(&key, "switch1", &["ip:172.24.23.6".to_string(), "dns:switch1.lab".to_string()]).unwrap();
        assert!(cert.windows(4).any(|w| w == [172, 24, 23, 6]));
        assert!(cert.windows(11).any(|w| w == b"switch1.lab"));
    }

    #[test]
    fn https_eapi_collect_batch_real_curl() {
        if Command::new("curl").arg("--version").output().is_err() {
            return;
        }
        let (rt, io) = test_router();
        let port = free_port();
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let rt2 = Arc::clone(&rt);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let rt3 = Arc::clone(&rt2);
                let io3 = Arc::clone(&io);
                std::thread::spawn(move || serve_https(stream, rt3, io3));
            }
        });
        for (format, needle) in [("text", "Hostname: switch1"), ("json", "\"hostname\":\"switch1\"")] {
            let payload = format!(
                r#"{{"jsonrpc":"2.0","method":"runCmds","params":{{"version":1,"cmds":[{{"cmd":"enable","input":""}},"show hostname","show version","show inventory","show ip interface brief"],"format":"{}"}},"id":"1"}}"#,
                format
            );
            let out = Command::new("curl")
                .args(["-sk", "-u", "molecule:testpass123", "-H", "Content-Type: application/json",
                       "-d", &payload, &format!("https://127.0.0.1:{}/command-api", port)])
                .output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(stdout.contains(needle), "{}: {}", format, stdout);
            assert!(!stdout.contains("\"error\""), "{}: {}", format, stdout);
        }
        // failing command: Arista error shape with prior results in data
        let out = Command::new("curl")
            .args(["-sk", "-u", "molecule:testpass123", "-d",
                   r#"{"jsonrpc":"2.0","method":"runCmds","params":{"version":1,"cmds":["show hostname","show nosuchthing"],"format":"text"},"id":"2"}"#,
                   &format!("https://127.0.0.1:{}/command-api", port)])
            .output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("\"code\":1002"), "{}", stdout);
        assert!(stdout.contains("CLI command 2 of 2"), "{}", stdout);
        assert!(stdout.contains("\"errors\""), "{}", stdout);
    }

    #[test]
    fn snmpv3_kernel_udp_authpriv() {
        let (rt, _io) = test_router();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let rt2 = Arc::clone(&rt);
        std::thread::spawn(move || serve_snmp(socket, rt2, stop2));
        let (engine_id, boots, time, user) = {
            let guard = rt.lock().unwrap();
            (guard.snmpv3.engine_id.clone(), guard.snmpv3.engine_boots, guard.snmpv3.engine_time(), guard.snmpv3.users[0].clone())
        };
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // discovery: noAuthNoPriv, empty engine id
        let pdu = crate::snmpv3::build_get_pdu(1, &[vec![1,3,6,1,2,1,1,3,0]]);
        let scoped = crate::snmpv3::encode_scoped_pdu(&[], &pdu);
        let discovery = crate::snmpv3::encode_message_parts(1, crate::snmpv3::SecurityLevel::NoAuthNoPriv, &[], 0, 0, "", &[], &[], &scoped);
        if client.send_to(&discovery, ("127.0.0.1", port)).is_err() {
            // Sandbox blocks UDP send (EPERM) even on loopback: exercise
            // the identical datagram handler in-process instead.
            let mut guard = rt.lock().unwrap();
            let resp = handle_snmp_datagram(&mut guard, &discovery).expect("discovery report");
            let report = crate::snmpv3::decode_message(&resp).unwrap();
            assert_eq!(report.engine_id, engine_id);
            let mut salt = 100u64;
            let pdu = crate::snmpv3::build_get_pdu(2, &[vec![1,3,6,1,2,1,1,5,0]]);
            let req = crate::snmpv3::build_request(&user, &engine_id, boots, time, 2, &pdu, &mut salt);
            let resp = handle_snmp_datagram(&mut guard, &req).expect("authPriv response");
            let dec = crate::snmpv3::decode_message(&resp).unwrap();
            let plain = crate::snmpv3::decrypt_scoped(crate::snmpv3::PrivProto::Aes128, &user.priv_key, &dec.priv_params, dec.engine_boots, dec.engine_time, &dec.scoped_pdu).unwrap();
            assert_eq!(crate::snmpv3::parse_pdu(&plain).unwrap().error_status, 0);
            stop.store(true, Ordering::SeqCst);
            return;
        }
        let mut buf = [0u8; 65535];
        let (n, _) = client.recv_from(&mut buf).unwrap();
        let report = crate::snmpv3::decode_message(&buf[..n]).expect("report decodes");
        assert_eq!(report.engine_id, engine_id);
        // authPriv GET sysName.0, decrypt response and check value
        let mut salt = 100u64;
        let pdu = crate::snmpv3::build_get_pdu(2, &[vec![1,3,6,1,2,1,1,5,0]]);
        let req = crate::snmpv3::build_request(&user, &engine_id, boots, time, 2, &pdu, &mut salt);
        client.send_to(&req, ("127.0.0.1", port)).unwrap();
        let (n, _) = client.recv_from(&mut buf).unwrap();
        let dec = crate::snmpv3::decode_message(&buf[..n]).unwrap();
        let plain = crate::snmpv3::decrypt_scoped(crate::snmpv3::PrivProto::Aes128, &user.priv_key, &dec.priv_params, dec.engine_boots, dec.engine_time, &dec.scoped_pdu).unwrap();
        let rpdu = crate::snmpv3::parse_pdu(&plain).unwrap();
        assert_eq!(rpdu.error_status, 0, "{:?}", rpdu.varbinds);
        stop.store(true, Ordering::SeqCst);
    }
    /// Regenerate captures-mgmt/snmpv3.pcap (UDP send is EPERM in the
    /// sandbox, so datagrams go through handle_snmp_datagram and are
    /// recorded with synthetic UDP/IP/Ethernet headers; payload bytes
    /// are the real USM messages). Run manually:
    /// cargo test -p router-core write_snmpv3_capture -- --ignored
    #[test]
    #[ignore]
    fn write_snmpv3_capture() {
        let (rt, _io) = test_router();
        let (engine_id, boots, time, user) = {
            let guard = rt.lock().unwrap();
            (guard.snmpv3.engine_id.clone(), guard.snmpv3.engine_boots, guard.snmpv3.engine_time(), guard.snmpv3.users[0].clone())
        };
        let mut frames: Vec<(bool, Vec<u8>)> = Vec::new();
        let mut guard = rt.lock().unwrap();
        let pdu = crate::snmpv3::build_get_pdu(1, &[vec![1,3,6,1,2,1,1,3,0]]);
        let scoped = crate::snmpv3::encode_scoped_pdu(&[], &pdu);
        let discovery = crate::snmpv3::encode_message_parts(1, crate::snmpv3::SecurityLevel::NoAuthNoPriv, &[], 0, 0, "", &[], &[], &scoped);
        frames.push((true, discovery.clone()));
        frames.push((false, handle_snmp_datagram(&mut guard, &discovery).unwrap()));
        let mut salt = 7u64;
        let pdu = crate::snmpv3::build_get_pdu(2, &[vec![1,3,6,1,2,1,1,5,0], vec![1,3,6,1,2,1,1,3,0]]);
        let req = crate::snmpv3::build_request(&user, &engine_id, boots, time, 2, &pdu, &mut salt);
        frames.push((true, req.clone()));
        frames.push((false, handle_snmp_datagram(&mut guard, &req).unwrap()));
        drop(guard);
        // pcap with synthetic headers (see mgmt-capture.py)
        fn csum(data: &[u8]) -> u16 {
            let mut sum: u32 = 0;
            let mut i = 0;
            while i + 1 < data.len() { sum += u16::from_be_bytes([data[i], data[i+1]]) as u32; i += 2; }
            if i < data.len() { sum += (data[i] as u32) << 8; }
            while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16); }
            !(sum as u16)
        }
        let mut out: Vec<u8> = Vec::new();
        out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes()); out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes()); out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&262144u32.to_le_bytes()); out.extend_from_slice(&1u32.to_le_bytes());
        for (idx, (is_req, payload)) in frames.iter().enumerate() {
            let (sport, dport): (u16, u16) = if *is_req { (40000, 161) } else { (161, 40000) };
            let mut udp = Vec::new();
            udp.extend_from_slice(&sport.to_be_bytes()); udp.extend_from_slice(&dport.to_be_bytes());
            udp.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes()); udp.extend_from_slice(&0u16.to_be_bytes());
            let mut pseudo = vec![127,0,0,1,127,0,0,1,0,17];
            pseudo.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
            pseudo.extend_from_slice(&udp); pseudo.extend_from_slice(payload);
            let uc = csum(&pseudo);
            udp[6..8].copy_from_slice(&uc.to_be_bytes());
            let total = 20 + udp.len() + payload.len();
            let mut ip = vec![0x45,0, (total>>8) as u8, total as u8, 0,1, 0x40,0, 64,17, 0,0, 127,0,0,1, 127,0,0,1];
            let ic = csum(&ip); ip[10..12].copy_from_slice(&ic.to_be_bytes());
            let mut frame = vec![0x02,0,0,0,0,2, 0x02,0,0,0,0,1, 0x08,0x00];
            frame.extend_from_slice(&ip); frame.extend_from_slice(&udp); frame.extend_from_slice(payload);
            out.extend_from_slice(&(idx as u32).to_le_bytes()); out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(frame.len() as u32).to_le_bytes()); out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            out.extend_from_slice(&frame);
        }
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../examples/containerlab-overengineered-evpn/captures-mgmt/snmpv3.pcap");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, out).unwrap();
    }
}
