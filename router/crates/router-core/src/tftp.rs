//! TFTP client (RFC 1350), both flavours.
//!
//! `copy … tftp://<host>/<file>` and `copy tftp://<host>/<file> …`.
//!
//! Transport is split at the socket boundary (Phase 2 plan §5): the
//! coordinator owns the UDP socket and the file I/O.
//! [`TftpState::start_read`] / [`TftpState::start_write`] return the
//! datagrams to send; [`TftpState::on_packet`] feeds a received
//! datagram back in and returns the datagrams to send in reply;
//! [`TftpState::tick`] retransmits after a timeout. Completed
//! transfers, errors and timeouts are reported as [`TftpEvent`]s
//! (drained with [`TftpState::take_events`]).
//!
//! State machine (RFC 1350 §5): RRQ/WRQ to UDP 69, then DATA/ACK
//! exchanges with the server's transfer port (TID). Block numbers
//! are 16-bit and wrap; a duplicate DATA block is re-ACKed, not
//! re-applied. A final DATA block shorter than 512 bytes (or an
//! empty one when the file is an exact multiple) ends a read; a
//! write ends when the server ACKs the final short DATA block.
//! ERROR packets (file-not-found etc.) are handled honestly: the
//! transfer fails with the server's error code and message. OACK
//! (RFC 2347 option acknowledgement) is honoured for `blksize` and
//! `timeout` when the server sends one.
//!
//! This module never references `crate::model::Router` (Phase 2 plan
//! §5). File contents come only from real DATA packets; nothing is
//! invented.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::phase2_common::UdpOut;

/// TFTP server port (RFC 1350 §4).
pub const TFTP_PORT: u16 = 69;
/// Default TFTP block size, bytes (RFC 1350 §3).
pub const TFTP_BLOCK_SIZE: usize = 512;
/// Default retransmit timeout (configurable; RFC 1350 leaves the
/// value to the implementation — 5 s is the common choice).
pub const TFTP_TIMEOUT_SECS: u64 = 5;
/// Default maximum retransmits before the transfer fails.
pub const TFTP_MAX_RETRIES: u32 = 5;

/// TFTP opcodes (RFC 1350 §5).
pub const OP_RRQ: u16 = 1;
/// TFTP opcode: write request (RFC 1350 §5).
pub const OP_WRQ: u16 = 2;
/// TFTP opcode: data (RFC 1350 §5).
pub const OP_DATA: u16 = 3;
/// TFTP opcode: acknowledgement (RFC 1350 §5).
pub const OP_ACK: u16 = 4;
/// TFTP opcode: error (RFC 1350 §5).
pub const OP_ERROR: u16 = 5;
/// TFTP opcode: option acknowledgement (RFC 2347).
pub const OP_OACK: u16 = 6;

/// TFTP error codes (RFC 1350 §5).
pub const ERR_NOT_DEFINED: u16 = 0;
/// TFTP error code: file not found (RFC 1350 §5).
pub const ERR_FILE_NOT_FOUND: u16 = 1;
/// TFTP error code: access violation (RFC 1350 §5).
pub const ERR_ACCESS_VIOLATION: u16 = 2;
/// TFTP error code: disk full / allocation exceeded (RFC 1350 §5).
pub const ERR_DISK_FULL: u16 = 3;
/// TFTP error code: illegal operation (RFC 1350 §5).
pub const ERR_ILLEGAL_OP: u16 = 4;
/// TFTP error code: unknown transfer ID (RFC 1350 §5).
pub const ERR_UNKNOWN_TID: u16 = 5;
/// TFTP error code: file already exists (RFC 1350 §5).
pub const ERR_FILE_EXISTS: u16 = 6;
/// TFTP error code: no such user (RFC 1350 §5).
pub const ERR_NO_SUCH_USER: u16 = 7;

/// Transfer direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TftpDirection {
    /// Downloading a file from the server (`copy tftp: …`).
    Read,
    /// Uploading a file to the server (`copy … tftp:`).
    Write,
}

/// One live TFTP transfer.
#[derive(Clone, Debug)]
pub struct TftpSession {
    /// Direction.
    pub direction: TftpDirection,
    /// Server address (the RRQ/WRQ goes to UDP 69; later packets go
    /// to the server's transfer port, learned from the first reply).
    pub host: u32,
    /// Server transfer address, once learned from the first reply.
    pub peer: Option<SocketAddr>,
    /// Remote file name.
    pub file: String,
    /// Next block number expected (read) or to send (write).
    pub block: u16,
    /// File data received so far (read) or to send (write).
    pub data: Vec<u8>,
    /// Write offset: bytes already sent.
    pub write_offset: usize,
    /// Length of the last DATA block sent (a short block — or an
    /// empty one when the file is an exact multiple of the block
    /// size — is the final block; its ACK completes the write).
    pub last_data_len: usize,
    /// Block size negotiated (default 512).
    pub block_size: usize,
    /// Last packet sent (for retransmit).
    pub last_sent: Vec<u8>,
    /// When the last packet was sent.
    pub last_sent_at: Instant,
    /// Retransmits of the last packet so far.
    pub retries: u32,
    /// Per-session retransmit timeout negotiated via an OACK
    /// `timeout` option (RFC 2347); `None` = the state's default.
    pub timeout_override_secs: Option<u64>,
}

/// What happened to a transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TftpEvent {
    /// A read completed: full file contents.
    ReadComplete(Vec<u8>),
    /// A write completed.
    WriteComplete,
    /// The server sent an ERROR packet (code + message), or the
    /// transfer failed locally (message in the second field).
    Error(u16, String),
    /// Retransmit limit reached; the transfer was aborted.
    Timeout,
    /// A packet arrived for no live transfer (ignored).
    Ignored,
}

/// TFTP client state for one router (one live transfer at a time —
/// `copy` is a single foreground operation on both vendors).
#[derive(Debug)]
pub struct TftpState {
    /// Live transfer, if any.
    pub session: Option<TftpSession>,
    /// Retransmit timeout, seconds (configurable).
    pub timeout_secs: u64,
    /// Maximum retransmits before aborting (configurable).
    pub max_retries: u32,
    /// Events not yet drained.
    pub events: Vec<TftpEvent>,
}

impl Default for TftpState {
    fn default() -> Self {
        TftpState {
            session: None,
            timeout_secs: TFTP_TIMEOUT_SECS,
            max_retries: TFTP_MAX_RETRIES,
            events: Vec::new(),
        }
    }
}

impl TftpState {
    /// Create TFTP client state with the default timeout/retries.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours this module serves: both.
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Override the retransmit timeout and retry limit.
    pub fn set_timeouts(&mut self, timeout_secs: u64, max_retries: u32) {
        self.timeout_secs = timeout_secs;
        self.max_retries = max_retries;
    }

    /// True when a transfer is in progress.
    pub fn busy(&self) -> bool {
        self.session.is_some()
    }

    /// Start a download (`copy tftp://<host>/<file> …`): send an RRQ
    /// to UDP 69. Returns the datagram to send. Refused (empty vec)
    /// while another transfer is in progress.
    pub fn start_read(&mut self, host: u32, file: &str, now: Instant) -> Vec<UdpOut> {
        if self.session.is_some() {
            self.events.push(TftpEvent::Error(
                ERR_ILLEGAL_OP,
                "another TFTP transfer is already in progress".to_string(),
            ));
            return Vec::new();
        }
        let pkt = build_rrq(file);
        self.session = Some(TftpSession {
            direction: TftpDirection::Read,
            host,
            peer: None,
            file: file.to_string(),
            block: 1,
            data: Vec::new(),
            write_offset: 0,
            last_data_len: 0,
            block_size: TFTP_BLOCK_SIZE,
            last_sent: pkt.clone(),
            last_sent_at: now,
            retries: 0,
            timeout_override_secs: None,
        });
        vec![UdpOut {
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(host)), TFTP_PORT),
            payload: pkt,
        }]
    }

    /// Start an upload (`copy … tftp://<host>/<file>`): send a WRQ to
    /// UDP 69 with the full file contents held for DATA blocks.
    /// Returns the datagram to send. Refused (empty vec) while
    /// another transfer is in progress.
    pub fn start_write(
        &mut self,
        host: u32,
        file: &str,
        data: Vec<u8>,
        now: Instant,
    ) -> Vec<UdpOut> {
        if self.session.is_some() {
            self.events.push(TftpEvent::Error(
                ERR_ILLEGAL_OP,
                "another TFTP transfer is already in progress".to_string(),
            ));
            return Vec::new();
        }
        let pkt = build_wrq(file);
        self.session = Some(TftpSession {
            direction: TftpDirection::Write,
            host,
            peer: None,
            file: file.to_string(),
            block: 0,
            data,
            write_offset: 0,
            last_data_len: 0,
            block_size: TFTP_BLOCK_SIZE,
            last_sent: pkt.clone(),
            last_sent_at: now,
            retries: 0,
            timeout_override_secs: None,
        });
        vec![UdpOut {
            dst: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(host)), TFTP_PORT),
            payload: pkt,
        }]
    }

    /// Feed a received TFTP datagram back in (with its sender, so the
    /// server's transfer port is learned). Returns the datagrams to
    /// send in reply (ACKs / DATA blocks). Completion, errors and
    /// timeouts are reported via [`TftpState::take_events`].
    pub fn on_packet(&mut self, bytes: &[u8], from: SocketAddr, now: Instant) -> Vec<UdpOut> {
        let Some(session) = self.session.as_mut() else {
            self.events.push(TftpEvent::Ignored);
            return Vec::new();
        };
        if bytes.len() < 2 {
            return Vec::new();
        }
        let opcode = u16::from_be_bytes([bytes[0], bytes[1]]);
        // Learn the server's transfer port from the first reply; later
        // packets from another port are not part of this transfer
        // (RFC 1350 §4: unknown TID -> ERROR 5).
        match session.peer {
            None => {
                session.peer = Some(from);
            }
            Some(peer) if peer != from => {
                return vec![UdpOut {
                    dst: from,
                    payload: build_error(ERR_UNKNOWN_TID, "unknown transfer ID"),
                }];
            }
            _ => {}
        }
        let dst = session.peer.unwrap_or(from);
        match opcode {
            OP_ERROR => {
                let (code, msg) = parse_error(bytes);
                self.events.push(TftpEvent::Error(code, msg));
                self.session = None;
                Vec::new()
            }
            OP_OACK => self.on_oack(bytes, dst, now),
            OP_DATA => self.on_data(bytes, dst, now),
            OP_ACK => self.on_ack(bytes, dst, now),
            _ => Vec::new(),
        }
    }

    /// Handle an OACK (RFC 2347): honour `blksize` / `timeout`
    /// options, then ACK block 0 (read) or start DATA block 1
    /// (write).
    fn on_oack(&mut self, bytes: &[u8], dst: SocketAddr, now: Instant) -> Vec<UdpOut> {
        let Some(session) = self.session.as_mut() else {
            return Vec::new();
        };
        let options = parse_options(&bytes[2..]);
        let option = |name: &str| {
            options
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
        };
        if let Some(blksize) = option("blksize").and_then(|v| v.parse::<usize>().ok()) {
            if (8..=65464).contains(&blksize) {
                session.block_size = blksize;
            }
        }
        if let Some(timeout) = option("timeout").and_then(|v| v.parse::<u64>().ok()) {
            if timeout > 0 {
                session.timeout_override_secs = Some(timeout);
            }
        }
        match session.direction {
            TftpDirection::Read => {
                let pkt = build_ack(0);
                session.last_sent = pkt.clone();
                session.last_sent_at = now;
                session.retries = 0;
                vec![UdpOut { dst, payload: pkt }]
            }
            TftpDirection::Write => self.send_next_data(dst, now),
        }
    }

    /// Handle a DATA packet (read direction).
    fn on_data(&mut self, bytes: &[u8], dst: SocketAddr, now: Instant) -> Vec<UdpOut> {
        let Some(session) = self.session.as_mut() else {
            return Vec::new();
        };
        if session.direction != TftpDirection::Read {
            return Vec::new();
        }
        if bytes.len() < 4 {
            return Vec::new();
        }
        let block = u16::from_be_bytes([bytes[2], bytes[3]]);
        let payload = &bytes[4..];
        // Duplicate of the previous block (lost ACK): re-ACK it, do
        // not re-apply the data.
        if block == session.block.wrapping_sub(1) && session.block != 1 {
            let pkt = build_ack(block);
            session.last_sent = pkt.clone();
            session.last_sent_at = now;
            session.retries = 0;
            return vec![UdpOut { dst, payload: pkt }];
        }
        if block != session.block {
            // Out-of-order block: ignore (the server will retransmit
            // after its own timeout).
            return Vec::new();
        }
        session.data.extend_from_slice(payload);
        let pkt = build_ack(block);
        session.last_sent = pkt.clone();
        session.last_sent_at = now;
        session.retries = 0;
        session.block = session.block.wrapping_add(1);
        let out = vec![UdpOut { dst, payload: pkt }];
        if payload.len() < session.block_size {
            // Final block (short, or empty when the file is an exact
            // multiple of the block size).
            let data = std::mem::take(&mut session.data);
            self.events.push(TftpEvent::ReadComplete(data));
            self.session = None;
        }
        out
    }

    /// Handle an ACK packet (write direction).
    fn on_ack(&mut self, bytes: &[u8], dst: SocketAddr, now: Instant) -> Vec<UdpOut> {
        let Some(session) = self.session.as_mut() else {
            return Vec::new();
        };
        if session.direction != TftpDirection::Write {
            return Vec::new();
        }
        if bytes.len() < 4 {
            return Vec::new();
        }
        let block = u16::from_be_bytes([bytes[2], bytes[3]]);
        // ACK for the WRQ (block 0) starts DATA block 1; ACK for a
        // DATA block either completes the transfer (when the ACKed
        // block was the final short/empty one) or sends the next one.
        if block == session.block {
            if session.block > 0 && session.last_data_len < session.block_size {
                self.events.push(TftpEvent::WriteComplete);
                self.session = None;
                return Vec::new();
            }
            return self.send_next_data(dst, now);
        }
        // Duplicate/stale ACK: ignore.
        Vec::new()
    }

    /// Send the next DATA block of a write. The final block is short
    /// (or empty when the file is an exact multiple of the block
    /// size); the ACK for it completes the transfer (see `on_ack`).
    fn send_next_data(&mut self, dst: SocketAddr, now: Instant) -> Vec<UdpOut> {
        let Some(session) = self.session.as_mut() else {
            return Vec::new();
        };
        let block = session.block.wrapping_add(1);
        let end = (session.write_offset + session.block_size).min(session.data.len());
        let chunk = session.data[session.write_offset..end].to_vec();
        let pkt = build_data(block, &chunk);
        session.block = block;
        session.write_offset = end;
        session.last_data_len = chunk.len();
        session.last_sent = pkt.clone();
        session.last_sent_at = now;
        session.retries = 0;
        vec![UdpOut { dst, payload: pkt }]
    }

    /// Tick (called from the 1 s tick): retransmit the last packet
    /// when the timeout elapsed. After `max_retries` retransmits the
    /// transfer fails with a [`TftpEvent::Timeout`].
    pub fn tick(&mut self, now: Instant) -> Vec<UdpOut> {
        let Some(session) = self.session.as_mut() else {
            return Vec::new();
        };
        let timeout = Duration::from_secs(
            session.timeout_override_secs.unwrap_or(self.timeout_secs),
        );
        if now.duration_since(session.last_sent_at) < timeout {
            return Vec::new();
        }
        if session.retries >= self.max_retries {
            self.events.push(TftpEvent::Timeout);
            self.session = None;
            return Vec::new();
        }
        session.retries += 1;
        session.last_sent_at = now;
        let dst = session.peer.unwrap_or_else(|| {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(session.host)), TFTP_PORT)
        });
        vec![UdpOut {
            dst,
            payload: session.last_sent.clone(),
        }]
    }

    /// Drain pending events (completion / error / timeout).
    pub fn take_events(&mut self) -> Vec<TftpEvent> {
        std::mem::take(&mut self.events)
    }

    /// `show` lines for the current transfer (or idle).
    pub fn show_lines(&self) -> Vec<String> {
        match &self.session {
            None => vec!["No TFTP transfer in progress.".to_string()],
            Some(s) => {
                let dir = match s.direction {
                    TftpDirection::Read => "read",
                    TftpDirection::Write => "write",
                };
                vec![format!(
                    "TFTP {} {} from {} block {} ({} bytes so far, {} retries)",
                    dir,
                    s.file,
                    Ipv4Addr::from(s.host),
                    s.block,
                    s.data.len(),
                    s.retries
                )]
            }
        }
    }

    /// `save_lines` for `show running-config`: TFTP has no persistent
    /// configuration on either vendor (transfers are one-shot `copy`
    /// commands), so there is nothing replayable to render.
    pub fn save_lines(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Parse OACK option bytes (`name\0value\0…`) into (name, value)
/// pairs. Unknown options are returned too (the caller ignores the
/// ones it does not honour).
fn parse_options(bytes: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut parts = bytes.split(|b| *b == 0);
    while let Some(name) = parts.next() {
        if name.is_empty() {
            break;
        }
        let Some(value) = parts.next() else {
            break;
        };
        out.push((
            String::from_utf8_lossy(name).to_lowercase(),
            String::from_utf8_lossy(value).into_owned(),
        ));
    }
    out
}

/// Parse an ERROR packet into (code, message).
fn parse_error(bytes: &[u8]) -> (u16, String) {
    let code = if bytes.len() >= 4 {
        u16::from_be_bytes([bytes[2], bytes[3]])
    } else {
        ERR_NOT_DEFINED
    };
    let msg = bytes
        .get(4..)
        .map(|b| {
            let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
            String::from_utf8_lossy(&b[..end]).into_owned()
        })
        .unwrap_or_default();
    (code, msg)
}

/// Build a read request (RFC 1350 §5): opcode + filename + NUL +
/// mode `octet` + NUL.
pub fn build_rrq(file: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&OP_RRQ.to_be_bytes());
    out.extend_from_slice(file.as_bytes());
    out.push(0);
    out.extend_from_slice(b"octet");
    out.push(0);
    out
}

/// Build a write request (RFC 1350 §5).
pub fn build_wrq(file: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&OP_WRQ.to_be_bytes());
    out.extend_from_slice(file.as_bytes());
    out.push(0);
    out.extend_from_slice(b"octet");
    out.push(0);
    out
}

/// Build a DATA packet (RFC 1350 §5): opcode + block + payload.
pub fn build_data(block: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&OP_DATA.to_be_bytes());
    out.extend_from_slice(&block.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Build an ACK packet (RFC 1350 §5): opcode + block.
pub fn build_ack(block: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    out.extend_from_slice(&OP_ACK.to_be_bytes());
    out.extend_from_slice(&block.to_be_bytes());
    out
}

/// Build an ERROR packet (RFC 1350 §5): opcode + code + message + NUL.
pub fn build_error(code: u16, msg: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&OP_ERROR.to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(msg.as_bytes());
    out.push(0);
    out
}

/// Parse the opcode of a TFTP packet. Returns `None` for a packet
/// shorter than 2 bytes.
pub fn parse_opcode(bytes: &[u8]) -> Option<u16> {
    if bytes.len() < 2 {
        return None;
    }
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn now() -> Instant {
        Instant::now()
    }

    fn server() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip("192.0.2.53"))), 69)
    }

    fn transfer_port() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip("192.0.2.53"))), 4567)
    }

    #[test]
    fn tftp_packet_builders_fixed_bytes() {
        assert_eq!(
            build_rrq("startup-config"),
            vec![
                0x00, 0x01, b's', b't', b'a', b'r', b't', b'u', b'p', b'-', b'c', b'o', b'n', b'f',
                b'i', b'g', 0x00, b'o', b'c', b't', b'e', b't', 0x00
            ]
        );
        assert_eq!(build_wrq("startup-config")[..2], [0x00, 0x02]);
        assert_eq!(build_data(1, b"hello"), vec![0x00, 0x03, 0x00, 0x01, b'h', b'e', b'l', b'l', b'o']);
        assert_eq!(build_ack(7), vec![0x00, 0x04, 0x00, 0x07]);
        assert_eq!(
            build_error(1, "File not found"),
            vec![
                0x00, 0x05, 0x00, 0x01, b'F', b'i', b'l', b'e', b' ', b'n', b'o', b't', b' ', b'f',
                b'o', b'u', b'n', b'd', 0x00
            ]
        );
        assert_eq!(parse_opcode(&build_data(1, b"x")), Some(OP_DATA));
        assert_eq!(parse_opcode(&[]), None);
        assert_eq!(parse_error(&build_error(1, "File not found")), (1, "File not found".to_string()));
    }

    #[test]
    fn tftp_read_full_exchange() {
        let mut tftp = TftpState::new();
        let t = now();
        // RRQ goes to UDP 69.
        let out = tftp.start_read(ip("192.0.2.53"), "startup-config", t);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].dst, server());
        assert_eq!(parse_opcode(&out[0].payload), Some(OP_RRQ));
        assert!(tftp.busy());
        // DATA block 1 (full 512 bytes): ACK 1 to the transfer port.
        let data1 = vec![b'A'; 512];
        let out = tftp.on_packet(&build_data(1, &data1), transfer_port(), t);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].dst, transfer_port());
        assert_eq!(out[0].payload, build_ack(1));
        assert!(tftp.busy());
        // DATA block 2 (short = final): ACK 2 + ReadComplete.
        let data2 = b"tail";
        let out = tftp.on_packet(&build_data(2, data2), transfer_port(), t);
        assert_eq!(out[0].payload, build_ack(2));
        let events = tftp.take_events();
        assert_eq!(events.len(), 1);
        match &events[0] {
            TftpEvent::ReadComplete(contents) => {
                assert_eq!(contents.len(), 516);
                assert_eq!(&contents[..512], &data1[..]);
                assert_eq!(&contents[512..], b"tail");
            }
            other => panic!("unexpected event {:?}", other),
        }
        assert!(!tftp.busy());
    }

    #[test]
    fn tftp_read_lost_data_retransmit() {
        let mut tftp = TftpState::new();
        let t = now();
        tftp.start_read(ip("192.0.2.53"), "startup-config", t);
        // DATA block 1 arrives; we ACK it.
        let out = tftp.on_packet(&build_data(1, &vec![b'A'; 512]), transfer_port(), t);
        assert_eq!(out[0].payload, build_ack(1));
        // DATA block 2 is lost on the wire. Our tick retransmits the
        // ACK for block 1 after the timeout.
        assert!(tftp.tick(t + Duration::from_secs(4)).is_empty());
        let out = tftp.tick(t + Duration::from_secs(6));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload, build_ack(1));
        // The server re-sends DATA block 2 (duplicate handling: the
        // retransmitted ACK is what the server needed).
        let out = tftp.on_packet(&build_data(2, b"end"), transfer_port(), t + Duration::from_secs(6));
        assert_eq!(out[0].payload, build_ack(2));
        assert!(matches!(
            tftp.take_events()[..],
            [TftpEvent::ReadComplete(_)]
        ));
    }

    #[test]
    fn tftp_read_duplicate_data_reacked_not_reapplied() {
        let mut tftp = TftpState::new();
        let t = now();
        tftp.start_read(ip("192.0.2.53"), "f", t);
        tftp.on_packet(&build_data(1, &vec![b'A'; 512]), transfer_port(), t);
        // Our ACK was lost, so the server re-sends DATA block 1.
        let out = tftp.on_packet(&build_data(1, &vec![b'A'; 512]), transfer_port(), t);
        assert_eq!(out[0].payload, build_ack(1));
        // The data was NOT appended twice: the next block completes
        // with 512 + 3 bytes, not 1024 + 3.
        tftp.on_packet(&build_data(2, b"end"), transfer_port(), t);
        match &tftp.take_events()[..] {
            [TftpEvent::ReadComplete(contents)] => assert_eq!(contents.len(), 515),
            other => panic!("unexpected events {:?}", other),
        }
    }

    #[test]
    fn tftp_read_error_packet() {
        let mut tftp = TftpState::new();
        let t = now();
        tftp.start_read(ip("192.0.2.53"), "missing.cfg", t);
        let out = tftp.on_packet(
            &build_error(ERR_FILE_NOT_FOUND, "File not found"),
            transfer_port(),
            t,
        );
        assert!(out.is_empty());
        assert_eq!(
            tftp.take_events(),
            vec![TftpEvent::Error(
                ERR_FILE_NOT_FOUND,
                "File not found".to_string()
            )]
        );
        assert!(!tftp.busy());
    }

    #[test]
    fn tftp_read_timeout_aborts() {
        let mut tftp = TftpState::new();
        tftp.set_timeouts(1, 2);
        let t = now();
        tftp.start_read(ip("192.0.2.53"), "f", t);
        // No reply at all: two retransmits of the RRQ, then abort.
        assert_eq!(tftp.tick(t + Duration::from_secs(1)).len(), 1);
        assert_eq!(tftp.tick(t + Duration::from_secs(2)).len(), 1);
        assert!(tftp.tick(t + Duration::from_secs(3)).is_empty());
        assert_eq!(tftp.take_events(), vec![TftpEvent::Timeout]);
        assert!(!tftp.busy());
    }

    #[test]
    fn tftp_write_full_exchange() {
        let mut tftp = TftpState::new();
        let t = now();
        let contents: Vec<u8> = (0..600u16).map(|i| (i % 251) as u8).collect();
        let out = tftp.start_write(ip("192.0.2.53"), "backup.cfg", contents.clone(), t);
        assert_eq!(parse_opcode(&out[0].payload), Some(OP_WRQ));
        // ACK 0 (WRQ accepted): DATA block 1 (512 bytes).
        let out = tftp.on_packet(&build_ack(0), transfer_port(), t);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].payload, build_data(1, &contents[..512]));
        // ACK 1: DATA block 2 (88 bytes, final short block).
        let out = tftp.on_packet(&build_ack(1), transfer_port(), t);
        assert_eq!(out[0].payload, build_data(2, &contents[512..]));
        // ACK 2: transfer complete.
        let out = tftp.on_packet(&build_ack(2), transfer_port(), t);
        assert!(out.is_empty());
        assert_eq!(tftp.take_events(), vec![TftpEvent::WriteComplete]);
        assert!(!tftp.busy());
    }

    #[test]
    fn tftp_write_exact_multiple_needs_empty_final_block() {
        let mut tftp = TftpState::new();
        let t = now();
        let contents = vec![b'X'; 1024];
        tftp.start_write(ip("192.0.2.53"), "f", contents, t);
        tftp.on_packet(&build_ack(0), transfer_port(), t);
        let out = tftp.on_packet(&build_ack(1), transfer_port(), t);
        assert_eq!(out[0].payload, build_data(2, &vec![b'X'; 512]));
        // ACK 2: one more DATA block — the empty final block.
        let out = tftp.on_packet(&build_ack(2), transfer_port(), t);
        assert_eq!(out[0].payload, build_data(3, &[]));
        tftp.on_packet(&build_ack(3), transfer_port(), t);
        assert_eq!(tftp.take_events(), vec![TftpEvent::WriteComplete]);
    }

    #[test]
    fn tftp_oack_honoured() {
        let mut tftp = TftpState::new();
        let t = now();
        tftp.start_read(ip("192.0.2.53"), "f", t);
        // Server answers the RRQ with an OACK (blksize 1024).
        let mut oack = vec![0x00, 0x06];
        oack.extend_from_slice(b"blksize\0");
        oack.extend_from_slice(b"1024\0");
        let out = tftp.on_packet(&oack, transfer_port(), t);
        assert_eq!(out[0].payload, build_ack(0));
        // DATA block 1 may now be 1024 bytes; a short block ends it.
        let out = tftp.on_packet(&build_data(1, &vec![b'A'; 1024]), transfer_port(), t);
        assert_eq!(out[0].payload, build_ack(1));
        assert!(tftp.busy());
        let out = tftp.on_packet(&build_data(2, b"done"), transfer_port(), t);
        assert_eq!(out[0].payload, build_ack(2));
        assert!(matches!(
            tftp.take_events()[..],
            [TftpEvent::ReadComplete(_)]
        ));
    }

    #[test]
    fn tftp_unknown_tid_and_busy() {
        let mut tftp = TftpState::new();
        let t = now();
        // No transfer: packets are ignored.
        let out = tftp.on_packet(&build_data(1, b"x"), transfer_port(), t);
        assert!(out.is_empty());
        assert_eq!(tftp.take_events(), vec![TftpEvent::Ignored]);
        // A second transfer while busy is refused.
        tftp.start_read(ip("192.0.2.53"), "a", t);
        assert!(tftp.start_read(ip("192.0.2.53"), "b", t).is_empty());
        assert!(matches!(
            tftp.take_events()[..],
            [TftpEvent::Error(ERR_ILLEGAL_OP, _)]
        ));
        // A packet from a different port, after the peer was learned
        // from the first reply, gets ERROR 5 (unknown TID).
        let other = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip("192.0.2.99"))), 9999);
        tftp.on_packet(&build_data(1, &vec![b'A'; 512]), transfer_port(), t);
        let out = tftp.on_packet(&build_data(1, b"x"), other, t);
        assert_eq!(out.len(), 1);
        assert_eq!(parse_opcode(&out[0].payload), Some(OP_ERROR));
        assert_eq!(out[0].payload[2..4], ERR_UNKNOWN_TID.to_be_bytes());
        // The live transfer is unaffected by the stray packet.
        assert!(tftp.busy());
    }

    #[test]
    fn tftp_flavours_both() {
        assert_eq!(TftpState::flavours(), &[Flavour::Eos, Flavour::Iosxe]);
    }
}
