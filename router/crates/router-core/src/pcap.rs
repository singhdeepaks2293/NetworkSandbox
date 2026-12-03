//! Packet capture — both flavours.
//!
//! References:
//! - pcap file format (tcpdump/libpcap `pcap-savefile`): global
//!   header (magic 0xa1b2c3d4, version 2.4, thiszone 0, sigfigs 0,
//!   snaplen, network 1 = Ethernet) + per-packet records
//!   (ts_sec, ts_usec, incl_len, orig_len, packet data).
//! - Cisco IOS XE Embedded Packet Capture (EPC): `monitor capture
//!   <name> …`, `monitor capture <name> interface …`,
//!   `monitor capture <name> buffer …`, `monitor capture <name>
//!   start/stop`, `monitor capture <name> export <file>`.
//! - Cisco SPAN: `monitor session <n> source interface …`,
//!   `monitor session <n> destination …` — here the destination
//!   is a file (mirror-to-file), since there is no second span
//!   port in this software dataplane.
//! - Arista EOS `tcpdump` (control-plane capture to file) and
//!   EOS `monitor session` (SPAN, mirror-to-file).
//!
//! REAL only: [`PcapState::capture_frame`] records frames the
//! coordinator actually passes in (from the AF_PACKET dataplane or
//! the control plane), with real wall-clock timestamps derived
//! from the state's boot wall time + monotonic elapsed time. The
//! pcap bytes live in an in-memory buffer the coordinator flushes
//! to disk ([`PcapState::take_buffer`]); nothing is captured that
//! was not observed. A session with no frames produces a file
//! with only the global header — never invented packets.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::flavour::Flavour;

/// pcap magic number (microsecond timestamps, same byte order).
pub const PCAP_MAGIC: u32 = 0xa1b2_c3d4;
/// pcap major/minor version.
pub const PCAP_VERSION_MAJOR: u16 = 2;
/// pcap minor version.
pub const PCAP_VERSION_MINOR: u16 = 4;
/// pcap link type: Ethernet.
pub const PCAP_LINKTYPE_ETHERNET: u32 = 1;
/// Default snapshot length (bytes per packet kept).
pub const DEFAULT_SNAPLEN: u32 = 65535;

/// Flavours this module implements: both (EPC/SPAN on Cisco,
/// tcpdump/monitor session on EOS).
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Eos, Flavour::Iosxe]
}

/// Capture session kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureKind {
    /// Cisco Embedded Packet Capture (`monitor capture`).
    Epc,
    /// SPAN mirror-to-file (`monitor session`, both flavours).
    Span,
    /// EOS control-plane capture (`tcpdump`).
    Tcpdump,
}

/// One capture session.
#[derive(Clone, Debug)]
pub struct CaptureSession {
    /// Session name / number as configured (e.g. `"CAP1"`, `"1"`).
    pub name: String,
    /// Session kind.
    pub kind: CaptureKind,
    /// Source interface index (1-based), if the session captures
    /// one interface.
    pub source_if: Option<usize>,
    /// Whether the session is currently capturing.
    pub running: bool,
    /// pcap bytes captured so far (global header + records).
    pub buffer: Vec<u8>,
    /// Frames captured (real counter).
    pub frames: u64,
    /// Bytes captured (real counter, frame bytes only).
    pub bytes: u64,
    /// Frames dropped because they exceeded the snaplen or the
    /// buffer limit (real counter).
    pub dropped: u64,
    /// Snapshot length for this session.
    pub snaplen: u32,
    /// Maximum buffer bytes (0 = unlimited).
    pub buffer_limit: usize,
}

impl CaptureSession {
    /// Create a stopped session with an empty pcap buffer
    /// (global header only).
    pub fn new(name: &str, kind: CaptureKind, snaplen: u32) -> Self {
        CaptureSession {
            name: name.to_string(),
            kind,
            source_if: None,
            running: false,
            buffer: pcap_global_header(snaplen),
            frames: 0,
            bytes: 0,
            dropped: 0,
            snaplen,
            buffer_limit: 0,
        }
    }
}

/// Packet capture state: sessions + wall-clock base.
#[derive(Debug)]
pub struct PcapState {
    /// Capture sessions, by name.
    pub sessions: Vec<CaptureSession>,
    /// Monotonic instant the state was created.
    pub boot_instant: Instant,
    /// Wall-clock time at `boot_instant` (for pcap timestamps).
    pub boot_wall: SystemTime,
}

impl Default for PcapState {
    fn default() -> Self {
        PcapState {
            sessions: Vec::new(),
            boot_instant: Instant::now(),
            boot_wall: SystemTime::now(),
        }
    }
}

impl PcapState {
    /// Create capture state with the current wall-clock base.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create capture state with an explicit wall-clock base
    /// (tests: deterministic pcap timestamps).
    pub fn with_base(boot_instant: Instant, boot_wall: SystemTime) -> Self {
        PcapState {
            sessions: Vec::new(),
            boot_instant,
            boot_wall,
        }
    }

    /// Wall-clock timestamp for `now` (boot wall + elapsed).
    pub fn timestamp(&self, now: Instant) -> (u32, u32) {
        let elapsed = now.duration_since(self.boot_instant);
        let wall = self
            .boot_wall
            .checked_add(elapsed)
            .unwrap_or(self.boot_wall);
        match wall.duration_since(UNIX_EPOCH) {
            Ok(d) => (d.as_secs() as u32, d.subsec_micros()),
            Err(_) => (0, 0),
        }
    }

    /// Add a session. Returns false when the name already exists.
    pub fn add_session(&mut self, session: CaptureSession) -> bool {
        if self.sessions.iter().any(|s| s.name == session.name) {
            return false;
        }
        self.sessions.push(session);
        true
    }

    /// Start a session. Returns false when it does not exist.
    pub fn start_session(&mut self, name: &str) -> bool {
        match self.sessions.iter_mut().find(|s| s.name == name) {
            Some(s) => {
                s.running = true;
                true
            }
            None => false,
        }
    }

    /// Stop a session. Returns false when it does not exist.
    pub fn stop_session(&mut self, name: &str) -> bool {
        match self.sessions.iter_mut().find(|s| s.name == name) {
            Some(s) => {
                s.running = false;
                true
            }
            None => false,
        }
    }

    /// Capture one real frame observed on interface `if_index` at
    /// `now`, appending a pcap record to every running session
    /// whose source matches (or that captures all interfaces).
    /// Frames longer than the session snaplen are truncated to it
    /// (orig_len keeps the real length).
    pub fn capture_frame(&mut self, if_index: usize, frame: &[u8], now: Instant) {
        let (sec, usec) = self.timestamp(now);
        for s in &mut self.sessions {
            if !s.running {
                continue;
            }
            if let Some(src) = s.source_if {
                if src != if_index {
                    continue;
                }
            }
            let keep = frame.len().min(s.snaplen as usize);
            let record_len = 16 + keep;
            if s.buffer_limit > 0 && s.buffer.len() + record_len > s.buffer_limit {
                s.dropped += 1;
                continue;
            }
            s.buffer.extend_from_slice(&sec.to_le_bytes());
            s.buffer.extend_from_slice(&usec.to_le_bytes());
            s.buffer.extend_from_slice(&(keep as u32).to_le_bytes());
            s.buffer.extend_from_slice(&(frame.len() as u32).to_le_bytes());
            s.buffer.extend_from_slice(&frame[..keep]);
            s.frames += 1;
            s.bytes += frame.len() as u64;
        }
    }

    /// Take (drain) a session's pcap buffer for the coordinator to
    /// flush to disk. Returns `None` when the session does not
    /// exist. The session keeps capturing into a fresh buffer
    /// (global header only).
    pub fn take_buffer(&mut self, name: &str) -> Option<Vec<u8>> {
        let s = self.sessions.iter_mut().find(|s| s.name == name)?;
        let snaplen = s.snaplen;
        let buf = std::mem::replace(&mut s.buffer, pcap_global_header(snaplen));
        Some(buf)
    }

    /// `show monitor capture` / `show monitor session` lines, from
    /// real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for s in &self.sessions {
            lines.push(format!(
                "Session {} ({:?}): {} source {:?} frames {} bytes {} dropped {}",
                s.name,
                s.kind,
                if s.running { "running" } else { "stopped" },
                match s.source_if {
                    Some(i) => format!("if {i}"),
                    None => "all".to_string(),
                },
                s.frames,
                s.bytes,
                s.dropped
            ));
        }
        if self.sessions.is_empty() {
            lines.push("No capture sessions configured".to_string());
        }
        lines
    }

    /// `show running-config` lines for the capture sessions.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for s in &self.sessions {
            match s.kind {
                CaptureKind::Epc => {
                    lines.push(format!("monitor capture {}", s.name));
                    if let Some(i) = s.source_if {
                        lines.push(format!("monitor capture {} interface {}", s.name, i));
                    }
                }
                CaptureKind::Span => {
                    lines.push(format!("monitor session {}", s.name));
                    if let Some(i) = s.source_if {
                        lines.push(format!("monitor session {} source interface {}", s.name, i));
                    }
                    lines.push(format!(
                        "monitor session {} destination file",
                        s.name
                    ));
                }
                CaptureKind::Tcpdump => {
                    lines.push(format!("tcpdump session {}", s.name));
                }
            }
        }
        lines
    }
}

/// Build a pcap global header (24 bytes, little-endian fields
/// after the magic, per the pcap-savefile format).
pub fn pcap_global_header(snaplen: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&PCAP_MAGIC.to_le_bytes());
    out.extend_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
    out.extend_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&snaplen.to_le_bytes());
    out.extend_from_slice(&PCAP_LINKTYPE_ETHERNET.to_le_bytes());
    out
}

/// Encode one pcap packet record (16-byte header + packet bytes).
pub fn pcap_record(ts_sec: u32, ts_usec: u32, packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + packet.len());
    out.extend_from_slice(&ts_sec.to_le_bytes());
    out.extend_from_slice(&ts_usec.to_le_bytes());
    out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    out.extend_from_slice(&(packet.len() as u32).to_le_bytes());
    out.extend_from_slice(packet);
    out
}

/// A parsed pcap file: global header fields + records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedPcap {
    /// Snapshot length from the global header.
    pub snaplen: u32,
    /// Link type from the global header.
    pub network: u32,
    /// Records: (ts_sec, ts_usec, incl_len, orig_len, packet).
    pub records: Vec<(u32, u32, u32, u32, Vec<u8>)>,
}

/// Minimal pcap reader (used by tests to verify written bytes
/// parse back, and by the coordinator to validate captures).
/// Returns `None` on any malformed input.
pub fn parse_pcap(data: &[u8]) -> Option<ParsedPcap> {
    if data.len() < 24 {
        return None;
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if magic != PCAP_MAGIC {
        return None;
    }
    let major = u16::from_le_bytes([data[4], data[5]]);
    let minor = u16::from_le_bytes([data[6], data[7]]);
    if major != PCAP_VERSION_MAJOR || minor != PCAP_VERSION_MINOR {
        return None;
    }
    let snaplen = u32::from_le_bytes([data[16], data[17], data[18], data[19]]);
    let network = u32::from_le_bytes([data[20], data[21], data[22], data[23]]);
    let mut records = Vec::new();
    let mut pos = 24;
    while pos < data.len() {
        if pos + 16 > data.len() {
            return None;
        }
        let u32_at = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
        let ts_sec = u32_at(pos);
        let ts_usec = u32_at(pos + 4);
        let incl_len = u32_at(pos + 8) as usize;
        let orig_len = u32_at(pos + 12);
        if pos + 16 + incl_len > data.len() {
            return None;
        }
        records.push((
            ts_sec,
            ts_usec,
            incl_len as u32,
            orig_len,
            data[pos + 16..pos + 16 + incl_len].to_vec(),
        ));
        pos += 16 + incl_len;
    }
    Some(ParsedPcap {
        snaplen,
        network,
        records,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn base_state() -> PcapState {
        // Fixed wall base: 2023-11-14 22:13:20 UTC (1700000000).
        PcapState::with_base(
            Instant::now(),
            UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        )
    }

    #[test]
    fn pcap_global_header_bytes() {
        // Fixed byte vector: magic d4 c3 b2 a1 (little-endian
        // 0xa1b2c3d4), version 2.4, snaplen 65535, network 1.
        let h = pcap_global_header(DEFAULT_SNAPLEN);
        assert_eq!(
            h,
            vec![
                0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00
            ]
        );
        let parsed = parse_pcap(&h).unwrap();
        assert_eq!(parsed.snaplen, 65535);
        assert_eq!(parsed.network, 1);
        assert!(parsed.records.is_empty());
    }

    #[test]
    fn pcap_record_roundtrip() {
        let frame = vec![0xdeu8, 0xad, 0xbe, 0xef, 0x08, 0x00];
        let mut file = pcap_global_header(DEFAULT_SNAPLEN);
        file.extend_from_slice(&pcap_record(1_700_000_000, 123456, &frame));
        let parsed = parse_pcap(&file).expect("written pcap parses back");
        assert_eq!(parsed.records.len(), 1);
        let (sec, usec, incl, orig, pkt) = &parsed.records[0];
        assert_eq!((*sec, *usec), (1_700_000_000, 123456));
        assert_eq!((*incl, *orig), (6, 6));
        assert_eq!(pkt, &frame);
        // Truncated / bad-magic files are rejected.
        assert!(parse_pcap(&file[..20]).is_none());
        assert!(parse_pcap(&file[..30]).is_none());
        let mut bad = file.clone();
        bad[0] = 0x00;
        assert!(parse_pcap(&bad).is_none());
    }

    #[test]
    fn capture_frame_writes_real_frames_only() {
        let mut st = base_state();
        let mut sess = CaptureSession::new("CAP1", CaptureKind::Epc, DEFAULT_SNAPLEN);
        sess.source_if = Some(1);
        st.add_session(sess);
        // Stopped session captures nothing.
        let now = Instant::now();
        let frame = vec![0x00u8; 64];
        st.capture_frame(1, &frame, now);
        assert_eq!(st.sessions[0].frames, 0);
        st.start_session("CAP1");
        st.capture_frame(1, &frame, now);
        st.capture_frame(2, &frame, now); // wrong interface: skipped
        assert_eq!(st.sessions[0].frames, 1);
        assert_eq!(st.sessions[0].bytes, 64);
        // The buffer parses back to exactly the one real frame.
        let buf = st.take_buffer("CAP1").unwrap();
        let parsed = parse_pcap(&buf).unwrap();
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0].4, frame);
        assert_eq!(parsed.records[0].0, 1_700_000_000);
        // After take_buffer the session has a fresh header-only buffer.
        assert_eq!(st.sessions[0].buffer.len(), 24);
        assert_eq!(st.sessions[0].frames, 1); // counters are not reset
    }

    #[test]
    fn snaplen_truncates_but_keeps_orig_len() {
        let mut st = base_state();
        let sess = CaptureSession::new("1", CaptureKind::Span, 10);
        st.add_session(sess);
        st.start_session("1");
        let frame: Vec<u8> = (0..100).map(|i| i as u8).collect();
        st.capture_frame(1, &frame, Instant::now());
        let buf = st.take_buffer("1").unwrap();
        let parsed = parse_pcap(&buf).unwrap();
        assert_eq!(parsed.records.len(), 1);
        assert_eq!(parsed.records[0].2, 10); // incl_len = snaplen
        assert_eq!(parsed.records[0].3, 100); // orig_len = real length
        assert_eq!(parsed.records[0].4, &frame[..10]);
    }

    #[test]
    fn show_and_save_lines() {
        let mut st = base_state();
        let mut epc = CaptureSession::new("CAP1", CaptureKind::Epc, DEFAULT_SNAPLEN);
        epc.source_if = Some(1);
        st.add_session(epc);
        let mut span = CaptureSession::new("2", CaptureKind::Span, DEFAULT_SNAPLEN);
        span.source_if = Some(2);
        st.add_session(span);
        st.add_session(CaptureSession::new("T1", CaptureKind::Tcpdump, DEFAULT_SNAPLEN));
        let save = st.save_lines();
        assert!(save.iter().any(|l| l == "monitor capture CAP1"));
        assert!(save.iter().any(|l| l == "monitor session 2 source interface 2"));
        assert!(save.iter().any(|l| l == "tcpdump session T1"));
        assert_eq!(st.show_lines().len(), 3);
        assert_eq!(flavours().len(), 2);
    }
}
