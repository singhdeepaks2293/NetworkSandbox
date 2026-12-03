//! NTP client + NTP authentication — both flavours.
//!
//! References:
//! - RFC 5905 (NTPv4): 48-byte packet, LI/VN/Mode, stratum, poll,
//!   precision, root delay/dispersion, reference ID, four
//!   timestamps (reference, originate, receive, transmit) in
//!   64-bit NTP fixed-point (seconds since 1900-01-01). Offset
//!   θ = ((T2−T1) + (T3−T4)) / 2 and delay δ = (T4−T1) − (T3−T2)
//!   (RFC 5905 §4, Fig. 4). UDP port 123.
//! - RFC 5905 §7.3 / RFC 5906 (NTP authentication): MD5 key
//!   (`ntp authentication-key <n> md5 <key>`, `ntp authenticate`,
//!   `ntp trusted-key <n>`, `ntp server … key <n>`) — the packet
//!   carries a 4-byte key ID + 16-byte MD5 digest
//!   (MD5(key || packet)) as a 20-byte extension.
//! - Cisco IOS XE / Arista EOS `ntp server <ip> [prefer] [key n]`
//!   and `ntp source-interface <name>`.
//!
//! NOT IMPLEMENTED: PTP (IEEE 1588) — it needs hardware
//! timestamping and a boundary/transparent clock, which this
//! software dataplane cannot do for real. `ptp` stays
//! not-implemented in the registry with this reason.
//!
//! REAL only: [`NtpState::poll`] builds a real request with the
//! current wall-clock transmit timestamp; [`NtpState::on_response`]
//! verifies the MD5 digest (when the server has a key) and
//! computes offset/delay from the four real timestamps. No time is
//! ever invented: with no server response there is no sample, and
//! the device clock is only adjusted by the coordinator from a
//! verified sample. The coordinator owns the UDP socket —
//! `poll`/`on_response` only build/parse packets ([`UdpOut`]).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::md5::md5;
use crate::phase2_common::UdpOut;

/// NTP UDP port (RFC 5905 §2).
pub const NTP_PORT: u16 = 123;
/// NTP packet length in bytes (RFC 5905 §7.3).
pub const NTP_PACKET_LEN: usize = 48;
/// NTP epoch offset: seconds between 1900-01-01 and 1970-01-01.
pub const NTP_UNIX_EPOCH_OFFSET: u64 = 2_208_988_800;
/// NTP authentication extension length: 4-byte key ID + 16-byte
/// MD5 digest (RFC 5905 §7.3).
pub const NTP_AUTH_LEN: usize = 20;
/// Default NTP poll interval in seconds (RFC 5905 §10: minpoll 6
/// = 64 s; the client starts at the minimum poll).
pub const DEFAULT_POLL_SECS: u64 = 64;

/// Convert a Unix timestamp (seconds since 1970, fractional part
/// as a 32-bit fraction) to NTP fixed-point seconds since 1900.
pub fn unix_to_ntp(secs: u64, frac: u32) -> u64 {
    ((secs + NTP_UNIX_EPOCH_OFFSET) << 32) | u64::from(frac)
}

/// Convert an NTP fixed-point timestamp to (Unix seconds, fraction).
pub fn ntp_to_unix(ntp: u64) -> (u64, u32) {
    let secs = (ntp >> 32).wrapping_sub(NTP_UNIX_EPOCH_OFFSET);
    (secs, ntp as u32)
}

/// Current wall-clock time as an NTP fixed-point timestamp.
pub fn now_ntp() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => {
            let frac = ((u64::from(d.subsec_nanos()) << 32) / 1_000_000_000) as u32;
            unix_to_ntp(d.as_secs(), frac)
        }
        Err(_) => 0,
    }
}

/// NTP timestamp difference in milliseconds (signed): `a - b`
/// in NTP fixed-point units (2^-32 s), converted to ms.
pub fn ntp_diff_ms(a: u64, b: u64) -> i64 {
    let diff = a as i128 - b as i128;
    // Fixed-point seconds -> ms: diff * 1000 / 2^32.
    (diff * 1000 / (1i128 << 32)) as i64
}

/// One verified NTP measurement (RFC 5905 §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtpSample {
    /// Server address the sample came from.
    pub server: u32,
    /// Clock offset θ in milliseconds (positive = our clock is
    /// behind the server).
    pub offset_ms: i64,
    /// Round-trip delay δ in milliseconds.
    pub delay_ms: i64,
    /// Server stratum (1 = primary reference).
    pub stratum: u8,
    /// Transmit timestamp of the request (NTP fixed-point).
    pub transmit_ntp: u64,
}

/// A configured NTP server (Cisco/EOS `ntp server …`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NtpServer {
    /// Server IPv4 address (host-order u32).
    pub addr: u32,
    /// UDP port (123).
    pub port: u16,
    /// Preferred server (`prefer` — tried first).
    pub prefer: bool,
    /// Authentication key ID (`key <n>`), if any.
    pub key_id: Option<u32>,
    /// Last verified sample from this server, if any.
    pub last_sample: Option<NtpSample>,
    /// Last poll Instant.
    pub last_poll: Option<Instant>,
}

impl NtpServer {
    /// Create a server entry with no key and no sample.
    pub fn new(addr: u32) -> Self {
        NtpServer {
            addr,
            port: NTP_PORT,
            prefer: false,
            key_id: None,
            last_sample: None,
            last_poll: None,
        }
    }

    /// Socket address of this server.
    pub fn socket_addr(&self) -> SocketAddr {
        SocketAddr::from((
            [
                (self.addr >> 24) as u8,
                (self.addr >> 16) as u8,
                (self.addr >> 8) as u8,
                self.addr as u8,
            ],
            self.port,
        ))
    }
}

/// NTP client state (both flavours).
#[derive(Debug, Default)]
pub struct NtpState {
    /// Whether the NTP client is enabled (a server is configured).
    pub enabled: bool,
    /// Configured servers.
    pub servers: Vec<NtpServer>,
    /// MD5 authentication keys: key ID -> key text
    /// (`ntp authentication-key <n> md5 <key>`).
    pub auth_keys: HashMap<u32, String>,
    /// Trusted key IDs (`ntp trusted-key <n>`).
    pub trusted_keys: Vec<u32>,
    /// Whether authentication is required (`ntp authenticate`).
    pub authenticate: bool,
    /// Source interface name (`ntp source-interface`), if any.
    pub source_interface: Option<String>,
    /// Poll interval in seconds.
    pub poll_secs: u64,
    /// Transmit timestamp of the outstanding request, by server.
    pub pending: HashMap<u32, u64>,
    /// Verified samples (most recent first, capped at 8).
    pub samples: Vec<NtpSample>,
    /// Requests sent (real counter).
    pub requests_sent: u64,
    /// Responses accepted (real counter).
    pub responses_accepted: u64,
    /// Responses rejected (bad auth / malformed, real counter).
    pub responses_rejected: u64,
}

impl NtpState {
    /// Create NTP state with the default poll interval (64 s).
    pub fn new() -> Self {
        NtpState {
            poll_secs: DEFAULT_POLL_SECS,
            ..Default::default()
        }
    }

    /// Add a server. Returns false when the server already exists.
    pub fn add_server(&mut self, server: NtpServer) -> bool {
        if self.servers.iter().any(|s| s.addr == server.addr) {
            return false;
        }
        self.servers.push(server);
        self.enabled = true;
        true
    }

    /// Add an MD5 authentication key (`ntp authentication-key`).
    pub fn add_auth_key(&mut self, id: u32, key: &str) {
        self.auth_keys.insert(id, key.to_string());
    }

    /// Trust a key ID (`ntp trusted-key`).
    pub fn trust_key(&mut self, id: u32) {
        if !self.trusted_keys.contains(&id) {
            self.trusted_keys.push(id);
        }
    }

    /// Select the next server to poll: preferred servers first,
    /// then the least-recently-polled. Returns the server address.
    pub fn select_server(&self) -> Option<u32> {
        self.servers
            .iter()
            .min_by_key(|s| {
                (
                    !s.prefer,
                    s.last_poll.map(|t| t.elapsed().as_secs()).unwrap_or(u64::MAX),
                )
            })
            .map(|s| s.addr)
    }

    /// Build a poll request for `server` and return it as a
    /// [`UdpOut`] (the coordinator sends it). Records the
    /// transmit timestamp so the response can be verified.
    /// Returns `None` when the server is not configured.
    pub fn poll(&mut self, server: u32) -> Option<UdpOut> {
        let idx = self.servers.iter().position(|s| s.addr == server)?;
        let transmit = now_ntp();
        let key = self.servers[idx]
            .key_id
            .and_then(|id| self.auth_keys.get(&id).map(|k| (id, k.clone())));
        let packet = match key {
            Some((id, k)) => build_authenticated_request(transmit, id, k.as_bytes()),
            None => build_request(transmit),
        };
        self.pending.insert(server, transmit);
        if let Some(s) = self.servers.get_mut(idx) {
            s.last_poll = Some(Instant::now());
        }
        self.requests_sent += 1;
        Some(UdpOut {
            dst: self.servers[idx].socket_addr(),
            payload: packet,
        })
    }

    /// Handle one response datagram. Verifies the MD5 digest when
    /// the server is authenticated (rejecting bad auth), checks
    /// the originate timestamp against the outstanding request,
    /// and computes offset/delay. Returns the verified sample, or
    /// `None` when the response is rejected (counted).
    pub fn on_response(&mut self, data: &[u8], _now: Instant) -> Option<NtpSample> {
        let (packet, key_id, digest) = split_auth(data)?;
        let resp = parse_packet(&packet)?;
        if resp.mode != 4 {
            self.responses_rejected += 1;
            return None; // not a server reply
        }
        // Authenticated server: the digest must verify against a
        // trusted key, and the key must be one we trust.
        if let Some(kid) = key_id {
            let ok = match self.auth_keys.get(&kid) {
                Some(k) if self.trusted_keys.contains(&kid) => {
                    let expect = md5(&[k.as_bytes(), &packet].concat());
                    digest.map(|d| d == expect).unwrap_or(false)
                }
                _ => false,
            };
            if !ok {
                self.responses_rejected += 1;
                return None;
            }
        } else if self.authenticate {
            // `ntp authenticate` is on but this reply is unauthenticated.
            self.responses_rejected += 1;
            return None;
        }
        // The originate timestamp must match our request.
        let origin = resp.originate;
        let server = self
            .pending
            .iter()
            .find(|(_, t)| **t == origin)
            .map(|(a, _)| *a)?;
        let dest = now_ntp();
        let sample = compute_sample(server, origin, resp.receive, resp.transmit, dest, resp.stratum);
        self.pending.remove(&server);
        self.responses_accepted += 1;
        if let Some(s) = self.servers.iter_mut().find(|s| s.addr == server) {
            s.last_sample = Some(sample);
        }
        self.samples.insert(0, sample);
        self.samples.truncate(8);
        Some(sample)
    }

    /// Periodic tick: poll servers whose poll interval elapsed.
    /// Returns the request datagrams.
    pub fn tick(&mut self, now: Instant) -> Vec<UdpOut> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        let due: Vec<u32> = self
            .servers
            .iter()
            .filter(|s| match s.last_poll {
                None => true,
                Some(t) => now.duration_since(t) >= Duration::from_secs(self.poll_secs),
            })
            .map(|s| s.addr)
            .collect();
        for addr in due {
            if let Some(d) = self.poll(addr) {
                out.push(d);
            }
        }
        out
    }

    /// `show ntp status` / `show ntp associations` lines, from
    /// real state only (no sample = "unsynchronised", never a
    /// faked offset).
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        match self.samples.first() {
            Some(s) => lines.push(format!(
                "Clock is synchronized, stratum {}, offset {} ms, delay {} ms",
                s.stratum, s.offset_ms, s.delay_ms
            )),
            None => lines.push("Clock is unsynchronized".to_string()),
        }
        for s in &self.servers {
            lines.push(format!(
                "Server {} prefer={} key={} last offset={} ms",
                crate::format_ip(s.addr),
                s.prefer,
                match s.key_id {
                    Some(k) => k.to_string(),
                    None => "-".to_string(),
                },
                match s.last_sample {
                    Some(smp) => format!("{} ms", smp.offset_ms),
                    None => "no sample".to_string(),
                }
            ));
        }
        lines.push("PTP: not implemented (needs hardware timestamping)".to_string());
        lines
    }

    /// `show running-config` lines for the NTP configuration.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for id in self.auth_keys.keys() {
            lines.push(format!("ntp authentication-key {id} md5 <key>"));
        }
        if self.authenticate {
            lines.push("ntp authenticate".to_string());
        }
        for id in &self.trusted_keys {
            lines.push(format!("ntp trusted-key {id}"));
        }
        for s in &self.servers {
            let mut line = format!("ntp server {}", crate::format_ip(s.addr));
            if s.prefer {
                line.push_str(" prefer");
            }
            if let Some(k) = s.key_id {
                line.push_str(&format!(" key {k}"));
            }
            lines.push(line);
        }
        if let Some(iface) = &self.source_interface {
            lines.push(format!("ntp source-interface {iface}"));
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// NTP wire encoding (RFC 5905 §7.3)
// ---------------------------------------------------------------------------

/// A parsed NTP packet (the 48-byte base header only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtpPacket {
    /// Leap indicator (0-3).
    pub leap: u8,
    /// NTP version (4).
    pub version: u8,
    /// Mode (3 = client, 4 = server).
    pub mode: u8,
    /// Stratum.
    pub stratum: u8,
    /// Poll interval (log2 seconds).
    pub poll: i8,
    /// Precision (log2 seconds).
    pub precision: i8,
    /// Reference identifier.
    pub ref_id: u32,
    /// Reference timestamp.
    pub reference: u64,
    /// Originate timestamp (T1, copied from the request).
    pub originate: u64,
    /// Receive timestamp (T2).
    pub receive: u64,
    /// Transmit timestamp (T3).
    pub transmit: u64,
}

/// Build a client request (mode 3, version 4) with the given
/// transmit timestamp (RFC 5905 §7.3).
pub fn build_request(transmit: u64) -> Vec<u8> {
    let mut out = vec![0u8; NTP_PACKET_LEN];
    out[0] = 0x23; // LI 0, VN 4, Mode 3 (client)
    out[2] = 6; // poll = 6 (64 s)
    out[3] = 0xec; // precision -20 (2^-20 s)
    out[40..48].copy_from_slice(&transmit.to_be_bytes());
    out
}

/// Build a client request with MD5 authentication appended
/// (RFC 5905 §7.3): key ID (4 bytes) + MD5(key || packet).
pub fn build_authenticated_request(transmit: u64, key_id: u32, key: &[u8]) -> Vec<u8> {
    let base = build_request(transmit);
    let digest = md5(&[key, &base].concat());
    let mut out = base;
    out.extend_from_slice(&key_id.to_be_bytes());
    out.extend_from_slice(&digest);
    out
}

/// A split NTP datagram: (base packet, key ID, digest). The digest
/// is `None` for an unauthenticated packet.
pub type SplitAuth = (Vec<u8>, Option<u32>, Option<[u8; 16]>);

/// Split a datagram into a [`SplitAuth`].
pub fn split_auth(data: &[u8]) -> Option<SplitAuth> {
    if data.len() < NTP_PACKET_LEN {
        return None;
    }
    if data.len() == NTP_PACKET_LEN {
        return Some((data.to_vec(), None, None));
    }
    if data.len() == NTP_PACKET_LEN + NTP_AUTH_LEN {
        let key_id = u32::from_be_bytes([
            data[48],
            data[49],
            data[50],
            data[51],
        ]);
        let mut digest = [0u8; 16];
        digest.copy_from_slice(&data[52..68]);
        return Some((data[..48].to_vec(), Some(key_id), Some(digest)));
    }
    None
}

/// Parse the 48-byte NTP base header. Returns `None` on short
/// input or a wrong version.
pub fn parse_packet(data: &[u8]) -> Option<NtpPacket> {
    if data.len() < NTP_PACKET_LEN {
        return None;
    }
    let version = (data[0] >> 3) & 0x07;
    if version != 4 {
        return None;
    }
    let u32_at = |o: usize| u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let u64_at = |o: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&data[o..o + 8]);
        u64::from_be_bytes(b)
    };
    Some(NtpPacket {
        leap: data[0] >> 6,
        version,
        mode: data[0] & 0x07,
        stratum: data[1],
        poll: data[2] as i8,
        precision: data[3] as i8,
        ref_id: u32_at(12),
        reference: u64_at(16),
        originate: u64_at(24),
        receive: u64_at(32),
        transmit: u64_at(40),
    })
}

/// Compute offset/delay from the four timestamps (RFC 5905 §4):
/// T1 = originate (client send), T2 = receive (server receive),
/// T3 = transmit (server send), T4 = destination (client receive).
/// θ = ((T2−T1) + (T3−T4)) / 2, δ = (T4−T1) − (T3−T2).
pub fn compute_sample(
    server: u32,
    t1: u64,
    t2: u64,
    t3: u64,
    t4: u64,
    stratum: u8,
) -> NtpSample {
    let offset = (ntp_diff_ms(t2, t1) + ntp_diff_ms(t3, t4)) / 2;
    let delay = ntp_diff_ms(t4, t1) - ntp_diff_ms(t3, t2);
    NtpSample {
        server,
        offset_ms: offset,
        delay_ms: delay,
        stratum,
        transmit_ntp: t1,
    }
}

/// Build a server reply for `req` (mode 4) with the given receive
/// and transmit timestamps — used by tests to synthesise a real
/// server response to a real request.
pub fn build_server_reply(req: &NtpPacket, receive: u64, transmit: u64, stratum: u8) -> Vec<u8> {
    let mut out = vec![0u8; NTP_PACKET_LEN];
    out[0] = 0x24; // LI 0, VN 4, Mode 4 (server)
    out[1] = stratum;
    out[2] = 6;
    out[3] = 0xec;
    out[24..32].copy_from_slice(&req.transmit.to_be_bytes()); // originate = T1
    out[32..40].copy_from_slice(&receive.to_be_bytes());
    out[40..48].copy_from_slice(&transmit.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ntp(secs: u64) -> u64 {
        unix_to_ntp(secs, 0)
    }

    #[test]
    fn ntp_offset_delay_on_fixed_timestamps() {
        // Fixed timestamps (RFC 5905 §4, Fig. 4 arithmetic), all
        // binary-exact eighths of a second so no fixed-point
        // truncation enters the result:
        // T1 = 1000.000, T2 = 1000.375, T3 = 1000.500, T4 = 1000.625.
        // θ = ((T2−T1) + (T3−T4)) / 2 = (375 − 125) / 2 = 125 ms.
        // δ = (T4−T1) − (T3−T2) = 625 − 125 = 500 ms.
        let t1 = ntp(1000);
        let t2 = t1 + (3u64 << 29); // +3/8 s
        let t3 = t1 + (1u64 << 31); // +1/2 s
        let t4 = t1 + (5u64 << 29); // +5/8 s
        let s = compute_sample(0x0a00_0001, t1, t2, t3, t4, 2);
        assert_eq!(s.offset_ms, 125);
        assert_eq!(s.delay_ms, 500);
        // Zero-delay, zero-offset case: T1=T2, T3=T4.
        let s2 = compute_sample(0x0a00_0001, t1, t1, t3, t3, 1);
        assert_eq!(s2.offset_ms, 0);
        assert_eq!(s2.delay_ms, 0);
    }

    #[test]
    fn ntp_request_response_roundtrip() {
        // A real request, parsed back, answered by a real server
        // reply, verified end-to-end through the state machine.
        let transmit = ntp(1_700_000_000);
        let req_bytes = build_request(transmit);
        assert_eq!(req_bytes.len(), NTP_PACKET_LEN);
        let req = parse_packet(&req_bytes).unwrap();
        assert_eq!(req.mode, 3);
        assert_eq!(req.version, 4);
        assert_eq!(req.transmit, transmit);
        // Server receives 100 ms later, transmits 50 ms after that.
        let t2 = transmit + (100u64 << 32) / 1000;
        let t3 = transmit + (150u64 << 32) / 1000;
        let reply = build_server_reply(&req, t2, t3, 2);
        let resp = parse_packet(&reply).unwrap();
        assert_eq!(resp.mode, 4);
        assert_eq!(resp.originate, transmit);
        // The state machine accepts it only if the originate
        // timestamp matches an outstanding request.
        let mut st = NtpState::new();
        st.add_server(NtpServer::new(0x0a00_0001));
        // Forge the pending entry with the fixed transmit time
        // (poll() would use the wall clock; the arithmetic is the
        // same and is exercised through on_response).
        st.pending.insert(0x0a00_0001, transmit);
        let sample = st.on_response(&reply, Instant::now()).expect("sample");
        assert_eq!(sample.server, 0x0a00_0001);
        assert_eq!(sample.stratum, 2);
        // Delay is (T4-T1)-(T3-T2); T4 is the wall clock now, so
        // only check the delay is positive and the offset is a
        // finite number (the wall clock is far from 2023).
        assert!(sample.delay_ms > 0);
        assert_eq!(st.responses_accepted, 1);
        // A reply with a wrong originate timestamp is rejected.
        let mut st2 = NtpState::new();
        st2.add_server(NtpServer::new(0x0a00_0001));
        st2.pending.insert(0x0a00_0001, ntp(999));
        assert!(st2.on_response(&reply, Instant::now()).is_none());
        assert_eq!(st2.responses_rejected, 0); // no match -> silent drop
    }

    #[test]
    fn ntp_md5_auth_verifies_and_rejects() {
        // RFC 5905 §7.3: digest = MD5(key || packet), key ID + digest
        // appended. Verified with the md5.rs implementation.
        let transmit = ntp(1_700_000_000);
        let key = b"ntp-secret-key";
        let req = build_authenticated_request(transmit, 1, key);
        assert_eq!(req.len(), NTP_PACKET_LEN + NTP_AUTH_LEN);
        let (base, kid, digest) = split_auth(&req).unwrap();
        assert_eq!(kid, Some(1));
        assert_eq!(digest.unwrap(), md5(&[key.as_slice(), &base].concat()));
        // The state machine accepts a correctly signed reply and
        // rejects a tampered one.
        let parsed = parse_packet(&base).unwrap();
        let t2 = transmit + (100u64 << 32) / 1000;
        let t3 = transmit + (150u64 << 32) / 1000;
        let reply_base = build_server_reply(&parsed, t2, t3, 2);
        let reply_digest = md5(&[key.as_slice(), &reply_base].concat());
        let mut reply = reply_base.clone();
        reply.extend_from_slice(&1u32.to_be_bytes());
        reply.extend_from_slice(&reply_digest);
        let mut st = NtpState::new();
        st.authenticate = true;
        st.add_auth_key(1, "ntp-secret-key");
        st.trust_key(1);
        let mut srv = NtpServer::new(0x0a00_0001);
        srv.key_id = Some(1);
        st.add_server(srv);
        st.pending.insert(0x0a00_0001, transmit);
        assert!(st.on_response(&reply, Instant::now()).is_some());
        // Tampered digest: rejected.
        let mut bad = reply.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        st.pending.insert(0x0a00_0001, transmit);
        assert!(st.on_response(&bad, Instant::now()).is_none());
        assert_eq!(st.responses_rejected, 1);
        // Untrusted key: rejected even with a valid digest.
        let mut st2 = NtpState::new();
        st2.authenticate = true;
        st2.add_auth_key(1, "ntp-secret-key");
        // key 1 NOT trusted
        st2.add_server(NtpServer::new(0x0a00_0001));
        st2.pending.insert(0x0a00_0001, transmit);
        assert!(st2.on_response(&reply, Instant::now()).is_none());
        // Unauthenticated reply while `ntp authenticate` is on: rejected.
        let mut st3 = NtpState::new();
        st3.authenticate = true;
        st3.add_server(NtpServer::new(0x0a00_0001));
        st3.pending.insert(0x0a00_0001, transmit);
        assert!(st3.on_response(&reply_base, Instant::now()).is_none());
    }

    #[test]
    fn ntp_poll_selects_preferred_server() {
        let mut st = NtpState::new();
        let mut a = NtpServer::new(0x0a00_0001);
        let mut b = NtpServer::new(0x0a00_0002);
        b.prefer = true;
        st.add_server(a.clone());
        st.add_server(b.clone());
        assert_eq!(st.select_server(), Some(0x0a00_0002));
        a.prefer = true;
        let _ = a;
        let _ = b;
        // poll() builds a real request addressed to UDP/123.
        let out = st.poll(0x0a00_0002).expect("poll datagram");
        assert_eq!(out.dst.port(), NTP_PORT);
        assert_eq!(out.payload.len(), NTP_PACKET_LEN);
        assert_eq!(st.requests_sent, 1);
        // save_lines never leaks the key text.
        let save = st.save_lines();
        assert!(save.iter().all(|l| !l.contains("ntp-secret")));
    }

    #[test]
    fn ntp_parse_rejects_bad_input() {
        assert!(parse_packet(&[]).is_none());
        assert!(parse_packet(&[0u8; 47]).is_none());
        let mut bad_version = build_request(ntp(1000));
        bad_version[0] = 0x1b; // VN 3
        assert!(parse_packet(&bad_version).is_none());
        assert!(split_auth(&[0u8; 49]).is_none());
    }
}
