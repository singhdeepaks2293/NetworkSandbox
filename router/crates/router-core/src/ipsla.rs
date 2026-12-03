//! IP SLA — Cisco IP Service Level Agreement probes.
//!
//! References:
//! - Cisco IOS IP SLA: `ip sla <id>` operations `icmp-echo`,
//!   `tcp-connect`, `udp-jitter`, `dns`, `http`; `frequency`,
//!   `timeout`, `threshold`; `ip sla schedule <id> life {forever |
//!   <seconds>} start-time now`. Statistics: RTT min/avg/max,
//!   successes/failures, jitter (udp-jitter).
//!
//! HOW THE PROBES ARE REAL (and where the coordinator fits in):
//! this module is a pure state machine with no sockets and no
//! threads. `tick` emits probe *intents* ([`SlaIntent`]); the
//! coordinator executes them — ICMP echo via the same raw-socket
//! path as `ping`, TCP connect via a non-blocking
//! `std::net::TcpStream::connect` attempt, UDP/DNS/HTTP via a UDP
//! socket or a TCP stream — and reports the outcome back through
//! [`IpSlaState::on_reply`] / [`IpSlaState::on_udp_reply`]. RTTs
//! are therefore measured by the coordinator from real packets,
//! never invented here. In tests the coordinator is scripted:
//! the test drives `tick`, takes the intent, and calls `on_reply`
//! with a scripted RTT, which is exactly the boundary the real
//! coordinator implements.
//!
//! NOT IMPLEMENTED: TWAMP (needs a TWAMP sender/reflector control
//! protocol — RFC 5357 — which this codebase does not implement;
//! `udp-jitter` here uses a plain echo payload, and its jitter
//! statistic is the mean absolute difference of successive RTT
//! samples, labelled as such rather than true interarrival jitter).
//!
//! FLAVOUR GATE: IP SLA is Cisco-proprietary and NOT-FOUND on
//! Arista EOS. [`IpSlaState::flavours`] returns IOS-XE only; the
//! registry and CLI must enforce the gate at integration.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::flavour::Flavour;

/// Flavours IP SLA exists on: IOS-XE only (NOT-FOUND on EOS).
pub const IPSLA_FLAVOURS: &[Flavour] = &[Flavour::Iosxe];

/// Default IP SLA frequency, seconds (Cisco default 60).
pub const IPSLA_DEFAULT_FREQUENCY_SECS: u64 = 60;
/// Default IP SLA timeout, milliseconds (Cisco default 5000).
pub const IPSLA_DEFAULT_TIMEOUT_MS: u64 = 5000;
/// Default IP SLA threshold, milliseconds (Cisco default 0, i.e.
/// no threshold; a configured threshold counts violations).
pub const IPSLA_DEFAULT_THRESHOLD_MS: u64 = 0;

/// Kind of IP SLA operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlaKind {
    /// ICMP echo to `target_ip`.
    IcmpEcho,
    /// TCP connect to `target_ip:target_port`.
    TcpConnect,
    /// UDP jitter probe to `target_ip:target_port` (plain echo
    /// payload; see module docs — TWAMP is NOT IMPLEMENTED).
    UdpJitter,
    /// DNS query for `target_host` at `target_ip:53`.
    Dns,
    /// HTTP GET of `path` from `target_host` at
    /// `target_ip:target_port`.
    Http,
}

impl SlaKind {
    /// Human-readable operation name for `show` output.
    pub fn name(self) -> &'static str {
        match self {
            SlaKind::IcmpEcho => "icmp-echo",
            SlaKind::TcpConnect => "tcp-connect",
            SlaKind::UdpJitter => "udp-jitter",
            SlaKind::Dns => "dns",
            SlaKind::Http => "http",
        }
    }
}

/// Operation lifetime (`ip sla schedule … life …`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlaLife {
    /// Run forever until disabled.
    Forever,
    /// Run for this many seconds after start, then expire.
    Seconds(u64),
}

/// One probe the coordinator should execute now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlaIntent {
    /// Send an ICMP echo request (raw socket, like `ping`).
    Icmp {
        /// Operation id.
        op_id: u32,
        /// Probe sequence number.
        seq: u32,
        /// Destination IPv4 (host-order `u32`).
        dst: u32,
        /// ICMP payload size in bytes.
        size: usize,
    },
    /// Attempt a TCP connect (non-blocking, coordinator-owned).
    TcpConnect {
        /// Operation id.
        op_id: u32,
        /// Probe sequence number.
        seq: u32,
        /// Destination socket address.
        dst: SocketAddr,
    },
    /// Send a UDP datagram (DNS query, HTTP is TCP — see below,
    /// or a UDP-jitter echo payload).
    Udp {
        /// Operation id.
        op_id: u32,
        /// Probe sequence number.
        seq: u32,
        /// Destination socket address.
        dst: SocketAddr,
        /// Complete UDP payload bytes.
        payload: Vec<u8>,
    },
    /// Open a TCP connection and send an HTTP GET (coordinator
    /// owns the stream; the reply bytes come back via
    /// `on_udp_reply` as well — see [`IpSlaState::on_udp_reply`]).
    Http {
        /// Operation id.
        op_id: u32,
        /// Probe sequence number.
        seq: u32,
        /// Destination socket address.
        dst: SocketAddr,
        /// Complete HTTP GET request bytes.
        payload: Vec<u8>,
    },
}

/// A probe in flight (sent, reply not yet seen or timed out).
/// Public so the `in_flight` field of the public
/// [`IpSlaOperation`] can name it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlight {
    seq: u32,
    sent_at: Instant,
    kind: SlaKind,
}

/// RTT / success statistics for one operation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlaStats {
    /// Probes that got a reply within the timeout.
    pub successes: u64,
    /// Probes that timed out or errored.
    pub failures: u64,
    /// Successful replies whose RTT exceeded the threshold.
    pub threshold_exceeded: u64,
    /// Minimum RTT seen, ms.
    pub rtt_min_ms: Option<u64>,
    /// Maximum RTT seen, ms.
    pub rtt_max_ms: Option<u64>,
    /// Sum of RTTs, ms (for the average).
    pub rtt_sum_ms: u64,
    /// Number of RTT samples.
    pub rtt_samples: u64,
    /// Last RTT seen, ms.
    pub last_rtt_ms: Option<u64>,
    /// Sum of |RTT[n] − RTT[n−1]|, ms (udp-jitter jitter).
    pub jitter_sum_ms: u64,
    /// Number of jitter samples.
    pub jitter_samples: u64,
}

impl SlaStats {
    /// Average RTT in ms, or `None` when no sample exists.
    pub fn rtt_avg_ms(&self) -> Option<u64> {
        self.rtt_sum_ms.checked_div(self.rtt_samples)
    }

    /// Mean absolute RTT difference in ms (udp-jitter jitter), or
    /// `None` when fewer than two samples exist.
    pub fn jitter_ms(&self) -> Option<u64> {
        self.jitter_sum_ms.checked_div(self.jitter_samples)
    }

    /// Record a successful reply with the given RTT.
    fn record_success(&mut self, rtt_ms: u64, threshold_ms: u64) {
        self.successes += 1;
        if threshold_ms != 0 && rtt_ms > threshold_ms {
            self.threshold_exceeded += 1;
        }
        self.rtt_min_ms = Some(match self.rtt_min_ms {
            Some(m) => m.min(rtt_ms),
            None => rtt_ms,
        });
        self.rtt_max_ms = Some(match self.rtt_max_ms {
            Some(m) => m.max(rtt_ms),
            None => rtt_ms,
        });
        self.rtt_sum_ms += rtt_ms;
        self.rtt_samples += 1;
        if let Some(prev) = self.last_rtt_ms {
            self.jitter_sum_ms += rtt_ms.abs_diff(prev);
            self.jitter_samples += 1;
        }
        self.last_rtt_ms = Some(rtt_ms);
    }

    /// Record a failed probe (timeout or error).
    fn record_failure(&mut self) {
        self.failures += 1;
    }
}

/// One IP SLA operation.
#[derive(Clone, Debug)]
pub struct IpSlaOperation {
    /// Operation number.
    pub id: u32,
    /// Operation kind.
    pub kind: SlaKind,
    /// Target IPv4 address (host-order `u32`).
    pub target_ip: u32,
    /// Target port (TCP connect / UDP jitter / HTTP; 0 for ICMP).
    pub target_port: u16,
    /// Target host name (DNS query name / HTTP Host header).
    pub target_host: String,
    /// HTTP path (HTTP operations only).
    pub path: String,
    /// Probe interval, seconds (default 60).
    pub frequency_secs: u64,
    /// Probe timeout, milliseconds (default 5000).
    pub timeout_ms: u64,
    /// RTT threshold, milliseconds (0 = none).
    pub threshold_ms: u64,
    /// Operation lifetime.
    pub life: SlaLife,
    /// ICMP payload size, bytes.
    pub icmp_size: usize,
    /// True once `start` has been called (scheduled).
    pub scheduled: bool,
    /// Time the schedule started (`start-time now`).
    pub started_at: Option<Instant>,
    /// Next probe time.
    pub next_run: Option<Instant>,
    /// Probe currently in flight, if any.
    pub in_flight: Option<InFlight>,
    /// Next sequence number.
    pub next_seq: u32,
    /// Statistics.
    pub stats: SlaStats,
    /// True once the lifetime has expired.
    pub expired: bool,
}

impl IpSlaOperation {
    /// Create an operation with Cisco defaults (frequency 60 s,
    /// timeout 5000 ms, no threshold, life forever).
    pub fn new(id: u32, kind: SlaKind, target_ip: u32) -> Self {
        IpSlaOperation {
            id,
            kind,
            target_ip,
            target_port: match kind {
                SlaKind::TcpConnect => 80,
                SlaKind::UdpJitter => 16384,
                SlaKind::Dns => 53,
                SlaKind::Http => 80,
                SlaKind::IcmpEcho => 0,
            },
            target_host: String::new(),
            path: "/".to_string(),
            frequency_secs: IPSLA_DEFAULT_FREQUENCY_SECS,
            timeout_ms: IPSLA_DEFAULT_TIMEOUT_MS,
            threshold_ms: IPSLA_DEFAULT_THRESHOLD_MS,
            life: SlaLife::Forever,
            icmp_size: 56,
            scheduled: false,
            started_at: None,
            next_run: None,
            in_flight: None,
            next_seq: 1,
            stats: SlaStats::default(),
            expired: false,
        }
    }

    /// Target socket address for TCP/UDP operations.
    pub fn target_socket(&self) -> SocketAddr {
        use std::net::{IpAddr, Ipv4Addr};
        SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(self.target_ip)),
            self.target_port,
        )
    }

    /// True when the operation is scheduled, not expired, and due
    /// for a probe at `now`.
    fn due(&self, now: Instant) -> bool {
        if !self.scheduled || self.expired || self.in_flight.is_some() {
            return false;
        }
        if let SlaLife::Seconds(life) = self.life {
            if let Some(start) = self.started_at {
                if now.saturating_duration_since(start) >= Duration::from_secs(life) {
                    return false;
                }
            }
        }
        match self.next_run {
            Some(t) => now >= t,
            None => false,
        }
    }
}

/// IP SLA state for one router: all operations.
#[derive(Debug, Default)]
pub struct IpSlaState {
    pub operations: Vec<IpSlaOperation>,
}

impl IpSlaState {
    /// Create empty IP SLA state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours IP SLA exists on: IOS-XE only (NOT-FOUND on EOS).
    pub fn flavours() -> &'static [Flavour] {
        IPSLA_FLAVOURS
    }

    /// Add an operation (replaces any operation with the same id).
    pub fn add_operation(&mut self, op: IpSlaOperation) {
        self.operations.retain(|o| o.id != op.id);
        self.operations.push(op);
    }

    /// Remove an operation. Returns true if one was removed.
    pub fn remove_operation(&mut self, id: u32) -> bool {
        let before = self.operations.len();
        self.operations.retain(|o| o.id != id);
        before != self.operations.len()
    }

    /// Find an operation (mutable).
    pub fn operation_mut(&mut self, id: u32) -> Option<&mut IpSlaOperation> {
        self.operations.iter_mut().find(|o| o.id == id)
    }

    /// Find an operation (shared).
    pub fn operation(&self, id: u32) -> Option<&IpSlaOperation> {
        self.operations.iter().find(|o| o.id == id)
    }

    /// Schedule an operation: `start-time now`, first probe
    /// immediately, lifetime counted from `now`.
    pub fn start(&mut self, id: u32, now: Instant) {
        if let Some(op) = self.operation_mut(id) {
            op.scheduled = true;
            op.started_at = Some(now);
            op.next_run = Some(now);
            op.expired = false;
        }
    }

    /// Stop (unschedule) an operation. Statistics are kept.
    pub fn stop(&mut self, id: u32) {
        if let Some(op) = self.operation_mut(id) {
            op.scheduled = false;
            op.next_run = None;
            op.in_flight = None;
        }
    }

    /// Tick: expire lifetimes, fail timed-out in-flight probes, and
    /// emit due probe intents. The coordinator executes the returned
    /// intents and reports outcomes via [`IpSlaState::on_reply`] /
    /// [`IpSlaState::on_udp_reply`].
    pub fn tick(&mut self, now: Instant) -> Vec<SlaIntent> {
        let mut intents = Vec::new();
        for idx in 0..self.operations.len() {
            // Lifetime expiry.
            if let SlaLife::Seconds(life) = self.operations[idx].life {
                if let Some(start) = self.operations[idx].started_at {
                    if now.saturating_duration_since(start) >= Duration::from_secs(life)
                        && !self.operations[idx].expired
                    {
                        self.operations[idx].expired = true;
                        self.operations[idx].in_flight = None;
                    }
                }
            }
            // In-flight timeout.
            let timed_out = match &self.operations[idx].in_flight {
                Some(f) => {
                    now.saturating_duration_since(f.sent_at)
                        >= Duration::from_millis(self.operations[idx].timeout_ms)
                }
                None => false,
            };
            if timed_out {
                self.operations[idx].in_flight = None;
                self.operations[idx].stats.record_failure();
                // Schedule the next probe at the normal cadence.
                let freq = self.operations[idx].frequency_secs;
                self.operations[idx].next_run = Some(now + Duration::from_secs(freq.max(1)));
            }
            if !self.operations[idx].due(now) {
                continue;
            }
            let op = &mut self.operations[idx];
            let seq = op.next_seq;
            op.next_seq += 1;
            op.in_flight = Some(InFlight {
                seq,
                sent_at: now,
                kind: op.kind,
            });
            let freq = op.frequency_secs;
            op.next_run = Some(now + Duration::from_secs(freq.max(1)));
            let intent = match op.kind {
                SlaKind::IcmpEcho => SlaIntent::Icmp {
                    op_id: op.id,
                    seq,
                    dst: op.target_ip,
                    size: op.icmp_size,
                },
                SlaKind::TcpConnect => SlaIntent::TcpConnect {
                    op_id: op.id,
                    seq,
                    dst: op.target_socket(),
                },
                SlaKind::UdpJitter => SlaIntent::Udp {
                    op_id: op.id,
                    seq,
                    dst: op.target_socket(),
                    payload: build_jitter_probe(seq, now),
                },
                SlaKind::Dns => SlaIntent::Udp {
                    op_id: op.id,
                    seq,
                    dst: op.target_socket(),
                    payload: build_dns_query(&op.target_host, seq as u16),
                },
                SlaKind::Http => SlaIntent::Http {
                    op_id: op.id,
                    seq,
                    dst: op.target_socket(),
                    payload: build_http_get(&op.target_host, &op.path),
                },
            };
            intents.push(intent);
        }
        intents
    }

    /// The ICMP-echo probe intent for an operation, if it is due
    /// now (convenience for the coordinator's ping path — the same
    /// intent `tick` returns; this does not schedule anything).
    /// Returns `None` unless the operation is an ICMP-echo op with
    /// a probe in flight.
    pub fn probe_intent(&self, id: u32) -> Option<SlaIntent> {
        let op = self.operation(id)?;
        if op.kind != SlaKind::IcmpEcho {
            return None;
        }
        let f = op.in_flight.as_ref()?;
        Some(SlaIntent::Icmp {
            op_id: op.id,
            seq: f.seq,
            dst: op.target_ip,
            size: op.icmp_size,
        })
    }

    /// TCP-connect intents currently outstanding: the coordinator
    /// executes these (non-blocking connect) and reports the
    /// outcome via [`IpSlaState::on_reply`]. No threads are spawned
    /// by this module.
    pub fn pending_connects(&self) -> Vec<SlaIntent> {
        self.operations
            .iter()
            .filter(|op| op.kind == SlaKind::TcpConnect)
            .filter_map(|op| {
                let f = op.in_flight.as_ref()?;
                Some(SlaIntent::TcpConnect {
                    op_id: op.id,
                    seq: f.seq,
                    dst: op.target_socket(),
                })
            })
            .collect()
    }

    /// Record the outcome of an ICMP-echo or TCP-connect probe:
    /// `Ok(rtt_ms)` for a reply/connect within the timeout,
    /// `Err(())` for a connect error or ICMP failure. Only applies
    /// to the currently in-flight probe of the operation; stale
    /// results are ignored.
    pub fn on_reply(&mut self, op_id: u32, seq: u32, result: Result<u64, ()>) {
        let Some(op) = self.operation_mut(op_id) else {
            return;
        };
        match &op.in_flight {
            Some(f) if f.seq == seq => {}
            _ => return, // stale or no probe in flight
        }
        let threshold = op.threshold_ms;
        op.in_flight = None;
        match result {
            Ok(rtt_ms) => op.stats.record_success(rtt_ms, threshold),
            Err(()) => op.stats.record_failure(),
        }
    }

    /// Record the outcome of a UDP/DNS/HTTP probe from the real
    /// reply bytes and the RTT the coordinator measured. The reply
    /// is parsed for real (DNS: RCODE and answer records; HTTP:
    /// status line; UDP-jitter: echo sequence match). A reply that
    /// fails to parse counts as a failure.
    pub fn on_udp_reply(&mut self, op_id: u32, seq: u32, payload: &[u8], rtt_ms: u64) {
        let Some(op) = self.operation_mut(op_id) else {
            return;
        };
        let kind = match &op.in_flight {
            Some(f) if f.seq == seq => f.kind,
            _ => return, // stale or no probe in flight
        };
        let ok = match kind {
            SlaKind::Dns => parse_dns_reply(payload)
                .map(|r| r.rcode == 0 && !r.answers.is_empty())
                .unwrap_or(false),
            SlaKind::Http => parse_http_reply(payload)
                .map(|r| (200..300).contains(&r.status))
                .unwrap_or(false),
            SlaKind::UdpJitter => parse_jitter_reply(payload)
                .map(|(s, _)| s == seq)
                .unwrap_or(false),
            _ => false,
        };
        let threshold = op.threshold_ms;
        op.in_flight = None;
        if ok {
            op.stats.record_success(rtt_ms, threshold);
        } else {
            op.stats.record_failure();
        }
    }

    /// Reachability of an operation for object tracking (`true`
    /// when the last probe succeeded). The track module reads this
    /// through the coordinator as a plain bool.
    pub fn reachable(&self, id: u32) -> bool {
        self.operation(id)
            .map(|op| {
                op.stats.successes > 0
                    && op.stats.last_rtt_ms.is_some()
                    && op.stats.failures == 0
            })
            .unwrap_or(false)
    }

    /// `show ip sla statistics` lines, from real operation state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for op in &self.operations {
            let s = &op.stats;
            lines.push(format!(
                "IP SLA {} ({}): target {}, state {}, successes {}, failures {}, threshold exceeded {}",
                op.id,
                op.kind.name(),
                crate::format_ip(op.target_ip),
                if op.expired {
                    "expired"
                } else if op.scheduled {
                    "scheduled"
                } else {
                    "idle"
                },
                s.successes,
                s.failures,
                s.threshold_exceeded
            ));
            lines.push(format!(
                "  RTT min/avg/max: {}/{}/{} ms, jitter: {} ms",
                s.rtt_min_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                s.rtt_avg_ms()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                s.rtt_max_ms
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                s.jitter_ms()
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string())
            ));
        }
        if lines.is_empty() {
            lines.push("No IP SLA operations configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (IP SLA section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for op in &self.operations {
            lines.push(format!("! ip sla {}", op.id));
            match op.kind {
                SlaKind::IcmpEcho => lines.push(format!(
                    "!  icmp-echo {}",
                    crate::format_ip(op.target_ip)
                )),
                SlaKind::TcpConnect => lines.push(format!(
                    "!  tcp-connect {} {}",
                    crate::format_ip(op.target_ip),
                    op.target_port
                )),
                SlaKind::UdpJitter => lines.push(format!(
                    "!  udp-jitter {} {}",
                    crate::format_ip(op.target_ip),
                    op.target_port
                )),
                SlaKind::Dns => lines.push(format!(
                    "!  dns {} name-server {}",
                    op.target_host,
                    crate::format_ip(op.target_ip)
                )),
                SlaKind::Http => lines.push(format!(
                    "!  http get {}",
                    op.target_host
                )),
            }
            if op.frequency_secs != IPSLA_DEFAULT_FREQUENCY_SECS {
                lines.push(format!("!  frequency {}", op.frequency_secs));
            }
            if op.timeout_ms != IPSLA_DEFAULT_TIMEOUT_MS {
                lines.push(format!("!  timeout {}", op.timeout_ms));
            }
            if op.threshold_ms != IPSLA_DEFAULT_THRESHOLD_MS {
                lines.push(format!("!  threshold {}", op.threshold_ms));
            }
            match op.life {
                SlaLife::Forever => lines.push(format!("! ip sla schedule {} life forever start-time now", op.id)),
                SlaLife::Seconds(s) => lines.push(format!(
                    "! ip sla schedule {} life {} start-time now",
                    op.id, s
                )),
            }
        }
        lines
    }
}

/// Build a real DNS query (RFC 1035): header (id, flags 0x0100
/// recursion desired, QDCOUNT 1) + QNAME labels + QTYPE A (1) +
/// QCLASS IN (1). Returns the complete UDP payload bytes.
pub fn build_dns_query(hostname: &str, id: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(32);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
    p.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    p.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    p.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    p.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    for label in hostname.split('.') {
        if label.is_empty() {
            continue;
        }
        p.push(label.len().min(63) as u8);
        p.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    p.push(0); // root
    p.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    p.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    p
}

/// One parsed DNS reply (RFC 1035 §4.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsReply {
    /// Transaction id.
    pub id: u16,
    /// Response code (0 = NoError).
    pub rcode: u8,
    /// Answer A records (IPv4, host-order `u32`).
    pub answers: Vec<u32>,
}

/// Read a domain name at `off` in `buf`, following compression
/// pointers (0xC0xx). Returns (labels joined with '.', offset just
/// past the name in the original stream — after the pointer when a
/// pointer was followed).
fn dns_read_name(buf: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut next: Option<usize> = None;
    let mut jumps = 0;
    loop {
        if off >= buf.len() {
            return None;
        }
        let len = buf[off] as usize;
        if len == 0 {
            let end = next.unwrap_or(off + 1);
            return Some((labels.join("."), end));
        }
        if len & 0xc0 == 0xc0 {
            if off + 1 >= buf.len() {
                return None;
            }
            let ptr = ((len & 0x3f) << 8) | buf[off + 1] as usize;
            if next.is_none() {
                next = Some(off + 2);
            }
            jumps += 1;
            if jumps > 8 || ptr >= buf.len() {
                return None;
            }
            off = ptr;
            continue;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        if off + 1 + len > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[off + 1..off + 1 + len]).into_owned());
        off += 1 + len;
    }
}

/// Parse a real DNS reply (RFC 1035). Returns `None` on a short /
/// malformed message, a non-response, or a bad question section.
pub fn parse_dns_reply(buf: &[u8]) -> Option<DnsReply> {
    if buf.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        return None; // not a response
    }
    let rcode = (flags & 0x000f) as u8;
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut off = 12;
    for _ in 0..qd {
        let (_, next) = dns_read_name(buf, off)?;
        off = next;
        if off + 4 > buf.len() {
            return None;
        }
        off += 4; // QTYPE + QCLASS
    }
    let mut answers = Vec::new();
    for _ in 0..an {
        let (_, next) = dns_read_name(buf, off)?;
        off = next;
        if off + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        if off + rdlen > buf.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            answers.push(u32::from_be_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
            ]));
        }
        off += rdlen;
    }
    Some(DnsReply { id, rcode, answers })
}

/// Build a real HTTP/1.1 GET request (RFC 9112 §3).
pub fn build_http_get(host: &str, path: &str) -> Vec<u8> {
    let path = if path.is_empty() { "/" } else { path };
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Drones-IP-SLA/1.0\r\nConnection: close\r\n\r\n",
        path, host
    )
    .into_bytes()
}

/// One parsed HTTP reply status line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpReply {
    /// HTTP status code (e.g. 200).
    pub status: u16,
    /// Length of the body bytes after the header block (0 when the
    /// reply ends at the header block).
    pub body_len: usize,
}

/// Parse a real HTTP reply's status line (RFC 9112 §4). Returns
/// `None` when the bytes are not an HTTP reply.
pub fn parse_http_reply(buf: &[u8]) -> Option<HttpReply> {
    let text = std::str::from_utf8(buf).ok()?;
    let line_end = text.find("\r\n")?;
    let line = &text[..line_end];
    let mut parts = line.splitn(3, ' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    let status: u16 = parts.next()?.parse().ok()?;
    let header_end = text.find("\r\n\r\n")?;
    Some(HttpReply {
        status,
        body_len: buf.len().saturating_sub(header_end + 4),
    })
}

/// Build a UDP-jitter probe payload (this implementation's echo
/// format): magic `IPJT`, sequence (u32 BE), timestamp field
/// (u64 BE, zero — the echo correlation uses the sequence number
/// and the coordinator measures the RTT). Layout:
/// `[0..4] "IPJT", [4..8] seq, [8..16] ts`.
pub fn build_jitter_probe(seq: u32, _now: Instant) -> Vec<u8> {
    let mut p = Vec::with_capacity(16);
    p.extend_from_slice(b"IPJT");
    p.extend_from_slice(&seq.to_be_bytes());
    // Timestamp field: zero at build time. The echo correlation
    // uses the sequence number; the coordinator measures the RTT.
    p.extend_from_slice(&0u64.to_be_bytes());
    p
}

/// Parse a UDP-jitter echo reply (the payload this implementation
/// sends, echoed back). Returns `(seq, ts_ms)`.
pub fn parse_jitter_reply(buf: &[u8]) -> Option<(u32, u64)> {
    if buf.len() < 16 || &buf[0..4] != b"IPJT" {
        return None;
    }
    let seq = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ts = u64::from_be_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    Some((seq, ts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    #[test]
    fn flavours_gate() {
        assert_eq!(IpSlaState::flavours(), &[Flavour::Iosxe]);
    }

    #[test]
    fn icmp_echo_statistics_over_scripted_replies() {
        let t0 = Instant::now();
        let mut st = IpSlaState::new();
        st.add_operation(IpSlaOperation::new(1, SlaKind::IcmpEcho, ip("10.0.0.1")));
        st.start(1, t0);
        // Probe 1: tick emits the intent; the scripted coordinator
        // reports a 12 ms reply.
        let intents = st.tick(t0);
        assert_eq!(intents.len(), 1);
        let seq = match &intents[0] {
            SlaIntent::Icmp { op_id, seq, dst, .. } => {
                assert_eq!(*op_id, 1);
                assert_eq!(*dst, ip("10.0.0.1"));
                *seq
            }
            other => panic!("expected ICMP intent, got {:?}", other),
        };
        assert!(st.probe_intent(1).is_some());
        st.on_reply(1, seq, Ok(12));
        // Probe 2 (60 s later): 30 ms. Probe 3: 18 ms.
        let t1 = t0 + Duration::from_secs(60);
        let intents = st.tick(t1);
        assert_eq!(intents.len(), 1);
        let seq2 = match &intents[0] {
            SlaIntent::Icmp { seq, .. } => *seq,
            _ => panic!("expected ICMP intent"),
        };
        st.on_reply(1, seq2, Ok(30));
        let t2 = t1 + Duration::from_secs(60);
        let intents = st.tick(t2);
        let seq3 = match &intents[0] {
            SlaIntent::Icmp { seq, .. } => *seq,
            _ => panic!("expected ICMP intent"),
        };
        st.on_reply(1, seq3, Ok(18));
        let op = st.operation(1).unwrap();
        assert_eq!(op.stats.successes, 3);
        assert_eq!(op.stats.failures, 0);
        assert_eq!(op.stats.rtt_min_ms, Some(12));
        assert_eq!(op.stats.rtt_max_ms, Some(30));
        assert_eq!(op.stats.rtt_avg_ms(), Some(20));
        // Jitter samples: |30-12|=18, |18-30|=12 -> mean 15.
        assert_eq!(op.stats.jitter_ms(), Some(15));
        // Stale sequence ignored.
        st.on_reply(1, 999, Ok(5));
        assert_eq!(st.operation(1).unwrap().stats.successes, 3);
    }

    #[test]
    fn icmp_timeout_counts_as_failure_and_reschedules() {
        let t0 = Instant::now();
        let mut st = IpSlaState::new();
        let mut op = IpSlaOperation::new(2, SlaKind::IcmpEcho, ip("10.0.0.1"));
        op.timeout_ms = 1000;
        op.frequency_secs = 5;
        st.add_operation(op);
        st.start(2, t0);
        let intents = st.tick(t0);
        assert_eq!(intents.len(), 1);
        // No reply: after the 1 s timeout the probe fails and the
        // next probe is scheduled 5 s later.
        assert!(st.tick(t0 + Duration::from_millis(999)).is_empty());
        assert!(st.tick(t0 + Duration::from_millis(1000)).is_empty());
        assert_eq!(st.operation(2).unwrap().stats.failures, 1);
        // Timeout fired at t0+1 s; the next probe is one frequency
        // (5 s) later, at t0+6 s.
        assert!(st.tick(t0 + Duration::from_secs(5)).is_empty());
        assert!(!st.tick(t0 + Duration::from_secs(6)).is_empty());
    }

    #[test]
    fn tcp_connect_intent_and_result() {
        let t0 = Instant::now();
        let mut st = IpSlaState::new();
        let mut op = IpSlaOperation::new(3, SlaKind::TcpConnect, ip("10.0.0.1"));
        op.target_port = 80;
        op.threshold_ms = 100;
        st.add_operation(op);
        st.start(3, t0);
        let intents = st.tick(t0);
        assert_eq!(intents.len(), 1);
        let pending = st.pending_connects();
        assert_eq!(pending.len(), 1);
        assert!(matches!(pending[0], SlaIntent::TcpConnect { .. }));
        let seq = match &intents[0] {
            SlaIntent::TcpConnect { seq, dst, .. } => {
                assert_eq!(dst.port(), 80);
                *seq
            }
            _ => panic!("expected TCP intent"),
        };
        // 250 ms connect: success, but over the 100 ms threshold.
        st.on_reply(3, seq, Ok(250));
        let op = st.operation(3).unwrap();
        assert_eq!(op.stats.successes, 1);
        assert_eq!(op.stats.threshold_exceeded, 1);
        assert!(st.pending_connects().is_empty());
        // A refused connect counts as a failure.
        let t1 = t0 + Duration::from_secs(60);
        let intents = st.tick(t1);
        let seq = match &intents[0] {
            SlaIntent::TcpConnect { seq, .. } => *seq,
            _ => panic!("expected TCP intent"),
        };
        st.on_reply(3, seq, Err(()));
        assert_eq!(st.operation(3).unwrap().stats.failures, 1);
    }

    #[test]
    fn dns_query_bytes_and_reply_parse_fixed_vector() {
        // Fixed query vector: id 0x1234, example.com, QTYPE A.
        let q = build_dns_query("example.com", 0x1234);
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        assert_eq!(&q[4..6], &[0x00, 0x01]);
        assert_eq!(q[12], 7);
        assert_eq!(&q[13..20], b"example");
        assert_eq!(q[20], 3);
        assert_eq!(&q[21..24], b"com");
        assert_eq!(q[24], 0);
        assert_eq!(&q[25..27], &[0x00, 0x01]);
        assert_eq!(&q[27..29], &[0x00, 0x01]);
        // Hand-built reply: id 0x1234, flags 0x8180 (response,
        // NoError), QDCOUNT 1, ANCOUNT 1, question example.com A,
        // answer name pointer 0xC00C, type A, TTL 300, 93.184.216.34.
        let mut reply: Vec<u8> = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        reply.extend_from_slice(&q[12..]);
        reply.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x04,
            93, 184, 216, 34,
        ]);
        let parsed = parse_dns_reply(&reply).unwrap();
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.rcode, 0);
        assert_eq!(parsed.answers, vec![ip("93.184.216.34")]);
        assert!(parse_dns_reply(&[0u8; 5]).is_none());
        assert!(parse_dns_reply(&q).is_none(), "a query is not a response");
        // Operation-level: a good reply counts as success.
        let t0 = Instant::now();
        let mut st = IpSlaState::new();
        let mut op = IpSlaOperation::new(4, SlaKind::Dns, ip("8.8.8.8"));
        op.target_host = "example.com".to_string();
        st.add_operation(op);
        st.start(4, t0);
        let intents = st.tick(t0);
        let seq = match &intents[0] {
            SlaIntent::Udp { seq, dst, payload, .. } => {
                assert_eq!(dst.port(), 53);
                assert_eq!(payload, &build_dns_query("example.com", *seq as u16));
                *seq
            }
            _ => panic!("expected UDP intent"),
        };
        st.on_udp_reply(4, seq, &reply, 42);
        let op = st.operation(4).unwrap();
        assert_eq!(op.stats.successes, 1);
        assert_eq!(op.stats.rtt_min_ms, Some(42));
        // A malformed reply counts as a failure.
        let t1 = t0 + Duration::from_secs(60);
        let intents = st.tick(t1);
        let seq = match &intents[0] {
            SlaIntent::Udp { seq, .. } => *seq,
            _ => panic!("expected UDP intent"),
        };
        st.on_udp_reply(4, seq, &[0xde, 0xad], 10);
        assert_eq!(st.operation(4).unwrap().stats.failures, 1);
    }

    #[test]
    fn http_get_bytes_and_reply_parse() {
        let get = build_http_get("example.com", "/index.html");
        let text = std::str::from_utf8(&get).unwrap();
        assert!(text.starts_with("GET /index.html HTTP/1.1\r\n"));
        assert!(text.contains("Host: example.com\r\n"));
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let parsed = parse_http_reply(reply).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body_len, 5);
        assert!(parse_http_reply(b"NOT HTTP AT ALL\r\n\r\n").is_none());
        assert!(parse_http_reply(b"HTTP/1.1 ABC\r\n\r\n").is_none());
        // Operation-level: a 200 counts, a 404 does not.
        let t0 = Instant::now();
        let mut st = IpSlaState::new();
        let mut op = IpSlaOperation::new(5, SlaKind::Http, ip("93.184.216.34"));
        op.target_host = "example.com".to_string();
        op.path = "/".to_string();
        st.add_operation(op);
        st.start(5, t0);
        let intents = st.tick(t0);
        let seq = match &intents[0] {
            SlaIntent::Http { seq, payload, .. } => {
                assert_eq!(payload, &build_http_get("example.com", "/"));
                *seq
            }
            _ => panic!("expected HTTP intent"),
        };
        st.on_udp_reply(5, seq, reply, 55);
        assert_eq!(st.operation(5).unwrap().stats.successes, 1);
        let t1 = t0 + Duration::from_secs(60);
        let intents = st.tick(t1);
        let seq = match &intents[0] {
            SlaIntent::Http { seq, .. } => *seq,
            _ => panic!("expected HTTP intent"),
        };
        st.on_udp_reply(5, seq, b"HTTP/1.1 404 Not Found\r\n\r\n", 60);
        assert_eq!(st.operation(5).unwrap().stats.failures, 1);
    }

    #[test]
    fn udp_jitter_echo_and_life_expiry() {
        let t0 = Instant::now();
        let mut st = IpSlaState::new();
        let mut op = IpSlaOperation::new(6, SlaKind::UdpJitter, ip("10.0.0.9"));
        op.life = SlaLife::Seconds(120);
        st.add_operation(op);
        st.start(6, t0);
        let intents = st.tick(t0);
        let (seq, payload) = match &intents[0] {
            SlaIntent::Udp { seq, payload, .. } => (*seq, payload.clone()),
            _ => panic!("expected UDP intent"),
        };
        assert_eq!(&payload[0..4], b"IPJT");
        let (s, _) = parse_jitter_reply(&payload).unwrap();
        assert_eq!(s, seq);
        // Echo the payload back: success with jitter tracking.
        st.on_udp_reply(6, seq, &payload, 8);
        let t1 = t0 + Duration::from_secs(60);
        let intents = st.tick(t1);
        let seq2 = match &intents[0] {
            SlaIntent::Udp { seq, payload, .. } => {
                let (s, _) = parse_jitter_reply(payload).unwrap();
                assert_eq!(s, *seq);
                *seq
            }
            _ => panic!("expected UDP intent"),
        };
        st.on_udp_reply(6, seq2, &build_jitter_probe(seq2, t1), 20);
        let op = st.operation(6).unwrap();
        assert_eq!(op.stats.successes, 2);
        assert_eq!(op.stats.jitter_ms(), Some(12)); // |20-8|
        // Life expired at 120 s: no more probes.
        assert!(st.tick(t0 + Duration::from_secs(120)).is_empty());
        assert!(st.operation(6).unwrap().expired);
        let show = st.show_lines().join("\n");
        assert!(show.contains("udp-jitter"));
        assert!(show.contains("expired"));
    }

    #[test]
    fn save_lines_render_config() {
        let mut st = IpSlaState::new();
        let mut op = IpSlaOperation::new(1, SlaKind::IcmpEcho, ip("10.0.0.1"));
        op.frequency_secs = 30;
        op.threshold_ms = 50;
        st.add_operation(op);
        let save = st.save_lines().join("\n");
        assert!(save.contains("ip sla 1"));
        assert!(save.contains("icmp-echo 10.0.0.1"));
        assert!(save.contains("frequency 30"));
        assert!(save.contains("threshold 50"));
        assert!(save.contains("life forever"));
    }
}
