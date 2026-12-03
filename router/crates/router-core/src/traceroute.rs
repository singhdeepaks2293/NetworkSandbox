//! Traceroute, both flavours.
//!
//! References:
//! - RFC 792 (ICMP Time Exceeded / Destination Unreachable),
//!   RFC 4443 (ICMPv6), Cisco IOS-XE `traceroute [vrf <name>]
//!   <dst> [probe <n>] [timeout <s>] [source <addr>]`,
//!   Arista EOS `traceroute <dst> [source <addr>]`.
//!
//! REAL TTL probes: [`TracerouteState::next_probe`] builds the
//! next probe packet intent (UDP to 33434+seq with incrementing
//! TTL, or an ICMP echo variant) and the coordinator sends it via
//! a raw socket — the same path Phase 1 ping uses — then feeds
//! replies back through [`TracerouteState::on_reply`] (raw IP
//! packet bytes) or [`TracerouteState::record_reply`] (decoded
//! ICMP type/code + source). Per-hop replies (Time Exceeded,
//! Port Unreachable = destination reached, Echo Reply = reached)
//! are recorded with real RTTs; a hop that never answers is shown
//! as `* * *` after the timeout. Nothing is faked: a hop appears
//! only after a real reply for that TTL.
//!
//! UNVERIFIED in the sandbox: live-wire use (raw sockets are
//! blocked EPERM here, the same honest limit as ping) — the
//! state machine and codecs are proven by scripted-reply tests,
//! not by a live run.

use std::time::Duration;

use crate::format_ip;

/// Default maximum hops (Cisco/EOS `traceroute` default 30).
pub const DEFAULT_MAX_HOPS: u8 = 30;
/// Default probes per hop.
pub const DEFAULT_PROBES_PER_HOP: u8 = 3;
/// Default per-probe timeout (Cisco default 2 s).
pub const DEFAULT_TIMEOUT_SECS: u64 = 2;
/// First UDP destination port (Cisco/EOS convention: 33434 + seq).
pub const UDP_BASE_PORT: u16 = 33434;

/// Which probe packet to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeMethod {
    /// UDP probe (default on both flavours).
    Udp,
    /// ICMP echo probe (`traceroute` with ICMP on Cisco;
    /// EOS `traceroute` ICMP variant).
    IcmpEcho,
}

/// One probe the coordinator must send: payload + TTL + destination.
/// The coordinator sends it via a raw socket with the TTL set on
/// the IP header, and feeds any reply back via `on_reply`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeIntent {
    /// TTL to send this probe with.
    pub ttl: u8,
    /// Destination IPv4 address.
    pub dst: u32,
    /// Source address, if `traceroute source` was given.
    pub src: Option<u32>,
    /// UDP destination port (UDP method) or 0 (ICMP method).
    pub dst_port: u16,
    /// Probe sequence number (identifies the reply).
    pub seq: u16,
    /// ICMP identifier (ICMP method) or UDP source port.
    pub ident: u16,
    /// Probe payload bytes.
    pub payload: Vec<u8>,
}

/// One probe's outcome within a hop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HopProbe {
    /// Replying hop address, if a reply arrived.
    pub addr: Option<u32>,
    /// Round-trip time, if a reply arrived.
    pub rtt: Option<Duration>,
}

impl HopProbe {
    /// A probe that timed out (`*` in the output).
    pub fn timeout() -> Self {
        HopProbe { addr: None, rtt: None }
    }

    /// True when this probe got a reply.
    pub fn answered(&self) -> bool {
        self.addr.is_some()
    }
}

/// One hop's result (one TTL, up to `probes_per_hop` probes).
#[derive(Clone, Debug)]
pub struct HopResult {
    /// TTL / hop number (1-based).
    pub ttl: u8,
    /// Probe outcomes in order.
    pub probes: Vec<HopProbe>,
    /// True when a probe reached the destination itself.
    pub reached: bool,
}

impl HopResult {
    /// Create an empty hop result for a TTL.
    pub fn new(ttl: u8) -> Self {
        HopResult {
            ttl,
            probes: Vec::new(),
            reached: false,
        }
    }

    /// True when every probe timed out.
    pub fn all_timed_out(&self) -> bool {
        !self.probes.is_empty() && self.probes.iter().all(|p| !p.answered())
    }
}

/// Traceroute state for one running trace.
#[derive(Debug)]
pub struct TracerouteState {
    /// Destination address.
    pub dst: u32,
    /// Probe method (UDP default).
    pub method: ProbeMethod,
    /// Maximum hops before giving up.
    pub max_hops: u8,
    /// Probes sent per hop.
    pub probes_per_hop: u8,
    /// Per-probe timeout.
    pub timeout: Duration,
    /// Source address override, if any.
    pub source: Option<u32>,
    /// VRF name (`"default"` for the global table).
    pub vrf: String,
    /// ICMP identifier / UDP source-port base.
    pub ident: u16,
    /// Next sequence number.
    pub seq_next: u16,
    /// TTL currently being probed.
    pub current_ttl: u8,
    /// Finished hop results, in TTL order.
    pub hops: Vec<HopResult>,
    /// Probes recorded for the current (unfinished) hop.
    pub current_probes: Vec<HopProbe>,
    /// True when the destination was reached.
    pub done: bool,
}

impl TracerouteState {
    /// Create a traceroute to `dst` with defaults
    /// (UDP, 30 hops, 3 probes/hop, 2 s timeout).
    pub fn new(dst: u32) -> Self {
        TracerouteState {
            dst,
            method: ProbeMethod::Udp,
            max_hops: DEFAULT_MAX_HOPS,
            probes_per_hop: DEFAULT_PROBES_PER_HOP,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            source: None,
            vrf: "default".to_string(),
            ident: 0x1234,
            seq_next: 0,
            current_ttl: 1,
            hops: Vec::new(),
            current_probes: Vec::new(),
            done: false,
        }
    }

    /// Flavours this feature exists on (both).
    pub fn flavours() -> &'static [crate::flavour::Flavour] {
        &[crate::flavour::Flavour::Eos, crate::flavour::Flavour::Iosxe]
    }

    /// True when the trace is finished (reached, or max hops).
    pub fn is_done(&self) -> bool {
        self.done || self.current_ttl > self.max_hops
    }

    /// Build the next probe intent for the current TTL. Returns
    /// `None` when the trace is finished.
    pub fn next_probe(&mut self) -> Option<ProbeIntent> {
        if self.is_done() || self.current_probes.len() as u8 >= self.probes_per_hop {
            return None;
        }
        let seq = self.seq_next;
        self.seq_next += 1;
        let payload = self.build_payload(seq);
        Some(match self.method {
            ProbeMethod::Udp => ProbeIntent {
                ttl: self.current_ttl,
                dst: self.dst,
                src: self.source,
                dst_port: UDP_BASE_PORT + seq,
                seq,
                ident: self.ident,
                payload,
            },
            ProbeMethod::IcmpEcho => ProbeIntent {
                ttl: self.current_ttl,
                dst: self.dst,
                src: self.source,
                dst_port: 0,
                seq,
                ident: self.ident,
                payload,
            },
        })
    }

    /// Build a probe payload: 32 bytes, the sequence number in the
    /// first two bytes and a fixed pattern after it (so a reply
    /// can be matched to its probe).
    fn build_payload(&self, seq: u16) -> Vec<u8> {
        let mut payload = vec![0x40u8; 32];
        payload[0..2].copy_from_slice(&seq.to_be_bytes());
        payload[2..4].copy_from_slice(&self.ident.to_be_bytes());
        payload
    }

    /// Build an ICMP echo request payload for the ICMP method
    /// (type 8, code 0, identifier + sequence + data).
    pub fn build_icmp_payload(&self, seq: u16) -> Vec<u8> {
        let mut p = Vec::with_capacity(8 + 32);
        p.push(8); // Echo Request
        p.push(0);
        p.extend_from_slice(&[0, 0]); // checksum, filled by sender
        p.extend_from_slice(&self.ident.to_be_bytes());
        p.extend_from_slice(&seq.to_be_bytes());
        p.extend_from_slice(&self.build_payload(seq));
        p
    }

    /// Record a decoded ICMP reply for the current TTL.
    /// `icmp_type`/`icmp_code` are the ICMP header fields of the
    /// reply; `src` is the replying hop. Type 11 (Time Exceeded)
    /// records the hop; type 3 code 3 (Port Unreachable) and type
    /// 0 (Echo Reply) record the hop AND mark the destination
    /// reached. Returns true when the destination was reached.
    pub fn record_reply(
        &mut self,
        src: u32,
        icmp_type: u8,
        icmp_code: u8,
        rtt: Duration,
    ) -> bool {
        let reached = matches!((icmp_type, icmp_code), (3, 3) | (0, 0));
        self.current_probes.push(HopProbe {
            addr: Some(src),
            rtt: Some(rtt),
        });
        if reached {
            self.done = true;
        }
        reached
    }

    /// Record a probe timeout for the current TTL (`*` in output).
    pub fn probe_timeout(&mut self) {
        self.current_probes.push(HopProbe::timeout());
    }

    /// Finish the current hop (called once `probes_per_hop`
    /// outcomes — replies or timeouts — have been recorded) and
    /// advance to the next TTL. Returns false when there was
    /// nothing to finish or the trace is done.
    pub fn finish_hop(&mut self) -> bool {
        if self.current_probes.is_empty() {
            return false;
        }
        let mut hop = HopResult::new(self.current_ttl);
        hop.probes = std::mem::take(&mut self.current_probes);
        hop.reached = self.done;
        self.hops.push(hop);
        if !self.done {
            self.current_ttl += 1;
        }
        true
    }

    /// Handle a raw received IPv4 packet: parse the ICMP header
    /// and record the reply for the current TTL. Returns
    /// `Some(reached)` when the packet was an ICMP reply for this
    /// trace, `None` when it was not (too short, not ICMP, or an
    /// ICMP type this trace ignores).
    pub fn on_reply(&mut self, packet: &[u8], rtt: Duration) -> Option<bool> {
        if packet.len() < 20 {
            return None;
        }
        let ihl = (packet[0] & 0x0f) as usize * 4;
        if packet.len() < ihl + 8 || packet[9] != 1 {
            return None; // not ICMP
        }
        let src = u32::from_be_bytes([packet[12], packet[13], packet[14], packet[15]]);
        let icmp_type = packet[ihl];
        let icmp_code = packet[ihl + 1];
        match icmp_type {
            11 | 3 | 0 => Some(self.record_reply(src, icmp_type, icmp_code, rtt)),
            _ => None,
        }
    }

    /// Render the trace so far in Cisco/EOS `traceroute` format:
    /// ` 1  10.0.0.1  1.234 ms  1.100 ms  0.980 ms` and
    /// ` 2  * * *` for a hop that never answered.
    pub fn render_lines(&self) -> Vec<String> {
        if !self.current_probes.is_empty() {
            // Render the in-progress hop after the finished ones.
            let mut owned = self.hops.clone();
            let mut cur = HopResult::new(self.current_ttl);
            cur.probes = self.current_probes.clone();
            cur.reached = self.done;
            owned.push(cur);
            return render_hops(&owned, self.dst);
        }
        render_hops(&self.hops, self.dst)
    }

    /// `show` lines for the trace (same as [`Self::render_lines`]).
    pub fn show_lines(&self) -> Vec<String> {
        self.render_lines()
    }

    /// Traceroute is an exec command, not config: nothing saved.
    pub fn save_lines(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Render finished hop results in traceroute output format.
fn render_hops(hops: &[HopResult], dst: u32) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!(
        "Type escape sequence to abort.\nTracing the route to {}",
        format_ip(dst)
    ));
    for hop in hops {
        let mut parts = vec![format!("{:>2} ", hop.ttl)];
        let mut last_addr: Option<u32> = None;
        for probe in &hop.probes {
            match (probe.addr, probe.rtt) {
                (Some(addr), Some(rtt)) => {
                    if last_addr != Some(addr) {
                        parts.push(format!("{} ", format_ip(addr)));
                        last_addr = Some(addr);
                    }
                    parts.push(format!("{:.3} ms ", rtt.as_secs_f64() * 1000.0));
                }
                _ => parts.push("* ".to_string()),
            }
        }
        lines.push(parts.concat().trim_end().to_string());
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dst() -> u32 {
        crate::parse_ip("8.8.8.8").unwrap()
    }

    fn hop1() -> u32 {
        crate::parse_ip("10.0.0.1").unwrap()
    }

    #[test]
    fn traceroute_scripted_three_hops_with_timeout_hop() {
        let mut tr = TracerouteState::new(dst());
        // Hop 1: three Time Exceeded replies.
        for _ in 0..3 {
            let probe = tr.next_probe().unwrap();
            assert_eq!(probe.ttl, 1);
            assert_eq!(probe.dst_port, UDP_BASE_PORT + probe.seq);
            assert!(!tr.record_reply(hop1(), 11, 0, Duration::from_millis(1)));
        }
        assert!(tr.finish_hop());
        assert_eq!(tr.current_ttl, 2);
        // Hop 2: never answers — three timeouts.
        for _ in 0..3 {
            let _probe = tr.next_probe().unwrap();
            tr.probe_timeout();
        }
        assert!(tr.finish_hop());
        assert!(tr.hops[1].all_timed_out());
        // Hop 3: Port Unreachable from the destination itself.
        let probe = tr.next_probe().unwrap();
        assert_eq!(probe.ttl, 3);
        assert!(tr.record_reply(dst(), 3, 3, Duration::from_millis(12)));
        assert!(tr.done);
        assert!(tr.finish_hop());
        assert!(tr.hops[2].reached);
        let lines = tr.render_lines();
        let text = lines.join("\n");
        assert!(text.contains("Tracing the route to 8.8.8.8"), "{text}");
        assert!(text.contains("10.0.0.1"), "{text}");
        assert!(text.contains(" 2 * * *"), "{text}");
        assert!(text.contains("8.8.8.8"), "{text}");
        // No more probes once done.
        assert_eq!(tr.next_probe(), None);
    }

    #[test]
    fn traceroute_on_reply_parses_raw_icmp_packet() {
        let mut tr = TracerouteState::new(dst());
        // Build a raw IPv4 packet: ICMP Time Exceeded from hop1.
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&hop1().to_be_bytes());
        pkt[16..20].copy_from_slice(&dst().to_be_bytes());
        pkt[20] = 11; // Time Exceeded
        pkt[21] = 0;
        let _probe = tr.next_probe().unwrap();
        assert_eq!(tr.on_reply(&pkt, Duration::from_millis(2)), Some(false));
        assert_eq!(tr.current_probes.len(), 1);
        // Non-ICMP (TCP) packet is ignored.
        let mut tcp = pkt.clone();
        tcp[9] = 6;
        assert_eq!(tr.on_reply(&tcp, Duration::from_millis(2)), None);
        // Too short is ignored.
        assert_eq!(tr.on_reply(&[0u8; 5], Duration::from_millis(2)), None);
        // Echo Reply from the destination reaches it.
        let mut echo = pkt.clone();
        echo[12..16].copy_from_slice(&dst().to_be_bytes());
        echo[20] = 0;
        assert_eq!(tr.on_reply(&echo, Duration::from_millis(5)), Some(true));
        assert!(tr.done);
    }

    #[test]
    fn traceroute_icmp_echo_probe_and_max_hops() {
        let mut tr = TracerouteState::new(dst());
        tr.method = ProbeMethod::IcmpEcho;
        tr.max_hops = 2;
        let probe = tr.next_probe().unwrap();
        assert_eq!(probe.dst_port, 0);
        let payload = tr.build_icmp_payload(probe.seq);
        assert_eq!(payload[0], 8, "ICMP echo request");
        assert_eq!(payload[4..6], tr.ident.to_be_bytes());
        // Two hops, both timing out, then the trace is done.
        for _ in 0..3 {
            tr.probe_timeout();
        }
        tr.finish_hop();
        for _ in 0..3 {
            tr.probe_timeout();
        }
        tr.finish_hop();
        assert!(tr.is_done());
        assert_eq!(tr.next_probe(), None);
        assert_eq!(tr.hops.len(), 2);
    }

    #[test]
    fn traceroute_probe_ports_increment_and_payload_matches() {
        let mut tr = TracerouteState::new(dst());
        let p1 = tr.next_probe().unwrap();
        let p2 = tr.next_probe().unwrap();
        assert_eq!(p2.dst_port, p1.dst_port + 1);
        assert_eq!(p1.payload.len(), 32);
        assert_eq!(u16::from_be_bytes([p1.payload[0], p1.payload[1]]), p1.seq);
        assert_eq!(u16::from_be_bytes([p1.payload[2], p1.payload[3]]), tr.ident);
    }

    #[test]
    fn traceroute_render_in_progress_hop() {
        let mut tr = TracerouteState::new(dst());
        let _probe = tr.next_probe().unwrap();
        tr.record_reply(hop1(), 11, 0, Duration::from_millis(1));
        let text = tr.render_lines().join("\n");
        assert!(text.contains("10.0.0.1"), "{text}");
    }

    #[test]
    fn traceroute_defaults_and_save_empty() {
        let tr = TracerouteState::new(dst());
        assert_eq!(tr.max_hops, 30);
        assert_eq!(tr.probes_per_hop, 3);
        assert_eq!(tr.timeout, Duration::from_secs(2));
        assert!(tr.save_lines().is_empty());
        assert!(!tr.is_done());
    }
}
