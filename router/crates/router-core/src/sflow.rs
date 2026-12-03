//! sFlow — Arista EOS flavour only.
//!
//! References:
//! - sFlow version 5 specification (sflow.org): datagram format
//!   (version 5, agent address, sequence, uptime, samples), flow
//!   sample (sample type 1, source ID, sampling rate, sample pool,
//!   input/output interface, flow records) with the raw-packet-header
//!   record (format 1, header protocol 1 = Ethernet), and counter
//!   sample (sample type 2) with the generic interface counters
//!   record (format 1). UDP destination port 6343.
//! - Arista EOS `sflow` configuration: `sflow sample <rate>`,
//!   `sflow polling-interval <secs>`, `sflow destination <ip>`,
//!   `sflow source-interface <name>`, `sflow run`.
//! - NOT-FOUND on Cisco IOS-XE routers (Phase 2 plan §3i): this
//!   module is EOS-only; [`flavours`] returns EOS only and the
//!   registry/CLI gate enforces it at integration.
//!
//! REAL only: sampling is deterministic counter-based (every Nth
//! packet, N = the configured rate) over packets the coordinator
//! actually passes to [`SflowState::observe`]. No samples are
//! invented: with no packets there are no datagrams, and counter
//! samples carry only the counters the coordinator passes in.
//! Datagrams are returned as [`UdpOut`] — the coordinator owns the
//! UDP socket (same pattern as `snmp.rs`).
//!
//! Header bytes: [`SflowState::observe`] receives only a packet
//! length, so its flow sample carries the real frame length with a
//! zero-length header (no invented bytes). When the coordinator has
//! the real frame, it should call [`SflowState::observe_header`],
//! which embeds the real (truncated) header bytes.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::phase2_common::UdpOut;

/// sFlow collector UDP port (sFlow v5 spec §4).
pub const SFLOW_PORT: u16 = 6343;
/// sFlow datagram version (sFlow v5 spec §4).
pub const SFLOW_VERSION: u16 = 5;
/// Example sampling rate from the Arista docs (1-in-16384).
pub const DEFAULT_SAMPLING_RATE: u32 = 16384;
/// Default counter polling interval in seconds (EOS default 20 s).
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 20;
/// Maximum header bytes copied into a raw-packet-header record.
pub const MAX_HEADER_BYTES: usize = 128;

/// Flavours this module implements: EOS only (NOT-FOUND on Cisco
/// IOS-XE routers).
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Eos]
}

/// Interface counters for a counter sample, passed in as plain
/// data by the coordinator from the interface's REAL counters
/// (sFlow generic interface counters record, format 1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SflowIfCounters {
    /// Interface index (1-based).
    pub if_index: u32,
    /// Interface type (6 = ethernetCsmacd, RFC 1213).
    pub if_type: u32,
    /// Interface speed in bits per second.
    pub if_speed_bps: u64,
    /// Inbound octets.
    pub in_octets: u64,
    /// Inbound unicast packets.
    pub in_ucast_pkts: u64,
    /// Inbound multicast packets.
    pub in_mcast_pkts: u64,
    /// Inbound broadcast packets.
    pub in_bcast_pkts: u64,
    /// Inbound discarded packets.
    pub in_discards: u64,
    /// Inbound errors.
    pub in_errors: u64,
    /// Inbound unknown-protocol packets.
    pub in_unknown_protos: u64,
    /// Outbound octets.
    pub out_octets: u64,
    /// Outbound unicast packets.
    pub out_ucast_pkts: u64,
    /// Outbound multicast packets.
    pub out_mcast_pkts: u64,
    /// Outbound broadcast packets.
    pub out_bcast_pkts: u64,
    /// Outbound discarded packets.
    pub out_discards: u64,
    /// Outbound errors.
    pub out_errors: u64,
    /// Promiscuous mode (0/1).
    pub promiscuous: u32,
}

/// sFlow agent state (EOS `sflow` configuration + runtime).
#[derive(Debug)]
pub struct SflowState {
    /// Whether sFlow is running (`sflow run`).
    pub enabled: bool,
    /// Collector destination (IP + UDP port, default 6343).
    pub destination: Option<SocketAddr>,
    /// Source address of the agent datagrams (0 = unspecified).
    pub source_ip: u32,
    /// Sampling rate N: every Nth packet is sampled.
    pub sampling_rate: u32,
    /// Counter polling interval in seconds.
    pub poll_interval_secs: u64,
    /// Packets seen since start (the sample pool).
    pub packets_seen: u64,
    /// Datagram sequence number (increments per datagram).
    pub sequence: u32,
    /// Flow samples sent (real counter).
    pub flow_samples_sent: u64,
    /// Counter samples sent (real counter).
    pub counter_samples_sent: u64,
    /// Packets sampled (real counter).
    pub packets_sampled: u64,
    /// Instant the agent started (uptime base).
    pub started: Instant,
    /// Last counter poll Instant, per interface index.
    pub last_poll: Vec<(u32, Instant)>,
}

impl Default for SflowState {
    fn default() -> Self {
        SflowState {
            enabled: false,
            destination: None,
            source_ip: 0,
            sampling_rate: DEFAULT_SAMPLING_RATE,
            poll_interval_secs: DEFAULT_POLL_INTERVAL_SECS,
            packets_seen: 0,
            sequence: 0,
            flow_samples_sent: 0,
            counter_samples_sent: 0,
            packets_sampled: 0,
            started: Instant::now(),
            last_poll: Vec::new(),
        }
    }
}

impl SflowState {
    /// Create sFlow state with the EOS defaults (rate 16384,
    /// polling interval 20 s, not running, no destination).
    pub fn new() -> Self {
        Self::default()
    }

    /// Uptime in milliseconds since the agent started.
    pub fn uptime_ms(&self, now: Instant) -> u32 {
        now.duration_since(self.started).as_millis() as u32
    }

    /// Observe one real packet of `packet_len` bytes on interface
    /// `if_index`. Deterministic counter-based sampling: every
    /// Nth packet (N = [`SflowState::sampling_rate`]) produces a
    /// flow-sample datagram; all other packets return `None`.
    /// The sample carries the real frame length with a zero-length
    /// header (see the module docs); use
    /// [`SflowState::observe_header`] when the frame bytes are
    /// available.
    pub fn observe(&mut self, packet_len: u32, if_index: u32, now: Instant) -> Option<UdpOut> {
        self.observe_inner(packet_len, if_index, &[], now)
    }

    /// Observe one real packet, embedding the real (truncated to
    /// [`MAX_HEADER_BYTES`]) header bytes in the sample.
    pub fn observe_header(
        &mut self,
        packet_len: u32,
        if_index: u32,
        header: &[u8],
        now: Instant,
    ) -> Option<UdpOut> {
        self.observe_inner(packet_len, if_index, header, now)
    }

    fn observe_inner(
        &mut self,
        packet_len: u32,
        if_index: u32,
        header: &[u8],
        now: Instant,
    ) -> Option<UdpOut> {
        if !self.enabled || self.destination.is_none() || self.sampling_rate == 0 {
            return None;
        }
        self.packets_seen += 1;
        if !self.packets_seen.is_multiple_of(u64::from(self.sampling_rate)) {
            return None;
        }
        self.packets_sampled += 1;
        let sample = encode_flow_sample(
            self.sequence,
            if_index,
            self.sampling_rate,
            self.packets_seen,
            packet_len,
            header,
        );
        let datagram = encode_datagram(
            self.source_ip,
            self.sequence,
            self.uptime_ms(now),
            &[sample],
        );
        self.sequence += 1;
        self.flow_samples_sent += 1;
        Some(UdpOut {
            dst: self.destination.unwrap(),
            payload: datagram,
        })
    }

    /// Build a counter-sample datagram for `if_index` from the
    /// counters passed in (real interface counters from the
    /// coordinator). Always returns a datagram when sFlow is
    /// enabled and a destination is configured.
    pub fn poll_counters(
        &mut self,
        if_index: u32,
        counters: SflowIfCounters,
        now: Instant,
    ) -> Option<UdpOut> {
        if !self.enabled || self.destination.is_none() {
            return None;
        }
        let sample = encode_counter_sample(self.sequence, &counters);
        let datagram = encode_datagram(
            self.source_ip,
            self.sequence,
            self.uptime_ms(now),
            &[sample],
        );
        self.sequence += 1;
        self.counter_samples_sent += 1;
        self.last_poll.retain(|(i, _)| *i != if_index);
        self.last_poll.push((if_index, now));
        Some(UdpOut {
            dst: self.destination.unwrap(),
            payload: datagram,
        })
    }

    /// Periodic tick: poll counters for the interfaces whose poll
    /// interval elapsed. The coordinator supplies fresh counters
    /// via `counters_for`; interfaces with no supplied counters are
    /// skipped (never invented). Returns the counter datagrams.
    pub fn tick<F>(&mut self, now: Instant, counters_for: F) -> Vec<UdpOut>
    where
        F: Fn(u32) -> Option<SflowIfCounters>,
    {
        let mut out = Vec::new();
        if !self.enabled || self.destination.is_none() {
            return out;
        }
        let due: Vec<u32> = self
            .last_poll
            .iter()
            .filter(|(_, t)| {
                now.duration_since(*t) >= Duration::from_secs(self.poll_interval_secs)
            })
            .map(|(i, _)| *i)
            .collect();
        for if_index in due {
            if let Some(c) = counters_for(if_index) {
                if let Some(d) = self.poll_counters(if_index, c, now) {
                    out.push(d);
                }
            }
        }
        out
    }

    /// `show sflow` lines, from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        vec![
            format!(
                "sFlow {}",
                if self.enabled { "running" } else { "disabled" }
            ),
            format!(
                "Destination: {}",
                match self.destination {
                    Some(d) => d.to_string(),
                    None => "none".to_string(),
                }
            ),
            format!("Sampling rate: 1-in-{}", self.sampling_rate),
            format!("Polling interval: {}s", self.poll_interval_secs),
            format!("Packets seen: {}", self.packets_seen),
            format!("Packets sampled: {}", self.packets_sampled),
            format!("Flow samples sent: {}", self.flow_samples_sent),
            format!("Counter samples sent: {}", self.counter_samples_sent),
        ]
    }

    /// `show running-config` lines for the sFlow configuration.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.sampling_rate != DEFAULT_SAMPLING_RATE {
            lines.push(format!("sflow sample {}", self.sampling_rate));
        }
        if self.poll_interval_secs != DEFAULT_POLL_INTERVAL_SECS {
            lines.push(format!("sflow polling-interval {}", self.poll_interval_secs));
        }
        if let Some(d) = self.destination {
            lines.push(format!("sflow destination {}", d.ip()));
            if d.port() != SFLOW_PORT {
                lines.push(format!("sflow destination port {}", d.port()));
            }
        }
        if self.source_ip != 0 {
            lines.push(format!("sflow source {}", crate::format_ip(self.source_ip)));
        }
        if self.enabled {
            lines.push("sflow run".to_string());
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// sFlow v5 wire encoding (sflow.org sFlow v5 spec)
// ---------------------------------------------------------------------------

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(b);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// Encode an sFlow v5 datagram header + `samples` (each already a
/// complete sample record: type + length + body).
pub fn encode_datagram(agent_ip: u32, sequence: u32, uptime_ms: u32, samples: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, u32::from(SFLOW_VERSION));
    put_u32(&mut out, 1); // address type: IPv4
    put_u32(&mut out, agent_ip);
    put_u32(&mut out, 0); // sub-agent ID
    put_u32(&mut out, sequence);
    put_u32(&mut out, uptime_ms);
    put_u32(&mut out, samples.len() as u32);
    for s in samples {
        out.extend_from_slice(s);
    }
    out
}

/// Encode one flow sample (sample type 1, enterprise 0) carrying a
/// single raw-packet-header flow record.
pub fn encode_flow_sample(
    sequence: u32,
    if_index: u32,
    sampling_rate: u32,
    sample_pool: u64,
    frame_len: u32,
    header: &[u8],
) -> Vec<u8> {
    // Flow record: raw packet header (format 1, enterprise 0).
    let mut record = Vec::new();
    put_u32(&mut record, 1); // record format: raw packet header
    let rec_len_pos = record.len();
    put_u32(&mut record, 0); // record length, patched below
    put_u32(&mut record, 1); // header protocol: Ethernet
    put_u32(&mut record, frame_len);
    put_u32(&mut record, 0); // bytes removed
    let header_trunc = &header[..header.len().min(MAX_HEADER_BYTES)];
    put_u32(&mut record, header_trunc.len() as u32);
    put_bytes(&mut record, header_trunc);
    let rec_len = (record.len() - rec_len_pos - 4) as u32;
    record[rec_len_pos..rec_len_pos + 4].copy_from_slice(&rec_len.to_be_bytes());

    // Flow sample body.
    let mut body = Vec::new();
    put_u32(&mut body, sequence);
    put_u32(&mut body, 0); // source ID type 0 (ifIndex) + index
    put_u32(&mut body, if_index);
    put_u32(&mut body, sampling_rate);
    put_u32(&mut body, sample_pool as u32);
    put_u32(&mut body, 0); // drops
    put_u32(&mut body, if_index); // input interface
    put_u32(&mut body, 0); // output interface (unknown)
    put_u32(&mut body, 1); // one flow record
    body.extend_from_slice(&record);

    let mut sample = Vec::new();
    put_u32(&mut sample, 1); // sample type: flow sample, enterprise 0
    put_u32(&mut sample, body.len() as u32);
    sample.extend_from_slice(&body);
    sample
}

/// Encode one counter sample (sample type 2, enterprise 0) with a
/// single generic interface counters record (format 1).
pub fn encode_counter_sample(sequence: u32, counters: &SflowIfCounters) -> Vec<u8> {
    let mut record = Vec::new();
    put_u32(&mut record, 1); // record format: generic interface counters
    let rec_len_pos = record.len();
    put_u32(&mut record, 0);
    put_u32(&mut record, counters.if_index);
    put_u32(&mut record, counters.if_type);
    put_u32(&mut record, (counters.if_speed_bps / 1_000_000) as u32); // Mbps
    put_u32(&mut record, 0); // ifDirection: unknown
    put_u32(&mut record, 0); // ifStatus: bit 0 admin up, bit 1 oper up (unknown)
    put_u32(&mut record, counters.in_octets as u32);
    put_u32(&mut record, counters.in_ucast_pkts as u32);
    put_u32(&mut record, counters.in_mcast_pkts as u32);
    put_u32(&mut record, counters.in_bcast_pkts as u32);
    put_u32(&mut record, counters.in_discards as u32);
    put_u32(&mut record, counters.in_errors as u32);
    put_u32(&mut record, counters.in_unknown_protos as u32);
    put_u32(&mut record, counters.out_octets as u32);
    put_u32(&mut record, counters.out_ucast_pkts as u32);
    put_u32(&mut record, counters.out_mcast_pkts as u32);
    put_u32(&mut record, counters.out_bcast_pkts as u32);
    put_u32(&mut record, counters.out_discards as u32);
    put_u32(&mut record, counters.out_errors as u32);
    put_u32(&mut record, counters.promiscuous);
    let rec_len = (record.len() - rec_len_pos - 4) as u32;
    record[rec_len_pos..rec_len_pos + 4].copy_from_slice(&rec_len.to_be_bytes());

    let mut body = Vec::new();
    put_u32(&mut body, sequence);
    put_u32(&mut body, 0); // source ID type 0 (ifIndex) + index
    put_u32(&mut body, counters.if_index);
    put_u32(&mut body, 1); // one counter record
    body.extend_from_slice(&record);

    let mut sample = Vec::new();
    put_u32(&mut sample, 2); // sample type: counter sample, enterprise 0
    put_u32(&mut sample, body.len() as u32);
    sample.extend_from_slice(&body);
    sample
}

/// A decoded sFlow v5 datagram header (for tests / collectors).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedDatagram {
    /// sFlow version (5).
    pub version: u32,
    /// Agent IPv4 address.
    pub agent_ip: u32,
    /// Datagram sequence number.
    pub sequence: u32,
    /// Agent uptime in milliseconds.
    pub uptime_ms: u32,
    /// Samples: (sample type, sample body bytes).
    pub samples: Vec<(u32, Vec<u8>)>,
}

/// Decode an sFlow v5 datagram header + samples. `None` on
/// malformed input.
pub fn decode_datagram(data: &[u8]) -> Option<DecodedDatagram> {
    if data.len() < 28 {
        return None;
    }
    let u32_at = |o: usize| u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    if u32_at(0) != 5 {
        return None;
    }
    let version = u32_at(0);
    let agent_ip = u32_at(8);
    let sequence = u32_at(16);
    let uptime_ms = u32_at(20);
    let count = u32_at(24) as usize;
    let mut samples = Vec::with_capacity(count);
    let mut pos = 28;
    for _ in 0..count {
        if pos + 8 > data.len() {
            return None;
        }
        let sample_type = u32_at(pos);
        let len = u32_at(pos + 4) as usize;
        if pos + 8 + len > data.len() {
            return None;
        }
        samples.push((sample_type, data[pos + 8..pos + 8 + len].to_vec()));
        pos += 8 + len;
    }
    Some(DecodedDatagram {
        version,
        agent_ip,
        sequence,
        uptime_ms,
        samples,
    })
}

/// A decoded flow sample body: (sequence, source ifIndex, sampling
/// rate, sample pool, input ifIndex, records) where each record is
/// (format, record body).
pub type DecodedFlowSample = (u32, u32, u32, u64, u32, Vec<(u32, Vec<u8>)>);

/// Decode a flow sample body into a [`DecodedFlowSample`].
pub fn decode_flow_sample(body: &[u8]) -> Option<DecodedFlowSample> {
    if body.len() < 36 {
        return None;
    }
    let u32_at = |o: usize| u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]);
    let sequence = u32_at(0);
    let if_index = u32_at(8);
    let rate = u32_at(12);
    let pool = u64::from(u32_at(16));
    let input = u32_at(24);
    let n_records = u32_at(32) as usize;
    let mut records = Vec::with_capacity(n_records);
    let mut pos = 36;
    for _ in 0..n_records {
        if pos + 8 > body.len() {
            return None;
        }
        let format = u32_at(pos);
        let len = u32_at(pos + 4) as usize;
        if pos + 8 + len > body.len() {
            return None;
        }
        records.push((format, body[pos + 8..pos + 8 + len].to_vec()));
        pos += 8 + len;
    }
    Some((sequence, if_index, rate, pool, input, records))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn running_state() -> SflowState {
        let mut st = SflowState::new();
        st.enabled = true;
        st.destination = Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 200)),
            SFLOW_PORT,
        ));
        st.source_ip = 0x0a00_0001;
        st.sampling_rate = 4;
        st
    }

    #[test]
    fn deterministic_sampling_every_nth_packet() {
        let mut st = running_state();
        let now = Instant::now();
        // Packets 1-3: no sample. Packet 4: sampled. Packets 5-7:
        // no sample. Packet 8: sampled.
        for i in 1..=3 {
            assert!(st.observe(100, 1, now).is_none(), "packet {i} not sampled");
        }
        let d = st.observe(100, 1, now).expect("4th packet sampled");
        assert_eq!(d.dst.port(), SFLOW_PORT);
        assert_eq!(st.packets_sampled, 1);
        for _ in 5..=7 {
            assert!(st.observe(100, 1, now).is_none());
        }
        assert!(st.observe(100, 1, now).is_some());
        assert_eq!(st.packets_sampled, 2);
        assert_eq!(st.packets_seen, 8);
    }

    #[test]
    fn flow_sample_datagram_decodes() {
        let mut st = running_state();
        let now = Instant::now();
        let header = [0x00u8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x00, 0x11, 0x22, 0x33, 0x44, 0x66, 0x08, 0x00];
        let mut out = None;
        for _ in 0..4 {
            out = st.observe_header(1500, 2, &header, now);
        }
        let d = out.expect("4th packet sampled");
        let dec = decode_datagram(&d.payload).expect("datagram decodes");
        assert_eq!(dec.version, 5);
        assert_eq!(dec.agent_ip, 0x0a00_0001);
        assert_eq!(dec.samples.len(), 1);
        assert_eq!(dec.samples[0].0, 1); // flow sample
        let (seq, if_index, rate, pool, input, records) =
            decode_flow_sample(&dec.samples[0].1).unwrap();
        assert_eq!(seq, 0);
        assert_eq!(if_index, 2);
        assert_eq!(rate, 4);
        assert_eq!(pool, 4);
        assert_eq!(input, 2);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].0, 1); // raw packet header record
        // Record body: header protocol 1, frame length 1500, then
        // the real header bytes.
        let body = &records[0].1;
        assert_eq!(u32::from_be_bytes([body[0], body[1], body[2], body[3]]), 1);
        assert_eq!(
            u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
            1500
        );
        let hlen = u32::from_be_bytes([body[12], body[13], body[14], body[15]]) as usize;
        assert_eq!(hlen, header.len());
        assert_eq!(&body[16..16 + hlen], &header);
    }

    #[test]
    fn observe_without_header_carries_no_invented_bytes() {
        let mut st = running_state();
        let now = Instant::now();
        let mut out = None;
        for _ in 0..4 {
            out = st.observe(64, 1, now);
        }
        let d = out.unwrap();
        let dec = decode_datagram(&d.payload).unwrap();
        let (_, _, _, _, _, records) = decode_flow_sample(&dec.samples[0].1).unwrap();
        let body = &records[0].1;
        // Header length field is 0: no header bytes invented.
        assert_eq!(
            u32::from_be_bytes([body[12], body[13], body[14], body[15]]),
            0
        );
        assert_eq!(
            u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
            64
        );
    }

    #[test]
    fn counter_sample_carries_passed_in_counters() {
        let mut st = running_state();
        let now = Instant::now();
        let counters = SflowIfCounters {
            if_index: 1,
            if_type: 6,
            if_speed_bps: 1_000_000_000,
            in_octets: 123456,
            in_ucast_pkts: 789,
            out_octets: 654321,
            ..Default::default()
        };
        let d = st.poll_counters(1, counters, now).expect("counter datagram");
        let dec = decode_datagram(&d.payload).expect("datagram decodes");
        assert_eq!(dec.samples[0].0, 2); // counter sample
        let body = &dec.samples[0].1;
        let u32_at = |o: usize| u32::from_be_bytes([body[o], body[o + 1], body[o + 2], body[o + 3]]);
        assert_eq!(u32_at(8), 1); // source ifIndex
        // Counter record: format(0..4)=1, len(4..8), ifIndex(8..12)=1,
        // ifType(12..16)=6, ifSpeed Mbps(16..20)=1000, inOctets(28..32),
        // inUcastPkts(32..36).
        let rec = &body[16..];
        assert_eq!(u32_at(16), 1); // record format
        assert_eq!(u32::from_be_bytes([rec[8], rec[9], rec[10], rec[11]]), 1);
        assert_eq!(u32::from_be_bytes([rec[12], rec[13], rec[14], rec[15]]), 6);
        assert_eq!(
            u32::from_be_bytes([rec[16], rec[17], rec[18], rec[19]]),
            1000
        );
        assert_eq!(
            u32::from_be_bytes([rec[28], rec[29], rec[30], rec[31]]),
            123456
        );
        assert_eq!(
            u32::from_be_bytes([rec[32], rec[33], rec[34], rec[35]]),
            789
        );
        assert_eq!(st.counter_samples_sent, 1);
        // Disabled agent sends nothing.
        let mut off = SflowState::new();
        assert!(off.poll_counters(1, counters, now).is_none());
        assert!(off.observe(100, 1, now).is_none());
    }

    #[test]
    fn decode_rejects_malformed_datagrams() {
        assert!(decode_datagram(&[]).is_none());
        assert!(decode_datagram(&[0, 0, 0, 4, 0, 0, 0, 0]).is_none()); // version 4
        let good = encode_datagram(0x0a00_0001, 0, 0, &[]);
        assert!(decode_datagram(&good).is_some());
        assert!(decode_datagram(&good[..20]).is_none());
        assert_eq!(flavours(), &[Flavour::Eos]);
    }
}
