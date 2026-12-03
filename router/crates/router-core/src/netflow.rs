//! Flexible NetFlow (FNF) / NetFlow v9 / IPFIX — Cisco flavour.
//!
//! References:
//! - RFC 3954 (NetFlow v9), RFC 7011 (IPFIX protocol), RFC 7012
//!   (IPFIX information elements), RFC 5102 (IPFIX information
//!   model). Template/data set encoding, template IDs >= 256,
//!   UDP export ports 2055 (NetFlow v9) / 4739 (IPFIX).
//! - Cisco IOS XE `flow record` / `flow exporter` / `flow monitor`
//!   (Flexible NetFlow): match ipv4 source/destination address,
//!   transport source/destination port, protocol; collect
//!   counter bytes/packets; cache timeout active 60 s.
//! - Arista EOS does NOT use FNF: it exports IPFIX via FlowTracker
//!   and sFlow (see [`sflow`](crate::sflow)). This module is the
//!   Cisco FNF side; [`flavours`] returns IOS-XE only and the
//!   registry/CLI gate enforces it at integration.
//!
//! REAL only: flows enter through [`NetflowState::observe`] with
//! plain fields supplied by the coordinator from real forwarded
//! packets. Nothing is synthesised: an empty cache exports no data
//! records, and template packets are sent only when an exporter
//! exists. Export packets are returned as [`UdpOut`] — the
//! coordinator owns the UDP socket (same pattern as `snmp.rs`).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::phase2_common::UdpOut;

/// NetFlow v9 export UDP port (RFC 3954 §5).
pub const NETFLOW_V9_PORT: u16 = 2055;
/// IPFIX export UDP port (RFC 7011 §10.2).
pub const IPFIX_PORT: u16 = 4739;
/// Flow cache active timeout: a flow is exported 60 s after its
/// first packet (Cisco `cache timeout active 60`, the FNF default).
pub const CACHE_TIMEOUT_ACTIVE_SECS: u64 = 60;
/// Flow cache inactive timeout: a flow idle for 15 s is exported
/// and removed (Cisco `cache timeout inactive 15`, the FNF default).
pub const CACHE_TIMEOUT_INACTIVE_SECS: u64 = 15;
/// Template retransmission: templates are re-sent at most every
/// 60 s so a collector that missed one recovers (RFC 3954 §9).
pub const TEMPLATE_TIMEOUT_SECS: u64 = 60;

/// Flavours this module implements: Cisco IOS-XE only (FNF).
/// EOS IPFIX is via FlowTracker, not this module.
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Iosxe]
}

/// Export protocol of a flow exporter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ExportProtocol {
    /// NetFlow version 9 (RFC 3954).
    #[default]
    NetflowV9,
    /// IPFIX (RFC 7011).
    Ipfix,
}

/// A flow's match key: the FNF record's match fields (Cisco
/// `match ipv4 source address`, `match ipv4 destination address`,
/// `match transport source-port`, `match transport destination-port`,
/// `match ip protocol`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    /// IPv4 source address (host-order u32).
    pub src: u32,
    /// IPv4 destination address (host-order u32).
    pub dst: u32,
    /// Transport source port (0 when the protocol has no ports).
    pub sport: u16,
    /// Transport destination port (0 when the protocol has no ports).
    pub dport: u16,
    /// IP protocol number (6 TCP, 17 UDP, 1 ICMP, …).
    pub proto: u8,
}

/// One cached flow: match key + collected counters + timestamps.
#[derive(Clone, Copy, Debug)]
pub struct FlowEntry {
    /// Match key.
    pub key: FlowKey,
    /// Collected counter bytes (FNF `collect counter bytes`).
    pub bytes: u64,
    /// Collected counter packets (FNF `collect counter packets`).
    pub packets: u64,
    /// Instant of the first observed packet.
    pub first_seen: Instant,
    /// Instant of the most recent observed packet.
    pub last_seen: Instant,
}

/// A flow exporter: where flows are sent and how (Cisco
/// `flow exporter <name>`).
#[derive(Clone, Debug)]
pub struct FlowExporter {
    /// Exporter name (CLI identifier).
    pub name: String,
    /// Collector destination (IP + UDP port).
    pub destination: SocketAddr,
    /// Source address used for the export packets (0 = unspecified;
    /// the coordinator picks the egress address).
    pub source: u32,
    /// Export protocol (NetFlow v9 or IPFIX).
    pub protocol: ExportProtocol,
    /// Template data timeout in seconds (default 60).
    pub template_timeout_secs: u64,
    /// Last Instant a template was sent to this exporter.
    pub last_template_sent: Option<Instant>,
    /// Export sequence number (per exporter, RFC 3954 §5.1).
    pub sequence: u32,
    /// Template ID used for data records (256+).
    pub template_id: u16,
    /// Datagrams sent (real counter, for `show flow exporter`).
    pub datagrams_sent: u64,
    /// Flows exported (real counter).
    pub flows_exported: u64,
}

impl FlowExporter {
    /// Create an exporter with the Cisco defaults (template
    /// timeout 60 s, template ID 256, sequence 0).
    pub fn new(name: &str, destination: SocketAddr, protocol: ExportProtocol) -> Self {
        FlowExporter {
            name: name.to_string(),
            destination,
            source: 0,
            protocol,
            template_timeout_secs: TEMPLATE_TIMEOUT_SECS,
            last_template_sent: None,
            sequence: 0,
            template_id: 256,
            datagrams_sent: 0,
            flows_exported: 0,
        }
    }
}

/// A flow monitor: binds a record to an exporter and a cache
/// (Cisco `flow monitor <name>` + `cache timeout active 60`).
#[derive(Clone, Debug)]
pub struct FlowMonitor {
    /// Monitor name (CLI identifier).
    pub name: String,
    /// Exporter this monitor sends to.
    pub exporter: String,
    /// Active cache timeout in seconds (default 60).
    pub cache_active_secs: u64,
    /// Inactive cache timeout in seconds (default 15).
    pub cache_inactive_secs: u64,
    /// Flows currently in this monitor's cache.
    pub cache: HashMap<FlowKey, FlowEntry>,
    /// Flows exported by this monitor (real counter).
    pub flows_exported: u64,
}

impl FlowMonitor {
    /// Create a monitor with the Cisco default cache timeouts.
    pub fn new(name: &str, exporter: &str) -> Self {
        FlowMonitor {
            name: name.to_string(),
            exporter: exporter.to_string(),
            cache_active_secs: CACHE_TIMEOUT_ACTIVE_SECS,
            cache_inactive_secs: CACHE_TIMEOUT_INACTIVE_SECS,
            cache: HashMap::new(),
            flows_exported: 0,
        }
    }
}

/// Flexible NetFlow state: exporters, monitors and their caches.
#[derive(Debug, Default)]
pub struct NetflowState {
    /// Configured exporters, by name.
    pub exporters: Vec<FlowExporter>,
    /// Configured monitors, by name.
    pub monitors: Vec<FlowMonitor>,
    /// Whether FNF is enabled (a monitor is attached to an
    /// interface — the coordinator sets this on `ip flow monitor`).
    pub enabled: bool,
}

impl NetflowState {
    /// Create empty NetFlow state (disabled, no exporters/monitors).
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an exporter. Returns false when a same-named exporter
    /// already exists.
    pub fn add_exporter(&mut self, exporter: FlowExporter) -> bool {
        if self.exporters.iter().any(|e| e.name == exporter.name) {
            return false;
        }
        self.exporters.push(exporter);
        true
    }

    /// Add a monitor. Returns false when a same-named monitor
    /// already exists.
    pub fn add_monitor(&mut self, monitor: FlowMonitor) -> bool {
        if self.monitors.iter().any(|m| m.name == monitor.name) {
            return false;
        }
        self.monitors.push(monitor);
        true
    }

    /// Observe one real forwarded packet (called by the coordinator
    /// from the forwarder with plain fields). Creates or updates
    /// the flow in every monitor's cache.
    pub fn observe(&mut self, key: FlowKey, bytes: u64, packets: u64, now: Instant) {
        if !self.enabled {
            return;
        }
        for m in &mut self.monitors {
            match m.cache.get_mut(&key) {
                Some(e) => {
                    e.bytes += bytes;
                    e.packets += packets;
                    e.last_seen = now;
                }
                None => {
                    m.cache.insert(
                        key,
                        FlowEntry {
                            key,
                            bytes,
                            packets,
                            first_seen: now,
                            last_seen: now,
                        },
                    );
                }
            }
        }
    }

    /// Number of flows currently cached across all monitors.
    pub fn cached_flows(&self) -> usize {
        self.monitors.iter().map(|m| m.cache.len()).sum()
    }

    /// Expire flows whose active timeout (since first packet) or
    /// inactive timeout (since last packet) elapsed, exporting them
    /// first. Returns the export datagrams. Called from `tick`.
    pub fn tick(&mut self, now: Instant) -> Vec<UdpOut> {
        let mut out = Vec::new();
        let mut expired: Vec<(String, Vec<FlowEntry>)> = Vec::new();
        for m in &mut self.monitors {
            let mut gone = Vec::new();
            m.cache.retain(|_, e| {
                let active =
                    now.duration_since(e.first_seen) >= Duration::from_secs(m.cache_active_secs);
                let inactive =
                    now.duration_since(e.last_seen) >= Duration::from_secs(m.cache_inactive_secs);
                if active || inactive {
                    gone.push(*e);
                    false
                } else {
                    true
                }
            });
            if !gone.is_empty() {
                expired.push((m.exporter.clone(), gone));
            }
        }
        for (exporter_name, flows) in expired {
            out.extend(self.export_flows(&exporter_name, &flows, now));
        }
        out
    }

    /// Export every cached flow now (active export, e.g. on
    /// `clear flow monitor` or a manual export request), draining
    /// the caches. Returns the export datagrams (template + data).
    /// With an empty cache and no template due, returns nothing.
    pub fn export_ready(&mut self, now: Instant) -> Vec<UdpOut> {
        let mut out = Vec::new();
        let mut drained: Vec<(String, Vec<FlowEntry>)> = Vec::new();
        for m in &mut self.monitors {
            let flows: Vec<FlowEntry> = m.cache.values().copied().collect();
            m.cache.clear();
            if !flows.is_empty() {
                drained.push((m.exporter.clone(), flows));
            }
        }
        for (exporter_name, flows) in drained {
            out.extend(self.export_flows(&exporter_name, &flows, now));
        }
        out
    }

    /// Build the export datagrams for `flows` via the named
    /// exporter: a template packet first when the template timeout
    /// elapsed, then one data packet per exporter. Updates the
    /// exporter's sequence number and counters.
    fn export_flows(&mut self, exporter_name: &str, flows: &[FlowEntry], now: Instant) -> Vec<UdpOut> {
        let idx = match self.exporters.iter().position(|e| e.name == exporter_name) {
            Some(i) => i,
            None => return Vec::new(), // monitor with no exporter: nothing to send to
        };
        let mut out = Vec::new();
        let template_due = match self.exporters[idx].last_template_sent {
            None => true,
            Some(t) => {
                now.duration_since(t)
                    >= Duration::from_secs(self.exporters[idx].template_timeout_secs)
            }
        };
        if template_due {
            let payload = match self.exporters[idx].protocol {
                ExportProtocol::NetflowV9 => encode_v9_template_packet(
                    self.exporters[idx].sequence,
                    self.exporters[idx].template_id,
                ),
                ExportProtocol::Ipfix => encode_ipfix_template_packet(
                    self.exporters[idx].sequence,
                    self.exporters[idx].template_id,
                ),
            };
            self.exporters[idx].sequence += 1;
            self.exporters[idx].last_template_sent = Some(now);
            self.exporters[idx].datagrams_sent += 1;
            out.push(UdpOut {
                dst: self.exporters[idx].destination,
                payload,
            });
        }
        let payload = match self.exporters[idx].protocol {
            ExportProtocol::NetflowV9 => encode_v9_data_packet(
                self.exporters[idx].sequence,
                self.exporters[idx].template_id,
                flows,
            ),
            ExportProtocol::Ipfix => encode_ipfix_data_packet(
                self.exporters[idx].sequence,
                self.exporters[idx].template_id,
                flows,
            ),
        };
        self.exporters[idx].sequence += 1;
        self.exporters[idx].datagrams_sent += 1;
        self.exporters[idx].flows_exported += flows.len() as u64;
        if let Some(m) = self.monitors.iter_mut().find(|m| m.exporter == exporter_name) {
            m.flows_exported += flows.len() as u64;
        }
        out.push(UdpOut {
            dst: self.exporters[idx].destination,
            payload,
        });
        out
    }

    /// `show flow exporter` / `show flow monitor` lines, from real
    /// state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for e in &self.exporters {
            lines.push(format!(
                "Flow Exporter {}: destination {} protocol {} datagrams {} flows {}",
                e.name,
                e.destination,
                match e.protocol {
                    ExportProtocol::NetflowV9 => "netflow-v9",
                    ExportProtocol::Ipfix => "ipfix",
                },
                e.datagrams_sent,
                e.flows_exported
            ));
        }
        for m in &self.monitors {
            lines.push(format!(
                "Flow Monitor {}: exporter {} cache {} flows, active {}s inactive {}s, exported {}",
                m.name,
                m.exporter,
                m.cache.len(),
                m.cache_active_secs,
                m.cache_inactive_secs,
                m.flows_exported
            ));
        }
        if self.exporters.is_empty() && self.monitors.is_empty() {
            lines.push("No flow exporters or monitors configured".to_string());
        }
        lines
    }

    /// `show running-config` lines for the FNF configuration.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = vec![
            "flow record FLOW-RECORD".to_string(),
            " match ipv4 source address".to_string(),
            " match ipv4 destination address".to_string(),
            " match transport source-port".to_string(),
            " match transport destination-port".to_string(),
            " match ip protocol".to_string(),
            " collect counter bytes".to_string(),
            " collect counter packets".to_string(),
        ];
        for e in &self.exporters {
            lines.push(format!("flow exporter {}", e.name));
            lines.push(format!(" destination {}", e.destination.ip()));
            lines.push(format!(" transport udp {}", e.destination.port()));
            lines.push(format!(
                " export-protocol {}",
                match e.protocol {
                    ExportProtocol::NetflowV9 => "netflow-v9",
                    ExportProtocol::Ipfix => "ipfix",
                }
            ));
            lines.push(format!(" template data timeout {}", e.template_timeout_secs));
            if e.source != 0 {
                lines.push(format!(" source {}", crate::format_ip(e.source)));
            }
        }
        for m in &self.monitors {
            lines.push(format!("flow monitor {}", m.name));
            lines.push(format!(" exporter {}", m.exporter));
            lines.push(format!(" cache timeout active {}", m.cache_active_secs));
            lines.push(format!(" cache timeout inactive {}", m.cache_inactive_secs));
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// NetFlow v9 / IPFIX wire encoding (RFC 3954 / RFC 7011)
// ---------------------------------------------------------------------------

/// The FNF record's information elements (RFC 7012): (element ID,
/// length). Field order is the template order and the data order.
pub const TEMPLATE_FIELDS: [(u16, u16); 7] = [
    (8, 4),  // sourceIPv4Address
    (12, 4), // destinationIPv4Address
    (7, 2),  // sourceTransportPort
    (11, 2), // destinationTransportPort
    (4, 1),  // protocolIdentifier
    (1, 4),  // octetDeltaCount
    (2, 4),  // packetDeltaCount
];

/// Length of one data record for the template above (19 bytes).
pub const DATA_RECORD_LEN: usize = 19;

/// Encode one flow as a data record (template field order).
pub fn encode_data_record(flow: &FlowEntry) -> Vec<u8> {
    let mut out = Vec::with_capacity(DATA_RECORD_LEN);
    out.extend_from_slice(&flow.key.src.to_be_bytes());
    out.extend_from_slice(&flow.key.dst.to_be_bytes());
    out.extend_from_slice(&flow.key.sport.to_be_bytes());
    out.extend_from_slice(&flow.key.dport.to_be_bytes());
    out.push(flow.key.proto);
    out.extend_from_slice(&(flow.bytes as u32).to_be_bytes());
    out.extend_from_slice(&(flow.packets as u32).to_be_bytes());
    out
}

/// Decode one data record into a [`FlowEntry`] (timestamps are
/// zeroed — the wire carries no per-flow timestamps in this record).
pub fn decode_data_record(data: &[u8]) -> Option<FlowEntry> {
    if data.len() < DATA_RECORD_LEN {
        return None;
    }
    let u32_at = |o: usize| u32::from_be_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
    let u16_at = |o: usize| u16::from_be_bytes([data[o], data[o + 1]]);
    let now = Instant::now();
    Some(FlowEntry {
        key: FlowKey {
            src: u32_at(0),
            dst: u32_at(4),
            sport: u16_at(8),
            dport: u16_at(10),
            proto: data[12],
        },
        bytes: u64::from(u32_at(13)),
        packets: u64::from(u32_at(17)),
        first_seen: now,
        last_seen: now,
    })
}

/// Encode a NetFlow v9 template set for `template_id` (RFC 3954
/// §6.1: FlowSet ID 0, template ID + field count + field specs).
pub fn encode_v9_template_set(template_id: u16) -> Vec<u8> {
    let mut set = Vec::new();
    set.extend_from_slice(&0u16.to_be_bytes()); // FlowSet ID 0 = template
    let len_pos = set.len();
    set.extend_from_slice(&0u16.to_be_bytes()); // length, patched below
    set.extend_from_slice(&template_id.to_be_bytes());
    set.extend_from_slice(&(TEMPLATE_FIELDS.len() as u16).to_be_bytes());
    for (id, len) in TEMPLATE_FIELDS {
        set.extend_from_slice(&id.to_be_bytes());
        set.extend_from_slice(&len.to_be_bytes());
    }
    let len = set.len() as u16;
    set[len_pos..len_pos + 2].copy_from_slice(&len.to_be_bytes());
    set
}

/// Encode a NetFlow v9 data set for `template_id` (RFC 3954 §6.2).
pub fn encode_v9_data_set(template_id: u16, flows: &[FlowEntry]) -> Vec<u8> {
    let mut set = Vec::new();
    set.extend_from_slice(&template_id.to_be_bytes());
    let len_pos = set.len();
    set.extend_from_slice(&0u16.to_be_bytes());
    for f in flows {
        set.extend_from_slice(&encode_data_record(f));
    }
    // Padding to a 4-byte boundary (RFC 3954 §6.2).
    while !set.len().is_multiple_of(4) {
        set.push(0);
    }
    let len = set.len() as u16;
    set[len_pos..len_pos + 2].copy_from_slice(&len.to_be_bytes());
    set
}

/// Encode a full NetFlow v9 packet (RFC 3954 §5.1 header: version
/// 9, count, sysUptime, unixSecs, sequence, sourceID) + `sets`.
pub fn encode_v9_packet(sequence: u32, sets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&9u16.to_be_bytes());
    let count: u16 = sets.len() as u16;
    out.extend_from_slice(&count.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // sysUptime (ms since boot; 0 = unset)
    out.extend_from_slice(&0u32.to_be_bytes()); // unixSecs (0 = unset)
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // sourceID
    for s in sets {
        out.extend_from_slice(s);
    }
    out
}

/// Encode a NetFlow v9 packet carrying only the template set.
pub fn encode_v9_template_packet(sequence: u32, template_id: u16) -> Vec<u8> {
    encode_v9_packet(sequence, &[encode_v9_template_set(template_id)])
}

/// Encode a NetFlow v9 packet carrying the data set for `flows`.
pub fn encode_v9_data_packet(sequence: u32, template_id: u16, flows: &[FlowEntry]) -> Vec<u8> {
    encode_v9_packet(sequence, &[encode_v9_data_set(template_id, flows)])
}

/// Encode an IPFIX template set (RFC 7011 §3.4.1: Set ID 2).
pub fn encode_ipfix_template_set(template_id: u16) -> Vec<u8> {
    let mut set = Vec::new();
    set.extend_from_slice(&2u16.to_be_bytes()); // Template Set
    let len_pos = set.len();
    set.extend_from_slice(&0u16.to_be_bytes());
    set.extend_from_slice(&template_id.to_be_bytes());
    set.extend_from_slice(&(TEMPLATE_FIELDS.len() as u16).to_be_bytes());
    for (id, len) in TEMPLATE_FIELDS {
        set.extend_from_slice(&id.to_be_bytes());
        set.extend_from_slice(&len.to_be_bytes());
    }
    let len = set.len() as u16;
    set[len_pos..len_pos + 2].copy_from_slice(&len.to_be_bytes());
    set
}

/// Encode an IPFIX data set for `template_id` (Set ID = template ID).
pub fn encode_ipfix_data_set(template_id: u16, flows: &[FlowEntry]) -> Vec<u8> {
    let mut set = Vec::new();
    set.extend_from_slice(&template_id.to_be_bytes());
    let len_pos = set.len();
    set.extend_from_slice(&0u16.to_be_bytes());
    for f in flows {
        set.extend_from_slice(&encode_data_record(f));
    }
    while !set.len().is_multiple_of(4) {
        set.push(0);
    }
    let len = set.len() as u16;
    set[len_pos..len_pos + 2].copy_from_slice(&len.to_be_bytes());
    set
}

/// Encode a full IPFIX message (RFC 7011 §3.1 header: version 10,
/// length, export time, sequence, observation domain ID) + `sets`.
pub fn encode_ipfix_packet(sequence: u32, sets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&10u16.to_be_bytes());
    let total: u16 = (16 + sets.iter().map(|s| s.len()).sum::<usize>()) as u16;
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // export time (0 = unset)
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // observation domain ID
    for s in sets {
        out.extend_from_slice(s);
    }
    out
}

/// Encode an IPFIX message carrying only the template set.
pub fn encode_ipfix_template_packet(sequence: u32, template_id: u16) -> Vec<u8> {
    encode_ipfix_packet(sequence, &[encode_ipfix_template_set(template_id)])
}

/// Encode an IPFIX message carrying the data set for `flows`.
pub fn encode_ipfix_data_packet(sequence: u32, template_id: u16, flows: &[FlowEntry]) -> Vec<u8> {
    encode_ipfix_packet(sequence, &[encode_ipfix_data_set(template_id, flows)])
}

/// A decoded NetFlow v9 / IPFIX packet: header fields plus the raw
/// sets, each as (set ID, set bytes after the 4-byte set header).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedPacket {
    /// 9 (NetFlow v9) or 10 (IPFIX).
    pub version: u16,
    /// Export sequence number.
    pub sequence: u32,
    /// Sets: (set ID, set content).
    pub sets: Vec<(u16, Vec<u8>)>,
}

/// Decode a NetFlow v9 packet or IPFIX message header + sets.
/// Returns `None` on any malformed input.
pub fn decode_packet(data: &[u8]) -> Option<DecodedPacket> {
    if data.len() < 16 {
        return None;
    }
    let version = u16::from_be_bytes([data[0], data[1]]);
    let sequence = match version {
        9 => {
            if data.len() < 20 {
                return None;
            }
            u32::from_be_bytes([data[12], data[13], data[14], data[15]])
        }
        10 => u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
        _ => return None,
    };
    let header_len = if version == 9 { 20 } else { 16 };
    let mut sets = Vec::new();
    let mut pos = header_len;
    while pos + 4 <= data.len() {
        let set_id = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let set_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        if set_len < 4 || pos + set_len > data.len() {
            return None;
        }
        sets.push((set_id, data[pos + 4..pos + set_len].to_vec()));
        pos += set_len;
    }
    Some(DecodedPacket {
        version,
        sequence,
        sets,
    })
}

/// Parse a template set's content into (template ID, field specs).
pub fn decode_template_set(content: &[u8]) -> Option<(u16, Vec<(u16, u16)>)> {
    if content.len() < 4 {
        return None;
    }
    let template_id = u16::from_be_bytes([content[0], content[1]]);
    let count = u16::from_be_bytes([content[2], content[3]]) as usize;
    if content.len() < 4 + count * 4 {
        return None;
    }
    let mut fields = Vec::with_capacity(count);
    for i in 0..count {
        let o = 4 + i * 4;
        fields.push((
            u16::from_be_bytes([content[o], content[o + 1]]),
            u16::from_be_bytes([content[o + 2], content[o + 3]]),
        ));
    }
    Some((template_id, fields))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn flow(src: u32, dst: u32) -> FlowEntry {
        let now = Instant::now();
        FlowEntry {
            key: FlowKey {
                src,
                dst,
                sport: 1234,
                dport: 80,
                proto: 6,
            },
            bytes: 1500,
            packets: 3,
            first_seen: now,
            last_seen: now,
        }
    }

    fn exporter(name: &str, proto: ExportProtocol) -> FlowExporter {
        FlowExporter::new(
            name,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 100)), 2055),
            proto,
        )
    }

    #[test]
    fn v9_template_data_roundtrip() {
        // Fixed byte vector: template packet decodes to the exact
        // field list, data packet decodes to the exact flow.
        let f = flow(0x0a00_0001, 0x0a00_0002);
        let tpl = encode_v9_template_packet(7, 256);
        let dec = decode_packet(&tpl).expect("template packet decodes");
        assert_eq!(dec.version, 9);
        assert_eq!(dec.sequence, 7);
        assert_eq!(dec.sets.len(), 1);
        assert_eq!(dec.sets[0].0, 0); // template FlowSet ID
        let (tid, fields) = decode_template_set(&dec.sets[0].1).unwrap();
        assert_eq!(tid, 256);
        assert_eq!(fields, TEMPLATE_FIELDS.to_vec());
        let data = encode_v9_data_packet(8, 256, &[f]);
        let dec2 = decode_packet(&data).expect("data packet decodes");
        assert_eq!(dec2.version, 9);
        assert_eq!(dec2.sequence, 8);
        assert_eq!(dec2.sets[0].0, 256);
        let back = decode_data_record(&dec2.sets[0].1).unwrap();
        assert_eq!(back.key, f.key);
        assert_eq!(back.bytes, 1500);
        assert_eq!(back.packets, 3);
        // Malformed input is rejected.
        assert!(decode_packet(&[]).is_none());
        assert!(decode_packet(&[0, 9, 0, 1]).is_none());
        assert!(decode_packet(&tpl[..10]).is_none());
    }

    #[test]
    fn ipfix_template_data_roundtrip() {
        let f = flow(0xc0a8_0101, 0x0808_0808);
        let tpl = encode_ipfix_template_packet(3, 257);
        let dec = decode_packet(&tpl).expect("IPFIX template decodes");
        assert_eq!(dec.version, 10);
        assert_eq!(dec.sequence, 3);
        assert_eq!(dec.sets[0].0, 2); // IPFIX Template Set ID
        let (tid, fields) = decode_template_set(&dec.sets[0].1).unwrap();
        assert_eq!(tid, 257);
        assert_eq!(fields, TEMPLATE_FIELDS.to_vec());
        let data = encode_ipfix_data_packet(4, 257, &[f]);
        let dec2 = decode_packet(&data).expect("IPFIX data decodes");
        assert_eq!(dec2.sets[0].0, 257);
        let back = decode_data_record(&dec2.sets[0].1).unwrap();
        assert_eq!(back.key.src, 0xc0a8_0101);
        assert_eq!(back.key.proto, 6);
        assert_eq!(back.bytes, 1500);
    }

    #[test]
    fn observe_export_ready_exports_real_flows_only() {
        let mut st = NetflowState::new();
        st.enabled = true;
        st.add_exporter(exporter("EXP1", ExportProtocol::NetflowV9));
        st.add_monitor(FlowMonitor::new("MON1", "EXP1"));
        // Nothing observed: export_ready returns nothing (no fake flows).
        let now = Instant::now();
        assert!(st.export_ready(now).is_empty());
        // Observe one real flow, export it, decode it back.
        st.observe(
            FlowKey {
                src: 0x0a00_0001,
                dst: 0x0a00_0002,
                sport: 1234,
                dport: 80,
                proto: 6,
            },
            1500,
            3,
            now,
        );
        assert_eq!(st.cached_flows(), 1);
        let outs = st.export_ready(now);
        assert_eq!(outs.len(), 2); // template + data
        assert_eq!(outs[0].dst.port(), 2055);
        let data = decode_packet(&outs[1].payload).unwrap();
        let back = decode_data_record(&data.sets[0].1).unwrap();
        assert_eq!(back.bytes, 1500);
        assert_eq!(back.packets, 3);
        assert_eq!(st.cached_flows(), 0); // drained
        // Observing the same key twice accumulates counters.
        st.observe(
            FlowKey {
                src: 0x0a00_0001,
                dst: 0x0a00_0002,
                sport: 1234,
                dport: 80,
                proto: 6,
            },
            500,
            1,
            now,
        );
        st.observe(
            FlowKey {
                src: 0x0a00_0001,
                dst: 0x0a00_0002,
                sport: 1234,
                dport: 80,
                proto: 6,
            },
            500,
            1,
            now,
        );
        let outs2 = st.export_ready(now);
        // The template was already sent 0 s ago, so this export
        // is data only (1 datagram, no template re-send).
        assert_eq!(outs2.len(), 1);
        let data2 = decode_packet(&outs2[0].payload).unwrap();
        let back2 = decode_data_record(&data2.sets[0].1).unwrap();
        assert_eq!(back2.bytes, 1000);
        assert_eq!(back2.packets, 2);
    }

    #[test]
    fn tick_expires_idle_flow_and_exports_it() {
        let mut st = NetflowState::new();
        st.enabled = true;
        st.add_exporter(exporter("EXP1", ExportProtocol::NetflowV9));
        st.add_monitor(FlowMonitor::new("MON1", "EXP1"));
        let t0 = Instant::now();
        st.observe(
            FlowKey {
                src: 0x0a00_0001,
                dst: 0x0a00_0002,
                sport: 53,
                dport: 53,
                proto: 17,
            },
            100,
            1,
            t0,
        );
        // Before the inactive timeout: nothing expires.
        assert!(st.tick(t0 + Duration::from_secs(5)).is_empty());
        assert_eq!(st.cached_flows(), 1);
        // After 15 s idle: the flow is exported and removed.
        let outs = st.tick(t0 + Duration::from_secs(16));
        assert_eq!(outs.len(), 2);
        assert_eq!(st.cached_flows(), 0);
    }

    #[test]
    fn disabled_state_observes_nothing() {
        let mut st = NetflowState::new(); // enabled = false
        st.add_monitor(FlowMonitor::new("MON1", "EXP1"));
        st.observe(
            FlowKey {
                src: 1,
                dst: 2,
                sport: 0,
                dport: 0,
                proto: 1,
            },
            64,
            1,
            Instant::now(),
        );
        assert_eq!(st.cached_flows(), 0);
    }

    #[test]
    fn save_and_show_lines_roundtrip_shape() {
        let mut st = NetflowState::new();
        st.enabled = true;
        st.add_exporter(exporter("EXP1", ExportProtocol::Ipfix));
        st.add_monitor(FlowMonitor::new("MON1", "EXP1"));
        let save = st.save_lines();
        assert!(save.iter().any(|l| l == "flow exporter EXP1"));
        assert!(save.iter().any(|l| l == " export-protocol ipfix"));
        assert!(save.iter().any(|l| l == " cache timeout active 60"));
        assert!(st.show_lines().iter().any(|l| l.contains("MON1")));
        assert_eq!(flavours(), &[Flavour::Iosxe]);
    }
}
