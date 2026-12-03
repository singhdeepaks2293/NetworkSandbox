//! Ring protection and active/backup link protection: Cisco REP,
//! ITU-T G.8032 ERPS, Cisco Flex Links / FlexLink+, and Aruba Smart Link.
//!
//! Plain data only (`std` + plain types): no dependency on
//! `crate::model::Switch`, so the integrator can embed [`RingState`] in
//! the switch model without a module cycle.  Port numbers are the
//! 1-based port indices used everywhere else in this crate.  Every
//! feature here is OFF by default: a default [`RingState`] holds no
//! segments, rings or pairs and forwards nothing differently.
//!
//! # REP — Resilient Ethernet Protocol (Cisco proprietary)
//!
//! REP is the ring protocol for a Catalyst-class switch: an STP
//! alternative that controls a group of ports connected in a segment,
//! guarantees one blocked port per VLAN while all links are up, and
//! unblocks it on a link failure.  Cisco tie-breaker §7 C12: REP is the
//! Catalyst ring protocol; ERPS (below) is the carrier/ME-class
//! protocol and is never a replacement for REP on Catalyst.
//!
//! Reference: Cisco, "Configuring Resilient Ethernet Protocol"
//! (Catalyst 9300/9400 L2 guides) and "Understand REP on Catalyst
//! 9000 Switches":
//! <https://www.cisco.com/c/en/us/support/docs/switches/catalyst-9300-series-switches/220717-understand-rep-on-catalyst-9000-switches.html>
//!
//! ```text
//! Segment: a chain of ports, each with a segment ID 1-1024.
//!   - Two user-configured edge ports per segment (primary + secondary).
//!   - A switch has at most two ports in the same segment; each segment
//!     port has exactly one external neighbour.
//!   - REP ports are TRUNK ports only; STP is disabled on REP ports.
//!   - Edge ports with no neighbour ("edge no-neighbour") make an OPEN
//!     segment; both edge ports on one switch make a RING segment.
//!   - While all ports are operational, one port per VLAN is blocked
//!     (the ALT port).  On a link failure all ports forward.
//!   - REP runs on a physical-link basis, not per VLAN: one hello for
//!     all VLANs.  VLAN load balancing is controlled by the primary
//!     edge port and needs a second ALT port.
//!   - On failure, Blocked Port Advertisement (BPA) messages go to a
//!     Cisco multicast address; devices not running REP drop them.
//!   - HFL (Hardware Flood Layer): to avoid the delay of relaying
//!     link-failure / VLAN-blocking notifications in software, REP
//!     floods them to a regular multicast address, flooded to the
//!     whole network (not just the segment); non-REP switches treat
//!     them as data.  Flooding is controlled by an administrative
//!     VLAN (`rep admin vlan [vlan-id] [segment id]`).
//!   - `rep preempt segment <id>` manually triggers VLAN load
//!     balancing on a segment.
//! ```
//!
//! LSL (Link Status Layer) PDUs are how REP neighbours discover each
//! other and detect link faults.  The report (§1.3 L2-13) quotes an LSL
//! destination of 0180.c200.0000 "per prior-phase notes — re-verify
//! before coding"; that value could NOT be re-verified against a Cisco
//! document in this run, and the LSL PDU body is Cisco-proprietary, so
//! this module deliberately provides NO LSL wire codec.  REP is
//! modelled as segment/port state plus the ALT-port election and
//! failure/recovery transitions; the integrator must not emit LSL
//! frames from this module until the framing is verified.  See
//! `INTEGRATION-ring-oam.md`.
//!
//! # ERPS — Ethernet Ring Protection Switching (ITU-T G.8032/Y.1344)
//!
//! The standard ring protocol for carrier / ME-class deployments.
//! Labelled carrier/ME-class here: on a Catalyst-class switch REP
//! (above) is the ring protocol (§7 C12).
//!
//! Reference: ITU-T G.8032/Y.1344 (Ethernet ring protection
//! switching); Cisco IOS XE carrier guide
//! <https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/cether/configuration/xe-3s/ce-xe-3s-book/ce-g8032-ering-pro.pdf>
//!
//! ```text
//! R-APS (Ring Automatic Protection Switching) messages on a dedicated
//! R-APS channel VLAN; data and ring control traffic are separated.
//!   - One link is the Ring Protection Link (RPL).  The RPL Owner
//!     blocks its RPL port in the idle state; the RPL Neighbour
//!     (optional, G.8032 v2) also blocks its port.
//!   - States: NR (No Request, idle), SF (Signal Fail), MS (Manual
//!     Switch), FS (Forced Switch), WTR (Wait To Restore).  v2 adds
//!     WTB (Wait To Block); this module records WTB in the state
//!     machine notes but the implemented states are the five above.
//!   - On a failure the two adjacent nodes block towards the fault
//!     and send R-APS(SF) both ways round the ring; the RPL owner
//!     unblocks the RPL.  Design target: < 50 ms for <= 16 nodes /
//!     <= 1200 km.  Minimum 3 nodes per ring.
//!   - Timers (verified against G.8032 vendor guides, H3C/Allied
//!     Telesis): WTR default 5 min (range 1-12 min), Guard default
//!     500 ms (range 10 ms-2 s), Hold-off default 0 (range 0-10 s in
//!     100 ms steps).  Revertive by default.
//!   - R-APS transmission: 3 frames burst on a change, then one
//!     every 5 s.  R-APS MEL (Maintenance Entity Group Level)
//!     default 7 (range 0-7).
//!   - v1 single ring; v2 multi-ring / ladder (sub-rings).
//! ```
//!
//! R-APS PDU (verified outer frame, G.8032 §10.3 Figure 10-2):
//!
//! ```text
//!   dst 01:19:A7:00:00:<ring-id> (v1: always ...:01, the default
//!        ring ID; v2: last octet is the ring ID)
//!   src (node MAC) | EtherType 0x8902
//!   MEL (3 bits) + Version (1) | OpCode 40 | Flags 0x00
//!   TLV Offset 32 | R-APS Specific Information (32 octets)
//!   [optional TLVs, otherwise End TLV 0]
//! ```
//!
//! The 32-octet specific-information block carries the Request/State
//! field and the Node ID (the sending node's MAC).  Its exact bit
//! layout (Request in the high nibble, Status bits for RPL-Blocked /
//! Do-Not-Flush) is MODELLED here, not re-verified against the
//! G.8032 §10.3 text in this run: byte 0 = (request << 4) | status,
//! bytes 1..7 = Node ID, bytes 7..32 = zero.  The request codes
//! (NR 1111, FS 1101, SF 1011, MS 0111) are the standard values.
//! Treat the inner bytes as modelled; the outer frame above is
//! verified.  Round-trip tests cover this module's own layout only.
//!
//! # Flex Links / FlexLink+ (Cisco proprietary)
//!
//! An active/backup port pair with no STP on the pair: the backup
//! forwards only when the active fails.  No protocol PDUs — the pair
//! is local switch state.  FlexLink+ adds VLAN load balancing (some
//! VLANs blocked on the active, forwarded on the backup) and
//! preemption (modes `off` / `forced` / `bandwidth`; preemption is
//! OFF unless configured).  Reference: Cisco Catalyst 9300 L2 guide
//! 26.x ch. 14 (FlexLink+).
//!
//! # Smart Link (Aruba/HPE proprietary, modelled)
//!
//! Aruba's active/backup link protection, the functional equivalent
//! of Flex Links.  Reference: Aruba AOS-CX 10.14 Smart Link guide.
//! A Smart Link group carries a protected-VLAN list.  Per the
//! report (§1.3 L2-16/L2-17) a Smart Link group CANNOT share a port
//! with ERPS or with Loop Protect — [`smart_link_conflicts`] checks
//! that.  No PDUs: local state only, software-modelled.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::{BTreeMap, BTreeSet};

/// Format a MAC address as `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

// ===========================================================================
// REP
// ===========================================================================

/// Smallest legal REP segment ID.
pub const REP_SEGMENT_ID_MIN: u16 = 1;
/// Largest legal REP segment ID.
pub const REP_SEGMENT_ID_MAX: u16 = 1024;
/// A switch has at most two ports in the same REP segment.
pub const REP_MAX_PORTS_PER_SEGMENT_PER_SWITCH: usize = 2;

/// Is `id` a legal REP segment ID (1-1024)?
pub fn rep_segment_id_valid(id: u16) -> bool {
    (REP_SEGMENT_ID_MIN..=REP_SEGMENT_ID_MAX).contains(&id)
}

/// One port in a REP segment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepPort {
    /// `"edge"`, `"edge-no-neighbour"` or `"standard"`.
    pub role: String,
    /// `"forwarding"`, `"blocked"` (the ALT port) or `"failed"`.
    pub state: String,
    /// This port is the segment's primary edge port (controls VLAN
    /// load balancing).  At most one port per segment.
    pub is_primary_edge: bool,
    /// MAC of the REP neighbour on this link, once an LSL hello has
    /// been seen.  Never invented: `None` until a real neighbour
    /// is observed.
    pub neighbour_mac: Option<[u8; 6]>,
    /// Link operational (distinct from the REP forwarding state:
    /// a failed link forces `state == "failed"`).
    pub link_up: bool,
}

impl RepPort {
    /// Is this an edge port (either flavour)?
    pub fn is_edge(&self) -> bool {
        self.role == "edge" || self.role == "edge-no-neighbour"
    }

    /// Is this port the blocked (ALT) port?
    pub fn is_blocked(&self) -> bool {
        self.state == "blocked"
    }

    /// Is this port forwarding?
    pub fn is_forwarding(&self) -> bool {
        self.state == "forwarding"
    }
}

/// One REP segment.
#[derive(Clone, Debug, Default)]
pub struct RepSegment {
    pub id: u16,
    /// Segment ports, keyed by port index.  At most two per switch.
    pub ports: BTreeMap<usize, RepPort>,
    /// VLAN load balancing enabled (controlled by the primary edge
    /// port; needs a second ALT port).
    pub vlan_load_balancing: bool,
    /// HFL administrative VLAN for this segment (`rep admin vlan`).
    /// `None` means the global admin VLAN applies.
    pub admin_vlan: Option<u16>,
    /// The currently elected ALT (blocked) port, if any.  `None`
    /// while a link is failed (all ports forward).
    pub alternate_port: Option<usize>,
    /// Preemption delay in seconds for VLAN load balancing, if
    /// configured.  `None` = no preemption delay configured.
    pub preempt_delay_secs: Option<u32>,
}

impl RepSegment {
    /// The segment is OPEN when it has an edge port with no
    /// neighbour; otherwise it is a RING segment (both edge ports
    /// on one switch, or edge ports joined through the network).
    /// A segment with no edge-no-neighbour port is treated as a
    /// ring segment once it has two edge ports.
    pub fn is_open(&self) -> bool {
        self.ports.values().any(|p| p.role == "edge-no-neighbour")
    }

    /// Is the segment healthy (every configured port link-up)?
    pub fn all_links_up(&self) -> bool {
        !self.ports.is_empty() && self.ports.values().all(|p| p.link_up)
    }

    /// Elect the ALT (blocked) port.
    ///
    /// MODELLED deterministic tie-break, not Cisco's election rule:
    /// the operational non-edge port with the lowest port index
    /// becomes ALT; edge ports are never ALT.  Cisco's exact ALT
    /// election rule was not verified in this run, so the election
    /// is explicit and reproducible rather than claimed to be
    /// Cisco's.  Returns the elected port, or `None` when no
    /// candidate exists (or a link is failed — then all ports
    /// forward and there is no ALT port).
    pub fn elect_alternate(&mut self) -> Option<usize> {
        if !self.all_links_up() {
            self.alternate_port = None;
            return None;
        }
        let elected = self
            .ports
            .iter()
            .filter(|(_, p)| !p.is_edge() && p.link_up)
            .map(|(idx, _)| *idx)
            .min();
        self.alternate_port = elected;
        for (idx, p) in self.ports.iter_mut() {
            p.state = if Some(*idx) == elected {
                "blocked".to_string()
            } else {
                "forwarding".to_string()
            };
        }
        elected
    }

    /// A link in the segment failed: the ALT port unblocks so all
    /// ports forward (REP fast convergence).  Returns `true` iff a
    /// *different* port was unblocked as the ALT port by this call
    /// (when the failed port itself was the ALT port, nothing is
    /// unblocked — it was already blocked, and is now failed).
    pub fn on_link_failure(&mut self, port: usize) -> bool {
        let alt = self.alternate_port.take();
        if let Some(p) = self.ports.get_mut(&port) {
            p.link_up = false;
            p.state = "failed".to_string();
        }
        match alt {
            Some(a) if a != port => {
                if let Some(p) = self.ports.get_mut(&a) {
                    p.state = "forwarding".to_string();
                }
                true
            }
            _ => false,
        }
    }

    /// A failed link recovered: mark it up and re-elect the ALT
    /// port.  Returns the re-elected ALT port, if any.
    pub fn on_link_recovered(&mut self, port: usize) -> Option<usize> {
        if let Some(p) = self.ports.get_mut(&port) {
            p.link_up = true;
            p.state = "forwarding".to_string();
        }
        self.elect_alternate()
    }

    /// STP is always disabled on REP ports (Cisco).
    pub fn stp_disabled_on_ports(&self) -> bool {
        true
    }
}

/// All REP state for the switch.
#[derive(Clone, Debug, Default)]
pub struct RepState {
    /// REP enabled globally.  `false` by default.
    pub enabled: bool,
    /// Segments, keyed by segment ID (1-1024).
    pub segments: BTreeMap<u16, RepSegment>,
    /// Global HFL administrative VLAN (`rep admin vlan`).
    pub admin_vlan: Option<u16>,
}

impl RepState {
    /// The segment `id`, if configured.
    pub fn segment(&self, id: u16) -> Option<&RepSegment> {
        self.segments.get(&id)
    }

    /// The segment a port belongs to, if any.
    pub fn segment_for_port(&self, port: usize) -> Option<u16> {
        self.segments
            .iter()
            .find(|(_, s)| s.ports.contains_key(&port))
            .map(|(id, _)| *id)
    }

    /// Is `port` a REP port (in any segment)?
    pub fn is_rep_port(&self, port: usize) -> bool {
        self.segment_for_port(port).is_some()
    }
}

// ===========================================================================
// ERPS / G.8032
// ===========================================================================

/// R-APS destination MAC base: `01:19:A7:00:00:01`.  The last octet
/// is the ring ID (v1: always 1; v2: the ring ID).
pub const ERPS_RAPS_DST_BASE: [u8; 6] = [0x01, 0x19, 0xa7, 0x00, 0x00, 0x01];
/// R-APS frames use the Ethernet OAM EtherType.
pub const ERPS_ETHERTYPE: u16 = 0x8902;
/// R-APS OpCode (G.8032 §10.3).
pub const ERPS_RAPS_OPCODE: u8 = 40;
/// R-APS PDU version transmitted by this edition of G.8032.
pub const ERPS_RAPS_VERSION: u8 = 1;
/// R-APS TLV Offset field value: 32 octets of specific information.
pub const ERPS_RAPS_TLV_OFFSET: u8 = 32;
/// R-APS MEL default (range 0-7).
pub const ERPS_MEL_DEFAULT: u8 = 7;
/// WTR default: 5 minutes (range 1-12 min).
pub const ERPS_WTR_DEFAULT_SECS: u32 = 300;
/// Guard timer default: 500 ms (range 10 ms-2 s).
pub const ERPS_GUARD_DEFAULT_MS: u32 = 500;
/// Hold-off timer default: 0 ms (range 0-10 s, 100 ms steps).
pub const ERPS_HOLD_OFF_DEFAULT_MS: u32 = 0;
/// R-APS burst on a state change: 3 frames, then one every 5 s.
pub const ERPS_RAPS_BURST_COUNT: u8 = 3;
/// R-APS steady-state period, seconds.
pub const ERPS_RAPS_PERIOD_SECS: u32 = 5;
/// Minimum nodes in an ERPS ring.
pub const ERPS_MIN_NODES: usize = 3;

/// R-APS request codes (high nibble of the Request/State octet):
/// No Request, Forced Switch, Signal Fail, Manual Switch.
pub const RAPS_REQ_NR: u8 = 0xF;
pub const RAPS_REQ_FS: u8 = 0xD;
pub const RAPS_REQ_SF: u8 = 0xB;
pub const RAPS_REQ_MS: u8 = 0x7;

/// R-APS status bits (low nibble of the Request/State octet).
/// MODELLED bit positions — see the module docs: the Request/State
/// field layout was not re-verified against G.8032 §10.3 text.
pub const RAPS_STATUS_RB: u8 = 0x08; // RPL Blocked
pub const RAPS_STATUS_DNF: u8 = 0x04; // Do Not Flush

/// R-APS destination MAC for `ring_id` under `version`: v1 always
/// ends in 0x01 (the default ring ID); v2 carries the ring ID in
/// the last octet.
pub fn raps_dst(ring_id: u8, version: u8) -> [u8; 6] {
    let mut dst = ERPS_RAPS_DST_BASE;
    if version >= 2 {
        dst[5] = ring_id;
    }
    dst
}

/// Name of an R-APS request code, or `"unknown"`.
pub fn raps_request_name(code: u8) -> &'static str {
    match code {
        RAPS_REQ_NR => "NR",
        RAPS_REQ_FS => "FS",
        RAPS_REQ_SF => "SF",
        RAPS_REQ_MS => "MS",
        _ => "unknown",
    }
}

/// One decoded R-APS PDU (G.8032 §10.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RapsPdu {
    /// Maintenance Entity Group Level (0-7).
    pub mel: u8,
    /// Request code (high nibble): see `RAPS_REQ_*`.
    pub request: u8,
    /// Status bits (low nibble): see `RAPS_STATUS_*`.
    pub status: u8,
    /// Node ID of the sending node (its MAC).
    pub node_id: [u8; 6],
}

impl RapsPdu {
    /// Request name, e.g. `"NR"`, `"SF"`.
    pub fn request_name(&self) -> &'static str {
        raps_request_name(self.request)
    }

    /// Is the RPL Blocked (RB) status bit set?
    pub fn rpl_blocked(&self) -> bool {
        self.status & RAPS_STATUS_RB != 0
    }

    /// Is the Do-Not-Flush (DNF) status bit set?
    pub fn do_not_flush(&self) -> bool {
        self.status & RAPS_STATUS_DNF != 0
    }
}

/// Encode one R-APS PDU as a complete (untagged) Ethernet frame.
///
/// The caller (dataplane) tags the frame with the ring's R-APS
/// channel VLAN on egress.  The frame is padded to the 60-byte
/// Ethernet minimum.  Layout: dst, src, EtherType 0x8902, MEL +
/// Version, OpCode 40, Flags 0, TLV Offset 32, 32 octets of
/// specific information (Request/State, Node ID, zero padding),
/// End TLV 0.  The inner specific-information layout is MODELLED
/// (see module docs).
pub fn raps_encode(pdu: &RapsPdu, src_mac: [u8; 6], ring_id: u8, version: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(60);
    out.extend_from_slice(&raps_dst(ring_id, version));
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&ERPS_ETHERTYPE.to_be_bytes());
    out.push(((pdu.mel & 0x07) << 5) | (ERPS_RAPS_VERSION & 0x1f));
    out.push(ERPS_RAPS_OPCODE);
    out.push(0); // Flags
    out.push(ERPS_RAPS_TLV_OFFSET);
    // 32 octets of R-APS specific information (modelled layout).
    out.push(((pdu.request & 0x0f) << 4) | (pdu.status & 0x0f));
    out.extend_from_slice(&pdu.node_id);
    out.extend_from_slice(&[0u8; 25]);
    out.push(0); // End TLV
    if out.len() < 60 {
        out.resize(60, 0);
    }
    out
}

/// Decode an R-APS frame.  Returns `(pdu, ring_id)` on success, or
/// `None` for a wrong destination prefix / EtherType / OpCode /
/// version / TLV offset, or a truncated frame.  The ring ID comes
/// from the destination MAC's last octet.  Trailing padding after
/// the End TLV is ignored.
pub fn raps_decode(frame: &[u8]) -> Option<(RapsPdu, u8)> {
    if frame.len() < 14 + 4 + 32 + 1 {
        return None;
    }
    if frame[0..5] != ERPS_RAPS_DST_BASE[0..5] {
        return None;
    }
    let ring_id = frame[5];
    if u16::from_be_bytes([frame[12], frame[13]]) != ERPS_ETHERTYPE {
        return None;
    }
    let mel = (frame[14] >> 5) & 0x07;
    let version = frame[14] & 0x1f;
    if version != ERPS_RAPS_VERSION {
        return None;
    }
    if frame[15] != ERPS_RAPS_OPCODE {
        return None;
    }
    if frame[16] != 0 {
        return None; // Flags must be 0x00 in this edition
    }
    if frame[17] != ERPS_RAPS_TLV_OFFSET {
        return None;
    }
    let req_status = frame[18];
    let mut node_id = [0u8; 6];
    node_id.copy_from_slice(&frame[19..25]);
    // Byte 50 is the End TLV.
    if frame[50] != 0 {
        return None;
    }
    Some((
        RapsPdu {
            mel,
            request: (req_status >> 4) & 0x0f,
            status: req_status & 0x0f,
            node_id,
        },
        ring_id,
    ))
}

/// One ERPS ring (G.8032).
#[derive(Clone, Debug)]
pub struct ErpsRing {
    /// Ring ID (also the R-APS destination MAC last octet in v2).
    pub id: u16,
    /// G.8032 version: 1 (single ring) or 2 (multi-ring / ladder).
    pub version: u8,
    /// Dedicated R-APS channel VLAN.
    pub raps_vlan: u16,
    /// The two ring ports (port0 / port1).
    pub port0: usize,
    pub port1: usize,
    /// This node is the RPL Owner (blocks the RPL in idle state).
    pub rpl_owner: bool,
    /// This node is the RPL Neighbour (v2, optional; also blocks).
    pub rpl_neighbour: bool,
    /// Revertive mode: after repair + WTR, the RPL is blocked
    /// again.  Non-revertive stays in protection (RPL unblocked).
    pub revertive: bool,
    /// Ring state: `"NR"`, `"SF"`, `"MS"`, `"FS"` or `"WTR"`.
    pub state: String,
    /// Wait-to-Restore timer, seconds (default 300).
    pub wtr_secs: u32,
    /// Guard timer, milliseconds (default 500).
    pub guard_ms: u32,
    /// Hold-off timer, milliseconds (default 0).
    pub hold_off_ms: u32,
    /// R-APS MEL (default 7).
    pub mel: u8,
    /// The RPL is currently blocked (idle state).
    pub rpl_blocked: bool,
    /// This node's Node ID (MAC) carried in R-APS PDUs.
    pub node_id: [u8; 6],
}

impl Default for ErpsRing {
    fn default() -> Self {
        ErpsRing {
            id: 0,
            version: 2,
            raps_vlan: 0,
            port0: 0,
            port1: 0,
            rpl_owner: false,
            rpl_neighbour: false,
            revertive: true,
            state: "NR".to_string(),
            wtr_secs: ERPS_WTR_DEFAULT_SECS,
            guard_ms: ERPS_GUARD_DEFAULT_MS,
            hold_off_ms: ERPS_HOLD_OFF_DEFAULT_MS,
            mel: ERPS_MEL_DEFAULT,
            rpl_blocked: false,
            node_id: [0u8; 6],
        }
    }
}

impl ErpsRing {
    /// A ring with the verified G.8032 defaults filled in.  The
    /// RPL is blocked when this node is the RPL Owner (or
    /// Neighbour) and the ring starts in NR.
    pub fn with_defaults(
        id: u16,
        version: u8,
        raps_vlan: u16,
        port0: usize,
        port1: usize,
        node_id: [u8; 6],
    ) -> Self {
        let mut ring = ErpsRing {
            id,
            version,
            raps_vlan,
            port0,
            port1,
            node_id,
            ..Default::default()
        };
        ring.rpl_blocked = false; // set by the caller via rpl_owner
        ring
    }

    /// Is the ring in a protection state (traffic running the
    /// long way round, RPL unblocked)?
    pub fn in_protection(&self) -> bool {
        matches!(self.state.as_str(), "SF" | "MS" | "FS")
    }

    /// R-APS request code for the current state.
    pub fn raps_request_code(&self) -> u8 {
        match self.state.as_str() {
            "SF" => RAPS_REQ_SF,
            "MS" => RAPS_REQ_MS,
            "FS" => RAPS_REQ_FS,
            _ => RAPS_REQ_NR,
        }
    }

    /// Build the R-APS PDU this node would transmit now.
    pub fn current_raps(&self) -> RapsPdu {
        RapsPdu {
            mel: self.mel,
            request: self.raps_request_code(),
            status: if self.rpl_blocked { RAPS_STATUS_RB } else { 0 },
            node_id: self.node_id,
        }
    }

    /// Signal Fail on a ring link: adjacent nodes block towards
    /// the fault and the RPL owner unblocks the RPL.
    pub fn on_signal_fail(&mut self) {
        self.state = "SF".to_string();
        self.rpl_blocked = false;
    }

    /// The failed link recovered.  Revertive rings enter WTR (the
    /// RPL stays unblocked until the timer expires); non-revertive
    /// rings stay in protection with the RPL unblocked and move to
    /// NR without re-blocking.
    pub fn on_signal_recovered(&mut self) {
        if self.revertive {
            self.state = "WTR".to_string();
        } else {
            self.state = "NR".to_string();
        }
        self.rpl_blocked = false;
    }

    /// WTR timer expired with the link still healthy: the RPL
    /// owner blocks the RPL again and the ring returns to idle.
    /// Returns `true` iff the ring returned to idle NR.
    pub fn on_wtr_expired(&mut self) -> bool {
        if self.state != "WTR" {
            return false;
        }
        self.state = "NR".to_string();
        if self.rpl_owner || self.rpl_neighbour {
            self.rpl_blocked = true;
        }
        true
    }

    /// Manual Switch (operator command): enter MS protection.
    pub fn on_manual_switch(&mut self) {
        self.state = "MS".to_string();
        self.rpl_blocked = false;
    }

    /// Forced Switch (operator command, highest priority): enter FS.
    pub fn on_forced_switch(&mut self) {
        self.state = "FS".to_string();
        self.rpl_blocked = false;
    }

    /// Clear a manual/forced switch: back to NR, RPL blocked if
    /// this node owns it.
    pub fn clear_operator_switch(&mut self) {
        self.state = "NR".to_string();
        if self.rpl_owner || self.rpl_neighbour {
            self.rpl_blocked = true;
        }
    }
}

/// All ERPS state for the switch.
#[derive(Clone, Debug, Default)]
pub struct ErpsState {
    /// ERPS enabled globally.  `false` by default.
    pub enabled: bool,
    /// Rings, keyed by ring ID.
    pub rings: BTreeMap<u16, ErpsRing>,
}

impl ErpsState {
    /// The ring `id`, if configured.
    pub fn ring(&self, id: u16) -> Option<&ErpsRing> {
        self.rings.get(&id)
    }

    /// The ring a port belongs to, if any.
    pub fn ring_for_port(&self, port: usize) -> Option<u16> {
        self.rings
            .iter()
            .find(|(_, r)| r.port0 == port || r.port1 == port)
            .map(|(id, _)| *id)
    }
}

// ===========================================================================
// Flex Links / FlexLink+
// ===========================================================================

/// One Flex Links active/backup pair.  No PDUs: local state only.
#[derive(Clone, Debug, Default)]
pub struct FlexLinkPair {
    /// Active (primary) port index.
    pub active: usize,
    /// Backup port index.
    pub backup: usize,
    /// Preemption mode: `"off"`, `"forced"` or `"bandwidth"`.
    /// Default `"off"` (Cisco: preemption is off unless configured).
    pub preemption_mode: String,
    /// Preemption delay in seconds, if configured.
    pub preemption_delay_secs: Option<u32>,
    /// FlexLink+ VLAN load balancing enabled.
    pub vlan_load_balancing: bool,
    /// VLANs forwarded on the active port under load balancing.
    pub active_vlans: BTreeSet<u16>,
    /// VLANs forwarded on the backup port under load balancing.
    pub backup_vlans: BTreeSet<u16>,
    /// Which port is currently forwarding: `"active"` or `"backup"`.
    pub state: String,
    /// The active port's link is up.
    pub active_up: bool,
}

impl FlexLinkPair {
    /// Preemption mode, defaulting to `"off"`.
    pub fn preemption_mode_or_default(&self) -> &str {
        if self.preemption_mode.is_empty() {
            "off"
        } else {
            &self.preemption_mode
        }
    }

    /// Which port forwards traffic for `vlan`.
    ///
    /// With VLAN load balancing, a VLAN listed in `backup_vlans`
    /// forwards on the backup port and all other VLANs on the
    /// active port (while the active link is up).  Without load
    /// balancing, the port named by `state` forwards everything.
    /// Returns `None` when neither port can forward.
    pub fn forwarding_port(&self, vlan: u16) -> Option<usize> {
        if self.vlan_load_balancing && self.active_up {
            if self.backup_vlans.contains(&vlan) {
                return Some(self.backup);
            }
            if self.active_vlans.contains(&vlan) || self.active_vlans.is_empty() {
                return Some(self.active);
            }
            return Some(self.active);
        }
        match self.state.as_str() {
            "active" => Some(self.active),
            "backup" => Some(self.backup),
            _ => None,
        }
    }

    /// The active link failed: the backup takes over.
    pub fn on_active_down(&mut self) {
        self.active_up = false;
        self.state = "backup".to_string();
    }

    /// The active link recovered.  Preemption `forced` returns
    /// traffic to the active port; `off` (default) leaves traffic
    /// on the backup; `bandwidth` is modelled the same as `off`
    /// here — real bandwidth-based preemption compares link speeds,
    /// which this software model does not measure.
    pub fn on_active_up(&mut self) {
        self.active_up = true;
        if self.preemption_mode_or_default() == "forced" {
            self.state = "active".to_string();
        }
    }

    /// STP is always disabled on Flex Link ports (Cisco).
    pub fn stp_disabled(&self) -> bool {
        true
    }
}

// ===========================================================================
// Smart Link (Aruba, modelled)
// ===========================================================================

/// One Aruba Smart Link group.  No PDUs: local state only.
#[derive(Clone, Debug, Default)]
pub struct SmartLinkGroup {
    /// Group ID.
    pub id: u16,
    /// Active port index.
    pub active: usize,
    /// Standby port index.
    pub standby: usize,
    /// VLANs protected by this group.
    pub protected_vlans: BTreeSet<u16>,
    /// Which port is currently forwarding: `"active"` or `"standby"`.
    pub state: String,
    /// The active port's link is up.
    pub active_up: bool,
}

impl SmartLinkGroup {
    /// The port currently forwarding.
    pub fn forwarding_port(&self) -> Option<usize> {
        match self.state.as_str() {
            "active" => Some(self.active),
            "standby" => Some(self.standby),
            _ => None,
        }
    }

    /// The active link failed: the standby takes over.
    pub fn on_active_down(&mut self) {
        self.active_up = false;
        self.state = "standby".to_string();
    }

    /// The active link recovered: Smart Link returns traffic to
    /// the active port (preemption is the Aruba default behaviour
    /// for a recovered active link).
    pub fn on_active_up(&mut self) {
        self.active_up = true;
        self.state = "active".to_string();
    }
}

/// Smart Link cannot share a port with ERPS or with Loop Protect
/// (Aruba AOS-CX Smart Link guidelines).  Returns `true` iff `port`
/// is already used by ERPS or Loop Protect.
pub fn smart_link_conflicts(port: usize, erps_ports: &[usize], loop_protect_ports: &[usize]) -> bool {
    erps_ports.contains(&port) || loop_protect_ports.contains(&port)
}

// ===========================================================================
// Top-level ring state
// ===========================================================================

/// All ring / active-backup protection state for the switch.
#[derive(Clone, Debug, Default)]
pub struct RingState {
    pub rep: RepState,
    pub erps: ErpsState,
    /// Flex Link pairs, keyed by the active port index.
    pub flex_links: BTreeMap<usize, FlexLinkPair>,
    /// Smart Link groups, keyed by group ID.
    pub smart_links: BTreeMap<u16, SmartLinkGroup>,
}

impl RingState {
    /// Is any ring / link-protection feature enabled?
    pub fn any_enabled(&self) -> bool {
        self.rep.enabled || self.erps.enabled || !self.flex_links.is_empty() || !self.smart_links.is_empty()
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Ring protection: REP {} ERPS {}\n",
            if self.rep.enabled { "enabled" } else { "disabled" },
            if self.erps.enabled { "enabled" } else { "disabled" }
        ));
        if self.rep.segments.is_empty() {
            out.push_str("  REP segments: none\n");
        } else {
            for (id, s) in &self.rep.segments {
                let alt = s
                    .alternate_port
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string());
                out.push_str(&format!(
                    "  REP segment {} {} ports [{}] alt {} load-balancing {} admin-vlan {}\n",
                    id,
                    if s.is_open() { "open" } else { "ring" },
                    s.ports
                        .iter()
                        .map(|(p, rp)| format!("{}({}:{})", p, rp.role, rp.state))
                        .collect::<Vec<_>>()
                        .join(","),
                    alt,
                    if s.vlan_load_balancing { "on" } else { "off" },
                    s.admin_vlan
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "-".to_string())
                ));
            }
        }
        if self.erps.rings.is_empty() {
            out.push_str("  ERPS rings: none\n");
        } else {
            for (id, r) in &self.erps.rings {
                out.push_str(&format!(
                    "  ERPS ring {} v{} raps-vlan {} ports {}/{} state {} rpl {} wtr {}s guard {}ms hold-off {}ms\n",
                    id,
                    r.version,
                    r.raps_vlan,
                    r.port0,
                    r.port1,
                    if r.state.is_empty() { "-" } else { &r.state },
                    if r.rpl_owner {
                        "owner"
                    } else if r.rpl_neighbour {
                        "neighbour"
                    } else {
                        "none"
                    },
                    r.wtr_secs,
                    r.guard_ms,
                    r.hold_off_ms
                ));
            }
        }
        if self.flex_links.is_empty() {
            out.push_str("  Flex Links: none\n");
        } else {
            for f in self.flex_links.values() {
                out.push_str(&format!(
                    "  FlexLink active {} backup {} state {} preemption {} load-balancing {}\n",
                    f.active,
                    f.backup,
                    if f.state.is_empty() { "-" } else { &f.state },
                    f.preemption_mode_or_default(),
                    if f.vlan_load_balancing { "on" } else { "off" }
                ));
            }
        }
        if self.smart_links.is_empty() {
            out.push_str("  Smart Link groups: none\n");
        } else {
            for (id, g) in &self.smart_links {
                out.push_str(&format!(
                    "  SmartLink group {} active {} standby {} state {} protected-vlans [{}]\n",
                    id,
                    g.active,
                    g.standby,
                    if g.state.is_empty() { "-" } else { &g.state },
                    g.protected_vlans
                        .iter()
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
        }
        out
    }

    /// IOS-style configuration lines.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        if let Some(v) = self.rep.admin_vlan {
            lines.push(format!("rep admin vlan {}", v));
        }
        for (id, s) in &self.rep.segments {
            for (port, rp) in &s.ports {
                lines.push(format!("interface {}", port));
                let mut cmd = format!(" rep segment {}", id);
                if rp.is_edge() {
                    cmd.push_str(" edge");
                    if rp.role == "edge-no-neighbour" {
                        cmd.push_str(" no-neighbour");
                    }
                    if rp.is_primary_edge {
                        cmd.push_str(" primary");
                    }
                }
                lines.push(cmd);
            }
            if s.vlan_load_balancing {
                lines.push(format!("rep segment {} vlan load-balancing", id));
            }
            if let Some(v) = s.admin_vlan {
                lines.push(format!("rep admin vlan {} segment {}", v, id));
            }
        }
        for (id, r) in &self.erps.rings {
            lines.push(format!("erps ring {}", id));
            lines.push(format!(" version {}", r.version));
            lines.push(format!(" raps-vlan {}", r.raps_vlan));
            lines.push(format!(" port0 {}", r.port0));
            lines.push(format!(" port1 {}", r.port1));
            if r.rpl_owner {
                lines.push(" rpl owner".to_string());
            }
            if r.rpl_neighbour {
                lines.push(" rpl neighbour".to_string());
            }
            if !r.revertive {
                lines.push(" non-revertive".to_string());
            }
            lines.push(format!(" timer wtr {}", r.wtr_secs / 60));
            lines.push(format!(" timer guard {}", r.guard_ms));
            lines.push(format!(" timer hold-off {}", r.hold_off_ms));
        }
        for f in self.flex_links.values() {
            lines.push(format!("interface {}", f.active));
            lines.push(format!(
                " switchport backup interface {}",
                f.backup
            ));
            if f.vlan_load_balancing {
                lines.push(" switchport backup interface vlan load-balancing".to_string());
            }
            if f.preemption_mode_or_default() != "off" {
                lines.push(format!(
                    " switchport backup interface preemption mode {}",
                    f.preemption_mode_or_default()
                ));
            }
        }
        for (id, g) in &self.smart_links {
            lines.push(format!("smartlink group {}", id));
            lines.push(format!(" active {}", g.active));
            lines.push(format!(" standby {}", g.standby));
            if !g.protected_vlans.is_empty() {
                lines.push(format!(
                    " protected-vlans {}",
                    g.protected_vlans
                        .iter()
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const MAC_B: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];

    fn rep_segment() -> RepSegment {
        let mut s = RepSegment {
            id: 1,
            ..Default::default()
        };
        s.ports.insert(
            1,
            RepPort {
                role: "edge".to_string(),
                state: "forwarding".to_string(),
                is_primary_edge: true,
                neighbour_mac: Some(MAC_B),
                link_up: true,
            },
        );
        s.ports.insert(
            2,
            RepPort {
                role: "standard".to_string(),
                state: "forwarding".to_string(),
                is_primary_edge: false,
                neighbour_mac: Some(MAC_A),
                link_up: true,
            },
        );
        s.ports.insert(
            3,
            RepPort {
                role: "edge".to_string(),
                state: "forwarding".to_string(),
                is_primary_edge: false,
                neighbour_mac: Some(MAC_B),
                link_up: true,
            },
        );
        s
    }

    #[test]
    fn rep_segment_id_range() {
        assert!(!rep_segment_id_valid(0));
        assert!(rep_segment_id_valid(1));
        assert!(rep_segment_id_valid(1024));
        assert!(!rep_segment_id_valid(1025));
        assert_eq!(REP_MAX_PORTS_PER_SEGMENT_PER_SWITCH, 2);
    }

    #[test]
    fn rep_elect_alternate_blocks_one_non_edge_port() {
        let mut s = rep_segment();
        let alt = s.elect_alternate();
        assert_eq!(alt, Some(2), "only non-edge port is the ALT candidate");
        assert_eq!(s.alternate_port, Some(2));
        assert!(s.ports[&2].is_blocked());
        assert!(s.ports[&1].is_forwarding());
        assert!(s.ports[&3].is_forwarding());
        assert!(!s.is_open(), "no edge-no-neighbour port: ring segment");
        assert!(s.stp_disabled_on_ports());
    }

    #[test]
    fn rep_failure_unblocks_alt_and_recovery_reelects() {
        let mut s = rep_segment();
        s.elect_alternate();
        // Failure on a non-ALT port unblocks the ALT.
        assert!(s.on_link_failure(1), "ALT unblocked on failure");
        assert_eq!(s.alternate_port, None);
        assert_eq!(s.ports[&1].state, "failed");
        assert!(s.ports[&2].is_forwarding(), "ALT unblocked");
        assert!(s.ports[&3].is_forwarding());
        // Recovery re-elects the ALT port.
        let alt = s.on_link_recovered(1);
        assert_eq!(alt, Some(2));
        assert!(s.ports[&2].is_blocked());
    }

    #[test]
    fn rep_failure_of_alt_port_itself_unblocks_nothing() {
        let mut s = rep_segment();
        s.elect_alternate();
        assert!(!s.on_link_failure(2), "failed ALT needs no unblocking");
        assert_eq!(s.ports[&2].state, "failed");
        assert!(s.ports[&1].is_forwarding());
        assert!(s.ports[&3].is_forwarding());
        // Recovery re-elects the ALT port.
        let alt = s.on_link_recovered(2);
        assert_eq!(alt, Some(2));
        assert!(s.ports[&2].is_blocked());
    }

    #[test]
    fn rep_open_segment_detection() {
        let mut s = rep_segment();
        s.ports.get_mut(&1).unwrap().role = "edge-no-neighbour".to_string();
        assert!(s.is_open());
    }

    #[test]
    fn rep_state_lookups() {
        let mut state = RepState {
            enabled: true,
            ..Default::default()
        };
        state.segments.insert(1, rep_segment());
        assert!(state.is_rep_port(2));
        assert!(!state.is_rep_port(9));
        assert_eq!(state.segment_for_port(3), Some(1));
        assert_eq!(state.segment_for_port(9), None);
    }

    #[test]
    fn raps_dst_v1_vs_v2() {
        assert_eq!(raps_dst(7, 1), [0x01, 0x19, 0xa7, 0x00, 0x00, 0x01]);
        assert_eq!(raps_dst(7, 2), [0x01, 0x19, 0xa7, 0x00, 0x00, 0x07]);
        assert_eq!(raps_request_name(RAPS_REQ_NR), "NR");
        assert_eq!(raps_request_name(RAPS_REQ_SF), "SF");
        assert_eq!(raps_request_name(RAPS_REQ_FS), "FS");
        assert_eq!(raps_request_name(RAPS_REQ_MS), "MS");
    }

    #[test]
    fn raps_encode_decode_roundtrip() {
        let pdu = RapsPdu {
            mel: 7,
            request: RAPS_REQ_SF,
            status: RAPS_STATUS_RB,
            node_id: MAC_A,
        };
        let frame = raps_encode(&pdu, MAC_A, 1, 1);
        assert!(frame.len() >= 60);
        assert_eq!(&frame[0..6], &[0x01, 0x19, 0xa7, 0x00, 0x00, 0x01]);
        assert_eq!(&frame[6..12], &MAC_A);
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), 0x8902);
        assert_eq!(frame[14], (7 << 5) | 1, "MEL 7 + version 1");
        assert_eq!(frame[15], 40, "OpCode R-APS");
        assert_eq!(frame[16], 0, "Flags");
        assert_eq!(frame[17], 32, "TLV Offset");
        assert_eq!(frame[18], 0xb8, "SF request + RB status");
        assert_eq!(&frame[19..25], &MAC_A, "Node ID");
        assert_eq!(frame[50], 0, "End TLV");

        let (got, ring_id) = raps_decode(&frame).unwrap();
        assert_eq!(got, pdu);
        assert_eq!(ring_id, 1);
        assert_eq!(got.request_name(), "SF");
        assert!(got.rpl_blocked());
    }

    #[test]
    fn raps_decode_rejects_garbage() {
        let frame = raps_encode(
            &RapsPdu {
                mel: 7,
                request: RAPS_REQ_NR,
                status: RAPS_STATUS_RB,
                node_id: MAC_A,
            },
            MAC_A,
            1,
            1,
        );
        assert!(raps_decode(&[]).is_none());
        assert!(raps_decode(&frame[..30]).is_none());
        let mut bad = frame.clone();
        bad[0] = 0x02; // wrong destination prefix
        assert!(raps_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[15] = 1; // wrong OpCode (CCM, not R-APS)
        assert!(raps_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[17] = 31; // wrong TLV Offset
        assert!(raps_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[14] = (7 << 5) | 2; // wrong version
        assert!(raps_decode(&bad).is_none());
        // Trailing padding tolerated.
        let mut padded = frame.clone();
        padded.resize(100, 0);
        assert!(raps_decode(&padded).is_some());
    }

    #[test]
    fn erps_revertive_wtr_cycle() {
        let mut r = ErpsRing::with_defaults(1, 2, 100, 1, 2, MAC_A);
        r.rpl_owner = true;
        r.rpl_blocked = true;
        assert_eq!(r.wtr_secs, 300);
        assert_eq!(r.guard_ms, 500);
        assert_eq!(r.hold_off_ms, 0);
        assert_eq!(r.mel, 7);
        assert!(!r.in_protection());
        assert_eq!(r.raps_request_code(), RAPS_REQ_NR);

        r.on_signal_fail();
        assert_eq!(r.state, "SF");
        assert!(r.in_protection());
        assert!(!r.rpl_blocked, "RPL unblocked in protection");
        assert_eq!(r.raps_request_code(), RAPS_REQ_SF);

        r.on_signal_recovered();
        assert_eq!(r.state, "WTR", "revertive: wait-to-restore");
        assert!(!r.rpl_blocked);
        assert!(r.on_wtr_expired(), "WTR expiry returns to idle");
        assert_eq!(r.state, "NR");
        assert!(r.rpl_blocked, "RPL blocked again after WTR");
    }

    #[test]
    fn erps_non_revertive_stays_unblocked() {
        let mut r = ErpsRing::with_defaults(1, 2, 100, 1, 2, MAC_A);
        r.rpl_owner = true;
        r.revertive = false;
        r.on_signal_fail();
        r.on_signal_recovered();
        assert_eq!(r.state, "NR");
        assert!(!r.rpl_blocked, "non-revertive never re-blocks the RPL");
        assert!(!r.on_wtr_expired(), "no WTR running in non-revertive");
    }

    #[test]
    fn erps_operator_switch() {
        let mut r = ErpsRing::with_defaults(1, 1, 100, 1, 2, MAC_A);
        r.rpl_owner = true;
        r.rpl_blocked = true;
        r.on_manual_switch();
        assert_eq!(r.state, "MS");
        assert!(!r.rpl_blocked);
        r.on_forced_switch();
        assert_eq!(r.state, "FS");
        r.clear_operator_switch();
        assert_eq!(r.state, "NR");
        assert!(r.rpl_blocked);
    }

    #[test]
    fn flexlink_failover_and_preemption() {
        let mut f = FlexLinkPair {
            active: 1,
            backup: 2,
            state: "active".to_string(),
            active_up: true,
            ..Default::default()
        };
        assert_eq!(f.preemption_mode_or_default(), "off");
        assert_eq!(f.forwarding_port(10), Some(1));
        assert!(f.stp_disabled());

        f.on_active_down();
        assert_eq!(f.forwarding_port(10), Some(2));
        // Preemption off: recovery does NOT move traffic back.
        f.on_active_up();
        assert_eq!(f.forwarding_port(10), Some(2));
        // Preemption forced: recovery moves traffic back.
        f.preemption_mode = "forced".to_string();
        f.on_active_down();
        f.on_active_up();
        assert_eq!(f.forwarding_port(10), Some(1));
    }

    #[test]
    fn flexlink_vlan_load_balancing() {
        let mut f = FlexLinkPair {
            active: 1,
            backup: 2,
            vlan_load_balancing: true,
            state: "active".to_string(),
            active_up: true,
            ..Default::default()
        };
        f.backup_vlans.insert(20);
        f.backup_vlans.insert(30);
        assert_eq!(f.forwarding_port(10), Some(1));
        assert_eq!(f.forwarding_port(20), Some(2));
        assert_eq!(f.forwarding_port(30), Some(2));
        // On active failure everything goes via the backup.
        f.on_active_down();
        assert_eq!(f.forwarding_port(10), Some(2));
        assert_eq!(f.forwarding_port(20), Some(2));
    }

    #[test]
    fn smart_link_failover_and_conflicts() {
        let mut g = SmartLinkGroup {
            id: 1,
            active: 1,
            standby: 2,
            state: "active".to_string(),
            active_up: true,
            ..Default::default()
        };
        g.protected_vlans.insert(10);
        assert_eq!(g.forwarding_port(), Some(1));
        g.on_active_down();
        assert_eq!(g.forwarding_port(), Some(2));
        g.on_active_up();
        assert_eq!(g.forwarding_port(), Some(1));

        assert!(smart_link_conflicts(1, &[1, 5], &[]), "port in ERPS");
        assert!(smart_link_conflicts(3, &[], &[3]), "port in Loop Protect");
        assert!(!smart_link_conflicts(4, &[1, 5], &[3]));
    }

    #[test]
    fn default_ring_state_is_inert() {
        let s = RingState::default();
        assert!(!s.any_enabled());
        assert!(s.rep.segments.is_empty());
        assert!(s.erps.rings.is_empty());
        assert!(s.flex_links.is_empty());
        assert!(s.smart_links.is_empty());
        let show = s.show();
        assert!(show.contains("REP disabled"));
        assert!(show.contains("ERPS disabled"));
        assert!(s.save_lines().is_empty());
    }

    #[test]
    fn show_and_save_lines() {
        let mut s = RingState::default();
        s.rep.enabled = true;
        s.rep.admin_vlan = Some(100);
        s.rep.segments.insert(1, rep_segment());
        let mut ring = ErpsRing::with_defaults(1, 2, 200, 4, 5, MAC_A);
        ring.rpl_owner = true;
        s.erps.enabled = true;
        s.erps.rings.insert(1, ring);
        s.flex_links.insert(
            1,
            FlexLinkPair {
                active: 1,
                backup: 2,
                state: "active".to_string(),
                active_up: true,
                ..Default::default()
            },
        );
        let show = s.show();
        assert!(show.contains("REP segment 1 ring"));
        assert!(show.contains("ERPS ring 1 v2 raps-vlan 200"));
        assert!(show.contains("FlexLink active 1 backup 2"));
        let lines = s.save_lines();
        assert!(lines.iter().any(|l| l.contains("rep admin vlan 100")));
        assert!(lines.iter().any(|l| l.contains("rep segment 1 edge")));
        assert!(lines.iter().any(|l| l.contains("erps ring 1")));
        assert!(lines.iter().any(|l| l.contains("timer wtr 5")));
        assert!(lines
            .iter()
            .any(|l| l.contains("switchport backup interface 2")));
    }
}
