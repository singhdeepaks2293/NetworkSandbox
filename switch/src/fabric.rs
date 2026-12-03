//! Fabric technologies and stacking: SPB/SPBM, TRILL, FabricPath,
//! ACI, OVSDB-VXLAN, RFC 5549 underlay, and switch stacking.
//!
//! Rust only, `std` only. No dependency on `crate::model::Switch`
//! (the integrator wires this module into `model.rs` / `cli.rs` /
//! `features.rs`); plain types only, so there are no import cycles.
//!
//! What is real, what is modelled, and what is refused — read first:
//!
//! * SPB/SPBM (IEEE 802.1aq + 802.1ah PBB) — MODELLED control plane.
//!   State (B-VLANs, I-SIDs, L2/L3 VSNs, IS-IS adjacency records) is
//!   kept and validated, but no IS-IS PDUs are sent and no MAC-in-MAC
//!   frames are forwarded. Neighbours are only those explicitly
//!   configured; none are invented.
//! * TRILL (RFC 6325) — REAL wire format. `trill_encap` /
//!   `trill_decap` implement the RFC 6325 §3 TRILL header and the
//!   Ethernet encapsulation of §4.1, with round-trip tests. The IS-IS
//!   control plane behind it is modelled state only (adjacency and
//!   nickname records, no PDUs on the wire).
//! * FabricPath — NOT SUPPORTED, by design. Cisco documents FabricPath
//!   only for Nexus 7000/5000; it is not supported on Nexus 9000
//!   (report §7 C11). Enabling it returns an error with the exact
//!   message below; it is never a working fabric here.
//! * ACI — CONTROLLER-REQUIRED. Cisco ACI is an APIC-controlled
//!   policy fabric; without an APIC there is no fabric. This module
//!   records the (optional) APIC address and the intended
//!   leaf/spine roles, and always reports `controller-required`.
//!   Nothing here pretends an ACI fabric exists.
//! * OVSDB-VXLAN (RFC 7047) — MODELLED control-plane state: controller
//!   address, hardware-VTEP schema, logical switches and VTEP
//!   bindings. No JSON-RPC traffic is sent; no controller is contacted.
//! * RFC 5549 underlay — NOT SUPPORTED, by design. The Cisco Nexus
//!   9000 VXLAN guide lists the RFC 5549 underlay as unsupported
//!   (report §7 C18). Enabling it returns an error.
//! * Stacking (StackWise, StackWise Virtual, Juniper Virtual Chassis,
//!   Aruba VSF, FortiSwitch stacking) — MODELLED. Member roles,
//!   priorities, stack ports and master-election state are recorded
//!   for explicitly configured members only. No live members are
//!   invented, and no stack protocol runs.
//!
//! Frame formats
//! -------------
//! TRILL data frame on Ethernet (RFC 6325 §3.1, §4.1):
//! ```text
//! outer Ethernet (14): dst MAC | src MAC | EtherType 0x22F3
//! TRILL header   ( 6): V(2) R(2) M(1) Op-Length(5) Hop Count(6)
//!                      | Egress Nickname (16) | Ingress Nickname (16)
//!                      | Options (Op-Length * 4 bytes, if any)
//! inner Ethernet frame (as supplied)
//! ```
//! TRILL IS-IS frames use EtherType 0x22F4 instead of 0x22F3 and are
//! addressed to the All-IS-IS-RBridges multicast
//! 01-80-C2-00-00-41. Nicknames: 0x0000 is "not specified",
//! 0xFFC0–0xFFFF are reserved, so usable nicknames are
//! 0x0001–0xFFBF (RFC 6325 §3.7). Hop Count is 6 bits (§3.6): a
//! transit RBridge decrements it by at least 1 and drops the frame
//! at 0. RFC 6325 sets no numeric default hop count, so this module
//! has none either — the caller supplies one per frame (see
//! `TrillState::default_hop_count`, an `Option` with no default).
//!
//! PBB / MAC-in-MAC (IEEE 802.1ah, now in 802.1Q):
//! ```text
//! backbone Ethernet: B-DA | B-SA | B-VID tag (0x8100)
//! I-Tag: EtherType 0x88E7 | I-PCP(3) DEI(1) UCA(1) reserved(3)
//!        | I-SID (24 bits)   -- then the customer (C-MAC) frame
//! ```
//! I-SID validity (IEEE 802.1Q-2022 §3.108/§9.7, as typed in the
//! IEEE 802.1Q YANG `isid-type`): 0, 2–254 and 16777215 are
//! reserved; 255 is dedicated to the SPB protocol; usable service
//! I-SIDs are 1 and 255–16777214. `isid_valid` enforces exactly that.
//!
//! State machine / timers (Cisco values where Cisco is the reference)
//! ------------------------------------------------------------------
//! * SPB IS-IS: the IS-IS timers are the ordinary IS-IS ones —
//!   hello 10 s, hold 30 s (3x hello), DIS hello 3.3 s, LSP lifetime
//!   1200 s / refresh 900 s (report §2 L3-04). SPB adds IS-IS
//!   sub-TLVs (RFC 6329: SPB-MCID, SPB-Digest, SPB Base VLAN IDs,
//!   SPB Instance, SPBM Service Identifier) — modelled as fields,
//!   not encoded PDUs.
//! * TRILL nickname acquisition (RFC 6325 §3.7.3): a nickname is
//!   chosen (configured nicknames have priority, bit 0x80 of the
//!   8-bit priority-of-use field), advertised in an IS-IS TLV with
//!   default priority-of-use 0x40, and on a collision the RBridge
//!   with the numerically higher IS-IS System ID keeps it. Modelled
//!   here as `acquire_nickname` + `nickname_priority`.
//! * StackWise (Catalyst 9300): up to 8 members, member numbers
//!   1–8, priority 1–15 (default 1, higher wins), StackWise-480
//!   (480 Gbps) / 320 / 1T backplane, full-ring vs partial-ring.
//!   Election tie-breakers (Cisco Stacking/HA guide): the current
//!   active switch first, then highest priority, then —
//!   `elect_active` models incumbent-first, then highest priority,
//!   then lowest member number (the last step is the deterministic
//!   tie-break this model uses; Cisco's remaining tie-breakers are
//!   hardware/serial based and are not modelled).
//! * StackWise Virtual: exactly 2 members (1 active, 1 standby),
//!   front-panel SVL links; REP is NOT supported with StackWise
//!   Virtual (report §1 L2-13) — `validate` rejects it.
//! * Juniper Virtual Chassis: up to 10 members on EX4100/EX4200/
//!   EX4300/EX4400 (4 on EX2300/EX4650, 6 on EX3300 — model
//!   dependent, so `max_members` is a configurable field whose
//!   default 10 is the EX4200/EX4400 value); mastership priority
//!   0–255, default 128.
//! * Aruba VSF (AOS-CX): up to 10 members on CX 6300 (8 on 6200F —
//!   model dependent, default 10 is the CX 6300 value); front-panel
//!   VSF links, all links the same speed.
//! * FortiSwitch stacking (FortiSwitchOS 7.6.2): up to 4 homogeneous
//!   nodes (FS-624F / FS-648F, FPOE and non-FPOE must not mix),
//!   standalone switches only; MCLAG is NOT supported with stacking
//!   (report §4 F-04) — `validate` rejects it.
//!
//! References
//! ----------
//! * RFC 6325 (TRILL base protocol), RFC 6329 (IS-IS for 802.1aq),
//!   RFC 7047 (OVSDB), RFC 5549 (IPv4 NLRI with IPv6 next-hop).
//! * IEEE 802.1aq (SPB), IEEE 802.1ah / 802.1Q (PBB, I-SID).
//! * Cisco Catalyst 9300 Stacking/HA guide 26.x:
//!   https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/26-x/configuration_guide/stck_mgr_ha/b_26x_stck_mgr_ha_9300_cg.html
//! * Cisco FabricPath (Nexus 7000/5000 only):
//!   https://www.cisco.com/en/US/docs/switches/datacenter/sw/5_x/nx-os/fabricpath/configuration/guide/fp_switching.html
//! * Cisco ACI APIC NX-OS CLI guide 4.1:
//!   https://www.cisco.com/c/en/us/td/docs/switches/datacenter/aci/apic/sw/4-x/cli-configuration/Cisco-APIC-NX-OS-Style-CLI-Configuration-Guide-411/b-APIC-NXOS-CLI-User-Guide-411_chapter_010.html
//! * Fortinet FortiSwitch stacking 7.6.2:
//!   https://docs.fortinet.com/document/fortiswitch/7.6.2/fortiswitch-stacking-deployment-guide/903309
//! * Extreme Fabric Engine User Guide (SPB/Fabric Connect):
//!   https://documentation.extremenetworks.com/FABRICENGINE/SW/88/FabricEngineUserGuide/GUID-0E35FFED-1156-4870-9119-F7CA5AB64523.shtml

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Shared constants
// ---------------------------------------------------------------------------

/// TRILL data EtherType (RFC 6325 §3.1, IANA TRILL parameters).
pub const TRILL_DATA_ETHERTYPE: u16 = 0x22F3;
/// TRILL L2-IS-IS EtherType (RFC 6325 §4.2.3).
pub const TRILL_ISIS_ETHERTYPE: u16 = 0x22F4;
/// All-IS-IS-RBridges multicast (IANA TRILL parameters).
pub const TRILL_ALL_RBRIDGES_MAC: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x41];
/// Smallest usable TRILL nickname (RFC 6325 §3.7; 0x0000 = not specified).
pub const TRILL_NICKNAME_MIN: u16 = 0x0001;
/// Largest usable TRILL nickname (RFC 6325 §3.7; 0xFFC0–0xFFFF reserved).
pub const TRILL_NICKNAME_MAX: u16 = 0xFFBF;
/// Default TRILL nickname priority-of-use, bottom 7 bits (RFC 6325 §3.7.3).
pub const TRILL_NICKNAME_PRIORITY_DEFAULT: u8 = 0x40;
/// PBB I-Tag EtherType (IEEE 802.1ah).
pub const PBB_ITAG_ETHERTYPE: u16 = 0x88E7;
/// I-SID reserved for the SPB protocol itself (IEEE 802.1Q-2022).
pub const SPB_PROTOCOL_ISID: u32 = 255;
/// Largest I-SID value (24-bit field); 16777215 itself is reserved.
pub const ISID_MAX: u32 = 16_777_214;
/// OVSDB IANA TCP port (RFC 7047 §6).
pub const OVSDB_PORT: u16 = 6640;

/// Exact message returned when FabricPath is (refused to be) enabled.
/// Report §7 C11: FabricPath is not supported on Nexus 9000; the
/// migration path is VXLAN BGP EVPN.
pub const FABRICPATH_NOT_SUPPORTED: &str =
    "FabricPath is not supported on this Nexus-9000-class switch; use VXLAN BGP EVPN instead";

/// Message returned when an RFC 5549 underlay is (refused to be)
/// enabled. Report §7 C18: the Cisco Nexus 9000 VXLAN guide lists
/// the RFC 5549 underlay as unsupported.
pub const RFC5549_NOT_SUPPORTED: &str =
    "RFC 5549 underlay is not supported on this Nexus-9000-class switch; use an IPv4/IPv6 underlay instead";

/// Status reported for ACI while no APIC-controlled fabric exists.
pub const ACI_CONTROLLER_REQUIRED: &str =
    "ACI requires an APIC controller; no ACI fabric exists without one";

fn fmt_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn on_off(v: bool) -> &'static str {
    if v {
        "on"
    } else {
        "off"
    }
}

// ---------------------------------------------------------------------------
// SPB / SPBM (IEEE 802.1aq + 802.1ah)
// ---------------------------------------------------------------------------

/// One SPB service instance (VSN): an I-SID bound to a B-VLAN.
///
/// `kind` is `"l2"` (L2 VSN: a C-VLAN / customer service carried
/// MAC-in-MAC) or `"l3"` (L3 VSN: an IP VRF carried over SPBM).
/// `b_mac` is this switch's backbone MAC for the service, when
/// configured; it is never invented — `None` means unconfigured.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpbVsn {
    pub isid: u32,
    pub name: String,
    pub kind: String,
    pub bvlan: u16,
    pub b_mac: Option<[u8; 6]>,
}

/// One explicitly configured SPB IS-IS neighbour record.
///
/// MODELLED ONLY: this is a configuration record, not a discovered
/// adjacency. No IS-IS hello is sent and no adjacency is claimed
/// unless the operator configured this entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpbNeighbour {
    pub system_id: String,
    pub interface: String,
    /// `"up"` / `"down"` / `"configured"` — configured state only.
    pub state: String,
}

/// SPB/SPBM (Fabric Connect) modelled control-plane state.
///
/// All features are OFF by default: `enabled` is false and the
/// maps are empty until configured.
#[derive(Clone, Debug, Default)]
pub struct SpbState {
    pub enabled: bool,
    /// Backbone VLANs carrying SPBM traffic (each a VID 1–4094).
    /// No default B-VLAN is assumed: Extreme's typical 4051/4052
    /// are a vendor default, not an IEEE one, so they are not
    /// pre-filled here.
    pub b_vlans: Vec<u16>,
    /// I-SID -> VSN.
    pub vsns: BTreeMap<u32, SpbVsn>,
    /// Configured IS-IS neighbour records (modelled, see above).
    pub neighbours: BTreeMap<String, SpbNeighbour>,
    /// IS-IS hello interval, seconds. Default 10 (IS-IS, report L3-04).
    pub isis_hello_secs: u32,
    /// IS-IS hold time, seconds. Default 30 (3x hello).
    pub isis_hold_secs: u32,
    /// Equal-cost tree algorithm in use, e.g. `"low-path-id"`.
    /// Empty means unconfigured; no ECT default is assumed here
    /// (the 802.1aq ECT algorithm identifiers were not verified to
    /// a citable value in the research report).
    pub ect_algorithm: String,
}

impl SpbState {
    /// I-SID validity per IEEE 802.1Q-2022 `isid-type`: usable values
    /// are 1 and 255–16777214; 0, 2–254 and 16777215 are reserved.
    /// (255 itself is the SPB-protocol I-SID, not a service I-SID —
    /// `add_vsn` rejects it as a service for that reason.)
    pub fn isid_valid(isid: u32) -> bool {
        isid == 1 || (255..=ISID_MAX).contains(&isid)
    }

    pub fn new() -> Self {
        SpbState {
            isis_hello_secs: 10,
            isis_hold_secs: 30,
            ..Default::default()
        }
    }

    /// Add (or replace) a VSN. Rejects a reserved I-SID, the
    /// SPB-protocol I-SID 255 as a service, an out-of-range B-VLAN,
    /// and any kind other than `"l2"` / `"l3"`.
    pub fn add_vsn(&mut self, vsn: SpbVsn) -> Result<(), String> {
        if !Self::isid_valid(vsn.isid) {
            return Err(format!(
                "I-SID {} is reserved (usable: 1, 255-16777214)",
                vsn.isid
            ));
        }
        if vsn.isid == SPB_PROTOCOL_ISID {
            return Err("I-SID 255 is reserved for the SPB protocol, not a service".to_string());
        }
        if vsn.bvlan == 0 || vsn.bvlan > 4094 {
            return Err(format!("B-VLAN {} out of range 1-4094", vsn.bvlan));
        }
        if vsn.kind != "l2" && vsn.kind != "l3" {
            return Err(format!(
                "VSN kind must be \"l2\" or \"l3\", got {:?}",
                vsn.kind
            ));
        }
        self.vsns.insert(vsn.isid, vsn);
        Ok(())
    }

    pub fn lookup_vsn(&self, isid: u32) -> Option<&SpbVsn> {
        self.vsns.get(&isid)
    }

    pub fn show(&self) -> String {
        let mut out = String::from("SPB/SPBM (802.1aq + 802.1ah, modelled control plane)\n");
        out.push_str(&format!("  Enabled: {}\n", on_off(self.enabled)));
        out.push_str(&format!(
            "  IS-IS hello {}s hold {}s  ECT: {}\n",
            self.isis_hello_secs,
            self.isis_hold_secs,
            if self.ect_algorithm.is_empty() {
                "(unconfigured)"
            } else {
                &self.ect_algorithm
            }
        ));
        out.push_str(&format!(
            "  B-VLANs: {}\n",
            if self.b_vlans.is_empty() {
                "(none)".to_string()
            } else {
                self.b_vlans
                    .iter()
                    .map(|v| v.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        ));
        out.push_str(&format!("  VSNs: {}\n", self.vsns.len()));
        for v in self.vsns.values() {
            out.push_str(&format!(
                "    I-SID {} {} {} B-VLAN {}{}\n",
                v.isid,
                v.name,
                v.kind,
                v.bvlan,
                match v.b_mac {
                    Some(m) => format!(" B-MAC {}", fmt_mac(&m)),
                    None => String::new(),
                }
            ));
        }
        out.push_str(&format!(
            "  IS-IS neighbours (configured only): {}\n",
            self.neighbours.len()
        ));
        for n in self.neighbours.values() {
            out.push_str(&format!(
                "    {} via {} state {}\n",
                n.system_id, n.interface, n.state
            ));
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.enabled {
            return lines;
        }
        lines.push("spb enable".to_string());
        for v in &self.b_vlans {
            lines.push(format!("spb bvlan {}", v));
        }
        for v in self.vsns.values() {
            lines.push(format!(
                "spb vsn {} {} {} bvlan {}",
                v.isid, v.name, v.kind, v.bvlan
            ));
            if let Some(m) = v.b_mac {
                lines.push(format!("spb vsn {} b-mac {}", v.isid, fmt_mac(&m)));
            }
        }
        for n in self.neighbours.values() {
            lines.push(format!(
                "spb isis neighbour {} interface {}",
                n.system_id, n.interface
            ));
        }
        if !self.ect_algorithm.is_empty() {
            lines.push(format!("spb ect {}", self.ect_algorithm));
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// TRILL (RFC 6325) — real wire format
// ---------------------------------------------------------------------------

/// A TRILL header (RFC 6325 §3.1), without the outer Ethernet
/// EtherType. `version` must be 0; `op_length` is in units of
/// 4 octets (0 = no options, the only form `trill_encap` emits).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrillHeader {
    pub version: u8,
    pub multi_dest: bool,
    pub op_length: u8,
    pub hop_count: u8,
    pub egress_nickname: u16,
    pub ingress_nickname: u16,
}

impl TrillHeader {
    /// Encode the 6-byte TRILL header (RFC 6325 §3.1, Fig. 5).
    /// Byte 0: V(2) R(2) M(1) Op-Length-high(3); byte 1:
    /// Op-Length-low(2) Hop Count(6). R bits are zero.
    pub fn encode(&self) -> [u8; 6] {
        let op = self.op_length & 0x1f;
        let b0 = ((self.version & 0x03) << 6) | ((self.multi_dest as u8) << 3) | (op >> 2);
        let b1 = ((op & 0x03) << 6) | (self.hop_count & 0x3f);
        [
            b0,
            b1,
            (self.egress_nickname >> 8) as u8,
            self.egress_nickname as u8,
            (self.ingress_nickname >> 8) as u8,
            self.ingress_nickname as u8,
        ]
    }

    /// Decode a 6-byte TRILL header. Returns `None` when the
    /// version is not 0 (RFC 6325 §3.2: unrecognised versions MUST
    /// be silently discarded) or a nickname is reserved/unspecified.
    pub fn decode(bytes: &[u8]) -> Option<TrillHeader> {
        if bytes.len() < 6 {
            return None;
        }
        let version = (bytes[0] >> 6) & 0x03;
        if version != 0 {
            return None;
        }
        let multi_dest = bytes[0] & 0x08 != 0;
        let op_length = ((bytes[0] & 0x07) << 2) | ((bytes[1] >> 6) & 0x03);
        let hop_count = bytes[1] & 0x3f;
        let egress = u16::from_be_bytes([bytes[2], bytes[3]]);
        let ingress = u16::from_be_bytes([bytes[4], bytes[5]]);
        if !trill_nickname_valid(egress) || !trill_nickname_valid(ingress) {
            return None;
        }
        Some(TrillHeader {
            version,
            multi_dest,
            op_length,
            hop_count,
            egress_nickname: egress,
            ingress_nickname: ingress,
        })
    }
}

/// Usable TRILL nickname: 0x0001–0xFFBF (RFC 6325 §3.7).
/// 0x0000 means "not specified"; 0xFFC0–0xFFFF are reserved.
pub fn trill_nickname_valid(nickname: u16) -> bool {
    (TRILL_NICKNAME_MIN..=TRILL_NICKNAME_MAX).contains(&nickname)
}

/// Encapsulate an inner Ethernet frame in TRILL (RFC 6325 §4.1).
///
/// Layout: outer Ethernet (dst/src MAC + EtherType 0x22F3) +
/// 6-byte TRILL header (version 0, no options) + inner frame.
/// `hop_count` is masked to 6 bits; the caller supplies it —
/// RFC 6325 defines no numeric default, so there is no default
/// here. Returns `Err` on a reserved nickname.
pub fn trill_encap(
    inner_eth: &[u8],
    egress_nickname: u16,
    ingress_nickname: u16,
    hop_count: u8,
    multi_dest: bool,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
) -> Result<Vec<u8>, String> {
    if !trill_nickname_valid(egress_nickname) {
        return Err(format!(
            "egress nickname {:#06x} is reserved",
            egress_nickname
        ));
    }
    if !trill_nickname_valid(ingress_nickname) {
        return Err(format!(
            "ingress nickname {:#06x} is reserved",
            ingress_nickname
        ));
    }
    let header = TrillHeader {
        version: 0,
        multi_dest,
        op_length: 0,
        hop_count: hop_count & 0x3f,
        egress_nickname,
        ingress_nickname,
    };
    let mut frame = Vec::with_capacity(14 + 6 + inner_eth.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&TRILL_DATA_ETHERTYPE.to_be_bytes());
    frame.extend_from_slice(&header.encode());
    frame.extend_from_slice(inner_eth);
    Ok(frame)
}

/// Decapsulate a TRILL data frame.
///
/// Returns `(header, inner_eth_frame)` on success. Returns `None`
/// when the frame is too short, is not a TRILL data frame
/// (EtherType 0x22F3), has a non-zero version, has a reserved
/// nickname, or has hop count 0 (RFC 6325 §3.6: drop at 0).
/// Header options, when present (`op_length` > 0), are skipped
/// (each unit is 4 octets) and are not interpreted.
pub fn trill_decap(frame: &[u8]) -> Option<(TrillHeader, Vec<u8>)> {
    if frame.len() < 20 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != TRILL_DATA_ETHERTYPE {
        return None;
    }
    let header = TrillHeader::decode(&frame[14..20])?;
    if header.hop_count == 0 {
        return None;
    }
    let options_len = header.op_length as usize * 4;
    let inner_start = 20 + options_len;
    if frame.len() < inner_start {
        return None;
    }
    Some((header, frame[inner_start..].to_vec()))
}

/// Transit-RBridge hop-count step (RFC 6325 §3.6): decrement by
/// exactly 1; `None` when the hop count is already 0 (drop).
pub fn trill_forward(header: &TrillHeader) -> Option<TrillHeader> {
    if header.hop_count == 0 {
        return None;
    }
    let mut next = *header;
    next.hop_count -= 1;
    Some(next)
}

/// One RBridge in the TRILL campus (modelled IS-IS record).
///
/// `priority` is the nickname priority-of-use (RFC 6325 §3.7.3):
/// bit 0x80 set means the nickname was configured; the bottom
/// 7 bits default to 0x40. `configured` records whether the
/// nickname was explicitly configured (priority bit 0x80).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrillRbridge {
    pub nickname: u16,
    pub system_id: String,
    pub priority: u8,
    pub configured: bool,
}

/// TRILL modelled control-plane state (IS-IS adjacency / nickname
/// records only — the wire format lives in the free functions
/// above). `default_hop_count` is `None` by default: RFC 6325
/// sets no numeric default hop count, so none is assumed.
#[derive(Clone, Debug, Default)]
pub struct TrillState {
    pub enabled: bool,
    pub local_nickname: Option<u16>,
    pub rbridges: BTreeMap<u16, TrillRbridge>,
    pub default_hop_count: Option<u8>,
    /// Distribution-tree root nicknames for multi-destination
    /// frames (M = 1). Keys are tree nicknames, values are the
    /// root RBridge nickname.
    pub trees: BTreeMap<u16, u16>,
}

impl TrillState {
    /// Acquire a nickname for this RBridge (RFC 6325 §3.7.3).
    /// Rejects reserved nicknames and nicknames already held by
    /// another RBridge in the modelled campus. A configured
    /// nickname gets priority 0x80 | 0x40; an auto-selected one
    /// gets 0x40. This model does not invent a random selection:
    /// the caller supplies the nickname to acquire.
    pub fn acquire_nickname(&mut self, nickname: u16, configured: bool) -> Result<(), String> {
        if !trill_nickname_valid(nickname) {
            return Err(format!("nickname {:#06x} is reserved", nickname));
        }
        if let Some(other) = self.rbridges.get(&nickname) {
            if other.system_id != "local" {
                return Err(format!(
                    "nickname {:#06x} already held by {}",
                    nickname, other.system_id
                ));
            }
        }
        let priority = if configured { 0x80 | 0x40 } else { 0x40 };
        self.rbridges.insert(
            nickname,
            TrillRbridge {
                nickname,
                system_id: "local".to_string(),
                priority,
                configured,
            },
        );
        self.local_nickname = Some(nickname);
        Ok(())
    }

    /// Nickname priority-of-use for a held nickname, or `None`.
    pub fn nickname_priority(&self, nickname: u16) -> Option<u8> {
        self.rbridges.get(&nickname).map(|r| r.priority)
    }

    pub fn show(&self) -> String {
        let mut out = String::from("TRILL (RFC 6325, real wire format; modelled IS-IS)\n");
        out.push_str(&format!("  Enabled: {}\n", on_off(self.enabled)));
        out.push_str(&format!(
            "  Local nickname: {}\n",
            match self.local_nickname {
                Some(n) => format!("{:#06x}", n),
                None => "(none)".to_string(),
            }
        ));
        out.push_str(&format!(
            "  Default hop count: {}\n",
            match self.default_hop_count {
                Some(h) => h.to_string(),
                // No RFC default — say so rather than inventing one.
                None => "(none — RFC 6325 sets no default; supply per frame)".to_string(),
            }
        ));
        out.push_str(&format!("  RBridges: {}\n", self.rbridges.len()));
        for r in self.rbridges.values() {
            out.push_str(&format!(
                "    {:#06x} system {} priority {:#04x} {}\n",
                r.nickname,
                r.system_id,
                r.priority,
                if r.configured { "configured" } else { "auto" }
            ));
        }
        out.push_str(&format!("  Distribution trees: {}\n", self.trees.len()));
        for (tree, root) in &self.trees {
            out.push_str(&format!("    tree {:#06x} root {:#06x}\n", tree, root));
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.enabled {
            return lines;
        }
        lines.push("trill enable".to_string());
        if let Some(n) = self.local_nickname {
            lines.push(format!("trill nickname {:#06x}", n));
        }
        if let Some(h) = self.default_hop_count {
            lines.push(format!("trill hop-count {}", h));
        }
        for (tree, root) in &self.trees {
            lines.push(format!("trill tree {:#06x} root {:#06x}", tree, root));
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// FabricPath — NOT SUPPORTED (report §7 C11)
// ---------------------------------------------------------------------------

/// FabricPath state: there is none to keep. The struct exists so
/// the feature registry and CLI have something to point at, and so
/// `show()` can print the refusal in the same place as the other
/// fabrics. `enabled` can never become true through this module.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FabricPathState {
    pub enabled: bool,
}

impl FabricPathState {
    /// Always fails: FabricPath is not supported on this
    /// Nexus-9000-class switch. The error string is
    /// `FABRICPATH_NOT_SUPPORTED`, verbatim.
    pub fn enable(&mut self) -> Result<(), String> {
        Err(FABRICPATH_NOT_SUPPORTED.to_string())
    }

    pub fn show(&self) -> String {
        format!(
            "FabricPath: NOT SUPPORTED\n  {}\n",
            FABRICPATH_NOT_SUPPORTED
        )
    }

    pub fn save_lines(&self) -> Vec<String> {
        // Nothing to save: the feature cannot be enabled.
        Vec::new()
    }
}

// ---------------------------------------------------------------------------
// ACI — controller-required (no APIC, no fabric)
// ---------------------------------------------------------------------------

/// ACI modelled intent only. `apic` is the configured APIC
/// address (if any); `leaf_role` / `spine_role` record which role
/// this switch would take *if* an APIC adopted it. No fabric
/// state is ever claimed: `fabric_up()` is always false.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AciState {
    pub enabled: bool,
    pub apic: Option<String>,
    pub leaf_role: bool,
    pub spine_role: bool,
    pub tenant: String,
}

impl AciState {
    /// Always false: without an APIC there is no ACI fabric, and
    /// this model never establishes one.
    pub fn fabric_up(&self) -> bool {
        false
    }

    /// Human-readable status: always controller-required.
    pub fn status(&self) -> String {
        match &self.apic {
            Some(apic) => format!(
                "{} (APIC {} configured, fabric not established)",
                ACI_CONTROLLER_REQUIRED, apic
            ),
            None => format!("{} (no APIC configured)", ACI_CONTROLLER_REQUIRED),
        }
    }

    pub fn show(&self) -> String {
        let mut out = String::from("ACI (Cisco APIC-controlled policy fabric)\n");
        out.push_str(&format!("  Status: {}\n", self.status()));
        out.push_str(&format!("  Enabled flag: {}\n", on_off(self.enabled)));
        out.push_str(&format!(
            "  APIC: {}\n",
            self.apic.as_deref().unwrap_or("(none)")
        ));
        out.push_str(&format!(
            "  Roles: leaf={} spine={} tenant={}\n",
            on_off(self.leaf_role),
            on_off(self.spine_role),
            if self.tenant.is_empty() {
                "(none)"
            } else {
                &self.tenant
            },
        ));
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(apic) = &self.apic {
            lines.push(format!("aci apic {}", apic));
        }
        if self.leaf_role {
            lines.push("aci role leaf".to_string());
        }
        if self.spine_role {
            lines.push("aci role spine".to_string());
        }
        if !self.tenant.is_empty() {
            lines.push(format!("aci tenant {}", self.tenant));
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// OVSDB-VXLAN (RFC 7047) — modelled control-plane state
// ---------------------------------------------------------------------------

/// One OVSDB logical switch (hardware-VTEP schema): a VXLAN
/// segment as the controller sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OvsdbLogicalSwitch {
    pub name: String,
    pub vni: u32,
    pub vlan: u16,
    /// Replication mode for BUM traffic: `"unicast"` (head-end
    /// replication) or `"multicast"`. Empty = unconfigured.
    pub replication: String,
}

/// One hardware-VTEP binding: a local VTEP address serving a
/// logical switch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OvsdbVtepBinding {
    pub logical_switch: String,
    pub vtep_ip: String,
}

/// OVSDB (RFC 7047, JSON-RPC 1.0 over TCP 6640) modelled state.
/// The controller address is configuration only; this module
/// opens no connection and sends no JSON-RPC.
#[derive(Clone, Debug, Default)]
pub struct OvsdbState {
    pub enabled: bool,
    pub controller: Option<String>,
    pub port: u16,
    /// OVSDB schema in use; `"hardware_vtep"` is the VXLAN one.
    pub schema: String,
    pub logical_switches: BTreeMap<String, OvsdbLogicalSwitch>,
    pub vtep_bindings: Vec<OvsdbVtepBinding>,
}

impl OvsdbState {
    pub fn new() -> Self {
        OvsdbState {
            port: OVSDB_PORT,
            schema: "hardware_vtep".to_string(),
            ..Default::default()
        }
    }

    pub fn add_logical_switch(&mut self, ls: OvsdbLogicalSwitch) -> Result<(), String> {
        if ls.vni > 0x00ff_ffff {
            return Err(format!("VNI {} out of range 0-16777215", ls.vni));
        }
        if ls.vlan == 0 || ls.vlan > 4094 {
            return Err(format!("VLAN {} out of range 1-4094", ls.vlan));
        }
        self.logical_switches.insert(ls.name.clone(), ls);
        Ok(())
    }

    pub fn show(&self) -> String {
        let mut out = String::from("OVSDB-VXLAN (RFC 7047, modelled control plane)\n");
        out.push_str(&format!("  Enabled: {}\n", on_off(self.enabled)));
        out.push_str(&format!(
            "  Controller: {} port {} schema {}\n",
            self.controller.as_deref().unwrap_or("(none)"),
            self.port,
            if self.schema.is_empty() {
                "(none)"
            } else {
                &self.schema
            },
        ));
        out.push_str(&format!(
            "  Logical switches: {}\n",
            self.logical_switches.len()
        ));
        for ls in self.logical_switches.values() {
            out.push_str(&format!(
                "    {} VNI {} VLAN {} replication {}\n",
                ls.name,
                ls.vni,
                ls.vlan,
                if ls.replication.is_empty() {
                    "(none)"
                } else {
                    &ls.replication
                },
            ));
        }
        out.push_str(&format!("  VTEP bindings: {}\n", self.vtep_bindings.len()));
        for b in &self.vtep_bindings {
            out.push_str(&format!("    {} -> {}\n", b.logical_switch, b.vtep_ip));
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.enabled {
            return lines;
        }
        lines.push("ovsdb enable".to_string());
        if let Some(c) = &self.controller {
            lines.push(format!("ovsdb controller {} port {}", c, self.port));
        }
        for ls in self.logical_switches.values() {
            lines.push(format!(
                "ovsdb logical-switch {} vni {} vlan {}",
                ls.name, ls.vni, ls.vlan
            ));
            if !ls.replication.is_empty() {
                lines.push(format!(
                    "ovsdb logical-switch {} replication {}",
                    ls.name, ls.replication
                ));
            }
        }
        for b in &self.vtep_bindings {
            lines.push(format!("ovsdb vtep {} {}", b.logical_switch, b.vtep_ip));
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// RFC 5549 underlay — NOT SUPPORTED (report §7 C18)
// ---------------------------------------------------------------------------

/// RFC 5549 underlay state: there is none to keep, for the same
/// reason as FabricPath — the Cisco Nexus 9000 VXLAN guide lists
/// it as unsupported, so this switch refuses it outright.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rfc5549State {
    pub enabled: bool,
}

impl Rfc5549State {
    /// Always fails: see `RFC5549_NOT_SUPPORTED`.
    pub fn enable(&mut self) -> Result<(), String> {
        Err(RFC5549_NOT_SUPPORTED.to_string())
    }

    pub fn show(&self) -> String {
        format!(
            "RFC 5549 underlay: NOT SUPPORTED\n  {}\n",
            RFC5549_NOT_SUPPORTED
        )
    }

    pub fn save_lines(&self) -> Vec<String> {
        Vec::new()
    }
}

// ---------------------------------------------------------------------------
// Stacking — StackWise / StackWise Virtual / Virtual Chassis /
// VSF / FortiSwitch stacking (all modelled)
// ---------------------------------------------------------------------------

/// Which stacking technology a stack uses. The variants carry
/// different member limits and different incompatibilities; those
/// live in `max_members` and `validate`, not in the caller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StackKind {
    /// Cisco StackWise backplane stacking (Catalyst 9300).
    #[default]
    StackWise,
    /// Cisco StackWise Virtual: exactly two chassis, front-panel links.
    StackWiseVirtual,
    /// Juniper Virtual Chassis (EX/QFX).
    VirtualChassis,
    /// Aruba Virtual Switching Framework (AOS-CX).
    Vsf,
    /// Fortinet FortiSwitch stacking (FortiSwitchOS 7.6.2).
    FortiSwitch,
}

impl StackKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            StackKind::StackWise => "stackwise",
            StackKind::StackWiseVirtual => "stackwise-virtual",
            StackKind::VirtualChassis => "virtual-chassis",
            StackKind::Vsf => "vsf",
            StackKind::FortiSwitch => "fortiswitch-stacking",
        }
    }

    /// Maximum members for the reference model of this kind.
    /// Model-dependent limits are documented in the module docs;
    /// `StackState::max_members` is the configurable override and
    /// defaults to this value.
    pub fn default_max_members(&self) -> u8 {
        match self {
            StackKind::StackWise => 8,        // Catalyst 9300, Cisco verified.
            StackKind::StackWiseVirtual => 2, // Exactly two chassis.
            StackKind::VirtualChassis => 10,  // EX4100/4200/4300/4400.
            StackKind::Vsf => 10,             // Aruba CX 6300 (secondary).
            StackKind::FortiSwitch => 4,      // FortiSwitchOS 7.6.2, Fortinet.
        }
    }

    /// Default mastership-priority range / default for this kind.
    /// Returns `(min, max, default)`.
    pub fn priority_range(&self) -> (u8, u8, u8) {
        match self {
            // Cisco: 1–15, default 1.
            StackKind::StackWise | StackKind::StackWiseVirtual => (1, 15, 1),
            // Juniper: 0–255, default 128.
            StackKind::VirtualChassis => (0, 255, 128),
            // Aruba VSF and FortiSwitch: no vendor priority range
            // was verified in the research report, so the model
            // uses the Cisco 1–15 range as a neutral placeholder
            // and says so — the range is configurable via
            // `StackState::max_members`-style fields only in the
            // sense that priorities are validated against this
            // range; do not treat it as a vendor fact.
            StackKind::Vsf | StackKind::FortiSwitch => (1, 15, 1),
        }
    }
}

/// One stack member. `role` is one of `"active"`, `"standby"`,
/// `"member"` (Cisco), `"master"`, `"backup"`, `"linecard"`
/// (Juniper). `state` is `"ready"`, `"provisioned"`, `"down"` or
/// `"unknown"` — configured state only, never a live probe result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StackMember {
    pub id: u8,
    pub model: String,
    pub serial: String,
    pub priority: u8,
    pub role: String,
    pub state: String,
    pub stack_ports: Vec<String>,
}

/// Modelled stacking state for one stack.
#[derive(Clone, Debug, Default)]
pub struct StackState {
    pub enabled: bool,
    pub kind: StackKind,
    /// Stack / virtual-chassis identifier, e.g. a VC ID or stack name.
    pub stack_id: String,
    pub members: BTreeMap<u8, StackMember>,
    /// Member cap. Defaults to the kind's reference-model value;
    /// set it explicitly for models with a different cap
    /// (e.g. Virtual Chassis on EX2300 = 4, VSF on CX 6200F = 8).
    pub max_members: u8,
    /// Dual-active detection link for StackWise Virtual
    /// (e.g. `"Te1/1/1"` or `"bfd"`). `None` = unconfigured.
    /// No default: the DAD mechanism is deployment-specific.
    pub dual_active_detection: Option<String>,
    /// Mirror of the REP feature flag, set by the coordinator.
    /// REP is not supported with StackWise Virtual.
    pub rep_configured: bool,
    /// Mirror of the MCLAG feature flag, set by the coordinator.
    /// MCLAG is not supported with FortiSwitch stacking.
    pub mclag_configured: bool,
}

impl StackState {
    pub fn new(kind: StackKind) -> Self {
        StackState {
            kind,
            max_members: kind.default_max_members(),
            ..Default::default()
        }
    }

    /// Add a member. Rejects an out-of-range member id (StackWise:
    /// 1–8; other kinds: 1–`max_members`), a priority outside the
    /// kind's range, a duplicate id, and anything past
    /// `max_members`.
    pub fn add_member(&mut self, member: StackMember) -> Result<(), String> {
        if member.id == 0 || member.id > self.max_members {
            return Err(format!(
                "member id {} out of range 1-{} for {}",
                member.id,
                self.max_members,
                self.kind.as_str()
            ));
        }
        let (lo, hi, _) = self.kind.priority_range();
        // Juniper allows priority 0; the range check below handles it.
        if member.priority < lo || member.priority > hi {
            return Err(format!(
                "priority {} out of range {}-{} for {}",
                member.priority,
                lo,
                hi,
                self.kind.as_str()
            ));
        }
        if self.members.contains_key(&member.id) {
            return Err(format!("stack member {} already exists", member.id));
        }
        if self.members.len() >= self.max_members as usize {
            return Err(format!(
                "stack already has {} members (max {})",
                self.members.len(),
                self.max_members
            ));
        }
        self.members.insert(member.id, member);
        Ok(())
    }

    /// Master / active election over the *configured* members.
    /// Cisco order: the current active switch first, then the
    /// highest priority. Ties after that are broken by the lowest
    /// member number (deterministic model choice; Cisco's further
    /// tie-breakers are hardware-based and not modelled).
    /// Returns the elected member id, or `None` with no members.
    pub fn elect_active(&self) -> Option<u8> {
        // Incumbent first.
        for m in self.members.values() {
            if m.role == "active" || m.role == "master" {
                return Some(m.id);
            }
        }
        self.members
            .values()
            .max_by(|a, b| {
                a.priority.cmp(&b.priority).then(b.id.cmp(&a.id)) // lower id wins the tie
            })
            .map(|m| m.id)
    }

    /// Cross-feature incompatibilities. `Err` means the configured
    /// combination is not supported on real hardware and must not
    /// be presented as working.
    pub fn validate(&self) -> Result<(), String> {
        if self.kind == StackKind::StackWiseVirtual && self.rep_configured {
            return Err("REP is not supported with StackWise Virtual".to_string());
        }
        if self.kind == StackKind::FortiSwitch && self.mclag_configured {
            return Err("MCLAG is not supported with FortiSwitch stacking".to_string());
        }
        if self.kind == StackKind::StackWiseVirtual && self.members.len() > 2 {
            return Err("StackWise Virtual supports exactly 2 members".to_string());
        }
        Ok(())
    }

    pub fn show(&self) -> String {
        let mut out = String::from("Stacking (modelled — configured members only)\n");
        out.push_str(&format!("  Enabled: {}\n", on_off(self.enabled)));
        out.push_str(&format!(
            "  Kind: {}  Stack ID: {}  Members: {}/{}\n",
            self.kind.as_str(),
            if self.stack_id.is_empty() {
                "(none)"
            } else {
                &self.stack_id
            },
            self.members.len(),
            self.max_members
        ));
        out.push_str(&format!(
            "  Elected active: {}\n",
            match self.elect_active() {
                Some(id) => id.to_string(),
                None => "(none)".to_string(),
            }
        ));
        if self.kind == StackKind::StackWiseVirtual {
            out.push_str(&format!(
                "  Dual-active detection: {}\n",
                self.dual_active_detection
                    .as_deref()
                    .unwrap_or("(unconfigured)")
            ));
        }
        for m in self.members.values() {
            out.push_str(&format!(
                "    {}: model {} priority {} role {} state {} stack-ports [{}]\n",
                m.id,
                if m.model.is_empty() {
                    "(none)"
                } else {
                    &m.model
                },
                m.priority,
                if m.role.is_empty() { "(none)" } else { &m.role },
                if m.state.is_empty() {
                    "(none)"
                } else {
                    &m.state
                },
                m.stack_ports.join(", ")
            ));
        }
        if let Err(e) = self.validate() {
            out.push_str(&format!("  WARNING: {}\n", e));
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.enabled {
            return lines;
        }
        lines.push(format!("stack {} enable", self.kind.as_str()));
        if !self.stack_id.is_empty() {
            lines.push(format!("stack {} id {}", self.kind.as_str(), self.stack_id));
        }
        for m in self.members.values() {
            lines.push(format!(
                "stack {} member {} priority {}",
                self.kind.as_str(),
                m.id,
                m.priority
            ));
            if !m.model.is_empty() {
                lines.push(format!(
                    "stack {} member {} model {}",
                    self.kind.as_str(),
                    m.id,
                    m.model
                ));
            }
        }
        if let Some(dad) = &self.dual_active_detection {
            lines.push(format!(
                "stack {} dual-active-detection {}",
                self.kind.as_str(),
                dad
            ));
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// Aggregate fabric state
// ---------------------------------------------------------------------------

/// All fabric + stacking state for the switch.
///
/// Every sub-state is inert when its feature is off: `enabled`
/// false and empty maps. The coordinator gates each sub-state
/// behind its feature flag (`spb`, `trill`, `ovsdb`,
/// `stackwise`, …); `fabricpath` and `rfc5549-underlay` can never
/// be enabled (see their `enable()` methods).
#[derive(Clone, Debug, Default)]
pub struct FabricState {
    pub spb: SpbState,
    pub trill: TrillState,
    pub fabricpath: FabricPathState,
    pub aci: AciState,
    pub ovsdb: OvsdbState,
    pub rfc5549: Rfc5549State,
    pub stacking: StackState,
}

impl FabricState {
    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.spb.show());
        out.push_str(&self.trill.show());
        out.push_str(&self.fabricpath.show());
        out.push_str(&self.aci.show());
        out.push_str(&self.ovsdb.show());
        out.push_str(&self.rfc5549.show());
        out.push_str(&self.stacking.show());
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.extend(self.spb.save_lines());
        lines.extend(self.trill.save_lines());
        lines.extend(self.fabricpath.save_lines());
        lines.extend(self.aci.save_lines());
        lines.extend(self.ovsdb.save_lines());
        lines.extend(self.rfc5549.save_lines());
        lines.extend(self.stacking.save_lines());
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inner_frame() -> Vec<u8> {
        let mut f = vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        f.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(b"data");
        f
    }

    #[test]
    fn trill_header_encode_layout() {
        // RFC 6325 §3.1 Fig. 5: V=0 R=0 M=0 Op-Length=0 Hop=63.
        let h = TrillHeader {
            version: 0,
            multi_dest: false,
            op_length: 0,
            hop_count: 63,
            egress_nickname: 0x0001,
            ingress_nickname: 0x00ff,
        };
        assert_eq!(h.encode(), [0x00, 0x3f, 0x00, 0x01, 0x00, 0xff]);
        // M=1 sets bit 3 of byte 0; Op-Length 5 spans both bytes.
        let h2 = TrillHeader {
            version: 0,
            multi_dest: true,
            op_length: 5,
            hop_count: 20,
            egress_nickname: 0x1234,
            ingress_nickname: 0x5678,
        };
        let enc = h2.encode();
        assert_eq!(enc[0], 0x08 | 0x01); // M + op>>2 (5>>2 = 1)
        assert_eq!(enc[1], 0x40 | 20); // (5&3)<<6 | hop count
        assert_eq!(TrillHeader::decode(&enc).unwrap(), h2);
    }

    #[test]
    fn trill_encap_decap_round_trip() {
        let inner = inner_frame();
        let frame = trill_encap(
            &inner,
            0x0002,
            0x0001,
            20,
            false,
            [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
        )
        .unwrap();
        assert_eq!(frame.len(), 20 + inner.len());
        assert_eq!(
            u16::from_be_bytes([frame[12], frame[13]]),
            TRILL_DATA_ETHERTYPE
        );
        let (h, out) = trill_decap(&frame).expect("decap must succeed");
        assert_eq!(h.egress_nickname, 0x0002);
        assert_eq!(h.ingress_nickname, 0x0001);
        assert_eq!(h.hop_count, 20);
        assert!(!h.multi_dest);
        assert_eq!(out, inner);
    }

    #[test]
    fn trill_multidest_round_trip() {
        let frame = trill_encap(&inner_frame(), 0x0100, 0x0001, 10, true, [0; 6], [0; 6]).unwrap();
        let (h, _) = trill_decap(&frame).unwrap();
        assert!(h.multi_dest);
        assert_eq!(h.egress_nickname, 0x0100);
    }

    #[test]
    fn trill_decap_rejects_bad_frames() {
        let good = trill_encap(&inner_frame(), 0x0002, 0x0001, 5, false, [0; 6], [0; 6]).unwrap();
        // Wrong EtherType.
        let mut bad = good.clone();
        bad[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        assert!(trill_decap(&bad).is_none());
        // Too short.
        assert!(trill_decap(&good[..10]).is_none());
        // Non-zero version.
        let mut badv = good.clone();
        badv[14] = 0x40; // V = 1
        assert!(trill_decap(&badv).is_none());
        // Reserved egress nickname 0xFFC0.
        let mut badn = good.clone();
        badn[16..18].copy_from_slice(&0xFFC0u16.to_be_bytes());
        assert!(trill_decap(&badn).is_none());
        // Hop count 0 is dropped (RFC 6325 §3.6).
        let zero = trill_encap(&inner_frame(), 0x0002, 0x0001, 0, false, [0; 6], [0; 6]).unwrap();
        assert!(trill_decap(&zero).is_none());
    }

    #[test]
    fn trill_forward_decrements_and_drops_at_zero() {
        let h = TrillHeader {
            version: 0,
            multi_dest: false,
            op_length: 0,
            hop_count: 2,
            egress_nickname: 0x0002,
            ingress_nickname: 0x0001,
        };
        let h1 = trill_forward(&h).unwrap();
        assert_eq!(h1.hop_count, 1);
        let h0 = trill_forward(&h1).unwrap();
        assert_eq!(h0.hop_count, 0);
        assert!(trill_forward(&h0).is_none());
        // Hop count is masked to 6 bits on encode.
        let big = trill_encap(&inner_frame(), 0x0002, 0x0001, 0xff, false, [0; 6], [0; 6]).unwrap();
        let (hd, _) = trill_decap(&big).unwrap();
        assert_eq!(hd.hop_count, 0x3f);
    }

    #[test]
    fn trill_nickname_validation() {
        assert!(trill_nickname_valid(0x0001));
        assert!(trill_nickname_valid(0xFFBF));
        assert!(!trill_nickname_valid(0x0000));
        assert!(!trill_nickname_valid(0xFFC0));
        assert!(!trill_nickname_valid(0xFFFF));
        assert!(trill_encap(&inner_frame(), 0x0000, 0x0001, 5, false, [0; 6], [0; 6]).is_err());
        assert!(trill_encap(&inner_frame(), 0x0002, 0xFFFE, 5, false, [0; 6], [0; 6]).is_err());
    }

    #[test]
    fn trill_acquire_nickname() {
        let mut st = TrillState::default();
        assert_eq!(
            st.default_hop_count, None,
            "RFC 6325 sets no default hop count"
        );
        assert!(st.acquire_nickname(0x0001, true).is_ok());
        assert_eq!(st.nickname_priority(0x0001), Some(0x80 | 0x40));
        assert_eq!(st.local_nickname, Some(0x0001));
        // Reserved nickname rejected; duplicate rejected.
        assert!(st.acquire_nickname(0xFFC0, false).is_err());
        // Re-acquiring our own nickname is allowed (idempotent).
        assert!(st.acquire_nickname(0x0001, true).is_ok());
        // Auto-selected nickname gets priority 0x40.
        assert!(st.acquire_nickname(0x0002, false).is_ok());
        assert_eq!(st.nickname_priority(0x0002), Some(0x40));
        assert!(st.show().contains("TRILL"));
        assert!(st.save_lines().is_empty(), "disabled state saves nothing");
        st.enabled = true;
        assert!(st.save_lines().iter().any(|l| l == "trill nickname 0x0002"));
    }

    #[test]
    fn spb_isid_and_vsn_validation() {
        assert!(SpbState::isid_valid(1));
        assert!(SpbState::isid_valid(255));
        assert!(SpbState::isid_valid(16_777_214));
        assert!(!SpbState::isid_valid(0));
        assert!(!SpbState::isid_valid(2));
        assert!(!SpbState::isid_valid(254));
        assert!(!SpbState::isid_valid(16_777_215));
        let mut st = SpbState::new();
        assert_eq!((st.isis_hello_secs, st.isis_hold_secs), (10, 30));
        assert!(st
            .add_vsn(SpbVsn {
                isid: 1000,
                name: "cust-a".to_string(),
                kind: "l2".to_string(),
                bvlan: 4051,
                b_mac: None,
            })
            .is_ok());
        assert_eq!(st.lookup_vsn(1000).unwrap().bvlan, 4051);
        // 255 is the SPB protocol I-SID, not a service.
        assert!(st
            .add_vsn(SpbVsn {
                isid: 255,
                name: "x".to_string(),
                kind: "l2".to_string(),
                bvlan: 10,
                b_mac: None,
            })
            .is_err());
        assert!(st
            .add_vsn(SpbVsn {
                isid: 1001,
                name: "x".to_string(),
                kind: "l2".to_string(),
                bvlan: 4095,
                b_mac: None,
            })
            .is_err());
        assert!(st
            .add_vsn(SpbVsn {
                isid: 1001,
                name: "x".to_string(),
                kind: "l9".to_string(),
                bvlan: 10,
                b_mac: None,
            })
            .is_err());
        assert!(st.show().contains("I-SID 1000"));
    }

    #[test]
    fn fabricpath_and_rfc5549_are_refused() {
        let mut fp = FabricPathState::default();
        let err = fp.enable().unwrap_err();
        assert_eq!(err, FABRICPATH_NOT_SUPPORTED);
        assert!(!fp.enabled);
        assert!(fp.show().contains("NOT SUPPORTED"));
        assert!(fp.show().contains("VXLAN BGP EVPN"));
        assert!(fp.save_lines().is_empty());

        let mut r = Rfc5549State::default();
        assert_eq!(r.enable().unwrap_err(), RFC5549_NOT_SUPPORTED);
        assert!(!r.enabled);
        assert!(r.show().contains("NOT SUPPORTED"));
        assert!(r.save_lines().is_empty());
    }

    #[test]
    fn aci_is_controller_required() {
        let mut aci = AciState::default();
        assert!(!aci.fabric_up());
        assert!(aci.status().contains("no APIC"));
        aci.apic = Some("10.0.0.10".to_string());
        aci.leaf_role = true;
        assert!(!aci.fabric_up(), "an APIC address alone is not a fabric");
        assert!(aci.status().contains("fabric not established"));
        assert!(aci.show().contains("requires an APIC controller"));
        assert!(aci.save_lines().iter().any(|l| l == "aci apic 10.0.0.10"));
    }

    #[test]
    fn ovsdb_state() {
        assert_eq!(OVSDB_PORT, 6640);
        let mut st = OvsdbState::new();
        assert_eq!(st.port, 6640);
        assert_eq!(st.schema, "hardware_vtep");
        assert!(st
            .add_logical_switch(OvsdbLogicalSwitch {
                name: "ls-web".to_string(),
                vni: 5000,
                vlan: 10,
                replication: "unicast".to_string(),
            })
            .is_ok());
        assert!(st
            .add_logical_switch(OvsdbLogicalSwitch {
                name: "bad".to_string(),
                vni: 16_777_216,
                vlan: 10,
                replication: String::new(),
            })
            .is_err());
        st.enabled = true;
        st.controller = Some("10.0.0.20".to_string());
        assert!(st
            .save_lines()
            .iter()
            .any(|l| l == "ovsdb controller 10.0.0.20 port 6640"));
        assert!(st.show().contains("ls-web"));
    }

    #[test]
    fn stack_election_and_limits() {
        let mut st = StackState::new(StackKind::StackWise);
        assert_eq!(st.max_members, 8);
        assert_eq!(st.elect_active(), None);
        for (id, prio) in [(1u8, 1u8), (2, 15), (3, 14)] {
            st.add_member(StackMember {
                id,
                model: "C9300".to_string(),
                serial: String::new(),
                priority: prio,
                role: "member".to_string(),
                state: "ready".to_string(),
                stack_ports: vec!["stack1".to_string()],
            })
            .unwrap();
        }
        assert_eq!(st.elect_active(), Some(2));
        // Incumbent active wins over a higher priority.
        st.members.get_mut(&1).unwrap().role = "active".to_string();
        assert_eq!(st.elect_active(), Some(1));
        // Id 9 is out of range for an 8-member StackWise stack.
        assert!(st
            .add_member(StackMember {
                id: 9,
                priority: 1,
                ..Default::default()
            })
            .is_err());
        assert!(st.validate().is_ok());
        assert!(st.show().contains("stackwise"));
    }

    #[test]
    fn stack_incompatibilities() {
        let mut svl = StackState::new(StackKind::StackWiseVirtual);
        assert_eq!(svl.max_members, 2);
        svl.rep_configured = true;
        assert_eq!(
            svl.validate().unwrap_err(),
            "REP is not supported with StackWise Virtual"
        );
        svl.rep_configured = false;
        assert!(svl.validate().is_ok());

        let mut fs = StackState::new(StackKind::FortiSwitch);
        assert_eq!(fs.max_members, 4);
        fs.mclag_configured = true;
        assert_eq!(
            fs.validate().unwrap_err(),
            "MCLAG is not supported with FortiSwitch stacking"
        );
        fs.mclag_configured = false;
        assert!(fs.validate().is_ok());

        let vc = StackState::new(StackKind::VirtualChassis);
        assert_eq!(vc.max_members, 10);
        assert_eq!(vc.kind.priority_range(), (0, 255, 128));
        let vsf = StackState::new(StackKind::Vsf);
        assert_eq!(vsf.max_members, 10);
    }

    #[test]
    fn fabric_state_default_is_inert() {
        let st = FabricState::default();
        assert!(!st.spb.enabled);
        assert!(!st.trill.enabled);
        assert!(!st.fabricpath.enabled);
        assert!(!st.ovsdb.enabled);
        assert!(!st.rfc5549.enabled);
        assert!(st.save_lines().is_empty());
        let show = st.show();
        assert!(show.contains("SPB/SPBM"));
        assert!(show.contains("TRILL"));
        assert!(show.contains("NOT SUPPORTED"));
        assert!(show.contains("ACI"));
    }
}
