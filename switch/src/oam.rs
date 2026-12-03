//! Ethernet OAM: CFM 802.1ag / Y.1731, 802.3ah link OAM (LFM) and
//! Extreme ELSM, loopback-detection / Loop Protect, and MVRP
//! (IEEE 802.1ak).
//!
//! Plain data only (`std` + plain types): no dependency on
//! `crate::model::Switch`, so the integrator can embed [`OamState`] in
//! the switch model without a module cycle.  Port numbers are the
//! 1-based port indices used everywhere else in this crate.  Every
//! feature here is OFF by default: a default [`OamState`] holds no
//! MEPs, no OAM peers and no registrations.
//!
//! # CFM — Connectivity Fault Management (IEEE 802.1ag, ITU-T Y.1731)
//!
//! End-to-end per-service-instance Ethernet OAM: continuity check,
//! loopback, linktrace, and loss/delay measurement.
//!
//! References: IEEE 802.1ag-2007 (now in IEEE 802.1Q); ITU-T
//! Y.1731; Cisco "Ethernet CFM, Y.1731 Basic Concepts,
//! Configuration, and Implementation"
//! <https://www.cisco.com/c/en/us/support/docs/asynchronous-transfer-mode-atm/operation-administration-maintenance-oam/117457-technote-cfm-00.html>
//!
//! ```text
//! CCMs (Continuity Check Messages) are multicast heartbeats sent by
//! MEPs (Maintenance Association End Points) at a configurable
//! periodic interval; no response is solicited.  A receiving MEP
//! declares Loss of Continuity (LOC) if no valid CCM arrives within
//! 3.5x the configured interval.
//!
//!   EtherType 0x8902; CCM multicast dst 01:80:C2:00:00:3x where x is
//!   the MD level (0-7) — e.g. level 2 uses 01:80:C2:00:00:32.
//!   CCM interval values (802.1ag period codes 1-7): 3.33 ms, 10 ms,
//!   100 ms, 1 s, 10 s, 1 min, 10 min.  Both peer MEPs must use the
//!   same interval.  MEP ID range 1-8191.
//!
//! CCM PDU (verified against tcpdump print-cfm.c and Y.1731):
//!   MD Level (3 bits) + Version (5 bits, 0) | OpCode 1 | Flags
//!   (RDI bit 0x80 + 3-bit period code) | TLV Offset 70
//!   Sequence Number (4) | MEP ID (2) | MAID (48)
//!   TxFCf (4) | RxFCb (4) | TxFCb (4)   [Y.1731 loss-measurement
//!   counters; 0 when loss measurement is not running]
//!   TLVs (End TLV 0; Sender ID 1, Port Status 2, Interface
//!   Status 3, Data 4, Reply Ingress 5, Reply Egress 6, Private 31)
//!   TLV Offset is 70 because the fixed part is 4 + 4 + 2 + 48 + 12.
//!
//! NO DEFAULT INTERVAL: the interval set above is verified, but no
//! vendor-neutral default is adopted here — different vendors ship
//! different defaults (e.g. Juniper documents 1 minute), so a MEP's
//! interval is `Option<CfmInterval>` and MUST be configured before
//! CCMs are sent.  `CcmPdu.interval` is `None` until configured.
//!
//! Loopback (LBM OpCode 3 / LBR OpCode 2) verifies a fault; Linktrace
//! (LTM 5 / LTR 4) discovers the path and isolates the fault.
//! Y.1731 performance measurement: LMM 43 / LMR 42 (loss), DMM 47 /
//! DMR 46 (two-way delay), 1DM 45 (one-way delay), AIS 33, LCK 35,
//! TST 37.  Loss/delay PDU bodies are NOT encoded here — the OpCodes
//! are provided so the dataplane can recognise the frames; the
//! measurement state machine is out of scope for this module.
//! ```
//!
//! # 802.3ah OAM — Link Fault Management (LFM), IEEE 802.3 cl. 57
//!
//! Single-link OAM between two directly connected peers: discovery,
//! link monitoring (errored frame / frame period / frame seconds),
//! remote fault signalling (dying gasp, critical event, link fault)
//! and remote loopback.
//!
//! Reference: IEEE 802.3-2018 clause 57 (originally IEEE 802.3ah).
//!
//! ```text
//! OAMPDUs: dst 01:80:C2:00:00:02 (Slow Protocols multicast),
//! EtherType 0x8809 (Slow Protocols), subtype 0x03 (OAM), max
//! 10 OAMPDUs per second.  Header: subtype (1) | Flags (2) |
//! Code (1): 0x00 Information, 0x01 Event Notification, 0x02
//! Variable Request, 0x03 Variable Response, 0x04 Loopback
//! Control, 0x05 Organization Specific.  Then TLVs.
//! Flags: 0x0001 link fault, 0x0002 dying gasp, 0x0004 critical
//! event, 0x0008 local evaluating, 0x0010 local stable,
//! 0x0020 remote evaluating, 0x0040 remote stable.
//! Discovery states (cl. 57.3): FAULT, ACTIVE_SEND_LOCAL,
//! PASSIVE_WAIT, SEND_LOCAL_AND_REMOTE, SEND_LOCAL_AND_REMOTE_OK,
//! SEND_ANY.
//! ```
//!
//! Information TLV (type 0x01): this module encodes it as Length
//! 16 with a 16-octet value — OAM Revision (2), State (1), OAM
//! Configuration (1), OAMPDU Configuration (1), OUI (3), Vendor
//! Specific Information (4), Reserved (4).  The field list is the
//! standard one; the 4 trailing reserved octets and the choice of
//! "Length = value length" are MODELLED, not re-verified against
//! the 802.3 clause 57 text in this run.  The decoder parses the
//! first 12 value octets and ignores the rest, so it tolerates
//! either convention on receipt.  Round-trip tests cover this
//! module's own layout only — see `INTEGRATION-ring-oam.md`.
//!
//! # ELSM — Extreme Link Status Monitoring
//!
//! "ELSM" is Extreme Networks' proprietary name for link-fault
//! monitoring with the same purpose as 802.3ah LFM (detect a
//! unidirectional / dead link and take the port down).  It is NOT a
//! standard: there is no IEEE/RFC text for ELSM, and no Extreme
//! ELSM PDU format was retrieved verbatim in this run, so ELSM is
//! modelled here as per-port state (enabled / up / down / fault)
//! with NO wire codec.  Do not present ELSM frames as 802.3ah
//! OAMPDUs.
//!
//! # Loopback-detection / Loop Protect / down-when-looped
//!
//! Vendor-proprietary access-port loop detection (Aruba Loop
//! Protect, Cisco loopback-detection, Juniper loopback-detection):
//! the switch sends its own loop-detect frames and, if one returns
//! on the same port, the port is looped — action is log or shut the
//! port down (`down-when-looped`).  No standard PDU exists, so this
//! is modelled as per-port detection state with NO wire codec and
//! NO invented timer defaults: the transmit interval is
//! `Option<u32>` and must be configured.  Loop Protect cannot share
//! a port with Smart Link or ERPS (see `ring::smart_link_conflicts`
//! and the integration spec).
//!
//! # MVRP — Multiple VLAN Registration Protocol (IEEE 802.1ak)
//!
//! Dynamically registers/prunes VLANs on trunks via the Multiple
//! Registration Protocol (MRP), replacing GARP/GVRP.  Reference:
//! IEEE 802.1ak; Aruba AOS-CX L2 Bridging Guide 10.13 (MVRP ch.);
//! Juniper "Understanding MVRP".
//!
//! ```text
//!   EtherType 0x88F5, dst 01:80:C2:00:00:21 (verified via the
//!   Wireshark MVRP dissector page).
//!   MRP messages: Join, New, Leave, LeaveAll; per-VLAN attribute
//!   states Empty / In / JoinEmpty / JoinIn / Leave / LeaveAll.
//!   Registration modes per port: normal, fixed, forbidden.
//!   Timers (Join / Leave / LeaveAll): configurable, NO DEFAULT.
//!   The report (§1.1 L2-05) flags MVRP/GARP timers as not
//!   verified, and they were not verified against the 802.1ak text
//!   in this run.  One secondary source reports Join 200 ms /
//!   Leave 600 ms / LeaveAll 10 s; those values are NOT adopted as
//!   defaults — configure them explicitly.
//! ```
//!
//! No MVRP wire codec is provided: the MRP PDU attribute-list
//! encoding was not verified against 802.1ak in this run, so the
//! module models registration state (declared / registered VLANs
//! per port) and leaves PDU emission to a later, verified pass.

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
// CFM 802.1ag / Y.1731
// ===========================================================================

/// CFM EtherType (also used by R-APS).
pub const CFM_ETHERTYPE: u16 = 0x8902;
/// CFM PDU version (802.1ag).
pub const CFM_VERSION: u8 = 0;
/// CCM TLV Offset value (fixed part is 70 octets).
pub const CFM_CCM_TLV_OFFSET: u8 = 70;
/// CCM MAID field length, octets.
pub const CFM_MAID_LEN: usize = 48;
/// Smallest legal MEP ID.
pub const CFM_MEP_ID_MIN: u16 = 1;
/// Largest legal MEP ID.
pub const CFM_MEP_ID_MAX: u16 = 8191;

/// CFM OpCodes (802.1ag / Y.1731).
pub const CFM_OPCODE_CCM: u8 = 1;
pub const CFM_OPCODE_LBR: u8 = 2;
pub const CFM_OPCODE_LBM: u8 = 3;
pub const CFM_OPCODE_LTR: u8 = 4;
pub const CFM_OPCODE_LTM: u8 = 5;
pub const CFM_OPCODE_AIS: u8 = 33;
pub const CFM_OPCODE_LCK: u8 = 35;
pub const CFM_OPCODE_TST: u8 = 37;
pub const CFM_OPCODE_LMR: u8 = 42;
pub const CFM_OPCODE_LMM: u8 = 43;
pub const CFM_OPCODE_1DM: u8 = 45;
pub const CFM_OPCODE_DMR: u8 = 46;
pub const CFM_OPCODE_DMM: u8 = 47;

/// CFM TLV types.
pub const CFM_TLV_END: u8 = 0;
pub const CFM_TLV_SENDER_ID: u8 = 1;
pub const CFM_TLV_PORT_STATUS: u8 = 2;
pub const CFM_TLV_INTERFACE_STATUS: u8 = 3;
pub const CFM_TLV_DATA: u8 = 4;
pub const CFM_TLV_REPLY_INGRESS: u8 = 5;
pub const CFM_TLV_REPLY_EGRESS: u8 = 6;
pub const CFM_TLV_PRIVATE: u8 = 31;

/// CCM RDI flag (bit 7 of the Flags octet).
pub const CFM_CCM_FLAG_RDI: u8 = 0x80;

/// CCM multicast destination for MD level `level` (0-7):
/// `01:80:C2:00:00:3x`.  Level 2 is `01:80:C2:00:00:32`.
pub fn cfm_ccm_dst(md_level: u8) -> [u8; 6] {
    [0x01, 0x80, 0xc2, 0x00, 0x00, 0x30 | (md_level & 0x07)]
}

/// Is `id` a legal MEP ID (1-8191)?
pub fn cfm_mep_id_valid(id: u16) -> bool {
    (CFM_MEP_ID_MIN..=CFM_MEP_ID_MAX).contains(&id)
}

/// The seven standard CCM intervals (802.1ag period codes 1-7).
/// There is deliberately NO `Default` impl and NO module-level
/// default interval: the interval must be configured per MEP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfmInterval {
    Ms3_3,
    Ms10,
    Ms100,
    Sec1,
    Sec10,
    Min1,
    Min10,
}

impl CfmInterval {
    /// 802.1ag 3-bit period code (1-7).
    pub fn period_code(&self) -> u8 {
        match self {
            CfmInterval::Ms3_3 => 1,
            CfmInterval::Ms10 => 2,
            CfmInterval::Ms100 => 3,
            CfmInterval::Sec1 => 4,
            CfmInterval::Sec10 => 5,
            CfmInterval::Min1 => 6,
            CfmInterval::Min10 => 7,
        }
    }

    /// Period code (1-7) to interval, or `None` for code 0 / >7.
    pub fn from_period_code(code: u8) -> Option<CfmInterval> {
        match code {
            1 => Some(CfmInterval::Ms3_3),
            2 => Some(CfmInterval::Ms10),
            3 => Some(CfmInterval::Ms100),
            4 => Some(CfmInterval::Sec1),
            5 => Some(CfmInterval::Sec10),
            6 => Some(CfmInterval::Min1),
            7 => Some(CfmInterval::Min10),
            _ => None,
        }
    }

    /// Interval in microseconds (3.33 ms = 3333 us).
    pub fn micros(&self) -> u64 {
        match self {
            CfmInterval::Ms3_3 => 3_333,
            CfmInterval::Ms10 => 10_000,
            CfmInterval::Ms100 => 100_000,
            CfmInterval::Sec1 => 1_000_000,
            CfmInterval::Sec10 => 10_000_000,
            CfmInterval::Min1 => 60_000_000,
            CfmInterval::Min10 => 600_000_000,
        }
    }

    /// Short name, e.g. `"10ms"`, `"1s"`, `"10min"`.
    pub fn name(&self) -> &'static str {
        match self {
            CfmInterval::Ms3_3 => "3.33ms",
            CfmInterval::Ms10 => "10ms",
            CfmInterval::Ms100 => "100ms",
            CfmInterval::Sec1 => "1s",
            CfmInterval::Sec10 => "10s",
            CfmInterval::Min1 => "1min",
            CfmInterval::Min10 => "10min",
        }
    }
}

/// Loss-of-continuity timeout for `interval`: 3.5x the interval,
/// in microseconds.  A peer is declared LOC when no valid CCM
/// arrives within this time.
pub fn ccm_loc_timeout_us(interval: CfmInterval) -> u64 {
    interval.micros() * 7 / 2
}

/// One Continuity Check Message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CcmPdu {
    /// Maintenance Domain level (0-7).
    pub md_level: u8,
    /// Remote Defect Indication flag.
    pub rdi: bool,
    /// CCM interval.  `None` = not configured (no CCMs sent).
    pub interval: Option<CfmInterval>,
    /// Sequence number (0 when loss measurement is not running).
    pub seq: u32,
    /// Sending MEP's ID (1-8191).
    pub mep_id: u16,
    /// Maintenance Association ID (48 octets, zero-padded).
    pub maid: [u8; CFM_MAID_LEN],
    /// Y.1731 loss-measurement counters (0 when not running).
    pub tx_fcf: u32,
    pub rx_fcb: u32,
    pub tx_fcb: u32,
}

impl Default for CcmPdu {
    fn default() -> Self {
        CcmPdu {
            md_level: 0,
            rdi: false,
            interval: None,
            seq: 0,
            mep_id: 0,
            maid: [0u8; CFM_MAID_LEN],
            tx_fcf: 0,
            rx_fcb: 0,
            tx_fcb: 0,
        }
    }
}

/// Encode one CCM as a complete (untagged) Ethernet frame.  The
/// caller (dataplane) tags it with the MA's VLAN on egress.
/// Returns `None` when the interval is not configured.
pub fn ccm_encode(pdu: &CcmPdu, src_mac: [u8; 6]) -> Option<Vec<u8>> {
    let interval = pdu.interval?;
    let mut out = Vec::with_capacity(85);
    out.extend_from_slice(&cfm_ccm_dst(pdu.md_level));
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&CFM_ETHERTYPE.to_be_bytes());
    out.push(((pdu.md_level & 0x07) << 5) | (CFM_VERSION & 0x1f));
    out.push(CFM_OPCODE_CCM);
    let mut flags: u8 = interval.period_code() & 0x07;
    if pdu.rdi {
        flags |= CFM_CCM_FLAG_RDI;
    }
    out.push(flags);
    out.push(CFM_CCM_TLV_OFFSET);
    out.extend_from_slice(&pdu.seq.to_be_bytes());
    out.extend_from_slice(&pdu.mep_id.to_be_bytes());
    out.extend_from_slice(&pdu.maid);
    out.extend_from_slice(&pdu.tx_fcf.to_be_bytes());
    out.extend_from_slice(&pdu.rx_fcb.to_be_bytes());
    out.extend_from_slice(&pdu.tx_fcb.to_be_bytes());
    out.push(CFM_TLV_END);
    if out.len() < 60 {
        out.resize(60, 0);
    }
    Some(out)
}

/// Decode a CCM frame.  Returns `None` for a wrong EtherType /
/// OpCode / version / TLV offset, a truncated frame, an invalid
/// period code, or a frame whose first TLV is not the End TLV
/// (this module's CCMs carry no other TLVs; peers' Sender ID /
/// Port Status / Interface Status TLVs are NOT parsed — the frame
/// is rejected rather than mis-parsed).
pub fn ccm_decode(frame: &[u8]) -> Option<CcmPdu> {
    // 14 eth + 4 common + 4 seq + 2 mep + 48 maid + 12 counters + 1 end.
    if frame.len() < 85 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != CFM_ETHERTYPE {
        return None;
    }
    let md_level = (frame[14] >> 5) & 0x07;
    let version = frame[14] & 0x1f;
    if version != CFM_VERSION || frame[15] != CFM_OPCODE_CCM {
        return None;
    }
    let flags = frame[16];
    if frame[17] != CFM_CCM_TLV_OFFSET {
        return None;
    }
    let interval = CfmInterval::from_period_code(flags & 0x07)?;
    let seq = u32::from_be_bytes([frame[18], frame[19], frame[20], frame[21]]);
    let mep_id = u16::from_be_bytes([frame[22], frame[23]]);
    let mut maid = [0u8; CFM_MAID_LEN];
    maid.copy_from_slice(&frame[24..72]);
    let tx_fcf = u32::from_be_bytes([frame[72], frame[73], frame[74], frame[75]]);
    let rx_fcb = u32::from_be_bytes([frame[76], frame[77], frame[78], frame[79]]);
    let tx_fcb = u32::from_be_bytes([frame[80], frame[81], frame[82], frame[83]]);
    if frame[84] != CFM_TLV_END {
        return None;
    }
    // Destination must be the CCM multicast for this MD level.
    if frame[0..6] != cfm_ccm_dst(md_level) {
        return None;
    }
    Some(CcmPdu {
        md_level,
        rdi: flags & CFM_CCM_FLAG_RDI != 0,
        interval: Some(interval),
        seq,
        mep_id,
        maid,
        tx_fcf,
        rx_fcb,
        tx_fcb,
    })
}

/// One CFM Maintenance Association End Point.
#[derive(Clone, Debug, Default)]
pub struct CfmMep {
    /// MEP ID (1-8191).
    pub id: u16,
    /// Maintenance Domain level (0-7).
    pub md_level: u8,
    /// Maintenance Association name.
    pub ma_name: String,
    /// Port this MEP lives on.
    pub port: usize,
    /// CCM interval.  `None` = not configured (CCMs disabled).
    pub ccm_interval: Option<CfmInterval>,
    /// Last sequence number transmitted.
    pub seq: u32,
    /// Remote MEPs seen (MEP ID -> last-seen CCM's source MAC).
    /// Never invented: entries appear only from real CCMs.
    pub remote_meps: BTreeMap<u16, [u8; 6]>,
    /// This MEP is in RDI (a remote defect has been signalled).
    pub rdi: bool,
    /// Loss-of-continuity defects currently raised (remote MEP IDs).
    pub loc_defects: BTreeSet<u16>,
}

impl CfmMep {
    /// Is continuity checking active on this MEP?
    pub fn ccm_enabled(&self) -> bool {
        self.ccm_interval.is_some()
    }

    /// LOC timeout for this MEP's interval, if configured.
    pub fn loc_timeout_us(&self) -> Option<u64> {
        self.ccm_interval.map(ccm_loc_timeout_us)
    }

    /// Record a received CCM from `remote_id`/`src_mac`.
    /// Returns `true` iff this is a newly-seen remote MEP.
    pub fn note_remote(&mut self, remote_id: u16, src_mac: [u8; 6]) -> bool {
        self.loc_defects.remove(&remote_id);
        self.remote_meps.insert(remote_id, src_mac).is_none()
    }

    /// Raise a loss-of-continuity defect for `remote_id`.
    pub fn raise_loc(&mut self, remote_id: u16) {
        self.loc_defects.insert(remote_id);
    }
}

/// All CFM state for the switch.
#[derive(Clone, Debug, Default)]
pub struct CfmState {
    /// CFM enabled globally.  `false` by default.
    pub enabled: bool,
    /// MEPs, keyed by MEP ID.
    pub meps: BTreeMap<u16, CfmMep>,
}

impl CfmState {
    /// The MEP `id`, if configured.
    pub fn mep(&self, id: u16) -> Option<&CfmMep> {
        self.meps.get(&id)
    }
}

// ===========================================================================
// 802.3ah OAM (LFM)
// ===========================================================================

/// Slow Protocols EtherType (LACP, Marker, OAM).
pub const OAM_ETHERTYPE_SLOW: u16 = 0x8809;
/// Slow Protocols multicast destination (also used by LACP).
pub const OAM_DST_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x02];
/// OAM Slow Protocols subtype.
pub const OAM_SUBTYPE: u8 = 0x03;
/// Maximum OAMPDUs per second (802.3 cl. 57).
pub const OAM_MAX_PDUS_PER_SEC: u8 = 10;

/// OAMPDU codes (802.3 cl. 57.5).
pub const OAM_CODE_INFORMATION: u8 = 0x00;
pub const OAM_CODE_EVENT_NOTIFICATION: u8 = 0x01;
pub const OAM_CODE_VARIABLE_REQUEST: u8 = 0x02;
pub const OAM_CODE_VARIABLE_RESPONSE: u8 = 0x03;
pub const OAM_CODE_LOOPBACK_CONTROL: u8 = 0x04;
pub const OAM_CODE_ORGANIZATION_SPECIFIC: u8 = 0x05;

/// OAMPDU Flags bits.
pub const OAM_FLAG_LINK_FAULT: u16 = 0x0001;
pub const OAM_FLAG_DYING_GASP: u16 = 0x0002;
pub const OAM_FLAG_CRITICAL_EVENT: u16 = 0x0004;
pub const OAM_FLAG_LOCAL_EVALUATING: u16 = 0x0008;
pub const OAM_FLAG_LOCAL_STABLE: u16 = 0x0010;
pub const OAM_FLAG_REMOTE_EVALUATING: u16 = 0x0020;
pub const OAM_FLAG_REMOTE_STABLE: u16 = 0x0040;

/// OAMPDU TLV types.
pub const OAM_TLV_END: u8 = 0x00;
pub const OAM_TLV_LOCAL_INFO: u8 = 0x01;
pub const OAM_TLV_REMOTE_INFO: u8 = 0x02;
pub const OAM_TLV_ORG_SPECIFIC: u8 = 0xfe;
/// Information TLV value length used by this module's codec
/// (MODELLED — see module docs).
pub const OAM_INFO_TLV_LEN: u8 = 16;

/// Local / remote information carried in an Information OAMPDU.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OamInfo {
    /// OAM revision (incremented on configuration change).
    pub revision: u16,
    /// Discovery state code (see `OAM_STATE_*`).
    pub state: u8,
    /// OAM Configuration: bit 0 = unidirectional support,
    /// bit 1 = loopback support, bit 2 = link events, bit 3 =
    /// variable retrieval.
    pub config: u8,
    /// OAMPDU Configuration: max OAMPDU size class (0-7).
    pub pdu_config: u8,
    /// Vendor OUI.
    pub oui: [u8; 3],
    /// Vendor-specific information.
    pub vendor: u32,
}

/// OAM discovery state codes (802.3 cl. 57.3).
pub const OAM_STATE_FAULT: u8 = 0;
pub const OAM_STATE_ACTIVE_SEND_LOCAL: u8 = 1;
pub const OAM_STATE_PASSIVE_WAIT: u8 = 2;
pub const OAM_STATE_SEND_LOCAL_AND_REMOTE: u8 = 3;
pub const OAM_STATE_SEND_LOCAL_AND_REMOTE_OK: u8 = 4;
pub const OAM_STATE_SEND_ANY: u8 = 5;

/// Name of an OAM discovery state code.
pub fn oam_state_name(code: u8) -> &'static str {
    match code {
        OAM_STATE_FAULT => "fault",
        OAM_STATE_ACTIVE_SEND_LOCAL => "active-send-local",
        OAM_STATE_PASSIVE_WAIT => "passive-wait",
        OAM_STATE_SEND_LOCAL_AND_REMOTE => "send-local-and-remote",
        OAM_STATE_SEND_LOCAL_AND_REMOTE_OK => "send-local-and-remote-ok",
        OAM_STATE_SEND_ANY => "send-any",
        _ => "unknown",
    }
}

/// One Information OAMPDU (code 0x00) as decoded by this module.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OamPdu {
    /// Flags field.
    pub flags: u16,
    /// OAMPDU code (0x00 for Information).
    pub code: u8,
    /// Local information TLV, if present.
    pub local: Option<OamInfo>,
    /// Remote information TLV, if present (echo of the peer).
    pub remote: Option<OamInfo>,
}

/// Encode an Information OAMPDU as a complete (untagged) Ethernet
/// frame, padded to the 60-byte minimum.  `local` is always
/// included; `remote` is included when this node has learned the
/// peer's information (discovery).  The Information TLV layout is
/// MODELLED (see module docs).
pub fn oampdu_encode(pdu: &OamPdu, src_mac: [u8; 6]) -> Vec<u8> {
    let mut out = Vec::with_capacity(60);
    out.extend_from_slice(&OAM_DST_MAC);
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&OAM_ETHERTYPE_SLOW.to_be_bytes());
    out.push(OAM_SUBTYPE);
    out.extend_from_slice(&pdu.flags.to_be_bytes());
    out.push(OAM_CODE_INFORMATION);
    if let Some(info) = pdu.local {
        encode_info_tlv(OAM_TLV_LOCAL_INFO, &info, &mut out);
    }
    if let Some(info) = pdu.remote {
        encode_info_tlv(OAM_TLV_REMOTE_INFO, &info, &mut out);
    }
    out.push(OAM_TLV_END);
    if out.len() < 60 {
        out.resize(60, 0);
    }
    out
}

/// Encode one Information TLV: type, length (value length, 16),
/// then the 16-octet value.  The last 4 value octets are reserved
/// (zero) — MODELLED padding, see module docs.
fn encode_info_tlv(typ: u8, info: &OamInfo, out: &mut Vec<u8>) {
    out.push(typ);
    out.push(OAM_INFO_TLV_LEN);
    out.extend_from_slice(&info.revision.to_be_bytes());
    out.push(info.state);
    out.push(info.config);
    out.push(info.pdu_config);
    out.extend_from_slice(&info.oui);
    out.extend_from_slice(&info.vendor.to_be_bytes());
    out.extend_from_slice(&[0u8; 4]); // reserved, modelled
}

/// Decode one Information TLV value (16 octets) into [`OamInfo`].
/// Only the first 12 octets are interpreted; the rest are ignored,
/// so either padding convention is tolerated on receipt.
fn decode_info_tlv(value: &[u8]) -> Option<OamInfo> {
    if value.len() < 12 {
        return None;
    }
    let mut oui = [0u8; 3];
    oui.copy_from_slice(&value[5..8]);
    Some(OamInfo {
        revision: u16::from_be_bytes([value[0], value[1]]),
        state: value[2],
        config: value[3],
        pdu_config: value[4],
        oui,
        vendor: u32::from_be_bytes([value[8], value[9], value[10], value[11]]),
    })
}

/// Decode an OAMPDU frame.  Only Information OAMPDUs (code 0x00)
/// are decoded; other codes are recognised by
/// [`oampdu_code`] but return `None` here.  Returns `None` for a
/// wrong destination / EtherType / subtype, a truncated frame, or
/// a malformed TLV.  Trailing padding after the End TLV is ignored.
pub fn oampdu_decode(frame: &[u8]) -> Option<OamPdu> {
    if frame.len() < 14 + 1 + 2 + 1 {
        return None;
    }
    if frame[0..6] != OAM_DST_MAC {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != OAM_ETHERTYPE_SLOW {
        return None;
    }
    if frame[14] != OAM_SUBTYPE {
        return None;
    }
    let flags = u16::from_be_bytes([frame[15], frame[16]]);
    let code = frame[17];
    if code != OAM_CODE_INFORMATION {
        return None;
    }
    let mut local = None;
    let mut remote = None;
    let mut off = 18usize;
    let mut ended = false;
    while off < frame.len() {
        let typ = frame[off];
        if typ == OAM_TLV_END {
            ended = true;
            break;
        }
        if off + 2 > frame.len() {
            return None;
        }
        let len = frame[off + 1] as usize;
        if off + 2 + len > frame.len() {
            return None;
        }
        let value = &frame[off + 2..off + 2 + len];
        match typ {
            OAM_TLV_LOCAL_INFO => local = decode_info_tlv(value),
            OAM_TLV_REMOTE_INFO => remote = decode_info_tlv(value),
            _ => {} // organisation-specific and unknown TLVs skipped
        }
        off += 2 + len;
    }
    if !ended {
        return None;
    }
    Some(OamPdu {
        flags,
        code,
        local,
        remote,
    })
}

/// OAMPDU code of a Slow Protocols frame, or `None` when the frame
/// is not an OAMPDU (wrong destination / EtherType / subtype /
/// truncated).
pub fn oampdu_code(frame: &[u8]) -> Option<u8> {
    if frame.len() < 18 {
        return None;
    }
    if frame[0..6] != OAM_DST_MAC {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != OAM_ETHERTYPE_SLOW {
        return None;
    }
    if frame[14] != OAM_SUBTYPE {
        return None;
    }
    Some(frame[17])
}

/// 802.3ah discovery transition (cl. 57.3, simplified to the
/// states this module tracks).  Given the current state, whether
/// the peer's information has been received, and whether a local
/// fault is present, returns the next state.
///
/// ```text
/// fault                -> FAULT
/// active, no peer info -> ACTIVE_SEND_LOCAL
/// active, peer info    -> SEND_LOCAL_AND_REMOTE
/// passive, no peer     -> PASSIVE_WAIT
/// peer info + stable   -> SEND_LOCAL_AND_REMOTE_OK
/// ```
pub fn oam_discovery_next(
    current: u8,
    active_mode: bool,
    peer_info_seen: bool,
    peer_stable: bool,
    fault: bool,
) -> u8 {
    if fault {
        return OAM_STATE_FAULT;
    }
    if peer_info_seen && peer_stable {
        return OAM_STATE_SEND_LOCAL_AND_REMOTE_OK;
    }
    if peer_info_seen {
        return OAM_STATE_SEND_LOCAL_AND_REMOTE;
    }
    if active_mode {
        return OAM_STATE_ACTIVE_SEND_LOCAL;
    }
    let _ = current;
    OAM_STATE_PASSIVE_WAIT
}

/// One port's 802.3ah OAM (LFM) state.
#[derive(Clone, Debug, Default)]
pub struct OamLfmPort {
    /// OAM enabled on this port.  `false` by default.
    pub enabled: bool,
    /// `"active"` or `"passive"` mode.
    pub mode: String,
    /// Discovery state code (see `OAM_STATE_*`).
    pub state: u8,
    /// Peer's information, once discovered.  Never invented.
    pub peer_info: Option<OamInfo>,
    /// Local fault flags currently signalled (see `OAM_FLAG_*`).
    pub local_fault_flags: u16,
    /// Remote fault flags last received from the peer.
    pub remote_fault_flags: u16,
    /// OAMPDUs transmitted / received (real counters only).
    pub tx_pdus: u64,
    pub rx_pdus: u64,
    /// Remote loopback currently in effect on this port.
    pub remote_loopback: bool,
}

impl OamLfmPort {
    /// Is the discovery complete (peer's info received and stable)?
    pub fn discovered(&self) -> bool {
        self.state == OAM_STATE_SEND_LOCAL_AND_REMOTE_OK && self.peer_info.is_some()
    }

    /// Is a fault currently signalled in either direction?
    pub fn faulted(&self) -> bool {
        self.state == OAM_STATE_FAULT
            || self.local_fault_flags
                & (OAM_FLAG_LINK_FAULT | OAM_FLAG_DYING_GASP | OAM_FLAG_CRITICAL_EVENT)
                != 0
            || self.remote_fault_flags
                & (OAM_FLAG_LINK_FAULT | OAM_FLAG_DYING_GASP | OAM_FLAG_CRITICAL_EVENT)
                != 0
    }
}

/// All 802.3ah OAM state for the switch.
#[derive(Clone, Debug, Default)]
pub struct OamLfmState {
    /// Per-port OAM state, keyed by port index.
    pub ports: BTreeMap<usize, OamLfmPort>,
}

// ===========================================================================
// ELSM (Extreme, modelled)
// ===========================================================================

/// One port's ELSM (Extreme Link Status Monitoring) state.
///
/// ELSM is Extreme Networks' proprietary name for link-fault
/// monitoring.  No wire codec: the PDU format is proprietary and
/// was not retrieved verbatim, so this is software-modelled state
/// only.  The hello interval is configurable with NO default.
#[derive(Clone, Debug, Default)]
pub struct ElsmPort {
    /// ELSM enabled on this port.  `false` by default.
    pub enabled: bool,
    /// Link state as ELSM sees it: `"up"`, `"down"` or `"fault"`.
    pub state: String,
    /// Hello interval in seconds, if configured.  `None` = not
    /// configured (no verified default exists).
    pub hello_interval_secs: Option<u32>,
    /// Hellos transmitted / received (real counters only).
    pub tx_hellos: u64,
    pub rx_hellos: u64,
}

/// All ELSM state for the switch.
#[derive(Clone, Debug, Default)]
pub struct ElsmState {
    /// Per-port ELSM state, keyed by port index.
    pub ports: BTreeMap<usize, ElsmPort>,
}

// ===========================================================================
// Loopback-detection / Loop Protect
// ===========================================================================

/// One port's loopback-detection / Loop Protect state.
///
/// Detection: the switch sends its own loop-detect frames and, if
/// one returns on the same port, the port is looped.  No standard
/// PDU exists, so there is no wire codec and no invented timer
/// defaults.
#[derive(Clone, Debug, Default)]
pub struct LoopProtectPort {
    /// Loop Protect enabled on this port.  `false` by default.
    pub enabled: bool,
    /// Action on detecting a loop: `"shutdown"` (down-when-looped)
    /// or `"log"`.
    pub action: String,
    /// Detection state: `"ok"`, `"loop-detected"` or `"shutdown"`.
    pub state: String,
    /// Loop-detect frame transmit interval, seconds, if
    /// configured.  `None` = not configured (no verified default).
    pub tx_interval_secs: Option<u32>,
    /// Loops detected on this port (real counter only).
    pub loops_detected: u64,
}

impl LoopProtectPort {
    /// This port is currently shut down because of a loop.
    pub fn is_shut(&self) -> bool {
        self.state == "shutdown"
    }

    /// An own loop-detect frame returned on this port: record the
    /// loop and apply the configured action.
    pub fn on_own_frame_return(&mut self) {
        self.loops_detected += 1;
        if self.action == "shutdown" {
            self.state = "shutdown".to_string();
        } else {
            self.state = "loop-detected".to_string();
        }
    }

    /// Clear a loop condition (operator action / link flap).
    pub fn clear_loop(&mut self) {
        self.state = "ok".to_string();
    }
}

/// All loopback-detection state for the switch.
#[derive(Clone, Debug, Default)]
pub struct LoopProtectState {
    /// Per-port state, keyed by port index.
    pub ports: BTreeMap<usize, LoopProtectPort>,
}

impl LoopProtectState {
    /// Is Loop Protect enabled on `port`?
    pub fn enabled_on(&self, port: usize) -> bool {
        self.ports
            .get(&port)
            .map(|p| p.enabled)
            .unwrap_or(false)
    }
}

// ===========================================================================
// MVRP (IEEE 802.1ak)
// ===========================================================================

/// MVRP EtherType (verified via the Wireshark MVRP dissector page).
pub const MVRP_ETHERTYPE: u16 = 0x88F5;
/// MVRP multicast destination (verified via the Wireshark MVRP
/// dissector page).
pub const MVRP_DST_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x21];

/// MRP/MVRP timers.  All fields are `Option`: there is NO
/// invented default — the report flags MVRP/GARP timers as not
/// verified, and they were not verified against the 802.1ak text.
/// (One secondary source reports Join 200 ms / Leave 600 ms /
/// LeaveAll 10 s; those values are NOT adopted here.)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MvrpTimers {
    /// Join timer, milliseconds.
    pub join_ms: Option<u32>,
    /// Leave timer, milliseconds.
    pub leave_ms: Option<u32>,
    /// LeaveAll timer, milliseconds.
    pub leave_all_ms: Option<u32>,
}

/// One port's MVRP state.
#[derive(Clone, Debug, Default)]
pub struct MvrpPort {
    /// MVRP enabled on this port (trunk ports only).  `false` by
    /// default.
    pub enabled: bool,
    /// Registration mode: `"normal"`, `"fixed"` or `"forbidden"`.
    pub registration_mode: String,
    /// MRP timers for this port (all `None` until configured).
    pub timers: MvrpTimers,
    /// VLANs this port has declared (it needs them).
    pub declared_vlans: BTreeSet<u16>,
    /// VLANs registered on this port (learned from neighbours or
    /// declared locally and propagated).
    pub registered_vlans: BTreeSet<u16>,
}

impl MvrpPort {
    /// Registration mode, defaulting to `"normal"`.
    pub fn registration_mode_or_default(&self) -> &str {
        if self.registration_mode.is_empty() {
            "normal"
        } else {
            &self.registration_mode
        }
    }

    /// Declare a VLAN on this port (Join).  Forbidden ports never
    /// declare or register.
    pub fn declare_vlan(&mut self, vlan: u16) {
        if self.registration_mode_or_default() == "forbidden" {
            return;
        }
        self.declared_vlans.insert(vlan);
        self.registered_vlans.insert(vlan);
    }

    /// Withdraw a VLAN declaration (Leave).
    pub fn withdraw_vlan(&mut self, vlan: u16) {
        self.declared_vlans.remove(&vlan);
        self.registered_vlans.remove(&vlan);
    }

    /// Register a VLAN learned from a neighbour's declaration.
    /// Forbidden ports refuse; fixed ports register everything
    /// they are told about (they never prune).
    pub fn register_learned(&mut self, vlan: u16) {
        if self.registration_mode_or_default() == "forbidden" {
            return;
        }
        self.registered_vlans.insert(vlan);
    }

    /// LeaveAll: drop all registrations that this port did not
    /// declare itself (they must re-register).
    pub fn leave_all(&mut self) {
        let declared = self.declared_vlans.clone();
        self.registered_vlans.retain(|v| declared.contains(v));
    }

    /// Is `vlan` currently registered on this port (so the trunk
    /// carries it)?
    pub fn vlan_registered(&self, vlan: u16) -> bool {
        self.registered_vlans.contains(&vlan)
    }
}

/// All MVRP state for the switch.
#[derive(Clone, Debug, Default)]
pub struct MvrpState {
    /// MVRP enabled globally.  `false` by default.
    pub enabled: bool,
    /// Per-port MVRP state, keyed by port index.
    pub ports: BTreeMap<usize, MvrpPort>,
}

// ===========================================================================
// Top-level OAM state
// ===========================================================================

/// All Ethernet OAM state for the switch.
#[derive(Clone, Debug, Default)]
pub struct OamState {
    pub cfm: CfmState,
    pub lfm: OamLfmState,
    pub elsm: ElsmState,
    pub loop_protect: LoopProtectState,
    pub mvrp: MvrpState,
}

impl OamState {
    /// Is any OAM feature enabled?
    pub fn any_enabled(&self) -> bool {
        self.cfm.enabled
            || self.lfm.ports.values().any(|p| p.enabled)
            || self.elsm.ports.values().any(|p| p.enabled)
            || self.loop_protect.ports.values().any(|p| p.enabled)
            || self.mvrp.enabled
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Ethernet OAM: CFM {} MVRP {}\n",
            if self.cfm.enabled { "enabled" } else { "disabled" },
            if self.mvrp.enabled { "enabled" } else { "disabled" }
        ));
        if self.cfm.meps.is_empty() {
            out.push_str("  CFM MEPs: none\n");
        } else {
            for (id, m) in &self.cfm.meps {
                out.push_str(&format!(
                    "  CFM MEP {} level {} ma {} port {} ccm {} remote-meps {} loc-defects {}\n",
                    id,
                    m.md_level,
                    if m.ma_name.is_empty() { "-" } else { &m.ma_name },
                    m.port,
                    m.ccm_interval.map(|i| i.name()).unwrap_or("-"),
                    m.remote_meps.len(),
                    m.loc_defects.len()
                ));
            }
        }
        if self.lfm.ports.is_empty() {
            out.push_str("  802.3ah OAM ports: none\n");
        } else {
            for (port, p) in &self.lfm.ports {
                out.push_str(&format!(
                    "  OAM port {} {} mode {} state {} peer {} tx {} rx {}\n",
                    port,
                    if p.enabled { "enabled" } else { "disabled" },
                    if p.mode.is_empty() { "-" } else { &p.mode },
                    oam_state_name(p.state),
                    if p.peer_info.is_some() { "seen" } else { "none" },
                    p.tx_pdus,
                    p.rx_pdus
                ));
            }
        }
        if self.elsm.ports.is_empty() {
            out.push_str("  ELSM ports: none\n");
        } else {
            for (port, p) in &self.elsm.ports {
                out.push_str(&format!(
                    "  ELSM port {} {} state {} tx {} rx {}\n",
                    port,
                    if p.enabled { "enabled" } else { "disabled" },
                    if p.state.is_empty() { "-" } else { &p.state },
                    p.tx_hellos,
                    p.rx_hellos
                ));
            }
        }
        if self.loop_protect.ports.is_empty() {
            out.push_str("  Loop Protect ports: none\n");
        } else {
            for (port, p) in &self.loop_protect.ports {
                out.push_str(&format!(
                    "  LoopProtect port {} {} action {} state {} loops {}\n",
                    port,
                    if p.enabled { "enabled" } else { "disabled" },
                    if p.action.is_empty() { "-" } else { &p.action },
                    if p.state.is_empty() { "-" } else { &p.state },
                    p.loops_detected
                ));
            }
        }
        if self.mvrp.ports.is_empty() {
            out.push_str("  MVRP ports: none\n");
        } else {
            for (port, p) in &self.mvrp.ports {
                out.push_str(&format!(
                    "  MVRP port {} {} mode {} declared [{}] registered [{}]\n",
                    port,
                    if p.enabled { "enabled" } else { "disabled" },
                    p.registration_mode_or_default(),
                    p.declared_vlans
                        .iter()
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(","),
                    p.registered_vlans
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
        for (id, m) in &self.cfm.meps {
            lines.push(format!("ethernet cfm mep {} ma {}", id, m.ma_name));
            lines.push(format!(" level {}", m.md_level));
            lines.push(format!(" interface {}", m.port));
            if let Some(i) = m.ccm_interval {
                lines.push(format!(" continuity-check interval {}", i.name()));
            }
        }
        for (port, p) in &self.lfm.ports {
            if p.enabled {
                lines.push(format!("interface {}", port));
                let mode = if p.mode.is_empty() { "active" } else { &p.mode };
                lines.push(format!(" ethernet oam mode {}", mode));
            }
        }
        for (port, p) in &self.elsm.ports {
            if p.enabled {
                lines.push(format!("interface {}", port));
                lines.push(" elsm enable".to_string());
                if let Some(h) = p.hello_interval_secs {
                    lines.push(format!(" elsm hello-interval {}", h));
                }
            }
        }
        for (port, p) in &self.loop_protect.ports {
            if p.enabled {
                lines.push(format!("interface {}", port));
                let action = if p.action.is_empty() { "shutdown" } else { &p.action };
                lines.push(format!(" loop-protect action {}", action));
                if let Some(t) = p.tx_interval_secs {
                    lines.push(format!(" loop-protect transmit-interval {}", t));
                }
            }
        }
        for (port, p) in &self.mvrp.ports {
            if p.enabled {
                lines.push(format!("interface {}", port));
                lines.push(" mvrp enable".to_string());
                if p.registration_mode_or_default() != "normal" {
                    lines.push(format!(
                        " mvrp registration {}",
                        p.registration_mode_or_default()
                    ));
                }
                if let Some(t) = p.timers.join_ms {
                    lines.push(format!(" mvrp timer join {}", t));
                }
                if let Some(t) = p.timers.leave_ms {
                    lines.push(format!(" mvrp timer leave {}", t));
                }
                if let Some(t) = p.timers.leave_all_ms {
                    lines.push(format!(" mvrp timer leave-all {}", t));
                }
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

    fn maid(name: &str) -> [u8; CFM_MAID_LEN] {
        let mut m = [0u8; CFM_MAID_LEN];
        for (i, b) in name.as_bytes().iter().take(CFM_MAID_LEN).enumerate() {
            m[i] = *b;
        }
        m
    }

    #[test]
    fn cfm_interval_period_codes() {
        assert_eq!(CfmInterval::Ms3_3.period_code(), 1);
        assert_eq!(CfmInterval::Ms10.period_code(), 2);
        assert_eq!(CfmInterval::Ms100.period_code(), 3);
        assert_eq!(CfmInterval::Sec1.period_code(), 4);
        assert_eq!(CfmInterval::Sec10.period_code(), 5);
        assert_eq!(CfmInterval::Min1.period_code(), 6);
        assert_eq!(CfmInterval::Min10.period_code(), 7);
        assert_eq!(CfmInterval::from_period_code(0), None);
        assert_eq!(CfmInterval::from_period_code(4), Some(CfmInterval::Sec1));
        assert_eq!(CfmInterval::from_period_code(8), None);
        assert_eq!(CfmInterval::Ms3_3.micros(), 3_333);
        assert_eq!(CfmInterval::Sec1.micros(), 1_000_000);
        // LOC timeout is 3.5x the interval.
        assert_eq!(ccm_loc_timeout_us(CfmInterval::Sec1), 3_500_000);
        assert_eq!(ccm_loc_timeout_us(CfmInterval::Sec10), 35_000_000);
    }

    #[test]
    fn cfm_ccm_dst_per_level() {
        assert_eq!(cfm_ccm_dst(0), [0x01, 0x80, 0xc2, 0x00, 0x00, 0x30]);
        assert_eq!(cfm_ccm_dst(2), [0x01, 0x80, 0xc2, 0x00, 0x00, 0x32]);
        assert_eq!(cfm_ccm_dst(7), [0x01, 0x80, 0xc2, 0x00, 0x00, 0x37]);
        assert!(cfm_mep_id_valid(1));
        assert!(cfm_mep_id_valid(8191));
        assert!(!cfm_mep_id_valid(0));
        assert!(!cfm_mep_id_valid(8192));
    }

    #[test]
    fn ccm_encode_decode_roundtrip() {
        let pdu = CcmPdu {
            md_level: 2,
            rdi: false,
            interval: Some(CfmInterval::Sec10),
            seq: 42,
            mep_id: 100,
            maid: maid("MA-1"),
            tx_fcf: 1000,
            rx_fcb: 999,
            tx_fcb: 998,
        };
        let frame = ccm_encode(&pdu, MAC_A).expect("interval configured");
        assert_eq!(frame.len(), 85);
        assert_eq!(&frame[0..6], &[0x01, 0x80, 0xc2, 0x00, 0x00, 0x32]);
        assert_eq!(&frame[6..12], &MAC_A);
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), 0x8902);
        assert_eq!(frame[14], 2 << 5, "MD level 2, version 0");
        assert_eq!(frame[15], 1, "OpCode CCM");
        assert_eq!(frame[16], 5, "flags: period code 5 (10s), no RDI");
        assert_eq!(frame[17], 70, "TLV Offset");
        assert_eq!(u32::from_be_bytes([frame[18], frame[19], frame[20], frame[21]]), 42);
        assert_eq!(u16::from_be_bytes([frame[22], frame[23]]), 100);
        assert_eq!(&frame[24..28], b"MA-1");
        assert_eq!(u32::from_be_bytes([frame[72], frame[73], frame[74], frame[75]]), 1000);
        assert_eq!(frame[84], 0, "End TLV");

        let got = ccm_decode(&frame).unwrap();
        assert_eq!(got, pdu);
    }

    #[test]
    fn ccm_rdi_flag_roundtrip() {
        let pdu = CcmPdu {
            md_level: 0,
            rdi: true,
            interval: Some(CfmInterval::Min1),
            seq: 1,
            mep_id: 1,
            ..Default::default()
        };
        let frame = ccm_encode(&pdu, MAC_A).unwrap();
        assert_eq!(frame[16], 0x80 | 6);
        let got = ccm_decode(&frame).unwrap();
        assert!(got.rdi);
        assert_eq!(got.interval, Some(CfmInterval::Min1));
    }

    #[test]
    fn ccm_encode_needs_interval_and_decode_rejects_garbage() {
        let no_interval = CcmPdu {
            md_level: 2,
            interval: None,
            mep_id: 5,
            ..Default::default()
        };
        assert!(ccm_encode(&no_interval, MAC_A).is_none(), "no default interval");

        let pdu = CcmPdu {
            md_level: 2,
            interval: Some(CfmInterval::Sec1),
            mep_id: 5,
            ..Default::default()
        };
        let frame = ccm_encode(&pdu, MAC_A).unwrap();
        assert!(ccm_decode(&[]).is_none());
        assert!(ccm_decode(&frame[..40]).is_none());
        let mut bad = frame.clone();
        bad[15] = 3; // LBM, not CCM
        assert!(ccm_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[17] = 69; // wrong TLV Offset
        assert!(ccm_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[16] = 0; // period code 0 is invalid
        assert!(ccm_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[84] = 1; // first TLV is not End
        assert!(ccm_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[5] = 0x33; // wrong CCM multicast for level 2
        assert!(ccm_decode(&bad).is_none());
    }

    #[test]
    fn cfm_mep_remote_tracking_and_loc() {
        let mut mep = CfmMep {
            id: 100,
            md_level: 2,
            ma_name: "MA-1".to_string(),
            port: 1,
            ccm_interval: Some(CfmInterval::Sec10),
            ..Default::default()
        };
        assert!(mep.ccm_enabled());
        assert_eq!(mep.loc_timeout_us(), Some(35_000_000));
        assert!(mep.note_remote(200, MAC_B), "new remote MEP");
        assert!(!mep.note_remote(200, MAC_B), "already known");
        assert_eq!(mep.remote_meps.len(), 1);
        mep.raise_loc(200);
        assert!(mep.loc_defects.contains(&200));
        assert!(!mep.note_remote(200, MAC_B), "already-known MEP");
        assert!(mep.loc_defects.is_empty(), "re-seen CCM clears LOC");
    }

    #[test]
    fn oampdu_encode_decode_roundtrip() {
        let info = OamInfo {
            revision: 3,
            state: OAM_STATE_SEND_LOCAL_AND_REMOTE_OK,
            config: 0x0e,
            pdu_config: 5,
            oui: [0x00, 0x11, 0x22],
            vendor: 0xdead_beef,
        };
        let pdu = OamPdu {
            flags: OAM_FLAG_LOCAL_STABLE | OAM_FLAG_REMOTE_STABLE,
            code: OAM_CODE_INFORMATION,
            local: Some(info),
            remote: Some(info),
        };
        let frame = oampdu_encode(&pdu, MAC_A);
        assert!(frame.len() >= 60);
        assert_eq!(&frame[0..6], &OAM_DST_MAC);
        assert_eq!(&frame[6..12], &MAC_A);
        assert_eq!(u16::from_be_bytes([frame[12], frame[13]]), 0x8809);
        assert_eq!(frame[14], 0x03, "OAM subtype");
        assert_eq!(
            u16::from_be_bytes([frame[15], frame[16]]),
            OAM_FLAG_LOCAL_STABLE | OAM_FLAG_REMOTE_STABLE
        );
        assert_eq!(frame[17], 0x00, "Information code");
        assert_eq!(frame[18], OAM_TLV_LOCAL_INFO);
        assert_eq!(frame[19], 16, "Information TLV length");
        assert_eq!(u16::from_be_bytes([frame[20], frame[21]]), 3, "revision");
        assert_eq!(frame[22], OAM_STATE_SEND_LOCAL_AND_REMOTE_OK);
        // Remote Information TLV follows at offset 18 + 2 + 16 = 36.
        assert_eq!(frame[36], OAM_TLV_REMOTE_INFO);
        assert_eq!(frame[54], OAM_TLV_END);

        let got = oampdu_decode(&frame).unwrap();
        assert_eq!(got, pdu);
        assert_eq!(oampdu_code(&frame), Some(OAM_CODE_INFORMATION));
    }

    #[test]
    fn oampdu_decode_rejects_garbage() {
        let frame = oampdu_encode(
            &OamPdu {
                flags: 0,
                code: OAM_CODE_INFORMATION,
                local: Some(OamInfo::default()),
                remote: None,
            },
            MAC_A,
        );
        assert!(oampdu_decode(&[]).is_none());
        let mut bad = frame.clone();
        bad[0] = 0x02; // wrong destination
        assert!(oampdu_decode(&bad).is_none());
        let mut bad = frame.clone();
        bad[14] = 0x01; // LACP subtype, not OAM
        assert!(oampdu_decode(&bad).is_none());
        assert_eq!(oampdu_code(&bad), None);
        let mut bad = frame.clone();
        bad[17] = OAM_CODE_EVENT_NOTIFICATION; // not Information
        assert!(oampdu_decode(&bad).is_none());
        assert_eq!(
            oampdu_code(&bad),
            Some(OAM_CODE_EVENT_NOTIFICATION),
            "code is still recognisable"
        );
        // Truncated before the End TLV: no End TLV is found.
        assert!(oampdu_decode(&frame[..36]).is_none());
    }

    #[test]
    fn oam_discovery_state_machine() {
        assert_eq!(
            oam_discovery_next(OAM_STATE_FAULT, true, false, false, false),
            OAM_STATE_ACTIVE_SEND_LOCAL
        );
        assert_eq!(
            oam_discovery_next(OAM_STATE_PASSIVE_WAIT, false, false, false, false),
            OAM_STATE_PASSIVE_WAIT
        );
        assert_eq!(
            oam_discovery_next(
                OAM_STATE_ACTIVE_SEND_LOCAL,
                true,
                true,
                false,
                false
            ),
            OAM_STATE_SEND_LOCAL_AND_REMOTE
        );
        assert_eq!(
            oam_discovery_next(
                OAM_STATE_SEND_LOCAL_AND_REMOTE,
                true,
                true,
                true,
                false
            ),
            OAM_STATE_SEND_LOCAL_AND_REMOTE_OK
        );
        assert_eq!(
            oam_discovery_next(
                OAM_STATE_SEND_LOCAL_AND_REMOTE_OK,
                true,
                true,
                true,
                true
            ),
            OAM_STATE_FAULT,
            "any fault forces FAULT"
        );
        assert_eq!(oam_state_name(OAM_STATE_SEND_ANY), "send-any");
        assert_eq!(oam_state_name(99), "unknown");
    }

    #[test]
    fn oam_lfm_port_fault_detection() {
        let mut p = OamLfmPort {
            enabled: true,
            mode: "active".to_string(),
            state: OAM_STATE_SEND_LOCAL_AND_REMOTE_OK,
            peer_info: Some(OamInfo::default()),
            ..Default::default()
        };
        assert!(p.discovered());
        assert!(!p.faulted());
        p.remote_fault_flags = OAM_FLAG_LINK_FAULT;
        assert!(p.faulted(), "peer's link-fault flag faults the port");
        p.remote_fault_flags = 0;
        p.local_fault_flags = OAM_FLAG_DYING_GASP;
        assert!(p.faulted());
    }

    #[test]
    fn loop_protect_shutdown_vs_log() {
        let mut shut = LoopProtectPort {
            enabled: true,
            action: "shutdown".to_string(),
            state: "ok".to_string(),
            ..Default::default()
        };
        shut.on_own_frame_return();
        assert_eq!(shut.loops_detected, 1);
        assert!(shut.is_shut());
        shut.clear_loop();
        assert_eq!(shut.state, "ok");
        assert!(!shut.is_shut());

        let mut log = LoopProtectPort {
            enabled: true,
            action: "log".to_string(),
            state: "ok".to_string(),
            ..Default::default()
        };
        log.on_own_frame_return();
        assert_eq!(log.state, "loop-detected");
        assert!(!log.is_shut());
    }

    #[test]
    fn mvrp_declare_register_leaveall() {
        let mut p = MvrpPort {
            enabled: true,
            ..Default::default()
        };
        assert_eq!(p.registration_mode_or_default(), "normal");
        assert_eq!(p.timers.join_ms, None, "no invented timer default");
        assert_eq!(p.timers.leave_ms, None);
        assert_eq!(p.timers.leave_all_ms, None);

        p.declare_vlan(10);
        p.register_learned(20);
        assert!(p.vlan_registered(10));
        assert!(p.vlan_registered(20));
        p.leave_all();
        assert!(p.vlan_registered(10), "own declaration survives LeaveAll");
        assert!(!p.vlan_registered(20), "learned registration is dropped");
        p.withdraw_vlan(10);
        assert!(!p.vlan_registered(10));

        // Forbidden ports never declare or register.
        let mut f = MvrpPort {
            enabled: true,
            registration_mode: "forbidden".to_string(),
            ..Default::default()
        };
        f.declare_vlan(10);
        f.register_learned(20);
        assert!(!f.vlan_registered(10));
        assert!(!f.vlan_registered(20));
    }

    #[test]
    fn default_oam_state_is_inert() {
        let s = OamState::default();
        assert!(!s.any_enabled());
        assert!(s.cfm.meps.is_empty());
        assert!(s.lfm.ports.is_empty());
        assert!(s.elsm.ports.is_empty());
        assert!(s.loop_protect.ports.is_empty());
        assert!(s.mvrp.ports.is_empty());
        assert!(s.save_lines().is_empty());
        let show = s.show();
        assert!(show.contains("CFM disabled"));
        assert!(show.contains("MVRP disabled"));
    }

    #[test]
    fn show_and_save_lines() {
        let mut s = OamState::default();
        s.cfm.enabled = true;
        s.cfm.meps.insert(
            100,
            CfmMep {
                id: 100,
                md_level: 2,
                ma_name: "MA-1".to_string(),
                port: 1,
                ccm_interval: Some(CfmInterval::Sec10),
                ..Default::default()
            },
        );
        s.lfm.ports.insert(
            1,
            OamLfmPort {
                enabled: true,
                mode: "active".to_string(),
                state: OAM_STATE_SEND_LOCAL_AND_REMOTE_OK,
                ..Default::default()
            },
        );
        s.loop_protect.ports.insert(
            2,
            LoopProtectPort {
                enabled: true,
                action: "shutdown".to_string(),
                state: "ok".to_string(),
                ..Default::default()
            },
        );
        s.mvrp.enabled = true;
        let mut mp = MvrpPort {
            enabled: true,
            ..Default::default()
        };
        mp.declare_vlan(10);
        s.mvrp.ports.insert(3, mp);
        let show = s.show();
        assert!(show.contains("CFM MEP 100 level 2 ma MA-1 port 1 ccm 10s"));
        assert!(show.contains("OAM port 1 enabled mode active"));
        assert!(show.contains("LoopProtect port 2 enabled action shutdown"));
        assert!(show.contains("MVRP port 3 enabled mode normal"));
        let lines = s.save_lines();
        assert!(lines.iter().any(|l| l.contains("ethernet cfm mep 100")));
        assert!(lines
            .iter()
            .any(|l| l.contains("continuity-check interval 10s")));
        assert!(lines.iter().any(|l| l.contains("ethernet oam mode active")));
        assert!(lines.iter().any(|l| l.contains("loop-protect action shutdown")));
        assert!(lines.iter().any(|l| l.contains("mvrp enable")));
    }
}
