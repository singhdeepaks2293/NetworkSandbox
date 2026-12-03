//! SNMP traps / notifications (SNMPv2-Trap and Inform PDUs, RFC 3416 §4.2.6).
//!
//! Every trap in this module fires ONLY from a real event inside the
//! router — a real dataplane interface state change, a real OSPF/BGP
//! neighbour state transition, a real `write memory`, a real failed
//! SNMP community check, a real measured CPU threshold crossing. There
//! is no scripted or test-only firing path (the one exception is the
//! EOS `test snmp notification` command, which by vendor design sends
//! a test trap on operator request).
//!
//! Sources (all OIDs and OBJECTS lists verified from the MIB/RFC text,
//! 2026-12-02; see `research_notes/snmp-traps-eos-iosxe-20261202-0531`):
//! * RFC 3418 (SNMPv2-MIB): coldStart/warmStart/linkDown/linkUp/
//!   authenticationFailure.
//! * RFC 4750 (OSPF-TRAP-MIB) + RFC 2328: OSPF traps; every OBJECTS
//!   list starts with `ospfRouterId`.
//! * RFC 4273 (BGP4-MIB) + CISCO-BGP4-MIB: `bgpEstablished`,
//!   `bgpBackwardTransition` (RFC 1657 v1 numbering `.15.7.1/.7.2`,
//!   which is what Cisco uses) and the `cbgp*` traps. Note the
//!   `cbgpFsmStateChange` varbinds are the BGP4-MIB objects
//!   `bgpPeerLastError`/`bgpPeerState` (imported into CISCO-BGP4-MIB),
//!   NOT `cbgpPeerLastError`/`cbgpPeerState` (those do not exist).
//! * CISCO-CONFIG-MAN-MIB: `ciscoConfigManEvent`,
//!   `ccmCLIRunningConfigChanged`. `ccmSNMPConfigChanged` DOES NOT
//!   EXIST (only those two plus `ccmCTIDRolledOver`, which has no
//!   OBJECTS). `ccmHistoryRunningLastChanged` = `.43.1.1.1`.
//! * ARISTA-CONFIG-MAN-MIB: `aristaConfigManEvent`
//!   (1.3.6.1.4.1.30065.3.9.3.0.1) with the five history objects.
//! * ARISTA-TEST-MIB: `aristaTestNotification`
//!   (1.3.6.1.4.1.30065.3.3.0.0.1), OBJECTS counter + comment.
//! * RFC 4133 (ENTITY-MIB): `entConfigChange` (no OBJECTS clause).
//! * RFC 4268 (ENTITY-STATE-MIB): `entStateOperEnabled/Disabled`,
//!   OBJECTS `entStateAdmin`, `entStateAlarm`.
//! * LLDP-MIB: `lldpRemTablesChange` is **1.0.8802.1.1.2.0.0.1**
//!   (not the commonly quoted `.2.0.1`, which is missing a `.0`).
//! * CISCO-HSRP-MIB: `cHsrpStateChange`, single varbind
//!   `cHsrpGrpStandbyState` (initial 1 … active 6), indexed by
//!   ifIndex + group number.
//! * RFC 2787 (VRRP-MIB, v2): `vrrpTrapNewMaster`, OBJECTS
//!   `vrrpOperMasterIpAddr` (`.68.1.1.1.7`, indexed by ifIndex +
//!   VRID). The router speaks the VRRPv2 advertisement format
//!   (0x21 — the form Cisco IOS uses for IPv4 VRRP), so the v2 trap
//!   is the faithful one; the VRRPv3-MIB traps (`.207.0.1/.0.2`,
//!   OIDs verified) do NOT apply to this wire format.
//! * CISCO-SYSLOG-MIB: `clogMessageGenerated`.
//! * CISCO-PROCESS-MIB: `cpmCPURisingThreshold` /
//!   `cpmCPUFallingThreshold`.
//! * MSDP-MIB (RFC 4624): `msdpEstablished` /
//!   `msdpBackwardTransition` are **1.3.6.1.3.92.1.1.0.1 / .0.2**
//!   (not `.3.92.1.0.1`), one varbind each — but MSDP is not
//!   implemented, so neither trap fires yet.
//!
//! Per-flavour scope: Cisco IOS-XE has the broad surface; Arista EOS
//! 4.37 documents only `entity`, `lldp`, `msdpBackwardTransition`,
//! `msdpEstablished`, `snmp`, `switchover`, `snmpConfigManEvent`,
//! `test` plus linkUp/Down and `aristaConfigManEvent`. EOS has NO
//! envmon/syslog/Cisco-style config-man/EIGRP/HSRP/IPSLA/FRU traps.
//! EOS OSPF/BGP/VRRP/IS-IS/PIM/MPLS-LDP/bridge trap existence in 4.37
//! is a genuine conflict (datasheets claim them, the 4.37 manual's
//! trap list does not) and is treated as backlog — NOT implemented
//! on the datasheet claim alone.
//!
//! Vendor defaults: link traps are ON by default per interface on
//! both flavours; EOS also has entity, LLDP and aristaConfigManEvent
//! ON by default. Everything else is OFF until
//! `snmp-server enable traps <class>` (or `feature enable
//! snmp-trap-<class>`). `coldStart` is sent at daemon start whenever
//! at least one trap host is configured. `authenticationFailure`
//! requires `snmp-server enable traps snmp authentication`
//! (`snmpEnableAuthenTraps`, default disabled per RFC 3413).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::features::{BOTH, EOS_ONLY, IOSXE_ONLY};
use crate::model::Router;
use crate::snmp::{self, Value};

/// `sysUpTime` object (SNMPv2-MIB): 1.3.6.1.2.1.1.3.0.
pub const OID_SYS_UP_TIME: &[u32] = &[1, 3, 6, 1, 2, 1, 1, 3, 0];
/// `snmpTrapOID` object (SNMPv2-MIB): 1.3.6.1.6.3.1.1.4.1.0.
pub const OID_SNMP_TRAP_OID: &[u32] = &[1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0];
/// `ifIndex` column (IF-MIB): 1.3.6.1.2.1.2.2.1.1.
pub const OID_IF_INDEX: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 1];
/// `ifAdminStatus` column: 1.3.6.1.2.1.2.2.1.7.
pub const OID_IF_ADMIN_STATUS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7];
/// `ifOperStatus` column: 1.3.6.1.2.1.2.2.1.8.
pub const OID_IF_OPER_STATUS: &[u32] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8];

// OSPF-TRAP-MIB / OSPF-MIB (RFC 4750), base 1.3.6.1.2.1.14.
pub const OID_OSPF_ROUTER_ID: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 1, 1];
pub const OID_OSPF_EXT_LSDB_LIMIT: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 1, 11];
pub const OID_OSPF_LSDB_AREA_ID: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 4, 1, 1];
pub const OID_OSPF_LSDB_TYPE: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 4, 1, 2];
pub const OID_OSPF_LSDB_LSID: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 4, 1, 3];
pub const OID_OSPF_LSDB_ROUTER_ID: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 4, 1, 4];
pub const OID_OSPF_IF_IP_ADDRESS: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 7, 1, 1];
pub const OID_OSPF_ADDRESS_LESS_IF: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 7, 1, 2];
pub const OID_OSPF_IF_STATE: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 7, 1, 12];
pub const OID_OSPF_NBR_IP_ADDR: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 10, 1, 1];
pub const OID_OSPF_NBR_ADDRESS_LESS_INDEX: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 10, 1, 2];
pub const OID_OSPF_NBR_RTR_ID: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 10, 1, 3];
pub const OID_OSPF_NBR_STATE: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 10, 1, 6];
pub const OID_OSPF_CONFIG_ERROR_TYPE: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 16, 1, 2];
pub const OID_OSPF_PACKET_TYPE: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 16, 1, 3];
pub const OID_OSPF_PACKET_SRC: &[u32] = &[1, 3, 6, 1, 2, 1, 14, 16, 1, 4];

// BGP4-MIB (RFC 4273), base 1.3.6.1.2.1.15.
pub const OID_BGP_PEER_STATE: &[u32] = &[1, 3, 6, 1, 2, 1, 15, 3, 1, 2];
pub const OID_BGP_PEER_LAST_ERROR: &[u32] = &[1, 3, 6, 1, 2, 1, 15, 3, 1, 14];
// CISCO-BGP4-MIB cbgpPeerEntry columns, base 1.3.6.1.4.1.9.9.187.1.2.1.1.
pub const OID_CBGP_PEER_LAST_ERROR_TXT: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 187, 1, 2, 1, 1, 7];
pub const OID_CBGP_PEER_PREV_STATE: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 187, 1, 2, 1, 1, 8];
// CISCO-BGP4-MIB prefix-threshold objects, base
// 1.3.6.1.4.1.9.9.187.1.2.4.1.
pub const OID_CBGP_PEER_PREFIX_ADMIN_LIMIT: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 187, 1, 2, 4, 1, 3];
pub const OID_CBGP_PEER_PREFIX_THRESHOLD: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 187, 1, 2, 4, 1, 4];
pub const OID_CBGP_PEER_PREFIX_CLEAR_THRESHOLD: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 187, 1, 2, 4, 1, 5];

// CISCO-CONFIG-MAN-MIB, base 1.3.6.1.4.1.9.9.43.
pub const OID_CCM_HISTORY_RUNNING_LAST_CHANGED: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 1];
pub const OID_CCM_HISTORY_EVENT_COMMAND_SOURCE: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 3];
pub const OID_CCM_HISTORY_EVENT_CONFIG_SOURCE: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 4];
pub const OID_CCM_HISTORY_EVENT_CONFIG_DESTINATION: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 5];
pub const OID_CCM_HISTORY_EVENT_TERMINAL_TYPE: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 6];
pub const OID_CCM_HISTORY_EVENT_TERMINAL_USER: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 43, 1, 1, 6, 1, 8];

// ARISTA-CONFIG-MAN-MIB event entry, base
// 1.3.6.1.4.1.30065.3.9.1.1.2.1.
pub const OID_ARISTA_CMD_HISTORY_EVENT_COMMAND_SOURCE: &[u32] =
    &[1, 3, 6, 1, 4, 1, 30065, 3, 9, 1, 1, 2, 1, 3];
pub const OID_ARISTA_CMD_HISTORY_EVENT_CONFIG_SOURCE: &[u32] =
    &[1, 3, 6, 1, 4, 1, 30065, 3, 9, 1, 1, 2, 1, 4];
pub const OID_ARISTA_CMD_HISTORY_EVENT_CONFIG_DESTINATION: &[u32] =
    &[1, 3, 6, 1, 4, 1, 30065, 3, 9, 1, 1, 2, 1, 5];
pub const OID_ARISTA_CMD_HISTORY_EVENT_CONFIG_SOURCE_URL: &[u32] =
    &[1, 3, 6, 1, 4, 1, 30065, 3, 9, 1, 1, 2, 1, 6];
pub const OID_ARISTA_CMD_HISTORY_EVENT_CONFIG_DEST_URL: &[u32] =
    &[1, 3, 6, 1, 4, 1, 30065, 3, 9, 1, 1, 2, 1, 7];

// ARISTA-TEST-MIB objects, base 1.3.6.1.4.1.30065.3.3.1.
pub const OID_ARISTA_TEST_COUNTER: &[u32] = &[1, 3, 6, 1, 4, 1, 30065, 3, 3, 1, 1];
pub const OID_ARISTA_TEST_COMMENT: &[u32] = &[1, 3, 6, 1, 4, 1, 30065, 3, 3, 1, 2];

// ENTITY-STATE-MIB (RFC 4268), base 1.3.6.1.2.1.131.1.1.1.
pub const OID_ENT_STATE_ADMIN: &[u32] = &[1, 3, 6, 1, 2, 1, 131, 1, 1, 1, 2];
pub const OID_ENT_STATE_ALARM: &[u32] = &[1, 3, 6, 1, 2, 1, 131, 1, 1, 1, 5];

// LLDP-MIB statistics scalars, base 1.0.8802.1.1.2.1.2.
pub const OID_LLDP_STATS_REM_TABLES_INSERTS: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 2, 2];
pub const OID_LLDP_STATS_REM_TABLES_DELETES: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 2, 3];
pub const OID_LLDP_STATS_REM_TABLES_DROPS: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 2, 4];
pub const OID_LLDP_STATS_REM_TABLES_AGEOUTS: &[u32] = &[1, 0, 8802, 1, 1, 2, 1, 2, 5];

// CISCO-SYSLOG-MIB history entry, base 1.3.6.1.4.1.9.9.41.1.2.3.1.
pub const OID_CLOG_HIST_FACILITY: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 41, 1, 2, 3, 1, 2];
pub const OID_CLOG_HIST_SEVERITY: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 41, 1, 2, 3, 1, 3];
pub const OID_CLOG_HIST_MSG_NAME: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 41, 1, 2, 3, 1, 4];
pub const OID_CLOG_HIST_MSG_TEXT: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 41, 1, 2, 3, 1, 5];
pub const OID_CLOG_HIST_TIMESTAMP: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 41, 1, 2, 3, 1, 6];

// CISCO-PROCESS-MIB CPU objects, base 1.3.6.1.4.1.9.9.109.
pub const OID_CPM_CPU_RISING_THRESHOLD_VALUE: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 2, 4, 1, 2];
pub const OID_CPM_CPU_FALLING_THRESHOLD_VALUE: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 2, 4, 1, 4];
pub const OID_CPM_CPU_TOTAL_MON_INTERVAL_VALUE: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 1, 1, 1, 10];
pub const OID_CPM_CPU_INTERRUPT_MON_INTERVAL_VALUE: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 1, 1, 1, 11];
pub const OID_CPM_PROC_EXT_UTIL_5SEC_REV: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 2, 3, 1, 5];
pub const OID_CPM_PROCESS_TIME_CREATED: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 109, 1, 2, 1, 1, 5];

// CISCO-HSRP-MIB: cHsrpGrpStandbyState, base
// 1.3.6.1.4.1.9.9.106.1.2.1.1.15, indexed by ifIndex + group.
pub const OID_C_HSRP_GRP_STANDBY_STATE: &[u32] =
    &[1, 3, 6, 1, 4, 1, 9, 9, 106, 1, 2, 1, 1, 15];

// RFC 2787 VRRP-MIB: vrrpOperMasterIpAddr, base
// 1.3.6.1.2.1.68.1.1.1.7, indexed by ifIndex + VRID.
pub const OID_VRRP_OPER_MASTER_IP_ADDR: &[u32] = &[1, 3, 6, 1, 2, 1, 68, 1, 1, 1, 7];

/// Render an OID as dotted text.
pub fn oid_str(oid: &[u32]) -> String {
    oid.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// Implementation status of a trap definition. There is no emulated
/// category: a trap is REAL, NOT IMPLEMENTED, or NOT APPLICABLE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapStatus {
    Implemented,
    NotImplemented,
    NotApplicable,
}

impl TrapStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            TrapStatus::Implemented => "REAL",
            TrapStatus::NotImplemented => "NOT IMPLEMENTED",
            TrapStatus::NotApplicable => "NOT APPLICABLE",
        }
    }
}

/// One trap definition: the vendor's notification, its OID, the
/// enable class it belongs to, which flavours generate it, and why
/// it does or does not fire.
#[derive(Clone, Copy, Debug)]
pub struct TrapDef {
    pub id: &'static str,
    /// Notification OID (empty when the OID is unverified — the trap
    /// is then NOT IMPLEMENTED by rule, never coded from memory).
    pub oid: &'static [u32],
    pub mib: &'static str,
    /// Enable class (`snmp-server enable traps <class>`).
    pub class: &'static str,
    pub flavours: &'static [Flavour],
    pub status: TrapStatus,
    /// What fires it, or why it never fires.
    pub trigger: &'static str,
}

/// SNMPv1 generic-trap number for a notification, or `None` when the
/// trap has no standard generic type (it is sent as
/// enterpriseSpecific with the specific-trap = last OID arc).
impl TrapDef {
    pub fn v1_generic(&self) -> Option<u8> {
        match self.id {
            "coldStart" => Some(0),
            "warmStart" => Some(1),
            "linkDown" => Some(2),
            "linkUp" => Some(3),
            "authenticationFailure" => Some(4),
            _ => None,
        }
    }
}

/// The full trap catalogue: every trap EOS 4.37 / IOS-XE routers
/// generate, plus the ones that exist in the MIBs but can never fire
/// here. This table is the source of truth for FEATURES.md.
pub static TRAP_DEFS: &[TrapDef] = &[
    // ---- Standard (SNMPv2-MIB, RFC 3418) ----
    TrapDef { id: "coldStart", oid: &[1, 3, 6, 1, 6, 3, 1, 1, 5, 1], mib: "SNMPv2-MIB", class: "snmp", flavours: BOTH, status: TrapStatus::Implemented, trigger: "Daemon start, when at least one trap host is configured." },
    TrapDef { id: "warmStart", oid: &[1, 3, 6, 1, 6, 3, 1, 1, 5, 2], mib: "SNMPv2-MIB", class: "snmp", flavours: BOTH, status: TrapStatus::NotImplemented, trigger: "No warm-restart path exists: the agent always re-reads the startup config on restart, so every restart is a coldStart." },
    TrapDef { id: "linkDown", oid: &[1, 3, 6, 1, 6, 3, 1, 1, 5, 3], mib: "SNMPv2-MIB", class: "link", flavours: BOTH, status: TrapStatus::Implemented, trigger: "Real dataplane/CLI interface oper state goes down (per-interface snmp trap link-status, on by default)." },
    TrapDef { id: "linkUp", oid: &[1, 3, 6, 1, 6, 3, 1, 1, 5, 4], mib: "SNMPv2-MIB", class: "link", flavours: BOTH, status: TrapStatus::Implemented, trigger: "Real dataplane/CLI interface oper state comes up (per-interface snmp trap link-status, on by default)." },
    TrapDef { id: "authenticationFailure", oid: &[1, 3, 6, 1, 6, 3, 1, 1, 5, 5], mib: "SNMPv2-MIB", class: "snmp", flavours: BOTH, status: TrapStatus::Implemented, trigger: "Real SNMP request with an unknown community, when snmp-server enable traps snmp authentication is on (snmpEnableAuthenTraps, default off)." },
    // ---- ENTITY-MIB / ENTITY-STATE-MIB ----
    TrapDef { id: "entConfigChange", oid: &[1, 3, 6, 1, 2, 1, 47, 2, 0, 1], mib: "ENTITY-MIB (RFC 4133)", class: "entity", flavours: BOTH, status: TrapStatus::Implemented, trigger: "The entity table changes: an interface is added (add_port). No OBJECTS clause in the MIB; throttled to one per 5 s (RFC suggested default)." },
    TrapDef { id: "entStateOperEnabled", oid: &[1, 3, 6, 1, 2, 1, 131, 0, 1], mib: "ENTITY-STATE-MIB (RFC 4268)", class: "entity", flavours: BOTH, status: TrapStatus::Implemented, trigger: "An interface's oper state becomes enabled (same real event as linkUp)." },
    TrapDef { id: "entStateOperDisabled", oid: &[1, 3, 6, 1, 2, 1, 131, 0, 2], mib: "ENTITY-STATE-MIB (RFC 4268)", class: "entity", flavours: BOTH, status: TrapStatus::Implemented, trigger: "An interface's oper state becomes disabled (same real event as linkDown)." },
    // ---- LLDP-MIB ----
    TrapDef { id: "lldpRemTablesChange", oid: &[1, 0, 8802, 1, 1, 2, 0, 0, 1], mib: "LLDP-MIB", class: "lldp", flavours: BOTH, status: TrapStatus::Implemented, trigger: "The LLDP remote-systems table changes (a real LLDP neighbour is learned or ages out). Throttled to one per 5 s (EOS LLDP throttling)." },
    // ---- OSPF-TRAP-MIB (RFC 4750), IOS-XE only ----
    TrapDef { id: "ospfNbrStateChange", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 2], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "Real OSPF neighbour state regresses (Down/Init/TwoWay/ExStart/Exchange/Loading) or reaches Full, from real Hellos / dead-timer expiry." },
    TrapDef { id: "ospfIfConfigError", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 4], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real received OSPF packet is rejected for a config error: area / hello-interval / dead-interval / netmask / option mismatch (RFC 2328 §10.5)." },
    TrapDef { id: "ospfIfAuthFailure", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 6], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real received OSPF packet fails authentication (plain-text / MD5, incl. MD5 replay) per RFC 2328 App. D." },
    TrapDef { id: "ospfIfRxBadPacket", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 8], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real received OSPF packet fails to decode (bad version / truncated / bad checksum)." },
    TrapDef { id: "ospfTxRetransmit", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 10], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real unacknowledged OSPF DBD/LSR/LSU is retransmitted after the retransmit interval (RFC 2328 §10.8)." },
    TrapDef { id: "ospfOriginateLsa", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 12], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real self-originated Router/Network LSA is (re)originated because the topology changed (not the 30-minute refresh)." },
    TrapDef { id: "ospfMaxAgeLsa", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 13], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotImplemented, trigger: "LSAs never age out in this router (no MaxAge flush), so the event cannot happen." },
    TrapDef { id: "ospfLsdbOverflow", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 14], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "The LSDB exceeds the configured max-lsa limit (router ospf / max-lsa <n>)." },
    TrapDef { id: "ospfLsdbApproachingOverflow", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 15], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "The LSDB reaches 90% of the configured max-lsa limit." },
    TrapDef { id: "ospfIfStateChange", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 16], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real OSPF interface state change: Down / Waiting / PointToPoint / DR / Backup / OtherDR, derived from the real DR/BDR election and neighbour table." },
    TrapDef { id: "ospfVirtIfStateChange", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 1], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No OSPF virtual links exist in this router." },
    TrapDef { id: "ospfVirtNbrStateChange", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 3], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No OSPF virtual links exist in this router." },
    TrapDef { id: "ospfVirtIfConfigError", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 5], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No OSPF virtual links exist in this router." },
    TrapDef { id: "ospfVirtIfAuthFailure", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 7], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No OSPF virtual links exist in this router." },
    TrapDef { id: "ospfVirtIfRxBadPacket", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 9], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No OSPF virtual links exist in this router." },
    TrapDef { id: "ospfVirtIfTxRetransmit", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 11], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No OSPF virtual links exist in this router." },
    TrapDef { id: "ospfNssaTranslatorStatusChange", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 17], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "NSSA areas are not implemented." },
    TrapDef { id: "ospfRestartStatusChange", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 18], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "OSPF graceful restart is not implemented." },
    TrapDef { id: "ospfNbrRestartHelperStatusChange", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 19], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "OSPF graceful restart is not implemented." },
    TrapDef { id: "ospfVirtNbrRestartHelperStatusChange", oid: &[1, 3, 6, 1, 2, 1, 14, 16, 2, 20], mib: "OSPF-TRAP-MIB (RFC 4750)", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "OSPF graceful restart and virtual links are not implemented." },
    TrapDef { id: "cospfNbrStateChange", oid: &[], mib: "CISCO-OSPF-MIB", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotImplemented, trigger: "Cisco OSPF trap OIDs are UNVERIFIED — not coded from memory." },
    TrapDef { id: "cospfIfConfigError", oid: &[], mib: "CISCO-OSPF-MIB", class: "ospf", flavours: IOSXE_ONLY, status: TrapStatus::NotImplemented, trigger: "Cisco OSPF trap OIDs are UNVERIFIED — not coded from memory." },
    // ---- BGP (RFC 4273) + CISCO-BGP4-MIB, IOS-XE only ----
    TrapDef { id: "bgpEstablished", oid: &[1, 3, 6, 1, 2, 1, 15, 7, 1], mib: "BGP4-MIB (RFC 4273)", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real BGP peer transitions to Established (real TCP/179 FSM)." },
    TrapDef { id: "bgpBackwardTransition", oid: &[1, 3, 6, 1, 2, 1, 15, 7, 2], mib: "BGP4-MIB (RFC 4273)", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real BGP peer leaves Established for a lower state (real TCP/179 FSM, hold-timer expiry, NOTIFICATION)." },
    TrapDef { id: "cbgpFsmStateChange", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 187, 0, 1], mib: "CISCO-BGP4-MIB", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "Any real BGP FSM state change (same event as bgpEstablished/bgpBackwardTransition, Cisco varbinds: bgpPeerLastError, bgpPeerState, cbgpPeerLastErrorTxt, cbgpPeerPrevState)." },
    TrapDef { id: "cbgpBackwardTransition", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 187, 0, 2], mib: "CISCO-BGP4-MIB", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real BGP peer leaves Established for a lower state (Cisco varbinds, same as cbgpFsmStateChange)." },
    TrapDef { id: "cbgpPrefixThresholdExceeded", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 187, 0, 3], mib: "CISCO-BGP4-MIB", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "Real received prefixes reach 75% of the neighbour maximum-routes limit (Cisco default warning threshold, UNVERIFIED-DEFAULT)." },
    TrapDef { id: "cbgpPrefixThresholdClear", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 187, 0, 4], mib: "CISCO-BGP4-MIB", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "Real received prefixes fall back below 75% of the neighbour maximum-routes limit after an Exceeded trap." },
    TrapDef { id: "cbgpPeer2EstablishedNotification", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 187, 0, 5], mib: "CISCO-BGP4-MIB", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers." },
    TrapDef { id: "cbgpPeer2BackwardTransNotification", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 187, 0, 6], mib: "CISCO-BGP4-MIB", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers." },
    TrapDef { id: "cbgpPeer2FsmStateChange", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 187, 0, 7], mib: "CISCO-BGP4-MIB", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers." },
    TrapDef { id: "cbgpPeer2BackwardTransition", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 187, 0, 8], mib: "CISCO-BGP4-MIB", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers." },
    TrapDef { id: "cbgpPeer2PrefixThresholdExceeded", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 187, 0, 9], mib: "CISCO-BGP4-MIB", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers." },
    TrapDef { id: "cbgpPeer2PrefixThresholdClear", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 187, 0, 10], mib: "CISCO-BGP4-MIB", class: "bgp", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "Peer2 traps are the IPv6/VPN-aware forms; this router has no IPv6 or VPN BGP peers." },
    // ---- Config management ----
    TrapDef { id: "ciscoConfigManEvent", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 43, 2, 0, 1], mib: "CISCO-CONFIG-MAN-MIB", class: "config", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real configuration change event: any CLI command that changes the running config, or a write memory / copy running-config startup-config." },
    TrapDef { id: "ccmCLIRunningConfigChanged", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 43, 2, 0, 2], mib: "CISCO-CONFIG-MAN-MIB", class: "config", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real CLI change to the running configuration (not fired by a save, which changes the startup config)." },
    TrapDef { id: "ccmCTIDRolledOver", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 43, 2, 0, 3], mib: "CISCO-CONFIG-MAN-MIB", class: "config", flavours: IOSXE_ONLY, status: TrapStatus::NotImplemented, trigger: "The config transaction ID (CTID) never wraps in practice (32-bit counter); the notification has no OBJECTS." },
    TrapDef { id: "ccCopyCompletion", oid: &[], mib: "CISCO-CONFIG-COPY-MIB", class: "config", flavours: IOSXE_ONLY, status: TrapStatus::NotImplemented, trigger: "Copy-completion trap OID is UNVERIFIED — not coded from memory." },
    TrapDef { id: "aristaConfigManEvent", oid: &[1, 3, 6, 1, 4, 1, 30065, 3, 9, 3, 0, 1], mib: "ARISTA-CONFIG-MAN-MIB", class: "arista-config", flavours: EOS_ONLY, status: TrapStatus::Implemented, trigger: "A real configuration change event on EOS (same events as the Cisco config-man traps, Arista varbinds)." },
    // ---- Syslog / CPU (Cisco) ----
    TrapDef { id: "clogMessageGenerated", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 41, 2, 0, 1], mib: "CISCO-SYSLOG-MIB", class: "syslog", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real syslog message is generated at or above the configured logging trap level. Facility is the message's subsystem prefix; severity is informational(6), the severity the internal log assigns (see FEATURES.md)." },
    TrapDef { id: "cpmCPURisingThreshold", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 109, 2, 0, 1], mib: "CISCO-PROCESS-MIB", class: "cpu", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "Real measured daemon CPU (from /proc/self/stat) rises to or above the configured process cpu threshold rising value." },
    TrapDef { id: "cpmCPUFallingThreshold", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 109, 2, 0, 2], mib: "CISCO-PROCESS-MIB", class: "cpu", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "Real measured daemon CPU falls to or below the configured process cpu threshold falling value after a Rising trap." },
    TrapDef { id: "cpmProcessStateTrap", oid: &[], mib: "CISCO-PROCESS-MIB", class: "cpu", flavours: IOSXE_ONLY, status: TrapStatus::NotImplemented, trigger: "No per-process state monitoring is modelled in this router." },
    // ---- HSRP / VRRP (Cisco) ----
    TrapDef { id: "cHsrpStateChange", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 106, 2, 0, 1], mib: "CISCO-HSRP-MIB", class: "hsrp", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real HSRP group enters or leaves the Active or Standby state (real hellos / hold-timer expiry / takeover)." },
    TrapDef { id: "vrrpTrapNewMaster", oid: &[1, 3, 6, 1, 2, 1, 68, 0, 1], mib: "VRRP-MIB (RFC 2787)", class: "vrrp", flavours: IOSXE_ONLY, status: TrapStatus::Implemented, trigger: "A real VRRP group transitions to Master (real advertisements / Master_Down expiry / preemption). VRRPv2-form trap, matching the router's v2-format adverts." },
    TrapDef { id: "vrrpTrapAuthFailure", oid: &[1, 3, 6, 1, 2, 1, 68, 0, 2], mib: "VRRP-MIB (RFC 2787)", class: "vrrp", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "VRRPv3 removed authentication; this router's adverts carry auth-type 0 and the parser never authenticates, so no auth failure can be detected." },
    TrapDef { id: "vrrpv3NewMaster", oid: &[1, 3, 6, 1, 2, 1, 207, 0, 1], mib: "VRRPv3-MIB (RFC 6527)", class: "vrrp", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "The router speaks VRRPv2-format advertisements (0x21), not the VRRPv3 packet format, so the VRRPv3-MIB notifications do not apply." },
    TrapDef { id: "vrrpv3ProtoError", oid: &[1, 3, 6, 1, 2, 1, 207, 0, 2], mib: "VRRPv3-MIB (RFC 6527)", class: "vrrp", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "The router speaks VRRPv2-format advertisements (0x21), not the VRRPv3 packet format, so the VRRPv3-MIB notifications do not apply." },
    // ---- EOS test trap ----
    TrapDef { id: "aristaTestNotification", oid: &[1, 3, 6, 1, 4, 1, 30065, 3, 3, 0, 0, 1], mib: "ARISTA-TEST-MIB", class: "test", flavours: EOS_ONLY, status: TrapStatus::Implemented, trigger: "Operator runs test snmp notification (the vendor's own test-trap command; by design the only scripted trap)." },
    // ---- Not implemented: protocol does not exist here ----
    TrapDef { id: "msdpEstablished", oid: &[1, 3, 6, 1, 3, 92, 1, 1, 0, 1], mib: "MSDP-MIB (RFC 4624)", class: "msdp", flavours: BOTH, status: TrapStatus::NotImplemented, trigger: "MSDP is NOT IMPLEMENTED in this router, so no MSDP peer can ever establish." },
    TrapDef { id: "msdpBackwardTransition", oid: &[1, 3, 6, 1, 3, 92, 1, 1, 0, 2], mib: "MSDP-MIB (RFC 4624)", class: "msdp", flavours: BOTH, status: TrapStatus::NotImplemented, trigger: "MSDP is NOT IMPLEMENTED in this router, so no MSDP peer can ever transition." },
    TrapDef { id: "isisDatabaseOverload", oid: &[], mib: "CISCO-IETF-ISIS-MIB", class: "isis", flavours: IOSXE_ONLY, status: TrapStatus::NotImplemented, trigger: "IS-IS is NOT IMPLEMENTED; trap OIDs are also UNVERIFIED." },
    TrapDef { id: "eigrpNbrStateChange", oid: &[], mib: "CISCO-EIGRP-MIB", class: "eigrp", flavours: IOSXE_ONLY, status: TrapStatus::NotImplemented, trigger: "EIGRP is NOT IMPLEMENTED; trap OIDs are UNVERIFIED." },
    TrapDef { id: "pimNeighborLoss", oid: &[], mib: "CISCO-PIM-MIB", class: "pim", flavours: BOTH, status: TrapStatus::NotImplemented, trigger: "PIM is NOT IMPLEMENTED; trap OIDs are UNVERIFIED." },
    TrapDef { id: "mplsLdpSessionUp", oid: &[], mib: "MPLS-LDP-MIB", class: "mpls-ldp", flavours: BOTH, status: TrapStatus::NotImplemented, trigger: "MPLS LDP is NOT IMPLEMENTED; trap OIDs are UNVERIFIED." },
    TrapDef { id: "bfdSessDown", oid: &[], mib: "CISCO-IETF-BFD-MIB", class: "bfd", flavours: IOSXE_ONLY, status: TrapStatus::NotImplemented, trigger: "BFD is NOT IMPLEMENTED; trap OIDs are UNVERIFIED." },
    TrapDef { id: "rttMonThreshold", oid: &[], mib: "CISCO-RTTMON-MIB", class: "ipsla", flavours: IOSXE_ONLY, status: TrapStatus::NotImplemented, trigger: "IP SLA is NOT IMPLEMENTED; RTTMON notification OIDs (.0.4+) are UNVERIFIED." },
    // ---- EOS-only documented types with no real trigger here ----
    TrapDef { id: "aristaRedundancySwitchOverNotif", oid: &[], mib: "ARISTA-REDUNDANCY-MIB", class: "switchover", flavours: EOS_ONLY, status: TrapStatus::NotApplicable, trigger: "No redundant supervisor exists in a software router; the trap OID is also UNVERIFIED." },
    // ---- Physical-only triggers: NOT APPLICABLE on a software router ----
    // Envmon: the deprecated .0.1–.0.5 set and the current StatusChange
    // .0.6–.0.9 set (report §7 line 183).
    TrapDef { id: "ciscoEnvMonShutdownNotification", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 13, 3, 0, 1], mib: "CISCO-ENVMON-MIB", class: "envmon", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No environmental monitor exists in a software router (deprecated trap)." },
    TrapDef { id: "ciscoEnvMonVoltageNotification", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 13, 3, 0, 2], mib: "CISCO-ENVMON-MIB", class: "envmon", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No voltage rail exists in a software router (deprecated trap)." },
    TrapDef { id: "ciscoEnvMonTemperatureNotification", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 13, 3, 0, 3], mib: "CISCO-ENVMON-MIB", class: "envmon", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No temperature sensor exists in a software router (deprecated trap)." },
    TrapDef { id: "ciscoEnvMonFanNotification", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 13, 3, 0, 4], mib: "CISCO-ENVMON-MIB", class: "envmon", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No fan exists in a software router (deprecated trap)." },
    TrapDef { id: "ciscoEnvMonRedundantSupplyNotification", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 13, 3, 0, 5], mib: "CISCO-ENVMON-MIB", class: "envmon", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No power supply exists in a software router (deprecated trap)." },
    TrapDef { id: "ciscoEnvMonVoltStatusChangeNotif", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 13, 3, 0, 6], mib: "CISCO-ENVMON-MIB", class: "envmon", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No voltage rail exists in a software router." },
    TrapDef { id: "ciscoEnvMonTempStatusChangeNotif", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 13, 3, 0, 7], mib: "CISCO-ENVMON-MIB", class: "envmon", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No temperature sensor exists in a software router." },
    TrapDef { id: "ciscoEnvMonFanStatusChangeNotif", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 13, 3, 0, 8], mib: "CISCO-ENVMON-MIB", class: "envmon", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No fan exists in a software router." },
    TrapDef { id: "ciscoEnvMonSuppStatusChangeNotif", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 13, 3, 0, 9], mib: "CISCO-ENVMON-MIB", class: "envmon", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No power supply exists in a software router." },
    TrapDef { id: "cefcModuleStatusChange", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 117, 2, 0, 1], mib: "CISCO-ENTITY-FRU-CONTROL-MIB", class: "entity", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No field-replaceable units exist in a software router." },
    TrapDef { id: "cefcPowerStatusChange", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 117, 2, 0, 2], mib: "CISCO-ENTITY-FRU-CONTROL-MIB", class: "entity", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No field-replaceable units exist in a software router." },
    TrapDef { id: "cefcFRUInserted", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 117, 2, 0, 3], mib: "CISCO-ENTITY-FRU-CONTROL-MIB", class: "entity", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No field-replaceable units exist in a software router." },
    TrapDef { id: "cefcFRURemoved", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 117, 2, 0, 4], mib: "CISCO-ENTITY-FRU-CONTROL-MIB", class: "entity", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No field-replaceable units exist in a software router." },
    TrapDef { id: "cefcUnrecognizedFRU", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 117, 2, 0, 5], mib: "CISCO-ENTITY-FRU-CONTROL-MIB", class: "entity", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No field-replaceable units exist in a software router." },
    TrapDef { id: "cefcFanTrayStatusChange", oid: &[1, 3, 6, 1, 4, 1, 9, 9, 117, 2, 0, 6], mib: "CISCO-ENTITY-FRU-CONTROL-MIB", class: "entity", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No fan tray exists in a software router." },
    TrapDef { id: "egpNeighborLoss", oid: &[1, 3, 6, 1, 2, 1, 8, 0, 1], mib: "EGP-MIB (RFC 1213)", class: "snmp", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "EGP is not implemented; no EGP neighbours exist." },
    TrapDef { id: "flashInsertionTrap", oid: &[], mib: "CISCO-FLASH-MIB", class: "snmp", flavours: IOSXE_ONLY, status: TrapStatus::NotApplicable, trigger: "No flash media exists in a software router; trap OID also UNVERIFIED." },
];

/// Find a trap definition by id.
pub fn trap_def(id: &str) -> Option<&'static TrapDef> {
    TRAP_DEFS.iter().find(|d| d.id == id)
}

/// All enable classes, in the order `show snmp notification` prints
/// them. A class maps to the registry feature `snmp-trap-<class>`.
pub const TRAP_CLASSES: &[&str] = &[
    "link", "snmp", "entity", "lldp", "ospf", "bgp", "config", "arista-config", "syslog",
    "cpu", "hsrp", "vrrp", "test", "msdp", "isis", "eigrp", "pim", "mpls-ldp", "bfd",
    "ipsla", "switchover", "envmon",
];

/// Registry feature id for an enable class.
pub fn trap_feature_id(class: &str) -> String {
    format!("snmp-trap-{class}")
}

/// Vendor default-on classes: ON by default for that flavour unless
/// explicitly disabled with `no snmp-server enable traps <class>`.
/// Link traps are default-on per interface on both flavours (the
/// per-interface `snmp trap link-status` flag is the actual gate).
pub fn vendor_default_on(class: &str, flavour: Flavour) -> bool {
    matches!(
        (class, flavour),
        ("link", _)
            | ("entity", Flavour::Eos)
            | ("lldp", Flavour::Eos)
            | ("arista-config", Flavour::Eos)
            | ("test", Flavour::Eos)
    )
}

/// Cisco `snmp-server enable traps` class spellings accepted on
/// IOS-XE, mapped to the internal class id.
pub fn iosxe_class_name(class: &str) -> Option<&'static str> {
    match class {
        "snmp" => Some("snmp"),
        "entity" => Some("entity"),
        "lldp" => Some("lldp"),
        "ospf" => Some("ospf"),
        "bgp" => Some("bgp"),
        "config" => Some("config"),
        "syslog" => Some("syslog"),
        "cpu" => Some("cpu"),
        "hsrp" => Some("hsrp"),
        "vrrp" => Some("vrrp"),
        "msdp" => Some("msdp"),
        "isis" => Some("isis"),
        "eigrp" => Some("eigrp"),
        "pim" => Some("pim"),
        "mpls-ldp" | "mpls" => Some("mpls-ldp"),
        "bfd" => Some("bfd"),
        "ipsla" | "rtr" => Some("ipsla"),
        _ => None,
    }
}

/// EOS `snmp-server enable traps` type spellings accepted on EOS,
/// mapped to the internal class id.
pub fn eos_class_name(class: &str) -> Option<&'static str> {
    match class {
        "entity" => Some("entity"),
        "lldp" => Some("lldp"),
        "msdpBackwardTransition" | "msdpEstablished" => Some("msdp"),
        "snmp" => Some("snmp"),
        "switchover" => Some("switchover"),
        "snmpConfigManEvent" => Some("arista-config"),
        "test" => Some("test"),
        _ => None,
    }
}

/// The EOS `show snmp notification` table (EOS 4.37 manual §4.1):
/// trap name, internal trap id (empty = no trap definition here).
pub const EOS_NOTIFICATION_TABLE: &[(&str, &str)] = &[
    ("coldStart", "coldStart"),
    ("warmStart", "warmStart"),
    ("authenticationFailure", "authenticationFailure"),
    ("linkUp", "linkUp"),
    ("linkDown", "linkDown"),
    ("entConfigChange", "entConfigChange"),
    ("entStateOperEnabled", "entStateOperEnabled"),
    ("entStateOperDisabled", "entStateOperDisabled"),
    ("lldpRemTablesChange", "lldpRemTablesChange"),
    ("aristaConfigManEvent", "aristaConfigManEvent"),
    ("aristaTestNotification", "aristaTestNotification"),
    ("msdpEstablished", "msdpEstablished"),
    ("msdpBackwardTransition", "msdpBackwardTransition"),
    ("aristaRedundancySwitchOverNotif", "aristaRedundancySwitchOverNotif"),
];

/// One trap occurrence waiting to be sent. The two standard varbinds
/// (`sysUpTime`, `snmpTrapOID`) are added at encode time; `varbinds`
/// holds only the notification's own OBJECTS, in MIB order.
#[derive(Clone, Debug)]
pub struct TrapEvent {
    pub def_id: &'static str,
    pub varbinds: Vec<(Vec<u32>, Value)>,
    /// sysUpTime (centiseconds) when the event happened, for
    /// event-time varbinds (e.g. `ccmHistoryRunningLastChanged`).
    pub queued_at_cs: u32,
}

impl TrapEvent {
    pub fn new(def_id: &'static str, varbinds: Vec<(Vec<u32>, Value)>) -> Self {
        TrapEvent {
            def_id,
            varbinds,
            queued_at_cs: 0,
        }
    }

    pub fn def(&self) -> &'static TrapDef {
        trap_def(self.def_id).expect("trap event has a known definition")
    }
}

/// Trap vs Inform delivery (per-host, on both vendors).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapKind {
    Trap,
    Inform,
}

/// One configured trap destination (`snmp-server host`).
#[derive(Clone, Debug)]
pub struct TrapHost {
    pub addr: SocketAddr,
    pub community: String,
    /// SNMP version for this host: 1 or 2c (v3 is not implemented).
    pub version: u8,
    pub kind: TrapKind,
    /// EOS `snmp-server vrf <name>`: stored and shown; delivery uses
    /// the default routing table (no VRF-aware UDP socket exists).
    pub vrf: Option<String>,
    /// Optional per-host notification-type filter (enable classes).
    /// `None` = every enabled class.
    pub types: Option<Vec<String>>,
}

impl TrapHost {
    /// Does this host receive traps of `class`?
    pub fn matches_class(&self, class: &str) -> bool {
        match &self.types {
            None => true,
            Some(t) => t.iter().any(|c| c == class),
        }
    }

    /// CLI form for `show running-config` round-trip.
    pub fn save_line(&self) -> String {
        let mut s = format!(
            "snmp-server host {} {} version {} {}",
            self.addr.ip(),
            match self.kind {
                TrapKind::Trap => "traps",
                TrapKind::Inform => "informs",
            },
            // The CLI spells v2c as `2c` (not `2`).
            if self.version == 1 { "1" } else { "2c" },
            self.community
        );
        if self.addr.port() != 162 {
            s.push_str(&format!(" udp-port {}", self.addr.port()));
        }
        if let Some(vrf) = &self.vrf {
            s.push_str(&format!(" vrf {vrf}"));
        }
        if let Some(types) = &self.types {
            for t in types {
                s.push(' ');
                s.push_str(t);
            }
        }
        s
    }
}

/// `process cpu threshold type total rising … falling …` (Cisco).
#[derive(Clone, Copy, Debug)]
pub struct CpuThresholdCfg {
    pub rising: u8,
    pub rising_interval: u32,
    pub falling: u8,
    pub falling_interval: u32,
}

/// Diff/snapshot state for the trap sync engine. The first
/// `sync_traps` call only snapshots (baselines); later calls diff
/// and queue events for real state changes.
#[derive(Clone, Debug, Default)]
pub struct TrapSync {
    pub baselined: bool,
    /// Interface index -> oper_up.
    pub oper: BTreeMap<usize, bool>,
    pub if_count: usize,
    /// OSPF neighbour router-id -> RFC 4750 state value (1..8).
    pub ospf_nbr: BTreeMap<u32, u8>,
    /// OSPF interface index -> RFC 4750 interface state (1..7).
    pub ospf_if: BTreeMap<usize, u8>,
    /// BGP peer ip -> RFC 4273 state value (1..6).
    pub bgp: BTreeMap<u32, u8>,
    /// BGP peer ip -> prefix-threshold Exceeded trap already fired.
    pub bgp_prefix_above: BTreeMap<u32, bool>,
    /// (if_index, group) -> (HSRP state byte, VRRP state byte).
    /// HSRP: RFC 2281 1..6 (0 = not an HSRP group).
    /// VRRP: 1 Initialize, 2 Backup, 3 Master (0 = not a VRRP group).
    pub ha: BTreeMap<(usize, u16), (u8, u8)>,
    /// LLDP neighbour keys (local port, chassis id).
    pub lldp: BTreeSet<(usize, String)>,
    pub lldp_last_trap: Option<Instant>,
    pub ent_last_trap: Option<Instant>,
    /// LSDB entry count at the last sync.
    pub lsdb_count: u32,
    pub lsdb_overflow: bool,
    pub lsdb_approaching: bool,
    /// Send times of recent OSPF traps (rate-limit window).
    pub ospf_trap_times: VecDeque<Instant>,
    /// LLDP remote-table counters for the lldpRemTablesChange
    /// varbinds: (inserts, deletes, drops, ageouts).
    pub lldp_stats: (u32, u32, u32, u32),
}

/// One pending Inform: sent, awaiting an SNMP Response PDU.
#[derive(Clone, Debug)]
pub struct PendingInform {
    pub event: TrapEvent,
    pub host_idx: usize,
    pub request_id: i64,
    pub sent_at: Instant,
    pub attempts: u32,
}

/// One delivery attempt, returned by `flush` so tests and the daemon
/// can see exactly what was (or was not) sent. `sent` is false when
/// the UDP send failed (e.g. EPERM in the sandbox, where loopback
/// UDP send is blocked); `bytes` still holds the real encoded
/// datagram, which tests assert on via the real parser.
#[derive(Clone, Debug)]
pub struct TrapDelivery {
    pub host: SocketAddr,
    pub kind: TrapKind,
    pub request_id: i64,
    pub bytes: Vec<u8>,
    pub sent: bool,
    pub error: Option<String>,
}

/// All SNMP trap/notification runtime state, owned by `SnmpState`.
#[derive(Debug)]
pub struct TrapState {
    pub flavour: Flavour,
    pub hosts: Vec<TrapHost>,
    /// Classes explicitly enabled (`snmp-server enable traps <class>`
    /// or `feature enable snmp-trap-<class>`).
    pub enabled: BTreeSet<String>,
    /// Vendor-default classes explicitly disabled with
    /// `no snmp-server enable traps <class>`.
    pub disabled: BTreeSet<String>,
    /// Events waiting to be sent (capped at `queue_length`).
    pub pending: VecDeque<TrapEvent>,
    pub pending_informs: VecDeque<PendingInform>,
    /// Traps sent, by trap id (only real sends count).
    pub counts: BTreeMap<&'static str, u64>,
    /// Traps/Informs sent, by destination socket address.
    pub per_host_sent: BTreeMap<SocketAddr, u64>,
    pub informs_sent: u64,
    pub informs_acked: u64,
    /// Informs dropped after 3 unacknowledged attempts or when the
    /// per-host Inform queue (queue-length) overflowed.
    pub informs_dropped: u64,
    pub dropped_total: u64,
    pub send_errors: u64,
    /// Cisco `snmp-server queue-length` (default 10).
    pub queue_length: u32,
    /// Cisco `snmp-server trap-timeout` seconds (default 30).
    pub trap_timeout_secs: u32,
    /// Cisco `snmp-server trap-source <if>` / EOS
    /// `snmp-server local-interface <if>`.
    pub trap_source: Option<String>,
    pub local_interface: Option<String>,
    /// EOS `snmp-server vrf <name>` (default VRF for traps).
    pub vrf: Option<String>,
    /// Cisco `snmp-server enable traps ospf rate-limit <sec> <num>`.
    pub ospf_rate_limit: Option<(u32, u32)>,
    pub cpu: Option<CpuThresholdCfg>,
    /// Last CPU sample: (sample time, utime+stime ticks). The
    /// evaluation window starts here.
    pub cpu_last: Option<(Instant, u64)>,
    /// Rising-threshold trap already fired (waiting for a fall).
    pub cpu_above: bool,
    /// Config transaction id (ccmCTID): increments on every real
    /// config change event.
    pub ctid: u32,
    /// ccmHistoryEventIndex / aristaCmdHistoryEventIndex: increments
    /// per config event, wraps to 1 at 2^31-1.
    pub ccm_event_index: u32,
    /// clogHistIndex: increments per syslog trap.
    pub clog_index: u32,
    /// aristaTestNotificationCounter.
    pub test_counter: u32,
    /// Recent delivery attempts (bounded, newest last): every
    /// `flush` appends here, sent or not, so tests — and a future
    /// `show snmp traps` — can see exactly what was attempted even
    /// when the UDP send failed (e.g. EPERM in the sandbox). The
    /// bytes are the real encoded datagram.
    pub recent_deliveries: VecDeque<TrapDelivery>,
    pub next_request_id: i64,
    /// Lazily bound trap socket (0.0.0.0:0, nonblocking).
    pub socket: Option<UdpSocket>,
    pub cold_start_sent: bool,
    pub sync: TrapSync,
}

impl Default for TrapState {
    fn default() -> Self {
        TrapState {
            flavour: Flavour::Eos,
            hosts: Vec::new(),
            enabled: BTreeSet::new(),
            disabled: BTreeSet::new(),
            pending: VecDeque::new(),
            pending_informs: VecDeque::new(),
            counts: BTreeMap::new(),
            per_host_sent: BTreeMap::new(),
            informs_sent: 0,
            informs_acked: 0,
            informs_dropped: 0,
            dropped_total: 0,
            send_errors: 0,
            queue_length: 10,
            trap_timeout_secs: 30,
            trap_source: None,
            local_interface: None,
            vrf: None,
            ospf_rate_limit: None,
            cpu: None,
            cpu_last: None,
            cpu_above: false,
            ctid: 0,
            ccm_event_index: 0,
            clog_index: 0,
            test_counter: 0,
            next_request_id: 1,
            socket: None,
            cold_start_sent: false,
            recent_deliveries: VecDeque::new(),
            sync: TrapSync::default(),
        }
    }
}

impl TrapState {
    /// Is `class` effectively enabled for this flavour? Explicit
    /// disable wins; then explicit enable; then the vendor default.
    pub fn class_enabled(&self, class: &str) -> bool {
        if self.disabled.contains(class) {
            return false;
        }
        if self.enabled.contains(class) {
            return true;
        }
        vendor_default_on(class, self.flavour)
    }

    /// Is the trap's class enabled AND is the trap for this flavour?
    /// `coldStart` bypasses this (it is gated only by having a host);
    /// `aristaTestNotification` bypasses it too (the CLI command is
    /// the enablement).
    pub fn trap_armed(&self, def: &TrapDef) -> bool {
        if !def.flavours.contains(&self.flavour) {
            return false;
        }
        if def.status != TrapStatus::Implemented {
            return false;
        }
        if def.id == "coldStart" || def.id == "aristaTestNotification" {
            return !self.hosts.is_empty();
        }
        self.class_enabled(def.class)
    }

    /// Record an explicit enable/disable of one trap class (from
    /// `snmp-server enable traps` / `feature enable snmp-trap-*`).
    /// An explicit setting always wins over the vendor default.
    pub fn set_class_enabled(&mut self, class: &str, enabled: bool) {
        if enabled {
            self.enabled.insert(class.to_string());
            self.disabled.remove(class);
        } else {
            self.disabled.insert(class.to_string());
            self.enabled.remove(class);
        }
    }

    /// Total Trap PDUs sent (SNMPv2-Trap, not Informs).
    pub fn traps_sent_total(&self) -> u64 {
        self.counts.values().sum()
    }

    /// Queue one event for delivery. Drops silently when there is no
    /// host (nothing to send to), when the class is not enabled, or
    /// when the OSPF rate limit is exceeded; drops the oldest queued
    /// event when the queue is full (Cisco queue-length behaviour).
    pub fn queue(&mut self, event: TrapEvent) {
        let Some(def) = trap_def(event.def_id) else {
            return;
        };
        if self.hosts.is_empty() || !self.trap_armed(def) {
            return;
        }
        if def.class == "ospf" && !self.ospf_rate_ok() {
            self.dropped_total += 1;
            return;
        }
        if self.pending.len() >= self.queue_length as usize {
            self.pending.pop_front();
            self.dropped_total += 1;
        }
        self.pending.push_back(event);
    }

    /// OSPF rate-limit check (`snmp-server enable traps ospf
    /// rate-limit <sec> <num>`): at most `num` OSPF traps per `sec`
    /// seconds. No limit configured = always OK.
    fn ospf_rate_ok(&mut self) -> bool {
        let Some((secs, max)) = self.ospf_rate_limit else {
            return true;
        };
        let now = Instant::now();
        let window = Duration::from_secs(u64::from(secs));
        while let Some(front) = self.sync.ospf_trap_times.front() {
            if now.saturating_duration_since(*front) >= window {
                self.sync.ospf_trap_times.pop_front();
            } else {
                break;
            }
        }
        if self.sync.ospf_trap_times.len() >= max as usize {
            return false;
        }
        self.sync.ospf_trap_times.push_back(now);
        true
    }

    /// Next config-event index (1-based, wraps to 1 at 2^31-1, per
    /// the CISCO-CONFIG-MAN-MIB).
    pub fn next_event_index(&mut self) -> u32 {
        self.ccm_event_index = if self.ccm_event_index >= i32::MAX as u32 {
            1
        } else {
            self.ccm_event_index + 1
        };
        self.ctid = self.ctid.wrapping_add(1);
        self.ccm_event_index
    }

    /// Next syslog history index.
    pub fn next_clog_index(&mut self) -> u32 {
        self.clog_index = self.clog_index.wrapping_add(1).max(1);
        self.clog_index
    }

    /// Lazily bind the trap socket. Binds the configured trap-source
    /// / local-interface address when it resolves to a local IPv4
    /// address, else 0.0.0.0:0. Returns false when the bind fails
    /// (the daemon keeps running; sends count as errors).
    fn ensure_socket(&mut self, interfaces: &[crate::model::Interface]) -> bool {
        if self.socket.is_some() {
            return true;
        }
        let bind_ip = self
            .trap_source
            .as_ref()
            .or(self.local_interface.as_ref())
            .and_then(|name| {
                interfaces
                    .iter()
                    .find(|i| i.name == *name)
                    .and_then(|i| i.ipv4.map(|(ip, _)| ip))
            });
        let addr = match bind_ip {
            Some(ip) => SocketAddr::new(std::net::IpAddr::V4(ip.into()), 0),
            None => SocketAddr::from(([0, 0, 0, 0], 0)),
        };
        match UdpSocket::bind(addr) {
            Ok(s) => {
                let _ = s.set_nonblocking(true);
                self.socket = Some(s);
                true
            }
            Err(_) => false,
        }
    }

    /// SNMPv1 agent-address for traps: the trap-source /
    /// local-interface address when configured, else the first
    /// interface's IPv4 address, else 0.0.0.0.
    fn agent_ip(&self, interfaces: &[crate::model::Interface]) -> u32 {
        self.trap_source
            .as_ref()
            .or(self.local_interface.as_ref())
            .and_then(|name| {
                interfaces
                    .iter()
                    .find(|i| i.name == *name)
                    .and_then(|i| i.ipv4.map(|(ip, _)| ip))
            })
            .or_else(|| {
                interfaces
                    .iter()
                    .find_map(|i| i.ipv4.map(|(ip, _)| ip))
            })
            .unwrap_or(0)
    }

    /// Encode one event for one host (v1 or v2c, Trap or Inform).
    /// `agent_ip` is the SNMPv1 agent-address (trap-source IP, else
    /// the first interface address, else 0.0.0.0); unused for v2c.
    fn encode_for(
        &mut self,
        event: &TrapEvent,
        host: &TrapHost,
        agent_ip: u32,
        uptime_cs: u32,
    ) -> (Vec<u8>, i64) {
        let def = event.def();
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1).max(1);
        let bytes = if host.version == 1 {
            snmp::encode_trap_v1(
                &host.community,
                def.oid,
                def.v1_generic(),
                agent_ip,
                uptime_cs,
                &event.varbinds,
            )
        } else {
            let kind = match host.kind {
                TrapKind::Trap => snmp::PduKind::TrapV2,
                TrapKind::Inform => snmp::PduKind::Inform,
            };
            snmp::encode_trap_v2(
                &host.community,
                kind,
                request_id,
                uptime_cs,
                def.oid,
                &event.varbinds,
            )
        };
        (bytes, request_id)
    }

    /// Record a delivery attempt in the bounded recent-delivery log
    /// (newest last, capped at 64 entries).
    fn record_delivery(&mut self, d: TrapDelivery) {
        self.recent_deliveries.push_back(d);
        while self.recent_deliveries.len() > 64 {
            self.recent_deliveries.pop_front();
        }
    }

    /// Send every queued event to every matching host. Trap PDUs are
    /// fire-and-forget; Inform PDUs are tracked for acknowledgements
    /// (retry after `trap-timeout`, dropped after 3 attempts).
    /// Returns one [`TrapDelivery`] per (event, host) pair so tests
    /// can assert on the real encoded datagrams even when the UDP
    /// send itself fails (EPERM in the sandbox).
    pub fn flush(
        &mut self,
        interfaces: &[crate::model::Interface],
        uptime_cs: u32,
        now: Instant,
    ) -> Vec<TrapDelivery> {
        self.retry_informs(uptime_cs, now);
        let mut deliveries = Vec::new();
        if !self.ensure_socket(interfaces) {
            // No socket: every queued event is a send error, and the
            // queue still drains (nothing is retained forever).
            while let Some(event) = self.pending.pop_front() {
                self.send_errors += 1;
                let hosts: Vec<TrapHost> = self.hosts.clone();
                for host in &hosts {
                    let d = TrapDelivery {
                        host: host.addr,
                        kind: host.kind,
                        request_id: 0,
                        bytes: Vec::new(),
                        sent: false,
                        error: Some("cannot bind trap socket".to_string()),
                    };
                    self.record_delivery(d.clone());
                    deliveries.push(d);
                }
                let _ = event;
            }
            return deliveries;
        }
        while let Some(event) = self.pending.pop_front() {
            let def = event.def();
            // Re-check enablement at send time: the operator may have
            // disabled the class after the event was queued.
            if !self.trap_armed(def) {
                self.dropped_total += 1;
                continue;
            }
            let agent_ip = self.agent_ip(interfaces);
            // Clone the host list: `encode_for` takes `&mut self`.
            let hosts: Vec<TrapHost> = self.hosts.clone();
            for (host_idx, host) in hosts.iter().enumerate() {
                if !host.matches_class(def.class) {
                    continue;
                }
                let (bytes, request_id) = self.encode_for(&event, host, agent_ip, uptime_cs);
                let sent = self
                    .socket
                    .as_ref()
                    .map(|s| s.send_to(&bytes, host.addr).is_ok())
                    .unwrap_or(false);
                if sent {
                    *self.per_host_sent.entry(host.addr).or_insert(0) += 1;
                    match host.kind {
                        TrapKind::Trap => {
                            *self.counts.entry(def.id).or_insert(0) += 1;
                        }
                        TrapKind::Inform => {
                            self.informs_sent += 1;
                            *self.counts.entry(def.id).or_insert(0) += 1;
                            self.pending_informs.push_back(PendingInform {
                                event: event.clone(),
                                host_idx,
                                request_id,
                                sent_at: now,
                                attempts: 1,
                            });
                        }
                    }
                } else {
                    self.send_errors += 1;
                }
                let d = TrapDelivery {
                    host: host.addr,
                    kind: host.kind,
                    request_id,
                    bytes,
                    sent,
                    error: if sent {
                        None
                    } else {
                        Some("UDP send failed".to_string())
                    },
                };
                self.record_delivery(d.clone());
                deliveries.push(d);
            }
        }
        // Enforce the per-host Inform queue cap (queue-length):
        // drop the oldest unacknowledged Inform for an over-full host.
        let cap = self.queue_length as usize;
        let mut per_host: BTreeMap<usize, usize> = BTreeMap::new();
        let mut drop_idx: Vec<usize> = Vec::new();
        for (i, pi) in self.pending_informs.iter().enumerate() {
            let n = per_host.entry(pi.host_idx).or_insert(0);
            *n += 1;
            if *n > cap {
                drop_idx.push(i);
            }
        }
        for i in drop_idx.iter().rev() {
            self.pending_informs.remove(*i);
            self.informs_dropped += 1;
            self.dropped_total += 1;
        }
        deliveries
    }

    /// Retry unacknowledged Informs past `trap-timeout`; drop after
    /// 3 attempts. Called at the start of every `flush`.
    fn retry_informs(&mut self, uptime_cs: u32, now: Instant) {
        if self.pending_informs.is_empty() || self.socket.is_none() {
            return;
        }
        let timeout = Duration::from_secs(u64::from(self.trap_timeout_secs));
        let mut i = 0;
        while i < self.pending_informs.len() {
            let due = now
                .saturating_duration_since(self.pending_informs[i].sent_at)
                >= timeout;
            if !due {
                i += 1;
                continue;
            }
            if self.pending_informs[i].attempts >= 3 {
                self.pending_informs.remove(i);
                self.informs_dropped += 1;
                self.dropped_total += 1;
                continue;
            }
            let pi = self.pending_informs[i].clone();
            let Some(host) = self.hosts.get(pi.host_idx).cloned() else {
                self.pending_informs.remove(i);
                continue;
            };
            let (bytes, _) = self.encode_for(&pi.event, &host, 0, uptime_cs);
            let sent = self
                .socket
                .as_ref()
                .map(|s| s.send_to(&bytes, host.addr).is_ok())
                .unwrap_or(false);
            if sent {
                *self.per_host_sent.entry(host.addr).or_insert(0) += 1;
                self.pending_informs[i].attempts += 1;
                self.pending_informs[i].sent_at = now;
            } else {
                self.send_errors += 1;
                self.pending_informs[i].attempts += 1;
                self.pending_informs[i].sent_at = now;
            }
            i += 1;
        }
    }

    /// Poll the trap socket for Inform acknowledgements (SNMP
    /// Response PDUs). Matched Informs are removed and counted.
    /// Nonblocking; call from the daemon tick and after `flush`.
    pub fn poll_inform_acks(&mut self, _now: Instant) {
        let Some(sock) = self.socket.as_ref() else {
            return;
        };
        let mut buf = [0u8; 2048];
        for _ in 0..16 {
            match sock.recv(&mut buf) {
                Ok(n) => {
                    let Some((_version, _community, pdu)) = snmp::parse_trap(&buf[..n]) else {
                        continue;
                    };
                    if pdu.kind != snmp::PduKind::Response {
                        continue;
                    }
                    let rid = pdu.request_id;
                    if let Some(pos) = self
                        .pending_informs
                        .iter()
                        .position(|pi| pi.request_id == rid)
                    {
                        self.pending_informs.remove(pos);
                        self.informs_acked += 1;
                    }
                }
                Err(_) => break,
            }
        }
    }
}

/// sysUpTime in centiseconds since the router started.
pub fn uptime_cs(rt: &Router) -> u32 {
    let ms = rt.started.elapsed().as_millis();
    u32::try_from(ms / 10).unwrap_or(u32::MAX)
}

/// SNMP ifIndex for an interface. The agent's `ifTable` uses the
/// interface's internal index as-is (0-based), so traps use the same
/// value the agent reports for that interface.
pub fn snmp_if_index(index: usize) -> u32 {
    index as u32
}

/// RFC 4750 `ospfNbrState` value for a neighbour state. Note this
/// router has no Attempt state (no NBMA manual neighbours), so
/// attempt(2) never occurs.
pub fn ospf_nbr_state_value(state: crate::ospf::OspfNState) -> u8 {
    use crate::ospf::OspfNState::*;
    match state {
        Down => 1,
        Init => 3,
        TwoWay => 4,
        ExStart => 5,
        Exchange => 6,
        Loading => 7,
        Full => 8,
    }
}

/// RFC 4273 `bgpPeerState` value.
pub fn bgp_state_value(state: crate::bgp::BgpState_) -> u8 {
    use crate::bgp::BgpState_::*;
    match state {
        Idle => 1,
        Connect => 2,
        Active => 3,
        OpenSent => 4,
        OpenConfirm => 5,
        Established => 6,
    }
}

/// CISCO-HSRP-MIB `HsrpState` value (initial 1 … active 6). This is
/// NOT the RFC 2281 wire byte (`HsrpState::wire` returns 0/1/2/4/8/16).
pub fn hsrp_state_value(state: crate::ha::HsrpState) -> u8 {
    use crate::ha::HsrpState::*;
    match state {
        Initial => 1,
        Learn => 2,
        Listen => 3,
        Speak => 4,
        Standby => 5,
        Active => 6,
    }
}

/// VRRP state as a small byte for the sync snapshot: 1 Initialize,
/// 2 Backup, 3 Master.
pub fn vrrp_state_value(state: crate::ha::VrrpState) -> u8 {
    use crate::ha::VrrpState::*;
    match state {
        Initialize => 1,
        Backup => 2,
        Master => 3,
    }
}

/// RFC 4750 `ospfIfState` value for an OSPF interface, derived from
/// the real DR/BDR election and neighbour table:
/// Down(1) when the interface is not oper-up or OSPF is not enabled
/// on it, PointToPoint(4) for P2P network type, DesignatedRouter(5)
/// / BackupDesignatedRouter(6) from the election, OtherDR(7) when a
/// neighbour is 2-Way or better, else Waiting(3).
pub fn ospf_if_state_value(rt: &Router, if_index: usize) -> Option<u8> {
    let iface = rt.interface(if_index)?;
    let (ip, _len) = iface.ipv4?;
    let _ = ip;
    if !iface.oper_up() {
        return Some(1);
    }
    // The interface is OSPF-enabled only when its address falls in
    // an OSPF network.
    ospf_area_for(rt, if_index)?;
    if iface.ospf.network == crate::ospf::OspfNetworkType::PointToPoint {
        return Some(4);
    }
    let self_rid = crate::ospf::router_id(rt)?;
    let (dr, bdr) = rt.ospf.dr_bdr.get(&if_index).copied().unwrap_or((0, 0));
    if dr == self_rid {
        return Some(5);
    }
    if bdr == self_rid {
        return Some(6);
    }
    let has_2way = rt
        .ospf
        .neighbours
        .values()
        .any(|nb| nb.if_index == if_index && ospf_nbr_state_value(nb.state) >= 4);
    if has_2way {
        Some(7)
    } else {
        Some(3)
    }
}

/// OSPF area for an interface index, from the configured networks.
pub fn ospf_area_for(rt: &Router, if_index: usize) -> Option<u16> {
    let iface = rt.interface(if_index)?;
    let (ip, len) = iface.ipv4?;
    let mask = crate::packet::len_to_mask(len);
    for (net, nlen, area) in &rt.ospf.networks {
        let nmask = crate::packet::len_to_mask(*nlen);
        if ip & nmask == *net && mask == nmask {
            return Some(*area);
        }
    }
    None
}

/// Append an instance suffix to a base OID.
fn with_instance(base: &[u32], inst: &[u32]) -> Vec<u32> {
    let mut oid = base.to_vec();
    oid.extend_from_slice(inst);
    oid
}

/// A varbind with a scalar instance (.0).
fn scalar_vb(base: &[u32], value: Value) -> (Vec<u32>, Value) {
    (with_instance(base, &[0]), value)
}

fn int_vb(base: &[u32], inst: &[u32], v: i64) -> (Vec<u32>, Value) {
    (with_instance(base, inst), Value::Integer(v))
}

fn ip_vb(base: &[u32], inst: &[u32], v: u32) -> (Vec<u32>, Value) {
    (with_instance(base, inst), Value::IpAddress(v))
}

fn ticks_vb(base: &[u32], inst: &[u32], v: u32) -> (Vec<u32>, Value) {
    (with_instance(base, inst), Value::TimeTicks(v))
}

fn counter_vb(base: &[u32], inst: &[u32], v: u32) -> (Vec<u32>, Value) {
    (with_instance(base, inst), Value::Counter32(v))
}

fn str_vb(base: &[u32], inst: &[u32], v: &str) -> (Vec<u32>, Value) {
    (
        with_instance(base, inst),
        Value::OctetString(v.as_bytes().to_vec()),
    )
}

fn octets_vb(base: &[u32], inst: &[u32], v: Vec<u8>) -> (Vec<u32>, Value) {
    (with_instance(base, inst), Value::OctetString(v))
}

/// OSPF varbinds shared by the interface traps: ospfRouterId,
/// ospfIfIpAddress, ospfAddressLessIf. `ospfAddressLessIf` is 0 when
/// the interface has an IP address (RFC 4750), else the ifIndex.
/// ospfIfTable instance for an interface: {ospfIfIpAddress,
/// ospfAddressLessIf} — the interface IPv4 address plus 0, or
/// 0.0.0.0 plus the ifIndex when the interface is unnumbered
/// (RFC 4750 `ospfIfEntry`).
fn ospf_if_instance(rt: &Router, if_index: usize) -> Vec<u32> {
    match rt.interface(if_index).and_then(|i| i.ipv4) {
        Some((ip, _)) => {
            let o = ip.to_be_bytes();
            vec![
                u32::from(o[0]),
                u32::from(o[1]),
                u32::from(o[2]),
                u32::from(o[3]),
                0,
            ]
        }
        None => vec![0, 0, 0, 0, snmp_if_index(if_index)],
    }
}

fn ospf_if_varbinds(rt: &Router, if_index: usize) -> Vec<(Vec<u32>, Value)> {
    let rid = crate::ospf::router_id(rt).unwrap_or(0);
    let (ip, addr_less) = match rt.interface(if_index).and_then(|i| i.ipv4) {
        Some((ip, _)) => (ip, 0u32),
        None => (0, snmp_if_index(if_index)),
    };
    let inst = ospf_if_instance(rt, if_index);
    vec![
        scalar_vb(OID_OSPF_ROUTER_ID, Value::IpAddress(rid)),
        ip_vb(OID_OSPF_IF_IP_ADDRESS, &inst, ip),
        int_vb(OID_OSPF_ADDRESS_LESS_IF, &inst, i64::from(addr_less)),
    ]
}

/// An IPv4 address as an SNMP table index: one OID sub-identifier
/// per octet (RFC 2578 §7.7 — an IpAddress index contributes four
/// arcs, NOT the packed 32-bit value as one arc).
fn ip_inst(ip: u32) -> [u32; 4] {
    let o = ip.to_be_bytes();
    [u32::from(o[0]), u32::from(o[1]), u32::from(o[2]), u32::from(o[3])]
}

/// LSDB varbinds: ospfLsdbAreaId/Type/Lsid/RouterId, indexed by
/// (area, type, lsid, advertising router). AreaId, Lsid and
/// RouterId are IpAddress indices (4 arcs each); Type is an
/// INTEGER (1 arc) — 13 arcs total (RFC 4750 `ospfLsdbEntry`).
fn ospf_lsdb_varbinds(area: u32, ls_type: u8, lsid: u32, adv_router: u32) -> Vec<(Vec<u32>, Value)> {
    let a = ip_inst(area);
    let l = ip_inst(lsid);
    let r = ip_inst(adv_router);
    let inst = [
        a[0], a[1], a[2], a[3],
        u32::from(ls_type),
        l[0], l[1], l[2], l[3],
        r[0], r[1], r[2], r[3],
    ];
    vec![
        int_vb(OID_OSPF_LSDB_AREA_ID, &inst, i64::from(area)),
        int_vb(OID_OSPF_LSDB_TYPE, &inst, i64::from(ls_type)),
        ip_vb(OID_OSPF_LSDB_LSID, &inst, lsid),
        ip_vb(OID_OSPF_LSDB_ROUTER_ID, &inst, adv_router),
    ]
}

/// BGP error text for `cbgpPeerLastErrorTxt` (RFC 4271 §4.5 error
/// codes; subcode-qualified where the subcode is standard).
pub fn bgp_last_error_text(code: u8, subcode: u8) -> String {
    match (code, subcode) {
        (0, 0) => "No error".to_string(),
        (1, 1) => "Message Header Error: Connection Not Synchronized".to_string(),
        (1, 2) => "Message Header Error: Bad Message Length".to_string(),
        (1, 3) => "Message Header Error: Bad Message Type".to_string(),
        (2, 1) => "OPEN Message Error: Unsupported Version Number".to_string(),
        (2, 2) => "OPEN Message Error: Bad Peer AS".to_string(),
        (2, 3) => "OPEN Message Error: Bad BGP Identifier".to_string(),
        (2, 4) => "OPEN Message Error: Unsupported Optional Parameter".to_string(),
        (2, 5) => "OPEN Message Error: Authentication Failure".to_string(),
        (2, 6) => "OPEN Message Error: Unacceptable Hold Time".to_string(),
        (3, 1) => "UPDATE Message Error: Malformed Attribute List".to_string(),
        (3, 2) => "UPDATE Message Error: Unrecognized Well-known Attribute".to_string(),
        (3, 3) => "UPDATE Message Error: Missing Well-known Attribute".to_string(),
        (3, 4) => "UPDATE Message Error: Attribute Flags Error".to_string(),
        (3, 5) => "UPDATE Message Error: Attribute Length Error".to_string(),
        (3, 6) => "UPDATE Message Error: Invalid ORIGIN Attribute".to_string(),
        (3, 7) => "UPDATE Message Error: AS Routing Loop".to_string(),
        (3, 8) => "UPDATE Message Error: Invalid NEXT_HOP Attribute".to_string(),
        (3, 9) => "UPDATE Message Error: Optional Attribute Error".to_string(),
        (3, 10) => "UPDATE Message Error: Invalid Network Field".to_string(),
        (3, 11) => "UPDATE Message Error: Malformed AS_PATH".to_string(),
        (4, _) => "Hold Timer Expired".to_string(),
        (5, 1) => "Finite State Machine Error: Receive Unexpected Message in OpenSent State".to_string(),
        (5, 2) => "Finite State Machine Error: Receive Unexpected Message in OpenConfirm State".to_string(),
        (5, 3) => "Finite State Machine Error: Receive Unexpected Message in Established State".to_string(),
        (6, 1) => "Cease: Maximum Number of Prefixes Reached".to_string(),
        (6, 2) => "Cease: Administrative Shutdown".to_string(),
        (6, 3) => "Cease: Peer De-configured".to_string(),
        (6, 4) => "Cease: Administrative Reset".to_string(),
        (6, 5) => "Cease: Connection Rejected".to_string(),
        (6, 6) => "Cease: Other Configuration Change".to_string(),
        (6, 7) => "Cease: Connection Collision Resolution".to_string(),
        (6, 8) => "Cease: Out of Resources".to_string(),
        (c, s) => format!("BGP Notification error code {c} subcode {s}"),
    }
}

/// The sync engine: diff real router state against the last snapshot
/// and queue one trap event per real change. The first call only
/// snapshots (baselines) — the daemon calls this after loading the
/// startup config, so pre-existing state never fires traps.
pub fn sync_traps(rt: &mut Router, now: Instant) {
    let mut sync = std::mem::take(&mut rt.snmp.traps.sync);
    let mut events: Vec<TrapEvent> = Vec::new();
    if !sync.baselined {
        snapshot_all(rt, &mut sync);
        sync.baselined = true;
    } else {
        diff_interfaces(rt, &mut sync, now, &mut events);
        diff_ospf(rt, &mut sync, &mut events);
        diff_bgp(rt, &mut sync, &mut events);
        diff_ha(rt, &mut sync, &mut events);
        diff_lldp(rt, &mut sync, now, &mut events);
        diff_lsdb(rt, &mut sync, &mut events);
    }
    let uptime = uptime_cs(rt);
    rt.snmp.traps.sync = sync;
    for mut ev in events {
        ev.queued_at_cs = uptime;
        rt.snmp.traps.queue(ev);
    }
}

/// Snapshot all sync state without firing anything.
fn snapshot_all(rt: &Router, sync: &mut TrapSync) {
    for iface in &rt.interfaces {
        sync.oper.insert(iface.index, iface.oper_up());
    }
    sync.if_count = rt.interfaces.len();
    for (rid, nb) in &rt.ospf.neighbours {
        sync.ospf_nbr.insert(*rid, ospf_nbr_state_value(nb.state));
    }
    for iface in &rt.interfaces {
        if let Some(st) = ospf_if_state_value(rt, iface.index) {
            sync.ospf_if.insert(iface.index, st);
        }
    }
    for (ip, nb) in &rt.bgp.neighbours {
        sync.bgp.insert(*ip, bgp_state_value(nb.state));
        sync.bgp_prefix_above.insert(*ip, false);
    }
    for g in &rt.ha.groups {
        sync.ha.insert(
            (g.if_index, g.group),
            (hsrp_state_value(g.hsrp_state), vrrp_state_value(g.vrrp_state)),
        );
    }
    for key in rt.lldp.neighbours.keys() {
        sync.lldp.insert(key.clone());
    }
    sync.lsdb_count = lsdb_len(rt);
    sync.lsdb_overflow = false;
    sync.lsdb_approaching = false;
}

fn lsdb_len(rt: &Router) -> u32 {
    (rt.ospf.lsdb.router.len() + rt.ospf.lsdb.network.len()) as u32
}

/// Interface oper changes: linkUp/linkDown + entState* + entity
/// count changes (entConfigChange).
fn diff_interfaces(rt: &Router, sync: &mut TrapSync, now: Instant, events: &mut Vec<TrapEvent>) {
    if rt.interfaces.len() != sync.if_count {
        sync.if_count = rt.interfaces.len();
        // RFC 4133 suggests at most one entConfigChange per 5 s.
        let throttle = sync
            .ent_last_trap
            .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(5))
            .unwrap_or(true);
        if throttle {
            sync.ent_last_trap = Some(now);
            events.push(TrapEvent::new("entConfigChange", Vec::new()));
        }
    }
    for iface in &rt.interfaces {
        let oper = iface.oper_up();
        let prev = sync.oper.insert(iface.index, oper);
        if prev == Some(oper) {
            continue;
        }
        let idx = [snmp_if_index(iface.index)];
        let admin = if iface.admin_up { 1 } else { 2 };
        let oper_v = if oper { 1 } else { 2 };
        if iface.snmp_trap_link_change {
            let mut vb = vec![
                int_vb(OID_IF_INDEX, &idx, i64::from(idx[0])),
                int_vb(OID_IF_ADMIN_STATUS, &idx, admin),
                int_vb(OID_IF_OPER_STATUS, &idx, oper_v),
            ];
            if oper {
                events.push(TrapEvent::new("linkUp", std::mem::take(&mut vb)));
            } else {
                events.push(TrapEvent::new("linkDown", std::mem::take(&mut vb)));
            }
        }
        // ENTITY-STATE-MIB: entStateAdmin is unlocked(4) while the
        // interface is administratively up, locked(2) while down;
        // entStateAlarm is indeterminate(7) (no alarm model here).
        let ent_admin = if iface.admin_up { 4 } else { 2 };
        let ent_vb = vec![
            int_vb(OID_ENT_STATE_ADMIN, &idx, ent_admin),
            int_vb(OID_ENT_STATE_ALARM, &idx, 7),
        ];
        if oper {
            events.push(TrapEvent::new("entStateOperEnabled", ent_vb));
        } else {
            events.push(TrapEvent::new("entStateOperDisabled", ent_vb));
        }
    }
}

/// OSPF neighbour + interface state changes.
fn diff_ospf(rt: &Router, sync: &mut TrapSync, events: &mut Vec<TrapEvent>) {
    let rid = crate::ospf::router_id(rt).unwrap_or(0);
    // Neighbours that vanished (dead-timer expiry removes them).
    let live: std::collections::HashSet<u32> = rt.ospf.neighbours.keys().copied().collect();
    let gone: Vec<u32> = sync
        .ospf_nbr
        .keys()
        .filter(|r| !live.contains(r))
        .copied()
        .collect();
    for r in gone {
        let prev = sync.ospf_nbr.remove(&r).unwrap_or(1);
        if prev != 1 {
            // The neighbour's IP is gone with the entry; the varbind
            // carries the last known address (0.0.0.0 when unknown — the
            // entry is removed, so use the router-id as the
            // address-less index value 0 and the RtrId).
            let inst = [0u32, 0, 0, 0, 0];
            events.push(TrapEvent::new(
                "ospfNbrStateChange",
                vec![
                    scalar_vb(OID_OSPF_ROUTER_ID, Value::IpAddress(rid)),
                    ip_vb(OID_OSPF_NBR_IP_ADDR, &inst, 0),
                    int_vb(OID_OSPF_NBR_ADDRESS_LESS_INDEX, &inst, 0),
                    ip_vb(OID_OSPF_NBR_RTR_ID, &inst, r),
                    int_vb(OID_OSPF_NBR_STATE, &inst, 1),
                ],
            ));
        }
    }
    for (r, nb) in &rt.ospf.neighbours {
        let st = ospf_nbr_state_value(nb.state);
        let prev = sync.ospf_nbr.insert(*r, st);
        if prev == Some(st) {
            continue;
        }
        let o = ip_inst(nb.ip);
        let inst = [o[0], o[1], o[2], o[3], 0];
        events.push(TrapEvent::new(
            "ospfNbrStateChange",
            vec![
                scalar_vb(OID_OSPF_ROUTER_ID, Value::IpAddress(rid)),
                ip_vb(OID_OSPF_NBR_IP_ADDR, &inst, nb.ip),
                int_vb(OID_OSPF_NBR_ADDRESS_LESS_INDEX, &inst, 0),
                ip_vb(OID_OSPF_NBR_RTR_ID, &inst, *r),
                int_vb(OID_OSPF_NBR_STATE, &inst, i64::from(st)),
            ],
        ));
    }
    // Interface states.
    for iface in &rt.interfaces {
        let Some(st) = ospf_if_state_value(rt, iface.index) else {
            sync.ospf_if.remove(&iface.index);
            continue;
        };
        let prev = sync.ospf_if.insert(iface.index, st);
        if prev == Some(st) {
            continue;
        }
        let mut vb = ospf_if_varbinds(rt, iface.index);
        let inst = ospf_if_instance(rt, iface.index);
        vb.push(int_vb(OID_OSPF_IF_STATE, &inst, i64::from(st)));
        events.push(TrapEvent::new("ospfIfStateChange", vb));
    }
}

/// BGP FSM + prefix-threshold changes. Fires both the RFC 4273 trap
/// and the Cisco `cbgp*` trap for the same real transition (that is
/// what IOS does when both are enabled).
fn diff_bgp(rt: &Router, sync: &mut TrapSync, events: &mut Vec<TrapEvent>) {
    let live: std::collections::HashSet<u32> = rt.bgp.neighbours.keys().copied().collect();
    let gone: Vec<u32> = sync
        .bgp
        .keys()
        .filter(|ip| !live.contains(ip))
        .copied()
        .collect();
    for ip in gone {
        let prev = sync.bgp.remove(&ip).unwrap_or(1);
        sync.bgp_prefix_above.remove(&ip);
        if prev != 1 {
            push_bgp_state_traps(rt, ip, prev, 1, (0, 0), events);
        }
    }
    for (ip, nb) in &rt.bgp.neighbours {
        let st = bgp_state_value(nb.state);
        let prev = sync.bgp.insert(*ip, st);
        if prev != Some(st) {
            let (code, subcode) = nb.last_notification.map(|(c, s, _)| (c, s)).unwrap_or((0, 0));
            let prev_v = prev.unwrap_or(1);
            push_bgp_state_traps(rt, *ip, prev_v, st, (code, subcode), events);
        }
        // Prefix threshold (Cisco default warning threshold 75% of
        // maximum-routes — UNVERIFIED-DEFAULT).
        if let Some(max) = nb.max_routes {
            let threshold = max * 3 / 4;
            let above = nb.prefixes_rcvd >= threshold.max(1);
            let was_above = sync.bgp_prefix_above.insert(*ip, above).unwrap_or(false);
            if above && !was_above {
                let inst = ip_inst(*ip);
                events.push(TrapEvent::new(
                    "cbgpPrefixThresholdExceeded",
                    vec![
                        int_vb(OID_CBGP_PEER_PREFIX_ADMIN_LIMIT, &inst, i64::from(max)),
                        int_vb(OID_CBGP_PEER_PREFIX_THRESHOLD, &inst, i64::from(threshold)),
                    ],
                ));
            } else if !above && was_above {
                let inst = ip_inst(*ip);
                events.push(TrapEvent::new(
                    "cbgpPrefixThresholdClear",
                    vec![
                        int_vb(OID_CBGP_PEER_PREFIX_ADMIN_LIMIT, &inst, i64::from(max)),
                        int_vb(OID_CBGP_PEER_PREFIX_CLEAR_THRESHOLD, &inst, i64::from(threshold)),
                    ],
                ));
            }
        }
    }
}

/// Both the RFC 4273 and CISCO-BGP4-MIB traps for one BGP state
/// transition. `bgpEstablished` fires on entry to Established,
/// `bgpBackwardTransition` on leaving it; the `cbgp*` pair fires on
/// every state change.
fn push_bgp_state_traps(
    rt: &Router,
    peer_ip: u32,
    prev: u8,
    new: u8,
    last_error: (u8, u8),
    events: &mut Vec<TrapEvent>,
) {
    // bgpPeerTable / cbgpPeerTable are indexed by the peer address.
    let inst = ip_inst(peer_ip);
    let err_octets = vec![last_error.0, last_error.1];
    if new == 6 && prev != 6 {
        events.push(TrapEvent::new(
            "bgpEstablished",
            vec![
                octets_vb(OID_BGP_PEER_LAST_ERROR, &inst, err_octets.clone()),
                int_vb(OID_BGP_PEER_STATE, &inst, i64::from(new)),
            ],
        ));
    } else if prev == 6 && new != 6 {
        events.push(TrapEvent::new(
            "bgpBackwardTransition",
            vec![
                octets_vb(OID_BGP_PEER_LAST_ERROR, &inst, err_octets.clone()),
                int_vb(OID_BGP_PEER_STATE, &inst, i64::from(new)),
            ],
        ));
    }
    // The bgpPeer* objects in the cbgp traps are indexed by the peer
    // address; the cbgpPeer* objects by the peer address too.
    let txt = bgp_last_error_text(last_error.0, last_error.1);
    let cbgp_vb = vec![
        octets_vb(OID_BGP_PEER_LAST_ERROR, &inst, err_octets),
        int_vb(OID_BGP_PEER_STATE, &inst, i64::from(new)),
        str_vb(OID_CBGP_PEER_LAST_ERROR_TXT, &inst, &txt),
        int_vb(OID_CBGP_PEER_PREV_STATE, &inst, i64::from(prev)),
    ];
    if new == 6 && prev != 6 {
        events.push(TrapEvent::new("cbgpFsmStateChange", cbgp_vb));
    } else if prev == 6 && new != 6 {
        events.push(TrapEvent::new("cbgpBackwardTransition", cbgp_vb));
    } else if prev != new {
        events.push(TrapEvent::new("cbgpFsmStateChange", cbgp_vb));
    }
    let _ = rt;
}

/// HSRP / VRRP group state changes.
fn diff_ha(rt: &Router, sync: &mut TrapSync, events: &mut Vec<TrapEvent>) {
    let live: std::collections::HashSet<(usize, u16)> =
        rt.ha.groups.iter().map(|g| (g.if_index, g.group)).collect();
    let gone: Vec<(usize, u16)> = sync
        .ha
        .keys()
        .filter(|k| !live.contains(k))
        .copied()
        .collect();
    for k in gone {
        sync.ha.remove(&k);
    }
    for g in &rt.ha.groups {
        let hsrp = hsrp_state_value(g.hsrp_state);
        let vrrp = vrrp_state_value(g.vrrp_state);
        let prev = sync.ha.insert((g.if_index, g.group), (hsrp, vrrp));
        let (prev_hsrp, prev_vrrp) = prev.unwrap_or((0, 0));
        match g.protocol {
            crate::ha::HaProtocol::Hsrp => {
                // Fire when entering OR leaving Active/Standby.
                let was = prev_hsrp == 5 || prev_hsrp == 6;
                let is = hsrp == 5 || hsrp == 6;
                if (was != is || (prev_hsrp != hsrp && (was || is))) && prev_hsrp != 0 {
                    let inst = [snmp_if_index(g.if_index), u32::from(g.group)];
                    events.push(TrapEvent::new(
                        "cHsrpStateChange",
                        vec![int_vb(OID_C_HSRP_GRP_STANDBY_STATE, &inst, i64::from(hsrp))],
                    ));
                }
            }
            crate::ha::HaProtocol::Vrrp => {
                if prev_vrrp != 3 && vrrp == 3 && prev_vrrp != 0 {
                    let inst = [snmp_if_index(g.if_index), u32::from(g.group)];
                    events.push(TrapEvent::new(
                        "vrrpTrapNewMaster",
                        vec![ip_vb(OID_VRRP_OPER_MASTER_IP_ADDR, &inst, g.local_ip)],
                    ));
                }
            }
        }
    }
}

/// LLDP remote-table changes (throttled to one per 5 s, EOS rule).
fn diff_lldp(rt: &Router, sync: &mut TrapSync, now: Instant, events: &mut Vec<TrapEvent>) {
    let current: BTreeSet<(usize, String)> = rt.lldp.neighbours.keys().cloned().collect();
    let inserted = current.difference(&sync.lldp).count() as u32;
    let removed = sync.lldp.difference(&current).count() as u32;
    if inserted == 0 && removed == 0 {
        return;
    }
    // The only removal path in this router is TTL expiry
    // (dataplane tick `retain`), so removals are ageouts.
    sync.lldp_stats.0 += inserted;
    sync.lldp_stats.3 += removed;
    sync.lldp = current;
    let throttle = sync
        .lldp_last_trap
        .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(5))
        .unwrap_or(true);
    if !throttle {
        return;
    }
    sync.lldp_last_trap = Some(now);
    let (ins, del, drops, age) = sync.lldp_stats;
    events.push(TrapEvent::new(
        "lldpRemTablesChange",
        vec![
            counter_vb(OID_LLDP_STATS_REM_TABLES_INSERTS, &[0], ins),
            counter_vb(OID_LLDP_STATS_REM_TABLES_DELETES, &[0], del),
            counter_vb(OID_LLDP_STATS_REM_TABLES_DROPS, &[0], drops),
            counter_vb(OID_LLDP_STATS_REM_TABLES_AGEOUTS, &[0], age),
        ],
    ));
}

/// LSDB overflow / approaching-overflow against `max-lsa`.
fn diff_lsdb(rt: &Router, sync: &mut TrapSync, events: &mut Vec<TrapEvent>) {
    let Some(limit) = rt.ospf.config.max_lsa else {
        sync.lsdb_count = lsdb_len(rt);
        sync.lsdb_overflow = false;
        sync.lsdb_approaching = false;
        return;
    };
    let count = lsdb_len(rt);
    sync.lsdb_count = count;
    let rid = crate::ospf::router_id(rt).unwrap_or(0);
    if count > limit && !sync.lsdb_overflow {
        sync.lsdb_overflow = true;
        events.push(TrapEvent::new(
            "ospfLsdbOverflow",
            vec![
                scalar_vb(OID_OSPF_ROUTER_ID, Value::IpAddress(rid)),
                scalar_vb(OID_OSPF_EXT_LSDB_LIMIT, Value::Integer(i64::from(limit))),
            ],
        ));
    } else if count <= limit {
        sync.lsdb_overflow = false;
    }
    // 90% of the limit, rounded UP to the next whole LSA: with
    // max-lsa 1 the threshold is 1, not 0 (integer division
    // `limit * 9 / 10` would be 0 and fire on an empty LSDB).
    // NOTE: no `count <= limit` guard here on purpose. The sync
    // engine samples the LSDB, it does not watch every install, so
    // a fast-growing LSDB can cross the 90% threshold and the
    // limit between two samples; both real events happened and
    // both traps fire (the approaching one first, below).
    let threshold = (limit * 9).div_ceil(10);
    if count >= threshold && !sync.lsdb_approaching {
        sync.lsdb_approaching = true;
        events.push(TrapEvent::new(
            "ospfLsdbApproachingOverflow",
            vec![
                scalar_vb(OID_OSPF_ROUTER_ID, Value::IpAddress(rid)),
                scalar_vb(OID_OSPF_EXT_LSDB_LIMIT, Value::Integer(i64::from(limit))),
            ],
        ));
    } else if count < threshold {
        sync.lsdb_approaching = false;
    }
}

/// Flush all queued traps for the router (daemon tick / CLI
/// dispatch). Returns the deliveries so callers can log or assert
/// on them.
pub fn flush_traps(rt: &mut Router, now: Instant) -> Vec<TrapDelivery> {
    let uptime = uptime_cs(rt);
    let traps = &mut rt.snmp.traps;
    let interfaces = &rt.interfaces;
    // Disjoint field borrows: `traps` and `interfaces` are separate
    // paths, so this compiles.
    traps.flush(interfaces, uptime, now)
}

/// Poll for Inform acknowledgements.
pub fn poll_inform_acks(rt: &mut Router, now: Instant) {
    rt.snmp.traps.poll_inform_acks(now);
}

/// Queue the coldStart trap (daemon start). Fires once, only when at
/// least one trap host is configured.
pub fn queue_cold_start(rt: &mut Router) {
    if rt.snmp.traps.cold_start_sent || rt.snmp.traps.hosts.is_empty() {
        return;
    }
    rt.snmp.traps.cold_start_sent = true;
    let mut ev = TrapEvent::new("coldStart", Vec::new());
    ev.queued_at_cs = uptime_cs(rt);
    rt.snmp.traps.queue(ev);
}

/// Queue the EOS test trap (`test snmp notification`). The counter
/// increments only when the trap is actually queued (a host must be
/// configured); the comment defaults to empty.
pub fn test_notification(rt: &mut Router, comment: &str) {
    if rt.snmp.traps.hosts.is_empty() {
        return;
    }
    rt.snmp.traps.test_counter = rt.snmp.traps.test_counter.wrapping_add(1);
    let counter = rt.snmp.traps.test_counter;
    let mut ev = TrapEvent::new(
        "aristaTestNotification",
        vec![
            counter_vb(OID_ARISTA_TEST_COUNTER, &[0], counter),
            str_vb(OID_ARISTA_TEST_COMMENT, &[0], comment),
        ],
    );
    ev.queued_at_cs = uptime_cs(rt);
    rt.snmp.traps.queue(ev);
}

/// Queue the authenticationFailure trap for a real failed SNMP
/// community check. Callers must already have counted the failure;
/// this only queues the trap when the `snmp` class (authentication
/// sub-option) is enabled.
pub fn note_auth_failure(rt: &mut Router) {
    if rt.loading {
        return;
    }
    let mut ev = TrapEvent::new("authenticationFailure", Vec::new());
    ev.queued_at_cs = uptime_cs(rt);
    rt.snmp.traps.queue(ev);
}

/// What kind of config change just happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigChangeKind {
    /// A CLI command changed the running config.
    RunningChanged,
    /// `write memory` / `copy running-config startup-config`: the
    /// running config was saved to the startup config.
    Saved,
}

/// Record a real configuration change event: the config-man traps
/// for the router's flavour. `terminal_user` is the CLI user (empty
/// when the session has no authenticated user).
pub fn note_config_change(rt: &mut Router, kind: ConfigChangeKind, terminal_user: &str) {
    if rt.loading {
        return;
    }
    let uptime = uptime_cs(rt);
    let event_index = rt.snmp.traps.next_event_index();
    let inst = [event_index];
    match rt.flavour {
        Flavour::Iosxe => {
            let (src, dst) = match kind {
                ConfigChangeKind::RunningChanged => (2, 3), // commandSource -> running
                ConfigChangeKind::Saved => (3, 4),          // running -> startup
            };
            let mut ev = TrapEvent::new(
                "ciscoConfigManEvent",
                vec![
                    int_vb(OID_CCM_HISTORY_EVENT_COMMAND_SOURCE, &inst, 1), // commandLine
                    int_vb(OID_CCM_HISTORY_EVENT_CONFIG_SOURCE, &inst, i64::from(src)),
                    int_vb(OID_CCM_HISTORY_EVENT_CONFIG_DESTINATION, &inst, i64::from(dst)),
                ],
            );
            ev.queued_at_cs = uptime;
            rt.snmp.traps.queue(ev);
            if kind == ConfigChangeKind::RunningChanged {
                let mut ev2 = TrapEvent::new(
                    "ccmCLIRunningConfigChanged",
                    vec![
                        ticks_vb(OID_CCM_HISTORY_RUNNING_LAST_CHANGED, &[0], uptime),
                        int_vb(OID_CCM_HISTORY_EVENT_TERMINAL_TYPE, &inst, 3), // console
                        str_vb(OID_CCM_HISTORY_EVENT_TERMINAL_USER, &inst, terminal_user),
                    ],
                );
                ev2.queued_at_cs = uptime;
                rt.snmp.traps.queue(ev2);
            }
        }
        Flavour::Eos => {
            let (src, dst) = match kind {
                ConfigChangeKind::RunningChanged => (2, 3), // commandSource -> running
                ConfigChangeKind::Saved => (3, 4),          // running -> startup
            };
            let mut ev = TrapEvent::new(
                "aristaConfigManEvent",
                vec![
                    int_vb(OID_ARISTA_CMD_HISTORY_EVENT_COMMAND_SOURCE, &inst, 0), // commandLine
                    int_vb(OID_ARISTA_CMD_HISTORY_EVENT_CONFIG_SOURCE, &inst, i64::from(src)),
                    int_vb(OID_ARISTA_CMD_HISTORY_EVENT_CONFIG_DESTINATION, &inst, i64::from(dst)),
                    str_vb(OID_ARISTA_CMD_HISTORY_EVENT_CONFIG_SOURCE_URL, &inst, ""),
                    str_vb(OID_ARISTA_CMD_HISTORY_EVENT_CONFIG_DEST_URL, &inst, ""),
                ],
            );
            ev.queued_at_cs = uptime;
            rt.snmp.traps.queue(ev);
        }
    }
}

/// Record a real syslog message for the `clogMessageGenerated` trap.
/// The facility is the message's subsystem prefix (text before the
/// first ':'), the severity is informational(6) — the severity the
/// internal log assigns — and the message name is the same prefix.
/// Gated by `snmp-server enable traps syslog` and the configured
/// `logging trap` level.
pub fn note_syslog_message(rt: &mut Router, msg: &str) {
    if rt.loading {
        return;
    }
    let trap_level = rt.syslog.trap_level;
    if 6 > trap_level {
        return;
    }
    let (facility, msg_name) = match msg.find(':') {
        Some(i) if i > 0 && i <= 16 => (&msg[..i], &msg[..i]),
        _ => ("SYS", "SYS"),
    };
    let uptime = uptime_cs(rt);
    let idx = rt.snmp.traps.next_clog_index();
    let inst = [idx];
    let mut ev = TrapEvent::new(
        "clogMessageGenerated",
        vec![
            str_vb(OID_CLOG_HIST_FACILITY, &inst, facility),
            int_vb(OID_CLOG_HIST_SEVERITY, &inst, 6),
            str_vb(OID_CLOG_HIST_MSG_NAME, &inst, msg_name),
            str_vb(OID_CLOG_HIST_MSG_TEXT, &inst, msg),
            ticks_vb(OID_CLOG_HIST_TIMESTAMP, &inst, uptime),
        ],
    );
    ev.queued_at_cs = uptime;
    rt.snmp.traps.queue(ev);
}

/// Record a real OSPF config-error rejection (RFC 2328 §10.5).
/// `error_type` is the RFC 4750 `ospfConfigErrorType` value;
/// `packet_type` the `ospfPacketType` value.
pub fn note_ospf_config_error(
    rt: &mut Router,
    if_index: usize,
    src_ip: u32,
    error_type: u8,
    packet_type: u8,
) {
    let mut vb = ospf_if_varbinds(rt, if_index);
    vb.push(ip_vb(OID_OSPF_PACKET_SRC, &[0], src_ip));
    vb.push(int_vb(OID_OSPF_CONFIG_ERROR_TYPE, &[0], i64::from(error_type)));
    vb.push(int_vb(OID_OSPF_PACKET_TYPE, &[0], i64::from(packet_type)));
    let mut ev = TrapEvent::new("ospfIfConfigError", vb);
    ev.queued_at_cs = uptime_cs(rt);
    rt.snmp.traps.queue(ev);
}

/// Record a real OSPF authentication failure (RFC 2328 App. D).
pub fn note_ospf_auth_failure(rt: &mut Router, if_index: usize, src_ip: u32, packet_type: u8) {
    let mut vb = ospf_if_varbinds(rt, if_index);
    vb.push(ip_vb(OID_OSPF_PACKET_SRC, &[0], src_ip));
    vb.push(int_vb(OID_OSPF_CONFIG_ERROR_TYPE, &[0], 6)); // authFailure
    vb.push(int_vb(OID_OSPF_PACKET_TYPE, &[0], i64::from(packet_type)));
    let mut ev = TrapEvent::new("ospfIfAuthFailure", vb);
    ev.queued_at_cs = uptime_cs(rt);
    rt.snmp.traps.queue(ev);
}

/// Record a real OSPF packet that failed to decode.
pub fn note_ospf_rx_bad_packet(rt: &mut Router, if_index: usize, src_ip: u32, packet_type: u8) {
    let mut vb = ospf_if_varbinds(rt, if_index);
    vb.push(ip_vb(OID_OSPF_PACKET_SRC, &[0], src_ip));
    vb.push(int_vb(OID_OSPF_PACKET_TYPE, &[0], i64::from(packet_type)));
    let mut ev = TrapEvent::new("ospfIfRxBadPacket", vb);
    ev.queued_at_cs = uptime_cs(rt);
    rt.snmp.traps.queue(ev);
}

/// Record a real OSPF retransmission (RFC 2328 §10.8). `packet_type`
/// is the retransmitted packet's type; the LSA key identifies the
/// retransmitted LSA.
pub fn note_ospf_retransmit(
    rt: &mut Router,
    if_index: usize,
    nbr_rtr_id: u32,
    packet_type: u8,
    ls_type: u8,
    lsid: u32,
    adv_router: u32,
) {
    // The area is the interface's OSPF area (the caller used to pass
    // it; deriving it here keeps the signature at clippy's limit).
    let area = u32::from(ospf_area_for(rt, if_index).unwrap_or(0));
    let mut vb = ospf_if_varbinds(rt, if_index);
    // ospfNbrRtrId is an ospfNbrTable column, indexed by the
    // neighbour's IP address (plus the address-less index 0).
    let nbr_ip = rt
        .ospf
        .neighbours
        .get(&nbr_rtr_id)
        .map(|nb| nb.ip)
        .unwrap_or(0);
    let o = ip_inst(nbr_ip);
    let inst = [o[0], o[1], o[2], o[3], 0];
    vb.push(ip_vb(OID_OSPF_NBR_RTR_ID, &inst, nbr_rtr_id));
    vb.push(int_vb(OID_OSPF_PACKET_TYPE, &[0], i64::from(packet_type)));
    vb.extend(ospf_lsdb_varbinds(area, ls_type, lsid, adv_router));
    let mut ev = TrapEvent::new("ospfTxRetransmit", vb);
    ev.queued_at_cs = uptime_cs(rt);
    rt.snmp.traps.queue(ev);
}

/// Record a real self-originated LSA (topology change, not the
/// 30-minute refresh).
pub fn note_ospf_originate(rt: &mut Router, area: u32, ls_type: u8, lsid: u32, adv_router: u32) {
    let rid = crate::ospf::router_id(rt).unwrap_or(0);
    let mut vb = vec![scalar_vb(OID_OSPF_ROUTER_ID, Value::IpAddress(rid))];
    vb.extend(ospf_lsdb_varbinds(area, ls_type, lsid, adv_router));
    let mut ev = TrapEvent::new("ospfOriginateLsa", vb);
    ev.queued_at_cs = uptime_cs(rt);
    rt.snmp.traps.queue(ev);
}

/// Read this process's total CPU ticks (utime + stime) from
/// `/proc/self/stat`. Returns `None` when the file cannot be read or
/// parsed — the caller then sends no trap and invents no value.
/// USER_HZ is 100 on Linux, so ticks / seconds = CPU percent.
fn read_cpu_ticks() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/stat").ok()?;
    let after_comm = text.rfind(')')?;
    let rest: Vec<&str> = text[after_comm + 1..].split_whitespace().collect();
    // Fields after `comm` start at field 3 (state); utime is field
    // 14 and stime field 15, so indices 11 and 12 here.
    if rest.len() < 13 {
        return None;
    }
    let utime: u64 = rest[11].parse().ok()?;
    let stime: u64 = rest[12].parse().ok()?;
    Some(utime + stime)
}

/// Sample real CPU usage and fire the rising/falling threshold traps
/// (`process cpu threshold type total …`). Evaluates over the
/// configured interval using the cumulative tick delta; does nothing
/// when no threshold is configured or `/proc` is unavailable.
pub fn sample_cpu(rt: &mut Router, now: Instant) {
    let Some(cfg) = rt.snmp.traps.cpu else {
        return;
    };
    let Some(ticks) = read_cpu_ticks() else {
        return;
    };
    let uptime = uptime_cs(rt);
    let traps = &mut rt.snmp.traps;
    let interval = if traps.cpu_above {
        u64::from(cfg.falling_interval)
    } else {
        u64::from(cfg.rising_interval)
    };
    let (base_at, base_ticks) = match traps.cpu_last {
        Some(v) => v,
        None => {
            traps.cpu_last = Some((now, ticks));
            return;
        }
    };
    let elapsed = now.saturating_duration_since(base_at);
    if elapsed < Duration::from_secs(interval.max(1)) {
        return;
    }
    // Percent over the window: 100 ticks == 1 CPU-second.
    let delta = ticks.saturating_sub(base_ticks);
    let secs = elapsed.as_secs_f64().max(0.001);
    let pct = ((delta as f64 / secs).round() as u32).min(100);
    traps.cpu_last = Some((now, ticks));
    let total_interval = interval as u32;
    if !traps.cpu_above && pct >= u32::from(cfg.rising) {
        traps.cpu_above = true;
        let mut ev = TrapEvent::new(
            "cpmCPURisingThreshold",
            vec![
                int_vb(OID_CPM_CPU_RISING_THRESHOLD_VALUE, &[1], i64::from(cfg.rising)),
                int_vb(
                    OID_CPM_CPU_TOTAL_MON_INTERVAL_VALUE,
                    &[1],
                    i64::from(total_interval),
                ),
                int_vb(OID_CPM_CPU_INTERRUPT_MON_INTERVAL_VALUE, &[1], 0),
                int_vb(OID_CPM_PROC_EXT_UTIL_5SEC_REV, &[1], i64::from(pct)),
                int_vb(OID_CPM_PROCESS_TIME_CREATED, &[1], 0),
            ],
        );
        ev.queued_at_cs = uptime;
        traps.queue(ev);
    } else if traps.cpu_above && pct <= u32::from(cfg.falling) {
        traps.cpu_above = false;
        let mut ev = TrapEvent::new(
            "cpmCPUFallingThreshold",
            vec![
                int_vb(OID_CPM_CPU_FALLING_THRESHOLD_VALUE, &[1], i64::from(cfg.falling)),
                int_vb(
                    OID_CPM_CPU_TOTAL_MON_INTERVAL_VALUE,
                    &[1],
                    i64::from(total_interval),
                ),
                int_vb(OID_CPM_CPU_INTERRUPT_MON_INTERVAL_VALUE, &[1], 0),
            ],
        );
        ev.queued_at_cs = uptime;
        traps.queue(ev);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flavour::Flavour;
    use crate::model::Router;
    use std::net::SocketAddr;

    fn test_host() -> TrapHost {
        TrapHost {
            addr: SocketAddr::from(([127, 0, 0, 1], 162)),
            community: "public".to_string(),
            version: 2,
            kind: TrapKind::Trap,
            vrf: None,
            types: None,
        }
    }

    fn traps_with_host(flavour: Flavour) -> TrapState {
        let mut t = TrapState {
            flavour,
            ..Default::default()
        };
        t.hosts.push(test_host());
        t
    }

    #[test]
    fn trap_table_has_no_duplicate_ids_or_empty_oid_for_implemented() {
        let mut seen = BTreeSet::new();
        for d in TRAP_DEFS {
            assert!(seen.insert(d.id), "duplicate trap id {}", d.id);
            if d.status == TrapStatus::Implemented {
                assert!(!d.oid.is_empty(), "implemented trap {} has no OID", d.id);
                assert!(!d.class.is_empty());
            }
        }
    }

    #[test]
    fn trap_table_counts() {
        let implemented = TRAP_DEFS
            .iter()
            .filter(|d| d.status == TrapStatus::Implemented)
            .count();
        assert_eq!(implemented, 32, "implemented trap count");
    }

    #[test]
    fn vendor_defaults() {
        // EOS: entity/lldp/arista-config on by default; Cisco: off.
        let eos = traps_with_host(Flavour::Eos);
        assert!(eos.class_enabled("entity"));
        assert!(eos.class_enabled("lldp"));
        assert!(eos.class_enabled("arista-config"));
        assert!(eos.class_enabled("link"));
        assert!(!eos.class_enabled("ospf"));
        let ios = traps_with_host(Flavour::Iosxe);
        assert!(!ios.class_enabled("entity"));
        assert!(!ios.class_enabled("lldp"));
        assert!(ios.class_enabled("link"));
        assert!(!ios.class_enabled("snmp"));
    }

    #[test]
    fn explicit_disable_beats_vendor_default() {
        let mut eos = traps_with_host(Flavour::Eos);
        eos.disabled.insert("entity".to_string());
        assert!(!eos.class_enabled("entity"));
        eos.enabled.insert("entity".to_string());
        assert!(!eos.class_enabled("entity"));
    }

    #[test]
    fn queue_drops_without_host_or_when_class_disabled() {
        let mut t = TrapState {
            flavour: Flavour::Iosxe,
            ..Default::default()
        };
        t.queue(TrapEvent::new("linkDown", Vec::new()));
        assert!(t.pending.is_empty(), "no host: dropped");
        t.hosts.push(test_host());
        t.queue(TrapEvent::new("ospfNbrStateChange", Vec::new()));
        assert!(t.pending.is_empty(), "ospf class off: dropped");
        t.enabled.insert("ospf".to_string());
        t.queue(TrapEvent::new("ospfNbrStateChange", Vec::new()));
        assert_eq!(t.pending.len(), 1);
    }

    #[test]
    fn queue_caps_at_queue_length() {
        let mut t = traps_with_host(Flavour::Iosxe);
        t.enabled.insert("link".to_string());
        t.queue_length = 2;
        for _ in 0..3 {
            t.queue(TrapEvent::new("linkDown", Vec::new()));
        }
        assert_eq!(t.pending.len(), 2);
        assert_eq!(t.dropped_total, 1);
    }

    #[test]
    fn cold_start_fires_once() {
        let mut rt = Router::with_test_ports(Flavour::Iosxe, 1);
        rt.snmp.traps.hosts.push(test_host());
        queue_cold_start(&mut rt);
        queue_cold_start(&mut rt);
        assert_eq!(rt.snmp.traps.pending.len(), 1);
        assert_eq!(rt.snmp.traps.pending[0].def_id, "coldStart");
    }

    #[test]
    fn cpu_ticks_readable() {
        // /proc/self/stat exists in the sandbox; the sampler must
        // return a plausible tick count, never a fabricated value.
        let ticks = read_cpu_ticks();
        assert!(ticks.is_some(), "/proc/self/stat must be readable");
    }

    #[test]
    fn bgp_error_text() {
        assert_eq!(bgp_last_error_text(0, 0), "No error");
        assert_eq!(bgp_last_error_text(4, 0), "Hold Timer Expired");
        assert_eq!(
            bgp_last_error_text(6, 1),
            "Cease: Maximum Number of Prefixes Reached"
        );
    }

    #[test]
    fn ospf_state_mappings() {
        use crate::ospf::OspfNState::*;
        assert_eq!(ospf_nbr_state_value(Down), 1);
        assert_eq!(ospf_nbr_state_value(Init), 3);
        assert_eq!(ospf_nbr_state_value(TwoWay), 4);
        assert_eq!(ospf_nbr_state_value(ExStart), 5);
        assert_eq!(ospf_nbr_state_value(Exchange), 6);
        assert_eq!(ospf_nbr_state_value(Loading), 7);
        assert_eq!(ospf_nbr_state_value(Full), 8);
    }

    #[test]
    fn hsrp_state_mappings() {
        use crate::ha::HsrpState::*;
        assert_eq!(hsrp_state_value(Initial), 1);
        assert_eq!(hsrp_state_value(Learn), 2);
        assert_eq!(hsrp_state_value(Listen), 3);
        assert_eq!(hsrp_state_value(Speak), 4);
        assert_eq!(hsrp_state_value(Standby), 5);
        assert_eq!(hsrp_state_value(Active), 6);
    }
}
