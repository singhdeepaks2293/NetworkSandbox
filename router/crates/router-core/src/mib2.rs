//! SNMP MIB tables for protocols (OSPF/BGP/IS-IS/MSDP) — both
//! flavours.
//!
//! References:
//! - RFC 1850 (OSPF MIB: `ospfNbrTable` 1.3.6.1.2.1.14.10.1),
//!   RFC 4273 (BGP MIB: `bgpPeerTable` 1.3.6.1.2.1.15.3.1),
//!   RFC 4444 (IS-IS MIB: `isisSysTable` 1.3.6.1.2.1.138.1.1.1,
//!   `isisISAdjTable` 1.3.6.1.2.1.138.1.6.1), RFC 4624 (MSDP MIB:
//!   `msdpPeerTable` 1.3.6.1.2.1.188.1.2.1).
//! - Served by the SNMP agent (`snmp.rs` v2c / [`snmpv3`](crate::snmpv3))
//!   at integration: the coordinator passes a
//!   [`ProtocolSnapshot`] built from the protocols' REAL state and
//!   this module renders the read-only rows.
//!
//! REAL only: every row comes from the snapshot passed in. A
//! protocol with no neighbours/peers produces an empty table —
//! never an invented row. This module holds no protocol state of
//! its own.

use std::time::Instant;

use crate::phase2_common::UdpOut;

/// A MIB object identifier (arcs).
pub type Oid = Vec<u32>;

/// A MIB value (the subset of SNMP types these tables use).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// INTEGER.
    Integer(i64),
    /// OCTET STRING.
    OctetString(Vec<u8>),
    /// IpAddress.
    IpAddress(u32),
    /// Counter32.
    Counter32(u32),
    /// Gauge32.
    Gauge32(u32),
    /// TimeTicks.
    TimeTicks(u32),
}

/// One OSPF neighbour row (RFC 1850 `ospfNbrEntry`), supplied by
/// the coordinator from the OSPF neighbour table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OspfNbrRow {
    /// Neighbour IP address (table index).
    pub nbr_ip: u32,
    /// Neighbour router ID.
    pub router_id: u32,
    /// Neighbour options (bitmask: E-bit 0x02, …).
    pub options: i64,
    /// Neighbour priority.
    pub priority: i64,
    /// Neighbour state: 1 down, 2 attempt, 3 init, 4 twoWay,
    /// 5 exchangeStart, 6 exchange, 7 loading, 8 full (RFC 1850).
    pub state: i64,
    /// Neighbour events (state changes, real counter).
    pub events: u32,
    /// LS retransmission queue length.
    pub ls_retrans_qlen: u32,
    /// Hello suppressed (0/1).
    pub hello_suppressed: i64,
}

/// One BGP peer row (RFC 4273 `bgpPeerEntry`), supplied by the
/// coordinator from the BGP neighbour table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BgpPeerRow {
    /// Peer IP address (table index).
    pub peer_ip: u32,
    /// BGP identifier of the peer.
    pub identifier: u32,
    /// Peer state: 1 idle, 2 connect, 3 active, 4 opensent,
    /// 5 openconfirm, 6 established (RFC 4273).
    pub state: i64,
    /// Admin status: 1 stop, 2 start.
    pub admin_status: i64,
    /// Negotiated BGP version.
    pub version: i64,
    /// Local IP address of the session.
    pub local_addr: u32,
    /// Local TCP port.
    pub local_port: i64,
    /// Remote TCP port.
    pub remote_port: i64,
    /// Remote AS.
    pub remote_as: i64,
    /// UPDATE messages received.
    pub in_updates: u32,
    /// UPDATE messages sent.
    pub out_updates: u32,
    /// Total messages received.
    pub in_total: u32,
    /// Total messages sent.
    pub out_total: u32,
    /// FSM established transitions (real counter).
    pub fsm_transitions: u32,
    /// Seconds since the session became established.
    pub fsm_established_time: u32,
    /// Hold time in use.
    pub hold_time: i64,
    /// Keepalive in use.
    pub keepalive: i64,
    /// Configured hold time.
    pub hold_time_configured: i64,
    /// Configured keepalive.
    pub keepalive_configured: i64,
    /// Connect retry interval in seconds (supplied by the
    /// coordinator from the BGP neighbour state).
    pub connect_retry_interval: i64,
    /// Minimum AS origination interval in seconds.
    pub min_as_origination_interval: i64,
    /// Minimum route advertisement interval in seconds.
    pub min_route_adv_interval: i64,
    /// Time since the last UPDATE was received (seconds).
    pub in_update_elapsed_time: u32,
}

/// IS-IS system row (RFC 4444 `isisSysEntry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsisSysRow {
    /// IS-IS version (1).
    pub version: i64,
    /// Level type: 1 = L1, 2 = L2, 3 = L1+L2.
    pub level_type: i64,
    /// System ID (6 octets).
    pub system_id: Vec<u8>,
    /// Maximum path splits.
    pub max_path_splits: i64,
    /// Maximum LSP generation interval (seconds).
    pub max_lsp_gen_interval: i64,
}

/// One IS-IS adjacency row (RFC 4444 `isisISAdjEntry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IsisAdjRow {
    /// Adjacency index (table index).
    pub index: u32,
    /// Adjacency state: 1 down, 2 initializing, 3 up, 4 failed.
    pub state: i64,
    /// Neighbour SNPA address (MAC octets).
    pub neigh_snpa: Vec<u8>,
    /// Neighbour system type: 1 = L1, 2 = L2, 3 = L1+L2, 4 unknown.
    pub neigh_sys_type: i64,
    /// Neighbour system ID (6 octets).
    pub neigh_sys_id: Vec<u8>,
    /// Neighbour priority.
    pub neigh_priority: i64,
    /// sysUpTime when the adjacency last came up.
    pub last_up_time: u32,
}

/// One MSDP peer row (RFC 4624 `msdpPeerEntry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MsdpPeerRow {
    /// Peer IP address (table index).
    pub peer_ip: u32,
    /// Peer state: 1 inactive, 2 listen, 3 connecting,
    /// 4 established, 5 disabled.
    pub state: i64,
    /// FSM established transitions (real counter).
    pub fsm_transitions: u32,
    /// Seconds since the session became established.
    pub fsm_established_time: u32,
    /// Source-Active messages received.
    pub in_sas: u32,
    /// Source-Active messages sent.
    pub out_sas: u32,
    /// SA cache entries learned from this peer.
    pub sa_cache: u32,
}

/// A snapshot of real protocol state, supplied by the coordinator.
/// Every field is plain data; empty vectors mean empty tables.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtocolSnapshot {
    /// OSPF neighbours (from `ospf.rs` neighbour table).
    pub ospf_neighbours: Vec<OspfNbrRow>,
    /// BGP peers (from `bgp.rs` neighbour table).
    pub bgp_peers: Vec<BgpPeerRow>,
    /// IS-IS system row (one per IS-IS instance, if any).
    pub isis_sys: Option<IsisSysRow>,
    /// IS-IS adjacencies.
    pub isis_adjacencies: Vec<IsisAdjRow>,
    /// MSDP peers (from `msdp.rs` peer table).
    pub msdp_peers: Vec<MsdpPeerRow>,
}

/// Table names served by [`table_rows`].
pub const TABLE_OSPF_NBR: &str = "ospfNbrTable";
/// BGP peer table name.
pub const TABLE_BGP_PEER: &str = "bgpPeerTable";
/// IS-IS system table name.
pub const TABLE_ISIS_SYS: &str = "isisSysTable";
/// IS-IS adjacency table name.
pub const TABLE_ISIS_ADJ: &str = "isisISAdjTable";
/// MSDP peer table name.
pub const TABLE_MSDP_PEER: &str = "msdpPeerTable";

/// All tables this module serves.
pub fn tables() -> &'static [&'static str] {
    &[
        TABLE_OSPF_NBR,
        TABLE_BGP_PEER,
        TABLE_ISIS_SYS,
        TABLE_ISIS_ADJ,
        TABLE_MSDP_PEER,
    ]
}

/// Render one table from `snapshot` as (OID, value) rows in
/// lexicographic OID order. Unknown table names return an empty
/// vector. A protocol with no state returns an empty vector —
/// never invented rows.
pub fn table_rows(table: &str, snapshot: &ProtocolSnapshot) -> Vec<(Oid, Value)> {
    match table {
        TABLE_OSPF_NBR => ospf_nbr_rows(&snapshot.ospf_neighbours),
        TABLE_BGP_PEER => bgp_peer_rows(&snapshot.bgp_peers),
        TABLE_ISIS_SYS => isis_sys_rows(snapshot.isis_sys.as_ref()),
        TABLE_ISIS_ADJ => isis_adj_rows(&snapshot.isis_adjacencies),
        TABLE_MSDP_PEER => msdp_peer_rows(&snapshot.msdp_peers),
        _ => Vec::new(),
    }
}

/// OSPF `ospfNbrTable` (1.3.6.1.2.1.14.10.1.<col>.<nbrIp>).
fn ospf_nbr_rows(neighbours: &[OspfNbrRow]) -> Vec<(Oid, Value)> {
    let base = [1, 3, 6, 1, 2, 1, 14, 10, 1];
    let mut rows = Vec::new();
    let mut sorted = neighbours.to_vec();
    sorted.sort_by_key(|n| n.nbr_ip);
    for n in &sorted {
        let idx = n.nbr_ip;
        let put = |rows: &mut Vec<(Oid, Value)>, col: u32, v: Value| {
            rows.push(([base.as_slice(), &[col, idx]].concat(), v));
        };
        put(&mut rows, 1, Value::IpAddress(n.nbr_ip));
        put(&mut rows, 2, Value::Integer(0)); // ospfNbrAddressLessIndex
        put(&mut rows, 3, Value::IpAddress(n.router_id));
        put(&mut rows, 4, Value::Integer(n.options));
        put(&mut rows, 5, Value::Integer(n.priority));
        put(&mut rows, 6, Value::Integer(n.state));
        put(&mut rows, 7, Value::Counter32(n.events));
        put(&mut rows, 8, Value::Gauge32(n.ls_retrans_qlen));
        put(&mut rows, 9, Value::Integer(n.hello_suppressed));
    }
    rows
}

/// BGP `bgpPeerTable` (1.3.6.1.2.1.15.3.1.<col>.<peerIp>).
fn bgp_peer_rows(peers: &[BgpPeerRow]) -> Vec<(Oid, Value)> {
    let base = [1, 3, 6, 1, 2, 1, 15, 3, 1];
    let mut rows = Vec::new();
    let mut sorted = peers.to_vec();
    sorted.sort_by_key(|p| p.peer_ip);
    for p in &sorted {
        let idx = p.peer_ip;
        let put = |rows: &mut Vec<(Oid, Value)>, col: u32, v: Value| {
            rows.push(([base.as_slice(), &[col, idx]].concat(), v));
        };
        put(&mut rows, 1, Value::IpAddress(p.identifier));
        put(&mut rows, 2, Value::Integer(p.state));
        put(&mut rows, 3, Value::Integer(p.admin_status));
        put(&mut rows, 4, Value::Integer(p.version));
        put(&mut rows, 5, Value::IpAddress(p.local_addr));
        put(&mut rows, 6, Value::Integer(p.local_port));
        put(&mut rows, 7, Value::IpAddress(p.peer_ip));
        put(&mut rows, 8, Value::Integer(p.remote_port));
        put(&mut rows, 9, Value::Integer(p.remote_as));
        put(&mut rows, 10, Value::Counter32(p.in_updates));
        put(&mut rows, 11, Value::Counter32(p.out_updates));
        put(&mut rows, 12, Value::Counter32(p.in_total));
        put(&mut rows, 13, Value::Counter32(p.out_total));
        put(&mut rows, 14, Value::OctetString(Vec::new())); // bgpPeerLastError (none)
        put(&mut rows, 15, Value::Counter32(p.fsm_transitions));
        put(&mut rows, 16, Value::Gauge32(p.fsm_established_time));
        put(&mut rows, 17, Value::Integer(p.connect_retry_interval));
        put(&mut rows, 18, Value::Integer(p.hold_time));
        put(&mut rows, 19, Value::Integer(p.keepalive));
        put(&mut rows, 20, Value::Integer(p.hold_time_configured));
        put(&mut rows, 21, Value::Integer(p.keepalive_configured));
        put(&mut rows, 22, Value::Integer(p.min_as_origination_interval));
        put(&mut rows, 23, Value::Integer(p.min_route_adv_interval));
        put(&mut rows, 24, Value::Gauge32(p.in_update_elapsed_time));
    }
    rows
}

/// IS-IS `isisSysTable` (1.3.6.1.2.1.138.1.1.1.<col>.0).
fn isis_sys_rows(sys: Option<&IsisSysRow>) -> Vec<(Oid, Value)> {
    let base = [1, 3, 6, 1, 2, 1, 138, 1, 1, 1];
    match sys {
        None => Vec::new(),
        Some(s) => vec![
            ([base.as_slice(), &[1, 0]].concat(), Value::Integer(s.version)),
            ([base.as_slice(), &[2, 0]].concat(), Value::Integer(s.level_type)),
            (
                [base.as_slice(), &[3, 0]].concat(),
                Value::OctetString(s.system_id.clone()),
            ),
            ([base.as_slice(), &[4, 0]].concat(), Value::Integer(s.max_path_splits)),
            (
                [base.as_slice(), &[5, 0]].concat(),
                Value::Integer(s.max_lsp_gen_interval),
            ),
        ],
    }
}

/// IS-IS `isisISAdjTable` (1.3.6.1.2.1.138.1.6.1.<col>.<index>).
fn isis_adj_rows(adjs: &[IsisAdjRow]) -> Vec<(Oid, Value)> {
    let base = [1, 3, 6, 1, 2, 1, 138, 1, 6, 1];
    let mut rows = Vec::new();
    let mut sorted = adjs.to_vec();
    sorted.sort_by_key(|a| a.index);
    for a in &sorted {
        let idx = a.index;
        let put = |rows: &mut Vec<(Oid, Value)>, col: u32, v: Value| {
            rows.push(([base.as_slice(), &[col, idx]].concat(), v));
        };
        put(&mut rows, 1, Value::Integer(a.state));
        put(&mut rows, 2, Value::OctetString(a.neigh_snpa.clone()));
        put(&mut rows, 3, Value::Integer(a.neigh_sys_type));
        put(&mut rows, 4, Value::OctetString(a.neigh_sys_id.clone()));
        put(&mut rows, 5, Value::Integer(a.neigh_priority));
        put(&mut rows, 6, Value::TimeTicks(a.last_up_time));
    }
    rows
}

/// MSDP `msdpPeerTable` (1.3.6.1.2.1.188.1.2.1.<col>.<peerIp>).
fn msdp_peer_rows(peers: &[MsdpPeerRow]) -> Vec<(Oid, Value)> {
    let base = [1, 3, 6, 1, 2, 1, 188, 1, 2, 1];
    let mut rows = Vec::new();
    let mut sorted = peers.to_vec();
    sorted.sort_by_key(|p| p.peer_ip);
    for p in &sorted {
        let idx = p.peer_ip;
        let put = |rows: &mut Vec<(Oid, Value)>, col: u32, v: Value| {
            rows.push(([base.as_slice(), &[col, idx]].concat(), v));
        };
        put(&mut rows, 1, Value::Integer(p.state));
        put(&mut rows, 2, Value::Counter32(p.fsm_transitions));
        put(&mut rows, 3, Value::Gauge32(p.fsm_established_time));
        put(&mut rows, 4, Value::Counter32(p.in_sas));
        put(&mut rows, 5, Value::Counter32(p.out_sas));
        put(&mut rows, 6, Value::Counter32(p.sa_cache));
    }
    rows
}

/// MIB-table state for the module contract: a thin wrapper over
/// [`table_rows`] holding the last snapshot the coordinator
/// supplied (for `show` rendering). The tables themselves are
/// pure functions of the snapshot.
#[derive(Debug, Default)]
pub struct Mib2State {
    /// Last snapshot supplied by the coordinator.
    pub snapshot: ProtocolSnapshot,
}

impl Mib2State {
    /// Create empty MIB-table state (all tables empty).
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the snapshot (the coordinator calls this with
    /// fresh protocol state before serving a query).
    pub fn set_snapshot(&mut self, snapshot: ProtocolSnapshot) {
        self.snapshot = snapshot;
    }

    /// Rows for `table` from the current snapshot.
    pub fn rows(&self, table: &str) -> Vec<(Oid, Value)> {
        table_rows(table, &self.snapshot)
    }

    /// No timers: returns no datagrams.
    pub fn tick(&mut self, _now: Instant) -> Vec<UdpOut> {
        Vec::new()
    }

    /// `show snmp mib` lines: row counts per table, from the
    /// current snapshot only.
    pub fn show_lines(&self) -> Vec<String> {
        tables()
            .iter()
            .map(|t| format!("{}: {} rows", t, self.rows(t).len()))
            .collect()
    }

    /// No configuration of its own (tables are read-only views
    /// over protocol state).
    pub fn save_lines(&self) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot() -> ProtocolSnapshot {
        ProtocolSnapshot {
            ospf_neighbours: vec![
                OspfNbrRow {
                    nbr_ip: 0x0a00_0002,
                    router_id: 0x0a00_0002,
                    options: 0x02,
                    priority: 1,
                    state: 8, // full
                    events: 4,
                    ls_retrans_qlen: 0,
                    hello_suppressed: 0,
                },
                OspfNbrRow {
                    nbr_ip: 0x0a00_0003,
                    router_id: 0x0a00_0003,
                    options: 0x02,
                    priority: 0,
                    state: 4, // twoWay
                    events: 2,
                    ls_retrans_qlen: 1,
                    hello_suppressed: 0,
                },
            ],
            bgp_peers: vec![BgpPeerRow {
                peer_ip: 0x0a00_0101,
                identifier: 0x0a00_0101,
                state: 6, // established
                admin_status: 2,
                version: 4,
                local_addr: 0x0a00_0102,
                local_port: 179,
                remote_port: 54321,
                remote_as: 65001,
                in_updates: 12,
                out_updates: 10,
                in_total: 100,
                out_total: 98,
                fsm_transitions: 1,
                fsm_established_time: 3600,
                hold_time: 180,
                keepalive: 60,
                hold_time_configured: 180,
                keepalive_configured: 60,
                connect_retry_interval: 120,
                min_as_origination_interval: 5,
                min_route_adv_interval: 30,
                in_update_elapsed_time: 0,
            }],
            isis_sys: Some(IsisSysRow {
                version: 1,
                level_type: 3,
                system_id: vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                max_path_splits: 1,
                max_lsp_gen_interval: 5,
            }),
            isis_adjacencies: vec![IsisAdjRow {
                index: 1,
                state: 3, // up
                neigh_snpa: vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x66],
                neigh_sys_type: 3,
                neigh_sys_id: vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x66],
                neigh_priority: 64,
                last_up_time: 5000,
            }],
            msdp_peers: vec![MsdpPeerRow {
                peer_ip: 0x0a00_0201,
                state: 4, // established
                fsm_transitions: 2,
                fsm_established_time: 7200,
                in_sas: 50,
                out_sas: 48,
                sa_cache: 7,
            }],
        }
    }

    fn find<'a>(rows: &'a [(Oid, Value)], oid: &[u32]) -> Option<&'a Value> {
        rows.iter().find(|(o, _)| o == oid).map(|(_, v)| v)
    }

    #[test]
    fn ospf_nbr_table_from_snapshot() {
        let snap = snapshot();
        let rows = table_rows(TABLE_OSPF_NBR, &snap);
        // 2 neighbours x 9 columns.
        assert_eq!(rows.len(), 18);
        // ospfNbrState (col 6) of 10.0.0.2 = 8 (full).
        assert_eq!(
            find(&rows, &[1, 3, 6, 1, 2, 1, 14, 10, 1, 6, 0x0a00_0002]),
            Some(&Value::Integer(8))
        );
        // ospfNbrRtrId (col 3) of 10.0.0.3.
        assert_eq!(
            find(&rows, &[1, 3, 6, 1, 2, 1, 14, 10, 1, 3, 0x0a00_0003]),
            Some(&Value::IpAddress(0x0a00_0003))
        );
        // ospfNbrEvents (col 7) of 10.0.0.2 = 4.
        assert_eq!(
            find(&rows, &[1, 3, 6, 1, 2, 1, 14, 10, 1, 7, 0x0a00_0002]),
            Some(&Value::Counter32(4))
        );
        // Empty snapshot: empty table, no invented rows.
        assert!(table_rows(TABLE_OSPF_NBR, &ProtocolSnapshot::default()).is_empty());
    }

    #[test]
    fn bgp_peer_table_from_snapshot() {
        let snap = snapshot();
        let rows = table_rows(TABLE_BGP_PEER, &snap);
        assert_eq!(rows.len(), 24);
        // bgpPeerState (col 2) = 6 (established).
        assert_eq!(
            find(&rows, &[1, 3, 6, 1, 2, 1, 15, 3, 1, 2, 0x0a00_0101]),
            Some(&Value::Integer(6))
        );
        // bgpPeerRemoteAs (col 9) = 65001.
        assert_eq!(
            find(&rows, &[1, 3, 6, 1, 2, 1, 15, 3, 1, 9, 0x0a00_0101]),
            Some(&Value::Integer(65001))
        );
        // bgpPeerInUpdates (col 10) = 12.
        assert_eq!(
            find(&rows, &[1, 3, 6, 1, 2, 1, 15, 3, 1, 10, 0x0a00_0101]),
            Some(&Value::Counter32(12))
        );
        assert!(table_rows(TABLE_BGP_PEER, &ProtocolSnapshot::default()).is_empty());
    }

    #[test]
    fn isis_tables_from_snapshot() {
        let snap = snapshot();
        let sys = table_rows(TABLE_ISIS_SYS, &snap);
        assert_eq!(sys.len(), 5);
        assert_eq!(
            find(&sys, &[1, 3, 6, 1, 2, 1, 138, 1, 1, 1, 2, 0]),
            Some(&Value::Integer(3)) // levelType L1+L2
        );
        assert_eq!(
            find(&sys, &[1, 3, 6, 1, 2, 1, 138, 1, 1, 1, 3, 0]),
            Some(&Value::OctetString(vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55]))
        );
        let adj = table_rows(TABLE_ISIS_ADJ, &snap);
        assert_eq!(adj.len(), 6);
        assert_eq!(
            find(&adj, &[1, 3, 6, 1, 2, 1, 138, 1, 6, 1, 1, 1]),
            Some(&Value::Integer(3)) // state up
        );
        // No IS-IS system: empty sys table.
        let empty = ProtocolSnapshot {
            isis_adjacencies: snap.isis_adjacencies.clone(),
            ..Default::default()
        };
        assert!(table_rows(TABLE_ISIS_SYS, &empty).is_empty());
        assert_eq!(table_rows(TABLE_ISIS_ADJ, &empty).len(), 6);
    }

    #[test]
    fn msdp_peer_table_from_snapshot() {
        let snap = snapshot();
        let rows = table_rows(TABLE_MSDP_PEER, &snap);
        assert_eq!(rows.len(), 6);
        assert_eq!(
            find(&rows, &[1, 3, 6, 1, 2, 1, 188, 1, 2, 1, 1, 0x0a00_0201]),
            Some(&Value::Integer(4)) // established
        );
        assert_eq!(
            find(&rows, &[1, 3, 6, 1, 2, 1, 188, 1, 2, 1, 6, 0x0a00_0201]),
            Some(&Value::Counter32(7)) // SA cache
        );
        assert!(table_rows(TABLE_MSDP_PEER, &ProtocolSnapshot::default()).is_empty());
        assert!(table_rows("noSuchTable", &snap).is_empty());
    }

    #[test]
    fn mib2_state_show_lines() {
        let mut st = Mib2State::new();
        st.set_snapshot(snapshot());
        let lines = st.show_lines();
        assert_eq!(lines.len(), 5);
        assert!(lines.iter().any(|l| l == "ospfNbrTable: 18 rows"));
        assert!(lines.iter().any(|l| l == "bgpPeerTable: 24 rows"));
        assert!(lines.iter().any(|l| l == "isisSysTable: 5 rows"));
        assert!(st.tick(Instant::now()).is_empty());
        assert!(st.save_lines().is_empty());
    }
}
