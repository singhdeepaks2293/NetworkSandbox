//! Router configuration model (DESIGN.md §4): Router, Interface,
//! Route, RIB, ARP/ND tables, LLDP/CDP neighbour state.
//!
//! The model is deliberately plain data; the packet path lives in
//! `dataplane.rs` / `forward.rs` and the protocol engines in their own
//! modules. Every `show` output is computed from this state only.
//!
//! This file supersedes the protocol worker's minimal scaffold: every
//! scaffold API is preserved (`Router::new`, `add_port` returning the
//! index, `test_with_bgp_port` by value, `Rib::rebuild_connected`,
//! `ArpTable::{learn, lookup, expire}`, `Interface::new`,
//! `add_loopback`, `log_line(String)`) and extended with the fields
//! the dataplane needs (`dirty`, `started`, LLDP/CDP neighbour maps,
//! `v6rib`, `own_ipv4s`, `with_test_ports`).
//!
//! Contract addition (reported to the parent): DESIGN.md §4 defines
//! only a v4 `Rib`, but §6 step 7 requires forwarding "via IPv6 FIB".
//! This file therefore adds [`Route6`] / [`V6Rib`] alongside the v4
//! [`Rib`], with the same longest-prefix / lowest-AD / lowest-metric
//! rules. No v4 signature was changed.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::acl::AclState;
use crate::bgp::BgpState;
use crate::dhcp::DhcpState;
use crate::features::Features;
use crate::flavour::Flavour;
use crate::ha::HaState;
use crate::nat::NatState;
use crate::ospf::{OspfIfCfg, OspfState};
use crate::packet::{format_mac, len_to_mask};
use crate::qos::QosState;
use crate::snmp::SnmpState;
use crate::syslog::SyslogState;

/// ARP timeout (Cisco default 4 h, DESIGN.md §7).
pub const ARP_TIMEOUT: Duration = Duration::from_secs(4 * 3600);
/// ARP timeout in seconds (same value, convenient for tests).
pub const ARP_TIMEOUT_SECS: u64 = 4 * 3600;
/// ND neighbour timeout, seconds (same ageing as ARP in v1).
pub const ND_TIMEOUT_SECS: u64 = 4 * 3600;
/// Default interface MTU (DESIGN.md §4; EOS 9214/1500 per matrix —
/// 1500 is used).
pub const DEFAULT_MTU: u16 = 1500;
/// Default interface bandwidth, kbps (GigE).
pub const DEFAULT_BANDWIDTH_KBPS: u32 = 1_000_000;
/// Default interface delay, microseconds (Cisco GigE default 10 us).
pub const DEFAULT_DELAY_US: u32 = 10;
/// Maximum syslog lines kept in the in-memory log buffer.
pub const MAX_LOG_LINES: usize = 1000;

// ---------------------------------------------------------------------------
// Counters
// ---------------------------------------------------------------------------

/// Per-interface counters (real packets only).
#[derive(Clone, Debug, Default)]
pub struct IfCounters {
    /// Received packets.
    pub rx_packets: u64,
    /// Received bytes.
    pub rx_bytes: u64,
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Receive errors.
    pub rx_errors: u64,
    /// Packets dropped on this interface.
    pub drops: u64,
}

/// Global forwarding counters (real packets only).
#[derive(Clone, Debug, Default)]
pub struct GlobalCounters {
    /// Packets forwarded.
    pub forwarded: u64,
    /// Packets dropped (all reasons).
    pub dropped: u64,
    /// Packets received (all interfaces).
    pub rx_packets: u64,
    /// Packets transmitted (all interfaces).
    pub tx_packets: u64,
    /// Receive errors.
    pub rx_errors: u64,
    /// Drops by ACL deny.
    pub acl_drops: u64,
    /// Drops: no route.
    pub no_route_drops: u64,
    /// Drops: TTL expired.
    pub ttl_drops: u64,
}

// ---------------------------------------------------------------------------
// Interfaces
// ---------------------------------------------------------------------------

/// A subinterface (VLAN-tagged logical interface).
#[derive(Clone, Debug, Default)]
pub struct SubInterface {
    /// VLAN id.
    pub vlan: u16,
    /// IPv4 address + prefix length.
    pub ipv4: Option<(u32, u8)>,
    /// IPv6 addresses.
    pub ipv6: Vec<(u128, u8)>,
    /// VRF name.
    pub vrf: String,
    /// Administratively up.
    pub admin_up: bool,
    /// Send Router Advertisements (default false — RA is sent only
    /// when `ipv6 nd ra` is configured; DESIGN.md §7).
    pub ra_send: bool,
    /// Description.
    ///
    /// CLI-contract addition (cli.rs): `description` under a
    /// subinterface.
    pub description: Option<String>,
    /// `encapsulation dot1q` configured (the CLI refuses `ip address`
    /// on a subinterface before this).
    ///
    /// CLI-contract addition (cli.rs).
    pub encapsulation: bool,
    /// `encapsulation dot1q <vlan> native`.
    ///
    /// CLI-contract addition (cli.rs).
    pub native: bool,
}

impl SubInterface {
    /// A new subinterface on `vlan`, admin down by default.
    pub fn new(vlan: u16) -> Self {
        SubInterface {
            vlan,
            ipv4: None,
            ipv6: Vec::new(),
            vrf: "default".to_string(),
            admin_up: false,
            ra_send: false,
            description: None,
            encapsulation: false,
            native: false,
        }
    }
}

/// A physical data interface (DESIGN.md §4).
#[derive(Clone, Debug)]
pub struct Interface {
    /// 1-based port number.
    pub index: usize,
    /// CLI name (`Ethernet1` / `GigabitEthernet0/0`).
    pub name: String,
    /// Linux interface name (`eth1`).
    pub ifname: String,
    /// Interface MAC.
    pub mac: [u8; 6],
    /// Administratively up (EOS default up; IOS-XE default down).
    pub admin_up: bool,
    /// Link up (from operstate; tests set it directly).
    pub link_up: bool,
    /// MTU (1500 default).
    pub mtu: u16,
    /// Bandwidth in kbit/s (1_000_000 = GigE).
    pub bandwidth_kbps: u32,
    /// Delay in microseconds (10).
    pub delay_us: u32,
    /// Description.
    pub description: Option<String>,
    /// IPv4 address + prefix length.
    pub ipv4: Option<(u32, u8)>,
    /// IPv6 addresses.
    pub ipv6: Vec<(u128, u8)>,
    /// VRF name.
    pub vrf: String,
    /// Subinterfaces.
    pub subinterfaces: Vec<SubInterface>,
    /// NAT inside.
    pub nat_inside: bool,
    /// NAT outside.
    pub nat_outside: bool,
    /// Inbound ACL name.
    pub acl_in: Option<String>,
    /// Outbound ACL name.
    pub acl_out: Option<String>,
    /// Inbound IPv6 ACL name (`ipv6 traffic-filter <acl> in`).
    pub ipv6_acl_in: Option<String>,
    /// Outbound IPv6 ACL name (`ipv6 traffic-filter <acl> out`).
    pub ipv6_acl_out: Option<String>,
    /// Inbound MAC ACL name (`mac access-group <acl> in`).
    pub mac_acl_in: Option<String>,
    /// Outbound MAC ACL name (`mac access-group <acl> out`).
    pub mac_acl_out: Option<String>,
    /// OSPF configuration.
    pub ospf: OspfIfCfg,
    /// HSRP/VRRP group numbers on this interface.
    pub hsrp_vrrp: Vec<u8>,
    /// DHCP relay servers.
    pub dhcp_relay_servers: Vec<u32>,
    /// LLDP transmit enabled.
    pub lldp_tx: bool,
    /// LLDP receive enabled.
    pub lldp_rx: bool,
    /// CDP enabled (IOS-XE only).
    pub cdp_enabled: bool,
    /// EOS L2/L3 mode: `true` = switchport (default on EOS);
    /// `false` = routed (`no switchport`). IOS-XE ports are always
    /// routed (`false`).
    ///
    /// CLI-contract addition (cli.rs): EOS `switchport` /
    /// `no switchport`.
    pub switchport: bool,
    /// Access VLAN for L2 bridging (`switchport access vlan <n>`),
    /// `None` for a routed port or a switchport with no access VLAN.
    pub access_vlan: Option<u16>,
    /// `snmp trap link-status` (IOS-XE) / `snmp trap link-change`
    /// (EOS) configured.
    ///
    /// CLI-contract addition (cli.rs).
    pub snmp_trap_link_change: bool,
    /// Interface counters.
    pub counters: IfCounters,
    /// Last state change.
    pub last_change: Instant,
}

impl Interface {
    /// A new interface with DESIGN §4 defaults.
    pub fn new(index: usize, name: String, ifname: String, mac: [u8; 6], admin_up: bool) -> Self {
        Interface {
            index,
            name,
            ifname,
            mac,
            admin_up,
            link_up: false,
            mtu: DEFAULT_MTU,
            bandwidth_kbps: DEFAULT_BANDWIDTH_KBPS,
            delay_us: DEFAULT_DELAY_US,
            description: None,
            ipv4: None,
            ipv6: Vec::new(),
            vrf: "default".to_string(),
            subinterfaces: Vec::new(),
            nat_inside: false,
            nat_outside: false,
            acl_in: None,
            acl_out: None,
            ipv6_acl_in: None,
            ipv6_acl_out: None,
            mac_acl_in: None,
            mac_acl_out: None,
            ospf: OspfIfCfg::default(),
            hsrp_vrrp: Vec::new(),
            dhcp_relay_servers: Vec::new(),
            lldp_tx: false,
            lldp_rx: false,
            cdp_enabled: false,
            switchport: true,
            access_vlan: None,
            // Vendor default: linkUp/linkDown traps are ON by
            // default on both flavours (traps.rs `vendor_default_on`).
            snmp_trap_link_change: true,
            counters: IfCounters::default(),
            last_change: Instant::now(),
        }
    }

    /// Administratively up and link up.
    pub fn oper_up(&self) -> bool {
        self.admin_up && self.link_up
    }

    /// Find a subinterface by VLAN.
    pub fn subif(&self, vlan: u16) -> Option<&SubInterface> {
        self.subinterfaces.iter().find(|s| s.vlan == vlan)
    }

    /// Find a subinterface by VLAN (mutable).
    pub fn subif_mut(&mut self, vlan: u16) -> Option<&mut SubInterface> {
        self.subinterfaces.iter_mut().find(|s| s.vlan == vlan)
    }

    /// Directed-broadcast address of the interface's IPv4 subnet, if
    /// the interface has an IPv4 address.
    pub fn broadcast(&self) -> Option<u32> {
        self.ipv4.map(|(ip, len)| ip | !len_to_mask(len))
    }
}

/// A loopback interface (virtual, always up).
#[derive(Clone, Debug)]
pub struct Loopback {
    /// Loopback index (`Loopback0` = 0).
    pub index: usize,
    /// IPv4 address + prefix length.
    pub ipv4: Option<(u32, u8)>,
    /// IPv6 addresses.
    pub ipv6: Vec<(u128, u8)>,
    /// Administratively up.
    pub admin_up: bool,
    /// Last time the admin/oper state changed (for `show interfaces`
    /// `Up N minutes`).
    pub last_change: Instant,
    /// Description.
    ///
    /// CLI-contract addition (cli.rs): `description` under a
    /// loopback interface.
    pub description: Option<String>,
}

/// A VRF instance (`"default"` always exists).
#[derive(Clone, Debug)]
pub struct Vrf {
    /// VRF name.
    pub name: String,
    /// Route distinguisher.
    pub rd: Option<String>,
}

impl Default for Vrf {
    fn default() -> Self {
        Vrf {
            name: "default".to_string(),
            rd: None,
        }
    }
}

// ---------------------------------------------------------------------------
// RIB (IPv4)
// ---------------------------------------------------------------------------

/// One routing-table entry (DESIGN.md §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// Network address (host order, already masked).
    pub prefix: u32,
    /// Prefix length.
    pub len: u8,
    /// VRF name.
    pub vrf: String,
    /// Next hop; `None` = directly connected.
    pub next_hop: Option<u32>,
    /// Outgoing interface index (1-based port number).
    pub out_if: Option<usize>,
    /// Administrative distance.
    pub admin_distance: u8,
    /// Metric (OSPF cost / BGP MED / 0 for connected/static).
    pub metric: u32,
    /// Protocol code: `"C"` | `"S"` | `"O"` | `"B"`.
    pub protocol: &'static str,
    /// Optional route tag.
    pub tag: Option<u32>,
    /// VLAN id for subinterface routes.
    pub vlan: Option<u16>,
}

/// The routing information base (one table per VRF, stored flat).
#[derive(Clone, Debug, Default)]
pub struct Rib {
    routes: Vec<Route>,
}

impl Rib {
    /// Longest-prefix match, then lowest AD, then lowest metric.
    pub fn lookup(&self, ip: u32, vrf: &str) -> Option<Route> {
        self.lookup_all(ip, vrf).into_iter().next()
    }

    /// All equal-cost best routes for `ip` in `vrf` (the ECMP set):
    /// longest prefix, lowest AD, lowest metric. Sorted by egress
    /// interface for deterministic hashing.
    pub fn lookup_all(&self, ip: u32, vrf: &str) -> Vec<Route> {
        let mut best_len: i32 = -1;
        let mut best_ad: u8 = u8::MAX;
        let mut best_metric: u32 = u32::MAX;
        let mut out: Vec<Route> = Vec::new();
        for r in &self.routes {
            if r.vrf != vrf {
                continue;
            }
            let mask = len_to_mask(r.len);
            if ip & mask != r.prefix & mask {
                continue;
            }
            let key = (r.len as i32, r.admin_distance, r.metric);
            if key.0 > best_len
                || (key.0 == best_len && key.1 < best_ad)
                || (key.0 == best_len && key.1 == best_ad && key.2 < best_metric)
            {
                best_len = key.0;
                best_ad = key.1;
                best_metric = key.2;
                out.clear();
                out.push(r.clone());
            } else if key.0 == best_len && key.1 == best_ad && key.2 == best_metric {
                out.push(r.clone());
            }
        }
        out.sort_by_key(|r| r.out_if.unwrap_or(usize::MAX));
        out
    }

    /// Install `r`, replacing the same (prefix, len, vrf, protocol,
    /// next-hop) entry when the new route is better (lower AD, then
    /// lower metric) or equal (newer wins). The next-hop is part of
    /// the key so equal-cost multipath (ECMP) routes with different
    /// next-hops coexist (DESIGN.md §6); the model worker's
    /// `ecmp_set_is_equal_ad_and_metric_only` test requires this.
    pub fn install(&mut self, r: Route) {
        if let Some(slot) = self.routes.iter_mut().find(|e| {
            e.prefix == r.prefix
                && e.len == r.len
                && e.vrf == r.vrf
                && e.protocol == r.protocol
                && e.next_hop == r.next_hop
        }) {
            if (r.admin_distance, r.metric) <= (slot.admin_distance, slot.metric) {
                *slot = r;
            }
            return;
        }
        self.routes.push(r);
    }

    /// Withdraw the (prefix, len, vrf, protocol) entry, if present.
    pub fn withdraw(&mut self, prefix: u32, len: u8, vrf: &str, protocol: &str) {
        self.routes
            .retain(|r| !(r.prefix == prefix && r.len == len && r.vrf == vrf && r.protocol == protocol));
    }

    /// All routes in `vrf`, sorted by prefix then length.
    pub fn routes(&self, vrf: &str) -> Vec<Route> {
        let mut out: Vec<Route> = self
            .routes
            .iter()
            .filter(|r| r.vrf == vrf)
            .cloned()
            .collect();
        out.sort_by_key(|r| (r.prefix, r.len));
        out
    }

    /// All routes in every VRF, sorted by prefix then length.
    pub fn routes_all(&self) -> Vec<Route> {
        let mut out = self.routes.clone();
        out.sort_by_key(|r| (r.prefix, r.len));
        out
    }

    /// Rebuild connected routes from interfaces/loopbacks/subinterfaces.
    pub fn rebuild_connected(&mut self, rt: &Router) {
        self.rebuild_connected_from(&rt.interfaces, &rt.loopbacks);
    }

    /// Same as [`Rib::rebuild_connected`], taking the interface lists
    /// directly so callers holding `&mut Router` can avoid the
    /// borrow conflict of `rt.rib.rebuild_connected(&rt)`.
    pub fn rebuild_connected_from(&mut self, interfaces: &[Interface], loopbacks: &[Loopback]) {
        self.routes.retain(|r| r.protocol != "C");
        for iface in interfaces {
            if let Some((ip, len)) = iface.ipv4 {
                let mask = len_to_mask(len);
                self.install(Route {
                    prefix: ip & mask,
                    len,
                    vrf: iface.vrf.clone(),
                    next_hop: None,
                    out_if: Some(iface.index),
                    admin_distance: 0,
                    metric: 0,
                    protocol: "C",
                    tag: None,
                    vlan: None,
                });
            }
            for sub in &iface.subinterfaces {
                if let Some((ip, len)) = sub.ipv4 {
                    let mask = len_to_mask(len);
                    self.install(Route {
                        prefix: ip & mask,
                        len,
                        vrf: sub.vrf.clone(),
                        next_hop: None,
                        out_if: Some(iface.index),
                        admin_distance: 0,
                        metric: 0,
                        protocol: "C",
                        tag: None,
                        vlan: Some(sub.vlan),
                    });
                }
            }
        }
        for lb in loopbacks {
            if let Some((ip, len)) = lb.ipv4 {
                let mask = len_to_mask(len);
                self.install(Route {
                    prefix: ip & mask,
                    len,
                    vrf: "default".to_string(),
                    next_hop: None,
                    out_if: None,
                    admin_distance: 0,
                    metric: 0,
                    protocol: "C",
                    tag: None,
                    vlan: None,
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RIB (IPv6) — contract addition, see module docs.
// ---------------------------------------------------------------------------

/// One IPv6 route (same selection rules as [`Route`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route6 {
    /// Prefix (host-order, masked).
    pub prefix: u128,
    /// Prefix length.
    pub len: u8,
    /// VRF name.
    pub vrf: String,
    /// Next hop (`None` = connected / directly attached).
    pub next_hop: Option<u128>,
    /// Egress interface index.
    pub out_if: Option<usize>,
    /// Administrative distance.
    pub admin_distance: u8,
    /// Metric.
    pub metric: u32,
    /// Protocol code: `"C"` | `"S"` | `"O"` | `"B"`.
    pub protocol: &'static str,
}

/// The IPv6 routing information base.
#[derive(Clone, Debug, Default)]
pub struct V6Rib {
    /// All routes, all VRFs.
    pub routes: Vec<Route6>,
}

/// Prefix-length to IPv6 mask.
pub fn len_to_mask6(len: u8) -> u128 {
    if len == 0 {
        0
    } else if len >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - len)
    }
}

impl V6Rib {
    /// Longest-prefix lookup in `vrf`: longest match, then lowest AD,
    /// then lowest metric.
    pub fn lookup(&self, ip: u128, vrf: &str) -> Option<Route6> {
        self.lookup_all(ip, vrf).into_iter().next()
    }

    /// All equal-cost best routes for `ip` in `vrf`.
    pub fn lookup_all(&self, ip: u128, vrf: &str) -> Vec<Route6> {
        let mut best_len: i32 = -1;
        let mut best_ad: u8 = u8::MAX;
        let mut best_metric: u32 = u32::MAX;
        let mut out: Vec<Route6> = Vec::new();
        for r in &self.routes {
            if r.vrf != vrf {
                continue;
            }
            let mask = len_to_mask6(r.len);
            if ip & mask != r.prefix & mask {
                continue;
            }
            let key = (r.len as i32, r.admin_distance, r.metric);
            if key.0 > best_len
                || (key.0 == best_len && key.1 < best_ad)
                || (key.0 == best_len && key.1 == best_ad && key.2 < best_metric)
            {
                best_len = key.0;
                best_ad = key.1;
                best_metric = key.2;
                out.clear();
                out.push(r.clone());
            } else if key.0 == best_len && key.1 == best_ad && key.2 == best_metric {
                out.push(r.clone());
            }
        }
        out.sort_by_key(|r| r.out_if.unwrap_or(usize::MAX));
        out
    }

    /// Install a route (same replacement rule as [`Rib::install`]).
    pub fn install(&mut self, r: Route6) {
        if let Some(old) = self.routes.iter_mut().find(|o| {
            o.prefix == r.prefix && o.len == r.len && o.vrf == r.vrf && o.protocol == r.protocol
        }) {
            if (r.admin_distance, r.metric) <= (old.admin_distance, old.metric) {
                *old = r;
            }
            return;
        }
        self.routes.push(r);
    }

    /// Withdraw routes matching `(prefix, len, vrf, protocol)`.
    pub fn withdraw(&mut self, prefix: u128, len: u8, vrf: &str, protocol: &str) {
        self.routes
            .retain(|r| !(r.prefix == prefix && r.len == len && r.vrf == vrf && r.protocol == protocol));
    }

    /// All routes in `vrf`, sorted by prefix then length.
    pub fn routes(&self, vrf: &str) -> Vec<Route6> {
        let mut out: Vec<Route6> = self
            .routes
            .iter()
            .filter(|r| r.vrf == vrf)
            .cloned()
            .collect();
        out.sort_by_key(|r| (r.prefix, r.len));
        out
    }

    /// Rebuild connected v6 routes from the current interfaces.
    pub fn rebuild_connected_from(&mut self, interfaces: &[Interface], loopbacks: &[Loopback]) {
        self.routes.retain(|r| r.protocol != "C");
        for iface in interfaces {
            for (ip, len) in &iface.ipv6 {
                self.install(Route6 {
                    prefix: *ip & len_to_mask6(*len),
                    len: *len,
                    vrf: iface.vrf.clone(),
                    next_hop: None,
                    out_if: Some(iface.index),
                    admin_distance: 0,
                    metric: 0,
                    protocol: "C",
                });
            }
            for sub in &iface.subinterfaces {
                for (ip, len) in &sub.ipv6 {
                    self.install(Route6 {
                        prefix: *ip & len_to_mask6(*len),
                        len: *len,
                        vrf: sub.vrf.clone(),
                        next_hop: None,
                        out_if: Some(iface.index),
                        admin_distance: 0,
                        metric: 0,
                        protocol: "C",
                    });
                }
            }
        }
        for lb in loopbacks {
            for (ip, len) in &lb.ipv6 {
                self.install(Route6 {
                    prefix: *ip & len_to_mask6(*len),
                    len: *len,
                    vrf: "default".to_string(),
                    next_hop: None,
                    out_if: None,
                    admin_distance: 0,
                    metric: 0,
                    protocol: "C",
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ARP / ND tables
// ---------------------------------------------------------------------------

/// One ARP cache entry (DESIGN.md §7).
#[derive(Clone, Debug)]
pub struct ArpEntry {
    /// Resolved MAC.
    pub mac: [u8; 6],
    /// Interface index the entry was learned on.
    pub if_index: usize,
    /// Expiry (Cisco default: 4 h after learning).
    pub expires: Instant,
}

/// ARP table: IPv4 -> entry. Learned only from real ARP frames.
#[derive(Clone, Debug, Default)]
pub struct ArpTable {
    entries: HashMap<u32, ArpEntry>,
    /// Last ARP request sent per target IP (1/sec rate limit).
    last_request: HashMap<u32, Instant>,
}

impl ArpTable {
    /// Learn (or refresh) an entry with the default 4 h expiry.
    pub fn learn(&mut self, ip: u32, mac: [u8; 6], if_index: usize, now: Instant) {
        self.entries.insert(
            ip,
            ArpEntry {
                mac,
                if_index,
                expires: now + ARP_TIMEOUT,
            },
        );
    }

    /// Look up an unexpired entry. `now` is the caller's clock so
    /// tests can drive expiry deterministically.
    pub fn lookup(&self, ip: u32, now: Instant) -> Option<[u8; 6]> {
        self.entries
            .get(&ip)
            .filter(|e| e.expires > now)
            .map(|e| e.mac)
    }

    /// Expire entries whose deadline has passed. Returns the count removed.
    pub fn expire(&mut self, now: Instant) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.expires > now);
        before - self.entries.len()
    }

    /// All entries (for `show arp` — real state only).
    pub fn entries(&self) -> &HashMap<u32, ArpEntry> {
        &self.entries
    }

    /// True when a fresh ARP request for `ip` may be sent (rate
    /// limited to 1/sec per IP). Records the send time on `true`.
    pub fn should_request(&mut self, ip: u32, now: Instant) -> bool {
        match self.last_request.get(&ip) {
            Some(t) if now.duration_since(*t) < Duration::from_secs(1) => false,
            _ => {
                self.last_request.insert(ip, now);
                true
            }
        }
    }
}

/// One IPv6 neighbour-cache entry (RFC 4861).
#[derive(Clone, Debug)]
pub struct NdEntry {
    /// Resolved MAC.
    pub mac: [u8; 6],
    /// Interface index the entry was learned on.
    pub if_index: usize,
    /// Expiry.
    pub expires: Instant,
}

/// IPv6 neighbour cache: IPv6 -> entry. Learned only from real ND frames.
#[derive(Clone, Debug, Default)]
pub struct NdTable {
    entries: HashMap<u128, NdEntry>,
    /// Last NS sent per target IP (1/sec rate limit).
    last_request: HashMap<u128, Instant>,
}

impl NdTable {
    /// Learn (or refresh) an entry with the default 4 h expiry.
    pub fn learn(&mut self, ip: u128, mac: [u8; 6], if_index: usize, now: Instant) {
        self.entries.insert(
            ip,
            NdEntry {
                mac,
                if_index,
                expires: now + ARP_TIMEOUT,
            },
        );
    }

    /// Look up an unexpired entry.
    pub fn lookup(&self, ip: u128, now: Instant) -> Option<[u8; 6]> {
        self.entries
            .get(&ip)
            .filter(|e| e.expires > now)
            .map(|e| e.mac)
    }

    /// Expire entries whose deadline has passed. Returns the count removed.
    pub fn expire(&mut self, now: Instant) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, e| e.expires > now);
        before - self.entries.len()
    }

    /// All entries (for `show ipv6 neighbors` — real state only).
    pub fn entries(&self) -> &HashMap<u128, NdEntry> {
        &self.entries
    }

    /// True when a fresh NS for `ip` may be sent (1/sec per IP).
    pub fn should_request(&mut self, ip: u128, now: Instant) -> bool {
        match self.last_request.get(&ip) {
            Some(t) if now.duration_since(*t) < Duration::from_secs(1) => false,
            _ => {
                self.last_request.insert(ip, now);
                true
            }
        }
    }
}

// ---------------------------------------------------------------------------
// LLDP / CDP neighbour state (real frames only)
// ---------------------------------------------------------------------------

/// One LLDP neighbour, recorded only from a real received LLDPDU.
#[derive(Clone, Debug)]
pub struct LldpNeighbour {
    /// Chassis ID (human-readable).
    pub chassis_id: String,
    /// Port ID (human-readable).
    pub port_id: String,
    /// Advertised TTL, seconds.
    pub ttl: u16,
    /// Expiry time (now + TTL).
    pub expires: Instant,
    /// Local interface index.
    pub if_index: usize,
    /// System name, when advertised.
    pub system_name: Option<String>,
}

/// LLDP state (IEEE 802.1AB). The discovery worker owns the full
/// type; the neighbour map here is what the dataplane records from
/// real frames.
#[derive(Clone, Debug)]
pub struct LldpState {
    /// LLDP enabled.
    pub enabled: bool,
    /// Neighbours keyed by (local port, chassis id).
    pub neighbours: HashMap<(usize, String), LldpNeighbour>,
    /// Transmit interval, seconds (IEEE 802.1AB default 30 s).
    pub tx_interval: u16,
    /// TTL hold multiplier (TTL = tx_interval * hold).
    pub hold: u16,
}

impl Default for LldpState {
    fn default() -> Self {
        LldpState {
            enabled: false,
            neighbours: HashMap::new(),
            tx_interval: 30,
            hold: 4,
        }
    }
}

/// One CDP neighbour, recorded only from a real received CDP packet.
#[derive(Clone, Debug)]
pub struct CdpNeighbour {
    /// Device ID.
    pub device_id: String,
    /// Port ID.
    pub port_id: String,
    /// Platform string, when advertised.
    pub platform: Option<String>,
    /// Expiry time.
    pub expires: Instant,
    /// Local interface index.
    pub if_index: usize,
}

/// CDP state (IOS-XE only). The discovery worker owns the full type;
/// the neighbour map here is what the dataplane records from real frames.
#[derive(Clone, Debug, Default)]
pub struct CdpState {
    /// CDP enabled.
    pub enabled: bool,
    /// Neighbours keyed by (local port, device id).
    pub neighbours: HashMap<(usize, String), CdpNeighbour>,
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

/// The router (DESIGN.md §4).
#[derive(Debug)]
pub struct Router {
    /// Flavour (EOS / IOS-XE).
    pub flavour: Flavour,
    /// Hostname (`"router"` / `"Router"` by default).
    pub hostname: String,
    /// Feature flags.
    pub features: Features,
    /// System MAC.
    pub system_mac: [u8; 6],
    /// Data interfaces (index 0 = port 1).
    pub interfaces: Vec<Interface>,
    /// Loopbacks (`Loopback0` first).
    pub loopbacks: Vec<Loopback>,
    /// VRFs (`"default"` always first).
    pub vrfs: Vec<Vrf>,
    /// Routing information base.
    pub rib: Rib,
    /// IPv6 RIB (contract addition — see module docs).
    pub v6rib: V6Rib,
    /// ARP table.
    pub arp: ArpTable,
    /// IPv6 neighbour table.
    pub nd: NdTable,
    /// OSPFv2 state.
    pub ospf: OspfState,
    /// BGP state.
    pub bgp: BgpState,
    /// NAT state.
    pub nat: NatState,
    /// ACL state.
    pub acls: AclState,
    /// QoS state.
    pub qos: QosState,
    /// HSRP/VRRP state.
    pub ha: HaState,
    /// DHCP relay state.
    pub dhcp: DhcpState,
    /// SNMP state.
    pub snmp: SnmpState,
    /// Syslog state.
    pub syslog: SyslogState,
    /// LLDP state.
    pub lldp: LldpState,
    /// CDP state.
    pub cdp: CdpState,
    // ---- Phase 2 state (one field per new module; all Default/off) ----
    /// Phase 2 state (`ospfv3`).
    pub ospfv3: crate::ospfv3::Ospfv3State,
    /// Phase 2 state (`isis`).
    pub isis: crate::isis::IsisState,
    /// Phase 2 state (`rip`).
    pub rip: crate::rip::RipState,
    /// Phase 2 state (`eigrp`).
    pub eigrp: crate::eigrp::EigrpState,
    /// Phase 2 state (`bfd`).
    pub bfd: crate::bfd::BfdState,
    /// Phase 2 state (`routemap`).
    pub routemap: crate::routemap::RouteMapState,
    /// Phase 2 state (`prefixlist`).
    pub prefixlist: crate::prefixlist::PrefixListState,
    /// Phase 2 state (`pbr`).
    pub pbr: crate::pbr::PbrState,
    /// Phase 2 state (`redist`).
    pub redist: crate::redist::RedistState,
    /// Phase 2 state (`multipath`).
    pub multipath: crate::multipath::MultipathState,
    /// Phase 2 state (`vrf2`).
    pub vrf2: crate::vrf2::Vrf2State,
    /// Phase 2 state (`mpbgp`).
    pub mpbgp: crate::mpbgp::MpBgpState,
    /// Phase 2 state (`mpls`).
    pub mpls: crate::mpls::MplsState,
    /// Phase 2 state (`sr`).
    pub sr: crate::sr::SrState,
    /// Phase 2 state (`srv6`).
    pub srv6: crate::srv6::Srv6State,
    /// Phase 2 state (`vxlan`).
    pub vxlan: crate::vxlan::VxlanState,
    /// Phase 2 state (`tunnel`).
    pub tunnel: crate::tunnel::TunnelState,
    /// Phase 2 state (`pim`).
    pub pim: crate::pim::PimState,
    /// Phase 2 state (`igmp`).
    pub igmp: crate::igmp::IgmpState,
    /// Phase 2 state (`msdp`).
    pub msdp: crate::msdp::MsdpState,
    /// Phase 2 state (`dhcp_server`).
    pub dhcp_server: crate::dhcp_server::DhcpServerState,
    /// Phase 2 state (`dhcpv6`).
    pub dhcpv6: crate::dhcpv6::Dhcp6State,
    /// Phase 2 state (`ipv6`).
    pub ipv6: crate::ipv6::Ipv6State,
    /// Phase 2 state (`glbp`).
    pub glbp: crate::glbp::GlbpState,
    /// Phase 2 state (`varp`).
    pub varp: crate::varp::VarpState,
    /// Phase 2 state (`track`).
    pub track: crate::track::TrackState,
    /// Phase 2 state (`ipsla`).
    pub ipsla: crate::ipsla::IpSlaState,
    /// Phase 2 state (`gr`).
    pub gr: crate::gr::GrState,
    /// Phase 2 state (`acl2`).
    pub acl2: crate::acl2::Acl2State,
    /// Phase 2 state (`reflexive`).
    pub reflexive: crate::reflexive::ReflexiveState,
    /// Phase 2 state (`zbfw`).
    pub zbfw: crate::zbfw::ZbfwState,
    /// Phase 2 state (`copp`).
    pub copp: crate::copp::CoppState,
    /// Phase 2 state (`urpf`).
    pub urpf: crate::urpf::UrpfState,
    /// Phase 2 state (`ipsg`).
    pub ipsg: crate::ipsg::IpsgState,
    /// Phase 2 state (`aaa_remote`).
    pub aaa_remote: crate::aaa_remote::AaaState,
    /// Phase 2 state (`mqc`).
    pub mqc: crate::mqc::MqcState,
    /// Phase 2 state (`police2`).
    pub police2: crate::qos_police2::Police2State,
    /// Phase 2 state (`shape`).
    pub shape: crate::shape::ShapeState,
    /// Phase 2 state (`queue`).
    pub queue: crate::queue::QueueState,
    /// Phase 2 state (`wred`).
    pub wred: crate::wred::WredState,
    /// Phase 2 state (`netflow`).
    pub netflow: crate::netflow::NetflowState,
    /// Phase 2 state (`sflow`).
    pub sflow: crate::sflow::SflowState,
    /// Phase 2 state (`ntp`).
    pub ntp: crate::ntp::NtpState,
    /// Phase 2 state (`pcap`).
    pub pcap: crate::pcap::PcapState,
    /// Phase 2 state (`snmpv3`).
    pub snmpv3: crate::snmpv3::SnmpV3State,
    /// Phase 2 state (`mib2`).
    pub mib2: crate::mib2::Mib2State,
    /// Phase 2 state (`portchannel`).
    pub portchannel: crate::portchannel::PortChannelState,
    /// Phase 2 state (`svi`).
    pub svi: crate::svi::SviState,
    /// Phase 2 state (`ranges`).
    pub ranges: crate::ranges::RangeState,
    /// Phase 2 state (`reload`).
    pub reload: crate::reload::ReloadState,
    /// Phase 2 state (`traceroute`).
    pub traceroute: crate::traceroute::TracerouteState,
    /// Phase 2 state (`debug`).
    pub debug: crate::debug::DebugState,
    /// Phase 2 state (`sysinfo`).
    pub sysinfo: crate::sysinfo::SysinfoState,
    /// Phase 2 state (`banners`).
    pub banners: crate::banners::BannerState,
    /// Phase 2 state (`clock`).
    pub clock: crate::clock::DeviceClock,
    /// Phase 2 state (`pipes`).
    pub pipes: crate::pipes::PipeState,
    /// Phase 2 state (`archive`).
    pub archive: crate::archive::ArchiveState,
    /// Phase 2 state (`sessions`).
    pub sessions: crate::sessions::SessionStore,
    /// Phase 2 state (`eem`).
    pub eem: crate::eem::EemState,
    /// Phase 2 state (`kron`).
    pub kron: crate::kron::KronState,
    /// Phase 2 state (`dns`).
    pub dns: crate::dns::DnsState,
    /// Phase 2 state (`tftp`).
    pub tftp: crate::tftp::TftpState,
    /// Phase 2 state (`nat_ext`).
    pub nat_ext: crate::nat_ext::NatExtState,
    /// IPsec state: SAD/SPD/PAD, counters, live IKE SAs and the
    /// named crypto objects (all off / empty by default).
    pub ipsec: crate::ipsec::IpsecState,
    /// Global counters.
    pub counters: GlobalCounters,
    /// Syslog buffer lines (real events only).
    pub log: Vec<String>,
    /// Startup-config path.
    pub config_path: PathBuf,
    /// Explicit router-id (else derived; see `ospf::router_id`).
    pub router_id: Option<u32>,
    /// Enable secret (local auth only; default: no password).
    pub enable_secret: Option<String>,
    /// Local users: (username, privilege level).
    pub users: Vec<(String, u8)>,
    /// Unsaved configuration changes.
    pub dirty: bool,
    /// Daemon start time.
    pub started: Instant,
    /// True while a saved configuration is being loaded (trap
    /// sync/config-change detection are suppressed during load so
    /// the baseline snapshot is not polluted by replay).
    pub loading: bool,
    /// Last LLDP advertisement transmission.
    pub last_lldp_tx: Option<Instant>,
    /// Last CDP advertisement transmission.
    pub last_cdp_tx: Option<Instant>,
    /// CLI session state (mode, privilege, history, pending prompts).
    /// `execute()` has no session parameter (DESIGN.md §10), so the
    /// session lives here.
    ///
    /// CLI-contract addition (cli.rs).
    pub session: crate::cli::Session,
    /// Local user secrets: username -> `md5$<hex(md5(password))>`.
    /// Stored hashed only; the hash scheme is a Drones invention
    /// (real vendors use type-5/type-9), documented in README.md.
    ///
    /// CLI-contract addition (cli.rs): `username ... secret`.
    pub user_secrets: HashMap<String, String>,
    /// Stored `service ...` global lines, rendered verbatim in the
    /// running-config (e.g. `service password-encryption`).
    ///
    /// CLI-contract addition (cli.rs).
    pub service_lines: Vec<String>,
    /// IOS-XE `aaa new-model` enabled.
    ///
    /// CLI-contract addition (cli.rs).
    pub aaa_new_model: bool,
    /// Management-plane transports (SSH/eAPI/SNMP kernel listeners).
    pub mgmt: crate::mgmt::MgmtState,
}

impl Router {
    /// Create a router with all features off and no interfaces
    /// (DESIGN.md §4).
    pub fn new(flavour: Flavour, system_mac: [u8; 6], config_path: PathBuf) -> Self {
        let mut rt = Router {
            hostname: flavour.prompt_base().to_string(),
            flavour,
            features: Features::new(),
            system_mac,
            interfaces: Vec::new(),
            loopbacks: Vec::new(),
            vrfs: vec![Vrf::default()],
            rib: Rib::default(),
            v6rib: V6Rib::default(),
            arp: ArpTable::default(),
            nd: NdTable::default(),
            ospf: OspfState::default(),
            bgp: BgpState::default(),
            nat: NatState::default(),
            acls: AclState::new(),
            qos: QosState::new(),
            ha: HaState::new(),
            dhcp: DhcpState::default(),
            snmp: SnmpState::default(),
            syslog: SyslogState::new(flavour.prompt_base()),
            lldp: LldpState::default(),
            cdp: CdpState::default(),
            ospfv3: crate::ospfv3::Ospfv3State::new(flavour),
            isis: crate::isis::IsisState::new(flavour),
            rip: crate::rip::RipState::new(flavour),
            eigrp: crate::eigrp::EigrpState::default(),
            bfd: crate::bfd::BfdState::default(),
            routemap: crate::routemap::RouteMapState::default(),
            prefixlist: crate::prefixlist::PrefixListState::default(),
            pbr: crate::pbr::PbrState::default(),
            redist: crate::redist::RedistState::default(),
            multipath: crate::multipath::MultipathState::default(),
            vrf2: crate::vrf2::Vrf2State::default(),
            mpbgp: crate::mpbgp::MpBgpState::default(),
            mpls: crate::mpls::MplsState::default(),
            sr: crate::sr::SrState::default(),
            srv6: crate::srv6::Srv6State::default(),
            vxlan: crate::vxlan::VxlanState::default(),
            tunnel: crate::tunnel::TunnelState::new(flavour),
            pim: crate::pim::PimState::new(flavour),
            igmp: crate::igmp::IgmpState::new(flavour),
            msdp: crate::msdp::MsdpState::new(flavour),
            dhcp_server: crate::dhcp_server::DhcpServerState::new(flavour),
            dhcpv6: crate::dhcpv6::Dhcp6State::new(flavour),
            ipv6: crate::ipv6::Ipv6State::default(),
            glbp: crate::glbp::GlbpState::default(),
            varp: crate::varp::VarpState::default(),
            track: crate::track::TrackState::default(),
            ipsla: crate::ipsla::IpSlaState::default(),
            gr: crate::gr::GrState::default(),
            acl2: crate::acl2::Acl2State::default(),
            reflexive: crate::reflexive::ReflexiveState::default(),
            zbfw: crate::zbfw::ZbfwState::default(),
            copp: crate::copp::CoppState::default(),
            urpf: crate::urpf::UrpfState::default(),
            ipsg: crate::ipsg::IpsgState::default(),
            aaa_remote: crate::aaa_remote::AaaState::new("127.0.0.1:1812".parse().unwrap(), b"", "127.0.0.1:49".parse().unwrap(), b""),
            mqc: crate::mqc::MqcState::default(),
            police2: crate::qos_police2::Police2State::default(),
            shape: crate::shape::ShapeState::default(),
            queue: crate::queue::QueueState::default(),
            wred: crate::wred::WredState::default(),
            netflow: crate::netflow::NetflowState::default(),
            sflow: crate::sflow::SflowState::default(),
            ntp: crate::ntp::NtpState::default(),
            pcap: crate::pcap::PcapState::default(),
            snmpv3: crate::snmpv3::SnmpV3State::default(),
            mib2: crate::mib2::Mib2State::default(),
            portchannel: crate::portchannel::PortChannelState::default(),
            svi: crate::svi::SviState::default(),
            ranges: crate::ranges::RangeState::default(),
            reload: crate::reload::ReloadState::default(),
            traceroute: crate::traceroute::TracerouteState::new(0),
            debug: crate::debug::DebugState::default(),
            sysinfo: crate::sysinfo::SysinfoState::default(),
            banners: crate::banners::BannerState::default(),
            clock: crate::clock::DeviceClock::default(),
            pipes: crate::pipes::PipeState::default(),
            archive: crate::archive::ArchiveState::default(),
            sessions: crate::sessions::SessionStore::default(),
            eem: crate::eem::EemState::default(),
            kron: crate::kron::KronState::default(),
            dns: crate::dns::DnsState::default(),
            tftp: crate::tftp::TftpState::default(),
            nat_ext: crate::nat_ext::NatExtState::default(),
            ipsec: crate::ipsec::IpsecState::default(),
            counters: GlobalCounters::default(),
            log: Vec::new(),
            config_path,
            router_id: None,
            enable_secret: None,
            users: Vec::new(),
            dirty: false,
            loading: false,
            started: Instant::now(),
            last_lldp_tx: None,
            last_cdp_tx: None,
            session: crate::cli::Session::default(),
            user_secrets: HashMap::new(),
            service_lines: Vec::new(),
            aaa_new_model: false,
            mgmt: crate::mgmt::MgmtState::default(),
        };
        // EOS defaults: buffered logging on, console at errors
        // (syslog.rs `set_eos_defaults`).
        if flavour == Flavour::Eos {
            rt.syslog.set_eos_defaults();
        }
        // Trap runtime needs the flavour for vendor defaults and
        // class gating (traps.rs).
        rt.snmp.traps.flavour = flavour;
        rt
    }

    /// Test helper: a router with `n` ports (eth1..ethN), all links up.
    /// Used by unit and integration tests; never fakes protocol state.
    pub fn with_test_ports(flavour: Flavour, n: usize) -> Router {
        let mut rt = Router::new(
            flavour,
            [0x02, 0, 0, 0, 0, 1],
            PathBuf::from("/tmp/router-test/startup"),
        );
        for i in 1..=n {
            rt.add_port(&format!("eth{}", i));
            rt.interfaces[i - 1].link_up = true;
        }
        rt
    }

    /// Test-only BGP listen-port override (DESIGN.md §8): production
    /// listens on 179; tests use a high port so they do not need root.
    /// The CLI never exposes this.
    pub fn test_with_bgp_port(mut self, port: u16) -> Self {
        self.bgp.listen_port = port;
        self
    }

    /// Append a line to the syslog buffer and the in-memory log.
    pub fn log_line(&mut self, s: String) {
        // Facility local4 (20), severity informational (6).
        self.syslog.log(20, 6, "SYS", &s);
        if self.log.len() >= MAX_LOG_LINES {
            self.log.remove(0);
        }
        self.log.push(s.clone());
        // Syslog trap (Cisco only): the message itself is the trap
        // trigger; gated by the `syslog` trap class + `logging trap`
        // level inside `note_syslog_message`. Skipped while loading
        // so a config replay does not fire traps for its own log
        // lines.
        if !self.loading {
            crate::traps::note_syslog_message(self, &s);
        }
    }

    /// Add a data port (`eth1`, `eth2`, ...). Returns the 1-based
    /// interface index. Port N maps to Linux interface `ethN`
    /// (DESIGN.md §2). EOS ports default administratively up,
    /// IOS-XE ports default down (DESIGN.md §4). The MAC is read
    /// from `/sys/class/net` when available, else derived as a
    /// locally-administered address from the system MAC.
    pub fn add_port(&mut self, ifname: &str) -> usize {
        // Idempotent: the periodic interface re-scan (lib.rs) calls this
        // for every discovered name each second; without the dedupe the
        // port list (and AF_PACKET sockets) grew without bound.
        if let Some(existing) = self.interfaces.iter_mut().find(|i| i.ifname == ifname) {
            // The port may have been created (explicit --ports)
            // before containerlab wired the link, when /sys had no
            // entry and a derived MAC was used. Adopt the kernel
            // MAC once the interface exists: a daemon MAC that
            // differs from the kernel MAC creates two ARP
            // responders per address, and transit frames forwarded
            // to the derived MAC are dropped by the peer kernel at
            // L2 (EVPN lab Entry 4).
            if let Some(sys_mac) = read_iface_mac(ifname) {
                if existing.mac != sys_mac {
                    existing.mac = sys_mac;
                }
            }
            return existing.index;
        }
        let index = self.interfaces.len() + 1;
        let mac = read_iface_mac(ifname).unwrap_or_else(|| {
            let mut m = self.system_mac;
            m[5] ^= index as u8;
            m[0] |= 0x02; // locally administered
            m
        });
        let admin_up = self.flavour == Flavour::Eos;
        self.interfaces.push(Interface::new(
            index,
            self.flavour.cli_name(index),
            ifname.to_string(),
            mac,
            admin_up,
        ));
        // EOS ports start as switchports; IOS-XE ports are routed.
        self.interfaces[index - 1].switchport = self.flavour == Flavour::Eos;
        index
    }

    /// Add a loopback with an IPv4 address. Returns the loopback index.
    pub fn add_loopback(&mut self, ip: u32) -> usize {
        let index = self.loopbacks.len();
        self.loopbacks.push(Loopback {
            index,
            ipv4: Some((ip, 32)),
            ipv6: Vec::new(),
            admin_up: true,
            last_change: Instant::now(),
            description: None,
        });
        index
    }

    /// Rebuild connected routes from the current interfaces/loopbacks.
    /// IOS-XE additionally installs `L` (local) host routes for each
    /// interface address (and renders loopback /32s as `L`, not `C`),
    /// matching the Drones IOS-XE `show ip route` golden; EOS has no
    /// `L` routes.
    ///
    /// CLI-contract addition (cli.rs / show.rs): the `L` routes.
    pub fn rebuild_connected(&mut self) {
        // Take the lists out of the borrow by cloning the small
        // interface descriptors the RIB needs (avoids rt.rib vs rt).
        let ifaces = self.interfaces.clone();
        let lbs = self.loopbacks.clone();
        self.rib.rebuild_connected_from(&ifaces, &lbs);
        self.v6rib.rebuild_connected_from(&ifaces, &lbs);
        if self.flavour != Flavour::Iosxe {
            return;
        }
        self.rib.routes.retain(|r| r.protocol != "L");
        // One /32 local route per interface/subinterface address.
        for iface in &ifaces {
            if let Some((ip, len)) = iface.ipv4 {
                if len < 32 {
                    self.rib.install(Route {
                        prefix: ip,
                        len: 32,
                        vrf: iface.vrf.clone(),
                        next_hop: None,
                        out_if: Some(iface.index),
                        admin_distance: 0,
                        metric: 0,
                        protocol: "L",
                        tag: None,
                        vlan: None,
                    });
                }
            }
            for sub in &iface.subinterfaces {
                if let Some((ip, len)) = sub.ipv4 {
                    if len < 32 {
                        self.rib.install(Route {
                            prefix: ip,
                            len: 32,
                            vrf: sub.vrf.clone(),
                            next_hop: None,
                            out_if: Some(iface.index),
                            admin_distance: 0,
                            metric: 0,
                            protocol: "L",
                            tag: None,
                            vlan: Some(sub.vlan),
                        });
                    }
                }
            }
        }
        // Loopback /32s are local routes, not connected routes.
        for lb in &lbs {
            if let Some((ip, len)) = lb.ipv4 {
                if len == 32 {
                    self.rib.withdraw(ip, 32, "default", "C");
                }
                self.rib.install(Route {
                    prefix: ip,
                    len: 32,
                    vrf: "default".to_string(),
                    next_hop: None,
                    out_if: None,
                    admin_distance: 0,
                    metric: 0,
                    protocol: "L",
                    tag: None,
                    vlan: None,
                });
            }
        }
    }

    /// Interface by 1-based index.
    pub fn interface(&self, index: usize) -> Option<&Interface> {
        self.interfaces.get(index.wrapping_sub(1))
    }

    /// Interface by 1-based index (mutable).
    pub fn interface_mut(&mut self, index: usize) -> Option<&mut Interface> {
        self.interfaces.get_mut(index.wrapping_sub(1))
    }

    /// All our IPv4 addresses: `(ip, if_index, mac, vlan)` — physical
    /// interfaces, subinterfaces, loopbacks (system MAC) and HA VIPs
    /// (virtual MAC). Used by ARP replies and local-delivery checks.
    pub fn own_ipv4s(&self) -> Vec<(u32, usize, [u8; 6], Option<u16>)> {
        let mut out = Vec::new();
        for iface in &self.interfaces {
            if let Some((ip, _)) = iface.ipv4 {
                out.push((ip, iface.index, iface.mac, None));
            }
            for sub in &iface.subinterfaces {
                if let Some((ip, _)) = sub.ipv4 {
                    out.push((ip, iface.index, iface.mac, Some(sub.vlan)));
                }
            }
        }
        for lb in &self.loopbacks {
            if let Some((ip, _)) = lb.ipv4 {
                out.push((ip, 0, self.system_mac, None));
            }
        }
        // Tunnel (GRE/VTI) interface addresses are real local
        // addresses, like loopbacks: a packet to the tunnel IP is
        // delivered locally (ICMP echo, IKE, ...), not forwarded.
        // Before this, a decapsulated packet to a tunnel IP was
        // treated as transit and answered with ICMP unreachable.
        for t in self.tunnel.tunnels.values() {
            if let Some((ip, _)) = t.tunnel_ip {
                out.push((ip, 0, self.system_mac, None));
            }
        }
        for g in &self.ha.groups {
            out.push((g.virtual_ip, g.if_index, g.virtual_mac(), None));
        }
        // VARP anycast addresses (EOS): Active virtual IPs are local
        // addresses answered with the shared virtual MAC. Without
        // this, ARP for the anycast gateway went unanswered on the
        // wire (overeng lab capture, 2026-12-10).
        for vi in &self.varp.interfaces {
            let vmac = self.varp.virtual_mac(vi.if_index);
            for a in &vi.addresses {
                if a.state == crate::varp::VarpAddrState::Active {
                    if let Some(ip) = a.ipv4 {
                        out.push((ip, vi.if_index, vmac, None));
                    }
                }
            }
        }
        out
    }

    /// All our IPv6 addresses: `(ip, if_index)`.
    pub fn own_ipv6s(&self) -> Vec<(u128, usize)> {
        let mut out = Vec::new();
        for iface in &self.interfaces {
            for (ip, _) in &iface.ipv6 {
                out.push((*ip, iface.index));
            }
            for sub in &iface.subinterfaces {
                for (ip, _) in &sub.ipv6 {
                    out.push((*ip, iface.index));
                }
            }
        }
        for lb in &self.loopbacks {
            for (ip, _) in &lb.ipv6 {
                out.push((*ip, 0));
            }
        }
        out
    }

    /// Is `ip` one of our addresses? Returns `(if_index, mac, vlan)`
    /// of the owning interface, if so.
    pub fn is_our_ipv4(&self, ip: u32) -> Option<(usize, [u8; 6], Option<u16>)> {
        self.own_ipv4s()
            .into_iter()
            .find(|(own, _, _, _)| *own == ip)
            .map(|(_, i, m, v)| (i, m, v))
    }

    /// Is `ip` one of our IPv6 addresses?
    pub fn is_our_ipv6(&self, ip: u128) -> bool {
        self.own_ipv6s().iter().any(|(own, _)| *own == ip)
    }

    /// Is `ip` the directed broadcast of any of our interfaces, or the
    /// limited broadcast 255.255.255.255?
    pub fn is_broadcast_ipv4(&self, ip: u32) -> bool {
        if ip == u32::MAX {
            return true;
        }
        self.interfaces.iter().any(|i| i.broadcast() == Some(ip))
    }
}

/// Read a MAC address from `/sys/class/net/<ifname>/address`.
pub fn read_iface_mac(ifname: &str) -> Option<[u8; 6]> {
    std::fs::read_to_string(format!("/sys/class/net/{}/address", ifname))
        .ok()
        .and_then(|s| crate::packet::parse_mac(s.trim()))
}

/// Format a MAC address for display (re-export of the packet helper).
pub fn format_mac_str(mac: [u8; 6]) -> String {
    format_mac(mac)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::parse_ip;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    #[test]
    fn router_new_defaults() {
        let rt = Router::new(
            Flavour::Eos,
            [0x02, 0, 0, 0, 0, 1],
            PathBuf::from("/tmp/router-test/startup"),
        );
        assert_eq!(rt.hostname, "router");
        assert_eq!(rt.vrfs.len(), 1);
        assert_eq!(rt.vrfs[0].name, "default");
        assert!(rt.interfaces.is_empty());
        assert!(!rt.features.is_enabled("ip-routing"));
        assert!(!rt.dirty);
    }

    #[test]
    fn add_port_names_and_admin_defaults_follow_flavour() {
        let eos = Router::with_test_ports(Flavour::Eos, 2);
        assert_eq!(eos.interfaces[0].name, "Ethernet1");
        assert_eq!(eos.interfaces[1].name, "Ethernet2");
        assert!(eos.interfaces[0].admin_up); // EOS default UP
        assert_eq!(eos.interfaces[0].ifname, "eth1");
        assert_eq!(eos.interfaces[0].mtu, 1500);

        let mut xe = Router::with_test_ports(Flavour::Iosxe, 2);
        assert_eq!(xe.interfaces[0].name, "GigabitEthernet0/0");
        assert_eq!(xe.interfaces[1].name, "GigabitEthernet0/1");
        assert!(!xe.interfaces[0].admin_up); // IOS-XE default DOWN
        assert!(!xe.interfaces[0].oper_up());
        xe.interfaces[0].admin_up = true;
        assert!(xe.interfaces[0].oper_up());
    }

    #[test]
    fn add_port_is_idempotent() {
        let mut rt = Router::with_test_ports(Flavour::Eos, 2);
        let before = rt.interfaces.len();
        assert_eq!(rt.add_port("eth1"), 1);
        assert_eq!(rt.add_port("eth2"), 2);
        assert_eq!(rt.interfaces.len(), before);
    }

    #[test]
    fn longest_prefix_lowest_ad_lowest_metric() {
        let mut rib = Rib::default();
        let mk = |prefix: &str, len: u8, ad: u8, metric: u32, proto: &'static str| Route {
            prefix: ip(prefix),
            len,
            vrf: "default".to_string(),
            next_hop: Some(ip("10.0.0.2")),
            out_if: Some(1),
            admin_distance: ad,
            metric,
            protocol: proto,
            tag: None,
            vlan: None,
        };
        rib.install(mk("10.0.0.0", 8, 1, 0, "S"));
        rib.install(mk("10.1.0.0", 16, 110, 10, "O"));
        rib.install(mk("10.1.2.0", 24, 110, 20, "O"));
        rib.install(mk("10.1.2.0", 24, 20, 5, "B"));
        // Longest prefix wins over AD.
        assert_eq!(rib.lookup(ip("10.1.2.3"), "default").unwrap().len, 24);
        // ... and the lowest AD wins within the same length.
        assert_eq!(rib.lookup(ip("10.1.2.3"), "default").unwrap().protocol, "B");
        assert_eq!(rib.lookup(ip("10.1.9.9"), "default").unwrap().len, 16);
        assert_eq!(rib.lookup(ip("10.9.9.9"), "default").unwrap().len, 8);
        assert!(rib.lookup(ip("192.168.1.1"), "default").is_none());
        // Default route matches everything.
        rib.install(mk("0.0.0.0", 0, 1, 0, "S"));
        assert_eq!(rib.lookup(ip("192.168.1.1"), "default").unwrap().len, 0);
    }

    #[test]
    fn ecmp_set_is_equal_ad_and_metric_only() {
        let mut rib = Rib::default();
        for (nh, metric) in [(ip("10.0.0.2"), 10), (ip("10.0.0.3"), 10), (ip("10.0.0.4"), 20)] {
            rib.install(Route {
                prefix: ip("172.16.0.0"),
                len: 16,
                vrf: "default".to_string(),
                next_hop: Some(nh),
                out_if: Some(1),
                admin_distance: 1,
                metric,
                protocol: "S",
                tag: None,
                vlan: None,
            });
        }
        let set = rib.lookup_all(ip("172.16.1.1"), "default");
        assert_eq!(set.len(), 2);
        assert!(set.iter().all(|r| r.metric == 10));
    }

    #[test]
    fn install_replaces_only_on_better_or_equal() {
        let mut rib = Rib::default();
        let base = Route {
            prefix: ip("10.0.0.0"),
            len: 8,
            vrf: "default".to_string(),
            next_hop: Some(ip("10.0.0.2")),
            out_if: Some(1),
            admin_distance: 110,
            metric: 10,
            protocol: "O",
            tag: None,
            vlan: None,
        };
        rib.install(base.clone());
        // Worse AD does not replace.
        let mut worse = base.clone();
        worse.admin_distance = 120;
        rib.install(worse);
        assert_eq!(rib.lookup(ip("10.1.1.1"), "default").unwrap().admin_distance, 110);
        // Better metric at equal AD replaces.
        let mut better = base.clone();
        better.metric = 5;
        rib.install(better);
        assert_eq!(rib.lookup(ip("10.1.1.1"), "default").unwrap().metric, 5);
        // Withdraw removes it.
        rib.withdraw(ip("10.0.0.0"), 8, "default", "O");
        assert!(rib.lookup(ip("10.1.1.1"), "default").is_none());
    }

    #[test]
    fn rebuild_connected_covers_interfaces_subifs_loopbacks() {
        let mut rt = Router::with_test_ports(Flavour::Eos, 2);
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        rt.interfaces[1].ipv4 = Some((ip("10.0.1.1"), 24));
        rt.interfaces[1].subinterfaces.push(SubInterface {
            vlan: 10,
            ipv4: Some((ip("192.168.10.1"), 24)),
            ipv6: Vec::new(),
            vrf: "default".to_string(),
            admin_up: true,
            ra_send: false,
            description: None,
            encapsulation: false,
            native: false,
        });
        rt.loopbacks.push(Loopback {
            index: 0,
            ipv4: Some((ip("1.1.1.1"), 32)),
            ipv6: Vec::new(),
            admin_up: true,
            last_change: Instant::now(),
            description: None,
        });
        rt.rebuild_connected();
        let routes = rt.rib.routes("default");
        assert_eq!(routes.len(), 4);
        assert!(routes.iter().all(|r| r.protocol == "C" && r.admin_distance == 0));
        // Subinterface route carries its VLAN.
        let sub = routes.iter().find(|r| r.prefix == ip("192.168.10.0")).unwrap();
        assert_eq!(sub.vlan, Some(10));
        assert_eq!(sub.out_if, Some(2));
        // Rebuild is idempotent (no duplicates).
        rt.rebuild_connected();
        assert_eq!(rt.rib.routes("default").len(), 4);
        // Removing an address removes its connected route.
        rt.interfaces[0].ipv4 = None;
        rt.rebuild_connected();
        assert_eq!(rt.rib.routes("default").len(), 3);
    }

    #[test]
    fn arp_learn_lookup_expire_and_rate_limit() {
        let mut rt = Router::with_test_ports(Flavour::Eos, 1);
        let now = Instant::now();
        rt.arp.learn(ip("10.0.0.2"), [0x02, 0, 0, 0, 0, 2], 1, now);
        assert_eq!(
            rt.arp.lookup(ip("10.0.0.2"), now),
            Some([0x02, 0, 0, 0, 0, 2])
        );
        // Expired after 4 h.
        assert_eq!(
            rt.arp.lookup(ip("10.0.0.2"), now + Duration::from_secs(ARP_TIMEOUT_SECS + 1)),
            None
        );
        assert_eq!(rt.arp.expire(now + Duration::from_secs(ARP_TIMEOUT_SECS + 1)), 1);
        assert!(rt.arp.entries().is_empty());
        // 1/sec per IP.
        assert!(rt.arp.should_request(ip("10.0.0.9"), now));
        assert!(!rt.arp.should_request(ip("10.0.0.9"), now));
        assert!(rt.arp.should_request(ip("10.0.0.9"), now + Duration::from_secs(2)));
        assert!(rt.arp.should_request(ip("10.0.0.8"), now));
    }

    #[test]
    fn v6_rib_longest_prefix() {
        let mut rib = V6Rib::default();
        rib.install(Route6 {
            prefix: crate::packet::parse_ip6("2001:db8::").unwrap(),
            len: 32,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: Some(1),
            admin_distance: 0,
            metric: 0,
            protocol: "C",
        });
        rib.install(Route6 {
            prefix: crate::packet::parse_ip6("2001:db8:1::").unwrap(),
            len: 48,
            vrf: "default".to_string(),
            next_hop: Some(crate::packet::parse_ip6("fe80::2").unwrap()),
            out_if: Some(2),
            admin_distance: 1,
            metric: 0,
            protocol: "S",
        });
        let dst = crate::packet::parse_ip6("2001:db8:1::5").unwrap();
        assert_eq!(rib.lookup(dst, "default").unwrap().len, 48);
        assert_eq!(
            rib.lookup(crate::packet::parse_ip6("2001:db8:2::1").unwrap(), "default")
                .unwrap()
                .len,
            32
        );
    }

    #[test]
    fn own_addresses_include_loopback_and_broadcast() {
        let mut rt = Router::with_test_ports(Flavour::Eos, 1);
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        rt.loopbacks.push(Loopback {
            index: 0,
            ipv4: Some((ip("1.1.1.1"), 32)),
            ipv6: Vec::new(),
            admin_up: true,
            last_change: Instant::now(),
            description: None,
        });
        assert!(rt.is_our_ipv4(ip("10.0.0.1")).is_some());
        assert!(rt.is_our_ipv4(ip("1.1.1.1")).is_some());
        assert!(rt.is_our_ipv4(ip("10.0.0.2")).is_none());
        assert!(rt.is_broadcast_ipv4(ip("10.0.0.3"))); // /30 broadcast
        assert!(rt.is_broadcast_ipv4(u32::MAX));
        assert!(!rt.is_broadcast_ipv4(ip("10.0.0.2")));
    }
}
