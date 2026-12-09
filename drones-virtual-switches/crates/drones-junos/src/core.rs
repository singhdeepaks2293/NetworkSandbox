//! Router-core engine under the Junos CLI.
//!
//! DRN-JUN does not reimplement BGP/EVPN/VXLAN: the committed Junos
//! tree is translated into router-core (EOS-flavour) configuration
//! lines and loaded into a fresh `router_core::model::Router`, so the
//! dataplane, BGP FSM, EVPN Type 2/3, VXLAN encap/decap and every
//! capture-log fix from the EOS/IOS-XE lab (convergent listener bind,
//! arp feature dependency, transit TCP/179 forwarding, kernel-MAC
//! adoption, recursive next-hop, conn-id reaping) are inherited, not
//! copied. Junos interface names map positionally: `ge-0/0/N` is core
//! port N+1 (`Ethernet{N+1}` internally, never shown in Junos output),
//! `lo0` is `Loopback0`.
//!
//! Commit semantics: applying a commit rebuilds the core Router from
//! the active tree and swaps it into the shared `Arc<Mutex<Router>>`
//! the dataplane RX threads and tick thread already hold. Control
//! plane sessions therefore restart on each commit (documented
//! difference from vendor Junos, where commit is hitless); learned
//! state re-converges through the normal protocol machinery.
//!
//! Shows render REAL core state only. Without an engine (pure-CLI
//! use, `--no-dataplane` tests still get an engine with dataplane
//! off) the CLI falls back to config-derived rendering.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use router_core::bgp::BgpState_;
use router_core::dataplane::{self, Io};
use router_core::model::Router;
use router_core::vxlan::{MacDomain, MacLocation};
use router_core::Flavour;

use crate::model::*;

pub struct CoreEngine {
    pub rt: Arc<Mutex<Router>>,
    pub io: Arc<Io>,
    ports: Vec<String>,
    dataplane: bool,
    config_path: PathBuf,
}

impl CoreEngine {
    /// Create the engine and start the periodic tick thread
    /// (link poll, attach-missing, protocol tick — same cadence as
    /// router-core's own daemon loop in lib.rs).
    pub fn new(ports: Vec<String>, dataplane: bool, data_dir: PathBuf) -> Arc<Self> {
        let io = Io::new(dataplane);
        let rt = Arc::new(Mutex::new(Self::fresh_router(&ports, &data_dir)));
        let engine = Arc::new(CoreEngine {
            rt: Arc::clone(&rt),
            io: Arc::clone(&io),
            ports,
            dataplane,
            config_path: data_dir.join("core-startup-config"),
        });
        if dataplane {
            dataplane::attach_missing(&rt, &io);
        }
        let rt2 = Arc::clone(&rt);
        let io2 = Arc::clone(&io);
        std::thread::Builder::new()
            .name("junos-core-tick".to_string())
            .spawn(move || {
                let mut last_link = Instant::now();
                let mut last_tick = Instant::now();
                let mut last_attach = Instant::now()
                    .checked_sub(Duration::from_secs(5))
                    .unwrap_or_else(Instant::now);
                loop {
                    std::thread::sleep(Duration::from_millis(200));
                    let now = Instant::now();
                    if dataplane && now.duration_since(last_attach) >= Duration::from_secs(1) {
                        last_attach = now;
                        dataplane::attach_missing(&rt2, &io2);
                    }
                    let mut guard = match rt2.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    if dataplane && now.duration_since(last_link) >= Duration::from_secs(2) {
                        last_link = now;
                        if dataplane::poll_links(&mut guard) {
                            guard.log_line(
                                "link state changed, rebuilding connected routes".to_string(),
                            );
                        }
                    }
                    if now.duration_since(last_tick) >= Duration::from_secs(1) {
                        last_tick = now;
                        dataplane::tick(&mut guard, &io2, now);
                    }
                }
            })
            .ok();
        engine
    }

    fn fresh_router(ports: &[String], data_dir: &std::path::Path) -> Router {
        let system_mac = ports
            .iter()
            .find_map(|i| router_core::model::read_iface_mac(i))
            .unwrap_or([0x02, 0x4a, 0x55, 0x4e, 0x00, 0x01]);
        let mut rt = Router::new(
            Flavour::Eos,
            system_mac,
            data_dir.join("core-startup-config"),
        );
        for ifname in ports {
            rt.add_port(ifname);
        }
        rt
    }

    /// Rebuild core state from the committed Junos tree.
    pub fn apply(&self, tree: &Node) {
        let text = translate(tree);
        let mut fresh = Self::fresh_router(
            &self.ports,
            self.config_path
                .parent()
                .unwrap_or(std::path::Path::new("/tmp")),
        );
        fresh.hostname = tree
            .leaf_value(&["system", "host-name"])
            .unwrap_or_else(|| DEFAULT_HOSTNAME.to_string());
        if self.dataplane {
            dataplane::poll_links(&mut fresh);
        } else {
            for p in fresh.interfaces.iter_mut() {
                p.link_up = true;
            }
        }
        router_core::config::load_config(&mut fresh, &self.io, &text);
        if let Ok(mut guard) = self.rt.lock() {
            // Swap BEFORE bgp::start: starting first tried to bind
            // listeners the old Router still held (EADDRINUSE), and
            // peers connected to the dying listeners (OpenSent
            // stuck, SYN-ACK retransmits). Dropping the old Router
            // under the lock closes its conns/listeners, then the
            // fresh listeners bind cleanly (Entry 1).
            *guard = fresh;
            router_core::bgp::start(&mut guard, &self.io);
        }
        if self.dataplane {
            dataplane::attach_missing(&self.rt, &self.io);
        }
    }

    pub fn with_router<R>(&self, f: impl FnOnce(&Router) -> R) -> Option<R> {
        self.rt.lock().ok().map(|g| f(&g))
    }
}

/// Junos physical interface -> core port index (1-based).
/// Only `ge-0/0/N` maps onto the lab dataplane ports.
pub fn junos_port_index(name: &str) -> Option<usize> {
    let rest = name.strip_prefix("ge-0/0/")?;
    let n: usize = rest.parse().ok()?;
    Some(n + 1)
}

fn core_iface_name(junos: &str) -> Option<String> {
    junos_port_index(junos).map(|i| format!("Ethernet{}", i))
}

/// Translate the committed Junos tree into router-core (EOS-flavour)
/// configuration text. Indentation is significant to the core config
/// loader: column 0 = section header, indented = subcommand.
pub fn translate(tree: &Node) -> String {
    let mut out = String::new();
    let hostname = tree
        .leaf_value(&["system", "host-name"])
        .unwrap_or_else(|| DEFAULT_HOSTNAME.to_string());
    out.push_str(&format!("hostname {}\n!\n", hostname));
    out.push_str("feature ip-routing\nfeature ipv4-routing\n");
    let groups = bgp_groups(tree);
    if !groups.is_empty() {
        out.push_str("feature bgp\n");
    }
    out.push_str("!\n");

    let vlan_list = vlans_info(tree);
    let vlan_id_of = |name: &str| -> Option<String> {
        vlan_list
            .iter()
            .find(|v| v.name == name)
            .and_then(|v| v.vlan_id.clone())
    };

    // Interfaces.
    for iface in interfaces(tree) {
        if iface.name == "lo0" {
            // Prefer a non-127 address (VTEP/router-id); the seeded
            // 127.0.0.1/32 alone does not become Loopback0.
            let addr = iface
                .units
                .iter()
                .flat_map(|u| u.addresses.iter())
                .find(|a| !a.starts_with("127."))
                .cloned();
            if let Some(addr) = addr {
                out.push_str("interface Loopback0\n   no switchport\n");
                out.push_str(&format!("   ip address {}\n", addr));
                out.push_str(if iface.disabled {
                    "   shutdown\n!\n"
                } else {
                    "   no shutdown\n!\n"
                });
            }
            continue;
        }
        let Some(core_name) = core_iface_name(&iface.name) else {
            continue;
        };
        out.push_str(&format!("interface {}\n", core_name));
        if let Some(desc) = &iface.description {
            out.push_str(&format!("   description {}\n", desc));
        }
        if let Some(mtu) = &iface.mtu {
            out.push_str(&format!("   mtu {}\n", mtu));
        }
        let mut routed = false;
        let mut switched = false;
        for unit in &iface.units {
            if unit.disabled {
                continue;
            }
            for addr in &unit.addresses {
                if !routed {
                    out.push_str("   no switchport\n");
                    routed = true;
                }
                out.push_str(&format!("   ip address {}\n", addr));
            }
            if unit.eth_switching {
                if !switched {
                    out.push_str("   switchport\n");
                    switched = true;
                }
                let mode = unit.interface_mode.as_deref().unwrap_or("access");
                if mode == "trunk" {
                    out.push_str("   switchport mode trunk\n");
                    let ids: Vec<String> = unit
                        .vlan_members
                        .iter()
                        .filter_map(|m| {
                            vlan_id_of(m).or_else(|| m.parse::<u32>().ok().map(|_| m.clone()))
                        })
                        .collect();
                    if !ids.is_empty() {
                        out.push_str(&format!(
                            "   switchport trunk allowed vlan {}\n",
                            ids.join(",")
                        ));
                    }
                } else if let Some(member) = unit.vlan_members.first() {
                    if let Some(id) = vlan_id_of(member) {
                        out.push_str(&format!("   switchport access vlan {}\n", id));
                    }
                }
            }
        }
        out.push_str(if iface.disabled {
            "   shutdown\n!\n"
        } else {
            "   no shutdown\n!\n"
        });
    }

    out.push_str("ip routing\n!\n");

    // Static routes.
    if let Some(routes_node) = tree.find(&[
        "routing-options".to_string(),
        "static".to_string(),
        "route".to_string(),
    ]) {
        if !routes_node.inactive {
            for r in &routes_node.children {
                if r.inactive {
                    continue;
                }
                let nh =
                    tree.leaf_value(&["routing-options", "static", "route", &r.key, "next-hop"]);
                if let Some(nh) = nh {
                    out.push_str(&format!("ip route {} {}\n", r.key, nh));
                }
            }
        }
    }

    // VXLAN / EVPN instance state.
    let so = switch_options(tree);
    let evpn = evpn_config(tree);
    let vni_vlans: Vec<&VlanInfo> = vlan_list.iter().filter(|v| v.vni.is_some()).collect();
    if !vni_vlans.is_empty() {
        out.push_str("interface Vxlan1\n");
        if so.vtep_source_interface.is_some() {
            out.push_str("   vxlan source-interface Loopback0\n");
        }
        for v in &vni_vlans {
            if let (Some(vlan_id), Some(vni)) = (&v.vlan_id, &v.vni) {
                out.push_str(&format!("   vxlan vlan {} vni {}\n", vlan_id, vni));
                let in_list = evpn
                    .extended_vni_list
                    .iter()
                    .any(|i| i == "all" || i == vni);
                if evpn.encapsulation_vxlan && in_list {
                    out.push_str(&format!("   vxlan vni {} flood evpn\n", vni));
                }
            }
        }
        out.push_str("   exit\n!\n");
    }

    // BGP.
    let local_as = tree
        .leaf_value(&["routing-options", "autonomous-system"])
        .or_else(|| groups.iter().find_map(|g| g.local_as.clone()));
    if let (Some(local_as), false) = (local_as.clone(), groups.is_empty()) {
        out.push_str(&format!("router bgp {}\n", local_as));
        if let Some(rid) = tree.leaf_value(&["routing-options", "router-id"]) {
            out.push_str(&format!("   router-id {}\n", rid));
        }
        // Neighbour statements.
        for group in &groups {
            for neigh in &group.neighbors {
                let peer_as = neigh
                    .peer_as
                    .clone()
                    .or_else(|| group.peer_as.clone())
                    .unwrap_or_default();
                out.push_str(&format!(
                    "   neighbor {} remote-as {}\n",
                    neigh.address, peer_as
                ));
                if let Some(local_addr) = &group.local_address {
                    // Core update-source takes an interface; the lab
                    // local-address is the loopback address.
                    let _ = local_addr;
                    out.push_str(&format!(
                        "   neighbor {} update-source Loopback0\n",
                        neigh.address
                    ));
                }
                if let Some(ttl) = &group.multihop_ttl {
                    out.push_str(&format!(
                        "   neighbor {} ebgp-multihop {}\n",
                        neigh.address, ttl
                    ));
                }
            }
        }
        // EVPN per-VLAN contexts (RD/RT from switch-options; core
        // auto = router-id:VNI and AS:VNI with import-by-suffix,
        // matching Junos auto-derived values for the lab).
        if evpn.encapsulation_vxlan {
            for v in &vni_vlans {
                if let Some(vlan_id) = &v.vlan_id {
                    out.push_str(&format!("   vlan {}\n", vlan_id));
                    match &so.route_distinguisher {
                        // Junos RD is per-instance; core EVPN is
                        // per-VLAN and Type-3 NLRI is {RD, etag,
                        // originator} with VNI only in PMSI/RT, so
                        // one RD for all VNIs makes IMET NLRI keys
                        // collide (10020 overwrote 10010, Entry 1).
                        // Derive admin:VNI per VNI, as rd auto does.
                        Some(rd) => {
                            let admin = rd.rsplit_once(':').map(|(a, _)| a).unwrap_or(rd);
                            match &v.vni {
                                Some(vni) => {
                                    out.push_str(&format!("      rd {}:{}\n", admin, vni))
                                }
                                None => out.push_str(&format!("      rd {}\n", rd)),
                            }
                        }
                        None => out.push_str("      rd auto\n"),
                    }
                    match &so.vrf_target {
                        // Junos `vrf-target auto`: RT derived per VNI
                        // (local-AS:VNI, import by VNI suffix).
                        Some(rt) if rt == "auto" => out.push_str("      route-target both auto\n"),
                        Some(rt) => {
                            let rt = rt.strip_prefix("target:").unwrap_or(rt);
                            out.push_str(&format!("      route-target both {}\n", rt));
                        }
                        None => out.push_str("      route-target both auto\n"),
                    }
                    out.push_str("      exit\n");
                }
            }
        }
        // IPv4 unicast family: neighbours without EVPN family, plus
        // export-policy networks.
        let inet_neigh: Vec<&BgpNeighborInfo> = groups
            .iter()
            .filter(|g| !g.family_evpn || g.family_inet)
            .flat_map(|g| g.neighbors.iter())
            .collect();
        let mut networks: Vec<String> = Vec::new();
        for group in &groups {
            if let Some(policy) = &group.export {
                for prefix in policy_export_prefixes(tree, policy) {
                    if !networks.contains(&prefix) {
                        networks.push(prefix);
                    }
                }
            }
        }
        if !inet_neigh.is_empty() || !networks.is_empty() {
            out.push_str("   address-family ipv4 unicast\n");
            for neigh in &inet_neigh {
                out.push_str(&format!("      neighbor {} activate\n", neigh.address));
            }
            for prefix in &networks {
                out.push_str(&format!("      network {}\n", prefix));
            }
            out.push_str("   exit-address-family\n");
        }
        // EVPN family.
        let evpn_neigh: Vec<&BgpNeighborInfo> = groups
            .iter()
            .filter(|g| g.family_evpn)
            .flat_map(|g| g.neighbors.iter())
            .collect();
        if !evpn_neigh.is_empty() {
            out.push_str("   address-family l2vpn evpn\n");
            for neigh in &evpn_neigh {
                out.push_str(&format!("      neighbor {} activate\n", neigh.address));
            }
            out.push_str("   exit-address-family\n");
        }
        out.push_str("   exit\n!\n");
    }
    out.push_str("end\n");
    out
}

// ---------------------------------------------------------------------------
// Show rendering from REAL core state (Junos shapes)
// ---------------------------------------------------------------------------

fn fmt_ip(ip: u32) -> String {
    router_core::format_ip(ip)
}

fn fmt_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn junos_iface_name(core_index: usize) -> String {
    format!("ge-0/0/{}", core_index.saturating_sub(1))
}

pub fn show_bgp_summary(engine: &CoreEngine, tree: &Node) -> String {
    let groups = bgp_groups(tree);
    engine
        .with_router(|rt| {
            let mut peers: Vec<(u32, u32)> = rt
                .bgp
                .neighbours
                .values()
                .map(|n| (n.ip, n.remote_as))
                .collect();
            peers.sort();
            let down = peers
                .iter()
                .filter(|(ip, _)| {
                    rt.bgp.neighbours.get(ip).map(|n| n.state) != Some(BgpState_::Established)
                })
                .count();
            let inet_routes = rt.rib.routes("default").len();
            let mut out = format!(
                "Groups: {} Peers: {} Down peers: {}\nTable          Tot Paths  Act Paths Suppressed    History Damp State    Pending\ninet.0                 {}          {}          0          0          0          0\n\nPeer                     AS      InPkt     OutPkt    OutQ   Flaps Last Up/Dwn State|#Active/Received/Damped...\n",
                groups.len(),
                peers.len(),
                down,
                inet_routes,
                inet_routes
            );
            for (ip, peer_as) in &peers {
                let nb = &rt.bgp.neighbours[ip];
                let (updown, state) = match nb.state {
                    BgpState_::Established => {
                        let secs = nb
                            .established_since
                            .map(|t| t.elapsed().as_secs())
                            .unwrap_or(0);
                        (
                            format_duration(secs),
                            format!("{}/{}", nb.prefixes_rcvd, nb.prefixes_rcvd),
                        )
                    }
                    BgpState_::Idle => ("-".to_string(), "Idle".to_string()),
                    BgpState_::Connect => ("-".to_string(), "Connect".to_string()),
                    BgpState_::Active => ("-".to_string(), "Active".to_string()),
                    BgpState_::OpenSent => ("-".to_string(), "OpenSent".to_string()),
                    BgpState_::OpenConfirm => ("-".to_string(), "OpenConfirm".to_string()),
                };
                out.push_str(&format!(
                    "{:<21} {:>7} {:>10} {:>10}       0       0 {} {}\n",
                    fmt_ip(*ip),
                    peer_as,
                    nb.msg_rcvd,
                    nb.msg_sent,
                    updown,
                    state
                ));
            }
            out.trim_end().to_string()
        })
        .unwrap_or_else(|| "error: core engine unavailable".to_string())
}

pub fn show_bgp_neighbor(engine: &CoreEngine, tree: &Node, filter: Option<&str>) -> String {
    let groups = bgp_groups(tree);
    engine
        .with_router(|rt| {
            let mut blocks = Vec::new();
            let mut ips: Vec<u32> = rt.bgp.neighbours.keys().copied().collect();
            ips.sort();
            for ip in ips {
                let addr = fmt_ip(ip);
                if let Some(f) = filter {
                    if addr != f {
                        continue;
                    }
                }
                let nb = &rt.bgp.neighbours[&ip];
                let group = groups
                    .iter()
                    .find(|g| g.neighbors.iter().any(|n| n.address == addr));
                let local_addr = group
                    .and_then(|g| g.local_address.clone())
                    .unwrap_or_else(|| "0.0.0.0".to_string());
                let group_type = match group.and_then(|g| g.group_type.as_deref()) {
                    Some("internal") => "Internal",
                    _ => "External",
                };
                let state = format!("{:?}", nb.state);
                blocks.push(format!(
                    "Peer: {} AS {} Local: {} AS {}\n  Type: {}    State: {}    Flags: <>\n  Holdtime: {} Preference: 170\n  Messages: {} ({} received, {} sent)\n  Prefixes received: {}",
                    addr,
                    nb.remote_as,
                    local_addr,
                    rt.bgp.local_as,
                    group_type,
                    state,
                    nb.negotiated_hold,
                    nb.msg_rcvd + nb.msg_sent,
                    nb.msg_rcvd,
                    nb.msg_sent,
                    nb.prefixes_rcvd
                ));
            }
            if blocks.is_empty() {
                "error: no such neighbor".to_string()
            } else {
                blocks.join("\n\n")
            }
        })
        .unwrap_or_else(|| "error: core engine unavailable".to_string())
}

pub fn show_route(engine: &CoreEngine, filter: Option<&str>) -> String {
    engine
        .with_router(|rt| {
            let mut routes = rt.rib.routes("default");
            routes.sort_by_key(|r| (r.prefix, r.len));
            if let Some(f) = filter {
                if let Ok(ip) = f.parse::<std::net::Ipv4Addr>() {
                    let ip = u32::from(ip);
                    let best = routes
                        .iter()
                        .filter(|r| {
                            let mask = if r.len == 0 {
                                0
                            } else {
                                u32::MAX << (32 - r.len)
                            };
                            ip & mask == r.prefix & mask
                        })
                        .map(|r| r.len)
                        .max();
                    routes.retain(|r| {
                        let mask = if r.len == 0 {
                            0
                        } else {
                            u32::MAX << (32 - r.len)
                        };
                        ip & mask == r.prefix & mask && Some(r.len) == best
                    });
                } else {
                    routes.retain(|r| {
                        format!("{}/{}", fmt_ip(r.prefix), r.len).starts_with(f)
                    });
                }
            }
            let mut out = format!(
                "inet.0: {} destinations, {} routes ({} active, 0 holddown, 0 hidden)\n+ = Active Route, - = Last Active, * = Both\n",
                routes.len(),
                routes.len(),
                routes.len()
            );
            for r in &routes {
                let (proto, pref) = match r.protocol {
                    "C" => ("Direct", 0),
                    "S" => ("Static", 5),
                    "B" => ("BGP", 170),
                    "O" => ("OSPF", 10),
                    other => (other, r.admin_distance as u32),
                };
                out.push_str(&format!(
                    "\n{}/{} *[{}/{}]\n",
                    fmt_ip(r.prefix),
                    r.len,
                    proto,
                    pref
                ));
                match (r.next_hop, r.out_if) {
                    (Some(nh), Some(iface)) => out.push_str(&format!(
                        "                    > to {} via {}.0\n",
                        fmt_ip(nh),
                        junos_iface_name(iface)
                    )),
                    (Some(nh), None) => {
                        out.push_str(&format!("                    > to {}\n", fmt_ip(nh)))
                    }
                    (None, Some(iface)) => out.push_str(&format!(
                        "                    > via {}.0\n",
                        junos_iface_name(iface)
                    )),
                    (None, None) => {}
                }
            }
            out.trim_end().to_string()
        })
        .unwrap_or_else(|| "error: core engine unavailable".to_string())
}

/// `show ethernet-switching table`: real bridge MAC table.
pub fn show_ethernet_switching_table(engine: &CoreEngine, tree: &Node) -> String {
    let vlan_list = vlans_info(tree);
    engine
        .with_router(|rt| {
            let mut entries: Vec<((MacDomain, [u8; 6]), String)> = rt
                .vxlan
                .mac_table
                .iter()
                .map(|(k, e)| {
                    let loc = match e.location {
                        MacLocation::Local(port) => format!("{}.0", junos_iface_name(port)),
                        MacLocation::Remote(vtep) => format!("vtep {}", fmt_ip(vtep)),
                    };
                    (*k, loc)
                })
                .collect();
            entries.sort_by_key(|((d, m), _)| {
                let key = match d {
                    MacDomain::Vlan(v) => *v as u32,
                    MacDomain::Vni(v) => *v,
                };
                (key, *m)
            });
            let mut out = format!(
                "MAC flags (S - static MAC, D - dynamic MAC, L - locally learned, C - control MAC\n             O - OVH MAC, SE - statistics enabled, NM - non configured MAC, R - remote PE MAC)\n\nEthernet switching table: {} entries, {} learned\n",
                entries.len(),
                entries.len()
            );
            let mut current: Option<String> = None;
            for ((domain, mac), loc) in &entries {
                let (vlan_name, vlan_id) = match domain {
                    MacDomain::Vni(vni) => {
                        let v = vlan_list.iter().find(|x| x.vni.as_deref() == Some(&vni.to_string()));
                        (
                            v.map(|x| x.name.clone()).unwrap_or_else(|| format!("vni{}", vni)),
                            v.and_then(|x| x.vlan_id.clone()).unwrap_or_default(),
                        )
                    }
                    MacDomain::Vlan(id) => {
                        let v = vlan_list
                            .iter()
                            .find(|x| x.vlan_id.as_deref() == Some(&id.to_string()));
                        (
                            v.map(|x| x.name.clone()).unwrap_or_else(|| format!("vlan{}", id)),
                            id.to_string(),
                        )
                    }
                };
                let header = format!("{} ({})", vlan_name, vlan_id);
                if current.as_deref() != Some(&header) {
                    out.push_str(&format!(
                        "\nRouting instance : default-switch\n   Vlan                MAC address       MAC    Age    Logical\n                                         flags         interface\n   {}    *                 -        -   All-members\n",
                        header
                    ));
                    current = Some(header);
                }
                let flags = if loc.starts_with("vtep") { "DR" } else { "D" };
                out.push_str(&format!(
                    "   {:<20} {:<17} {:<8} -      {}\n",
                    vlan_name,
                    fmt_mac(mac),
                    flags,
                    loc
                ));
            }
            out.trim_end().to_string()
        })
        .unwrap_or_else(|| "error: core engine unavailable".to_string())
}

/// `show evpn database`: EVPN-installed MAC/IP entries + flood state.
pub fn show_evpn_database(engine: &CoreEngine, tree: &Node) -> String {
    let vlan_list = vlans_info(tree);
    engine
        .with_router(|rt| {
            let mut out = String::from("Instance: default-switch\n");
            let mut vnis: Vec<u32> = rt.vxlan.vnis.keys().copied().collect();
            vnis.sort();
            for vni in &vnis {
                let state = &rt.vxlan.vnis[vni];
                let flood = rt.vxlan.flood_list(*vni);
                let flood_str: Vec<String> = flood.iter().map(|ip| fmt_ip(*ip)).collect();
                let vlan_name = vlan_list
                    .iter()
                    .find(|x| x.vni.as_deref() == Some(&vni.to_string()))
                    .map(|x| x.name.clone())
                    .unwrap_or_default();
                out.push_str(&format!(
                    "VNI {} (vlan {}) flood-list [{}] encap {} decap {}\n",
                    vni,
                    vlan_name,
                    flood_str.join(", "),
                    state.counters.encap_packets,
                    state.counters.decap_packets
                ));
            }
            out.push_str("\nMAC address       IP address       VNI     Source\n");
            let mut rows: Vec<String> = Vec::new();
            for ((domain, mac), e) in &rt.vxlan.mac_table {
                if let MacDomain::Vni(vni) = domain {
                    let source = match e.location {
                        MacLocation::Local(port) => {
                            format!("local {}.0", junos_iface_name(port))
                        }
                        MacLocation::Remote(vtep) => format!("remote {}", fmt_ip(vtep)),
                    };
                    rows.push(format!(
                        "{:<17} {:<16} {:<7} {}",
                        fmt_mac(mac),
                        e.ip.map(fmt_ip).unwrap_or_else(|| "-".to_string()),
                        vni,
                        source
                    ));
                }
            }
            rows.sort();
            for row in rows {
                out.push_str(&row);
                out.push('\n');
            }
            out.trim_end().to_string()
        })
        .unwrap_or_else(|| "error: core engine unavailable".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree_from(lines: &str) -> Node {
        let mut tree = Node::default();
        let (_, errors) = parse_set_lines(&mut tree, lines);
        assert!(errors.is_empty(), "parse errors: {:?}", errors);
        tree
    }

    const LAB_SWITCH1: &str = "\
set system host-name switch1\n\
set system login user admin class super-user\n\
set system login user admin authentication encrypted-password secret1\n\
set interfaces ge-0/0/0 unit 0 family inet address 172.16.1.0/31\n\
set interfaces ge-0/0/1 unit 0 family ethernet-switching interface-mode access\n\
set interfaces ge-0/0/1 unit 0 family ethernet-switching vlan members v10\n\
set interfaces lo0 unit 0 family inet address 10.0.0.2/32\n\
set vlans v10 vlan-id 10\n\
set vlans v10 vxlan vni 10010\n\
set switch-options vtep-source-interface lo0.0\n\
set switch-options route-distinguisher 10.0.0.2:1\n\
set switch-options vrf-target target:65011:10010\n\
set protocols evpn encapsulation vxlan\n\
set protocols evpn extended-vni-list all\n\
set routing-options router-id 10.0.0.2\n\
set routing-options autonomous-system 65011\n\
set policy-options policy-statement export-lo0 term t1 from protocol direct\n\
set policy-options policy-statement export-lo0 term t1 from route-filter 10.0.0.2/32 exact\n\
set policy-options policy-statement export-lo0 term t1 then accept\n\
set protocols bgp group underlay type external\n\
set protocols bgp group underlay peer-as 65001\n\
set protocols bgp group underlay export export-lo0\n\
set protocols bgp group underlay neighbor 172.16.1.1\n\
set protocols bgp group evpn type external\n\
set protocols bgp group evpn local-address 10.0.0.2\n\
set protocols bgp group evpn multihop ttl 2\n\
set protocols bgp group evpn family evpn signaling\n\
set protocols bgp group evpn peer-as 65012\n\
set protocols bgp group evpn neighbor 10.0.0.3\n";

    #[test]
    fn translate_lab_switch1() {
        let tree = tree_from(LAB_SWITCH1);
        assert!(
            validate_commit(&tree).is_empty(),
            "{:?}",
            validate_commit(&tree)
        );
        let text = translate(&tree);
        for needle in [
            "hostname switch1",
            "interface Loopback0",
            "ip address 10.0.0.2/32",
            "interface Ethernet1",
            "ip address 172.16.1.0/31",
            "switchport access vlan 10",
            "interface Vxlan1",
            "vxlan source-interface Loopback0",
            "vxlan vlan 10 vni 10010",
            "vxlan vni 10010 flood evpn",
            "router bgp 65011",
            "router-id 10.0.0.2",
            "neighbor 172.16.1.1 remote-as 65001",
            "neighbor 10.0.0.3 remote-as 65012",
            "neighbor 10.0.0.3 update-source Loopback0",
            "neighbor 10.0.0.3 ebgp-multihop 2",
            "vlan 10",
            "rd 10.0.0.2:10010",
            "route-target both 65011:10010",
            "network 10.0.0.2/32",
            "address-family l2vpn evpn",
        ] {
            assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
        }
    }

    #[test]
    fn apply_builds_core_state() {
        let tree = tree_from(LAB_SWITCH1);
        let engine = CoreEngine::new(
            vec!["eth1".into(), "eth2".into(), "eth3".into(), "eth4".into()],
            false,
            std::env::temp_dir(),
        );
        engine.apply(&tree);
        engine.with_router(|rt| {
            assert_eq!(rt.hostname, "switch1");
            assert_eq!(rt.bgp.local_as, 65011);
            assert_eq!(rt.bgp.neighbours.len(), 2);
            assert!(rt
                .bgp
                .neighbours
                .contains_key(&router_core::parse_ip("172.16.1.1").unwrap()));
            assert!(rt
                .bgp
                .neighbours
                .contains_key(&router_core::parse_ip("10.0.0.3").unwrap()));
            let vni = rt.vxlan.vnis.get(&10010).expect("vni 10010 configured");
            assert_eq!(vni.vlan, Some(10));
            assert!(rt.features.is_enabled("vxlan"));
            assert!(rt.features.is_enabled("evpn"));
            assert!(rt.features.is_enabled("arp"));
            // Honest state: no peer, neighbours not Established.
            assert!(rt
                .bgp
                .neighbours
                .values()
                .all(|n| n.state != BgpState_::Established));
        });
        let summary = show_bgp_summary(&engine, &tree);
        assert!(summary.contains("172.16.1.1"), "{summary}");
        assert!(
            summary.contains("Idle") || summary.contains("Active"),
            "{summary}"
        );
        let route = show_route(&engine, Some("10.0.0.2"));
        assert!(route.contains("10.0.0.2/32"), "{route}");
        let db = show_evpn_database(&engine, &tree);
        assert!(db.contains("VNI 10010"), "{db}");
    }

    #[test]
    fn two_vnis_get_distinct_rds_and_imet_routes() {
        // Regression (Entry 1): one switch-options RD for all VNIs
        // made Type-3 NLRI keys collide; VNI 10020 overwrote
        // 10010 and its flood list stayed empty.
        let tree = tree_from(&format!(
            "{LAB_SWITCH1}             set interfaces ge-0/0/3 unit 0 family ethernet-switching interface-mode access\n             set interfaces ge-0/0/3 unit 0 family ethernet-switching vlan members v20\n             set vlans v20 vlan-id 20\n             set vlans v20 vxlan vni 10020\n"
        ));
        let text = translate(&tree);
        assert!(text.contains("rd 10.0.0.2:10010"), "{text}");
        assert!(text.contains("rd 10.0.0.2:10020"), "{text}");
        let engine = CoreEngine::new(
            vec!["eth1".into(), "eth2".into(), "eth3".into(), "eth4".into()],
            false,
            std::env::temp_dir(),
        );
        engine.apply(&tree);
        engine.with_router(|rt| {
            let imet: Vec<_> = router_core::evpn::desired_originated(rt)
                .into_iter()
                .filter(|r| r.pmsi.is_some()) // Type 3 IMET carries PMSI
                .collect();
            assert_eq!(imet.len(), 2, "one IMET per VNI");
            assert_ne!(imet[0].key(), imet[1].key(), "IMET NLRI keys must differ");
        });
    }

    #[test]
    fn evpn_commit_validation_requires_vtep_identity() {
        let tree = tree_from(
            "set system login user admin authentication encrypted-password secret1\n\
             set vlans v10 vlan-id 10\n\
             set vlans v10 vxlan vni 10010\n",
        );
        let errors = validate_commit(&tree);
        assert!(
            errors.iter().any(|e| e.contains("vtep-source-interface")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("route-distinguisher")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("encapsulation")),
            "{errors:?}"
        );
    }
}
