//! Router runtime state: config + live protocol state + tick loop.
//!
//! `RouterState` is the single shared object behind every CLI session, the
//! SNMP agent and the SSH server. The tick loop (1 s) refreshes the
//! neighbour registry, advances OSPF/BGP state machines, recomputes the RIB
//! and republishes our registry entry.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::bgp::{BgpNbrState, BgpState};
use crate::flavour::{BgpAdKind, Flavour};
use crate::model::{Config, Interface};
use crate::neighbours::{self, RegBgp, RegIface, RegOspf, RegistryEntry};
use crate::net;
use crate::ospf::{OspfNbr, OspfState};
use crate::rib::{Proto, Rib, Route};
use crate::syslog::{self, Syslog};

#[derive(Clone, Debug)]
pub struct LldpNbr {
    pub local_iface: String,
    pub device_id: String,
    pub port_id: String,
    pub ttl: u32,
    pub capabilities: String,
}

#[derive(Clone, Debug)]
pub struct CdpNbr {
    pub device_id: String,
    pub local_iface: String,
    pub holdtime: u32,
    pub capability: String,
    pub platform: String,
    pub port_id: String,
}

#[derive(Clone, Debug, Default)]
pub struct SnmpCounters {
    pub packets_in: u64,
    pub bad_version: u64,
    pub unknown_community: u64,
    pub bad_community_use: u64,
    pub encoding_errors: u64,
    pub vars_requested: u64,
    pub vars_altered: u64,
    pub get_requests: u64,
    pub getnext_requests: u64,
    pub set_requests: u64,
    pub packets_out: u64,
    pub too_big: u64,
    pub no_such_name: u64,
    pub bad_value: u64,
    pub general_errors: u64,
    pub responses: u64,
    pub traps: u64,
}

pub struct RouterState {
    pub flavour: Flavour,
    pub config: Config,
    pub data_dir: PathBuf,
    pub registry_dir: PathBuf,
    /// Timer acceleration for lab/test use (1.0 = real time). Read from
    /// `DRONES_TIMER_SCALE` at startup.
    pub timer_scale: f64,
    pub started: Instant,
    pub started_unix: u64,
    pub ospf_nbrs: Vec<OspfNbr>,
    pub bgp_nbrs: Vec<BgpNbrState>,
    pub peers: Vec<RegistryEntry>,
    pub rib: Rib,
    pub logs: Syslog,
    pub snmp: SnmpCounters,
    pub mac: String,
    pub serial: String,
    pub lldp_inserts: u64,
    pub lldp_deletes: u64,
    pub lldp_drops: u64,
    pub lldp_ageouts: u64,
    /// Last-seen LLDP neighbour count, for the inserts counter.
    last_lldp_count: usize,
    /// Text of the loaded startup-config (for `show startup-config`).
    pub config_startup_text: Option<String>,
    /// Uptime at boot for `show version` continuity across restarts is not
    /// kept; uptime is since process start (honest).
    pub snmp_port: u16,
}

impl RouterState {
    pub fn new(
        flavour: Flavour,
        config: Config,
        data_dir: PathBuf,
        registry_dir: PathBuf,
        timer_scale: f64,
        snmp_port: u16,
    ) -> RouterState {
        let started_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // Deterministic-but-unique-ish MAC/serial derived from the data dir
        // path hash (stable across restarts of the same data dir).
        let seed = {
            let mut h: u64 = 0xcbf29ce484222325;
            for b in data_dir.to_string_lossy().as_bytes() {
                h ^= *b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            h
        };
        let mac = format!(
            "001c.73{:02x}.{:04x}",
            (seed >> 16) & 0xff,
            seed & 0xffff
        );
        let serial = format!(
            "DRN{}{:06}",
            match flavour {
                Flavour::Eos => "7050X",
                Flavour::Iosxe => "9300",
            },
            seed % 1_000_000
        );
        let mut st = RouterState {
            flavour,
            config,
            data_dir,
            registry_dir,
            timer_scale,
            started: Instant::now(),
            started_unix,
            ospf_nbrs: Vec::new(),
            bgp_nbrs: Vec::new(),
            peers: Vec::new(),
            rib: Rib::new(),
            logs: Syslog::new(65536),
            snmp: SnmpCounters::default(),
            mac,
            serial,
            lldp_inserts: 0,
            lldp_deletes: 0,
            lldp_drops: 0,
            lldp_ageouts: 0,
            last_lldp_count: 0,
            config_startup_text: None,
            snmp_port,
        };
        st.sync_bgp_state();
        st.compute_rib();
        st
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    /// Log an event into the buffer and, if a syslog host is configured,
    /// send it there (best effort).
    pub fn log(&mut self, facility: &str, severity: u8, mnemonic: &str, text: &str) {
        let entry = syslog::now_entry(facility, severity, mnemonic, text);
        let line = match self.flavour {
            Flavour::Eos => syslog::format_eos(&entry, &self.config.hostname),
            Flavour::Iosxe => syslog::format_ios(&entry),
        };
        self.logs.push(entry);
        for (host, port, _vrf) in self.config.logging.hosts.clone() {
            syslog::send_udp(&host, port, &line);
        }
    }

    // -- router-id selection -------------------------------------------------

    /// OSPF router ID: configured `router-id` -> active loopback IP ->
    /// highest interface IP.
    pub fn ospf_router_id(&self, process_id: u32) -> Ipv4Addr {
        if let Some(p) = self.config.ospf_process(process_id) {
            if let Some(rid) = p.router_id {
                return rid;
            }
        }
        self.auto_router_id()
    }

    pub fn bgp_router_id(&self) -> Ipv4Addr {
        if let Some(b) = &self.config.bgp {
            if let Some(rid) = b.router_id {
                return rid;
            }
        }
        self.auto_router_id()
    }

    pub fn auto_router_id(&self) -> Ipv4Addr {
        // Highest loopback IP, else highest interface IP, else 0.0.0.0.
        let mut best: Option<Ipv4Addr> = None;
        for i in &self.config.interfaces {
            if !i.admin_up {
                continue;
            }
            if let Some((a, _)) = i.primary_addr() {
                if i.kind == crate::model::IfKind::Loopback {
                    best = Some(match best {
                        Some(b) if b > a => b,
                        _ => a,
                    });
                }
            }
        }
        if best.is_none() {
            for i in &self.config.interfaces {
                if !i.admin_up {
                    continue;
                }
                if let Some((a, _)) = i.primary_addr() {
                    best = Some(match best {
                        Some(b) if b > a => b,
                        _ => a,
                    });
                }
            }
        }
        best.unwrap_or(Ipv4Addr::new(0, 0, 0, 0))
    }

    /// Is this interface covered by an OSPF network statement of `process`?
    /// Returns the area (or the interface's explicit `ip ospf area`).
    pub fn ospf_area_for_iface(&self, process_id: u32, iface: &Interface) -> Option<String> {
        if let Some(a) = &iface.ospf.area {
            return Some(a.clone());
        }
        let p = self.config.ospf_process(process_id)?;
        let (addr, _) = iface.primary_addr()?;
        for (n, len, area) in &p.networks {
            if net::in_prefix(addr, *n, *len) {
                return Some(area.clone());
            }
        }
        None
    }

    // -- tick -----------------------------------------------------------------

    /// One tick (1 real second). Refreshes peers, advances state machines,
    /// recomputes the RIB, republishes the registry entry.
    pub fn tick(&mut self) {
        self.peers = neighbours::load_all(&self.registry_dir, &self.config.hostname);
        self.tick_ospf();
        self.tick_bgp();
        self.compute_rib();
        self.update_lldp_stats();
        let entry = self.build_registry_entry();
        let _ = neighbours::publish(&self.registry_dir, &entry);
    }

    fn tick_ospf(&mut self) {
        // Collect (process, iface, local addr, area, hello, dead, network)
        // for every OSPF-enabled interface.
        struct Ctx {
            process: u32,
            iface: String,
            addr: Ipv4Addr,
            area: String,
            hello: u32,
            dead: u32,
            network: String,
            pri: u8,
        }
        let mut ctxs: Vec<Ctx> = Vec::new();
        let processes: Vec<u32> = self.config.ospf.iter().map(|p| p.id).collect();
        for pid in processes {
            let proc = self.config.ospf_process(pid).unwrap().clone();
            for iface in self.config.interfaces.clone() {
                if iface.subif.is_some() {
                    continue; // OSPF on subinterfaces is out of v1 scope
                }
                if !iface.admin_up || iface.primary_addr().is_none() {
                    continue;
                }
                if iface.ospf.disabled {
                    continue;
                }
                let area = match self.ospf_area_for_iface(pid, &iface) {
                    Some(a) => a,
                    None => continue,
                };
                if proc.passive.iter().any(|p| p == &iface.name) {
                    continue;
                }
                let (addr, _) = iface.primary_addr().unwrap();
                let network = iface
                    .ospf
                    .network
                    .clone()
                    .unwrap_or_else(|| "broadcast".to_string());
                ctxs.push(Ctx {
                    process: pid,
                    iface: iface.name.clone(),
                    addr,
                    area,
                    hello: iface.ospf.hello.unwrap_or(10),
                    dead: iface.ospf.dead.unwrap_or(40),
                    network,
                    pri: iface.ospf.priority.unwrap_or(1),
                });
            }
        }
        let local_id = self.auto_router_id();
        let timer_scale = self.timer_scale;
        for ctx in ctxs {
            // Find matching peer hellos: same subnet, same area, same
            // hello/dead, compatible network type.
            let mut matched: Vec<&RegOspf> = Vec::new();
            for peer in &self.peers {
                for po in &peer.ospf {
                    if po.area != ctx.area {
                        continue;
                    }
                    if po.hello != ctx.hello || po.dead != ctx.dead {
                        continue;
                    }
                    if po.network != ctx.network {
                        continue;
                    }
                    if !same_subnet(po.addr, ctx.addr, &self.config, &ctx.iface) {
                        continue;
                    }
                    matched.push(po);
                }
            }
            let my_rid = self.ospf_router_id(ctx.process);
            let mut pending_logs: Vec<String> = Vec::new();
            for po in matched {
                let idx = self.ospf_nbrs.iter().position(|n| {
                    n.process_id == ctx.process && n.iface == ctx.iface && n.id == po.router_id
                });
                let mut msg: Option<String> = None;
                {
                    let nbr = match idx {
                        Some(i) => &mut self.ospf_nbrs[i],
                        None => {
                            let n = OspfNbr::new(
                                po.router_id,
                                1,
                                po.addr,
                                &ctx.iface,
                                ctx.process,
                                &ctx.area,
                                ctx.dead,
                                my_rid,
                                ctx.addr,
                            );
                            self.ospf_nbrs.push(n);
                            let i = self.ospf_nbrs.len() - 1;
                            &mut self.ospf_nbrs[i]
                        }
                    };
                    let was_full = nbr.state == OspfState::Full;
                    let changed = nbr.tick(true, ctx.hello, ctx.dead, timer_scale);
                    if changed && nbr.state == OspfState::Full && !was_full {
                        // DR/BDR election among local + peer router IDs.
                        let cands = vec![(my_rid, ctx.pri), (po.router_id, 1u8)];
                        nbr.elect_dr_bdr(&cands, my_rid);
                        msg = Some(format!(
                            "Neighbor {} on {}: Full -> Full (DR/BDR elected)",
                            po.router_id, ctx.iface
                        ));
                    } else if changed {
                        msg = Some(format!(
                            "Neighbor {} on {}: state {}",
                            po.router_id,
                            ctx.iface,
                            nbr.state.as_str()
                        ));
                    }
                }
                if let Some(m) = msg {
                    pending_logs.push(m);
                }
            }
            for m in pending_logs {
                self.log("OSPF", 5, "ADJCHG", &m);
            }
            // Neighbours with no hello this tick: tick with peer_present=false.
            let present_ids: Vec<Ipv4Addr> = self
                .peers
                .iter()
                .flat_map(|p| p.ospf.iter().map(|o| o.router_id))
                .collect();
            let mut pending_logs: Vec<String> = Vec::new();
            let mut i = 0;
            while i < self.ospf_nbrs.len() {
                let (changed, was, id, iface, dead_zero) = {
                    let n = &mut self.ospf_nbrs[i];
                    if n.process_id == ctx.process
                        && n.iface == ctx.iface
                        && !present_ids.contains(&n.id)
                    {
                        let was = n.state;
                        let changed = n.tick(false, ctx.hello, ctx.dead, timer_scale);
                        (
                            changed,
                            was,
                            n.id,
                            n.iface.clone(),
                            n.state == OspfState::Down && n.dead_secs == 0,
                        )
                    } else {
                        (false, OspfState::Down, n.id, String::new(), false)
                    }
                };
                if changed && was != OspfState::Down {
                    pending_logs.push(format!(
                        "Neighbor {} on {}: {} -> Down (dead timer expired)",
                        id,
                        iface,
                        was.as_str()
                    ));
                }
                // Drop DOWN neighbours that have been down a while.
                if dead_zero {
                    self.ospf_nbrs.remove(i);
                    continue;
                }
                i += 1;
            }
            for m in pending_logs {
                self.log("OSPF", 5, "ADJCHG", &m);
            }
        }
        let _ = local_id;
    }

    fn tick_bgp(&mut self) {
        let Some(bgp) = self.config.bgp.clone() else {
            return;
        };
        let timer_scale = self.timer_scale;
        let my_id = self.bgp_router_id();
        for ncfg in &bgp.neighbours {
            if ncfg.shutdown {
                continue;
            }
            if !ncfg.activated_v4 {
                // A neighbour that was never activated (EOS default, or
                // explicitly deactivated) stays Idle and exchanges
                // nothing; IOS auto-activates, so this only bites EOS.
                if !self.bgp_nbrs.iter().any(|n| n.addr == ncfg.addr) {
                    self.bgp_nbrs.push(BgpNbrState::new(ncfg.addr, ncfg.remote_as));
                }
                continue;
            }
            // Peer present? A registry peer whose ASN matches remote-as and
            // which lists one of our addresses (or our router ID) as a
            // configured neighbour.
            let mut peer_prefixes = 0u64;
            let mut present = false;
            let local_src = self.bgp_local_source(ncfg.addr);
            for peer in &self.peers {
                for pb in &peer.bgp {
                    if pb.asn != ncfg.remote_as {
                        continue;
                    }
                    if pb.neighbours.iter().any(|a| {
                        Some(*a) == local_src || *a == my_id
                    }) {
                        present = true;
                        peer_prefixes = peer.rib.len() as u64;
                    }
                }
            }
            let idx = self
                .bgp_nbrs
                .iter()
                .position(|n| n.addr == ncfg.addr);
            let (was, new_state, changed) = {
                let nbr = match idx {
                    Some(i) => &mut self.bgp_nbrs[i],
                    None => {
                        self.bgp_nbrs.push(BgpNbrState::new(ncfg.addr, ncfg.remote_as));
                        let i = self.bgp_nbrs.len() - 1;
                        &mut self.bgp_nbrs[i]
                    }
                };
                let was = nbr.state;
                let changed = nbr.tick(present, peer_prefixes, bgp.timers.0, timer_scale);
                (was, nbr.state, changed)
            };
            if changed {
                self.log(
                    "BGP",
                    5,
                    "ADJCHANGE",
                    &format!(
                        "neighbor {} {} -> {}",
                        ncfg.addr,
                        was.as_str(),
                        new_state.as_str()
                    ),
                );
            }
        }
        // Drop state for neighbours no longer configured.
        self.bgp_nbrs
            .retain(|n| bgp.neighbours.iter().any(|c| c.addr == n.addr));
    }

    /// Keep `bgp_nbrs` in sync with configured neighbours (called at boot
    /// and after config changes).
    pub fn sync_bgp_state(&mut self) {
        let Some(bgp) = &self.config.bgp else {
            self.bgp_nbrs.clear();
            return;
        };
        for n in &bgp.neighbours {
            if !self.bgp_nbrs.iter().any(|s| s.addr == n.addr) {
                self.bgp_nbrs.push(BgpNbrState::new(n.addr, n.remote_as));
            }
        }
        self.bgp_nbrs
            .retain(|s| bgp.neighbours.iter().any(|c| c.addr == s.addr));
    }

    /// Source address we would use to reach a BGP neighbour: an interface
    /// address in the same subnet, else our router ID.
    fn bgp_local_source(&self, neighbour: Ipv4Addr) -> Option<Ipv4Addr> {
        for i in &self.config.interfaces {
            if !i.admin_up {
                continue;
            }
            if let Some((a, len)) = i.primary_addr() {
                if net::in_prefix(neighbour, net::network_of(a, len), len) {
                    return Some(a);
                }
            }
        }
        None
    }

    // -- RIB ------------------------------------------------------------------

    pub fn compute_rib(&mut self) {
        let mut rib = Rib::new();
        let flavour = self.flavour;
        // Connected + local.
        for iface in &self.config.interfaces {
            if !iface.admin_up {
                continue;
            }
            let parent_up = match &iface.parent {
                Some(p) => self
                    .config
                    .interface(p)
                    .map(|pi| pi.admin_up)
                    .unwrap_or(false),
                None => true,
            };
            if !iface.oper_up(parent_up) {
                continue;
            }
            for (a, len) in &iface.addrs {
                let net = net::network_of(*a, *len);
                rib.routes.push(Route {
                    prefix: net,
                    len: *len,
                    nexthop: None,
                    iface: Some(iface.name.clone()),
                    proto: Proto::Connected,
                    ad: 0,
                    metric: 0,
                    vrf: iface.vrf.clone().unwrap_or_else(|| "default".to_string()),
                    bgp_kind: None,
                });
                if flavour == Flavour::Iosxe {
                    rib.routes.push(Route {
                        prefix: *a,
                        len: 32,
                        nexthop: None,
                        iface: Some(iface.name.clone()),
                        proto: Proto::Local,
                        ad: 0,
                        metric: 0,
                        vrf: iface.vrf.clone().unwrap_or_else(|| "default".to_string()),
                        bgp_kind: None,
                    });
                }
            }
        }
        // Static.
        for r in &self.config.static_routes {
            rib.routes.push(Route {
                prefix: r.prefix,
                len: r.len,
                nexthop: r.nexthop,
                iface: r.iface.clone(),
                proto: Proto::Static,
                ad: r.distance,
                metric: 0,
                vrf: r.vrf.clone(),
                bgp_kind: None,
            });
        }
        // OSPF: prefixes advertised by FULL neighbours.
        for nbr in self.ospf_nbrs.clone() {
            if nbr.state != OspfState::Full {
                continue;
            }
            let cost = {
                let iface = self.config.interface(&nbr.iface);
                match iface {
                    Some(i) => flavour.ospf_cost(i.speed_mbps, i.ospf.cost),
                    None => 10,
                }
            };
            for peer in &self.peers {
                if !peer.ospf.iter().any(|o| o.router_id == nbr.id) {
                    continue;
                }
                for (p, l, src) in &peer.rib {
                    // Only connected/static prefixes propagate via OSPF
                    // in this model; a prefix the peer advertises purely
                    // because of a BGP `network` statement does not.
                    if src == "bgp" {
                        continue;
                    }
                    // Skip prefixes we already own as connected.
                    if rib.routes.iter().any(|r| {
                        r.proto == Proto::Connected && r.prefix == *p && r.len == *l
                    }) {
                        continue;
                    }
                    rib.routes.push(Route {
                        prefix: *p,
                        len: *l,
                        nexthop: Some(nbr.addr),
                        iface: Some(nbr.iface.clone()),
                        proto: Proto::Ospf,
                        ad: flavour.ospf_ad(),
                        metric: cost + 1,
                        vrf: "default".to_string(),
                        bgp_kind: None,
                    });
                }
            }
        }
        // BGP: prefixes advertised by Established neighbours.
        for nbr in self.bgp_nbrs.clone() {
            if nbr.state != BgpState::Established {
                continue;
            }
            let Some(bgp) = &self.config.bgp else { continue };
            let Some(ncfg) = bgp.neighbours.iter().find(|n| n.addr == nbr.addr) else {
                continue
            };
            if !ncfg.activated_v4 {
                continue;
            }
            let is_ebgp = ncfg.remote_as != bgp.asn;
            let ad = if is_ebgp {
                flavour.bgp_ad(BgpAdKind::EBgp)
            } else {
                flavour.bgp_ad(BgpAdKind::IBgp)
            };
            for peer in &self.peers {
                // The peer is this BGP neighbour when its ASN matches
                // remote-as and it lists one of our addresses (or our
                // router ID) as a configured neighbour — same rule as
                // tick_bgp uses to bring the session up.
                let is_peer = peer.bgp.iter().any(|pb| {
                    pb.asn == ncfg.remote_as
                        && pb
                            .neighbours
                            .iter()
                            .any(|a| Some(*a) == self.bgp_local_source(nbr.addr) || *a == self.bgp_router_id())
                });
                if !is_peer {
                    continue;
                }
                for (p, l, _src) in &peer.rib {
                    if rib.routes.iter().any(|r| {
                        r.proto == Proto::Connected && r.prefix == *p && r.len == *l
                    }) {
                        continue;
                    }
                    rib.routes.push(Route {
                        prefix: *p,
                        len: *l,
                        nexthop: Some(nbr.addr),
                        iface: None,
                        proto: Proto::Bgp,
                        ad,
                        metric: 0,
                        vrf: "default".to_string(),
                        bgp_kind: Some(if is_ebgp { "eBGP" } else { "iBGP" }),
                    });
                }
            }
        }
        self.rib = rib;
    }


    // -- LLDP / CDP neighbours (EMULATED, from the registry) -----------------

    pub fn lldp_neighbours(&self) -> Vec<LldpNbr> {
        let mut out = Vec::new();
        if !self.config.lldp.enabled {
            return out;
        }
        for iface in &self.config.interfaces {
            if !iface.admin_up || !(iface.lldp_tx || iface.lldp_rx) {
                continue;
            }
            let Some((addr, len)) = iface.primary_addr() else {
                continue;
            };
            for peer in &self.peers {
                if !peer.lldp {
                    continue;
                }
                for pi in &peer.ifaces {
                    if !pi.up {
                        continue;
                    }
                    for (pa, plen) in &pi.addrs {
                        if net::network_of(*pa, *plen) == net::network_of(addr, len)
                            || net::in_prefix(*pa, net::network_of(addr, len), len)
                        {
                            out.push(LldpNbr {
                                local_iface: iface.name.clone(),
                                device_id: peer.hostname.clone(),
                                port_id: pi.name.clone(),
                                ttl: self.config.lldp.holdtime,
                                capabilities: "Router".to_string(),
                            });
                        }
                    }
                }
            }
        }
        out
    }

    pub fn cdp_neighbours(&self) -> Vec<CdpNbr> {
        let mut out = Vec::new();
        if !self.config.cdp_enabled || self.flavour != Flavour::Iosxe {
            return out;
        }
        for iface in &self.config.interfaces {
            if !iface.admin_up || !iface.cdp_enable {
                continue;
            }
            let Some((addr, len)) = iface.primary_addr() else {
                continue;
            };
            for peer in &self.peers {
                if !peer.cdp {
                    continue;
                }
                for pi in &peer.ifaces {
                    if !pi.up {
                        continue;
                    }
                    for (pa, _plen) in &pi.addrs {
                        if net::in_prefix(*pa, net::network_of(addr, len), len) {
                            out.push(CdpNbr {
                                device_id: peer.hostname.clone(),
                                local_iface: iface.name.clone(),
                                holdtime: 180,
                                capability: "R".to_string(),
                                platform: match peer.flavour.as_str() {
                                    "eos" => "DRN-7050X".to_string(),
                                    _ => "DRN-9300".to_string(),
                                },
                                port_id: pi.name.clone(),
                            });
                        }
                    }
                }
            }
        }
        out
    }

    fn update_lldp_stats(&mut self) {
        let n = self.lldp_neighbours().len();
        if n > self.last_lldp_count {
            self.lldp_inserts += (n - self.last_lldp_count) as u64;
        } else if n < self.last_lldp_count {
            self.lldp_deletes += (self.last_lldp_count - n) as u64;
        }
        self.last_lldp_count = n;
    }

    // -- registry publish ------------------------------------------------------

    pub fn build_registry_entry(&self) -> RegistryEntry {
        let mut e = RegistryEntry {
            hostname: self.config.hostname.clone(),
            flavour: self.flavour.id().to_string(),
            updated_unix: neighbours::now_unix(),
            ..Default::default()
        };
        for iface in &self.config.interfaces {
            e.ifaces.push(RegIface {
                name: iface.name.clone(),
                addrs: iface.addrs.clone(),
                up: iface.admin_up,
            });
        }
        for proc in &self.config.ospf {
            for iface in &self.config.interfaces {
                if iface.subif.is_some() || !iface.admin_up {
                    continue;
                }
                let Some(area) = self.ospf_area_for_iface(proc.id, iface) else {
                    continue;
                };
                if proc.passive.iter().any(|p| p == &iface.name) {
                    continue;
                }
                let Some((addr, _)) = iface.primary_addr() else {
                    continue;
                };
                e.ospf.push(RegOspf {
                    process: proc.id,
                    router_id: self.ospf_router_id(proc.id),
                    area,
                    hello: iface.ospf.hello.unwrap_or(10),
                    dead: iface.ospf.dead.unwrap_or(40),
                    network: iface
                        .ospf
                        .network
                        .clone()
                        .unwrap_or_else(|| "broadcast".to_string()),
                    iface: iface.name.clone(),
                    addr,
                });
            }
        }
        if let Some(bgp) = &self.config.bgp {
            e.bgp.push(RegBgp {
                asn: bgp.asn,
                router_id: self.bgp_router_id(),
                neighbours: bgp.neighbours.iter().map(|n| n.addr).collect(),
            });
        }
        e.lldp = self.config.lldp.enabled;
        e.cdp = self.config.cdp_enabled;
        // Advertised prefixes: connected + static (default VRF). Local
        // /32s are host routes of our own interfaces, so they advertise as
        // connected; iterate all routes (not best()) because best() keeps
        // only one of Connected/Local per prefix and would drop the /32.
        let mut seen = std::collections::HashSet::new();
        for r in &self.rib.routes {
            if r.vrf != "default" {
                continue;
            }
            if matches!(
                r.proto,
                Proto::Connected | Proto::Local | Proto::Static
            ) {
                let key = (r.prefix, r.len);
                if seen.insert(key) {
                    e.rib.push((
                        r.prefix,
                        r.len,
                        match r.proto {
                            Proto::Static => "static".to_string(),
                            _ => "connected".to_string(),
                        },
                    ));
                }
            }
        }
        // BGP `network` statements: advertised only when an exact match
        // exists in the local RIB (vendor behaviour), labelled "bgp" so
        // OSPF learning can exclude them.
        if let Some(bgp) = &self.config.bgp {
            for (p, l) in &bgp.networks {
                if seen.contains(&(*p, *l)) {
                    continue;
                }
                if self
                    .rib
                    .best()
                    .iter()
                    .any(|r| r.prefix == *p && r.len == *l)
                {
                    seen.insert((*p, *l));
                    e.rib.push((*p, *l, "bgp".to_string()));
                }
            }
        }
        e
    }

    /// Peer-lookup helper used by OSPF matching: same subnet according to
    /// the local interface's own prefix length.
    pub fn peer_on_same_subnet(&self, peer_addr: Ipv4Addr, local_iface: &str) -> bool {
        let Some(i) = self.config.interface(local_iface) else {
            return false;
        };
        let Some((a, len)) = i.primary_addr() else {
            return false;
        };
        net::in_prefix(peer_addr, net::network_of(a, len), len)
    }
}

/// Same-subnet check used by OSPF peer matching (kept separate for tests).
fn same_subnet(peer_addr: Ipv4Addr, local_addr: Ipv4Addr, cfg: &Config, local_iface: &str) -> bool {
    let Some(i) = cfg.interface(local_iface) else {
        return false;
    };
    let Some((a, len)) = i.primary_addr() else {
        return false;
    };
    let _ = local_addr;
    net::in_prefix(peer_addr, net::network_of(a, len), len)
}

/// Interface operational state for `show interfaces`: (admin up, line protocol up).
pub fn iface_oper(config: &Config, iface: &Interface) -> (bool, bool) {
    let parent_up = match &iface.parent {
        Some(p) => config.interface(p).map(|pi| pi.admin_up).unwrap_or(false),
        None => true,
    };
    (iface.admin_up, iface.oper_up(parent_up))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state(flavour: Flavour) -> RouterState {
        let dir = std::env::temp_dir().join(format!(
            "drones-test-{}-{}",
            flavour.id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        RouterState::new(
            flavour,
            Config::new(flavour),
            dir.clone(),
            dir.join("lab-state"),
            0.1,
            161,
        )
    }

    #[test]
    fn rib_connected_and_static() {
        let mut st = test_state(Flavour::Iosxe);
        st.config
            .ensure_interface(Flavour::Iosxe, "GigabitEthernet0/0/0")
            .admin_up = true;
        {
            let i = st
                .config
                .ensure_interface(Flavour::Iosxe, "GigabitEthernet0/0/0");
            i.addrs.push(("10.0.0.1".parse().unwrap(), 30));
        }
        st.config.static_routes.push(crate::model::StaticRoute {
            prefix: "192.168.0.0".parse().unwrap(),
            len: 24,
            nexthop: Some("10.0.0.2".parse().unwrap()),
            iface: None,
            distance: 1,
            vrf: "default".to_string(),
        });
        st.compute_rib();
        let best = st.rib.best();
        // connected /30 + local /32 + static = 3
        assert_eq!(best.len(), 3);
        assert!(best.iter().any(|r| r.proto == Proto::Connected));
        assert!(best.iter().any(|r| r.proto == Proto::Local));
        assert!(best.iter().any(|r| r.proto == Proto::Static));
    }

    #[test]
    fn ospf_peer_via_registry_reaches_full() {
        // Two states sharing one registry dir; wire them as peers.
        let dir = std::env::temp_dir().join(format!(
            "drones-ospf-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let reg = dir.join("lab-state");
        let mut a = RouterState::new(
            Flavour::Eos,
            Config::new(Flavour::Eos),
            dir.join("a"),
            reg.clone(),
            0.1,
            161,
        );
        let mut b = RouterState::new(
            Flavour::Eos,
            Config::new(Flavour::Eos),
            dir.join("b"),
            reg.clone(),
            0.1,
            161,
        );
        b.config.hostname = "router-b".to_string();
        for st in [&mut a, &mut b] {
            let i = st.config.ensure_interface(Flavour::Eos, "Ethernet1");
            i.switchport = false;
            i.admin_up = true;
        }
        a.config
            .interface_mut("Ethernet1")
            .unwrap()
            .addrs
            .push(("10.0.0.1".parse().unwrap(), 30));
        b.config
            .interface_mut("Ethernet1")
            .unwrap()
            .addrs
            .push(("10.0.0.2".parse().unwrap(), 30));
        // b advertises an extra prefix so a has something to learn via
        // OSPF (the shared /30 is skipped as already-connected).
        let lo = b.config.ensure_interface(Flavour::Eos, "Loopback0");
        lo.admin_up = true;
        lo.addrs.push(("10.1.0.1".parse().unwrap(), 32));
        for st in [&mut a, &mut b] {
            st.config.ip_routing = true;
            st.config.ospf.push(crate::model::OspfProcess {
                id: 1,
                router_id: None,
                networks: vec![("10.0.0.0".parse().unwrap(), 30, "0".to_string())],
                ..Default::default()
            });
        }
        for _ in 0..40 {
            a.tick();
            b.tick();
            if a.ospf_nbrs.iter().any(|n| n.state == OspfState::Full)
                && b.ospf_nbrs.iter().any(|n| n.state == OspfState::Full)
            {
                break;
            }
        }
        assert!(a.ospf_nbrs.iter().any(|n| n.state == OspfState::Full));
        assert!(b.ospf_nbrs.iter().any(|n| n.state == OspfState::Full));
        // OSPF routes learned across the adjacency.
        a.compute_rib();
        assert!(a.rib.best().iter().any(|r| {
            r.proto == Proto::Ospf
                && r.prefix == "10.1.0.1".parse::<Ipv4Addr>().unwrap()
                && r.len == 32
                && r.nexthop == Some("10.0.0.2".parse::<Ipv4Addr>().unwrap())
        }));
    }
}
