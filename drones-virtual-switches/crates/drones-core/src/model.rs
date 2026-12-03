//! Configuration model: typed running-config, rendering and parsing.
//!
//! The running config is a typed model, not text. `show running-config`
//! renders the model in the flavour's native syntax; `write memory` persists
//! that text; boot re-parses it through the same CLI parser used
//! interactively (see `crate::cli`).

use std::net::Ipv4Addr;

use crate::flavour::Flavour;
use crate::net;

// ---------------------------------------------------------------------------
// Small std-only SHA-256 (password storage precaution for a lab device).
// Not a claim of vendor-grade password handling.
// ---------------------------------------------------------------------------

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for v in h {
        out.push_str(&format!("{:08x}", v));
    }
    out
}

/// Hash a secret with a per-user salt. Stored form is Drones-invented
/// (`sha256$<salt>$<hex>`); vendor type 5/8/9 hashes are NOT reproduced.
pub fn hash_secret(salt: &str, secret: &str) -> String {
    format!("sha256${}${}", salt, sha256_hex(format!("{}:{}", salt, secret).as_bytes()))
}

pub fn verify_secret(stored: &str, secret: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() == 3 && parts[0] == "sha256" {
        return hash_secret(parts[1], secret) == stored;
    }
    // Legacy plain comparison (only for the built-in lab default, which is
    // stored hashed at first boot; kept as a fallback, never written).
    stored == secret
}

// ---------------------------------------------------------------------------
// Interface names
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IfKind {
    Ethernet,       // EOS Ethernet / IOS Ethernet
    GigabitEthernet,
    FastEthernet,
    Management,
    Loopback,
    PortChannel,
    Tunnel,
}

impl IfKind {
    pub fn display(&self) -> &'static str {
        match self {
            IfKind::Ethernet => "Ethernet",
            IfKind::GigabitEthernet => "GigabitEthernet",
            IfKind::FastEthernet => "FastEthernet",
            IfKind::Management => "Management",
            IfKind::Loopback => "Loopback",
            IfKind::PortChannel => "Port-Channel",
            IfKind::Tunnel => "Tunnel",
        }
    }
}

/// Parsed interface name: kind + numeric id (e.g. "0/0/0", "1", "1/1") +
/// optional subinterface number.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IfName {
    pub kind: IfKind,
    pub id: String,
    pub subif: Option<u32>,
}

impl IfName {
    /// Canonical display name, e.g. "Ethernet1", "GigabitEthernet0/0/0.10".
    /// IOS-XE renders port-channel as "Port-channel1" in config.
    pub fn canonical(&self, flavour: Flavour) -> String {
        let base = match (&self.kind, flavour) {
            (IfKind::PortChannel, Flavour::Iosxe) => format!("Port-channel{}", self.id),
            (k, _) => format!("{}{}", k.display(), self.id),
        };
        match self.subif {
            Some(n) => format!("{}.{}", base, n),
            None => base,
        }
    }

    pub fn is_subif(&self) -> bool {
        self.subif.is_some()
    }

    pub fn parent_name(&self, flavour: Flavour) -> Option<String> {
        if self.subif.is_some() {
            Some(match (&self.kind, flavour) {
                (IfKind::PortChannel, Flavour::Iosxe) => format!("Port-channel{}", self.id),
                (k, _) => format!("{}{}", k.display(), self.id),
            })
        } else {
            None
        }
    }
}

/// Parse an interface name as typed, including abbreviations
/// (Et1, Gi0/0/0, Fa0/1, Lo0, Ma1, Po1, Tu0) and subinterfaces (.10).
/// Returns None for names that are not interface names at all
/// (e.g. "Vlan10" — a switching construct, rejected elsewhere).
pub fn parse_ifname(input: &str, flavour: Flavour) -> Option<IfName> {
    let (base, subif) = match input.split_once('.') {
        Some((b, s)) => {
            let n: u32 = s.parse().ok()?;
            (b, Some(n))
        }
        None => (input, None),
    };
    // Split leading letters from the numeric id.
    let mut split = 0;
    for (i, c) in base.char_indices() {
        if c.is_ascii_digit() || c == '/' {
            split = i;
            break;
        }
        split = base.len();
    }
    if split == 0 || split == base.len() {
        return None;
    }
    let (alpha, id) = base.split_at(split);
    if !id.chars().all(|c| c.is_ascii_digit() || c == '/') {
        return None;
    }
    // Validate id shape: digits separated by single slashes, no leading/trailing slash.
    if id.starts_with('/') || id.ends_with('/') || id.contains("//") {
        return None;
    }
    let kind = match alpha.to_ascii_lowercase().as_str() {
        "ethernet" | "eth" | "et" => Some(IfKind::Ethernet),
        "gigabitethernet" | "gig" | "gi" => Some(IfKind::GigabitEthernet),
        "fastethernet" | "fast" | "fa" => Some(IfKind::FastEthernet),
        "management" | "mgmt" | "ma" => Some(IfKind::Management),
        "loopback" | "lo" => Some(IfKind::Loopback),
        "port-channel" | "portchannel" | "po" => Some(IfKind::PortChannel),
        "tunnel" | "tu" => Some(IfKind::Tunnel),
        _ => None,
    }?;
    // Flavour sanity: EOS uses Ethernet/Management/Loopback/Port-Channel;
    // IOS-XE uses GigabitEthernet/FastEthernet/Ethernet/Loopback/Tunnel/Port-channel.
    match flavour {
        Flavour::Eos => {
            if matches!(
                kind,
                IfKind::GigabitEthernet | IfKind::FastEthernet | IfKind::Tunnel
            ) {
                return None;
            }
        }
        Flavour::Iosxe => {
            if kind == IfKind::Management {
                return None;
            }
        }
    }
    Some(IfName {
        kind,
        id: id.to_string(),
        subif,
    })
}

// ---------------------------------------------------------------------------
// Config model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct IfOspf {
    pub cost: Option<u32>,
    pub hello: Option<u32>,
    pub dead: Option<u32>,
    pub priority: Option<u8>,
    pub network: Option<String>, // broadcast | point-to-point | non-broadcast | point-to-multipoint
    pub area: Option<String>,    // e.g. "0" or "0.0.0.0"
    pub auth: bool,
    pub disabled: bool,
}

#[derive(Clone, Debug)]
pub struct Interface {
    pub name: String, // canonical
    pub kind: IfKind,
    pub parent: Option<String>,
    pub subif: Option<u32>,
    pub admin_up: bool,
    pub switchport: bool, // EOS only; IOS always false
    pub description: Option<String>,
    pub mtu: Option<u32>,
    pub addrs: Vec<(Ipv4Addr, u8)>,      // primary first
    pub secondary: Vec<(Ipv4Addr, u8)>,  // EOS secondary addresses
    pub vrf: Option<String>,
    pub dot1q: Option<u16>,
    pub dot1q_native: bool,
    pub access_group_in: Option<String>,
    pub access_group_out: Option<String>,
    pub ospf: IfOspf,
    pub nat_inside: bool,  // IOS
    pub nat_outside: bool, // IOS
    pub nat_source_static: Vec<(String, String)>, // EOS: (inside, outside) on egress if
    pub nat_dest_static: Vec<(String, String)>,   // EOS
    pub channel_group: Option<(u32, String)>,     // (id, mode)
    pub lldp_tx: bool,
    pub lldp_rx: bool,
    pub cdp_enable: bool,
    pub speed_mbps: u32,
}

impl Interface {
    pub fn new(flavour: Flavour, name: &str) -> Interface {
        let parsed = parse_ifname(name, flavour).expect("Interface::new with invalid name");
        let kind = parsed.kind;
        Interface {
            name: parsed.canonical(flavour),
            kind,
            parent: parsed.parent_name(flavour),
            subif: parsed.subif,
            admin_up: flavour.iface_admin_up_by_default(),
            switchport: flavour.iface_l2_by_default() && kind == IfKind::Ethernet,
            description: None,
            mtu: None,
            addrs: Vec::new(),
            secondary: Vec::new(),
            vrf: None,
            dot1q: None,
            dot1q_native: false,
            access_group_in: None,
            access_group_out: None,
            ospf: IfOspf::default(),
            nat_inside: false,
            nat_outside: false,
            nat_source_static: Vec::new(),
            nat_dest_static: Vec::new(),
            channel_group: None,
            lldp_tx: false,
            lldp_rx: false,
            cdp_enable: true, // IOS CDP on by default; EOS n/a
            speed_mbps: flavour.iface_speed_mbps(&parsed.canonical(flavour)),
        }
    }

    pub fn mtu_effective(&self, flavour: Flavour) -> u32 {
        self.mtu.unwrap_or_else(|| flavour.iface_mtu_default(self.kind.display()))
    }

    pub fn primary_addr(&self) -> Option<(Ipv4Addr, u8)> {
        self.addrs.first().copied()
    }

    /// Line-protocol state as shown in `show interfaces`: up only when the
    /// interface is administratively up and (for subinterfaces) the parent
    /// is up; a subinterface with no dot1q is down on IOS-XE.
    pub fn oper_up(&self, parent_up: bool) -> bool {
        if !self.admin_up {
            return false;
        }
        if self.subif.is_some() && !parent_up {
            return false;
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct User {
    pub name: String,
    pub privilege: u8,
    pub role: String,
    pub secret: Option<String>, // stored hash; None = nopassword
}

#[derive(Clone, Debug)]
pub struct StaticRoute {
    pub prefix: Ipv4Addr,
    pub len: u8,
    pub nexthop: Option<Ipv4Addr>,
    pub iface: Option<String>,
    pub distance: u8,
    pub vrf: String, // "default"
}

#[derive(Clone, Debug, Default)]
pub struct OspfProcess {
    pub id: u32,
    pub vrf: Option<String>,
    pub router_id: Option<Ipv4Addr>,
    /// (network, len, area) — network statements. IOS wildcard form is
    /// converted to a prefix at config time.
    pub networks: Vec<(Ipv4Addr, u8, String)>,
    pub passive: Vec<String>,
    pub redistribute: Vec<String>,
    pub default_originate: bool,
    pub stub_areas: Vec<String>,
    pub nssa_areas: Vec<String>,
    pub log_adjacency: bool,
    pub auto_cost_ref_bw: Option<u32>, // IOS
}

#[derive(Clone, Debug)]
pub struct BgpNeighbour {
    pub addr: Ipv4Addr,
    pub remote_as: u32,
    pub description: Option<String>,
    pub update_source: Option<String>,
    pub password: Option<String>,
    pub shutdown: bool,
    pub send_community: Option<String>,
    pub max_routes: Option<u32>,
    pub next_hop_self: bool,
    pub ebgp_multihop: Option<u8>,
    /// Activated for IPv4 unicast. EOS default false; IOS default true.
    pub activated_v4: bool,
}

#[derive(Clone, Debug, Default)]
pub struct BgpVrf {
    pub name: String,
    pub rd: Option<String>,
    pub route_target: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct BgpProcess {
    pub asn: u32,
    pub router_id: Option<Ipv4Addr>,
    pub neighbours: Vec<BgpNeighbour>,
    pub networks: Vec<(Ipv4Addr, u8)>,
    pub redistribute: Vec<String>,
    pub timers: (u16, u16), // keepalive, holdtime
    pub distance: (u8, u8, u8),
    pub no_default_ipv4_unicast: bool,
    pub vrfs: Vec<BgpVrf>,
}

#[derive(Clone, Debug)]
pub struct AclRule {
    pub seq: u32,
    pub action: String, // permit | deny
    pub proto: String,  // ip | tcp | udp | icmp | <number>
    pub src: String,    // raw spec: any | host A.B.C.D | A.B.C.D/len | A.B.C.D wildcard
    pub src_port: Option<String>,
    pub dst: String,
    pub dst_port: Option<String>,
    pub log: bool,
    pub matches: u64,
}

#[derive(Clone, Debug)]
pub struct Acl {
    pub name: String,
    pub kind: String, // "extended" | "standard"
    pub rules: Vec<AclRule>,
    pub counters_per_entry: bool,
}

#[derive(Clone, Debug)]
pub struct Vrf {
    pub name: String,
    pub rd: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct NatConfig {
    pub pools: Vec<NatPool>,
    /// IOS global static entries: (inside-local, inside-global, proto/port or None).
    pub statics: Vec<NatStatic>,
    /// IOS: (acl, pool-or-iface, overload, iface-name).
    pub dynamic: Vec<NatDynamic>,
    pub max_entries: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct NatPool {
    pub name: String,
    pub prefix_len: u8,
    pub ranges: Vec<(Ipv4Addr, Ipv4Addr, u16, u16)>, // start, end, port-start, port-end
}

#[derive(Clone, Debug)]
pub struct NatStatic {
    pub inside_local: String,
    pub inside_global: String,
    pub proto: Option<String>,
    pub local_port: Option<u16>,
    pub global_port: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct NatDynamic {
    pub acl: String,
    pub pool: Option<String>,
    pub iface: Option<String>,
    pub overload: bool,
}

#[derive(Clone, Debug, Default)]
pub struct SnmpConfig {
    /// (community, ro|rw, acl)
    pub communities: Vec<(String, String, Option<String>)>,
    pub contact: Option<String>,
    pub location: Option<String>,
    pub chassis_id: Option<String>,
    pub hosts: Vec<(String, String, String)>, // (host, version, community)
    pub traps_enabled: bool,
    pub views: Vec<(String, String, String)>, // (view, oid, include|exclude) — recorded only
    pub groups: Vec<String>,                  // recorded only (v3 not implemented)
    pub users: Vec<String>,                   // recorded only (v3 not implemented)
}

#[derive(Clone, Debug)]
pub struct LoggingConfig {
    pub enabled: bool,
    pub buffered: Option<(u32, u8)>, // (size bytes, severity level)
    pub console_level: u8,
    pub monitor_level: u8,
    pub trap_level: u8,
    pub facility: String,
    pub hosts: Vec<(String, u16, Option<String>)>, // (host, port, vrf)
    pub source_iface: Option<String>,
    pub sequence_numbers: bool,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        LoggingConfig {
            enabled: true,
            buffered: None,
            console_level: 3, // errors (EOS) / debugging (IOS, overridden per flavour)
            monitor_level: 7,
            trap_level: 6, // informational
            facility: "local4".to_string(),
            hosts: Vec::new(),
            source_iface: None,
            sequence_numbers: false,
        }
    }
}

#[derive(Clone, Debug)]
pub struct LldpConfig {
    pub enabled: bool,
    pub timer: u32,
    pub holdtime: u32,
    pub reinit: u32,
    pub mgmt_addr_iface: Option<String>,
}

impl Default for LldpConfig {
    fn default() -> Self {
        LldpConfig {
            enabled: false,
            timer: 30,
            holdtime: 120,
            reinit: 2,
            mgmt_addr_iface: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub hostname: String,
    pub users: Vec<User>,
    pub enable_secret: Option<String>,
    pub enable_password: Option<String>,
    pub interfaces: Vec<Interface>,
    pub static_routes: Vec<StaticRoute>,
    pub ospf: Vec<OspfProcess>,
    pub bgp: Option<BgpProcess>,
    pub acls: Vec<Acl>,
    pub vrfs: Vec<Vrf>,
    pub nat: NatConfig,
    pub lldp: LldpConfig,
    pub cdp_enabled: bool, // IOS; EOS n/a
    pub snmp: SnmpConfig,
    pub logging: LoggingConfig,
    pub ip_routing: bool, // EOS: disabled by default
    pub service_routing_multi_agent: bool,
    pub aaa_new_model: bool, // IOS
    pub aaa_lines: Vec<String>,
    pub tacacs_hosts: Vec<String>,
    pub no_aaa_root: bool, // EOS
    /// Raw config lines that were accepted but have no operational effect
    /// in v1 (recorded so `show running-config` round-trips honestly).
    pub recorded_lines: Vec<String>,
}

impl Config {
    pub fn new(flavour: Flavour) -> Config {
        let mut cfg = Config {
            hostname: flavour.default_hostname().to_string(),
            users: Vec::new(),
            enable_secret: None,
            enable_password: None,
            interfaces: Vec::new(),
            static_routes: Vec::new(),
            ospf: Vec::new(),
            bgp: None,
            acls: Vec::new(),
            vrfs: Vec::new(),
            nat: NatConfig::default(),
            lldp: LldpConfig::default(),
            cdp_enabled: flavour == Flavour::Iosxe,
            snmp: SnmpConfig::default(),
            logging: LoggingConfig {
                console_level: match flavour {
                    Flavour::Eos => 3,
                    Flavour::Iosxe => 7,
                },
                facility: flavour.syslog_facility_default().to_string(),
                ..LoggingConfig::default()
            },
            ip_routing: flavour == Flavour::Iosxe,
            service_routing_multi_agent: false,
            aaa_new_model: false,
            aaa_lines: Vec::new(),
            tacacs_hosts: Vec::new(),
            no_aaa_root: flavour == Flavour::Eos,
            recorded_lines: Vec::new(),
        };
        for name in flavour.default_interfaces() {
            cfg.interfaces.push(Interface::new(flavour, name));
        }
        cfg
    }

    pub fn interface(&self, name: &str) -> Option<&Interface> {
        self.interfaces.iter().find(|i| i.name == name)
    }

    pub fn interface_mut(&mut self, name: &str) -> Option<&mut Interface> {
        self.interfaces.iter_mut().find(|i| i.name == name)
    }

    pub fn ensure_interface(&mut self, flavour: Flavour, name: &str) -> &mut Interface {
        if self.interfaces.iter().any(|i| i.name == name) {
            return self.interfaces.iter_mut().find(|i| i.name == name).unwrap();
        }
        self.interfaces.push(Interface::new(flavour, name));
        self.interfaces.last_mut().unwrap()
    }

    pub fn vrf_exists(&self, name: &str) -> bool {
        name == "default" || self.vrfs.iter().any(|v| v.name == name)
    }

    pub fn ospf_process(&self, id: u32) -> Option<&OspfProcess> {
        self.ospf.iter().find(|p| p.id == id)
    }

    pub fn ospf_process_mut(&mut self, id: u32) -> Option<&mut OspfProcess> {
        self.ospf.iter_mut().find(|p| p.id == id)
    }

    // -- running-config rendering -------------------------------------------

    /// Render the running-config in the flavour's native syntax.
    pub fn render_running(&self, flavour: Flavour) -> String {
        match flavour {
            Flavour::Eos => self.render_running_eos(),
            Flavour::Iosxe => self.render_running_ios(),
        }
    }

    fn render_running_eos(&self) -> String {
        let mut out = String::new();
        out.push_str("! Command: show running-config\n");
        out.push_str(&format!(
            "! device: {} (Drones {}, Drones {} 1.0.0)\n",
            self.hostname,
            self.model_name(),
            Flavour::Eos.display()
        ));
        out.push_str("!\n");
        out.push_str("! boot system flash:/drones-eos-1.0.0.swi\n");
        out.push_str("!\n");
        // The default transceiver line is always rendered; a user-changed
        // one lands in recorded_lines instead, so skip the default when
        // one was recorded (otherwise it appears twice after a reload).
        if !self
            .recorded_lines
            .iter()
            .any(|l| l.trim_start().starts_with("transceiver"))
        {
            out.push_str("transceiver qsfp default-mode 4x10G\n");
            out.push_str("!\n");
        }
        out.push_str("service routing protocols model multi-agent\n");
        out.push_str("!\n");
        out.push_str(&format!("hostname {}\n", self.hostname));
        out.push_str("!\n");
        if self.no_aaa_root {
            out.push_str("no aaa root\n!\n");
        }
        for u in &self.users {
            match &u.secret {
                Some(secret) => out.push_str(&format!(
                    "username {} privilege {} role {} secret sha512 {}\n",
                    u.name, u.privilege, u.role, secret
                )),
                None => out.push_str(&format!(
                    "username {} privilege {} role {} nopassword\n",
                    u.name, u.privilege, u.role
                )),
            }
        }
        if !self.users.is_empty() {
            out.push_str("!\n");
        }
        if let Some(s) = &self.enable_secret {
            out.push_str(&format!("enable secret {}\n!\n", s));
        }
        for l in &self.aaa_lines {
            out.push_str(&format!("{}\n", l));
        }
        if !self.aaa_lines.is_empty() {
            out.push_str("!\n");
        }
        for t in &self.tacacs_hosts {
            out.push_str(&format!("{}\n", t));
        }
        if !self.tacacs_hosts.is_empty() {
            out.push_str("!\n");
        }
        for v in &self.vrfs {
            out.push_str(&format!("vrf instance {}\n", v.name));
            if let Some(rd) = &v.rd {
                out.push_str(&format!("   rd {}\n", rd));
            }
            out.push_str("!\n");
        }
        for i in &self.interfaces {
            out.push_str(&self.render_interface_eos(i));
        }
        if self.ip_routing {
            out.push_str("ip routing\n!\n");
        }
        for r in &self.static_routes {
            if r.vrf == "default" {
                out.push_str(&format!(
                    "ip route {} {}\n",
                    net::fmt_prefix(r.prefix, r.len),
                    r.nexthop
                        .map(|n| n.to_string())
                        .or_else(|| r.iface.clone())
                        .unwrap_or_default()
                ));
            } else {
                out.push_str(&format!(
                    "ip route vrf {} {} {}\n",
                    r.vrf,
                    net::fmt_prefix(r.prefix, r.len),
                    r.nexthop
                        .map(|n| n.to_string())
                        .or_else(|| r.iface.clone())
                        .unwrap_or_default()
                ));
            }
        }
        if !self.static_routes.is_empty() {
            out.push_str("!\n");
        }
        for p in &self.ospf {
            out.push_str(&format!("router ospf {}\n", p.id));
            if let Some(rid) = p.router_id {
                out.push_str(&format!("   router-id {}\n", rid));
            }
            for (n, len, area) in &p.networks {
                out.push_str(&format!("   network {}/{} area {}\n", n, len, area));
            }
            for iface in &p.passive {
                out.push_str(&format!("   passive-interface {}\n", iface));
            }
            for r in &p.redistribute {
                out.push_str(&format!("   redistribute {}\n", r));
            }
            out.push_str("!\n");
        }
        if let Some(b) = &self.bgp {
            out.push_str(&format!("router bgp {}\n", b.asn));
            if let Some(rid) = b.router_id {
                out.push_str(&format!("   router-id {}\n", rid));
            }
            if b.no_default_ipv4_unicast {
                out.push_str("   no bgp default ipv4-unicast\n");
            }
            for n in &b.neighbours {
                out.push_str(&format!(
                    "   neighbor {} remote-as {}\n",
                    n.addr, n.remote_as
                ));
                if let Some(d) = &n.description {
                    out.push_str(&format!("   neighbor {} description {}\n", n.addr, d));
                }
                if let Some(u) = &n.update_source {
                    out.push_str(&format!("   neighbor {} update-source {}\n", n.addr, u));
                }
                if n.shutdown {
                    out.push_str(&format!("   neighbor {} shutdown\n", n.addr));
                }
            }
            // Activated neighbours and networks live in the address-family
            // block on EOS; rendering them there keeps the round-trip
            // faithful (a neighbour without `activate` stays Idle).
            let af_nbrs: Vec<&BgpNeighbour> =
                b.neighbours.iter().filter(|n| n.activated_v4).collect();
            if !af_nbrs.is_empty() || !b.networks.is_empty() {
                out.push_str("   address-family ipv4\n");
                for n in &af_nbrs {
                    out.push_str(&format!("      neighbor {} activate\n", n.addr));
                }
                for (n, len) in &b.networks {
                    out.push_str(&format!("      network {}/{}\n", n, len));
                }
                out.push_str("   exit-address-family\n");
            }
            out.push_str("!\n");
        }
        for a in &self.acls {
            out.push_str(&format!("ip access-list {}\n", a.name));
            for r in &a.rules {
                out.push_str(&format!(
                    "   {} {} {} {} {} {}\n",
                    r.seq, r.action, r.proto, r.src, r.dst,
                    if r.log { "log" } else { "" }
                ));
            }
            out.push_str("!\n");
        }
        // NAT pools (EOS global form)
        for p in &self.nat.pools {
            out.push_str(&format!("ip nat pool {} prefix-length {}\n", p.name, p.prefix_len));
            for (s, e, ps, pe) in &p.ranges {
                out.push_str(&format!("   range {} {} {} {}\n", s, e, ps, pe));
            }
            out.push_str("!\n");
        }
        // SNMP
        for (c, mode, _) in &self.snmp.communities {
            out.push_str(&format!("snmp-server community {} {}\n", c, mode));
        }
        if let Some(c) = &self.snmp.contact {
            out.push_str(&format!("snmp-server contact {}\n", c));
        }
        if let Some(l) = &self.snmp.location {
            out.push_str(&format!("snmp-server location {}\n", l));
        }
        if let Some(c) = &self.snmp.chassis_id {
            out.push_str(&format!("snmp-server chassis-id {}\n", c));
        }
        if !self.snmp.communities.is_empty()
            || self.snmp.contact.is_some()
            || self.snmp.location.is_some()
            || self.snmp.chassis_id.is_some()
        {
            out.push_str("!\n");
        }
        // Logging
        if self.logging.enabled {
            out.push_str("logging on\n");
        }
        for (h, port, vrf) in &self.logging.hosts {
            out.push_str(&format!(
                "logging host {} {}{}\n",
                h,
                port,
                vrf.as_ref().map(|v| format!(" vrf {}", v)).unwrap_or_default()
            ));
        }
        if !self.logging.hosts.is_empty() {
            out.push_str("!\n");
        }
        // LLDP
        if self.lldp.enabled {
            out.push_str("lldp run\n");
            out.push_str(&format!("lldp timer {}\n", self.lldp.timer));
            out.push_str(&format!("lldp hold-time {}\n", self.lldp.holdtime));
            out.push_str("!\n");
        }
        for l in &self.recorded_lines {
            out.push_str(l);
            out.push('\n');
        }
        if !self.recorded_lines.is_empty() {
            out.push_str("!\n");
        }
        out.push_str("end\n");
        out
    }

    fn render_interface_eos(&self, i: &Interface) -> String {
        let mut out = String::new();
        out.push_str(&format!("interface {}\n", i.name));
        if let Some(d) = &i.description {
            out.push_str(&format!("   description {}\n", d));
        }
        if i.switchport {
            out.push_str("   switchport\n");
        } else {
            out.push_str("   no switchport\n");
        }
        if let Some(v) = &i.vrf {
            out.push_str(&format!("   vrf {}\n", v));
        }
        if let Some(p) = &i.parent {
            let _ = p;
        }
        if let Some(vlan) = i.dot1q {
            out.push_str(&format!("   encapsulation dot1q vlan {}\n", vlan));
        }
        for (a, len) in &i.addrs {
            out.push_str(&format!("   ip address {}/{}\n", a, len));
        }
        for (a, len) in &i.secondary {
            out.push_str(&format!("   ip address {}/{} secondary\n", a, len));
        }
        if let Some(m) = i.mtu {
            out.push_str(&format!("   mtu {}\n", m));
        }
        if let Some(g) = &i.access_group_in {
            out.push_str(&format!("   ip access-group {} in\n", g));
        }
        if let Some(g) = &i.access_group_out {
            out.push_str(&format!("   ip access-group {} out\n", g));
        }
        for (inside, outside) in &i.nat_source_static {
            out.push_str(&format!("   ip nat source static {} {}\n", inside, outside));
        }
        for (outside, inside) in &i.nat_dest_static {
            out.push_str(&format!("   ip nat destination static {} {}\n", outside, inside));
        }
        if let Some((id, mode)) = &i.channel_group {
            out.push_str(&format!("   channel-group {} mode {}\n", id, mode));
        }
        if i.lldp_tx {
            out.push_str("   lldp transmit\n");
        }
        if i.lldp_rx {
            out.push_str("   lldp receive\n");
        }
        if let Some(o) = &i.ospf.area {
            out.push_str(&format!("   ip ospf area {}\n", o));
        }
        if let Some(c) = i.ospf.cost {
            out.push_str(&format!("   ip ospf cost {}\n", c));
        }
        if let Some(h) = i.ospf.hello {
            out.push_str(&format!("   ip ospf hello-interval {}\n", h));
        }
        if let Some(d) = i.ospf.dead {
            out.push_str(&format!("   ip ospf dead-interval {}\n", d));
        }
        if let Some(p) = i.ospf.priority {
            out.push_str(&format!("   ip ospf priority {}\n", p));
        }
        if let Some(n) = &i.ospf.network {
            out.push_str(&format!("   ip ospf network {}\n", n));
        }
        if i.admin_up {
            out.push_str("   no shutdown\n");
        } else {
            out.push_str("   shutdown\n");
        }
        out.push_str("!\n");
        out
    }

    fn render_running_ios(&self) -> String {
        let body = self.render_running_ios_body();
        let bytes = body.len() + "end\n".len();
        let mut out = String::new();
        out.push_str("Building configuration...\n");
        out.push_str(&format!("Current configuration : {} bytes\n", bytes));
        out.push_str("!\n");
        out.push_str("version 1.0.0\n");
        out.push_str("service timestamps debug datetime msec\n");
        out.push_str("service timestamps log datetime msec\n");
        out.push_str("no service password-encryption\n");
        out.push_str("!\n");
        out.push_str(&format!("hostname {}\n", self.hostname));
        out.push_str("!\n");
        out.push_str("boot-start-marker\nboot-end-marker\n!\n");
        out.push_str("logging message-counter syslog\n!\n");
        if self.aaa_new_model {
            out.push_str("aaa new-model\n");
        } else {
            out.push_str("no aaa new-model\n");
        }
        out.push_str("!\n");
        for u in &self.users {
            match &u.secret {
                Some(secret) => out.push_str(&format!(
                    "username {} privilege {} secret 5 {}\n",
                    u.name, u.privilege, secret
                )),
                None => out.push_str(&format!(
                    "username {} privilege {} nopassword\n",
                    u.name, u.privilege
                )),
            }
        }
        if !self.users.is_empty() {
            out.push_str("!\n");
        }
        if let Some(s) = &self.enable_secret {
            out.push_str(&format!("enable secret {}\n!\n", s));
        }
        for l in &self.aaa_lines {
            out.push_str(&format!("{}\n", l));
        }
        if !self.aaa_lines.is_empty() {
            out.push_str("!\n");
        }
        for t in &self.tacacs_hosts {
            out.push_str(&format!("{}\n", t));
        }
        if !self.tacacs_hosts.is_empty() {
            out.push_str("!\n");
        }
        out.push_str(&body);
        out.push_str("end\n");
        out
    }

    fn render_running_ios_body(&self) -> String {
        let mut out = String::new();
        for v in &self.vrfs {
            out.push_str(&format!("vrf definition {}\n", v.name));
            if let Some(rd) = &v.rd {
                out.push_str(&format!(" rd {}\n", rd));
            }
            out.push_str(" address-family ipv4\n");
            out.push_str(" exit-address-family\n");
            out.push_str("!\n");
        }
        for i in &self.interfaces {
            out.push_str(&self.render_interface_ios(i));
        }
        for r in &self.static_routes {
            let via = r
                .nexthop
                .map(|n| n.to_string())
                .or_else(|| r.iface.clone())
                .unwrap_or_default();
            if r.vrf == "default" {
                out.push_str(&format!(
                    "ip route {} {} {}{}\n",
                    r.prefix,
                    net::prefix_to_mask(r.len),
                    via,
                    if r.distance != 1 {
                        format!(" {}", r.distance)
                    } else {
                        String::new()
                    }
                ));
            } else {
                out.push_str(&format!(
                    "ip route vrf {} {} {} {}\n",
                    r.vrf,
                    r.prefix,
                    net::prefix_to_mask(r.len),
                    via
                ));
            }
        }
        if !self.static_routes.is_empty() {
            out.push_str("!\n");
        }
        for p in &self.ospf {
            out.push_str(&format!("router ospf {}\n", p.id));
            if let Some(rid) = p.router_id {
                out.push_str(&format!(" router-id {}\n", rid));
            }
            if let Some(bw) = p.auto_cost_ref_bw {
                out.push_str(&format!(" auto-cost reference-bandwidth {}\n", bw));
            }
            for (n, len, area) in &p.networks {
                // IOS network statement uses wildcard mask.
                let wildcard = {
                    let mask = u32::from(net::parse_ipv4(&net::prefix_to_mask(*len)).unwrap());
                    Ipv4Addr::from(!mask)
                };
                out.push_str(&format!(" network {} {} area {}\n", n, wildcard, area));
            }
            for iface in &p.passive {
                out.push_str(&format!(" passive-interface {}\n", iface));
            }
            for r in &p.redistribute {
                out.push_str(&format!(" redistribute {}\n", r));
            }
            if p.default_originate {
                out.push_str(" default-information originate\n");
            }
            out.push_str("!\n");
        }
        if let Some(b) = &self.bgp {
            out.push_str(&format!("router bgp {}\n", b.asn));
            if let Some(rid) = b.router_id {
                out.push_str(&format!(" bgp router-id {}\n", rid));
            }
            if b.no_default_ipv4_unicast {
                out.push_str(" no bgp default ipv4-unicast\n");
            }
            for n in &b.neighbours {
                out.push_str(&format!(" neighbor {} remote-as {}\n", n.addr, n.remote_as));
                if let Some(d) = &n.description {
                    out.push_str(&format!(" neighbor {} description {}\n", n.addr, d));
                }
                if let Some(u) = &n.update_source {
                    out.push_str(&format!(" neighbor {} update-source {}\n", n.addr, u));
                }
                if n.next_hop_self {
                    out.push_str(&format!(" neighbor {} next-hop-self\n", n.addr));
                }
                if let Some(m) = n.ebgp_multihop {
                    out.push_str(&format!(" neighbor {} ebgp-multihop {}\n", n.addr, m));
                }
                if n.shutdown {
                    out.push_str(&format!(" neighbor {} shutdown\n", n.addr));
                }
            }
            let af_nbrs: Vec<&BgpNeighbour> =
                b.neighbours.iter().filter(|n| n.activated_v4).collect();
            if !af_nbrs.is_empty() || !b.networks.is_empty() {
                out.push_str(" address-family ipv4 unicast\n");
                for n in &af_nbrs {
                    out.push_str(&format!("  neighbor {} activate\n", n.addr));
                }
                for (n, len) in &b.networks {
                    out.push_str(&format!(
                        "  network {} mask {}\n",
                        n,
                        net::prefix_to_mask(*len)
                    ));
                }
                out.push_str(" exit-address-family\n");
            }
            out.push_str("!\n");
        }
        for a in &self.acls {
            if a.kind == "standard" {
                out.push_str(&format!("ip access-list standard {}\n", a.name));
            } else {
                out.push_str(&format!("ip access-list extended {}\n", a.name));
            }
            for r in &a.rules {
                out.push_str(&format!(
                    " {} {} {} {} {}\n",
                    r.seq, r.action, r.proto, r.src, r.dst
                ));
            }
            out.push_str("!\n");
        }
        // IOS NAT (global)
        for s in &self.nat.statics {
            match (&s.proto, s.local_port, s.global_port) {
                (Some(p), Some(lp), Some(gp)) => out.push_str(&format!(
                    "ip nat inside source static {} {} {} {} {}\n",
                    p, s.inside_local, lp, s.inside_global, gp
                )),
                _ => out.push_str(&format!(
                    "ip nat inside source static {} {}\n",
                    s.inside_local, s.inside_global
                )),
            }
        }
        for p in &self.nat.pools {
            // IOS pool: first range only in the rendered form (v1 limitation, documented).
            if let Some((s, e, _, _)) = p.ranges.first() {
                out.push_str(&format!(
                    "ip nat pool {} {} {} netmask {}\n",
                    p.name,
                    s,
                    e,
                    net::prefix_to_mask(p.prefix_len)
                ));
            }
        }
        for d in &self.nat.dynamic {
            match (&d.pool, &d.iface) {
                (Some(pool), _) => out.push_str(&format!(
                    "ip nat inside source list {} pool {}{}\n",
                    d.acl,
                    pool,
                    if d.overload { " overload" } else { "" }
                )),
                (None, Some(iface)) => out.push_str(&format!(
                    "ip nat inside source list {} interface {} overload\n",
                    d.acl, iface
                )),
                _ => {}
            }
        }
        if !self.nat.statics.is_empty() || !self.nat.pools.is_empty() || !self.nat.dynamic.is_empty() {
            out.push_str("!\n");
        }
        // SNMP
        for (c, mode, acl) in &self.snmp.communities {
            out.push_str(&format!(
                "snmp-server community {} {}{}\n",
                c,
                mode,
                acl.as_ref().map(|a| format!(" {}", a)).unwrap_or_default()
            ));
        }
        if let Some(c) = &self.snmp.contact {
            out.push_str(&format!("snmp-server contact {}\n", c));
        }
        if let Some(l) = &self.snmp.location {
            out.push_str(&format!("snmp-server location {}\n", l));
        }
        if let Some(c) = &self.snmp.chassis_id {
            out.push_str(&format!("snmp-server chassis-id {}\n", c));
        }
        if !self.snmp.communities.is_empty()
            || self.snmp.contact.is_some()
            || self.snmp.location.is_some()
            || self.snmp.chassis_id.is_some()
        {
            out.push_str("!\n");
        }
        // Logging
        for (h, port, _vrf) in &self.logging.hosts {
            if *port == 514 {
                out.push_str(&format!("logging {}\n", h));
            } else {
                out.push_str(&format!("logging host {} {}\n", h, port));
            }
        }
        if let Some((size, _level)) = self.logging.buffered {
            out.push_str(&format!("logging buffered {}\n", size));
        }
        if !self.logging.hosts.is_empty() || self.logging.buffered.is_some() {
            out.push_str("!\n");
        }
        // LLDP / CDP
        if self.lldp.enabled {
            out.push_str("lldp run\n");
            out.push_str(&format!("lldp timer {}\n", self.lldp.timer));
            out.push_str(&format!("lldp holdtime {}\n", self.lldp.holdtime));
            out.push_str("!\n");
        }
        if !self.cdp_enabled {
            out.push_str("no cdp run\n!\n");
        }
        for l in &self.recorded_lines {
            out.push_str(l);
            out.push('\n');
        }
        if !self.recorded_lines.is_empty() {
            out.push_str("!\n");
        }
        out.push_str("line con 0\nline aux 0\nline vty 0 4\n login\n!\n");
        out
    }

    fn render_interface_ios(&self, i: &Interface) -> String {
        let mut out = String::new();
        out.push_str(&format!("interface {}\n", i.name));
        if let Some(d) = &i.description {
            out.push_str(&format!(" description {}\n", d));
        }
        if let Some(v) = &i.vrf {
            out.push_str(&format!(" vrf forwarding {}\n", v));
        }
        if let Some(vlan) = i.dot1q {
            if i.dot1q_native {
                out.push_str(&format!(" encapsulation dot1Q {} native\n", vlan));
            } else {
                out.push_str(&format!(" encapsulation dot1Q {}\n", vlan));
            }
        }
        if i.addrs.is_empty() && i.secondary.is_empty() {
            out.push_str(" no ip address\n");
        }
        for (a, len) in &i.addrs {
            out.push_str(&format!(" ip address {} {}\n", a, net::prefix_to_mask(*len)));
        }
        for (a, len) in &i.secondary {
            out.push_str(&format!(
                " ip address {} {} secondary\n",
                a,
                net::prefix_to_mask(*len)
            ));
        }
        if i.nat_inside {
            out.push_str(" ip nat inside\n");
        }
        if i.nat_outside {
            out.push_str(" ip nat outside\n");
        }
        if let Some(g) = &i.access_group_in {
            out.push_str(&format!(" ip access-group {} in\n", g));
        }
        if let Some(g) = &i.access_group_out {
            out.push_str(&format!(" ip access-group {} out\n", g));
        }
        if let Some((id, mode)) = &i.channel_group {
            out.push_str(&format!(" channel-group {} mode {}\n", id, mode));
        }
        if i.lldp_tx {
            out.push_str(" lldp transmit\n");
        } else {
            out.push_str(" no lldp transmit\n");
        }
        if i.lldp_rx {
            out.push_str(" lldp receive\n");
        } else {
            out.push_str(" no lldp receive\n");
        }
        if !i.cdp_enable {
            out.push_str(" no cdp enable\n");
        }
        if let Some(o) = &i.ospf.area {
            out.push_str(&format!(" ip ospf area {}\n", o));
        }
        if let Some(c) = i.ospf.cost {
            out.push_str(&format!(" ip ospf cost {}\n", c));
        }
        if let Some(h) = i.ospf.hello {
            out.push_str(&format!(" ip ospf hello-interval {}\n", h));
        }
        if let Some(d) = i.ospf.dead {
            out.push_str(&format!(" ip ospf dead-interval {}\n", d));
        }
        if let Some(p) = i.ospf.priority {
            out.push_str(&format!(" ip ospf priority {}\n", p));
        }
        if let Some(n) = &i.ospf.network {
            out.push_str(&format!(" ip ospf network {}\n", n));
        }
        if let Some(m) = i.mtu {
            out.push_str(&format!(" mtu {}\n", m));
        }
        if i.admin_up {
            out.push_str(" no shutdown\n");
        } else {
            out.push_str(" shutdown\n");
        }
        out.push_str(" duplex auto\n speed auto\n");
        out.push_str("!\n");
        out
    }

    fn model_name(&self) -> &'static str {
        // The Config does not carry the flavour; the caller renders with a
        // flavour. This helper is only used by the EOS renderer, which is
        // always EOS-flavoured.
        "DRN-7050X"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifname_parsing() {
        let eos = Flavour::Eos;
        let ios = Flavour::Iosxe;
        assert_eq!(
            parse_ifname("Et1", eos).unwrap().canonical(eos),
            "Ethernet1"
        );
        assert_eq!(
            parse_ifname("Ethernet1/1.1", eos).unwrap().canonical(eos),
            "Ethernet1/1.1"
        );
        assert_eq!(
            parse_ifname("Gi0/0/0.10", ios).unwrap().canonical(ios),
            "GigabitEthernet0/0/0.10"
        );
        assert_eq!(
            parse_ifname("Po1", eos).unwrap().canonical(eos),
            "Port-Channel1"
        );
        assert_eq!(
            parse_ifname("Po1", ios).unwrap().canonical(ios),
            "Port-channel1"
        );
        assert_eq!(parse_ifname("Vlan10", eos), None);
        assert_eq!(parse_ifname("Gi0/0/0", eos), None);
        assert_eq!(parse_ifname("Ma1", ios), None);
    }

    #[test]
    fn sha256_known_vector() {
        // sha256("") known vector
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn render_roundtrip_headers() {
        let cfg = Config::new(Flavour::Eos);
        let text = cfg.render_running(Flavour::Eos);
        assert!(text.contains("hostname router"));
        assert!(text.contains("interface Ethernet1"));
        assert!(text.ends_with("end\n"));
        let ios = Config::new(Flavour::Iosxe);
        let text = ios.render_running(Flavour::Iosxe);
        assert!(text.contains("Building configuration..."));
        assert!(text.contains("hostname Router"));
        assert!(text.contains("interface GigabitEthernet0/0/0"));
        assert!(text.contains("shutdown"));
    }
}
