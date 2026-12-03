//! Security state: ACLs, DHCP snooping, DAI, IP source guard,
//! RA guard, 802.1X, AAA, MACsec, uRPF and storm control.
//!
//! Rust only, `std` only. No dependency on `crate::model::Switch`
//! (the integrator wires this module into `model.rs` / `cli.rs` /
//! `dataplane.rs`); plain types only, so there are no import cycles.
//!
//! The ACL evaluation here is real first-match logic over the stored
//! rules (protocol, source/destination prefix, destination port), with
//! per-rule hit counters. It is a software model of the data-plane
//! decision; it does not claim to program hardware TCAM.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::{BTreeMap, BTreeSet};

/// 802.1X EAPOL EtherTypes (§7 C15): the standard 0x888E (IEEE
/// 802.1X-2020) and the Cisco-defined 0x876F, which Cisco allows on
/// some platforms. Accept BOTH on ingress; send 0x888E by default
/// for interoperability. Cisco IOS XR 802.1X guide:
/// https://www.cisco.com/c/en/us/td/docs/iosxr/ncs5xx/system-security/24xx/b-system-security-cg-24xx-ncs540/protect-network-using-ieee-802-1x-port-based-authentication.html
pub const EAPOL_ETHERTYPE: u16 = 0x888E;
pub const EAPOL_ETHERTYPE_CISCO: u16 = 0x876F;

/// True when `ethertype` is an EAPOL EtherType this switch accepts
/// (0x888E or the Cisco-defined 0x876F).
pub fn eapol_ethertype_accepted(ethertype: u16) -> bool {
    ethertype == EAPOL_ETHERTYPE || ethertype == EAPOL_ETHERTYPE_CISCO
}

/// The EtherType used when sending EAPOL: always the standard 0x888E.
pub fn eapol_send_ethertype() -> u16 {
    EAPOL_ETHERTYPE
}

/// One ACL rule. `src` / `dst` are `"any"`, a plain IPv4 address,
/// `"host <ip>"`, or a CIDR prefix such as `"10.0.0.0/8"`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AclRule {
    pub seq: u32,
    /// `"permit"` or `"deny"`.
    pub action: String,
    /// `"ip"` / `"any"` matches every protocol; otherwise `"tcp"`,
    /// `"udp"`, `"icmp"`, ... matched case-insensitively.
    pub protocol: String,
    pub src: String,
    pub dst: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub hits: u64,
}

/// A named access list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Acl {
    pub name: String,
    /// `"ipv4"` / `"ipv6"` / `"mac"` / `"vlan"` / `"port"`.
    pub kind: String,
    /// Evaluated in order; keep sorted by `seq` when inserting.
    pub rules: Vec<AclRule>,
}

/// One DHCP snooping binding: the (IP, MAC, VLAN, port) a legitimate
/// DHCP client was seen using.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DhcpBinding {
    pub ip: u32,
    pub mac: [u8; 6],
    pub vlan: u16,
    pub port: usize,
}

/// An AAA server. Only whether a shared key is configured is recorded;
/// the key itself is never stored here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AaaServer {
    /// `"radius"` or `"tacacs"`.
    pub kind: String,
    pub host: String,
    pub key_present: bool,
}

/// All security state for the switch.
#[derive(Clone, Debug, Default)]
pub struct SecurityState {
    pub acls: BTreeMap<String, Acl>,
    /// Port index -> ACL name applied inbound on that port.
    pub port_acls: BTreeMap<usize, String>,
    /// VLAN id -> ACL name applied on that VLAN.
    pub vlan_acls: BTreeMap<u16, String>,
    /// Control-plane policer rate, packets per second.
    pub copp_pps: u32,
    /// VLANs on which DHCP snooping is enabled.
    pub dhcp_snooping_vlans: BTreeSet<u16>,
    /// Ports trusted for DHCP snooping / DAI (typically uplinks).
    pub trusted_ports: BTreeSet<usize>,
    /// IP -> binding, for DAI and IP source guard.
    pub dhcp_bindings: BTreeMap<u32, DhcpBinding>,
    pub dai_enabled: bool,
    pub ip_source_guard_ports: BTreeSet<usize>,
    pub ra_guard_ports: BTreeSet<usize>,
    /// Port index -> 802.1X mode string, e.g. `"auto"`.
    pub dot1x_ports: BTreeMap<usize, String>,
    pub aaa_servers: Vec<AaaServer>,
    pub macsec_ports: BTreeSet<usize>,
    /// uRPF mode: `"off"` / `"loose"` / `"strict"`.
    pub urpf_mode: String,
    /// Storm-control action: e.g. `"drop"` / `"shutdown"`.
    pub storm_action: String,
}

// ---------------------------------------------------------------------------
// Matching helpers
// ---------------------------------------------------------------------------

fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut ip: u32 = 0;
    for part in parts {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let octet: u32 = part.parse().ok()?;
        if octet > 255 {
            return None;
        }
        ip = (ip << 8) | octet;
    }
    Some(ip)
}

fn fmt_ipv4(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

fn fmt_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Does `spec` (`"any"`, plain IP, `"host <ip>"`, or CIDR) match `ip`?
/// An unparseable spec matches nothing (fail closed).
fn ip_matches(spec: &str, ip: u32) -> bool {
    let s = spec.trim();
    if s.eq_ignore_ascii_case("any") {
        return true;
    }
    if let Some(host) = s.strip_prefix("host ") {
        return parse_ipv4(host.trim()) == Some(ip);
    }
    if let Some((addr, len)) = s.split_once('/') {
        let base = match parse_ipv4(addr.trim()) {
            Some(a) => a,
            None => return false,
        };
        let prefix: u32 = match len.trim().parse() {
            Ok(n) if n <= 32 => n,
            _ => return false,
        };
        let mask: u32 = if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix)
        };
        return (ip & mask) == (base & mask);
    }
    parse_ipv4(s) == Some(ip)
}

fn proto_matches(rule_proto: &str, proto: &str) -> bool {
    let r = rule_proto.trim();
    r.is_empty() || r.eq_ignore_ascii_case("ip") || r.eq_ignore_ascii_case("any") || r.eq_ignore_ascii_case(proto)
}

/// Index of the first rule in `acl` matching this packet, if any.
/// `dport` is the destination port; `src_port` rules cannot be checked
/// from this signature, so a rule carrying a `src_port` is treated as
/// not matching (fail closed) rather than being silently ignored.
fn first_match(acl: &Acl, proto: &str, src: u32, dst: u32, dport: u16) -> Option<usize> {
    acl.rules.iter().position(|rule| {
        if rule.src_port.is_some() {
            return false;
        }
        proto_matches(&rule.protocol, proto)
            && ip_matches(&rule.src, src)
            && ip_matches(&rule.dst, dst)
            && rule.dst_port.is_none_or(|p| p == dport)
    })
}

impl SecurityState {
    /// Evaluate ACL `name` with first-match semantics, counting a hit
    /// on the rule that decides the packet. Returns `true` for permit,
    /// `false` for deny, and `false` (default deny) when the ACL does
    /// not exist or no rule matches.
    pub fn eval_acl(
        &mut self,
        name: &str,
        proto: &str,
        src: u32,
        dst: u32,
        dport: u16,
    ) -> bool {
        let Some(acl) = self.acls.get(name) else {
            return false;
        };
        let Some(idx) = first_match(acl, proto, src, dst, dport) else {
            return false;
        };
        let permitted = self.acls[name].rules[idx]
            .action
            .eq_ignore_ascii_case("permit");
        self.acls.get_mut(name).unwrap().rules[idx].hits += 1;
        permitted
    }

    /// Same decision as [`SecurityState::eval_acl`] without touching
    /// hit counters. Use this from the dataplane hot path, where
    /// mutating counters per packet is unwanted; use `eval_acl` from
    /// the CLI / tests, where hit counts are the point.
    pub fn eval_acl_imm(&self, name: &str, proto: &str, src: u32, dst: u32, dport: u16) -> bool {
        let Some(acl) = self.acls.get(name) else {
            return false;
        };
        match first_match(acl, proto, src, dst, dport) {
            Some(idx) => acl.rules[idx].action.eq_ignore_ascii_case("permit"),
            None => false,
        }
    }

    /// DHCP snooping: is a DHCP message on `port` in `vlan` allowed?
    /// VLANs without snooping enabled are unrestricted. On a snooped
    /// VLAN only trusted ports (uplinks to a real DHCP server) may
    /// carry DHCP server messages; untrusted ports are dropped.
    pub fn dhcp_snooping_allows(&self, port: usize, vlan: u16) -> bool {
        if !self.dhcp_snooping_vlans.contains(&vlan) {
            return true;
        }
        self.trusted_ports.contains(&port)
    }

    /// Dynamic ARP Inspection: is an ARP claim `(ip, mac)` valid?
    /// True only when a DHCP snooping binding for `ip` exists and its
    /// MAC matches. (The port-trusted variant is
    /// [`SecurityState::dai_validates_on_port`]; this signature carries
    /// no port, so trust cannot be established from it and is not
    /// assumed.) When DAI is disabled, everything validates.
    pub fn dai_validates(&self, ip: u32, mac: [u8; 6]) -> bool {
        if !self.dai_enabled {
            return true;
        }
        match self.dhcp_bindings.get(&ip) {
            Some(b) => b.mac == mac,
            None => false,
        }
    }

    /// DAI check that also honours trusted ports: true when the port
    /// is trusted, or when the binding for `ip` matches `mac`.
    pub fn dai_validates_on_port(&self, ip: u32, mac: [u8; 6], port: usize) -> bool {
        if !self.dai_enabled {
            return true;
        }
        if self.trusted_ports.contains(&port) {
            return true;
        }
        self.dai_validates(ip, mac)
    }

    pub fn show(&self) -> String {
        let mut out = String::from("Security\n");
        out.push_str(&format!("  ACLs: {}\n", self.acls.len()));
        for acl in self.acls.values() {
            out.push_str(&format!("    {} ({}) {} rules\n", acl.name, acl.kind, acl.rules.len()));
            for r in &acl.rules {
                out.push_str(&format!(
                    "      {} {} {} {} -> {} hits {}\n",
                    r.seq, r.action, r.protocol, r.src, r.dst, r.hits
                ));
            }
        }
        out.push_str(&format!("  Port ACLs: {}\n", self.port_acls.len()));
        for (port, name) in &self.port_acls {
            out.push_str(&format!("    port {} -> {}\n", port, name));
        }
        out.push_str(&format!("  VLAN ACLs: {}\n", self.vlan_acls.len()));
        for (vlan, name) in &self.vlan_acls {
            out.push_str(&format!("    vlan {} -> {}\n", vlan, name));
        }
        out.push_str(&format!("  CoPP: {} pps\n", self.copp_pps));
        out.push_str(&format!(
            "  DHCP snooping VLANs: {:?}\n",
            self.dhcp_snooping_vlans.iter().collect::<Vec<_>>()
        ));
        out.push_str(&format!(
            "  Trusted ports: {:?}\n",
            self.trusted_ports.iter().collect::<Vec<_>>()
        ));
        out.push_str(&format!(
            "  DHCP bindings: {}\n",
            self.dhcp_bindings.len()
        ));
        for b in self.dhcp_bindings.values() {
            out.push_str(&format!(
                "    {} {} vlan {} port {}\n",
                fmt_ipv4(b.ip),
                fmt_mac(&b.mac),
                b.vlan,
                b.port
            ));
        }
        out.push_str(&format!("  DAI enabled: {}\n", self.dai_enabled));
        out.push_str(&format!(
            "  IP source guard ports: {:?}\n",
            self.ip_source_guard_ports.iter().collect::<Vec<_>>()
        ));
        out.push_str(&format!(
            "  RA guard ports: {:?}\n",
            self.ra_guard_ports.iter().collect::<Vec<_>>()
        ));
        out.push_str(&format!("  802.1X ports: {}\n", self.dot1x_ports.len()));
        for (port, mode) in &self.dot1x_ports {
            out.push_str(&format!("    port {} {}\n", port, mode));
        }
        out.push_str(&format!("  AAA servers: {}\n", self.aaa_servers.len()));
        for s in &self.aaa_servers {
            out.push_str(&format!(
                "    {} {} key {}\n",
                s.kind,
                s.host,
                if s.key_present { "configured" } else { "absent" }
            ));
        }
        out.push_str(&format!(
            "  MACsec ports: {:?}\n",
            self.macsec_ports.iter().collect::<Vec<_>>()
        ));
        out.push_str(&format!("  uRPF mode: {}\n", self.urpf_mode));
        out.push_str(&format!("  Storm action: {}\n", self.storm_action));
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for acl in self.acls.values() {
            lines.push(format!("ip access-list {} {}", acl.kind, acl.name));
            for r in &acl.rules {
                // Canonical rule line (hit counts are runtime state,
                // not config, so they are not saved).
                let mut plain = format!(
                    " {} {} {} {} {}",
                    r.seq, r.action, r.protocol, r.src, r.dst
                );
                if let Some(p) = r.dst_port {
                    plain.push_str(&format!(" eq {}", p));
                }
                lines.push(plain);
            }
            lines.push(" exit".to_string());
        }
        for (port, name) in &self.port_acls {
            lines.push(format!("interface port {} ip access-group {}", port, name));
        }
        for (vlan, name) in &self.vlan_acls {
            lines.push(format!("vlan {} ip access-group {}", vlan, name));
        }
        if self.copp_pps > 0 {
            lines.push(format!("control-plane police {}", self.copp_pps));
        }
        for vlan in &self.dhcp_snooping_vlans {
            lines.push(format!("dhcp snooping vlan {}", vlan));
        }
        for port in &self.trusted_ports {
            lines.push(format!("interface port {} dhcp snooping trust", port));
        }
        for b in self.dhcp_bindings.values() {
            lines.push(format!(
                "dhcp snooping binding {} {} vlan {} port {}",
                fmt_ipv4(b.ip),
                fmt_mac(&b.mac),
                b.vlan,
                b.port
            ));
        }
        if self.dai_enabled {
            lines.push("ip arp inspection enable".to_string());
        }
        for port in &self.ip_source_guard_ports {
            lines.push(format!("interface port {} ip source-guard", port));
        }
        for port in &self.ra_guard_ports {
            lines.push(format!("interface port {} ipv6 ra-guard", port));
        }
        for (port, mode) in &self.dot1x_ports {
            lines.push(format!("interface port {} dot1x {}", port, mode));
        }
        for s in &self.aaa_servers {
            lines.push(format!("aaa server {} {}", s.kind, s.host));
        }
        for port in &self.macsec_ports {
            lines.push(format!("interface port {} macsec", port));
        }
        if !self.urpf_mode.is_empty() {
            lines.push(format!("ip verify unicast source reachable-via {}", self.urpf_mode));
        }
        if !self.storm_action.is_empty() {
            lines.push(format!("storm-control action {}", self.storm_action));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_acl() -> SecurityState {
        let mut st = SecurityState::default();
        st.acls.insert(
            "WEB".to_string(),
            Acl {
                name: "WEB".to_string(),
                kind: "ipv4".to_string(),
                rules: vec![
                    AclRule {
                        seq: 10,
                        action: "deny".to_string(),
                        protocol: "tcp".to_string(),
                        src: "10.0.0.0/8".to_string(),
                        dst: "any".to_string(),
                        src_port: None,
                        dst_port: Some(22),
                        hits: 0,
                    },
                    AclRule {
                        seq: 20,
                        action: "permit".to_string(),
                        protocol: "tcp".to_string(),
                        src: "any".to_string(),
                        dst: "any".to_string(),
                        src_port: None,
                        dst_port: Some(80),
                        hits: 0,
                    },
                    AclRule {
                        seq: 30,
                        action: "permit".to_string(),
                        protocol: "ip".to_string(),
                        src: "any".to_string(),
                        dst: "any".to_string(),
                        src_port: None,
                        dst_port: None,
                        hits: 0,
                    },
                ],
            },
        );
        st
    }

    #[test]
    fn eapol_ethertypes() {
        // §7 C15: accept 0x888E AND the Cisco-defined 0x876F;
        // send 0x888E by default.
        assert!(eapol_ethertype_accepted(0x888E));
        assert!(eapol_ethertype_accepted(0x876F));
        assert!(!eapol_ethertype_accepted(0x0800));
        assert!(!eapol_ethertype_accepted(0x88CC));
        assert_eq!(eapol_send_ethertype(), 0x888E);
        assert_eq!(EAPOL_ETHERTYPE_CISCO, 0x876F);
    }

    #[test]
    fn first_match_acl() {
        let mut st = state_with_acl();
        // Rule 10 (deny, tcp/22 from 10/8) wins over rule 30 (permit ip).
        assert!(!st.eval_acl("WEB", "tcp", 0x0a000005, 0x0a000006, 22));
        // Same source, port 80: rule 10 does not match (dport), rule 20 permits.
        assert!(st.eval_acl("WEB", "tcp", 0x0a000005, 0x0a000006, 80));
        // UDP 53 from outside 10/8: rule 10/20 do not match (proto/port),
        // rule 30 (permit ip) does.
        assert!(st.eval_acl("WEB", "udp", 0xc0a80001, 0x08080808, 53));
        // Hit counters: rule 10 hit once, rule 20 once, rule 30 once.
        let acl = &st.acls["WEB"];
        assert_eq!(acl.rules[0].hits, 1);
        assert_eq!(acl.rules[1].hits, 1);
        assert_eq!(acl.rules[2].hits, 1);
        // The immutable variant agrees but does not count.
        assert!(!st.eval_acl_imm("WEB", "tcp", 0x0a000005, 0x0a000006, 22));
        assert_eq!(st.acls["WEB"].rules[0].hits, 1);
    }

    #[test]
    fn default_deny() {
        let mut st = state_with_acl();
        // Unknown ACL: deny.
        assert!(!st.eval_acl("NOPE", "tcp", 0, 0, 80));
        assert!(!st.eval_acl_imm("NOPE", "tcp", 0, 0, 80));
        // ACL with only a deny rule: everything else is denied too.
        st.acls.insert(
            "DENY-ALL".to_string(),
            Acl {
                name: "DENY-ALL".to_string(),
                kind: "ipv4".to_string(),
                rules: vec![AclRule {
                    seq: 10,
                    action: "deny".to_string(),
                    protocol: "ip".to_string(),
                    src: "any".to_string(),
                    dst: "any".to_string(),
                    src_port: None,
                    dst_port: None,
                    hits: 0,
                }],
            },
        );
        assert!(!st.eval_acl("DENY-ALL", "tcp", 1, 2, 80));
        // Empty ACL: deny.
        st.acls.insert(
            "EMPTY".to_string(),
            Acl {
                name: "EMPTY".to_string(),
                kind: "ipv4".to_string(),
                rules: vec![],
            },
        );
        assert!(!st.eval_acl("EMPTY", "tcp", 1, 2, 80));
    }

    #[test]
    fn dai_binding_check() {
        let mut st = SecurityState {
            dai_enabled: true,
            ..Default::default()
        };
        st.dhcp_bindings.insert(
            0x0a00000a,
            DhcpBinding {
                ip: 0x0a00000a,
                mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
                vlan: 10,
                port: 1,
            },
        );
        // Matching binding validates.
        assert!(st.dai_validates(0x0a00000a, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
        // Same IP, wrong MAC: spoofed, rejected.
        assert!(!st.dai_validates(0x0a00000a, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]));
        // No binding at all: rejected (fail closed).
        assert!(!st.dai_validates(0x0a00000b, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
        // A trusted port validates even without a binding.
        st.trusted_ports.insert(9);
        assert!(st.dai_validates_on_port(0x0a00000b, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], 9));
        assert!(!st.dai_validates_on_port(0x0a00000b, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], 1));
        // DAI disabled: everything validates.
        st.dai_enabled = false;
        assert!(st.dai_validates(0x0a00000b, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
    }

    #[test]
    fn snooping_trust() {
        let mut st = SecurityState::default();
        st.dhcp_snooping_vlans.insert(10);
        st.trusted_ports.insert(0);
        // Snooped VLAN: only the trusted (uplink) port is allowed.
        assert!(st.dhcp_snooping_allows(0, 10));
        assert!(!st.dhcp_snooping_allows(1, 10));
        assert!(!st.dhcp_snooping_allows(5, 10));
        // Unsnooped VLAN: unrestricted on any port.
        assert!(st.dhcp_snooping_allows(1, 20));
        assert!(st.dhcp_snooping_allows(5, 20));
    }

    #[test]
    fn save_and_show_lines() {
        let mut st = state_with_acl();
        st.dhcp_snooping_vlans.insert(10);
        st.dai_enabled = true;
        let lines = st.save_lines();
        assert!(lines.iter().any(|l| l == "ip access-list ipv4 WEB"));
        assert!(lines.iter().any(|l| l.contains("10 deny tcp 10.0.0.0/8 any eq 22")));
        assert!(lines.iter().any(|l| l == "dhcp snooping vlan 10"));
        assert!(lines.iter().any(|l| l == "ip arp inspection enable"));
        assert!(st.show().contains("WEB"));
    }
}
