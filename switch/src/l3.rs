//! Layer-3 state: SVIs, ARP/ND, the routing table (including VRFs),
//! policy-based routing, route maps and prefix lists.
//!
//! This is plain data plus the small pure helpers the dataplane needs
//! (IPv4 parsing/formatting, checksums, ARP/ICMP frame construction).
//! It deliberately does not depend on `crate::model::Switch` so the
//! integrator can wire it in without creating a module cycle.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// A switched virtual interface: one VLAN with optional L3 addresses.
#[derive(Clone, Debug, Default)]
pub struct Svi {
    pub vlan: u16,
    pub ipv4: Option<(u32, u8)>,
    pub ipv6: Option<String>,
    pub admin_up: bool,
    pub mac: [u8; 6],
}

impl Svi {
    pub fn new(vlan: u16) -> Self {
        Svi {
            vlan,
            ipv4: None,
            ipv6: None,
            admin_up: true,
            // Locally administered MAC derived from the VLAN id.
            mac: [
                0x02,
                0x00,
                0x5e,
                0x00,
                (vlan >> 8) as u8,
                (vlan & 0xff) as u8,
            ],
        }
    }
}

/// One ARP cache entry.
#[derive(Clone, Debug, Default)]
pub struct ArpEntry {
    pub ip: u32,
    pub mac: [u8; 6],
    pub vlan: u16,
    pub is_static: bool,
}

/// One route. `protocol` is a plain `String` (e.g. "static", "ospf",
/// "bgp", "connected") so `Default` stays trivial; it is therefore
/// `Clone` but not `Copy`.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub prefix: u32,
    pub len: u8,
    pub next_hop: u32,
    pub out_vlan: u16,
    pub admin_distance: u8,
    pub metric: u32,
    pub protocol: String,
    pub vrf: String,
}

impl Route {
    // Phase-1 signature: a route carries its full key + attributes as
    // separate fields; a builder would churn every routing call site.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        prefix: u32,
        len: u8,
        next_hop: u32,
        out_vlan: u16,
        admin_distance: u8,
        metric: u32,
        protocol: &str,
        vrf: &str,
    ) -> Self {
        Route {
            prefix,
            len,
            next_hop,
            out_vlan,
            admin_distance,
            metric,
            protocol: protocol.to_string(),
            vrf: vrf.to_string(),
        }
    }

    /// Network address of this route (prefix with host bits cleared).
    pub fn network(&self) -> u32 {
        self.prefix & mask(self.len)
    }

    /// Does this route cover `dst`?
    pub fn matches(&self, dst: u32) -> bool {
        dst & mask(self.len) == self.network()
    }
}

/// Mask with the top `len` bits set (0 for /0, all ones for /32).
pub fn mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else if len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - len)
    }
}

// ---------------------------------------------------------------------------
// L3 state
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct L3State {
    pub svis: BTreeMap<u16, Svi>,
    pub arp: BTreeMap<u32, ArpEntry>,
    /// IPv6 neighbour cache: address string -> MAC.
    pub nd: BTreeMap<String, [u8; 6]>,
    /// Global (default-VRF) routes.
    pub routes: Vec<Route>,
    /// Per-VRF routes, keyed by VRF name.
    pub vrfs: BTreeMap<String, Vec<Route>>,
    /// Policy-based routing: policy name -> description / match text.
    pub pbr_policies: BTreeMap<String, String>,
    pub route_maps: BTreeMap<String, Vec<String>>,
    pub prefix_lists: BTreeMap<String, Vec<String>>,
    pub icmp_redirects: bool,
}

impl L3State {
    /// Create (or return) the SVI for `vlan`.
    pub fn add_svi(&mut self, vlan: u16) -> &mut Svi {
        self.svis.entry(vlan).or_insert_with(|| Svi::new(vlan))
    }

    /// Set the primary IPv4 address of an SVI, creating it if needed.
    pub fn set_svi_ipv4(&mut self, vlan: u16, ip: u32, len: u8) -> &mut Svi {
        let svi = self.add_svi(vlan);
        svi.ipv4 = Some((ip, len));
        svi
    }

    /// Add a static route (admin distance 1, metric 0) to the default VRF.
    pub fn add_static(&mut self, prefix: u32, len: u8, next_hop: u32, out_vlan: u16) {
        self.routes.push(Route::new(
            prefix, len, next_hop, out_vlan, 1, 0, "static", "default",
        ));
    }

    /// Add an arbitrary route (to the global table, or to its VRF table
    /// when `route.vrf` names a non-default VRF).
    pub fn add_route(&mut self, route: Route) {
        if route.vrf.is_empty() || route.vrf == "default" {
            self.routes.push(route);
        } else {
            self.vrfs.entry(route.vrf.clone()).or_default().push(route);
        }
    }

    /// All routes visible in `vrf`. VRF tables are isolated: "default"
    /// (or "") sees only the global table, and a named VRF sees only
    /// its own table (an unknown VRF sees nothing).
    fn routes_for<'a>(&'a self, vrf: &str) -> Vec<&'a Route> {
        if vrf.is_empty() || vrf == "default" {
            self.routes.iter().collect()
        } else {
            match self.vrfs.get(vrf) {
                Some(v) => v.iter().collect(),
                None => Vec::new(),
            }
        }
    }

    /// Longest-prefix match for `dst` in `vrf`. Ties break on lowest
    /// admin distance, then lowest metric, then lowest next-hop.
    pub fn lookup(&self, dst: u32, vrf: &str) -> Option<Route> {
        self.routes_for(vrf)
            .into_iter()
            .filter(|r| r.matches(dst))
            .min_by(|a, b| {
                b.len
                    .cmp(&a.len)
                    .then(a.admin_distance.cmp(&b.admin_distance))
                    .then(a.metric.cmp(&b.metric))
                    .then(a.next_hop.cmp(&b.next_hop))
            })
            .cloned()
    }

    /// All equal-cost paths for the best route to `dst`: same prefix
    /// length, admin distance and metric as the best match, one entry
    /// per distinct next-hop.
    pub fn ecmp_routes(&self, dst: u32, vrf: &str) -> Vec<Route> {
        let Some(best) = self.lookup(dst, vrf) else {
            return Vec::new();
        };
        let mut out: Vec<Route> = self
            .routes_for(vrf)
            .into_iter()
            .filter(|r| {
                r.matches(dst)
                    && r.len == best.len
                    && r.admin_distance == best.admin_distance
                    && r.metric == best.metric
            })
            .cloned()
            .collect();
        out.sort_by_key(|r| r.next_hop);
        out.dedup_by_key(|r| r.next_hop);
        out
    }

    /// MAC for an ARP entry, if present.
    pub fn arp_lookup(&self, ip: u32) -> Option<[u8; 6]> {
        self.arp.get(&ip).map(|e| e.mac)
    }

    /// Learn (or refresh) a dynamic ARP entry. A static entry is never
    /// overwritten by a dynamic learn.
    pub fn arp_learn(&mut self, ip: u32, mac: [u8; 6], vlan: u16) {
        match self.arp.get(&ip) {
            Some(e) if e.is_static => {}
            _ => {
                self.arp.insert(
                    ip,
                    ArpEntry {
                        ip,
                        mac,
                        vlan,
                        is_static: false,
                    },
                );
            }
        }
    }

    /// Add or replace a static ARP entry.
    pub fn arp_add_static(&mut self, ip: u32, mac: [u8; 6], vlan: u16) {
        self.arp.insert(
            ip,
            ArpEntry {
                ip,
                mac,
                vlan,
                is_static: true,
            },
        );
    }

    /// Human-readable summary: SVIs, routes and ARP entries.
    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str("SVIs:\n");
        for svi in self.svis.values() {
            let ip = match svi.ipv4 {
                Some((ip, len)) => format!("{}/{}", fmt_ipv4(ip), len),
                None => "-".to_string(),
            };
            out.push_str(&format!(
                "  Vlan{}  {}  {}  {}\n",
                svi.vlan,
                ip,
                if svi.admin_up { "up" } else { "down" },
                crate::packet::format_mac(svi.mac),
            ));
        }
        out.push_str(&self.show_ip_route());
        out.push_str(&self.show_arp());
        out
    }

    /// `show ip route`-style listing (global table, then each VRF).
    pub fn show_ip_route(&self) -> String {
        let mut out = String::from("IP routes:\n");
        let mut all: Vec<&Route> = self.routes.iter().collect();
        all.sort();
        for r in all {
            out.push_str(&format!(
                "  {} {}/{} via {} vlan {} [{}] metric {} ({})\n",
                if r.vrf.is_empty() { "default" } else { &r.vrf },
                fmt_ipv4(r.network()),
                r.len,
                fmt_ipv4(r.next_hop),
                r.out_vlan,
                r.admin_distance,
                r.metric,
                r.protocol,
            ));
        }
        for (vrf, routes) in &self.vrfs {
            let mut rs: Vec<&Route> = routes.iter().collect();
            rs.sort();
            for r in rs {
                out.push_str(&format!(
                    "  {} {}/{} via {} vlan {} [{}] metric {} ({})\n",
                    vrf,
                    fmt_ipv4(r.network()),
                    r.len,
                    fmt_ipv4(r.next_hop),
                    r.out_vlan,
                    r.admin_distance,
                    r.metric,
                    r.protocol,
                ));
            }
        }
        out
    }

    /// `show arp`-style listing.
    pub fn show_arp(&self) -> String {
        let mut out = String::from("ARP table:\n");
        for e in self.arp.values() {
            out.push_str(&format!(
                "  {}  {}  vlan {}  {}\n",
                fmt_ipv4(e.ip),
                crate::packet::format_mac(e.mac),
                e.vlan,
                if e.is_static { "static" } else { "dynamic" },
            ));
        }
        out
    }

    /// Startup-config lines for the L3 state.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        for svi in self.svis.values() {
            lines.push(format!("interface vlan {}", svi.vlan));
            if let Some((ip, len)) = svi.ipv4 {
                lines.push(format!(" ip address {}/{}", fmt_ipv4(ip), len));
            }
            if let Some(v6) = &svi.ipv6 {
                lines.push(format!(" ipv6 address {}", v6));
            }
            lines.push(if svi.admin_up {
                " no shutdown".to_string()
            } else {
                " shutdown".to_string()
            });
            lines.push(" exit".to_string());
        }
        let mut all: Vec<&Route> = self.routes.iter().collect();
        for v in self.vrfs.values() {
            all.extend(v.iter());
        }
        all.sort();
        for r in all {
            if r.protocol == "static" {
                if r.vrf.is_empty() || r.vrf == "default" {
                    lines.push(format!(
                        "ip route {}/{} {}",
                        fmt_ipv4(r.network()),
                        r.len,
                        fmt_ipv4(r.next_hop)
                    ));
                } else {
                    lines.push(format!(
                        "ip route vrf {} {}/{} {}",
                        r.vrf,
                        fmt_ipv4(r.network()),
                        r.len,
                        fmt_ipv4(r.next_hop)
                    ));
                }
            }
        }
        for (name, entries) in &self.route_maps {
            lines.push(format!("route-map {} permit 10", name));
            for e in entries {
                lines.push(format!(" {}", e));
            }
        }
        for (name, entries) in &self.prefix_lists {
            for e in entries {
                lines.push(format!("ip prefix-list {} {}", name, e));
            }
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// IPv4 helpers
// ---------------------------------------------------------------------------

/// Parse a dotted-quad IPv4 address. Returns the address in host order
/// as a `u32` (first octet in the most significant byte).
pub fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out: u32 = 0;
    for p in parts {
        if p.is_empty() || p.len() > 3 {
            return None;
        }
        if !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let v: u32 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        out = (out << 8) | v;
    }
    Some(out)
}

/// Format a `u32` IPv4 address as dotted quad.
pub fn fmt_ipv4(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

/// Parse `A.B.C.D/L` into (address, prefix length).
pub fn parse_prefix(s: &str) -> Option<(u32, u8)> {
    let (addr, len) = s.trim().split_once('/')?;
    let ip = parse_ipv4(addr)?;
    let len: u8 = len.trim().parse().ok()?;
    if len > 32 {
        return None;
    }
    Some((ip, len))
}

/// Internet checksum (RFC 1071) over `data`: one's-complement sum of
/// 16-bit big-endian words, odd trailing byte padded with zero, result
/// complemented. A correct packet (checksum field included) sums to 0.
pub fn ipv4_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (pairs, remainder) = data.as_chunks::<2>();
    for w in pairs {
        sum += u16::from_be_bytes([w[0], w[1]]) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

// ---------------------------------------------------------------------------
// Frame construction
// ---------------------------------------------------------------------------

/// Build a complete Ethernet ARP reply frame (42 bytes, no FCS):
/// `sender` (MAC + IP) answers `target` (MAC + IP).
pub fn build_arp_reply(
    sender_mac: [u8; 6],
    sender_ip: u32,
    target_mac: [u8; 6],
    target_ip: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(42);
    out.extend_from_slice(&target_mac); // dst = the requester
    out.extend_from_slice(&sender_mac); // src = us
    out.extend_from_slice(&0x0806u16.to_be_bytes()); // EtherType ARP
    out.extend_from_slice(&1u16.to_be_bytes()); // hardware type: Ethernet
    out.extend_from_slice(&0x0800u16.to_be_bytes()); // protocol type: IPv4
    out.push(6); // hardware address length
    out.push(4); // protocol address length
    out.extend_from_slice(&2u16.to_be_bytes()); // opcode: reply
    out.extend_from_slice(&sender_mac);
    out.extend_from_slice(&sender_ip.to_be_bytes());
    out.extend_from_slice(&target_mac);
    out.extend_from_slice(&target_ip.to_be_bytes());
    out
}

/// Build an ICMP echo reply from a received IPv4 echo-request packet
/// (full IP packet, header included). Swaps source/destination, sets
/// TTL to 64, recomputes both checksums. Returns an empty vec when the
/// input is not a valid IPv4 ICMP echo request.
pub fn build_icmp_echo_reply(ip_packet: &[u8]) -> Vec<u8> {
    if ip_packet.len() < 28 {
        return Vec::new();
    }
    if ip_packet[0] >> 4 != 4 {
        return Vec::new();
    }
    let ihl = ((ip_packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip_packet.len() < ihl + 8 {
        return Vec::new();
    }
    if ip_packet[9] != 1 {
        return Vec::new(); // not ICMP
    }
    if ip_packet[ihl] != 8 {
        return Vec::new(); // not echo request
    }
    let mut out = ip_packet.to_vec();
    // Swap source and destination addresses.
    out[12..16].copy_from_slice(&ip_packet[16..20]);
    out[16..20].copy_from_slice(&ip_packet[12..16]);
    // TTL 64.
    out[8] = 64;
    // Recompute the IPv4 header checksum.
    out[10] = 0;
    out[11] = 0;
    let csum = ipv4_checksum(&out[..ihl]);
    out[10..12].copy_from_slice(&csum.to_be_bytes());
    // ICMP echo reply: type 0, code 0, checksum recomputed.
    out[ihl] = 0;
    out[ihl + 1] = 0;
    out[ihl + 2] = 0;
    out[ihl + 3] = 0;
    let icmp_csum = ipv4_checksum(&out[ihl..]);
    out[ihl + 2..ihl + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    out
}

/// Decrement the TTL of an IPv4 header in place and fix its checksum.
/// Returns false (leaving the header untouched) when the slice is not
/// a valid IPv4 header or the TTL is already zero.
pub fn dec_ttl_and_checksum(ip_header: &mut [u8]) -> bool {
    if ip_header.len() < 20 {
        return false;
    }
    if ip_header[0] >> 4 != 4 {
        return false;
    }
    if ip_header[8] == 0 {
        return false;
    }
    ip_header[8] -= 1;
    ip_header[10] = 0;
    ip_header[11] = 0;
    let ihl = ((ip_header[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip_header.len() < ihl {
        return false;
    }
    let csum = ipv4_checksum(&ip_header[..ihl]);
    ip_header[10..12].copy_from_slice(&csum.to_be_bytes());
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const MAC_B: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];

    #[test]
    fn ipv4_parse_format_roundtrip() {
        assert_eq!(parse_ipv4("10.0.0.1"), Some(0x0a00_0001));
        assert_eq!(parse_ipv4("192.168.1.255"), Some(0xc0a8_01ff));
        assert_eq!(fmt_ipv4(0x0a00_0001), "10.0.0.1");
        assert_eq!(fmt_ipv4(parse_ipv4("1.2.3.4").unwrap()), "1.2.3.4");
        assert_eq!(parse_ipv4("256.0.0.1"), None);
        assert_eq!(parse_ipv4("10.0.0"), None);
        assert_eq!(parse_ipv4("10.0.0.1.2"), None);
        assert_eq!(parse_ipv4("a.b.c.d"), None);
        assert_eq!(parse_ipv4(""), None);
        assert_eq!(parse_prefix("10.1.0.0/16"), Some((0x0a01_0000, 16)));
        assert_eq!(parse_prefix("10.1.0.0/33"), None);
        assert_eq!(parse_prefix("10.1.0.0"), None);
    }

    #[test]
    fn lookup_longest_prefix_then_ad_then_metric() {
        let mut l3 = L3State::default();
        l3.add_static(parse_ipv4("0.0.0.0").unwrap(), 0, parse_ipv4("10.0.0.254").unwrap(), 1);
        l3.add_static(parse_ipv4("10.0.0.0").unwrap(), 8, parse_ipv4("10.0.0.1").unwrap(), 10);
        l3.add_static(parse_ipv4("10.1.0.0").unwrap(), 16, parse_ipv4("10.0.0.2").unwrap(), 10);
        // Longer prefix wins over the /8 and the default.
        let r = l3.lookup(parse_ipv4("10.1.2.3").unwrap(), "default").unwrap();
        assert_eq!(r.len, 16);
        assert_eq!(r.next_hop, parse_ipv4("10.0.0.2").unwrap());
        // /8 wins over the default.
        let r = l3.lookup(parse_ipv4("10.2.0.1").unwrap(), "default").unwrap();
        assert_eq!(r.len, 8);
        // Only the default matches.
        let r = l3.lookup(parse_ipv4("8.8.8.8").unwrap(), "default").unwrap();
        assert_eq!(r.len, 0);
        // Lower admin distance wins at the same length.
        let mut l3b = L3State::default();
        l3b.add_route(Route::new(0x0a00_0000, 8, 0x0a00_0001, 10, 110, 10, "ospf", "default"));
        l3b.add_route(Route::new(0x0a00_0000, 8, 0x0a00_0002, 10, 1, 10, "static", "default"));
        let r = l3b.lookup(0x0a01_0203, "default").unwrap();
        assert_eq!(r.next_hop, 0x0a00_0002);
        // Lower metric wins at the same length and AD.
        let mut l3c = L3State::default();
        l3c.add_route(Route::new(0x0a00_0000, 8, 0x0a00_0001, 10, 1, 20, "static", "default"));
        l3c.add_route(Route::new(0x0a00_0000, 8, 0x0a00_0002, 10, 1, 5, "static", "default"));
        assert_eq!(l3c.lookup(0x0a01_0203, "default").unwrap().next_hop, 0x0a00_0002);
        // No route at all.
        assert!(L3State::default().lookup(0x0a01_0203, "default").is_none());
    }

    #[test]
    fn ecmp_returns_equal_cost_next_hops_only() {
        let mut l3 = L3State::default();
        l3.add_route(Route::new(0x0a00_0000, 8, 0x0a00_0001, 10, 1, 0, "static", "default"));
        l3.add_route(Route::new(0x0a00_0000, 8, 0x0a00_0002, 10, 1, 0, "static", "default"));
        l3.add_route(Route::new(0x0a00_0000, 8, 0x0a00_0003, 10, 1, 5, "static", "default"));
        let ecmp = l3.ecmp_routes(0x0a05_0607, "default");
        assert_eq!(ecmp.len(), 2);
        assert_eq!(ecmp[0].next_hop, 0x0a00_0001);
        assert_eq!(ecmp[1].next_hop, 0x0a00_0002);
        assert!(l3.ecmp_routes(0x0808_0808, "default").is_empty());
    }

    #[test]
    fn vrf_routes_are_isolated() {
        let mut l3 = L3State::default();
        l3.add_route(Route::new(0x0a00_0000, 8, 0x0a00_0001, 10, 1, 0, "static", "default"));
        l3.add_route(Route::new(0x0a00_0000, 8, 0x0a00_0009, 20, 1, 0, "static", "blue"));
        assert_eq!(l3.lookup(0x0a01_0001, "blue").unwrap().next_hop, 0x0a00_0009);
        assert_eq!(l3.lookup(0x0a01_0001, "default").unwrap().next_hop, 0x0a00_0001);
        // An unknown VRF sees no routes at all (no global-table leak).
        assert!(l3.lookup(0x0a01_0001, "red").is_none());
    }

    #[test]
    fn arp_learn_and_static() {
        let mut l3 = L3State::default();
        assert_eq!(l3.arp_lookup(0x0a00_0001), None);
        l3.arp_learn(0x0a00_0001, MAC_A, 10);
        assert_eq!(l3.arp_lookup(0x0a00_0001), Some(MAC_A));
        l3.arp_learn(0x0a00_0001, MAC_B, 10);
        assert_eq!(l3.arp_lookup(0x0a00_0001), Some(MAC_B));
        l3.arp_add_static(0x0a00_0001, MAC_A, 10);
        l3.arp_learn(0x0a00_0001, MAC_B, 10);
        assert_eq!(l3.arp_lookup(0x0a00_0001), Some(MAC_A), "static wins");
    }

    #[test]
    fn arp_reply_bytes_are_a_real_reply() {
        let frame = build_arp_reply(MAC_A, 0x0a00_0001, MAC_B, 0x0a00_0002);
        assert_eq!(frame.len(), 42);
        assert_eq!(&frame[0..6], &MAC_B); // dst = requester
        assert_eq!(&frame[6..12], &MAC_A); // src = us
        assert_eq!(&frame[12..14], &[0x08, 0x06]); // EtherType ARP
        assert_eq!(&frame[14..16], &[0x00, 0x01]); // Ethernet
        assert_eq!(&frame[16..18], &[0x08, 0x00]); // IPv4
        assert_eq!(frame[18], 6);
        assert_eq!(frame[19], 4);
        assert_eq!(&frame[20..22], &[0x00, 0x02]); // opcode reply
        assert_eq!(&frame[22..28], &MAC_A); // sender MAC
        assert_eq!(&frame[28..32], &0x0a00_0001u32.to_be_bytes()); // sender IP
        assert_eq!(&frame[32..38], &MAC_B); // target MAC
        assert_eq!(&frame[38..42], &0x0a00_0002u32.to_be_bytes()); // target IP
    }

    #[test]
    fn icmp_echo_reply_swaps_and_rechecksums() {
        // Build a minimal IPv4 echo request: 20-byte header + 8-byte ICMP.
        let mut req = vec![0u8; 28];
        req[0] = 0x45;
        req[2..4].copy_from_slice(&28u16.to_be_bytes());
        req[8] = 64;
        req[9] = 1; // ICMP
        req[12..16].copy_from_slice(&0x0a00_0001u32.to_be_bytes());
        req[16..20].copy_from_slice(&0x0a00_0002u32.to_be_bytes());
        req[20] = 8; // echo request
        req[24..28].copy_from_slice(b"ping");
        // Valid checksums on the request.
        let c = ipv4_checksum(&req[..20]);
        req[10..12].copy_from_slice(&c.to_be_bytes());
        let ic = ipv4_checksum(&req[20..]);
        req[22..24].copy_from_slice(&ic.to_be_bytes());

        let rep = build_icmp_echo_reply(&req);
        assert_eq!(rep.len(), 28);
        assert_eq!(&rep[12..16], &0x0a00_0002u32.to_be_bytes());
        assert_eq!(&rep[16..20], &0x0a00_0001u32.to_be_bytes());
        assert_eq!(rep[20], 0, "echo reply");
        assert_eq!(ipv4_checksum(&rep[..20]), 0, "IP checksum valid");
        assert_eq!(ipv4_checksum(&rep[20..]), 0, "ICMP checksum valid");
        assert_eq!(&rep[24..28], b"ping");
        // Non-ICMP and non-echo inputs are rejected.
        let mut bad = req.clone();
        bad[9] = 6;
        assert!(build_icmp_echo_reply(&bad).is_empty());
        assert!(build_icmp_echo_reply(&req[..10]).is_empty());
    }

    #[test]
    fn checksum_and_ttl_decrement() {
        // RFC 1071 example: checksum of the all-zero header is 0xffff.
        assert_eq!(ipv4_checksum(&[0u8; 20]), 0xffff);
        let mut hdr = vec![0u8; 20];
        hdr[0] = 0x45;
        hdr[8] = 5;
        assert!(dec_ttl_and_checksum(&mut hdr));
        assert_eq!(hdr[8], 4);
        assert_eq!(ipv4_checksum(&hdr), 0, "header checksum valid after decrement");
        hdr[8] = 0;
        assert!(!dec_ttl_and_checksum(&mut hdr), "TTL 0 is not decremented");
        assert!(!dec_ttl_and_checksum(&mut [0u8; 10]), "short header rejected");
    }

    #[test]
    fn svi_and_save_lines() {
        let mut l3 = L3State::default();
        l3.set_svi_ipv4(10, 0x0a00_0001, 24);
        l3.add_static(0x0a01_0000, 16, 0x0a00_0002, 10);
        let lines = l3.save_lines();
        assert!(lines.contains(&"interface vlan 10".to_string()));
        assert!(lines.contains(&" ip address 10.0.0.1/24".to_string()));
        assert!(lines.contains(&"ip route 10.1.0.0/16 10.0.0.2".to_string()));
        assert!(l3.show().contains("Vlan10"));
        assert!(l3.show_ip_route().contains("10.1.0.0/16"));
        assert!(l3.show_arp().contains("ARP table"));
    }
}
