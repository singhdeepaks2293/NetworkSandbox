//! VXLAN / EVPN state and wire format.
//!
//! Rust only, `std` only. No dependency on `crate::model::Switch`
//! (the integrator wires this module into `model.rs` / `cli.rs` /
//! `dataplane.rs`); plain types only, so there are no import cycles.
//!
//! Wire format implemented here is real, not a stub:
//! outer Ethernet + IPv4 (correct header checksum) + UDP (dst 4789)
//! + 8-byte VXLAN header (I flag set, 24-bit VNI) + inner Ethernet frame.
//!
//! See RFC 7348.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::BTreeMap;

/// IANA VXLAN UDP destination port (RFC 7348). Cisco (§7 C8): UDP
/// 4789 is IANA-assigned and "is not configurable" on Nexus NX-OS —
/// hard-coded here, never configurable, and 8472 (early Linux) is
/// NOT accepted anywhere in this module; a 8472 peer is
/// non-interoperable. Cisco Nexus 9000 VXLAN guide 10.6:
/// https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/vxlan/cisco-nexus-9000-series-nx-os-vxlan-configuration-guide-release-106x/m_configuring_vxlan_93x.html
pub const VXLAN_PORT: u16 = 4789;

/// A VXLAN Tunnel Endpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vtep {
    pub name: String,
    pub source_ip: u32,
    pub vnis: Vec<u32>,
}

/// A VXLAN Network Identifier (one L2 segment, optionally an L3 VNI).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vni {
    pub id: u32,
    pub vlan: u16,
    pub vrf: String,
    /// `"l2"` or `"l3"`.
    pub kind: String,
    pub anycast_gw: Option<u32>,
    /// `"none"` / `"symmetric"` / `"asymmetric"`.
    pub irb: String,
}

/// One EVPN route. Only the fields this switch models are kept:
/// route types 2 (MAC/IP advertisement) and 3 (inclusive multicast) are
/// the ones normally advertised; other types are carried opaquely.
///
/// Citation (§7 C4): EVPN route types 1–4 are defined by RFC 7432;
/// Type 5 (IP Prefix) is defined by RFC 9136, NOT RFC 7432 — do not
/// cite RFC 7432 for Type 5. Behaviour follows Cisco (Types 1–5
/// supported); the citation follows the correct RFC.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EvpnRoute {
    pub rt_type: u8,
    pub rd: String,
    pub rt: String,
    pub mac: Option<[u8; 6]>,
    pub ip: Option<u32>,
    pub vni: u32,
    pub next_hop: u32,
}

/// The RFC that defines an EVPN route type (§7 C4): Types 1–4 are
/// RFC 7432; Type 5 (IP Prefix) is RFC 9136. Returns `None` for
/// route types this switch does not attribute (0, 6+).
pub fn evpn_route_type_rfc(rt_type: u8) -> Option<&'static str> {
    match rt_type {
        1..=4 => Some("RFC 7432"),
        5 => Some("RFC 9136"),
        _ => None,
    }
}

/// All VXLAN / EVPN state for the switch.
#[derive(Clone, Debug, Default)]
pub struct VxlanState {
    pub vteps: BTreeMap<String, Vtep>,
    pub vnis: BTreeMap<u32, Vni>,
    pub evpn_routes: Vec<EvpnRoute>,
    /// (VNI, IPv4) -> MAC, learned from EVPN type-2 routes / ARP replies.
    /// Used for ARP suppression: answer ARP locally instead of flooding.
    pub arp_suppression: BTreeMap<(u32, u32), [u8; 6]>,
    /// VNI -> remote VTEP names / IPs used for BUM (flood) traffic.
    pub flood_list: BTreeMap<u32, Vec<String>>,
}

// ---------------------------------------------------------------------------
// IPv4 helpers
// ---------------------------------------------------------------------------

/// Internet checksum (RFC 1071) over `data`.
///
/// The input is treated as a sequence of big-endian 16-bit words; an odd
/// trailing byte is padded with a zero byte. Returns the one's-complement
/// of the folded sum. When called over a header whose checksum field
/// already holds the correct value, the result is 0.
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

/// Parse a dotted-decimal IPv4 address, e.g. `"10.0.0.1"`, into a
/// big-endian u32 (`10.0.0.1` -> `0x0a000001`). Returns `None` on any
/// malformed input (wrong octet count, non-numeric octet, octet > 255,
/// empty components, trailing/leading junk).
pub fn parse_ipv4(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut ip: u32 = 0;
    for part in parts {
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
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

/// Format a big-endian u32 IPv4 address as dotted decimal.
pub fn fmt_ipv4(ip: u32) -> String {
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

// ---------------------------------------------------------------------------
// VXLAN wire format (RFC 7348)
// ---------------------------------------------------------------------------

/// Encapsulate an inner Ethernet frame in VXLAN.
///
/// Layout of the returned frame:
/// ```text
/// outer Ethernet (14): dst_mac | src_mac | 0x0800
/// outer IPv4     (20): version/IHL 0x45, TOS 0, total-length,
///                      ID 0, flags 0, TTL 64, protocol 17 (UDP),
///                      header checksum (computed), src_ip, dst_ip
/// outer UDP      ( 8): src port 49152, dst port 4789, length, checksum 0
/// VXLAN header   ( 8): flags 0x08 (I flag), 3 reserved bytes,
///                      VNI (24 bits), 1 reserved byte
/// inner Ethernet frame (as supplied)
/// ```
/// The VNI is masked to 24 bits. The UDP source port is a fixed
/// deterministic value (real implementations hash the inner frame;
/// a fixed port keeps this software model deterministic).
pub fn vxlan_encap(
    inner_eth: &[u8],
    vni: u32,
    src_ip: u32,
    dst_ip: u32,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
) -> Vec<u8> {
    let vni = vni & 0x00ff_ffff;
    let udp_len = 8u16 + 8 + inner_eth.len() as u16;
    let total_len = 20u16 + udp_len;
    let mut frame = Vec::with_capacity(14 + total_len as usize);

    // Outer Ethernet.
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    // Outer IPv4 header (checksum filled in after the header is built).
    let ip_start = frame.len();
    frame.push(0x45); // version 4, IHL 5 (20 bytes)
    frame.push(0); // TOS
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // identification
    frame.extend_from_slice(&0u16.to_be_bytes()); // flags + fragment offset
    frame.push(64); // TTL
    frame.push(17); // protocol: UDP
    frame.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    frame.extend_from_slice(&src_ip.to_be_bytes());
    frame.extend_from_slice(&dst_ip.to_be_bytes());
    let csum = ipv4_checksum(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&csum.to_be_bytes());

    // Outer UDP.
    frame.extend_from_slice(&49152u16.to_be_bytes()); // source port
    frame.extend_from_slice(&VXLAN_PORT.to_be_bytes()); // dest port 4789
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // checksum: 0 (optional for IPv4)

    // VXLAN header: I flag (0x08), 3 reserved bytes, 24-bit VNI, 1 reserved byte.
    frame.push(0x08);
    frame.extend_from_slice(&[0, 0, 0]);
    frame.extend_from_slice(&[(vni >> 16) as u8, (vni >> 8) as u8, vni as u8]);
    frame.push(0);

    // Inner frame.
    frame.extend_from_slice(inner_eth);
    frame
}

/// Decapsulate a VXLAN frame.
///
/// Parses outer Ethernet / IPv4 / UDP / VXLAN and returns
/// `(vni, inner_eth_frame)` on success. Returns `None` when the frame
/// is too short, is not IPv4/UDP, has a UDP destination port other than
/// 4789, or has the VXLAN I flag clear. The IPv4 header checksum is
/// deliberately not enforced here (receivers in this model accept the
/// frame; `ipv4_checksum` is the tool for validating it).
pub fn vxlan_decap(frame: &[u8]) -> Option<(u32, Vec<u8>)> {
    // Minimum: outer eth (14) + IPv4 (20) + UDP (8) + VXLAN (8).
    if frame.len() < 50 {
        return None;
    }
    // Outer Ethernet: ethertype must be IPv4.
    if u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
        return None;
    }
    // Outer IPv4.
    let ihl = (frame[14] & 0x0f) as usize * 4;
    if ihl < 20 || frame.len() < 14 + ihl + 8 + 8 {
        return None;
    }
    if frame[14 + 9] != 17 {
        return None; // not UDP
    }
    let udp_start = 14 + ihl;
    let dst_port = u16::from_be_bytes([frame[udp_start + 2], frame[udp_start + 3]]);
    if dst_port != VXLAN_PORT {
        return None;
    }
    // VXLAN header.
    let vxlan_start = udp_start + 8;
    if frame[vxlan_start] & 0x08 == 0 {
        return None; // I flag clear: no valid VNI present
    }
    let vni = ((frame[vxlan_start + 4] as u32) << 16)
        | ((frame[vxlan_start + 5] as u32) << 8)
        | (frame[vxlan_start + 6] as u32);
    let inner_start = vxlan_start + 8;
    Some((vni, frame[inner_start..].to_vec()))
}

// ---------------------------------------------------------------------------
// State methods
// ---------------------------------------------------------------------------

impl VxlanState {
    pub fn lookup_vni(&self, id: u32) -> Option<&Vni> {
        self.vnis.get(&id)
    }

    /// Advertise (or replace) an EVPN route. A route with the same
    /// (type, RD, MAC, IP, VNI) replaces the existing one instead of
    /// duplicating it. A type-2 route carrying both a MAC and an IP also
    /// populates the ARP-suppression table for its VNI.
    pub fn evpn_advertise(&mut self, route: EvpnRoute) {
        if route.rt_type == 2 {
            if let (Some(mac), Some(ip)) = (route.mac, route.ip) {
                self.arp_suppression.insert((route.vni, ip), mac);
            }
        }
        if let Some(existing) = self.evpn_routes.iter_mut().find(|r| {
            r.rt_type == route.rt_type
                && r.rd == route.rd
                && r.mac == route.mac
                && r.ip == route.ip
                && r.vni == route.vni
        }) {
            *existing = route;
        } else {
            self.evpn_routes.push(route);
        }
    }

    /// ARP-suppression lookup: the MAC for `ip` in `vni`, if this switch
    /// already knows it (from an EVPN type-2 route or a learned entry).
    /// `Some(mac)` means an ARP request for `ip` can be answered locally
    /// instead of being flooded.
    pub fn arp_suppress_lookup(&self, vni: u32, ip: u32) -> Option<[u8; 6]> {
        self.arp_suppression.get(&(vni, ip)).copied()
    }

    pub fn show(&self) -> String {
        let mut out = String::from("VXLAN\n");
        out.push_str(&format!("  VTEPs: {}\n", self.vteps.len()));
        for vtep in self.vteps.values() {
            out.push_str(&format!(
                "    {} source {} vnis {:?}\n",
                vtep.name,
                fmt_ipv4(vtep.source_ip),
                vtep.vnis
            ));
        }
        out.push_str(&format!("  VNIs: {}\n", self.vnis.len()));
        for vni in self.vnis.values() {
            out.push_str(&format!(
                "    {} vlan {} vrf {} {} irb {}",
                vni.id, vni.vlan, vni.vrf, vni.kind, vni.irb
            ));
            if let Some(gw) = vni.anycast_gw {
                out.push_str(&format!(" anycast-gw {}", fmt_ipv4(gw)));
            }
            out.push('\n');
        }
        out.push_str(&format!("  EVPN routes: {}\n", self.evpn_routes.len()));
        for r in &self.evpn_routes {
            out.push_str(&format!(
                "    type {} rd {} rt {} vni {} next-hop {}",
                r.rt_type,
                r.rd,
                r.rt,
                r.vni,
                fmt_ipv4(r.next_hop)
            ));
            if let Some(mac) = r.mac {
                out.push_str(&format!(" mac {}", fmt_mac(&mac)));
            }
            if let Some(ip) = r.ip {
                out.push_str(&format!(" ip {}", fmt_ipv4(ip)));
            }
            out.push('\n');
        }
        out.push_str(&format!(
            "  ARP suppression entries: {}\n",
            self.arp_suppression.len()
        ));
        for ((vni, ip), mac) in &self.arp_suppression {
            out.push_str(&format!(
                "    vni {} {} -> {}\n",
                vni,
                fmt_ipv4(*ip),
                fmt_mac(mac)
            ));
        }
        out.push_str(&format!("  Flood lists: {}\n", self.flood_list.len()));
        for (vni, peers) in &self.flood_list {
            out.push_str(&format!("    vni {} -> {}\n", vni, peers.join(", ")));
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for vtep in self.vteps.values() {
            lines.push(format!(
                "vxlan vtep {} source {}",
                vtep.name,
                fmt_ipv4(vtep.source_ip)
            ));
            for vni in &vtep.vnis {
                lines.push(format!("vxlan vtep {} vni {}", vtep.name, vni));
            }
        }
        for vni in self.vnis.values() {
            lines.push(format!(
                "vxlan vni {} vlan {} vrf {} {}",
                vni.id, vni.vlan, vni.vrf, vni.kind
            ));
            if let Some(gw) = vni.anycast_gw {
                lines.push(format!(
                    "vxlan vni {} anycast-gateway {}",
                    vni.id,
                    fmt_ipv4(gw)
                ));
            }
            if vni.irb != "none" && !vni.irb.is_empty() {
                lines.push(format!("vxlan vni {} irb {}", vni.id, vni.irb));
            }
        }
        for r in &self.evpn_routes {
            let mut line = format!(
                "evpn route-type {} rd {} rt {} vni {} next-hop {}",
                r.rt_type,
                r.rd,
                r.rt,
                r.vni,
                fmt_ipv4(r.next_hop)
            );
            if let Some(mac) = r.mac {
                line.push_str(&format!(" mac {}", fmt_mac(&mac)));
            }
            if let Some(ip) = r.ip {
                line.push_str(&format!(" ip {}", fmt_ipv4(ip)));
            }
            lines.push(line);
        }
        for ((vni, ip), mac) in &self.arp_suppression {
            lines.push(format!(
                "vxlan arp-suppression vni {} {} {}",
                vni,
                fmt_ipv4(*ip),
                fmt_mac(mac)
            ));
        }
        for (vni, peers) in &self.flood_list {
            for peer in peers {
                lines.push(format!("vxlan flood vni {} {}", vni, peer));
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inner_frame() -> Vec<u8> {
        // Minimal Ethernet frame: dst/src MAC + ethertype + 4 payload bytes.
        let mut f = vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        f.extend_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        f.extend_from_slice(&0x0800u16.to_be_bytes());
        f.extend_from_slice(b"data");
        f
    }

    #[test]
    fn evpn_route_type_citations() {
        // §7 C4: Types 1–4 are RFC 7432; Type 5 is RFC 9136, NOT 7432.
        assert_eq!(evpn_route_type_rfc(1), Some("RFC 7432"));
        assert_eq!(evpn_route_type_rfc(2), Some("RFC 7432"));
        assert_eq!(evpn_route_type_rfc(3), Some("RFC 7432"));
        assert_eq!(evpn_route_type_rfc(4), Some("RFC 7432"));
        assert_eq!(evpn_route_type_rfc(5), Some("RFC 9136"));
        assert_ne!(evpn_route_type_rfc(5), Some("RFC 7432"));
        assert_eq!(evpn_route_type_rfc(0), None);
        // VXLAN (§7 C8): UDP 4789 only; 8472 is not a VXLAN port here.
        assert_eq!(VXLAN_PORT, 4789);
        assert_ne!(VXLAN_PORT, 8472);
    }

    #[test]
    fn encap_decap_round_trip() {
        let inner = inner_frame();
        let frame = vxlan_encap(
            &inner,
            5000,
            parse_ipv4("10.0.0.1").unwrap(),
            parse_ipv4("10.0.0.2").unwrap(),
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb],
        );
        // 14 eth + 20 ip + 8 udp + 8 vxlan + inner.
        assert_eq!(frame.len(), 50 + inner.len());
        let (vni, out) = vxlan_decap(&frame).expect("decap must succeed");
        assert_eq!(vni, 5000);
        assert_eq!(out, inner);
    }

    #[test]
    fn vni_field_bits() {
        let frame = vxlan_encap(&inner_frame(), 0xab_cdef, 0x0a000001, 0x0a000002, [0; 6], [0; 6]);
        // UDP dst port 4789 at offset 14 + 20 + 2.
        assert_eq!(
            u16::from_be_bytes([frame[36], frame[37]]),
            VXLAN_PORT
        );
        // VXLAN header starts at offset 42: flags, reserved, VNI, reserved.
        assert_eq!(frame[42], 0x08, "I flag must be set");
        assert_eq!(&frame[43..46], &[0, 0, 0], "reserved bytes must be zero");
        assert_eq!(&frame[46..49], &[0xab, 0xcd, 0xef], "VNI is 24 bits");
        assert_eq!(frame[49], 0, "trailing reserved byte must be zero");
        // VNI is masked to 24 bits.
        let frame2 = vxlan_encap(&inner_frame(), 0x01ab_cdef, 0, 0, [0; 6], [0; 6]);
        let (vni, _) = vxlan_decap(&frame2).unwrap();
        assert_eq!(vni, 0xab_cdef);
    }

    #[test]
    fn checksum_correctness() {
        let frame = vxlan_encap(&inner_frame(), 100, 0x0a000001, 0x0a000002, [0; 6], [0; 6]);
        // Recomputing the checksum over the stored IPv4 header must give 0.
        assert_eq!(ipv4_checksum(&frame[14..34]), 0);
        // Known vector: header with checksum field zeroed.
        // 45 00 00 3c 1c 46 40 00 40 06 00 00 ac 10 0a 63 ac 10 0a 0c
        // is the classic RFC 1071 example; its checksum is 0xb1e6.
        let hdr: [u8; 20] = [
            0x45, 0x00, 0x00, 0x3c, 0x1c, 0x46, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00, 0xac, 0x10,
            0x0a, 0x63, 0xac, 0x10, 0x0a, 0x0c,
        ];
        assert_eq!(ipv4_checksum(&hdr), 0xb1e6);
        // And a header carrying that checksum verifies to zero.
        let mut hdr2 = hdr;
        hdr2[10..12].copy_from_slice(&0xb1e6u16.to_be_bytes());
        assert_eq!(ipv4_checksum(&hdr2), 0);
        // Odd-length input is padded, not panicking.
        assert_eq!(ipv4_checksum(&[0x00, 0x01, 0x02]), ipv4_checksum(&[0x00, 0x01, 0x02, 0x00]));
    }

    #[test]
    fn parse_and_fmt_ipv4() {
        assert_eq!(parse_ipv4("10.0.0.1"), Some(0x0a000001));
        assert_eq!(parse_ipv4("255.255.255.255"), Some(0xffff_ffff));
        assert_eq!(fmt_ipv4(0x0a000001), "10.0.0.1");
        assert_eq!(parse_ipv4("10.0.0"), None);
        assert_eq!(parse_ipv4("10.0.0.256"), None);
        assert_eq!(parse_ipv4("10.0.0.x"), None);
        assert_eq!(parse_ipv4(""), None);
        assert_eq!(parse_ipv4("10..0.1"), None);
    }

    #[test]
    fn decap_rejects_non_vxlan() {
        let mut frame = vxlan_encap(&inner_frame(), 7, 0, 0, [0; 6], [0; 6]);
        // Wrong UDP destination port.
        frame[36..38].copy_from_slice(&9999u16.to_be_bytes());
        assert!(vxlan_decap(&frame).is_none());
        // Too short.
        assert!(vxlan_decap(&frame[..20]).is_none());
        // I flag clear.
        let mut frame2 = vxlan_encap(&inner_frame(), 7, 0, 0, [0; 6], [0; 6]);
        frame2[42] = 0x00;
        assert!(vxlan_decap(&frame2).is_none());
    }

    #[test]
    fn arp_suppression_lookup() {
        let mut st = VxlanState::default();
        assert_eq!(st.arp_suppress_lookup(5000, 0x0a00000a), None);
        st.arp_suppression
            .insert((5000, 0x0a00000a), [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(
            st.arp_suppress_lookup(5000, 0x0a00000a),
            Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
        // Different VNI / different IP: no hit.
        assert_eq!(st.arp_suppress_lookup(5001, 0x0a00000a), None);
        assert_eq!(st.arp_suppress_lookup(5000, 0x0a00000b), None);
        // A type-2 EVPN advertisement populates suppression as well.
        st.evpn_advertise(EvpnRoute {
            rt_type: 2,
            rd: "65000:1".to_string(),
            rt: "65000:5000".to_string(),
            mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
            ip: Some(0x0a000014),
            vni: 5000,
            next_hop: 0x0a000001,
        });
        assert_eq!(
            st.arp_suppress_lookup(5000, 0x0a000014),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(st.lookup_vni(5000), None);
        st.vnis.insert(
            5000,
            Vni {
                id: 5000,
                vlan: 10,
                vrf: "default".to_string(),
                kind: "l2".to_string(),
                anycast_gw: None,
                irb: "none".to_string(),
            },
        );
        assert_eq!(st.lookup_vni(5000).unwrap().vlan, 10);
        assert!(st.save_lines().iter().any(|l| l == "vxlan vni 5000 vlan 10 vrf default l2"));
        assert!(st.show().contains("5000"));
    }
}
