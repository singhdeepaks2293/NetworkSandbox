//! L2 bridging + VXLAN forwarding (IEEE 802.1Q access ports,
//! RFC 7348 VXLAN, RFC 8365 EVPN-VXLAN data plane).
//!
//! REAL: access-VLAN learning/forwarding/flooding, MAC ageing,
//! VXLAN encapsulation with a real outer Ethernet/IPv4/UDP header
//! (DF set, hashed UDP source port, UDP checksum zero per RFC 7348
//! §5), egress MTU enforcement, decapsulation to local member
//! ports with split-horizon (decapsulated BUM is never
//! re-replicated to another VTEP), static and EVPN flood lists.
//!
//! NOT IMPLEMENTED: trunk ports, STP, ARP suppression, IRB/L3 VNI
//! routing, VXLAN multicast underlay.

use std::time::Instant;

use crate::arp;
use crate::dataplane::Io;
use crate::forward;
use crate::model::Router;
use crate::packet::{
    build_eth, ip_checksum, parse_arp, parse_eth, parse_ipv4, EthFrame, ETHERTYPE_ARP,
    ETHERTYPE_IPV4, PROTO_UDP,
};
use crate::vxlan::{FloodMode, MacDomain, MacLocation, VXLAN_FLAG_I, VXLAN_PORT, VxlanHeader};

fn is_multicast(mac: [u8; 6]) -> bool {
    mac[0] & 1 == 1
}

fn is_link_local_control(mac: [u8; 6]) -> bool {
    // IEEE 802.1Q reserved bridge group addresses 01:80:c2:00:00:0x
    // (LLDP, STP, LACP...) are link-local: never bridged/flooded.
    mac[0..5] == [0x01, 0x80, 0xc2, 0x00, 0x00]
}

/// Snooped host IPv4 for a frame: ARP sender, or IPv4 source.
fn snoop_ip(eth: &EthFrame) -> Option<u32> {
    if eth.ethertype == ETHERTYPE_ARP {
        if let Some(a) = parse_arp(eth.payload) {
            if a.sender_mac == eth.src && a.sender_ip != 0 {
                return Some(a.sender_ip);
            }
        }
    }
    if eth.ethertype == ETHERTYPE_IPV4 {
        if let Some(ip) = parse_ipv4(eth.payload) {
            if ip.src != 0 {
                return Some(ip.src);
            }
        }
    }
    None
}

/// Untagged copy of a received frame (access ports and VXLAN inner
/// frames are untagged; the VNI carries the segment identity).
fn untagged(data: &[u8], eth: &EthFrame) -> Vec<u8> {
    if eth.vlan.is_none() {
        return data.to_vec();
    }
    build_eth(eth.dst, eth.src, eth.ethertype, eth.payload)
}

fn send_local(rt: &mut Router, io: &Io, port: usize, frame: &[u8]) {
    if let Some(iface) = rt.interface_mut(port) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
    rt.counters.tx_packets += 1;
    io.send(port, frame);
}

fn member_ports(rt: &Router, vlan: u16, except: Option<usize>) -> Vec<usize> {
    rt.interfaces
        .iter()
        .filter(|i| i.switchport && i.access_vlan == Some(vlan) && i.oper_up())
        .map(|i| i.index)
        .filter(|p| Some(*p) != except)
        .collect()
}

fn is_our_mac(rt: &Router, mac: [u8; 6]) -> bool {
    mac == rt.system_mac
        || rt.interfaces.iter().any(|i| i.mac == mac)
        || rt.vxlan.vnis.values().any(|v| v.gateway_mac == Some(mac))
        // VARP anycast + HA (VRRP/HSRP) virtual MACs are ours: frames
        // to them must reach L3, not flood as unknown unicast
        // (overeng capture 2026-12-10: ARP answered, ICMP flooded).
        || rt.varp.interfaces.iter().any(|vi| {
            vi.addresses.iter().any(|a| a.state == crate::varp::VarpAddrState::Active)
                && rt.varp.virtual_mac(vi.if_index) == mac
        })
        || rt.ha.groups.iter().any(|g| g.virtual_mac() == mac)
}

/// Hashed UDP source port for VXLAN (RFC 7348 §5: hash of the inner
/// frame so ECMP in the underlay spreads flows). Ephemeral range.
fn udp_source_port(inner: &[u8]) -> u16 {
    let mut h: u32 = 0x811c9dc5;
    let mut mix = |b: u8| {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    };
    if let Some(eth) = parse_eth(inner) {
        for b in eth.src.iter().chain(eth.dst.iter()) {
            mix(*b);
        }
        mix((eth.ethertype >> 8) as u8);
        mix(eth.ethertype as u8);
        if eth.ethertype == ETHERTYPE_IPV4 {
            if let Some(ip) = parse_ipv4(eth.payload) {
                for b in ip.src.to_be_bytes().iter().chain(ip.dst.to_be_bytes().iter()) {
                    mix(*b);
                }
                mix(ip.proto);
                if ip.payload.len() >= 4 && (ip.proto == 6 || ip.proto == 17) {
                    for b in &ip.payload[..4] {
                        mix(*b);
                    }
                }
            }
        }
    } else {
        for b in inner.iter().take(32) {
            mix(*b);
        }
    }
    49152 + ((h >> 8) % (65535 - 49152)) as u16
}

/// Build the outer IPv4/UDP packet for one VXLAN frame: DF set (the
/// MTU proof depends on no fragmentation), TTL 64, UDP checksum
/// zero (RFC 7348 §5 for IPv4).
pub fn build_outer_ipv4(src: u32, dst: u32, sport: u16, vxlan_payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + vxlan_payload.len();
    let mut pkt = Vec::with_capacity(total);
    pkt.push(0x45);
    pkt.push(0); // DSCP/ECN
    pkt.extend_from_slice(&(total as u16).to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // identification
    pkt.extend_from_slice(&0x4000u16.to_be_bytes()); // DF=1, offset 0
    pkt.push(64); // TTL
    pkt.push(PROTO_UDP);
    pkt.extend_from_slice(&[0, 0]); // header checksum below
    pkt.extend_from_slice(&src.to_be_bytes());
    pkt.extend_from_slice(&dst.to_be_bytes());
    let csum = ip_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&VXLAN_PORT.to_be_bytes());
    pkt.extend_from_slice(&((8 + vxlan_payload.len()) as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0]); // UDP checksum zero (RFC 7348)
    pkt.extend_from_slice(vxlan_payload);
    pkt
}

/// Encapsulate `inner` (untagged) into VNI `vni` towards `dst_vtep`
/// and transmit it through the underlay RIB/ARP. Returns false (and
/// counts the drop) on no-route / no-ARP / MTU.
pub fn send_vxlan(rt: &mut Router, io: &Io, vni: u32, dst_vtep: u32, inner: &[u8], bum: bool) -> bool {
    let Some(src) = rt.vxlan.source_ip else {
        return false;
    };
    // Recursive next-hop resolution: the VTEP route's next-hop may
    // itself be remote (multihop eBGP loopback); resolve through
    // the underlay to a connected next-hop before ARP (Entry 5).
    let Some((next_hop, out_if)) = forward::resolve_egress(rt, dst_vtep, "default") else {
        if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
            v.counters.no_route_drops += 1;
        }
        return false;
    };
    let (mtu, src_mac, oper) = match rt.interface(out_if) {
        Some(i) => (i.mtu, i.mac, i.oper_up()),
        None => return false,
    };
    if !oper {
        return false;
    }
    // Outer IP total length: 20 IP + 8 UDP + 8 VXLAN + inner frame.
    // ping -s 1422 => inner 1464 => outer 1500 exactly (article MTU
    // proof); -s 1423 => 1501 > 1500 MTU, DF set, dropped here.
    let outer_len = 20 + 8 + 8 + inner.len();
    if outer_len > mtu as usize {
        if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
            v.counters.mtu_drops += 1;
        }
        if let Some(iface) = rt.interface_mut(out_if) {
            iface.counters.drops += 1;
        }
        rt.counters.dropped += 1;
        return false;
    }
    let Some(dst_mac) = arp::lookup(rt, next_hop) else {
        // Rate-limit the ARP request (1/sec per target, as in
        // forward.rs); the drop is counted per frame.
        if rt.arp.should_request(next_hop, Instant::now()) {
            let _ = arp::send_request(rt, io, out_if, next_hop);
        }
        if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
            v.counters.no_arp_drops += 1;
        }
        return false;
    };
    let mut payload = Vec::with_capacity(8 + inner.len());
    payload.extend_from_slice(&VxlanHeader { flags: VXLAN_FLAG_I, vni }.encode());
    payload.extend_from_slice(inner);
    let outer = build_outer_ipv4(src, dst_vtep, udp_source_port(inner), &payload);
    let frame = build_eth(dst_mac, src_mac, ETHERTYPE_IPV4, &outer);
    if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
        v.counters.encap_packets += 1;
        v.counters.encap_bytes += inner.len() as u64;
        if bum {
            v.counters.bum_replicated += 1;
        }
    }
    send_local(rt, io, out_if, &frame);
    true
}

/// Bridge one frame received on an access port. Returns true when
/// consumed (forwarded/flooded/dropped by the bridge); false lets
/// the normal L3/control dispatch handle it (link-local control,
/// frames addressed to this router, non-access ports).
pub fn on_frame(rt: &mut Router, io: &Io, port: usize, data: &[u8], eth: &EthFrame) -> bool {
    if !rt.features.is_enabled("l2-bridging") {
        return false;
    }
    let Some(iface) = rt.interface(port) else {
        return false;
    };
    if !iface.switchport {
        return false;
    }
    let Some(vlan) = iface.access_vlan else {
        return false;
    };
    if is_link_local_control(eth.dst) {
        return false;
    }
    // Tagged frame on an access port: only the access VLAN itself is
    // accepted (tag stripped); anything else is dropped.
    if let Some(tag_vlan) = eth.vlan {
        if tag_vlan != vlan {
            if let Some(i) = rt.interface_mut(port) {
                i.counters.drops += 1;
            }
            rt.counters.dropped += 1;
            return true;
        }
    }
    let now = Instant::now();
    if !is_multicast(eth.src) && !is_our_mac(rt, eth.src) {
        rt.vxlan.learn_local(vlan, eth.src, port, snoop_ip(eth), now);
    }
    // Addressed to us (router/SVI/anycast gateway MAC): L3 stack.
    if is_our_mac(rt, eth.dst) {
        return false;
    }
    // IPv4 packet to one of our addresses (incl. VARP/HA VIPs):
    // L3 stack regardless of dst MAC table state. Capture
    // 2026-12-10: anycast ICMP was bridged/flooded (no-route-drops)
    // instead of locally delivered.
    if eth.ethertype == ETHERTYPE_IPV4 {
        if let Some(ip) = parse_ipv4(eth.payload) {
            if rt.is_our_ipv4(ip.dst).is_some() {
                return false;
            }
        }
    }
    // ARP for one of our addresses: flood the segment like a switch,
    // then fall through so the ARP handler also replies.
    let arp_for_us = eth.ethertype == ETHERTYPE_ARP
        && parse_arp(eth.payload).map(|a| rt.is_our_ipv4(a.target_ip).is_some()).unwrap_or(false);
    let frame = untagged(data, eth);
    let domain = rt.vxlan.domain_for_vlan(vlan);
    let vni = rt.vxlan.vni_for_vlan(vlan);
    let known = if is_multicast(eth.dst) {
        None
    } else {
        rt.vxlan.mac_table.get(&(domain, eth.dst)).map(|e| e.location)
    };
    match known {
        Some(MacLocation::Local(p)) => {
            if p != port && rt.interface(p).map(|i| i.oper_up()).unwrap_or(false) {
                send_local(rt, io, p, &frame);
            }
            true
        }
        Some(MacLocation::Remote(vtep)) => {
            if let Some(vni) = vni {
                send_vxlan(rt, io, vni, vtep, &frame, false);
            }
            true
        }
        None => {
            // Broadcast / multicast / unknown unicast: flood local
            // members + ingress-replicate to the flood list.
            for p in member_ports(rt, vlan, Some(port)) {
                send_local(rt, io, p, &frame);
            }
            if let Some(vni) = vni {
                if rt.features.is_enabled("vxlan") {
                    for vtep in rt.vxlan.flood_list(vni) {
                        send_vxlan(rt, io, vni, vtep, &frame, true);
                    }
                }
            }
            !arp_for_us
        }
    }
}

/// Decapsulate one VXLAN packet received on an underlay port.
/// `outer_src`/`outer_dst` are the outer IPv4 addresses, `payload`
/// the UDP payload. Returns true when consumed by the bridge.
pub fn on_vxlan_packet(
    rt: &mut Router,
    io: &Io,
    ingress_port: usize,
    outer_src: u32,
    outer_dst: u32,
    payload: &[u8],
) -> bool {
    if !rt.features.is_enabled("vxlan") {
        return false;
    }
    let Some((vni, inner)) = rt.vxlan.decap(payload) else {
        return false;
    };
    // Outer destination must be our VTEP address.
    if rt.vxlan.source_ip != Some(outer_dst) {
        if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
            v.counters.decap_drops += 1;
        }
        return true;
    }
    let vlan = rt.vxlan.vnis.get(&vni).and_then(|v| v.vlan);
    let Some(vlan) = vlan else {
        // L3 VNI (no VLAN binding): hand the inner frame to the L3
        // stack on the ingress port (pre-existing behaviour).
        crate::dataplane::handle_frame(rt, io, ingress_port, &inner);
        return true;
    };
    if !rt.vxlan.vtep_trusted(vni, outer_src) {
        if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
            v.counters.decap_drops += 1;
        }
        return true;
    }
    let Some(eth) = parse_eth(&inner) else {
        if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
            v.counters.decap_drops += 1;
        }
        return true;
    };
    if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
        v.counters.decap_packets += 1;
        v.counters.decap_bytes += inner.len() as u64;
    }
    let now = Instant::now();
    if !is_multicast(eth.src) && !is_our_mac(rt, eth.src) {
        rt.vxlan.learn_remote(vni, eth.src, outer_src, snoop_ip(&eth), now);
    }
    if is_our_mac(rt, eth.dst) {
        crate::dataplane::handle_frame(rt, io, ingress_port, &inner);
        return true;
    }
    let frame = untagged(&inner, &eth);
    let known = if is_multicast(eth.dst) {
        None
    } else {
        rt.vxlan
            .mac_table
            .get(&(MacDomain::Vni(vni), eth.dst))
            .map(|e| e.location)
    };
    match known {
        Some(MacLocation::Local(p)) => {
            if rt.interface(p).map(|i| i.oper_up()).unwrap_or(false) {
                send_local(rt, io, p, &frame);
            }
        }
        Some(MacLocation::Remote(_)) => {
            // Split-horizon: never send decapsulated traffic back
            // into the overlay.
            if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
                v.counters.decap_drops += 1;
            }
        }
        None => {
            // BUM: local members only (split-horizon).
            for p in member_ports(rt, vlan, None) {
                send_local(rt, io, p, &frame);
            }
        }
    }
    true
}

/// Periodic bridge work: MAC ageing (EVPN withdrawal follows from
/// the originated-route diff in `crate::evpn`).
pub fn tick(rt: &mut Router, now: Instant) {
    rt.vxlan.age_mac_table(now);
}

/// Flood mode name for show output.
pub fn flood_mode_name(mode: FloodMode) -> &'static str {
    match mode {
        FloodMode::Static => "static",
        FloodMode::Evpn => "evpn",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::handle_frame;
    use crate::flavour::Flavour;
    use crate::packet::{build_ipv4, parse_ipv4, PROTO_ICMP};

    fn ip(s: &str) -> u32 {
        crate::parse_ip(s).unwrap()
    }

    fn leaf(flavour: Flavour) -> (Router, std::sync::Arc<Io>) {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 4);
        for i in rt.interfaces.iter_mut() {
            i.admin_up = true;
            i.link_up = true;
        }
        rt.features.enable_with_deps("l2-bridging").unwrap();
        (rt, io)
    }

    fn arp_frame(src_mac: [u8; 6], src_ip: u32, dst_ip: u32) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&0x0800u16.to_be_bytes());
        p.push(6);
        p.push(4);
        p.extend_from_slice(&1u16.to_be_bytes());
        p.extend_from_slice(&src_mac);
        p.extend_from_slice(&src_ip.to_be_bytes());
        p.extend_from_slice(&[0; 6]);
        p.extend_from_slice(&dst_ip.to_be_bytes());
        build_eth([0xff; 6], src_mac, ETHERTYPE_ARP, &p)
    }

    #[test]
    fn local_bridging_learn_forward_isolate() {
        let (mut rt, io) = leaf(Flavour::Eos);
        rt.interfaces[1].access_vlan = Some(10);
        rt.interfaces[2].access_vlan = Some(10);
        rt.interfaces[3].access_vlan = Some(20);
        let h1 = [0x02, 0, 0, 0, 0, 0x11];
        let h3 = [0x02, 0, 0, 0, 0, 0x13];
        // host1 ARP broadcast on port2: floods to port3 (VLAN10),
        // not port4 (VLAN20).
        handle_frame(&mut rt, &io, 2, &arp_frame(h1, ip("10.10.1.11"), ip("10.10.1.13")));
        let out = io.take_captured();
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].0, 3);
        // host3 unicast reply to host1: known local, port2 only.
        let reply = build_eth(h1, h3, ETHERTYPE_IPV4, &build_ipv4(ip("10.10.1.13"), ip("10.10.1.11"), PROTO_ICMP, 64, &[0, 0, 0, 0], 1));
        handle_frame(&mut rt, &io, 3, &reply);
        let out = io.take_captured();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, 2);
        // MAC table: both local with snooped IPs.
        let e = rt.vxlan.mac_table.get(&(MacDomain::Vlan(10), h1)).unwrap();
        assert_eq!(e.location, MacLocation::Local(2));
        assert_eq!(e.ip, Some(ip("10.10.1.11")));
    }

    #[test]
    fn vxlan_encap_outer_vector_and_mtu() {
        let (mut rt, io) = leaf(Flavour::Eos);
        rt.features.enable_with_deps("vxlan").unwrap();
        rt.interfaces[0].switchport = false;
        rt.interfaces[0].ipv4 = Some((ip("172.16.1.0"), 31));
        rt.interfaces[1].access_vlan = Some(10);
        rt.add_loopback(ip("10.0.0.2"));
        rt.rebuild_connected();
        // Route to peer VTEP via transit.
        rt.rib.install(crate::model::Route {
            prefix: ip("10.0.0.3"),
            len: 32,
            vrf: "default".to_string(),
            next_hop: Some(ip("172.16.1.1")),
            out_if: Some(1),
            admin_distance: 20,
            metric: 0,
            protocol: "B",
            tag: None,
            vlan: None,
        });
        let now = Instant::now();
        rt.arp.learn(ip("172.16.1.1"), [0x02, 0, 0, 0, 0, 0x99], 1, now);
        rt.vxlan.set_source(ip("10.0.0.2"));
        rt.vxlan.add_vni(10010, Some(10), "default", None, None);
        rt.vxlan.add_static_flood(ip("10.0.0.3"));
        let h1 = [0x02, 0, 0, 0, 0, 0x11];
        // ping -s 1422 shape: inner IP 1450, inner frame 1464.
        let inner_ip = build_ipv4(ip("10.10.1.11"), ip("10.10.1.12"), PROTO_ICMP, 64, &vec![0u8; 1430], 1);
        assert_eq!(inner_ip.len(), 1450);
        let inner = build_eth([0xff; 6], h1, ETHERTYPE_IPV4, &inner_ip);
        handle_frame(&mut rt, &io, 2, &inner);
        let out = io.take_captured();
        assert_eq!(out.len(), 1, "one replicated copy");
        assert_eq!(out[0].0, 1);
        let eth = parse_eth(&out[0].1).unwrap();
        assert_eq!(eth.dst, [0x02, 0, 0, 0, 0, 0x99]);
        let outer = parse_ipv4(eth.payload).unwrap();
        assert_eq!(outer.src, ip("10.0.0.2"));
        assert_eq!(outer.dst, ip("10.0.0.3"));
        assert_eq!(outer.total_len, 1500);
        assert!(outer.flags_frag & 0x4000 != 0, "DF must be set");
        assert_eq!(outer.proto, PROTO_UDP);
        let udp = outer.payload;
        assert_eq!(u16::from_be_bytes([udp[2], udp[3]]), VXLAN_PORT);
        assert_eq!(&udp[6..8], &[0, 0], "UDP checksum zero");
        let hdr = VxlanHeader::decode(&udp[8..16]).unwrap();
        assert_eq!(hdr.vni, 10010);
        assert_eq!(&udp[16..], &inner[..]);
        // One byte larger: outer 1501 > MTU 1500, dropped + counted.
        let inner_ip2 = build_ipv4(ip("10.10.1.11"), ip("10.10.1.12"), PROTO_ICMP, 64, &vec![0u8; 1431], 1);
        let inner2 = build_eth([0xff; 6], h1, ETHERTYPE_IPV4, &inner_ip2);
        handle_frame(&mut rt, &io, 2, &inner2);
        assert!(io.take_captured().is_empty());
        assert_eq!(rt.vxlan.vnis[&10010].counters.mtu_drops, 1);
        // Raise MTU: passes.
        rt.interfaces[0].mtu = 9192;
        handle_frame(&mut rt, &io, 2, &inner2);
        assert_eq!(io.take_captured().len(), 1);
    }

    #[test]
    fn decap_egress_and_split_horizon() {
        let (mut rt, io) = leaf(Flavour::Iosxe);
        rt.features.enable_with_deps("vxlan").unwrap();
        for i in rt.interfaces.iter_mut() {
            i.switchport = true;
        }
        rt.interfaces[1].access_vlan = Some(10);
        rt.vxlan.set_source(ip("10.0.0.3"));
        rt.vxlan.add_vni(10010, Some(10), "default", None, None);
        rt.vxlan.add_static_flood(ip("10.0.0.2"));
        let h1 = [0x02, 0, 0, 0, 0, 0x11];
        let inner = arp_frame(h1, ip("10.10.1.11"), ip("10.10.1.12"));
        let mut payload = VxlanHeader { flags: VXLAN_FLAG_I, vni: 10010 }.encode().to_vec();
        payload.extend_from_slice(&inner);
        assert!(on_vxlan_packet(&mut rt, &io, 1, ip("10.0.0.2"), ip("10.0.0.3"), &payload));
        let out = io.take_captured();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, 2, "egress to local member port only");
        // Remote MAC learned flood-and-learn with IP.
        let e = rt.vxlan.mac_table.get(&(MacDomain::Vni(10010), h1)).unwrap();
        assert_eq!(e.location, MacLocation::Remote(ip("10.0.0.2")));
        assert_eq!(e.ip, Some(ip("10.10.1.11")));
        // Untrusted source VTEP: dropped.
        assert!(on_vxlan_packet(&mut rt, &io, 1, ip("10.0.0.9"), ip("10.0.0.3"), &payload));
        assert!(io.take_captured().is_empty());
        assert_eq!(rt.vxlan.vnis[&10010].counters.decap_drops, 1);
    }
}
