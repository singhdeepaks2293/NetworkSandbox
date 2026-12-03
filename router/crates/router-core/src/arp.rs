//! ARP (RFC 826) + IPv6 Neighbor Discovery (RFC 4861) state machines
//! (DESIGN.md §7).
//!
//! Entries are learned ONLY from real frames. An ARP request is
//! answered only when its target is one of our addresses (interface,
//! subinterface, loopback or HA VIP) and only when the `arp` feature
//! is enabled (the dataplane gates the call). NS is answered only for
//! our addresses; RA is sent only when the interface is configured to
//! send RA (`ra_send`, default false).

use std::time::Instant;

use crate::dataplane::Io;
use crate::icmp;
use crate::model::Router;
use crate::packet::{
    build_arp_reply, build_arp_request, build_eth, build_tagged, parse_arp, parse_nd,
    ArpPacket, EthFrame, ICMPV6_NA, ICMPV6_NS, ICMPV6_RA, ICMPV6_RS, MAC_BROADCAST,
};

/// Handle a received ARP frame (DESIGN.md §7).
///
/// Learns the sender (ip, mac, port) with the 4-hour Cisco expiry; if
/// the frame is a request for one of our addresses, sends a real ARP
/// reply from the MAC of the interface that owns the target IP.
/// Replies are learned only.
pub fn on_frame(rt: &mut Router, io: &Io, port: usize, eth: &EthFrame, arp_pkt: &ArpPacket) {
    let now = Instant::now();
    // Learn the sender (gratuitous ARP included: sender == target).
    if arp_pkt.sender_ip != 0 && arp_pkt.sender_mac != [0; 6] {
        rt.arp.learn(arp_pkt.sender_ip, arp_pkt.sender_mac, port, now);
    }
    if arp_pkt.opcode != crate::packet::ARP_REQUEST {
        return; // Replies (and anything else) are learned only.
    }
    let Some((_if_index, our_mac, _vlan)) = rt.is_our_ipv4(arp_pkt.target_ip) else {
        return;
    };
    let reply = build_arp_reply(our_mac, arp_pkt.target_ip, arp_pkt.sender_mac, arp_pkt.sender_ip);
    let frame = build_tagged(arp_pkt.sender_mac, our_mac, eth.vlan, crate::packet::ETHERTYPE_ARP, &reply);
    io.send(port, &frame);
    if let Some(iface) = rt.interface_mut(port) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
}

/// Look up an unexpired ARP entry.
pub fn lookup(rt: &Router, ip: u32) -> Option<[u8; 6]> {
    rt.arp.lookup(ip, Instant::now())
}

/// Send a real ARP request for `target_ip` out of `port`.
/// Returns `false` when the port has no IPv4 address to source from.
pub fn send_request(rt: &mut Router, io: &Io, port: usize, target_ip: u32) -> bool {
    let Some(iface) = rt.interface(port) else {
        return false;
    };
    let Some((src_ip, _)) = iface.ipv4 else {
        return false;
    };
    let src_mac = iface.mac;
    let req = build_arp_request(src_mac, src_ip, target_ip);
    let frame = build_eth(MAC_BROADCAST, src_mac, crate::packet::ETHERTYPE_ARP, &req);
    io.send(port, &frame);
    if let Some(iface) = rt.interface_mut(port) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
    true
}

/// Periodic ARP/ND work: expire stale entries.
pub fn tick(rt: &mut Router, now: Instant) {
    rt.arp.expire(now);
    rt.nd.expire(now);
}

/// Handle a received ICMPv6 ND message (NS/NA/RS/RA) on `port`.
/// `src_ip` is the IPv6 source of the packet, `payload` the ICMPv6
/// payload (starting at the ICMPv6 type byte).
pub fn nd_on_frame(rt: &mut Router, io: &Io, port: usize, src_ip: u128, payload: &[u8]) {
    let Some((typ, target, mac)) = parse_nd(payload) else {
        return;
    };
    let now = Instant::now();
    match typ {
        ICMPV6_NS => {
            // Learn the sender from the source link-layer option.
            if let Some(m) = mac {
                if src_ip != 0 {
                    rt.nd.learn(src_ip, m, port, now);
                }
            }
            // Reply only for our own addresses.
            if !rt.is_our_ipv6(target) {
                return;
            }
            let Some(iface) = rt.interface(port) else {
                return;
            };
            let our_mac = iface.mac;
            // Unicast NA to the sender when it has a source address;
            // otherwise answer to the solicited-node multicast group.
            let (dst_ip, dst_mac) = if src_ip != 0 {
                (src_ip, mac.unwrap_or(icmp::solicited_node_mac(target)))
            } else {
                (
                    crate::packet::ipv6_solicited_node(target),
                    icmp::solicited_node_mac(target),
                )
            };
            let na = icmp::nd_na_packet(target, dst_ip, target, our_mac, true, true);
            let frame = build_eth(dst_mac, our_mac, crate::packet::ETHERTYPE_IPV6, &na);
            io.send(port, &frame);
            if let Some(iface) = rt.interface_mut(port) {
                iface.counters.tx_packets += 1;
                iface.counters.tx_bytes += frame.len() as u64;
            }
        }
        ICMPV6_NA => {
            // Learn the target from the target link-layer option.
            if let Some(m) = mac {
                rt.nd.learn(target, m, port, now);
            }
        }
        ICMPV6_RS => {
            // Answer with an RA only when the interface is configured
            // to send RAs (default: do NOT send RA — DESIGN.md §7).
            nd_on_frame_rs(rt, io, port, src_ip);
        }
        ICMPV6_RA => {
            // We are a router: RAs from other routers are ignored in
            // v1 (no default-route learning from RA).
        }
        _ => {}
    }
}

/// Handle a Router Solicitation (split from `nd_on_frame` so the
/// RA-send knob is testable): send an RA only when a subinterface of
/// the ingress interface has `ra_send` set. The RA is sourced from
/// the main interface's first IPv6 address and carries the main
/// interface's prefixes.
pub fn nd_on_frame_rs(rt: &mut Router, io: &Io, port: usize, src_ip: u128) {
    let Some(iface) = rt.interface(port) else {
        return;
    };
    let Some((src_ip6, _)) = iface.ipv6.first().copied() else {
        return;
    };
    let ra_send = iface.subinterfaces.iter().any(|s| s.ra_send);
    if !ra_send {
        return;
    }
    let our_mac = iface.mac;
    let prefixes: Vec<(u128, u8)> = iface
        .ipv6
        .iter()
        .map(|(ip, len)| (*ip & crate::model::len_to_mask6(*len), *len))
        .collect();
    let ra = icmp::build_ra(src_ip6, src_ip, our_mac, &prefixes);
    // Answer unicast to the sender's MAC when known, else to the
    // all-nodes multicast address.
    let dst_mac = rt
        .nd
        .lookup(src_ip, Instant::now())
        .unwrap_or([0x33, 0x33, 0, 0, 0, 1]);
    let frame = build_eth(dst_mac, our_mac, crate::packet::ETHERTYPE_IPV6, &ra);
    io.send(port, &frame);
    if let Some(iface) = rt.interface_mut(port) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
}

/// Send a real Neighbor Solicitation for `target` out of `port`
/// (ND resolution, RFC 4861 §4.3). Returns `false` when the port has
/// no IPv6 address to source from.
pub fn send_ns(rt: &mut Router, io: &Io, port: usize, target: u128) -> bool {
    let Some(iface) = rt.interface(port) else {
        return false;
    };
    let src_mac = iface.mac;
    let src_ll = crate::packet::ipv6_link_local(src_mac);
    let dst = crate::packet::ipv6_solicited_node(target);
    let ns = icmp::nd_ns_packet(src_ll, dst, target, src_mac);
    let frame = build_eth(icmp::solicited_node_mac(target), src_mac, crate::packet::ETHERTYPE_IPV6, &ns);
    io.send(port, &frame);
    if let Some(iface) = rt.interface_mut(port) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
    true
}

/// Parse an ARP payload (re-export for the dataplane).
pub fn parse_arp_payload(payload: &[u8]) -> Option<ArpPacket> {
    parse_arp(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::Io;
    use crate::flavour::Flavour;
    use crate::packet::{build_arp_request, parse_eth, parse_ip, ETHERTYPE_ARP};

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn test_router() -> Router {
        let mut rt = Router::with_test_ports(Flavour::Eos, 2);
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        rt.interfaces[1].ipv4 = Some((ip("10.0.1.1"), 30));
        rt.rebuild_connected();
        rt
    }

    fn arp_frame(dst: [u8; 6], src: [u8; 6], payload: &[u8]) -> Vec<u8> {
        build_eth(dst, src, ETHERTYPE_ARP, payload)
    }

    #[test]
    fn learns_sender_and_replies_to_our_address() {
        let io = Io::capture();
        let mut rt = test_router();
        let sender: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let req = build_arp_request(sender, ip("10.0.0.2"), ip("10.0.0.1"));
        let wire = arp_frame(MAC_BROADCAST, sender, &req);
        let eth = parse_eth(&wire).unwrap();
        let pkt = parse_arp(eth.payload).unwrap();
        on_frame(&mut rt, &io, 1, &eth, &pkt);

        // Sender learned.
        assert_eq!(rt.arp.lookup(ip("10.0.0.2"), Instant::now()), Some(sender));
        // One reply, unicast to the sender, from our MAC, opcode 2.
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 1);
        let f = parse_eth(&cap[0].1).unwrap();
        assert_eq!(f.dst, sender);
        assert_eq!(f.src, rt.interfaces[0].mac);
        let rep = parse_arp(f.payload).unwrap();
        assert_eq!(rep.opcode, crate::packet::ARP_REPLY);
        assert_eq!(rep.sender_ip, ip("10.0.0.1"));
        assert_eq!(rep.target_ip, ip("10.0.0.2"));
        assert_eq!(rep.target_mac, sender);
    }

    #[test]
    fn no_reply_for_other_addresses_but_sender_still_learned() {
        let io = Io::capture();
        let mut rt = test_router();
        let sender: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let req = build_arp_request(sender, ip("10.0.0.2"), ip("10.0.0.9"));
        let wire = arp_frame(MAC_BROADCAST, sender, &req);
        let eth = parse_eth(&wire).unwrap();
        let pkt = parse_arp(eth.payload).unwrap();
        on_frame(&mut rt, &io, 1, &eth, &pkt);
        assert_eq!(rt.arp.lookup(ip("10.0.0.2"), Instant::now()), Some(sender));
        assert!(io.take_captured().is_empty());
    }

    #[test]
    fn reply_only_learns() {
        let io = Io::capture();
        let mut rt = test_router();
        let peer: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0b];
        let rep = build_arp_reply(peer, ip("10.0.0.2"), rt.interfaces[0].mac, ip("10.0.0.1"));
        let wire = arp_frame(rt.interfaces[0].mac, peer, &rep);
        let eth = parse_eth(&wire).unwrap();
        let pkt = parse_arp(eth.payload).unwrap();
        on_frame(&mut rt, &io, 1, &eth, &pkt);
        assert_eq!(rt.arp.lookup(ip("10.0.0.2"), Instant::now()), Some(peer));
        assert!(io.take_captured().is_empty());
    }

    #[test]
    fn send_request_needs_an_interface_address() {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(Flavour::Eos, 1);
        // No IPv4 on the port: no request can be sourced.
        assert!(!send_request(&mut rt, &io, 1, ip("10.0.0.2")));
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        assert!(send_request(&mut rt, &io, 1, ip("10.0.0.2")));
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        let f = parse_eth(&cap[0].1).unwrap();
        assert_eq!(f.dst, MAC_BROADCAST);
        let pkt = parse_arp(f.payload).unwrap();
        assert_eq!(pkt.opcode, crate::packet::ARP_REQUEST);
        assert_eq!(pkt.target_ip, ip("10.0.0.2"));
    }

    #[test]
    fn nd_ns_for_our_address_gets_na() {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(Flavour::Eos, 1);
        let our_ip = crate::packet::parse_ip6("2001:db8::1").unwrap();
        rt.interfaces[0].ipv6.push((our_ip, 64));
        let peer_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0c];
        let peer_ll = crate::packet::ipv6_link_local(peer_mac);
        let ns = icmp::nd_ns_packet(peer_ll, crate::packet::ipv6_solicited_node(our_ip), our_ip, peer_mac);
        // Strip the IPv6 header: nd_on_frame takes the ICMPv6 payload.
        let icmp_payload = ns[40..].to_vec();
        nd_on_frame(&mut rt, &io, 1, peer_ll, &icmp_payload);
        // Peer learned.
        assert_eq!(rt.nd.lookup(peer_ll, Instant::now()), Some(peer_mac));
        // One NA, unicast to the peer.
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        let f = parse_eth(&cap[0].1).unwrap();
        assert_eq!(f.dst, peer_mac);
        let (typ, target, mac) = parse_nd(&f.payload[40..]).unwrap();
        assert_eq!(typ, ICMPV6_NA);
        assert_eq!(target, our_ip);
        assert_eq!(mac, Some(rt.interfaces[0].mac));
    }

    #[test]
    fn nd_ns_for_other_address_gets_no_na() {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(Flavour::Eos, 1);
        rt.interfaces[0].ipv6.push((crate::packet::parse_ip6("2001:db8::1").unwrap(), 64));
        let peer_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0c];
        let peer_ll = crate::packet::ipv6_link_local(peer_mac);
        let other = crate::packet::parse_ip6("2001:db8::9").unwrap();
        let ns = icmp::nd_ns_packet(peer_ll, crate::packet::ipv6_solicited_node(other), other, peer_mac);
        nd_on_frame(&mut rt, &io, 1, peer_ll, &ns[40..]);
        assert!(io.take_captured().is_empty());
    }
}
