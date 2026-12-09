//! IPv4/IPv6 forwarding (DESIGN.md §6): FIB lookup, TTL/checksum,
//! NAT/ACL hook points, ECMP, real fragmentation.
//!
//! The pipeline for a transit IPv4 packet, in order:
//! ingress ACL → route lookup → NAT-in (outside→inside) → TTL →
//! NAT-out (inside→outside) → MTU/fragment → QoS policing → ARP
//! resolution (request-then-drop, rate-limited) → egress QoS (MQC
//! shaping / queuing / WRED, on the built frame — a shaped packet is
//! held in a real queue and transmitted by the tick, never silently
//! dropped) → send.
//! No MAC is ever invented: when the next-hop MAC is unknown, a real
//! ARP request is sent (1/sec per IP) and the packet is dropped.
//!
//! Hook points use the services workers' real APIs:
//! `AclState::check` (first-match, implicit deny — called only when
//! the named list exists), `NatState::translate_packet_out/in`
//! (static + PAT), `QosState::police` (token bucket).

use std::time::Instant;

use crate::arp;
use crate::dataplane::Io;
use crate::icmp;
use crate::model::Router;
use crate::packet::{
    build_eth, build_tagged, dec_ttl_and_checksum, ip_checksum, len_to_mask, parse_ipv4,
    parse_ipv6, EthFrame, Ipv4Packet, Ipv6Packet, IP_DF, IP_MF, PROTO_TCP, PROTO_UDP,
};

/// Deterministic ECMP hash over the 5-tuple (FNV-1a, 64-bit).
/// Equal-cost paths are chosen by `hash % n` — the same flow always
/// takes the same path.
pub fn ecmp_hash(src: u32, dst: u32, proto: u8, sport: u16, dport: u16) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in src
        .to_be_bytes()
        .into_iter()
        .chain(dst.to_be_bytes())
        .chain([proto])
        .chain(sport.to_be_bytes())
        .chain(dport.to_be_bytes())
    {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// L4 ports from an IPv4 payload (TCP/UDP header bytes 0-3).
/// Returns `(sport, dport)`; `(0, 0)` for other protocols.
pub fn l4_ports(ip: &Ipv4Packet) -> (u16, u16) {
    if (ip.proto == PROTO_TCP || ip.proto == PROTO_UDP) && ip.payload.len() >= 4 {
        (
            u16::from_be_bytes([ip.payload[0], ip.payload[1]]),
            u16::from_be_bytes([ip.payload[2], ip.payload[3]]),
        )
    } else {
        (0, 0)
    }
}

/// Find the egress interface for a next-hop address: the interface
/// (or subinterface) whose connected subnet contains `nh`.
pub fn egress_if_for(rt: &Router, nh: u32) -> Option<usize> {
    for iface in &rt.interfaces {
        if let Some((ip, len)) = iface.ipv4 {
            let mask = len_to_mask(len);
            if nh & mask == ip & mask {
                return Some(iface.index);
            }
        }
        for sub in &iface.subinterfaces {
            if let Some((ip, len)) = sub.ipv4 {
                let mask = len_to_mask(len);
                if nh & mask == ip & mask {
                    return Some(iface.index);
                }
            }
        }
    }
    None
}

/// Recursively resolve `dst` through the RIB to a directly
/// connected next-hop and egress interface. A route whose
/// next-hop is itself remote (e.g. a loopback learned over a
/// multihop eBGP session, next-hop = the loopback) must be
/// resolved through the underlay route; ARP-ing for the remote
/// next-hop on the local link never answers (EVPN lab Entry 5).
/// Returns `(connected_next_hop, out_if)`.
pub fn resolve_egress(rt: &Router, dst: u32, vrf: &str) -> Option<(u32, usize)> {
    let mut target = dst;
    for _ in 0..8 {
        let route = rt.rib.lookup(target, vrf)?;
        let next_hop = route.next_hop.unwrap_or(target);
        if let Some(out_if) = egress_if_for(rt, next_hop) {
            return Some((next_hop, out_if));
        }
        if next_hop == target {
            // True interface route (no next-hop configured): ARP
            // for the destination on that interface. A route
            // whose next-hop IS the destination is self-referential
            // and unresolvable here (install resolves those).
            return match route.next_hop {
                None => route.out_if.map(|out_if| (target, out_if)),
                Some(_) => None,
            };
        }
        target = next_hop;
    }
    None
}

/// Fragment an IPv4 packet to fit `mtu` (RFC 791 §"Fragmentation").
/// Returns one or more fragments; each carries the same identification,
/// the MF flag except on the last, and offsets in 8-byte units. The
/// input must be a complete IPv4 packet (header + payload).
pub fn fragment_ipv4(ip_bytes: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    let Some(ip) = parse_ipv4(ip_bytes) else {
        return Vec::new();
    };
    let header_len = ip.header_len;
    let total = ip.total_len as usize;
    if total <= mtu || mtu <= header_len {
        return vec![ip_bytes[..total].to_vec()];
    }
    // Payload per fragment must be a multiple of 8 (except the last).
    let mut per_frag = (mtu - header_len) & !7usize;
    if per_frag == 0 {
        per_frag = 8;
    }
    let payload_len = total - header_len;
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < payload_len {
        let chunk = (payload_len - offset).min(per_frag);
        let last = offset + chunk >= payload_len;
        let mut frag = Vec::with_capacity(header_len + chunk);
        frag.extend_from_slice(&ip_bytes[..header_len]);
        let orig_flags = ip.flags_frag & 0xe000;
        let mut flags_frag = ((offset / 8) as u16) & 0x1fff;
        if !last {
            flags_frag |= IP_MF;
        }
        // Preserve the DF flag's sibling bits (reserved) but never DF
        // on a fragment (DF is cleared — the packet is being fragmented).
        flags_frag |= orig_flags & 0x8000;
        frag[6..8].copy_from_slice(&flags_frag.to_be_bytes());
        frag[2..4].copy_from_slice(&((header_len + chunk) as u16).to_be_bytes());
        frag.extend_from_slice(&ip_bytes[header_len + offset..header_len + offset + chunk]);
        frag[10] = 0;
        frag[11] = 0;
        let csum = ip_checksum(&frag[..header_len]);
        frag[10..12].copy_from_slice(&csum.to_be_bytes());
        out.push(frag);
        offset += chunk;
    }
    out
}

/// Route one transit IPv4 packet from the dataplane (DESIGN.md §6).
/// `eth` is the received Ethernet frame, `ip` its parsed IPv4 packet.
pub fn route_packet(rt: &mut Router, io: &Io, in_port: usize, eth: &EthFrame, ip: &Ipv4Packet) {
    route_packet_with_bypass(rt, io, in_port, eth, ip, false)
}

/// [`route_packet`] with an IPsec SPD-bypass flag: when `true`
/// the packet skips SPD protection on egress (used only for
/// packets `decrypt_ingress` just delivered — without it the
/// inner packet would match the same `Protect` policy again and
/// be ESP-wrapped a second time).
pub fn route_packet_with_bypass(
    rt: &mut Router,
    io: &Io,
    in_port: usize,
    eth: &EthFrame,
    ip: &Ipv4Packet,
    bypass_spd: bool,
) {
    let total = ip.total_len as usize;
    if total > eth.payload.len() {
        return;
    }
    let bytes = eth.payload[..total].to_vec();
    let vrf = rt
        .interface(in_port)
        .map(|i| i.vrf.clone())
        .unwrap_or_else(|| "default".to_string());
    forward_ipv4_bytes_ex(rt, io, in_port, &bytes, &vrf, Some((eth.src, eth.vlan)), bypass_spd);
}

/// Forward a complete IPv4 packet (DESIGN.md §6).
///
/// `in_port` is the ingress interface index, or 0 for a locally
/// generated packet (e.g. a DHCP-relayed packet) — with 0 there is no
/// ingress ACL, no ingress NAT and no ICMP error source. `return_path`
/// carries `(sender_mac, vlan)` for ICMP errors back to the sender;
/// `None` suppresses ICMP errors. Returns `true` when the packet (or
/// its fragments) was sent.
pub fn forward_ipv4_bytes(
    rt: &mut Router,
    io: &Io,
    in_port: usize,
    ip_bytes: &[u8],
    vrf: &str,
    return_path: Option<([u8; 6], Option<u16>)>,
) -> bool {
    forward_ipv4_bytes_ex(rt, io, in_port, ip_bytes, vrf, return_path, false)
}

/// [`forward_ipv4_bytes`] with an IPsec SPD-bypass flag (see
/// [`route_packet_with_bypass`]).
pub fn forward_ipv4_bytes_ex(
    rt: &mut Router,
    io: &Io,
    in_port: usize,
    ip_bytes: &[u8],
    vrf: &str,
    return_path: Option<([u8; 6], Option<u16>)>,
    bypass_spd: bool,
) -> bool {
    let now = Instant::now();
    let Some(ip) = parse_ipv4(ip_bytes) else {
        rt.counters.dropped += 1;
        return false;
    };
    // Ingress interface snapshot (cloned fields — avoids borrow fights
    // with the mutable RIB/NAT/ACL state below).
    let (in_vrf, in_nat_inside, in_nat_outside, in_acl) = if in_port == 0 {
        (vrf.to_string(), false, false, None)
    } else {
        match rt.interface(in_port) {
            Some(i) => (
                i.vrf.clone(),
                i.nat_inside,
                i.nat_outside,
                i.acl_in.clone(),
            ),
            None => {
                rt.counters.dropped += 1;
                return false;
            }
        }
    };
    let _ = in_vrf;

    if !rt.features.is_enabled("ip-routing") || !rt.features.is_enabled("ipv4-routing") {
        rt.counters.dropped += 1;
        return false;
    }

    // ---- Ingress ACL (only when a list of that name exists) --------
    if rt.features.is_enabled("acl") {
        if let Some(name) = &in_acl {
            if rt.acls.get(name).is_some() {
                let (sport, dport) = l4_ports(&ip);
                if !rt.acls.check(name, ip.src, ip.dst, ip.proto, sport, dport) {
                    rt.counters.dropped += 1;
                    rt.counters.acl_drops += 1;
                    if let Some(iface) = rt.interface_mut(in_port) {
                        iface.counters.drops += 1;
                    }
                    return false;
                }
            }
        }
    }

    // ---- Phase 2 ingress policy (PBR / ZBFW / uRPF / IPSG) ---------
    // Runs before the RIB lookup: PBR may redirect, ZBFW/uRPF/IPSG
    // may drop. The hook returns None for packets it does not own.
    // The sender MAC + VLAN come from the frame (`return_path`);
    // locally generated packets (in_port 0) have none.
    let mut pbr_redirect: Option<(u32, Option<usize>)> = None;
    let (src_mac, vlan) = return_path.unwrap_or(([0; 6], None));
    if let Some(action) = crate::phase2_wire::forward_hook(rt, in_port, src_mac, vlan, &ip) {
        match action {
            crate::phase2_wire::ForwardAction::Drop => {
                rt.counters.dropped += 1;
                return false;
            }
            crate::phase2_wire::ForwardAction::Redirect { next_hop, out_if } => {
                pbr_redirect = Some((next_hop, out_if));
            }
        }
    }

    // ---- Route lookup (first pass, pre-NAT) --------------------------
    let mut bytes = ip_bytes.to_vec();
    let mut route = match pbr_redirect {
        Some((nh, oif)) => crate::model::Route {
            prefix: ip.dst,
            len: 32,
            vrf: vrf.to_string(),
            next_hop: Some(nh),
            out_if: oif,
            admin_distance: 0,
            metric: 0,
            protocol: "PBR",
            tag: None,
            vlan: None,
        },
        None => match rt.rib.lookup(ip.dst, vrf) {
            Some(r) => r,
            None => {
                send_icmp_error(rt, io, in_port, return_path, &bytes, |src, orig| {
                    icmp::build_unreachable(src, orig_src(orig), icmp::ICMP_NET_UNREACHABLE, orig)
                });
                rt.counters.dropped += 1;
                rt.counters.no_route_drops += 1;
                return false;
            }
        },
    };
    // ECMP: pick the equal-cost path now (before NAT, so NAT and MTU
    // decisions use the path that will actually be taken).
    route = pick_ecmp(rt, &route, vrf, ip.src, ip.dst, ip.proto, l4_ports(&ip));
    let mut out_if = match route.out_if {
        Some(i) => Some(i),
        None => egress_if_for(rt, route.next_hop.unwrap_or(ip.dst)),
    };

    // ---- NAT-in (outside -> inside): translate the destination -----
    // Only when the packet entered on a NAT-outside interface and will
    // leave on a NAT-inside interface.
    let out_nat_inside = out_if
        .and_then(|i| rt.interface(i))
        .map(|i| i.nat_inside)
        .unwrap_or(false);
    if rt.features.is_enabled("nat") && in_nat_outside && out_nat_inside {
        if crate::phase2_wire::nat_in_hook(rt, &mut bytes, now) || rt.nat.translate_packet_in(&mut bytes, now) {
            // Destination changed: re-parse and re-lookup.
            let Some(new_ip) = parse_ipv4(&bytes) else {
                rt.counters.dropped += 1;
                return false;
            };
            match rt.rib.lookup(new_ip.dst, vrf) {
                Some(r) => {
                    let (sport, dport) = l4_ports(&new_ip);
                    route = pick_ecmp(rt, &r, vrf, new_ip.src, new_ip.dst, new_ip.proto, (sport, dport));
                    out_if = match route.out_if {
                        Some(i) => Some(i),
                        None => egress_if_for(rt, route.next_hop.unwrap_or(new_ip.dst)),
                    };
                }
                None => {
                    rt.counters.dropped += 1;
                    rt.counters.no_route_drops += 1;
                    return false;
                }
            }
        } else {
            // No reverse mapping: the packet is not for a translated host.
            rt.counters.dropped += 1;
            return false;
        }
    }

    let Some(ip2) = parse_ipv4(&bytes) else {
        rt.counters.dropped += 1;
        return false;
    };
    let out_if = match out_if {
        Some(i) => i,
        None => {
            rt.counters.dropped += 1;
            rt.counters.no_route_drops += 1;
            return false;
        }
    };

    // ---- TTL ----------------------------------------------------------
    if ip2.ttl <= 1 {
        send_icmp_error(rt, io, in_port, return_path, &bytes, |src, orig| {
            icmp::build_time_exceeded(src, orig_src(orig), orig)
        });
        rt.counters.dropped += 1;
        rt.counters.ttl_drops += 1;
        return false;
    }
    {
        let header_len = ip2.header_len;
        if !dec_ttl_and_checksum(&mut bytes[..header_len]) {
            rt.counters.dropped += 1;
            return false;
        }
    }
    // Re-parse: the TTL decrement rewrote the header, and the first
    // `ip2` borrowed the pre-decrement bytes.
    let Some(ip2) = parse_ipv4(&bytes) else {
        rt.counters.dropped += 1;
        return false;
    };

    // ---- NAT-out (inside -> outside): translate the source ----------
    let out_nat_outside = rt
        .interface(out_if)
        .map(|i| i.nat_outside)
        .unwrap_or(false);
    if rt.features.is_enabled("nat") && in_nat_inside && out_nat_outside {
        let (sport, dport) = l4_ports(&ip2);
        let acl_permitted = match rt.nat.overload_acl.clone() {
            Some(name) => {
                if rt.acls.get(&name).is_some() {
                    rt.acls.check(&name, ip2.src, ip2.dst, ip2.proto, sport, dport)
                } else {
                    false
                }
            }
            None => true,
        };
        // False = no mapping applies: forward untranslated (Cisco
        // behaviour when no NAT rule matches the packet).
        if !crate::phase2_wire::nat_out_hook(rt, &mut bytes, acl_permitted, now) {
            let _ = rt.nat.translate_packet_out(&mut bytes, acl_permitted, now);
        }
    }

    // Re-parse after NAT (addresses may have changed).
    let Some(ip3) = parse_ipv4(&bytes) else {
        rt.counters.dropped += 1;
        return false;
    };
    // ---- IPsec egress (SPD + ESP encrypt), after NAT-out so the
    // SPD selectors see post-NAT addresses; before MTU /
    // fragmentation. IKE itself (UDP 500/4500) and ESP packets
    // are never encrypted here. Only packets matching an SPD
    // policy are considered: with no matching policy the packet
    // passes through unchanged (the SPD's RFC 4301 no-match
    // discard is enforced by `encrypt_egress` only for matched
    // traffic — applying it to every packet would drop all
    // unprotected traffic the moment `ipsec` is enabled).
    // On Transmit the ESP packet replaces `bytes` and the route
    // is RE-RESOLVED for the peer before MTU/QoS/ARP/send.
    {
        let (ip3_proto, ip3_dport) = (
            ip3.proto,
            if ip3.proto == PROTO_UDP && ip3.payload.len() >= 4 {
                u16::from_be_bytes([ip3.payload[2], ip3.payload[3]])
            } else {
                0
            },
        );
        let is_ike = ip3_proto == PROTO_UDP && matches!(ip3_dport, 500 | 4500);
        let is_esp = ip3_proto == crate::esp::IP_PROTO_ESP;
        if rt.features.is_enabled("ipsec") && !bypass_spd && !is_ike && !is_esp {
            let matched = crate::spd::PacketInfo::from_ipv4_packet(&bytes)
                .map(|info| rt.ipsec.spd.lookup(&info).is_some())
                .unwrap_or(false);
            if matched {
                let ifname = rt
                    .interface(in_port)
                    .map(|i| i.name.clone())
                    .unwrap_or_default();
                match crate::ipsec_dp::encrypt_egress(
                    &bytes,
                    &ifname,
                    &mut rt.ipsec.sad,
                    &rt.ipsec.spd,
                    &mut rt.ipsec.counters,
                ) {
                    crate::ipsec_dp::EgressDecision::Transmit(esp_ip) => {
                        bytes = esp_ip;
                        // Re-resolve the route for the peer.
                        let Some(new_ip) = parse_ipv4(&bytes) else {
                            rt.counters.dropped += 1;
                            return false;
                        };
                        match rt.rib.lookup(new_ip.dst, vrf) {
                            Some(r) => {
                                route = pick_ecmp(
                                    rt,
                                    &r,
                                    vrf,
                                    new_ip.src,
                                    new_ip.dst,
                                    new_ip.proto,
                                    l4_ports(&new_ip),
                                );
                            }
                            None => {
                                rt.counters.dropped += 1;
                                rt.counters.no_route_drops += 1;
                                return false;
                            }
                        }
                    }
                    crate::ipsec_dp::EgressDecision::PassThrough(_) => {}
                    crate::ipsec_dp::EgressDecision::Drop(_) => {
                        rt.counters.dropped += 1;
                        return false;
                    }
                }
            }
        }
    }
    // Re-parse (the bytes may now be the ESP packet).
    let Some(ip3) = parse_ipv4(&bytes) else {
        rt.counters.dropped += 1;
        return false;
    };

    let out_if = match route.out_if {
        Some(i) => Some(i),
        None => egress_if_for(rt, route.next_hop.unwrap_or(ip3.dst)),
    };
    let Some(out_if) = out_if else {
        rt.counters.dropped += 1;
        rt.counters.no_route_drops += 1;
        return false;
    };
    let (out_mac, out_mtu, out_vlan) = match rt.interface(out_if) {
        Some(i) => (i.mac, i.mtu, route.vlan),
        None => {
            rt.counters.dropped += 1;
            return false;
        }
    };

    // ---- MTU / fragmentation ------------------------------------------
    let total_len = bytes.len();
    if total_len > out_mtu as usize && ip3.flags_frag & IP_DF != 0 {
        send_icmp_error(rt, io, in_port, return_path, &bytes, |src, orig| {
            icmp::build_need_frag(src, orig_src(orig), out_mtu, orig)
        });
        rt.counters.dropped += 1;
        return false;
    }

    // ---- QoS policing ---------------------------------------------------
    if rt.features.is_enabled("qos-policing") && !rt.qos.police(out_if, total_len, now) {
        rt.counters.dropped += 1;
        if let Some(iface) = rt.interface_mut(out_if) {
            iface.counters.drops += 1;
        }
        return false;
    }

    // ---- ARP resolution -------------------------------------------------
    // Recursive next-hop resolution: a remote next-hop (multihop
    // eBGP loopback) resolves through the underlay route to a
    // connected next-hop; ARP-ing for the remote address on the
    // local link never answers (EVPN lab Entry 5).
    let next_hop = match route.next_hop {
        Some(nh) if egress_if_for(rt, nh).is_none() => {
            resolve_egress(rt, nh, vrf).map(|(h, _)| h).unwrap_or(nh)
        }
        other => other.unwrap_or(ip3.dst),
    };
    let nh_mac = match rt.arp.lookup(next_hop, now) {
        Some(m) => m,
        None => {
            // ARP-request-then-drop, rate-limited to 1/sec per IP.
            if rt.arp.should_request(next_hop, now) {
                let _ = arp::send_request(rt, io, out_if, next_hop);
            }
            rt.counters.dropped += 1;
            return false;
        }
    };

    // ---- Send (fragmenting when needed) ---------------------------------
    let fragments = if total_len > out_mtu as usize {
        fragment_ipv4(&bytes, out_mtu as usize)
    } else {
        vec![bytes]
    };
    // ---- Phase 2 egress QoS (MQC shaping / queuing / WRED) ------------
    // The hook receives the BUILT frame (not just its length), so
    // shapers and queues hold real frames and the tick transmits
    // them. It runs per fragment, after ARP resolution: shaping
    // delays a frame, it never silently drops one. A Drop returns
    // false for that fragment (the hook already counted it); a Hold
    // means the frame is queued and the tick counts the send.
    let mut sent_any = false;
    let mut held_any = false;
    for frag in &fragments {
        let frame = build_tagged(nh_mac, out_mac, out_vlan, crate::packet::ETHERTYPE_IPV4, frag);
        let outcome = crate::phase2_wire::egress_qos_hook(rt, out_if, &frame, now);
        // Frames the hook drained (their turn came while deciding
        // this one) go out now, with the same counters as a send.
        for (oif, drained) in outcome.send_now {
            io.send(oif, &drained);
            if let Some(iface) = rt.interface_mut(oif) {
                iface.counters.tx_packets += 1;
                iface.counters.tx_bytes += drained.len() as u64;
            }
            rt.counters.tx_packets += 1;
            rt.counters.forwarded += 1;
        }
        match outcome.decision {
            crate::phase2_wire::EgressDecision::Send => {
                let send_frame = outcome.frame.as_deref().unwrap_or(&frame);
                io.send(out_if, send_frame);
                if let Some(iface) = rt.interface_mut(out_if) {
                    iface.counters.tx_packets += 1;
                    iface.counters.tx_bytes += send_frame.len() as u64;
                }
                rt.counters.tx_packets += 1;
                sent_any = true;
            }
            crate::phase2_wire::EgressDecision::Hold => {
                // Queued in a shaper / queue; the tick transmits it
                // and counts the send then.
                held_any = true;
            }
            crate::phase2_wire::EgressDecision::Drop => {
                // The hook counted the drop (drop_on_egress).
            }
        }
    }
    // Egress observation (reflexive ACLs): the packet as it left,
    // post-NAT, on the real egress interface. Only when it actually
    // left now — a held packet is observed by the tick when it
    // transmits it. The first fragment carries the intact IPv4
    // header (`bytes` was moved into the fragment list above).
    if sent_any {
        if let Some(sent) = fragments
            .first()
            .and_then(|f| crate::packet::parse_ipv4(f))
        {
            crate::phase2_wire::observe_outbound(rt, out_if, &sent, now);
        }
        rt.counters.forwarded += 1;
    }
    sent_any || held_any
}

/// Pick the ECMP member for a route: when several equal-cost routes
/// match, hash the 5-tuple and take `hash % n` (deterministic).
fn pick_ecmp(
    rt: &Router,
    route: &crate::model::Route,
    vrf: &str,
    src: u32,
    dst: u32,
    proto: u8,
    ports: (u16, u16),
) -> crate::model::Route {
    let candidates = rt.rib.lookup_all(dst, vrf);
    if candidates.len() > 1 {
        let h = ecmp_hash(src, dst, proto, ports.0, ports.1);
        candidates[(h % candidates.len() as u64) as usize].clone()
    } else {
        route.clone()
    }
}

/// Source address of the original packet (for ICMP error sourcing).
fn orig_src(orig: &[u8]) -> u32 {
    if orig.len() >= 16 {
        u32::from_be_bytes([orig[12], orig[13], orig[14], orig[15]])
    } else {
        0
    }
}

/// Send an ICMP error back to the original sender, when the `icmp`
/// feature is enabled and a return path + source address exist.
/// `build` receives our source address and the original packet.
fn send_icmp_error(
    rt: &mut Router,
    io: &Io,
    in_port: usize,
    return_path: Option<([u8; 6], Option<u16>)>,
    orig: &[u8],
    build: impl Fn(u32, &[u8]) -> Vec<u8>,
) {
    if !rt.features.is_enabled("icmp") {
        return;
    }
    let Some((sender_mac, vlan)) = return_path else {
        return;
    };
    let Some((src_ip, src_mac)) = rt
        .interface(in_port)
        .and_then(|i| i.ipv4.map(|(ip, _)| (ip, i.mac)))
        .or_else(|| {
            rt.own_ipv4s()
                .into_iter()
                .next()
                .map(|(ip, _, mac, _)| (ip, mac))
        })
    else {
        return;
    };
    let dst = orig_src(orig);
    if dst == 0 {
        return;
    }
    let pkt = build(src_ip, orig);
    let frame = build_tagged(sender_mac, src_mac, vlan, crate::packet::ETHERTYPE_IPV4, &pkt);
    io.send(in_port, &frame);
    if let Some(iface) = rt.interface_mut(in_port) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
}

/// Route one transit IPv6 packet from the dataplane.
pub fn route_packet_v6(rt: &mut Router, io: &Io, in_port: usize, eth: &EthFrame, ip: &Ipv6Packet) {
    let total = 40 + ip.payload.len();
    if total > eth.payload.len() {
        return;
    }
    let bytes = eth.payload[..total].to_vec();
    let vrf = rt
        .interface(in_port)
        .map(|i| i.vrf.clone())
        .unwrap_or_else(|| "default".to_string());
    forward_ipv6_bytes(
        rt,
        io,
        in_port,
        &bytes,
        &vrf,
        Some((eth.src, eth.vlan)),
        Some(eth.dst),
    );
}

/// Forward a complete IPv6 packet (RFC 8200). Routers never fragment
/// IPv6 (RFC 8200 §5): an oversize packet gets ICMPv6 Packet Too Big.
/// ND resolution is request-then-drop like ARP.
/// Forward a complete IPv6 packet (DESIGN.md §6).
///
/// `in_port` is the ingress interface index, or 0 for a locally
/// generated packet — with 0 there is no ingress ACL and no ICMP
/// error source. `return_path` carries `(sender_mac, vlan)` for
/// ICMP errors back to the sender; `None` suppresses ICMP errors.
/// `dst_mac` is the frame's destination MAC (for the MAC ingress
/// ACL); `None` when the caller has no Ethernet header. Returns
/// `true` when the packet was sent.
pub fn forward_ipv6_bytes(
    rt: &mut Router,
    io: &Io,
    in_port: usize,
    ip_bytes: &[u8],
    vrf: &str,
    return_path: Option<([u8; 6], Option<u16>)>,
    dst_mac: Option<[u8; 6]>,
) -> bool {
    let now = Instant::now();
    let Some(ip) = parse_ipv6(ip_bytes) else {
        rt.counters.dropped += 1;
        return false;
    };
    if !rt.features.is_enabled("ip-routing") || !rt.features.is_enabled("ipv6-routing") {
        rt.counters.dropped += 1;
        return false;
    }
    // ---- Phase 2 ingress policy (IPv6 / MAC ACLs) ---------------
    // Runs before the RIB lookup; a Drop here is a real policy drop.
    let src_mac = return_path.map(|(m, _)| m).unwrap_or([0; 6]);
    if let Some(crate::phase2_wire::ForwardAction::Drop) =
        crate::phase2_wire::forward_ipv6_hook(rt, in_port, src_mac, dst_mac, &ip)
    {
        rt.counters.dropped += 1;
        return false;
    }
    let route = match rt.v6rib.lookup(ip.dst, vrf) {
        Some(r) => r,
        None => {
            send_icmp6_error(rt, io, in_port, return_path, ip_bytes, |src, orig| {
                icmp::build_unreachable_v6(src, orig_src6(orig), 0, orig)
            });
            rt.counters.dropped += 1;
            rt.counters.no_route_drops += 1;
            return false;
        }
    };
    let out_if = match route.out_if {
        Some(i) => Some(i),
        None => egress_if_for6(rt, route.next_hop.unwrap_or(ip.dst)),
    };
    let Some(out_if) = out_if else {
        rt.counters.dropped += 1;
        rt.counters.no_route_drops += 1;
        return false;
    };
    if ip.hop_limit <= 1 {
        send_icmp6_error(rt, io, in_port, return_path, ip_bytes, |src, orig| {
            icmp::build_time_exceeded_v6(src, orig_src6(orig), orig)
        });
        rt.counters.dropped += 1;
        rt.counters.ttl_drops += 1;
        return false;
    }
    let mut bytes = ip_bytes.to_vec();
    bytes[7] -= 1; // hop limit
    let (out_mac, out_mtu) = match rt.interface(out_if) {
        Some(i) => (i.mac, i.mtu),
        None => {
            rt.counters.dropped += 1;
            return false;
        }
    };
    if bytes.len() > out_mtu as usize {
        // IPv6 routers never fragment: Packet Too Big (RFC 8200 §5).
        send_icmp6_error(rt, io, in_port, return_path, ip_bytes, |src, orig| {
            icmp::build_packet_too_big_v6(src, orig_src6(orig), out_mtu as u32, orig)
        });
        rt.counters.dropped += 1;
        return false;
    }
    if rt.features.is_enabled("qos-policing") && !rt.qos.police(out_if, bytes.len(), now) {
        rt.counters.dropped += 1;
        return false;
    }
    let next_hop = route.next_hop.unwrap_or(ip.dst);
    let nh_mac = match rt.nd.lookup(next_hop, now) {
        Some(m) => m,
        None => {
            if rt.nd.should_request(next_hop, now) {
                let _ = arp::send_ns(rt, io, out_if, next_hop);
            }
            rt.counters.dropped += 1;
            return false;
        }
    };
    let frame = build_eth(nh_mac, out_mac, crate::packet::ETHERTYPE_IPV6, &bytes);
    io.send(out_if, &frame);
    if let Some(iface) = rt.interface_mut(out_if) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
    rt.counters.tx_packets += 1;
    rt.counters.forwarded += 1;
    true
}

/// Find the egress interface for an IPv6 next-hop address.
pub fn egress_if_for6(rt: &Router, nh: u128) -> Option<usize> {
    for iface in &rt.interfaces {
        for (ip, len) in &iface.ipv6 {
            let mask = crate::model::len_to_mask6(*len);
            if nh & mask == *ip & mask {
                return Some(iface.index);
            }
        }
        for sub in &iface.subinterfaces {
            for (ip, len) in &sub.ipv6 {
                let mask = crate::model::len_to_mask6(*len);
                if nh & mask == *ip & mask {
                    return Some(iface.index);
                }
            }
        }
    }
    None
}

/// Source address of the original IPv6 packet.
fn orig_src6(orig: &[u8]) -> u128 {
    if orig.len() >= 24 {
        u128::from_be_bytes(orig[8..24].try_into().unwrap_or([0; 16]))
    } else {
        0
    }
}

/// Send an ICMPv6 error back to the original sender.
fn send_icmp6_error(
    rt: &mut Router,
    io: &Io,
    in_port: usize,
    return_path: Option<([u8; 6], Option<u16>)>,
    orig: &[u8],
    build: impl Fn(u128, &[u8]) -> Vec<u8>,
) {
    if !rt.features.is_enabled("icmp") {
        return;
    }
    let Some((sender_mac, _vlan)) = return_path else {
        return;
    };
    let Some((src_ip, src_mac)) = rt
        .interface(in_port)
        .and_then(|i| i.ipv6.first().map(|(ip, _)| (*ip, i.mac)))
        .or_else(|| {
            rt.own_ipv6s()
                .into_iter()
                .next()
                .map(|(ip, _)| (ip, rt.system_mac))
        })
    else {
        return;
    };
    let dst = orig_src6(orig);
    if dst == 0 {
        return;
    }
    let pkt = build(src_ip, orig);
    let frame = build_eth(sender_mac, src_mac, crate::packet::ETHERTYPE_IPV6, &pkt);
    io.send(in_port, &frame);
    if let Some(iface) = rt.interface_mut(in_port) {
        iface.counters.tx_packets += 1;
        iface.counters.tx_bytes += frame.len() as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::Io;
    use crate::flavour::Flavour;
    use crate::packet::{
        build_arp_reply, build_eth, build_ipv4, format_ip, parse_eth, parse_ip, parse_ipv4,
        ETHERTYPE_ARP, ETHERTYPE_IPV4, PROTO_TCP, PROTO_UDP,
    };

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    /// Two routers' worth of interfaces on one Router: port 1
    /// 10.0.0.1/30 (toward host A), port 2 10.0.1.1/24 (toward host B
    /// via 10.0.1.2). Routing + ARP + ICMP enabled.
    fn fwd_router() -> Router {
        let mut rt = Router::with_test_ports(Flavour::Eos, 2);
        rt.features.enable_with_deps("ipv4-routing").unwrap();
        rt.features.enable_with_deps("icmp").unwrap();
        rt.features.enable_with_deps("arp").unwrap();
        rt.interfaces[0].ipv4 = Some((ip("10.0.0.1"), 30));
        rt.interfaces[1].ipv4 = Some((ip("10.0.1.1"), 24));
        rt.rebuild_connected();
        // Static route to 192.168.0.0/24 via 10.0.1.2 (port 2).
        rt.rib.install(crate::model::Route {
            prefix: ip("192.168.0.0"),
            len: 24,
            vrf: "default".to_string(),
            next_hop: Some(ip("10.0.1.2")),
            out_if: Some(2),
            admin_distance: 1,
            metric: 0,
            protocol: "S",
            tag: None,
            vlan: None,
        });
        rt
    }

    fn inject(rt: &mut Router, io: &Io, port: usize, frame: &[u8]) {
        crate::dataplane::handle_frame(rt, io, port, frame);
    }

    #[test]
    fn ecmp_hash_is_deterministic() {
        let h1 = ecmp_hash(ip("10.0.0.2"), ip("192.168.0.5"), 6, 40000, 80);
        let h2 = ecmp_hash(ip("10.0.0.2"), ip("192.168.0.5"), 6, 40000, 80);
        assert_eq!(h1, h2);
        assert_ne!(h1, ecmp_hash(ip("10.0.0.2"), ip("192.168.0.5"), 6, 40001, 80));
    }

    #[test]
    fn forwards_with_ttl_decrement_and_checksum() {
        let io = Io::capture();
        let mut rt = fwd_router();
        // Learn the next-hop MAC first (real ARP reply).
        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let pkt = build_ipv4(ip("10.0.0.2"), ip("192.168.0.5"), PROTO_UDP, 64, &[1, 2, 3, 4], 99);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 2);
        let f = parse_eth(&cap[0].1).unwrap();
        assert_eq!(f.dst, nh_mac);
        assert_eq!(f.src, rt.interfaces[1].mac);
        let out = parse_ipv4(f.payload).unwrap();
        assert_eq!(out.ttl, 63);
        assert_eq!(out.src, ip("10.0.0.2"));
        assert_eq!(out.dst, ip("192.168.0.5"));
        assert_eq!(rt.counters.forwarded, 1);
    }

    #[test]
    fn no_route_sends_net_unreachable() {
        let io = Io::capture();
        let mut rt = fwd_router();
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let pkt = build_ipv4(ip("10.0.0.2"), ip("172.16.9.9"), PROTO_UDP, 64, &[0; 8], 1);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 1);
        let f = parse_eth(&cap[0].1).unwrap();
        assert_eq!(f.dst, host_mac);
        let out = parse_ipv4(f.payload).unwrap();
        assert_eq!(out.src, ip("10.0.0.1"));
        assert_eq!(out.dst, ip("10.0.0.2"));
        assert_eq!(out.payload[0], 3); // unreachable
        assert_eq!(out.payload[1], 0); // net unreachable
        assert_eq!(rt.counters.no_route_drops, 1);
    }

    #[test]
    fn ttl_one_sends_time_exceeded() {
        let io = Io::capture();
        let mut rt = fwd_router();
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let pkt = build_ipv4(ip("10.0.0.2"), ip("192.168.0.5"), PROTO_UDP, 1, &[0; 8], 1);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        let out = parse_ipv4(parse_eth(&cap[0].1).unwrap().payload).unwrap();
        assert_eq!(out.payload[0], 11); // time exceeded
        assert_eq!(rt.counters.ttl_drops, 1);
    }

    #[test]
    fn unknown_next_hop_arp_requests_then_drops() {
        let io = Io::capture();
        let mut rt = fwd_router();
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let pkt = build_ipv4(ip("10.0.0.2"), ip("192.168.0.5"), PROTO_UDP, 64, &[0; 8], 1);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        // One ARP request on port 2, no forwarded packet.
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 2);
        let f = parse_eth(&cap[0].1).unwrap();
        assert_eq!(f.ethertype, ETHERTYPE_ARP);
        assert_eq!(rt.counters.forwarded, 0);
        // A second packet within the same second sends NO new request.
        inject(&mut rt, &io, 1, &frame);
        assert!(io.take_captured().is_empty());
        // Deliver the ARP reply; the next packet flows.
        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        let rep = build_arp_reply(nh_mac, ip("10.0.1.2"), rt.interfaces[1].mac, ip("10.0.1.1"));
        let rep_frame = build_eth(rt.interfaces[1].mac, nh_mac, ETHERTYPE_ARP, &rep);
        inject(&mut rt, &io, 2, &rep_frame);
        assert!(io.take_captured().is_empty()); // reply is learned, not forwarded
        inject(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 2);
        assert_eq!(rt.counters.forwarded, 1);
    }

    #[test]
    fn acl_deny_drops_and_counts() {
        let io = Io::capture();
        let mut rt = fwd_router();
        rt.features.enable_with_deps("acl").unwrap();
        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        // Deny TCP/22 from 10.0.0.0/24, permit the rest.
        rt.acls.add_list(crate::acl::AclList {
            name: "BLOCK22".to_string(),
            number: None,
            kind: crate::acl::AclKind::Extended,
            rules: vec![
                crate::acl::AclRule::extended(
                    10,
                    crate::acl::AclAction::Deny,
                    Some(PROTO_TCP),
                    crate::acl::IpSpec::from_prefix(ip("10.0.0.0"), 24),
                    crate::acl::IpSpec::from_prefix(ip("0.0.0.0"), 0),
                    None,
                    Some(crate::acl::PortOp::Eq(22)),
                ),
                crate::acl::AclRule::extended(
                    20,
                    crate::acl::AclAction::Permit,
                    None,
                    crate::acl::IpSpec::from_prefix(ip("0.0.0.0"), 0),
                    crate::acl::IpSpec::from_prefix(ip("0.0.0.0"), 0),
                    None,
                    None,
                ),
            ],
        });
        rt.interfaces[0].acl_in = Some("BLOCK22".to_string());
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        // TCP to port 22: denied.
        let mut tcp = vec![0x9cu8, 0x40, 0, 22]; // sport 40000, dport 22
        tcp.extend_from_slice(&[0; 16]);
        let pkt = build_ipv4(ip("10.0.0.2"), ip("192.168.0.5"), PROTO_TCP, 64, &tcp, 1);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        assert!(io.take_captured().is_empty());
        assert_eq!(rt.counters.acl_drops, 1);
        assert_eq!(rt.acls.lists["BLOCK22"].rules[0].matches, 1);
        // TCP to port 80: permitted and forwarded.
        let mut tcp = vec![0x9cu8, 0x40, 0, 80];
        tcp.extend_from_slice(&[0; 16]);
        let pkt = build_ipv4(ip("10.0.0.2"), ip("192.168.0.5"), PROTO_TCP, 64, &tcp, 2);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        assert_eq!(cap[0].0, 2);
    }

    #[test]
    fn df_set_gets_need_frag_and_df_clear_fragments() {
        let io = Io::capture();
        let mut rt = fwd_router();
        rt.interfaces[1].mtu = 576;
        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        // 1500-byte packet, DF set: need-frag ICMP.
        let mut big = build_ipv4(ip("10.0.0.2"), ip("192.168.0.5"), PROTO_UDP, 64, &[7; 1480], 5);
        big[6] = 0x40; // DF
        big[10] = 0;
        big[11] = 0;
        let c = ip_checksum(&big[..20]);
        big[10..12].copy_from_slice(&c.to_be_bytes());
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &big);
        inject(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        let out = parse_ipv4(parse_eth(&cap[0].1).unwrap().payload).unwrap();
        assert_eq!(out.payload[0], 3);
        assert_eq!(out.payload[1], 4); // need frag
        assert_eq!(u16::from_be_bytes([out.payload[6], out.payload[7]]), 576);
        // DF clear: real fragmentation (1500 -> 576 MTU: 3 fragments).
        let big = build_ipv4(ip("10.0.0.2"), ip("192.168.0.5"), PROTO_UDP, 64, &[7; 1480], 6);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &big);
        inject(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 3);
        // Reassemble the fragments and check the payload.
        let mut payload = Vec::new();
        for (_, f) in &cap {
            let p = parse_ipv4(parse_eth(f).unwrap().payload).unwrap();
            assert_eq!(p.id, 6);
            payload.extend_from_slice(p.payload);
        }
        assert_eq!(payload.len(), 1480);
        assert!(payload.iter().all(|b| *b == 7));
        // Offsets: first fragment MF set, offset 0; last MF clear.
        let first = parse_ipv4(parse_eth(&cap[0].1).unwrap().payload).unwrap();
        assert_eq!(first.flags_frag & IP_MF, IP_MF);
        let last = parse_ipv4(parse_eth(&cap[2].1).unwrap().payload).unwrap();
        assert_eq!(last.flags_frag & IP_MF, 0);
        assert_eq!(format_ip(last.dst), "192.168.0.5");
    }

    #[test]
    fn fragment_ipv4_unit() {
        let pkt = build_ipv4(ip("10.0.0.1"), ip("10.0.0.2"), PROTO_UDP, 64, &[5; 1000], 77);
        let frags = fragment_ipv4(&pkt, 576);
        assert_eq!(frags.len(), 2);
        assert_eq!(frags[0].len(), 572); // 20-byte header + 552 payload
        assert_eq!(frags[1].len(), 468); // 20-byte header + 448 payload
        for f in &frags {
            assert_eq!(ip_checksum(&f[..20]), 0);
        }
        // Fits already: single fragment, unchanged.
        assert_eq!(fragment_ipv4(&pkt, 1500).len(), 1);
    }

    #[test]
    fn qos_policer_drops_excess() {
        let io = Io::capture();
        let mut rt = fwd_router();
        rt.features.enable_with_deps("qos-policing").unwrap();
        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        // 100 bps, burst 100 bytes: a 1500-byte packet always exceeds.
        rt.qos.add_policer(2, 100, 100, Instant::now());
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let pkt = build_ipv4(ip("10.0.0.2"), ip("192.168.0.5"), PROTO_UDP, 64, &[0; 1480], 1);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        assert!(io.take_captured().is_empty());
        assert_eq!(rt.counters.forwarded, 0);
    }

    #[test]
    fn static_nat_rewrites_source_on_egress() {
        let io = Io::capture();
        let mut rt = fwd_router();
        rt.features.enable_with_deps("nat").unwrap();
        let nh_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
        rt.arp.learn(ip("10.0.1.2"), nh_mac, 2, Instant::now());
        rt.nat.add_static(ip("10.0.0.2"), ip("203.0.113.2"));
        rt.interfaces[0].nat_inside = true;
        rt.interfaces[1].nat_outside = true;
        let host_mac: [u8; 6] = [0x02, 0, 0, 0, 0, 0x0a];
        let pkt = build_ipv4(ip("10.0.0.2"), ip("192.168.0.5"), PROTO_UDP, 64, &[0; 8], 1);
        let frame = build_eth(rt.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &pkt);
        inject(&mut rt, &io, 1, &frame);
        let cap = io.take_captured();
        assert_eq!(cap.len(), 1);
        let out = parse_ipv4(parse_eth(&cap[0].1).unwrap().payload).unwrap();
        assert_eq!(out.src, ip("203.0.113.2"));
        assert_eq!(out.dst, ip("192.168.0.5"));
    }
}
