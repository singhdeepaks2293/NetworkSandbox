//! ICMPv4 (RFC 792) and ICMPv6 (RFC 4443) message builders, plus the
//! ND packet builders used by `arp.rs` (RFC 4861).
//!
//! All builders take a complete received IP packet (or the fields
//! needed) and return a complete IP packet ready to wrap in Ethernet.
//! Checksums are computed for real. Locally generated ICMP uses TTL
//! 255 (Cisco IOS behaviour for router-generated ICMP).

use crate::packet::{
    build_ipv4, build_ipv6, icmp_checksum, icmpv6_checksum, ip_checksum, parse_ipv4, parse_ipv6,
    ICMPV6_NA, ICMPV6_NS, ICMPV6_RA, PROTO_ICMP, PROTO_ICMPV6,
};

/// ICMPv4 type: Echo Reply (RFC 792).
pub const ICMP_ECHO_REPLY: u8 = 0;
/// ICMPv4 type: Destination Unreachable (RFC 792).
pub const ICMP_UNREACHABLE: u8 = 3;
/// ICMPv4 code: network unreachable.
pub const ICMP_NET_UNREACHABLE: u8 = 0;
/// ICMPv4 code: host unreachable.
pub const ICMP_HOST_UNREACHABLE: u8 = 1;
/// ICMPv4 code: port unreachable.
pub const ICMP_PORT_UNREACHABLE: u8 = 3;
/// ICMPv4 code: fragmentation needed and DF set (RFC 792).
pub const ICMP_NEED_FRAG: u8 = 4;
/// ICMPv4 type: Echo Request (RFC 792).
pub const ICMP_ECHO_REQUEST: u8 = 8;
/// ICMPv4 type: Time Exceeded (RFC 792).
pub const ICMP_TIME_EXCEEDED: u8 = 11;
/// TTL used for locally generated ICMP (Cisco IOS behaviour).
pub const ICMP_TTL: u8 = 255;

/// ICMPv6 type: Destination Unreachable (RFC 4443 §3.1).
pub const ICMPV6_UNREACHABLE: u8 = 1;
/// ICMPv6 type: Packet Too Big (RFC 4443 §3.2).
pub const ICMPV6_PACKET_TOO_BIG: u8 = 2;
/// ICMPv6 type: Time Exceeded (RFC 4443 §3.3).
pub const ICMPV6_TIME_EXCEEDED: u8 = 3;

/// Build an ICMPv4 Echo Reply for a received Echo Request packet
/// (RFC 792). Returns `None` when the input is not a valid ICMP echo
/// request. The reply swaps src/dst, sets type 0, and recomputes
/// both checksums.
pub fn build_echo_reply(ip_packet: &[u8]) -> Option<Vec<u8>> {
    let req = parse_ipv4(ip_packet)?;
    if req.proto != PROTO_ICMP || req.payload.len() < 8 || req.payload[0] != ICMP_ECHO_REQUEST {
        return None;
    }
    let mut icmp = req.payload.to_vec();
    icmp[0] = ICMP_ECHO_REPLY;
    icmp[2] = 0;
    icmp[3] = 0;
    let csum = icmp_checksum(&icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(build_ipv4(req.dst, req.src, PROTO_ICMP, ICMP_TTL, &icmp, req.id))
}

/// Build an ICMPv4 Destination Unreachable packet (RFC 792 §"Destination
/// Unreachable Message"). `orig` is the original IPv4 packet (header +
/// at least 8 bytes of payload are quoted). `src` is our address the
/// message is sourced from, `dst` the original sender.
pub fn build_unreachable(src: u32, dst: u32, code: u8, orig: &[u8]) -> Vec<u8> {
    build_icmp_error(src, dst, ICMP_UNREACHABLE, code, 0, orig)
}

/// Build an ICMPv4 Time Exceeded packet (RFC 792).
pub fn build_time_exceeded(src: u32, dst: u32, orig: &[u8]) -> Vec<u8> {
    build_icmp_error(src, dst, ICMP_TIME_EXCEEDED, 0, 0, orig)
}

/// Build an ICMPv4 "fragmentation needed and DF set" packet
/// (RFC 792, type 3 code 4) with the next-hop MTU in bytes 6-7.
pub fn build_need_frag(src: u32, dst: u32, mtu: u16, orig: &[u8]) -> Vec<u8> {
    build_icmp_error(src, dst, ICMP_UNREACHABLE, ICMP_NEED_FRAG, mtu, orig)
}

/// Shared ICMPv4 error builder: type/code, `unused` (next-hop MTU for
/// need-frag), then the original IP header + first 8 bytes of payload.
fn build_icmp_error(src: u32, dst: u32, typ: u8, code: u8, unused: u16, orig: &[u8]) -> Vec<u8> {
    let header_len = if orig.len() >= 20 {
        ((orig[0] & 0x0f) as usize) * 4
    } else {
        0
    };
    let header_len = header_len.min(orig.len());
    let quote_end = (header_len + 8).min(orig.len());
    let mut icmp = vec![0u8; 8];
    icmp[0] = typ;
    icmp[1] = code;
    icmp[6..8].copy_from_slice(&unused.to_be_bytes());
    icmp.extend_from_slice(&orig[..quote_end]);
    let csum = icmp_checksum(&icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    build_ipv4(src, dst, PROTO_ICMP, ICMP_TTL, &icmp, 0)
}

/// Build an ICMPv6 Echo Reply for a received Echo Request packet
/// (RFC 4443 §4.2). Returns `None` when the input is not a valid
/// ICMPv6 echo request.
pub fn build_echo_reply_v6(ip_packet: &[u8]) -> Option<Vec<u8>> {
    let req = parse_ipv6(ip_packet)?;
    if req.next_header != PROTO_ICMPV6
        || req.payload.len() < 8
        || req.payload[0] != crate::packet::ICMPV6_ECHO_REQUEST
    {
        return None;
    }
    let mut icmp = req.payload.to_vec();
    icmp[0] = crate::packet::ICMPV6_ECHO_REPLY;
    icmp[2] = 0;
    icmp[3] = 0;
    let csum = icmpv6_checksum(req.dst, req.src, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(build_ipv6(req.dst, req.src, PROTO_ICMPV6, ICMP_TTL, &icmp))
}

/// Build an ICMPv6 Destination Unreachable packet (RFC 4443 §3.1).
pub fn build_unreachable_v6(src: u128, dst: u128, code: u8, orig: &[u8]) -> Vec<u8> {
    build_icmp6_error(src, dst, ICMPV6_UNREACHABLE, code, 0, orig)
}

/// Build an ICMPv6 Time Exceeded packet (RFC 4443 §3.3).
pub fn build_time_exceeded_v6(src: u128, dst: u128, orig: &[u8]) -> Vec<u8> {
    build_icmp6_error(src, dst, ICMPV6_TIME_EXCEEDED, 0, 0, orig)
}

/// Build an ICMPv6 Packet Too Big packet (RFC 4443 §3.2) carrying
/// the MTU in bytes 4-7.
pub fn build_packet_too_big_v6(src: u128, dst: u128, mtu: u32, orig: &[u8]) -> Vec<u8> {
    build_icmp6_error(src, dst, ICMPV6_PACKET_TOO_BIG, 0, mtu, orig)
}

/// Shared ICMPv6 error builder: type/code, `unused` (MTU for
/// Packet Too Big), then as much of the original packet as fits in
/// 1280 bytes (RFC 4443 §2.4).
fn build_icmp6_error(src: u128, dst: u128, typ: u8, code: u8, unused: u32, orig: &[u8]) -> Vec<u8> {
    let quote_len = orig.len().min(1280 - 48);
    let mut icmp = vec![0u8; 8];
    icmp[0] = typ;
    icmp[1] = code;
    icmp[4..8].copy_from_slice(&unused.to_be_bytes());
    icmp.extend_from_slice(&orig[..quote_len]);
    let csum = icmpv6_checksum(src, dst, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    build_ipv6(src, dst, PROTO_ICMPV6, ICMP_TTL, &icmp)
}

// ---------------------------------------------------------------------------
// ND packet builders (RFC 4861) — full IPv6 packets, real checksums.
// ---------------------------------------------------------------------------

/// Ethernet multicast MAC for a solicited-node IPv6 multicast
/// address (RFC 2464 §7): `33:33:ff:<low 24 bits of the target>`.
pub fn solicited_node_mac(target: u128) -> [u8; 6] {
    [
        0x33,
        0x33,
        0xff,
        ((target >> 16) & 0xff) as u8,
        ((target >> 8) & 0xff) as u8,
        (target & 0xff) as u8,
    ]
}

/// Build a complete IPv6 packet carrying a Neighbor Solicitation
/// (RFC 4861 §4.3) from `src` to `dst` for `target`, with the source
/// link-layer address option set to `src_mac`.
pub fn nd_ns_packet(src: u128, dst: u128, target: u128, src_mac: [u8; 6]) -> Vec<u8> {
    let mut icmp = vec![0u8; 24];
    icmp[0] = ICMPV6_NS;
    icmp[8..24].copy_from_slice(&target.to_be_bytes());
    icmp.extend_from_slice(&[1, 1]); // source link-layer address option
    icmp.extend_from_slice(&src_mac);
    let csum = icmpv6_checksum(src, dst, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    build_ipv6(src, dst, PROTO_ICMPV6, 255, &icmp)
}

/// Build a complete IPv6 packet carrying a Neighbor Advertisement
/// (RFC 4861 §4.4) from `src` to `dst` for `target`, with the target
/// link-layer address option set to `src_mac`. `solicited` sets the S
/// flag, `override_flag` the O flag; R is always clear.
pub fn nd_na_packet(
    src: u128,
    dst: u128,
    target: u128,
    src_mac: [u8; 6],
    solicited: bool,
    override_flag: bool,
) -> Vec<u8> {
    let mut icmp = vec![0u8; 24];
    icmp[0] = ICMPV6_NA;
    let mut flags: u8 = 0;
    if solicited {
        flags |= 0x40;
    }
    if override_flag {
        flags |= 0x20;
    }
    icmp[4] = flags;
    icmp[8..24].copy_from_slice(&target.to_be_bytes());
    icmp.extend_from_slice(&[2, 1]); // target link-layer address option
    icmp.extend_from_slice(&src_mac);
    let csum = icmpv6_checksum(src, dst, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    build_ipv6(src, dst, PROTO_ICMPV6, 255, &icmp)
}

/// Build a complete IPv6 packet carrying a Router Advertisement
/// (RFC 4861 §4.2) from `src` to `dst`, with the source link-layer
/// address option and one prefix option per `(prefix, len)` pair.
/// Lifetime 1800 s, reachable 0, retransmit 0 (router defaults).
pub fn build_ra(src: u128, dst: u128, src_mac: [u8; 6], prefixes: &[(u128, u8)]) -> Vec<u8> {
    let mut icmp = vec![0u8; 16];
    icmp[0] = ICMPV6_RA;
    icmp[4] = 0; // cur hop limit: 0 = unspecified
    icmp[6..8].copy_from_slice(&1800u16.to_be_bytes()); // router lifetime
    icmp[8..12].copy_from_slice(&0u32.to_be_bytes()); // reachable time
    icmp[12..16].copy_from_slice(&0u32.to_be_bytes()); // retrans timer
    icmp.extend_from_slice(&[1, 1]); // source link-layer address option
    icmp.extend_from_slice(&src_mac);
    for (prefix, len) in prefixes {
        icmp.extend_from_slice(&[3, 4]); // prefix information option
        icmp.push(*len);
        icmp.push(0xc0); // L + A flags
        icmp.extend_from_slice(&1800u32.to_be_bytes()); // valid lifetime
        icmp.extend_from_slice(&1800u32.to_be_bytes()); // preferred lifetime
        icmp.extend_from_slice(&[0, 0, 0, 0]);
        icmp.extend_from_slice(&prefix.to_be_bytes());
    }
    let csum = icmpv6_checksum(src, dst, &icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    build_ipv6(src, dst, PROTO_ICMPV6, 255, &icmp)
}

/// Recompute the IPv4 header checksum of a header slice in place
/// (helper for callers that rewrite an address by hand).
pub fn fix_ipv4_checksum(hdr: &mut [u8]) {
    if hdr.len() < 20 {
        return;
    }
    hdr[10] = 0;
    hdr[11] = 0;
    let csum = ip_checksum(&hdr[..((hdr[0] & 0x0f) as usize) * 4]);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{build_ipv4, build_ipv6, ipv6_solicited_node, parse_ip, parse_ip6, parse_ipv4, parse_ipv6, PROTO_ICMP, PROTO_ICMPV6};

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn ip6(s: &str) -> u128 {
        parse_ip6(s).unwrap()
    }

    #[test]
    fn echo_reply_roundtrip() {
        // Build a real echo request: ICMP type 8, id 1, seq 1, "ping".
        let mut icmp = vec![8u8, 0, 0, 0, 0, 1, 0, 1];
        icmp.extend_from_slice(b"ping");
        let csum = icmp_checksum(&icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        let req = build_ipv4(ip("10.0.0.2"), ip("10.0.0.1"), PROTO_ICMP, 64, &icmp, 0x42);

        let rep = build_echo_reply(&req).unwrap();
        let p = parse_ipv4(&rep).unwrap();
        assert_eq!(p.src, ip("10.0.0.1"));
        assert_eq!(p.dst, ip("10.0.0.2"));
        assert_eq!(p.ttl, 255);
        assert_eq!(p.payload[0], ICMP_ECHO_REPLY);
        assert_eq!(p.payload[4..8], [0, 1, 0, 1]); // id/seq preserved
        assert_eq!(&p.payload[8..], b"ping");
        assert_eq!(icmp_checksum(p.payload), 0); // valid ICMP checksum
        // Not an echo request: no reply.
        assert!(build_echo_reply(&build_ipv4(ip("10.0.0.2"), ip("10.0.0.1"), PROTO_ICMP, 64, &[0; 8], 1)).is_none());
    }

    #[test]
    fn unreachable_and_time_exceeded_quote_header_plus_8() {
        let orig = build_ipv4(ip("10.0.0.2"), ip("8.8.8.8"), 6, 64, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 7);
        let unreach = build_unreachable(ip("10.0.0.1"), ip("10.0.0.2"), ICMP_PORT_UNREACHABLE, &orig);
        let p = parse_ipv4(&unreach).unwrap();
        assert_eq!(p.proto, PROTO_ICMP);
        assert_eq!(p.payload[0], ICMP_UNREACHABLE);
        assert_eq!(p.payload[1], ICMP_PORT_UNREACHABLE);
        // Quoted: 20-byte header + 8 bytes of payload.
        assert_eq!(p.payload.len(), 8 + 28);
        assert_eq!(&p.payload[8..28], &orig[..20]);
        assert_eq!(&p.payload[28..], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(icmp_checksum(p.payload), 0);

        let te = build_time_exceeded(ip("10.0.0.1"), ip("10.0.0.2"), &orig);
        let p = parse_ipv4(&te).unwrap();
        assert_eq!(p.payload[0], ICMP_TIME_EXCEEDED);
        assert_eq!(p.payload[1], 0);

        let nf = build_need_frag(ip("10.0.0.1"), ip("10.0.0.2"), 1400, &orig);
        let p = parse_ipv4(&nf).unwrap();
        assert_eq!(p.payload[0], ICMP_UNREACHABLE);
        assert_eq!(p.payload[1], ICMP_NEED_FRAG);
        assert_eq!(u16::from_be_bytes([p.payload[6], p.payload[7]]), 1400);
    }

    #[test]
    fn echo_reply_v6_roundtrip() {
        let mut icmp = vec![128u8, 0, 0, 0, 0, 1, 0, 1];
        icmp.extend_from_slice(b"ping");
        let src = ip6("2001:db8::2");
        let dst = ip6("2001:db8::1");
        let csum = icmpv6_checksum(src, dst, &icmp);
        icmp[2..4].copy_from_slice(&csum.to_be_bytes());
        let req = build_ipv6(src, dst, PROTO_ICMPV6, 64, &icmp);
        let rep = build_echo_reply_v6(&req).unwrap();
        let p = parse_ipv6(&rep).unwrap();
        assert_eq!(p.src, dst);
        assert_eq!(p.dst, src);
        assert_eq!(p.payload[0], 129);
        assert_eq!(icmpv6_checksum(p.src, p.dst, p.payload), 0);
    }

    #[test]
    fn v6_errors_carry_mtu_and_quote() {
        let orig = build_ipv6(ip6("2001:db8::2"), ip6("2001:db8::9"), 6, 64, &[9; 40]);
        let ptb = build_packet_too_big_v6(ip6("2001:db8::1"), ip6("2001:db8::2"), 1280, &orig);
        let p = parse_ipv6(&ptb).unwrap();
        assert_eq!(p.payload[0], ICMPV6_PACKET_TOO_BIG);
        assert_eq!(u32::from_be_bytes([p.payload[4], p.payload[5], p.payload[6], p.payload[7]]), 1280);
        assert_eq!(icmpv6_checksum(p.src, p.dst, p.payload), 0);
        let te = build_time_exceeded_v6(ip6("2001:db8::1"), ip6("2001:db8::2"), &orig);
        assert_eq!(parse_ipv6(&te).unwrap().payload[0], ICMPV6_TIME_EXCEEDED);
    }

    #[test]
    fn nd_packets_have_real_checksums() {
        let target = ip6("2001:db8::5");
        let src_ll = ip6("fe80::1");
        let dst_sn = ipv6_solicited_node(target);
        let mac = [0x02u8, 0, 0, 0, 0, 5];
        let ns = nd_ns_packet(src_ll, dst_sn, target, mac);
        let p = parse_ipv6(&ns).unwrap();
        assert_eq!(p.payload[0], 135);
        assert_eq!(icmpv6_checksum(p.src, p.dst, p.payload), 0);
        let na = nd_na_packet(target, src_ll, target, mac, true, true);
        let p = parse_ipv6(&na).unwrap();
        assert_eq!(p.payload[0], 136);
        assert_eq!(p.payload[4], 0x60);
        assert_eq!(icmpv6_checksum(p.src, p.dst, p.payload), 0);
        assert_eq!(solicited_node_mac(target), [0x33, 0x33, 0xff, 0, 0, 5]);
    }

    #[test]
    fn ra_carries_prefix_options() {
        let src = ip6("fe80::1");
        let dst = ip6("ff02::1");
        let ra = build_ra(src, dst, [0x02, 0, 0, 0, 0, 1], &[(ip6("2001:db8::"), 64)]);
        let p = parse_ipv6(&ra).unwrap();
        assert_eq!(p.payload[0], 134);
        // Router lifetime 1800 at bytes 6-7.
        assert_eq!(u16::from_be_bytes([p.payload[6], p.payload[7]]), 1800);
        // Prefix option: type 3 at offset 24 (16 fixed + 8 LLA option).
        assert_eq!(p.payload[24], 3);
        assert_eq!(p.payload[26], 64);
        assert_eq!(icmpv6_checksum(p.src, p.dst, p.payload), 0);
    }
}
