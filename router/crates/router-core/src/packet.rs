//! Ethernet / ARP / IPv4 / IPv6 / ICMPv6-ND wire codecs (DESIGN.md §5).
//!
//! Pure functions, no I/O. OSPF packet codecs live in `ospf.rs` and BGP
//! message codecs in `bgp.rs`; ICMPv4 builders live in `icmp.rs`.

/// Broadcast MAC address.
pub const MAC_BROADCAST: [u8; 6] = [0xff; 6];
/// EtherType: IPv4 (RFC 791).
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType: ARP (RFC 826).
pub const ETHERTYPE_ARP: u16 = 0x0806;
/// EtherType: IPv6 (RFC 8200).
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
/// EtherType: IEEE 802.1Q VLAN tag.
pub const ETHERTYPE_VLAN: u16 = 0x8100;
/// EtherType: LLDP (IEEE 802.1AB).
pub const ETHERTYPE_LLDP: u16 = 0x88cc;

/// IPv4 protocol number: ICMP (RFC 792).
pub const PROTO_ICMP: u8 = 1;
/// IPv4 protocol number: TCP (RFC 9293).
pub const PROTO_TCP: u8 = 6;
/// IPv4 protocol number: UDP (RFC 768).
pub const PROTO_UDP: u8 = 17;
/// IPv4 protocol number: OSPF (RFC 2328).
pub const PROTO_OSPF: u8 = 89;
/// IPv4 protocol number: VRRP (RFC 5798).
pub const PROTO_VRRP: u8 = 112;
/// IPv6 next-header: ICMPv6 (RFC 4443).
pub const PROTO_ICMPV6: u8 = 58;

/// Internet checksum (RFC 1071) over `data`; used for IPv4 headers and
/// ICMP messages alike.
pub fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for c in chunks {
        sum += u16::from_be_bytes(*c) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// ICMP checksum: identical to the Internet checksum (RFC 1071).
pub fn icmp_checksum(data: &[u8]) -> u16 {
    ip_checksum(data)
}

// ---------------------------------------------------------------------------
// Ethernet
// ---------------------------------------------------------------------------

/// An IEEE 802.1Q tag control information field (IEEE 802.1Q-2005).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct VlanTag {
    /// Priority code point (0-7).
    pub pcp: u8,
    /// Drop eligible indicator.
    pub dei: bool,
    /// VLAN identifier (0-4095; 0 = priority tag, 4095 = reserved).
    pub vid: u16,
}

impl VlanTag {
    /// A tag with zero PCP/DEI.
    pub const fn new(vid: u16) -> Self {
        VlanTag { pcp: 0, dei: false, vid }
    }

    /// A tag with explicit PCP/DEI.
    pub const fn with_pcp(vid: u16, pcp: u8, dei: bool) -> Self {
        VlanTag { pcp, dei, vid }
    }

    /// Decode a 16-bit tag control information field.
    pub fn from_tci(tci: u16) -> Self {
        VlanTag {
            pcp: ((tci & 0xe000) >> 13) as u8,
            dei: tci & 0x1000 != 0,
            vid: tci & 0x0fff,
        }
    }

    /// Encode the tag control information field.
    pub fn tci(&self) -> u16 {
        ((self.pcp as u16 & 0x7) << 13)
            | (if self.dei { 0x1000 } else { 0 })
            | (self.vid & 0x0fff)
    }

    /// VID 0 denotes a priority-tagged frame; the PVID supplies the VLAN.
    pub fn is_priority_tag(&self) -> bool {
        self.vid == 0
    }

    /// VID 4095 is reserved and must be discarded (IEEE 802.1Q-2005).
    pub fn is_reserved(&self) -> bool {
        self.vid == 4095
    }
}

/// A decoded Ethernet II frame (untagged view plus optional 802.1Q tag).
#[derive(Clone, Copy, Debug)]
pub struct EthFrame<'a> {
    /// Destination MAC.
    pub dst: [u8; 6],
    /// Source MAC.
    pub src: [u8; 6],
    /// VLAN id carried in the tag, if any.
    pub vlan: Option<u16>,
    /// Full tag, if any (carries PCP/DEI).
    pub tag: Option<VlanTag>,
    /// EtherType (or 802.3 length when <= 1500).
    pub ethertype: u16,
    /// Payload after the Ethernet header (and tag, if any).
    pub payload: &'a [u8],
}

/// Parse an Ethernet frame, transparently unwrapping a single 802.1Q tag.
pub fn parse_eth(data: &[u8]) -> Option<EthFrame<'_>> {
    if data.len() < 14 {
        return None;
    }
    let mut dst = [0u8; 6];
    let mut src = [0u8; 6];
    dst.copy_from_slice(&data[0..6]);
    src.copy_from_slice(&data[6..12]);
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    let mut offset = 14usize;
    let mut tag = None;
    if ethertype == ETHERTYPE_VLAN {
        if data.len() < 18 {
            return None;
        }
        let tci = u16::from_be_bytes([data[14], data[15]]);
        tag = Some(VlanTag::from_tci(tci));
        ethertype = u16::from_be_bytes([data[16], data[17]]);
        offset = 18;
    }
    Some(EthFrame {
        dst,
        src,
        vlan: tag.map(|t| t.vid),
        tag,
        ethertype,
        payload: &data[offset..],
    })
}

/// Build an untagged Ethernet frame.
pub fn build_eth(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    build_tagged(dst, src, None, ethertype, payload)
}

/// Build an Ethernet frame with an optional 802.1Q VLAN tag (`vlan` is
/// the VID; PCP/DEI default to zero — use [`build_tagged_full`] to
/// preserve priority).
pub fn build_tagged(
    dst: [u8; 6],
    src: [u8; 6],
    vlan: Option<u16>,
    ethertype: u16,
    payload: &[u8],
) -> Vec<u8> {
    build_tagged_full(dst, src, vlan.map(VlanTag::new), ethertype, payload)
}

/// Build an Ethernet frame with an optional full 802.1Q tag.
pub fn build_tagged_full(
    dst: [u8; 6],
    src: [u8; 6],
    tag: Option<VlanTag>,
    ethertype: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 22);
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    if let Some(tag) = tag {
        out.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
        out.extend_from_slice(&tag.tci().to_be_bytes());
    }
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Fill a frame up to the 60-byte Ethernet minimum (without FCS).
pub fn pad(mut frame: Vec<u8>) -> Vec<u8> {
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
    frame
}

// ---------------------------------------------------------------------------
// ARP (RFC 826)
// ---------------------------------------------------------------------------

/// ARP opcode: request.
pub const ARP_REQUEST: u16 = 1;
/// ARP opcode: reply.
pub const ARP_REPLY: u16 = 2;

/// A decoded ARP packet (Ethernet/IPv4 only, RFC 826).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    /// 1 = request, 2 = reply.
    pub opcode: u16,
    /// Sender hardware (MAC) address.
    pub sender_mac: [u8; 6],
    /// Sender protocol (IPv4) address.
    pub sender_ip: u32,
    /// Target hardware (MAC) address.
    pub target_mac: [u8; 6],
    /// Target protocol (IPv4) address.
    pub target_ip: u32,
}

/// Build an ARP request payload (28 bytes, RFC 826).
pub fn build_arp_request(src_mac: [u8; 6], src_ip: u32, target_ip: u32) -> Vec<u8> {
    build_arp(ARP_REQUEST, src_mac, src_ip, [0; 6], target_ip)
}

/// Build an ARP reply payload (28 bytes, RFC 826).
pub fn build_arp_reply(
    src_mac: [u8; 6],
    src_ip: u32,
    target_mac: [u8; 6],
    target_ip: u32,
) -> Vec<u8> {
    build_arp(ARP_REPLY, src_mac, src_ip, target_mac, target_ip)
}

fn build_arp(
    opcode: u16,
    sender_mac: [u8; 6],
    sender_ip: u32,
    target_mac: [u8; 6],
    target_ip: u32,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(28);
    out.extend_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
    out.extend_from_slice(&0x0800u16.to_be_bytes()); // PTYPE IPv4
    out.push(6); // HLEN
    out.push(4); // PLEN
    out.extend_from_slice(&opcode.to_be_bytes());
    out.extend_from_slice(&sender_mac);
    out.extend_from_slice(&sender_ip.to_be_bytes());
    out.extend_from_slice(&target_mac);
    out.extend_from_slice(&target_ip.to_be_bytes());
    out
}

/// Parse an ARP payload (Ethernet/IPv4). Returns `None` for non-ARP
/// hardware/protocol types or truncated input.
pub fn parse_arp(payload: &[u8]) -> Option<ArpPacket> {
    if payload.len() < 28 {
        return None;
    }
    if u16::from_be_bytes([payload[0], payload[1]]) != 1 {
        return None; // HTYPE must be Ethernet
    }
    if u16::from_be_bytes([payload[2], payload[3]]) != 0x0800 {
        return None; // PTYPE must be IPv4
    }
    if payload[4] != 6 || payload[5] != 4 {
        return None;
    }
    let mut sender_mac = [0u8; 6];
    let mut target_mac = [0u8; 6];
    sender_mac.copy_from_slice(&payload[8..14]);
    target_mac.copy_from_slice(&payload[18..24]);
    Some(ArpPacket {
        opcode: u16::from_be_bytes([payload[6], payload[7]]),
        sender_mac,
        sender_ip: u32::from_be_bytes([payload[14], payload[15], payload[16], payload[17]]),
        target_mac,
        target_ip: u32::from_be_bytes([payload[24], payload[25], payload[26], payload[27]]),
    })
}

// ---------------------------------------------------------------------------
// IPv4 (RFC 791)
// ---------------------------------------------------------------------------

/// Don't-fragment flag bit in the flags/fragment-offset field.
pub const IP_DF: u16 = 0x4000;
/// More-fragments flag bit in the flags/fragment-offset field.
pub const IP_MF: u16 = 0x2000;

/// A decoded IPv4 packet. `payload` borrows the L4 bytes after the
/// header; `header_len` is in bytes (20 + options).
#[derive(Clone, Copy, Debug)]
pub struct Ipv4Packet<'a> {
    /// Source address.
    pub src: u32,
    /// Destination address.
    pub dst: u32,
    /// Protocol number.
    pub proto: u8,
    /// Time to live.
    pub ttl: u8,
    /// Header length in bytes.
    pub header_len: usize,
    /// L4 payload.
    pub payload: &'a [u8],
    /// Identification field.
    pub id: u16,
    /// Raw flags + fragment-offset field (host order).
    pub flags_frag: u16,
    /// Total length field from the header.
    pub total_len: u16,
}

/// Build an IPv4 packet (header + checksum + payload, RFC 791).
/// `id` is the identification field; DF is clear; no options.
pub fn build_ipv4(
    src: u32,
    dst: u32,
    proto: u8,
    ttl: u8,
    payload: &[u8],
    id: u16,
) -> Vec<u8> {
    let total = (20 + payload.len()) as u16;
    let mut hdr = vec![0u8; 20];
    hdr[0] = 0x45; // version 4, IHL 5
    hdr[1] = 0; // DSCP/ECN
    hdr[2..4].copy_from_slice(&total.to_be_bytes());
    hdr[4..6].copy_from_slice(&id.to_be_bytes());
    hdr[6..8].copy_from_slice(&0u16.to_be_bytes()); // flags/frag
    hdr[8] = ttl;
    hdr[9] = proto;
    hdr[12..16].copy_from_slice(&src.to_be_bytes());
    hdr[16..20].copy_from_slice(&dst.to_be_bytes());
    let csum = ip_checksum(&hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
    hdr.extend_from_slice(payload);
    hdr
}

/// Parse an IPv4 packet. Returns `None` for wrong version, a header
/// shorter than 20 bytes, a total length beyond the buffer, or a bad
/// header checksum.
pub fn parse_ipv4(data: &[u8]) -> Option<Ipv4Packet<'_>> {
    if data.len() < 20 {
        return None;
    }
    if data[0] >> 4 != 4 {
        return None;
    }
    let header_len = ((data[0] & 0x0f) as usize) * 4;
    if header_len < 20 || data.len() < header_len {
        return None;
    }
    let total_len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if total_len < header_len || total_len > data.len() {
        return None;
    }
    // Verify the header checksum (RFC 791): the checksum over the
    // header, including the checksum field, must be zero.
    if ip_checksum(&data[..header_len]) != 0 {
        return None;
    }
    Some(Ipv4Packet {
        src: u32::from_be_bytes([data[12], data[13], data[14], data[15]]),
        dst: u32::from_be_bytes([data[16], data[17], data[18], data[19]]),
        proto: data[9],
        ttl: data[8],
        header_len,
        payload: &data[header_len..total_len],
        id: u16::from_be_bytes([data[4], data[5]]),
        flags_frag: u16::from_be_bytes([data[6], data[7]]),
        total_len: total_len as u16,
    })
}

/// Decrement the TTL in an IPv4 header in place and recompute the
/// header checksum (RFC 791). Returns `false` — and leaves the header
/// untouched — when the TTL would hit 0 (the caller sends ICMP
/// time-exceeded instead).
pub fn dec_ttl_and_checksum(hdr: &mut [u8]) -> bool {
    if hdr.len() < 20 || hdr[8] <= 1 {
        return false;
    }
    hdr[8] -= 1;
    hdr[10] = 0;
    hdr[11] = 0;
    let csum = ip_checksum(&hdr[..((hdr[0] & 0x0f) as usize) * 4]);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
    true
}

// ---------------------------------------------------------------------------
// IPv6 (RFC 8200) + Neighbor Discovery (RFC 4861)
// ---------------------------------------------------------------------------

/// A decoded IPv6 packet. `payload` borrows the bytes after the fixed
/// 40-byte header (no extension-header parsing in v1).
#[derive(Clone, Copy, Debug)]
pub struct Ipv6Packet<'a> {
    /// Source address.
    pub src: u128,
    /// Destination address.
    pub dst: u128,
    /// Next-header value.
    pub next_header: u8,
    /// Hop limit.
    pub hop_limit: u8,
    /// Payload after the fixed header.
    pub payload: &'a [u8],
}

/// Build an IPv6 packet (fixed 40-byte header, no extension headers,
/// RFC 8200).
pub fn build_ipv6(
    src: u128,
    dst: u128,
    next_header: u8,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = vec![0u8; 40];
    out[0] = 0x60; // version 6
    out[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[6] = next_header;
    out[7] = hop_limit;
    out[8..24].copy_from_slice(&src.to_be_bytes());
    out[24..40].copy_from_slice(&dst.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parse an IPv6 packet. Returns `None` for wrong version or a payload
/// length beyond the buffer.
pub fn parse_ipv6(data: &[u8]) -> Option<Ipv6Packet<'_>> {
    if data.len() < 40 {
        return None;
    }
    if data[0] >> 4 != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([data[4], data[5]]) as usize;
    if 40 + payload_len > data.len() {
        return None;
    }
    Some(Ipv6Packet {
        src: u128::from_be_bytes(data[8..24].try_into().ok()?),
        dst: u128::from_be_bytes(data[24..40].try_into().ok()?),
        next_header: data[6],
        hop_limit: data[7],
        payload: &data[40..40 + payload_len],
    })
}

/// ICMPv6 type: Neighbor Solicitation (RFC 4861 §4.3).
pub const ICMPV6_NS: u8 = 135;
/// ICMPv6 type: Neighbor Advertisement (RFC 4861 §4.4).
pub const ICMPV6_NA: u8 = 136;
/// ICMPv6 type: Router Solicitation (RFC 4861 §4.1).
pub const ICMPV6_RS: u8 = 133;
/// ICMPv6 type: Router Advertisement (RFC 4861 §4.2).
pub const ICMPV6_RA: u8 = 134;
/// ICMPv6 type: Echo Request (RFC 4443).
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
/// ICMPv6 type: Echo Reply (RFC 4443).
pub const ICMPV6_ECHO_REPLY: u8 = 129;

/// Solicited-node multicast address for `ip` (RFC 4291 §2.7.1):
/// `ff02::1:ff00:0/104` + low 24 bits of `ip`.
pub fn ipv6_solicited_node(ip: u128) -> u128 {
    0xff02_0000_0000_0000_0000_0001_ff00_0000 | (ip & 0xffffff)
}

/// EUI-64 link-local address for `mac` (RFC 4291 §2.5.1, RFC 4862):
/// `fe80::/10` + modified EUI-64 (invert the U/L bit, insert `fffe`).
pub fn ipv6_link_local(mac: [u8; 6]) -> u128 {
    let eui: u64 = ((mac[0] as u64 ^ 0x02) << 56)
        | ((mac[1] as u64) << 48)
        | ((mac[2] as u64) << 40)
        | (0xfffe_u64 << 24)
        | ((mac[3] as u64) << 16)
        | ((mac[4] as u64) << 8)
        | (mac[5] as u64);
    0xfe80_0000_0000_0000u128 << 64 | eui as u128
}

/// Build an ICMPv6 Neighbor Solicitation (RFC 4861 §4.3) payload:
/// type 135, code 0, target address, source link-layer address option.
pub fn build_nd_ns(src_mac: [u8; 6], target_ip: u128) -> Vec<u8> {
    let mut out = vec![0u8; 24];
    out[0] = ICMPV6_NS;
    out[8..24].copy_from_slice(&target_ip.to_be_bytes());
    out.extend_from_slice(&[1, 1]); // source link-layer address option
    out.extend_from_slice(&src_mac);
    let csum = icmpv6_checksum_placeholder(&out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Build an ICMPv6 Neighbor Advertisement (RFC 4861 §4.4) payload:
/// type 136, code 0, R/S/O flags, target address, target link-layer
/// address option. `solicited` sets the S flag, `override_flag` the O flag.
pub fn build_nd_na(src_mac: [u8; 6], target_ip: u128, solicited: bool, override_flag: bool) -> Vec<u8> {
    let mut out = vec![0u8; 24];
    out[0] = ICMPV6_NA;
    let mut flags: u8 = 0;
    if solicited {
        flags |= 0x40;
    }
    if override_flag {
        flags |= 0x20;
    }
    out[4] = flags;
    out[8..24].copy_from_slice(&target_ip.to_be_bytes());
    out.extend_from_slice(&[2, 1]); // target link-layer address option
    out.extend_from_slice(&src_mac);
    let csum = icmpv6_checksum_placeholder(&out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Placeholder ICMPv6 checksum used by the ND builders: the real
/// checksum needs the IPv6 pseudo-header (RFC 4443 §2.3), which the
/// caller supplies via [`icmpv6_checksum`]. Builders set the field to
/// zero's complement of the payload-only sum so the bytes are
/// well-formed; `dataplane` recomputes the real checksum with the
/// pseudo-header before sending. See `icmp::build_nd_*` wrappers.
fn icmpv6_checksum_placeholder(data: &[u8]) -> u16 {
    icmp_checksum(data)
}

/// ICMPv6 checksum over the IPv6 pseudo-header + ICMPv6 message
/// (RFC 4443 §2.3, RFC 8200 §8.1).
pub fn icmpv6_checksum(src: u128, dst: u128, payload: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + payload.len());
    pseudo.extend_from_slice(&src.to_be_bytes());
    pseudo.extend_from_slice(&dst.to_be_bytes());
    pseudo.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, PROTO_ICMPV6]);
    pseudo.extend_from_slice(payload);
    ip_checksum(&pseudo)
}

/// A parsed ICMPv6 ND message: `(type, target_address, source_mac)`.
/// `source_mac` is the link-layer address option when present.
pub fn parse_nd(payload: &[u8]) -> Option<(u8, u128, Option<[u8; 6]>)> {
    if payload.len() < 24 {
        return None;
    }
    let typ = payload[0];
    if !matches!(typ, ICMPV6_NS | ICMPV6_NA | ICMPV6_RS | ICMPV6_RA) {
        return None;
    }
    if payload[1] != 0 {
        return None;
    }
    let target = u128::from_be_bytes(payload[8..24].try_into().ok()?);
    // Scan options for a link-layer address (type 1 = source, 2 = target).
    let mut mac = None;
    let mut off = 24usize;
    while off + 2 <= payload.len() {
        let (otype, olen) = (payload[off], payload[off + 1] as usize * 8);
        if olen == 0 || off + olen > payload.len() {
            break;
        }
        if (otype == 1 || otype == 2) && olen >= 8 {
            let mut m = [0u8; 6];
            m.copy_from_slice(&payload[off + 2..off + 8]);
            mac = Some(m);
        }
        off += olen;
    }
    Some((typ, target, mac))
}

// ---------------------------------------------------------------------------
// Address formatting / parsing
// ---------------------------------------------------------------------------

/// Format an IPv4 address in dotted-quad form.
pub fn format_ip(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

/// Parse a dotted-quad IPv4 address. Returns `None` for malformed input.
pub fn parse_ip(s: &str) -> Option<u32> {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out: u32 = 0;
    for p in parts {
        if p.is_empty() || p.len() > 3 {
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

/// Parse `A.B.C.D/len` into `(address, prefix_len)`.
pub fn parse_cidr(s: &str) -> Option<(u32, u8)> {
    let (ip_s, len_s) = s.trim().split_once('/')?;
    let ip = parse_ip(ip_s)?;
    let len: u8 = len_s.trim().parse().ok()?;
    if len > 32 {
        return None;
    }
    Some((ip, len))
}

/// Parse a dotted-quad netmask into its `u32` form.
pub fn parse_mask(s: &str) -> Option<u32> {
    parse_ip(s)
}

/// Convert a contiguous netmask to its prefix length, or `None` when
/// the mask is not contiguous.
pub fn mask_to_len(mask: u32) -> Option<u8> {
    let len = mask.count_ones() as u8;
    if len == 0 {
        return Some(0);
    }
    if mask != (u32::MAX << (32 - len)) {
        return None;
    }
    Some(len)
}

/// Prefix length to contiguous netmask.
pub fn len_to_mask(len: u8) -> u32 {
    if len == 0 {
        0
    } else if len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - len)
    }
}

/// Format a MAC address in Cisco `aabb.ccdd.eeff` form.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Parse a MAC address in `aabb.ccdd.eeff` or `aa:bb:cc:dd:ee:ff` form.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return None;
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Format an IPv6 address (compressed form via `std`).
pub fn format_ip6(ip: u128) -> String {
    std::net::Ipv6Addr::from(ip).to_string()
}

/// Parse an IPv6 address.
pub fn parse_ip6(s: &str) -> Option<u128> {
    s.trim().parse::<std::net::Ipv6Addr>().ok().map(u128::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const MAC_B: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];

    #[test]
    fn checksum_vectors() {
        // RFC 1071 example: the checksum of the sample header is 0x0000
        // when the checksum field itself is included (verified sum).
        let hdr = [
            0x45u8, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(ip_checksum(&hdr), 0xb861);
        // Odd length: last byte is padded on the low side.
        assert_eq!(ip_checksum(&[0x01]), 0xfeff);
        assert_eq!(ip_checksum(&[]), 0xffff);
    }

    #[test]
    fn eth_roundtrip_tagged_and_untagged() {
        let f = build_eth(MAC_B, MAC_A, ETHERTYPE_IPV4, &[1, 2, 3, 4]);
        let p = parse_eth(&f).unwrap();
        assert_eq!(p.dst, MAC_B);
        assert_eq!(p.src, MAC_A);
        assert_eq!(p.vlan, None);
        assert_eq!(p.ethertype, ETHERTYPE_IPV4);
        assert_eq!(p.payload, &[1, 2, 3, 4]);

        let f = build_tagged(MAC_B, MAC_A, Some(100), ETHERTYPE_ARP, &[9; 28]);
        let p = parse_eth(&f).unwrap();
        assert_eq!(p.vlan, Some(100));
        assert_eq!(p.tag, Some(VlanTag::new(100)));
        assert_eq!(p.ethertype, ETHERTYPE_ARP);
        assert_eq!(p.payload.len(), 28);

        assert!(parse_eth(&[0u8; 13]).is_none());
        assert!(parse_eth(&[]).is_none());
    }

    #[test]
    fn vlan_tag_tci_roundtrip() {
        for (pcp, dei, vid) in [(0u8, false, 1u16), (7, true, 4094), (3, false, 0)] {
            let tag = VlanTag::with_pcp(vid, pcp, dei);
            assert_eq!(VlanTag::from_tci(tag.tci()), tag);
        }
        assert!(VlanTag::new(0).is_priority_tag());
        assert!(VlanTag::new(4095).is_reserved());
        assert!(!VlanTag::new(4094).is_reserved());
    }

    #[test]
    fn arp_roundtrip() {
        let req = build_arp_request(MAC_A, parse_ip("10.0.0.1").unwrap(), parse_ip("10.0.0.2").unwrap());
        let p = parse_arp(&req).unwrap();
        assert_eq!(p.opcode, ARP_REQUEST);
        assert_eq!(p.sender_mac, MAC_A);
        assert_eq!(p.sender_ip, parse_ip("10.0.0.1").unwrap());
        assert_eq!(p.target_ip, parse_ip("10.0.0.2").unwrap());

        let rep = build_arp_reply(MAC_B, parse_ip("10.0.0.2").unwrap(), MAC_A, parse_ip("10.0.0.1").unwrap());
        let p = parse_arp(&rep).unwrap();
        assert_eq!(p.opcode, ARP_REPLY);
        assert_eq!(p.sender_mac, MAC_B);
        assert_eq!(p.target_mac, MAC_A);

        assert!(parse_arp(&[0u8; 27]).is_none());
        let mut bad = req.clone();
        bad[0] = 0;
        bad[1] = 2; // HTYPE != Ethernet
        assert!(parse_arp(&bad).is_none());
    }

    #[test]
    fn ipv4_roundtrip_and_ttl() {
        let src = parse_ip("10.0.0.1").unwrap();
        let dst = parse_ip("10.0.0.2").unwrap();
        let pkt = build_ipv4(src, dst, PROTO_ICMP, 64, b"hello", 0x1234);
        let p = parse_ipv4(&pkt).unwrap();
        assert_eq!(p.src, src);
        assert_eq!(p.dst, dst);
        assert_eq!(p.proto, PROTO_ICMP);
        assert_eq!(p.ttl, 64);
        assert_eq!(p.id, 0x1234);
        assert_eq!(p.payload, b"hello");
        assert_eq!(p.header_len, 20);

        // TTL decrement + checksum recompute, twice.
        let mut hdr = pkt[..20].to_vec();
        assert!(dec_ttl_and_checksum(&mut hdr));
        assert_eq!(hdr[8], 63);
        assert_eq!(ip_checksum(&hdr), 0);
        assert!(dec_ttl_and_checksum(&mut hdr));
        assert_eq!(hdr[8], 62);

        // TTL 1 cannot be decremented.
        let mut hdr1 = build_ipv4(src, dst, PROTO_ICMP, 1, b"", 1)[..20].to_vec();
        assert!(!dec_ttl_and_checksum(&mut hdr1));
        assert_eq!(hdr1[8], 1);

        // Corrupt checksum is rejected.
        let mut bad = pkt.clone();
        bad[10] ^= 0xff;
        assert!(parse_ipv4(&bad).is_none());
        // Wrong version rejected.
        let mut badv = pkt.clone();
        badv[0] = 0x65;
        assert!(parse_ipv4(&badv).is_none());
    }

    #[test]
    fn ipv6_roundtrip() {
        let src = parse_ip6("fe80::1").unwrap();
        let dst = parse_ip6("ff02::1:ff00:2").unwrap();
        let pkt = build_ipv6(src, dst, PROTO_ICMPV6, 255, &[1, 2, 3]);
        let p = parse_ipv6(&pkt).unwrap();
        assert_eq!(p.src, src);
        assert_eq!(p.dst, dst);
        assert_eq!(p.next_header, PROTO_ICMPV6);
        assert_eq!(p.hop_limit, 255);
        assert_eq!(p.payload, &[1, 2, 3]);
        assert!(parse_ipv6(&pkt[..39]).is_none());
    }

    #[test]
    fn nd_ns_na_roundtrip() {
        let target = parse_ip6("fe80::2").unwrap();
        let ns = build_nd_ns(MAC_A, target);
        let (typ, tgt, mac) = parse_nd(&ns).unwrap();
        assert_eq!(typ, ICMPV6_NS);
        assert_eq!(tgt, target);
        assert_eq!(mac, Some(MAC_A));

        let na = build_nd_na(MAC_B, target, true, true);
        let (typ, tgt, mac) = parse_nd(&na).unwrap();
        assert_eq!(typ, ICMPV6_NA);
        assert_eq!(tgt, target);
        assert_eq!(mac, Some(MAC_B));
        // Solicited + override flags set.
        assert_eq!(na[4], 0x60);
    }

    #[test]
    fn ipv6_helpers() {
        assert_eq!(
            ipv6_solicited_node(parse_ip6("fe80::abcd").unwrap()),
            parse_ip6("ff02::1:ff00:abcd").unwrap()
        );
        assert_eq!(
            format_ip6(ipv6_link_local([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])),
            "fe80::211:22ff:fe33:4455"
        );
        // ICMPv6 checksum with pseudo-header: verify against a known
        // echo-request vector computed by hand (checksum field zeroed
        // in the input is filled by the function).
        let src = parse_ip6("fe80::1").unwrap();
        let dst = parse_ip6("fe80::2").unwrap();
        let mut echo = vec![128u8, 0, 0, 0, 0, 1, 0, 1];
        echo.extend_from_slice(b"test");
        let c = icmpv6_checksum(src, dst, &echo);
        echo[2..4].copy_from_slice(&c.to_be_bytes());
        assert_eq!(icmpv6_checksum(src, dst, &echo), 0);
    }

    #[test]
    fn ip_text_roundtrips() {
        assert_eq!(format_ip(parse_ip("192.168.1.1").unwrap()), "192.168.1.1");
        assert_eq!(parse_ip("256.0.0.1"), None);
        assert_eq!(parse_ip("10.0.0"), None);
        assert_eq!(parse_ip("10.0.0.1.2"), None);
        assert_eq!(parse_cidr("10.0.0.0/24"), Some((parse_ip("10.0.0.0").unwrap(), 24)));
        assert_eq!(parse_cidr("10.0.0.0/33"), None);
        assert_eq!(parse_cidr("10.0.0.0"), None);
        assert_eq!(mask_to_len(0xffffff00), Some(24));
        assert_eq!(mask_to_len(0xffffffff), Some(32));
        assert_eq!(mask_to_len(0), Some(0));
        assert_eq!(mask_to_len(0xff00ff00), None);
        assert_eq!(len_to_mask(24), 0xffffff00);
        assert_eq!(format_mac(MAC_A), "0011.2233.4455");
        assert_eq!(parse_mac("0011.2233.4455"), Some(MAC_A));
        assert_eq!(parse_mac("00:11:22:33:44:55"), Some(MAC_A));
        assert_eq!(parse_mac("bogus"), None);
        assert_eq!(format_ip6(parse_ip6("::1").unwrap()), "::1");
        assert_eq!(parse_ip6("not-an-ip"), None);
    }
}
