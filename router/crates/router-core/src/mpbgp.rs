//! Multiprotocol BGP address families (RFC 4760, RFC 4364, RFC 7432,
//! RFC 5575, RFC 7752, RFC 4726) — REAL state machine + NLRI codecs.
//!
//! This module extends the IPv4-unicast BGP core in `crate::bgp` (RFC
//! 4271) with the multiprotocol families. It does NOT own the TCP
//! transport or the FSM: the coordinator feeds it MP_REACH_NLRI /
//! MP_UNREACH_NLRI path attributes decoded from real BGP UPDATEs and
//! asks it to build the attributes for routes it originates. All state
//! here comes only from real received UPDATEs or explicit configuration.
//!
//! Address families (AFI/SAFI, RFC 4760 §2):
//! - 1/1 IPv4 unicast — owned by `crate::bgp`, not repeated here.
//! - 1/128 IPv4 labelled unicast (RFC 3107) — label NLRI.
//! - 1/70 EVPN (RFC 7432) — route types 2 (MAC/IP), 3 (inclusive multicast) and 5 (IP prefix).
//! - 1/128 is also the vpnv4 family in practice; vpnv4 is AFI 1
//!   SAFI 128 with a route distinguisher (RFC 4364 §4.3).
//! - 2/70 EVPN over IPv6, 2/128 vpnv6 (RFC 4659).
//! - 1/133 FlowSpec (RFC 5575) — NLRI + redirect/filter actions.
//! - 16388/71 BGP-LS (RFC 7752) — node/link/prefix NLRI + topology
//!   export from IGP state passed in as plain data.
//! - 25/70 L2VPN EVPN is carried as EVPN (AFI 25 is the L2VPN AFI,
//!   SAFI 70); plain L2VPN VPLS signalling is NOT IMPLEMENTED here.
//!
//! Vendor references: Cisco IOS-XE `address-family vpnv4` / `evpn` /
//! `ipv4 flowspec` / `link-state link-state`; Arista EOS
//! `address-family vpnv4` / `evpn` / `ipv4 flowspec` / `link-state`.
//! Both flavours share this engine; flavour gating is via
//! [`MpBgpState::flavours`] (both flavours for every family built here).
//!
//! NOT IMPLEMENTED (labelled, never faked):
//! - RPKI / origin validation (RFC 6810/6811): needs an RPKI-to-router
//!   (RFC 8210) session and a ROA cache; there is no offline validator
//!   in this codebase, so no route is ever marked Valid/Invalid/Unknown.
//! - BMP (RFC 7854): needs a BMP server session; no BMP monitoring
//!   station exists here.
//! - MVPN SAFI (AFI 1/5, RFC 6514): needs PIM + MVPN state; see
//!   `crate::pim` (Phase 2, W5) — the SAFI is rejected, not approximated.
//!
//! Graceful restart (RFC 4726) is modelled as helper state: the restart
//! timer, the forwarding-state bit and stale-path retention are real
//! state transitions driven by real OPEN capabilities and real session
//! events; the coordinator wires the capability exchange in `bgp.rs`.
//!
//! BGP PIC (RFC 7911 PIC edge, Cisco "BGP PIC"): a backup path is
//! precomputed per prefix at best-path selection time so a failure can
//! switch without a new best-path computation. Best-external (RFC 7911
//! §4.3.1): the best external path is computed alongside the best path
//! and is advertised to iBGP peers even when it is not the best path.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::phase2_common::{Route6Update, RouteUpdate};

/// AFI values used here (RFC 4760 §2, RFC 7752 §3).
pub const AFI_IPV4: u16 = 1;
/// AFI values used here (RFC 4760 §2, RFC 7752 §3).
pub const AFI_IPV6: u16 = 2;
/// AFI values used here (RFC 4760 §2, RFC 7752 §3).
pub const AFI_L2VPN: u16 = 25;
/// AFI values used here (RFC 4760 §2, RFC 7752 §3).
pub const AFI_BGP_LS: u16 = 16388;

/// SAFI values used here.
pub const SAFI_UNICAST: u8 = 1;
/// SAFI values used here.
pub const SAFI_LABELED_UNICAST: u8 = 4;
/// SAFI values used here.
pub const SAFI_MVPN: u8 = 5;
/// SAFI values used here.
pub const SAFI_EVPN: u8 = 70;
/// SAFI values used here.
pub const SAFI_FLOWSPEC: u8 = 133;
/// SAFI values used here.
pub const SAFI_VPNV4: u8 = 128;
/// SAFI values used here.
pub const SAFI_VPNV6: u8 = 128;
/// SAFI values used here (BGP-LS, RFC 7752).
pub const SAFI_BGP_LS: u8 = 71;

/// One address family (AFI, SAFI) pair.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct AddressFamily {
    /// Address family identifier.
    pub afi: u16,
    /// Subsequent address family identifier.
    pub safi: u8,
}

impl AddressFamily {
    /// Build an address family.
    pub fn new(afi: u16, safi: u8) -> Self {
        AddressFamily { afi, safi }
    }
    /// IPv4 VPN (RFC 4364).
    pub fn vpnv4() -> Self {
        AddressFamily { afi: AFI_IPV4, safi: SAFI_VPNV4 }
    }
    /// IPv6 VPN (RFC 4659).
    pub fn vpnv6() -> Self {
        AddressFamily { afi: AFI_IPV6, safi: SAFI_VPNV6 }
    }
    /// EVPN (RFC 7432).
    pub fn evpn() -> Self {
        AddressFamily { afi: AFI_L2VPN, safi: SAFI_EVPN }
    }
    /// FlowSpec (RFC 5575).
    pub fn flowspec() -> Self {
        AddressFamily { afi: AFI_IPV4, safi: SAFI_FLOWSPEC }
    }
    /// BGP-LS (RFC 7752).
    pub fn bgp_ls() -> Self {
        AddressFamily { afi: AFI_BGP_LS, safi: SAFI_BGP_LS }
    }
    /// `true` when this family is the MVPN SAFI, which is NOT
    /// IMPLEMENTED (needs PIM + MVPN; see module docs).
    pub fn is_mvpn(&self) -> bool {
        (self.afi == AFI_IPV4 || self.afi == AFI_IPV6) && self.safi == SAFI_MVPN
    }
}

/// Route distinguisher (RFC 4364 §4.2): 8 bytes, type 0 (AS:number),
/// type 1 (IPv4:number) or type 2 (4-byte AS:number).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct RouteDistinguisher {
    /// RD type (0, 1 or 2).
    pub rd_type: u16,
    /// First administrator field (AS or IPv4, host order).
    pub admin: u32,
    /// Assigned number.
    pub assigned: u32,
}

impl RouteDistinguisher {
    /// Type 0 RD: 2-byte AS + 4-byte assigned number.
    pub fn as2(asn: u16, assigned: u32) -> Self {
        RouteDistinguisher { rd_type: 0, admin: asn as u32, assigned }
    }
    /// Type 1 RD: IPv4 administrator + 2-byte assigned number.
    pub fn ipv4(admin: u32, assigned: u16) -> Self {
        RouteDistinguisher { rd_type: 1, admin, assigned: assigned as u32 }
    }
    /// Type 2 RD: 4-byte AS + 2-byte assigned number.
    pub fn as4(asn: u32, assigned: u16) -> Self {
        RouteDistinguisher { rd_type: 2, admin: asn, assigned: assigned as u32 }
    }

    /// Encode the 8-byte RD (RFC 4364 §4.2).
    pub fn encode(&self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0..2].copy_from_slice(&self.rd_type.to_be_bytes());
        match self.rd_type {
            0 => {
                b[2..4].copy_from_slice(&(self.admin as u16).to_be_bytes());
                b[4..8].copy_from_slice(&self.assigned.to_be_bytes());
            }
            1 => {
                b[2..6].copy_from_slice(&self.admin.to_be_bytes());
                b[6..8].copy_from_slice(&(self.assigned as u16).to_be_bytes());
            }
            _ => {
                b[2..6].copy_from_slice(&self.admin.to_be_bytes());
                b[6..8].copy_from_slice(&(self.assigned as u16).to_be_bytes());
            }
        }
        b
    }

    /// Decode an 8-byte RD. Returns `None` on an unknown type.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        let rd_type = u16::from_be_bytes([bytes[0], bytes[1]]);
        match rd_type {
            0 => Some(RouteDistinguisher {
                rd_type,
                admin: u16::from_be_bytes([bytes[2], bytes[3]]) as u32,
                assigned: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            }),
            1 => Some(RouteDistinguisher {
                rd_type,
                admin: u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
                assigned: u16::from_be_bytes([bytes[6], bytes[7]]) as u32,
            }),
            2 => Some(RouteDistinguisher {
                rd_type,
                admin: u32::from_be_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]),
                assigned: u16::from_be_bytes([bytes[6], bytes[7]]) as u32,
            }),
            _ => None,
        }
    }
}


impl RouteDistinguisher {
    /// Render as `admin:assigned` (IPv4 admin dotted for type 1).
    pub fn render(&self) -> String {
        if self.rd_type == 1 {
            format!("{}:{}", crate::format_ip(self.admin), self.assigned)
        } else {
            format!("{}:{}", self.admin, self.assigned)
        }
    }
    /// Parse `AS:number` or `IPv4:number` (type chosen by form/size).
    pub fn parse(text: &str) -> Option<Self> {
        let (a, b) = text.rsplit_once(':')?;
        let assigned: u32 = b.parse().ok()?;
        if let Some(ip) = crate::parse_ip(a) {
            if assigned > 0xffff { return None; }
            Some(RouteDistinguisher::ipv4(ip, assigned as u16))
        } else {
            let asn: u32 = a.parse().ok()?;
            if asn <= 0xffff {
                Some(RouteDistinguisher::as2(asn as u16, assigned))
            } else if assigned <= 0xffff {
                Some(RouteDistinguisher::as4(asn, assigned as u16))
            } else { None }
        }
    }
}

/// One VPNv4 / VPNv6 NLRI (RFC 4364 §4.3): RD + labelled IPv4/IPv6
/// prefix. The label stack is encoded as 3 bytes per label (RFC 3107).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VpnNlri {
    /// Route distinguisher.
    pub rd: RouteDistinguisher,
    /// Prefix address (host order).
    pub prefix: u128,
    /// Prefix length in bits.
    pub len: u8,
    /// MPLS label stack (outermost first), without the bottom-of-stack bit.
    pub labels: Vec<u32>,
    /// `true` for an IPv6 NLRI (vpnv6), `false` for vpnv4.
    pub is_v6: bool,
}

impl VpnNlri {
    /// Encode the NLRI: length byte (bits) + RD + label stack + prefix
    /// bytes (RFC 4364 §4.3, RFC 3107 §3).
    pub fn encode(&self) -> Vec<u8> {
        let addr_bits: usize = if self.is_v6 { 128 } else { 32 };
        let addr_bytes = (self.len as usize).div_ceil(8);
        let label_bits = self.labels.len() * 24;
        let total_bits = 64 + label_bits + self.len as usize;
        let _ = addr_bits;
        let mut out = Vec::with_capacity(1 + 8 + self.labels.len() * 3 + addr_bytes);
        out.push(total_bits as u8);
        out.extend_from_slice(&self.rd.encode());
        for (i, l) in self.labels.iter().enumerate() {
            let bos = if i + 1 == self.labels.len() { 1u32 } else { 0 };
            let v = (l << 4) | bos;
            out.extend_from_slice(&v.to_be_bytes()[1..4]);
        }
        let addr_bytes_vec: Vec<u8> = if self.is_v6 {
            self.prefix.to_be_bytes().to_vec()
        } else {
            (self.prefix as u32).to_be_bytes().to_vec()
        };
        out.extend_from_slice(&addr_bytes_vec[..addr_bytes]);
        out
    }

    /// Decode a VPN NLRI. `is_v6` selects vpnv6 vs vpnv4.
    pub fn decode(bytes: &[u8], is_v6: bool) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let total_bits = bytes[0] as usize;
        if total_bits < 64 {
            return None;
        }
        let mut off = 1usize;
        if bytes.len() < off + 8 {
            return None;
        }
        let rd = RouteDistinguisher::decode(&bytes[off..off + 8])?;
        off += 8;
        let mut labels = Vec::new();
        let mut remaining = total_bits - 64;
        // Labels consume 24 bits each until the bottom-of-stack bit.
        loop {
            if remaining < 24 {
                break;
            }
            if bytes.len() < off + 3 {
                return None;
            }
            let v = u32::from_be_bytes([0, bytes[off], bytes[off + 1], bytes[off + 2]]);
            let bos = v & 1;
            labels.push(v >> 4);
            off += 3;
            remaining -= 24;
            if bos == 1 {
                break;
            }
            if labels.len() > 8 {
                return None;
            }
        }
        let prefix_len = remaining as u8;
        let addr_bytes = remaining.div_ceil(8);
        if bytes.len() < off + addr_bytes {
            return None;
        }
        let prefix: u128 = if is_v6 {
            let mut b = [0u8; 16];
            b[..addr_bytes].copy_from_slice(&bytes[off..off + addr_bytes]);
            u128::from_be_bytes(b)
        } else {
            let mut b = [0u8; 4];
            b[..addr_bytes].copy_from_slice(&bytes[off..off + addr_bytes]);
            u32::from_be_bytes(b) as u128
        };
        Some(VpnNlri { rd, prefix, len: prefix_len, labels, is_v6 })
    }
}

/// EVPN route types implemented (RFC 7432 §7).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EvpnRouteType {
    /// Route type 2: MAC/IP advertisement.
    MacIp = 2,
    /// Route type 3: inclusive multicast Ethernet tag (IMET).
    InclusiveMulticast = 3,
    /// Route type 5: IP prefix.
    IpPrefix = 5,
}

/// One EVPN NLRI (RFC 7432 §7): route type + length + RD + ESI +
/// type-specific fields. Types 2, 3 and 5 are implemented; any other
/// type decodes to `None` (rejected, never approximated).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum EvpnNlri {
    /// Route type 2 (MAC/IP advertisement, RFC 7432 §7.2).
    MacIp {
        /// Route distinguisher.
        rd: RouteDistinguisher,
        /// Ethernet segment identifier (10 bytes).
        esi: [u8; 10],
        /// Ethernet tag ID.
        etag: u32,
        /// MAC address length in bits (48).
        mac_len: u8,
        /// MAC address.
        mac: [u8; 6],
        /// IP address length in bits (0, 32 or 128).
        ip_len: u8,
        /// IP address (v4 in low 32 bits, v6 full), `None` when ip_len is 0.
        ip: Option<u128>,
        /// MPLS label 1 (or VNI in VXLAN deployments).
        label1: u32,
        /// MPLS label 2 (or VNI), when present.
        label2: Option<u32>,
    },
    /// Route type 3 (inclusive multicast Ethernet tag, RFC 7432
    /// §7.3). The PMSI tunnel attribute is a BGP path attribute,
    /// not part of this NLRI; for VXLAN ingress replication it
    /// carries tunnel type 6, the VNI in the 24-bit label field
    /// (RFC 8365 §5.1.3) and the originating VTEP address.
    InclusiveMulticast {
        /// Route distinguisher.
        rd: RouteDistinguisher,
        /// Ethernet tag ID (0 for VLAN-based service).
        etag: u32,
        /// Originating router IP length in bits (32 or 128).
        ip_len: u8,
        /// Originating router / VTEP IP (v4 in low 32 bits).
        ip: u128,
    },
    /// Route type 5 (IP prefix, RFC 7432 §7.5).
    IpPrefix {
        /// Route distinguisher.
        rd: RouteDistinguisher,
        /// Ethernet segment identifier (10 bytes).
        esi: [u8; 10],
        /// Ethernet tag ID.
        etag: u32,
        /// IP prefix length.
        ip_len: u8,
        /// IP prefix (v4 in low 32 bits, v6 full).
        ip: u128,
        /// Gateway IP length (0, 32 or 128).
        gw_len: u8,
        /// Gateway IP, when present.
        gw: Option<u128>,
        /// MPLS label (or VNI).
        label: u32,
    },
}

impl EvpnNlri {
    /// Encode the EVPN NLRI (route type + length + body, RFC 7432 §7).
    pub fn encode(&self) -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        match self {
            EvpnNlri::MacIp { rd, esi, etag, mac_len, mac, ip_len, ip, label1, label2 } => {
                body.push(2);
                let len_pos = body.len();
                body.push(0); // length placeholder
                body.extend_from_slice(&rd.encode());
                body.extend_from_slice(esi);
                body.extend_from_slice(&etag.to_be_bytes());
                body.push(*mac_len);
                body.extend_from_slice(mac);
                body.push(*ip_len);
                if let Some(ip) = ip {
                    if *ip_len == 128 {
                        body.extend_from_slice(&ip.to_be_bytes());
                    } else if *ip_len == 32 {
                        body.extend_from_slice(&(*ip as u32).to_be_bytes());
                    }
                }
                body.extend_from_slice(&encode_vni_label(*label1));
                if let Some(l2) = label2 {
                    body.extend_from_slice(&encode_vni_label(*l2));
                }
                let len = (body.len() - len_pos - 1) as u8;
                body[len_pos] = len;
            }
            EvpnNlri::InclusiveMulticast { rd, etag, ip_len, ip } => {
                body.push(3);
                let len_pos = body.len();
                body.push(0);
                body.extend_from_slice(&rd.encode());
                body.extend_from_slice(&etag.to_be_bytes());
                body.push(*ip_len);
                if *ip_len == 128 {
                    body.extend_from_slice(&ip.to_be_bytes());
                } else {
                    body.extend_from_slice(&(*ip as u32).to_be_bytes());
                }
                let len = (body.len() - len_pos - 1) as u8;
                body[len_pos] = len;
            }
            EvpnNlri::IpPrefix { rd, esi, etag, ip_len, ip, gw_len, gw, label } => {
                body.push(5);
                let len_pos = body.len();
                body.push(0);
                body.extend_from_slice(&rd.encode());
                body.extend_from_slice(esi);
                body.extend_from_slice(&etag.to_be_bytes());
                body.push(*ip_len);
                let addr_bytes = (*ip_len as usize).div_ceil(8);
                if *ip_len == 128 {
                    body.extend_from_slice(&ip.to_be_bytes()[..addr_bytes]);
                } else {
                    body.extend_from_slice(&(*ip as u32).to_be_bytes()[..addr_bytes]);
                }
                body.push(*gw_len);
                if let Some(gw) = gw {
                    if *gw_len == 128 {
                        body.extend_from_slice(&gw.to_be_bytes());
                    } else if *gw_len == 32 {
                        body.extend_from_slice(&(*gw as u32).to_be_bytes());
                    }
                }
                body.extend_from_slice(&encode_vni_label(*label));
                let len = (body.len() - len_pos - 1) as u8;
                body[len_pos] = len;
            }
        }
        body
    }

    /// Decode an EVPN NLRI. Route types 2, 3 and 5 are accepted.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 2 {
            return None;
        }
        let rtype = bytes[0];
        let len = bytes[1] as usize;
        if bytes.len() < 2 + len {
            return None;
        }
        let b = &bytes[2..2 + len];
        match rtype {
            2 => {
                if b.len() < 8 + 10 + 4 + 1 + 6 + 1 + 3 {
                    return None;
                }
                let rd = RouteDistinguisher::decode(&b[0..8])?;
                let mut esi = [0u8; 10];
                esi.copy_from_slice(&b[8..18]);
                let etag = u32::from_be_bytes([b[18], b[19], b[20], b[21]]);
                let mac_len = b[22];
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&b[23..29]);
                let ip_len = b[29];
                let mut off = 30usize;
                let mut ip = None;
                if ip_len == 32 {
                    if b.len() < off + 4 {
                        return None;
                    }
                    ip = Some(u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) as u128);
                    off += 4;
                } else if ip_len == 128 {
                    if b.len() < off + 16 {
                        return None;
                    }
                    let mut v = [0u8; 16];
                    v.copy_from_slice(&b[off..off + 16]);
                    ip = Some(u128::from_be_bytes(v));
                    off += 16;
                }
                if b.len() < off + 3 {
                    return None;
                }
                let label1 = decode_vni_label(&b[off..off + 3]);
                off += 3;
                let mut label2 = None;
                if b.len() >= off + 3 {
                    if b.len() < off + 3 {
                        return None;
                    }
                    let l2 = decode_vni_label(&b[off..off + 3]);
                    label2 = Some(l2);
                }
                Some(EvpnNlri::MacIp { rd, esi, etag, mac_len, mac, ip_len, ip, label1, label2 })
            }
            3 => {
                if b.len() < 8 + 4 + 1 + 4 {
                    return None;
                }
                let rd = RouteDistinguisher::decode(&b[0..8])?;
                let etag = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
                let ip_len = b[12];
                let ip: u128 = if ip_len == 128 {
                    if b.len() < 13 + 16 {
                        return None;
                    }
                    let mut v = [0u8; 16];
                    v.copy_from_slice(&b[13..29]);
                    u128::from_be_bytes(v)
                } else if ip_len == 32 {
                    u32::from_be_bytes([b[13], b[14], b[15], b[16]]) as u128
                } else {
                    return None;
                };
                Some(EvpnNlri::InclusiveMulticast { rd, etag, ip_len, ip })
            }
            5 => {
                if b.len() < 8 + 10 + 4 + 1 + 1 + 3 {
                    return None;
                }
                let rd = RouteDistinguisher::decode(&b[0..8])?;
                let mut esi = [0u8; 10];
                esi.copy_from_slice(&b[8..18]);
                let etag = u32::from_be_bytes([b[18], b[19], b[20], b[21]]);
                let ip_len = b[22];
                let addr_bytes = (ip_len as usize).div_ceil(8);
                if b.len() < 23 + addr_bytes + 1 {
                    return None;
                }
                let ip: u128 = if ip_len == 128 {
                    let mut v = [0u8; 16];
                    v[..addr_bytes].copy_from_slice(&b[23..23 + addr_bytes]);
                    u128::from_be_bytes(v)
                } else {
                    let mut v = [0u8; 4];
                    v[..addr_bytes].copy_from_slice(&b[23..23 + addr_bytes]);
                    u32::from_be_bytes(v) as u128
                };
                let mut off = 23 + addr_bytes;
                let gw_len = b[off];
                off += 1;
                let mut gw = None;
                if gw_len == 32 {
                    if b.len() < off + 4 {
                        return None;
                    }
                    gw = Some(u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]) as u128);
                    off += 4;
                } else if gw_len == 128 {
                    if b.len() < off + 16 {
                        return None;
                    }
                    let mut v = [0u8; 16];
                    v.copy_from_slice(&b[off..off + 16]);
                    gw = Some(u128::from_be_bytes(v));
                    off += 16;
                }
                if b.len() < off + 3 {
                    return None;
                }
                let label = decode_vni_label(&b[off..off + 3]);
                Some(EvpnNlri::IpPrefix { rd, esi, etag, ip_len, ip, gw_len, gw, label })
            }
            _ => None,
        }
    }
}


impl EvpnNlri {
    /// Route type number (RFC 7432 §7).
    pub fn route_type(&self) -> u8 {
        match self {
            EvpnNlri::MacIp { .. } => 2,
            EvpnNlri::InclusiveMulticast { .. } => 3,
            EvpnNlri::IpPrefix { .. } => 5,
        }
    }
    /// Route distinguisher carried by every EVPN route type.
    pub fn rd(&self) -> RouteDistinguisher {
        match self {
            EvpnNlri::MacIp { rd, .. } => *rd,
            EvpnNlri::InclusiveMulticast { rd, .. } => *rd,
            EvpnNlri::IpPrefix { rd, .. } => *rd,
        }
    }
    /// VNI/label carried in the NLRI itself. RT-3 carries its VNI in
    /// the PMSI tunnel attribute instead, so this returns `None`.
    pub fn vni(&self) -> Option<u32> {
        match self {
            EvpnNlri::MacIp { label1, .. } => Some(*label1),
            EvpnNlri::InclusiveMulticast { .. } => None,
            EvpnNlri::IpPrefix { label, .. } => Some(*label),
        }
    }
    /// Split a concatenated MP_REACH/MP_UNREACH EVPN NLRI field into
    /// individual routes. Unknown route types are skipped by length
    /// (never approximated); a truncated tail ends the split.
    pub fn split_wire(bytes: &[u8]) -> Vec<(Vec<u8>, Option<EvpnNlri>)> {
        let mut out = Vec::new();
        let mut off = 0usize;
        while off + 2 <= bytes.len() {
            let len = bytes[off + 1] as usize;
            if off + 2 + len > bytes.len() {
                break;
            }
            let raw = bytes[off..off + 2 + len].to_vec();
            let decoded = EvpnNlri::decode(&raw);
            out.push((raw, decoded));
            off += 2 + len;
        }
        out
    }
}

/// Encode a VXLAN VNI into the 24-bit EVPN label field. RFC 8365
/// §5.1.3: the entire 24-bit field encodes the VNI (it is not an
/// MPLS 20-bit label + TC + bottom-of-stack).
pub fn encode_vni_label(vni: u32) -> [u8; 3] {
    let b = (vni & 0x00ff_ffff).to_be_bytes();
    [b[1], b[2], b[3]]
}

/// Decode the 24-bit EVPN VNI label field (RFC 8365 §5.1.3).
pub fn decode_vni_label(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]])
}

/// Encode one 3-byte MPLS label (20-bit label + 3 experimental bits +
/// bottom-of-stack bit, RFC 3107).
pub fn encode_label(label: u32, bottom: bool) -> [u8; 3] {
    let v = (label << 4) | if bottom { 1 } else { 0 };
    let b = v.to_be_bytes();
    [b[1], b[2], b[3]]
}

/// Decode one 3-byte MPLS label; returns (label, bottom-of-stack bit).
pub fn decode_label(bytes: &[u8]) -> (u32, u8) {
    let v = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
    (v >> 4, (v & 1) as u8)
}

/// FlowSpec NLRI component types (RFC 5575 §4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlowSpecComponent {
    /// Type 1: destination prefix.
    DstPrefix = 1,
    /// Type 2: source prefix.
    SrcPrefix = 2,
    /// Type 3: IP protocol.
    IpProtocol = 3,
    /// Type 5: destination port.
    DstPort = 5,
    /// Type 6: source port.
    SrcPort = 6,
    /// Type 7: ICMP type.
    IcmpType = 7,
    /// Type 8: ICMP code.
    IcmpCode = 8,
    /// Type 9: TCP flags.
    TcpFlags = 9,
    /// Type 11: DSCP.
    Dscp = 11,
    /// Type 12: fragment.
    Fragment = 12,
}

/// One FlowSpec rule: NLRI components + actions (RFC 5575 §4/§7).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FlowSpecRule {
    /// NLRI components in wire order: (component type, raw value bytes).
    pub components: Vec<(u8, Vec<u8>)>,
    /// Traffic-rate action (bytes/sec, 0 = drop), RFC 5575 §7.1.
    pub rate_limit: Option<u64>,
    /// Redirect to VRF action: route-target (RFC 5575 §7.2).
    pub redirect_rt: Option<[u8; 8]>,
    /// Traffic-action: sample (bit 1) / terminal (bit 0), RFC 5575 §7.4.
    pub traffic_action: Option<u8>,
    /// Traffic-marking: DSCP value, RFC 5575 §7.5.
    pub mark_dscp: Option<u8>,
}

impl FlowSpecRule {
    /// Encode the FlowSpec NLRI (length-prefixed component list,
    /// RFC 5575 §4). Each component is type byte + length-prefixed value
    /// for numeric types; prefixes are (len, address bytes).
    pub fn encode_nlri(&self) -> Vec<u8> {
        let mut body: Vec<u8> = Vec::new();
        for (ctype, value) in &self.components {
            body.push(*ctype);
            match *ctype {
                1 | 2 => {
                    // Prefix component: length byte + address bytes.
                    body.extend_from_slice(value);
                }
                _ => {
                    body.push(value.len() as u8);
                    body.extend_from_slice(value);
                }
            }
        }
        let mut out = Vec::with_capacity(body.len() + 2);
        if body.len() < 240 {
            out.push(body.len() as u8);
        } else {
            out.push(0xf0 | ((body.len() >> 8) as u8 & 0x0f));
            out.push((body.len() & 0xff) as u8);
        }
        out.extend_from_slice(&body);
        out
    }

    /// Decode a FlowSpec NLRI. Returns `None` on malformed input.
    pub fn decode_nlri(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() {
            return None;
        }
        let (len, mut off) = if bytes[0] & 0xf0 == 0xf0 {
            if bytes.len() < 2 {
                return None;
            }
            let l = (((bytes[0] & 0x0f) as usize) << 8) | bytes[1] as usize;
            (l, 2usize)
        } else {
            (bytes[0] as usize, 1usize)
        };
        if bytes.len() < off + len {
            return None;
        }
        let end = off + len;
        let mut components = Vec::new();
        while off < end {
            let ctype = bytes[off];
            off += 1;
            match ctype {
                1 | 2 => {
                    if off >= end {
                        return None;
                    }
                    let plen = bytes[off] as usize;
                    off += 1;
                    let nbytes = plen.div_ceil(8);
                    if off + nbytes > end {
                        return None;
                    }
                    let mut v = vec![plen as u8];
                    v.extend_from_slice(&bytes[off..off + nbytes]);
                    components.push((ctype, v));
                    off += nbytes;
                }
                _ => {
                    if off >= end {
                        return None;
                    }
                    let vlen = bytes[off] as usize;
                    off += 1;
                    if off + vlen > end {
                        return None;
                    }
                    components.push((ctype, bytes[off..off + vlen].to_vec()));
                    off += vlen;
                }
            }
        }
        Some(FlowSpecRule { components, rate_limit: None, redirect_rt: None, traffic_action: None, mark_dscp: None })
    }
}

/// BGP-LS NLRI types (RFC 7752 §3.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BgpLsNlriType {
    /// NLRI type 1: node.
    Node = 1,
    /// NLRI type 2: link.
    Link = 2,
    /// NLRI type 3: IPv4 topology prefix.
    PrefixV4 = 3,
    /// NLRI type 4: IPv6 topology prefix.
    PrefixV6 = 4,
}

/// One BGP-LS NLRI (RFC 7752 §3.2): type + protocol-ID + identifier +
/// local/remote descriptors. Descriptors are kept as raw TLV bytes so
/// the codec is exact without inventing descriptor semantics.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BgpLsNlri {
    /// NLRI type (1 node, 2 link, 3 IPv4 prefix, 4 IPv6 prefix).
    pub nlri_type: u8,
    /// Protocol-ID (1 IS-IS L1, 2 IS-IS L2, 3 OSPFv2, 6 OSPFv3, 7 BGP).
    pub protocol_id: u8,
    /// Identifier (8 bytes).
    pub identifier: u64,
    /// Local node descriptors (raw TLV bytes).
    pub local: Vec<u8>,
    /// Remote node descriptors (link NLRI only, raw TLV bytes).
    pub remote: Vec<u8>,
    /// Prefix descriptor (prefix NLRI only): (prefix, len).
    pub prefix: Option<(u128, u8)>,
}

impl BgpLsNlri {
    /// Encode the NLRI body (without the MP_REACH length prefix).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.nlri_type.to_be_bytes());
        out.push(self.protocol_id);
        out.extend_from_slice(&self.identifier.to_be_bytes());
        out.extend_from_slice(&(self.local.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.local);
        if self.nlri_type == 2 {
            out.extend_from_slice(&(self.remote.len() as u16).to_be_bytes());
            out.extend_from_slice(&self.remote);
        } else if self.nlri_type == 3 || self.nlri_type == 4 {
            if let Some((p, len)) = self.prefix {
                out.push(len);
                let nbytes = (len as usize).div_ceil(8);
                if self.nlri_type == 4 {
                    out.extend_from_slice(&p.to_be_bytes()[..nbytes]);
                } else {
                    out.extend_from_slice(&(p as u32).to_be_bytes()[..nbytes]);
                }
            }
        }
        out
    }

    /// Decode an NLRI body. Returns `None` on malformed input.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 2 + 8 + 2 {
            return None;
        }
        let nlri_type = bytes[0];
        if !(1..=4).contains(&nlri_type) {
            return None;
        }
        let protocol_id = bytes[1];
        let identifier = u64::from_be_bytes(bytes[2..10].try_into().ok()?);
        let local_len = u16::from_be_bytes([bytes[10], bytes[11]]) as usize;
        if bytes.len() < 12 + local_len {
            return None;
        }
        let local = bytes[12..12 + local_len].to_vec();
        let mut off = 12 + local_len;
        let mut remote = Vec::new();
        let mut prefix = None;
        if nlri_type == 2 {
            if bytes.len() < off + 2 {
                return None;
            }
            let rlen = u16::from_be_bytes([bytes[off], bytes[off + 1]]) as usize;
            off += 2;
            if bytes.len() < off + rlen {
                return None;
            }
            remote = bytes[off..off + rlen].to_vec();
        } else if nlri_type == 3 || nlri_type == 4 {
            if bytes.len() < off + 1 {
                return None;
            }
            let len = bytes[off];
            off += 1;
            let nbytes = (len as usize).div_ceil(8);
            if bytes.len() < off + nbytes {
                return None;
            }
            let p: u128 = if nlri_type == 4 {
                let mut v = [0u8; 16];
                v[..nbytes].copy_from_slice(&bytes[off..off + nbytes]);
                u128::from_be_bytes(v)
            } else {
                let mut v = [0u8; 4];
                v[..nbytes].copy_from_slice(&bytes[off..off + nbytes]);
                u32::from_be_bytes(v) as u128
            };
            prefix = Some((p, len));
        }
        Some(BgpLsNlri { nlri_type, protocol_id, identifier, local, remote, prefix })
    }
}

/// One IGP node/link/prefix fact handed to BGP-LS export as plain data
/// (the coordinator copies it from the real IGP state; this module
/// never reads the IGP state machines directly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgpTopologyFact {
    /// Node router-ID (u32 for OSPF/IS-IS pseudo-node encoding).
    pub node_id: u32,
    /// Protocol-ID (RFC 7752 §3.2.1).
    pub protocol_id: u8,
    /// Adjacent node ID for a link, `None` for a node/prefix fact.
    pub remote_node_id: Option<u32>,
    /// Prefix for a prefix fact, `None` otherwise.
    pub prefix: Option<(u128, u8, bool)>,
}

/// Standard community (RFC 1997): 32-bit `AS:number` value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Community(pub u32);

impl Community {
    /// The well-known `no-export` community (RFC 1997).
    pub const NO_EXPORT: Community = Community(0xffff_ff01);
    /// The well-known `no-advertise` community.
    pub const NO_ADVERTISE: Community = Community(0xffff_ff02);
    /// The well-known `no-export-subconfed` community.
    pub const NO_EXPORT_SUBCONFED: Community = Community(0xffff_ff03);
    /// Parse `AS:number` text, e.g. `65000:100`.
    pub fn parse(s: &str) -> Option<Self> {
        let (a, n) = s.split_once(':')?;
        let asn: u32 = a.parse().ok()?;
        let num: u32 = n.parse().ok()?;
        if asn > 0xffff || num > 0xffff {
            return None;
        }
        Some(Community((asn << 16) | num))
    }
    /// Render as `AS:number`.
    pub fn render(&self) -> String {
        format!("{}:{}", self.0 >> 16, self.0 & 0xffff)
    }
}

/// Extended community (RFC 4360): 8 bytes, type + subtype + value.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ExtendedCommunity(pub [u8; 8]);

impl ExtendedCommunity {
    /// Route-target extended community, 2-byte AS form
    /// (RFC 4360 §4: type 0x00, subtype 0x02).
    pub fn route_target(asn: u16, num: u32) -> Self {
        let mut b = [0u8; 8];
        b[0] = 0x00;
        b[1] = 0x02;
        b[2..4].copy_from_slice(&asn.to_be_bytes());
        b[4..8].copy_from_slice(&num.to_be_bytes());
        ExtendedCommunity(b)
    }
    /// Route-target, IPv4 administrator form (type 0x01, subtype 0x02).
    pub fn route_target_ipv4(ip: u32, num: u16) -> Self {
        let mut b = [0u8; 8];
        b[0] = 0x01;
        b[1] = 0x02;
        b[2..6].copy_from_slice(&ip.to_be_bytes());
        b[6..8].copy_from_slice(&num.to_be_bytes());
        ExtendedCommunity(b)
    }
    /// Route-target, 4-byte AS form (type 0x02, subtype 0x02).
    pub fn route_target_as4(asn: u32, num: u16) -> Self {
        let mut b = [0u8; 8];
        b[0] = 0x02;
        b[1] = 0x02;
        b[2..6].copy_from_slice(&asn.to_be_bytes());
        b[6..8].copy_from_slice(&num.to_be_bytes());
        ExtendedCommunity(b)
    }
    /// Auto route-target for a VNI: local-AS:VNI (RFC 8365 §5.1.2).
    /// With a 4-byte AS the VNI does not fit the 2-byte local
    /// administrator field, so `None` (manual RT required).
    pub fn auto_route_target(local_as: u32, vni: u32) -> Option<Self> {
        if local_as <= 0xffff {
            Some(ExtendedCommunity::route_target(local_as as u16, vni))
        } else {
            None
        }
    }
    /// Encapsulation extended community (RFC 9012 §4.1, obsoleting
    /// RFC 5512): transitive opaque type 0x03, subtype 0x0c, four
    /// reserved zero octets, 2-octet tunnel type (8 = VXLAN).
    pub fn encapsulation(tunnel_type: u16) -> Self {
        let mut b = [0u8; 8];
        b[0] = 0x03;
        b[1] = 0x0c;
        b[6..8].copy_from_slice(&tunnel_type.to_be_bytes());
        ExtendedCommunity(b)
    }
    /// VXLAN encapsulation community (tunnel type 8).
    pub fn encapsulation_vxlan() -> Self {
        ExtendedCommunity::encapsulation(8)
    }
    /// `true` when this is a route-target community (any admin form).
    pub fn is_route_target(&self) -> bool {
        self.0[1] == 0x02 && matches!(self.0[0], 0x00..=0x02)
    }
    /// Tunnel type when this is an encapsulation community.
    pub fn tunnel_type(&self) -> Option<u16> {
        if self.0[0] == 0x03 && self.0[1] == 0x0c {
            Some(u16::from_be_bytes([self.0[6], self.0[7]]))
        } else {
            None
        }
    }
    /// Route-target assigned-number suffix (the VNI for auto RTs).
    pub fn rt_suffix(&self) -> Option<u32> {
        match (self.0[0], self.0[1]) {
            (0x00, 0x02) => Some(u32::from_be_bytes([self.0[4], self.0[5], self.0[6], self.0[7]])),
            (0x01, 0x02) | (0x02, 0x02) => Some(u16::from_be_bytes([self.0[6], self.0[7]]) as u32),
            _ => None,
        }
    }
    /// Parse `AS:number` / `IPv4:number` route-target text.
    pub fn parse_route_target(text: &str) -> Option<Self> {
        let (a, b) = text.rsplit_once(':')?;
        let num: u32 = b.parse().ok()?;
        if let Some(ip) = crate::parse_ip(a) {
            if num > 0xffff { return None; }
            Some(ExtendedCommunity::route_target_ipv4(ip, num as u16))
        } else {
            let asn: u32 = a.parse().ok()?;
            if asn <= 0xffff {
                Some(ExtendedCommunity::route_target(asn as u16, num))
            } else if num <= 0xffff {
                Some(ExtendedCommunity::route_target_as4(asn, num as u16))
            } else { None }
        }
    }
    /// Render route-targets as `admin:number`, encapsulation as
    /// `encap:<tunnel-type>`, anything else as hex.
    pub fn render(&self) -> String {
        match (self.0[0], self.0[1]) {
            (0x00, 0x02) => format!("{}:{}", u16::from_be_bytes([self.0[2], self.0[3]]), self.rt_suffix().unwrap_or(0)),
            (0x01, 0x02) => format!("{}:{}", crate::format_ip(u32::from_be_bytes([self.0[2], self.0[3], self.0[4], self.0[5]])), self.rt_suffix().unwrap_or(0)),
            (0x02, 0x02) => format!("{}:{}", u32::from_be_bytes([self.0[2], self.0[3], self.0[4], self.0[5]]), self.rt_suffix().unwrap_or(0)),
            (0x03, 0x0c) => format!("encap:{}", self.tunnel_type().unwrap_or(0)),
            _ => self.0.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(""),
        }
    }
}

/// Large community (RFC 8092): (global administrator, local part 1,
/// local part 2), each 32 bits.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct LargeCommunity {
    /// Global administrator (usually the AS).
    pub global: u32,
    /// Local part 1.
    pub local1: u32,
    /// Local part 2.
    pub local2: u32,
}

impl LargeCommunity {
    /// Parse `global:local1:local2` text.
    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s.split(':');
        let g: u32 = it.next()?.parse().ok()?;
        let l1: u32 = it.next()?.parse().ok()?;
        let l2: u32 = it.next()?.parse().ok()?;
        if it.next().is_some() {
            return None;
        }
        Some(LargeCommunity { global: g, local1: l1, local2: l2 })
    }
    /// Encode the 12-byte large community (RFC 8092 §2).
    pub fn encode(&self) -> [u8; 12] {
        let mut b = [0u8; 12];
        b[0..4].copy_from_slice(&self.global.to_be_bytes());
        b[4..8].copy_from_slice(&self.local1.to_be_bytes());
        b[8..12].copy_from_slice(&self.local2.to_be_bytes());
        b
    }
    /// Decode 12 bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 12 {
            return None;
        }
        Some(LargeCommunity {
            global: u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            local1: u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            local2: u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        })
    }
    /// Render as `global:local1:local2`.
    pub fn render(&self) -> String {
        format!("{}:{}:{}", self.global, self.local1, self.local2)
    }
}

impl std::fmt::Display for Community {
    /// Render as `AS:number`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.0 >> 16, self.0 & 0xffff)
    }
}

impl std::fmt::Display for ExtendedCommunity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.render())
    }
}

impl std::fmt::Display for LargeCommunity {
    /// Render as `global:local1:local2`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.global, self.local1, self.local2)
    }
}


/// PMSI tunnel attribute (RFC 6514 §5), carried on EVPN RT-3 routes
/// (RFC 7432 §7.3). Tunnel type 6 = ingress replication; the tunnel
/// identifier is then the originating PE/VTEP address and the label
/// field carries the VNI for VXLAN (RFC 8365 §5.1.3).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PmsiTunnel {
    /// Flags octet (bit 0x01 = leaf information required).
    pub flags: u8,
    /// Tunnel type (6 = ingress replication).
    pub tunnel_type: u8,
    /// 24-bit label field (VNI for VXLAN).
    pub label: u32,
    /// Tunnel identifier bytes (VTEP address for ingress replication).
    pub tunnel_id: Vec<u8>,
}

impl PmsiTunnel {
    /// Ingress-replication PMSI for one VNI/VTEP (RFC 7432 §7.3).
    pub fn ingress_replication(vni: u32, vtep: u32) -> Self {
        PmsiTunnel { flags: 0, tunnel_type: 6, label: vni, tunnel_id: vtep.to_be_bytes().to_vec() }
    }
    /// Encode the attribute value.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.tunnel_id.len());
        out.push(self.flags);
        out.push(self.tunnel_type);
        out.extend_from_slice(&encode_vni_label(self.label));
        out.extend_from_slice(&self.tunnel_id);
        out
    }
    /// Decode an attribute value.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 5 {
            return None;
        }
        Some(PmsiTunnel {
            flags: bytes[0],
            tunnel_type: bytes[1],
            label: decode_vni_label(&bytes[2..5]),
            tunnel_id: bytes[5..].to_vec(),
        })
    }
    /// Tunnel identifier as an IPv4 VTEP, when it is 4 bytes.
    pub fn tunnel_ipv4(&self) -> Option<u32> {
        if self.tunnel_id.len() == 4 {
            Some(u32::from_be_bytes([self.tunnel_id[0], self.tunnel_id[1], self.tunnel_id[2], self.tunnel_id[3]]))
        } else {
            None
        }
    }
}

/// One MP-BGP path in the per-AF RIB: NLRI key + attributes that matter
/// for best-path selection and PIC.
#[derive(Clone, Debug)]
pub struct MpPath {
    /// NLRI key (encoded NLRI bytes, family-specific).
    pub nlri: Vec<u8>,
    /// Address family.
    pub af: AddressFamily,
    /// Route distinguisher (VPN families), `None` otherwise.
    pub rd: Option<RouteDistinguisher>,
    /// Next hop.
    pub next_hop: u128,
    /// `true` when the next hop is IPv6.
    pub next_hop_v6: bool,
    /// LOCAL_PREF (default 100).
    pub local_pref: u32,
    /// AS_PATH length (segment count approximation: number of ASes).
    pub as_path_len: usize,
    /// Full AS_PATH as received (for loop detection / show).
    pub as_path: Vec<u32>,
    /// PMSI tunnel attribute (RFC 6514 §5) when present: flags,
    /// tunnel type, 24-bit label/VNI field, tunnel identifier.
    pub pmsi: Option<PmsiTunnel>,
    /// MED (0 when absent).
    pub med: u32,
    /// Origin (0 IGP, 1 EGP, 2 incomplete).
    pub origin: u8,
    /// `true` when learned from an eBGP peer.
    pub external: bool,
    /// Peer router-ID (tie-break).
    pub peer_id: u32,
    /// Peer IP (final tie-break).
    pub peer_ip: u32,
    /// Standard communities.
    pub communities: Vec<Community>,
    /// Extended communities.
    pub ext_communities: Vec<ExtendedCommunity>,
    /// Large communities.
    pub large_communities: Vec<LargeCommunity>,
    /// Add-path path identifier (RFC 7911), `None` when add-path is off.
    pub path_id: Option<u32>,
    /// MPLS label stack (VPN / labelled families).
    pub labels: Vec<u32>,
    /// `true` while this path is retained as stale during graceful restart.
    pub stale: bool,
}

/// Graceful restart state for one peer (RFC 4726).
#[derive(Clone, Debug)]
pub struct GracefulRestart {
    /// Restart time advertised in the GR capability, seconds.
    pub restart_time_secs: u16,
    /// `true` when the peer advertised the forwarding-state bit.
    pub forwarding_state: bool,
    /// `true` while we are in restart (peer restarting, paths stale).
    pub in_restart: bool,
    /// Instant the restart timer fires; stale paths are then dropped.
    pub restart_deadline: Option<Instant>,
    /// Address families the peer preserved forwarding state for.
    pub preserved_afs: Vec<AddressFamily>,
}

impl Default for GracefulRestart {
    fn default() -> Self {
        GracefulRestart {
            restart_time_secs: 120,
            forwarding_state: false,
            in_restart: false,
            restart_deadline: None,
            preserved_afs: Vec::new(),
        }
    }
}

/// Route-reflector state (RFC 4456).
#[derive(Clone, Debug)]
pub struct RouteReflector {
    /// Cluster-ID (defaults to our router-ID when unset).
    pub cluster_id: Option<u32>,
    /// Client peer IPs.
    pub clients: Vec<u32>,
}

/// Confederation state (RFC 5065).
#[derive(Clone, Debug)]
pub struct Confederation {
    /// Confederation identifier (the AS the outside world sees).
    pub confed_id: u32,
    /// Member AS numbers in this confederation.
    pub members: Vec<u32>,
}

/// Per-peer MP-BGP session state (the BGP FSM itself lives in bgp.rs).
#[derive(Clone, Debug)]
pub struct MpPeer {
    /// Peer IP.
    pub ip: u32,
    /// Peer AS.
    pub remote_as: u32,
    /// Address families negotiated on this session.
    pub families: Vec<AddressFamily>,
    /// Route-reflector client (`true` = this peer is a client).
    pub rr_client: bool,
    /// Add-paths enabled per family (send/receive), RFC 7911.
    pub add_path: Vec<AddressFamily>,
    /// Graceful restart state for this peer.
    pub graceful_restart: GracefulRestart,
    /// `neighbor <ip> send-community` in an MP address family.
    pub send_community: bool,
    /// Paths received from this peer, keyed by (family, NLRI bytes).
    pub paths: HashMap<(AddressFamily, Vec<u8>), MpPath>,
}

impl MpPeer {
    /// A peer with no negotiated families yet.
    pub fn new(ip: u32, remote_as: u32) -> Self {
        MpPeer {
            ip,
            remote_as,
            families: Vec::new(),
            rr_client: false,
            add_path: Vec::new(),
            graceful_restart: GracefulRestart::default(),
            send_community: false,
            paths: HashMap::new(),
        }
    }
}

/// MP-BGP state: per-family RIBs, route reflector, confederation,
/// add-path, graceful restart, PIC and best-external tracking.
#[derive(Debug)]
pub struct MpBgpState {
    /// Local AS.
    pub local_as: u32,
    /// Local router-ID.
    pub router_id: Option<u32>,
    /// Peers by IP.
    pub peers: HashMap<u32, MpPeer>,
    /// Best path per (family, NLRI), from real received UPDATEs.
    pub best: HashMap<(AddressFamily, Vec<u8>), MpPath>,
    /// PIC backup path per (family, NLRI): the best path that is not
    /// the best path (RFC 7911 PIC edge).
    pub backup: HashMap<(AddressFamily, Vec<u8>), MpPath>,
    /// Best external path per (family, NLRI) (RFC 7911 §4.3.1).
    pub best_external: HashMap<(AddressFamily, Vec<u8>), MpPath>,
    /// Route reflector configuration.
    pub reflector: Option<RouteReflector>,
    /// Confederation configuration.
    pub confederation: Option<Confederation>,
    /// VRFs with their RD and import/export route-targets, by VRF name.
    pub vrfs: HashMap<String, (RouteDistinguisher, Vec<ExtendedCommunity>, Vec<ExtendedCommunity>)>,
    /// Pending RIB updates for the coordinator to install.
    pub pending_v4: Vec<RouteUpdate>,
    /// Pending IPv6 RIB updates for the coordinator to install.
    pub pending_v6: Vec<Route6Update>,
    /// BGP-LS topology export: last facts handed in by the coordinator.
    pub bgp_ls_facts: Vec<IgpTopologyFact>,
    /// FlowSpec rules received (applied by the coordinator's ACL hook).
    pub flowspec_rules: Vec<FlowSpecRule>,
}

impl Default for MpBgpState {
    fn default() -> Self {
        MpBgpState::new(0)
    }
}

impl MpBgpState {
    /// New MP-BGP state for `local_as` (0 = unconfigured).
    pub fn new(local_as: u32) -> Self {
        MpBgpState {
            local_as,
            router_id: None,
            peers: HashMap::new(),
            best: HashMap::new(),
            backup: HashMap::new(),
            best_external: HashMap::new(),
            reflector: None,
            confederation: None,
            vrfs: HashMap::new(),
            pending_v4: Vec::new(),
            pending_v6: Vec::new(),
            bgp_ls_facts: Vec::new(),
            flowspec_rules: Vec::new(),
        }
    }

    /// Flavours this module is built for (both — the engine is shared).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Add (or replace) a peer. Returns `Err` when the family is the
    /// MVPN SAFI, which is NOT IMPLEMENTED (see module docs).
    pub fn add_peer(&mut self, ip: u32, remote_as: u32, families: Vec<AddressFamily>) -> Result<(), String> {
        if families.iter().any(|f| f.is_mvpn()) {
            return Err("MVPN SAFI (AFI 1/5) is not implemented: needs PIM + MVPN".to_string());
        }
        let mut peer = MpPeer::new(ip, remote_as);
        peer.families = families;
        self.peers.insert(ip, peer);
        Ok(())
    }

    /// Mark a peer as a route-reflector client (RFC 4456).
    pub fn set_rr_client(&mut self, peer_ip: u32, cluster_id: Option<u32>) -> Result<(), String> {
        let peer = self.peers.get_mut(&peer_ip).ok_or_else(|| "no such MP-BGP peer".to_string())?;
        peer.rr_client = true;
        let refl = self.reflector.get_or_insert(RouteReflector { cluster_id, clients: Vec::new() });
        if let Some(cid) = cluster_id {
            refl.cluster_id = Some(cid);
        }
        if !refl.clients.contains(&peer_ip) {
            refl.clients.push(peer_ip);
        }
        Ok(())
    }

    /// Configure a confederation (RFC 5065). Member ASes must not
    /// include the local AS itself.
    pub fn set_confederation(&mut self, confed_id: u32, members: Vec<u32>) -> Result<(), String> {
        if members.contains(&self.local_as) {
            return Err("confederation members must not include the local AS".to_string());
        }
        self.confederation = Some(Confederation { confed_id, members });
        Ok(())
    }

    /// Enable add-path (RFC 7911) for one family on one peer.
    pub fn enable_add_path(&mut self, peer_ip: u32, af: AddressFamily) -> Result<(), String> {
        let peer = self.peers.get_mut(&peer_ip).ok_or_else(|| "no such MP-BGP peer".to_string())?;
        if !peer.add_path.contains(&af) {
            peer.add_path.push(af);
        }
        Ok(())
    }

    /// Define a VRF with its RD and import/export route-targets.
    pub fn add_vrf(&mut self, name: &str, rd: RouteDistinguisher, import_rt: Vec<ExtendedCommunity>, export_rt: Vec<ExtendedCommunity>) {
        self.vrfs.insert(name.to_string(), (rd, import_rt, export_rt));
    }

    /// Receive one MP_REACH_NLRI path from a peer (decoded by the
    /// coordinator from a real BGP UPDATE). The path is stored, the
    /// best path is recomputed (with PIC backup + best-external), and
    /// RIB updates are queued. Returns `Err` on an unknown peer or an
    /// unnegotiated family.
    pub fn receive_path(&mut self, peer_ip: u32, path: MpPath) -> Result<(), String> {
        let peer = self.peers.get_mut(&peer_ip).ok_or_else(|| "no such MP-BGP peer".to_string())?;
        if !peer.families.contains(&path.af) {
            return Err("address family not negotiated with this peer".to_string());
        }
        if path.af.is_mvpn() {
            return Err("MVPN SAFI (AFI 1/5) is not implemented: needs PIM + MVPN".to_string());
        }
        let key = (path.af, path.nlri.clone());
        peer.paths.insert(key.clone(), path);
        self.recompute_best(key);
        Ok(())
    }

    /// Withdraw one NLRI from a peer (MP_UNREACH_NLRI).
    pub fn withdraw_path(&mut self, peer_ip: u32, af: AddressFamily, nlri: &[u8]) -> Result<(), String> {
        let peer = self.peers.get_mut(&peer_ip).ok_or_else(|| "no such MP-BGP peer".to_string())?;
        let key = (af, nlri.to_vec());
        peer.paths.remove(&key);
        self.recompute_best(key);
        Ok(())
    }

    /// Recompute best / backup / best-external for one NLRI key from
    /// every peer's stored paths (RFC 4271 §9.1.2.2 ordering, with
    /// PIC backup = best path that is not the best path, RFC 7911).
    fn recompute_best(&mut self, key: (AddressFamily, Vec<u8>)) {
        let mut candidates: Vec<MpPath> = Vec::new();
        for peer in self.peers.values() {
            if let Some(p) = peer.paths.get(&key) {
                if !p.stale {
                    candidates.push(p.clone());
                }
            }
        }
        if candidates.is_empty() {
            self.best.remove(&key);
            self.backup.remove(&key);
            self.best_external.remove(&key);
            return;
        }
        candidates.sort_by(compare_paths);
        let best = candidates[0].clone();
        self.best.insert(key.clone(), best.clone());
        // PIC backup: the best remaining path that uses a different
        // next hop than the best path.
        let backup = candidates[1..]
            .iter()
            .find(|p| p.next_hop != best.next_hop)
            .cloned();
        match backup {
            Some(b) => {
                self.backup.insert(key.clone(), b);
            }
            None => {
                self.backup.remove(&key);
            }
        }
        // Best-external: best path learned from an eBGP peer.
        let ext = candidates.iter().find(|p| p.external).cloned();
        match ext {
            Some(e) => {
                self.best_external.insert(key.clone(), e);
            }
            None => {
                self.best_external.remove(&key);
            }
        }
        // Queue a RIB update for VPNv4/vpnv6 best paths (the
        // coordinator installs them into the VRF RIB).
        if key.0 == AddressFamily::vpnv4() || key.0 == AddressFamily::vpnv6() {
            if let Some(vpn) = VpnNlri::decode(&best.nlri, key.0 == AddressFamily::vpnv6()) {
                let vrf = self
                    .vrfs
                    .iter()
                    .find(|(_, (rd, _, _))| rd == &vpn.rd)
                    .map(|(name, _)| name.clone())
                    .unwrap_or_else(|| "default".to_string());
                if vpn.is_v6 {
                    self.pending_v6.push(Route6Update {
                        prefix: vpn.prefix,
                        len: vpn.len,
                        vrf,
                        next_hop: Some(best.next_hop),
                        out_if: None,
                        admin_distance: 200,
                        metric: best.med,
                        protocol: "B",
                        tag: None,
                    });
                } else {
                    self.pending_v4.push(RouteUpdate {
                        prefix: vpn.prefix as u32,
                        len: vpn.len,
                        vrf,
                        next_hop: Some(best.next_hop as u32),
                        out_if: None,
                        admin_distance: 200,
                        metric: best.med,
                        protocol: "B",
                        tag: None,
                    });
                }
            }
        }
    }

    /// Best-path comparison (RFC 4271 §9.1.2.2): higher LOCAL_PREF,
    /// shorter AS_PATH, lower ORIGIN, lower MED, eBGP over iBGP,
    /// lower peer router-ID, lower peer IP.
    pub fn best_path(&self, af: AddressFamily, nlri: &[u8]) -> Option<&MpPath> {
        self.best.get(&(af, nlri.to_vec()))
    }

    /// PIC backup path for an NLRI, if one was precomputed.
    pub fn backup_path(&self, af: AddressFamily, nlri: &[u8]) -> Option<&MpPath> {
        self.backup.get(&(af, nlri.to_vec()))
    }

    /// Best-external path for an NLRI, if any.
    pub fn best_external_path(&self, af: AddressFamily, nlri: &[u8]) -> Option<&MpPath> {
        self.best_external.get(&(af, nlri.to_vec()))
    }

    /// Mark all paths from a peer stale at the start of graceful
    /// restart (RFC 4726 §4.1) and arm the restart timer.
    pub fn peer_restarting(&mut self, peer_ip: u32, now: Instant) -> Result<(), String> {
        let keys: Vec<(AddressFamily, Vec<u8>)> = {
            let peer = self.peers.get_mut(&peer_ip).ok_or_else(|| "no such MP-BGP peer".to_string())?;
            peer.graceful_restart.in_restart = true;
            let secs = peer.graceful_restart.restart_time_secs as u64;
            peer.graceful_restart.restart_deadline = Some(now + Duration::from_secs(secs));
            for p in peer.paths.values_mut() {
                p.stale = true;
            }
            peer.paths.keys().cloned().collect()
        };
        for k in keys {
            self.recompute_best(k);
        }
        Ok(())
    }

    /// End graceful restart for a peer: stale paths are dropped unless
    /// the peer re-advertised them (RFC 4726 §4.2).
    pub fn peer_restart_done(&mut self, peer_ip: u32) -> Result<(), String> {
        let peer = self.peers.get_mut(&peer_ip).ok_or_else(|| "no such MP-BGP peer".to_string())?;
        peer.graceful_restart.in_restart = false;
        peer.graceful_restart.restart_deadline = None;
        let stale_keys: Vec<(AddressFamily, Vec<u8>)> = peer
            .paths
            .iter()
            .filter(|(_, p)| p.stale)
            .map(|(k, _)| k.clone())
            .collect();
        for k in &stale_keys {
            peer.paths.remove(k);
        }
        for k in stale_keys {
            self.recompute_best(k);
        }
        Ok(())
    }

    /// Advance timers: drop stale paths whose restart deadline passed
    /// (RFC 4726). No frames are produced by this module.
    pub fn tick(&mut self, now: Instant) {
        let mut expired: Vec<u32> = Vec::new();
        for (ip, peer) in self.peers.iter() {
            if peer.graceful_restart.in_restart {
                if let Some(d) = peer.graceful_restart.restart_deadline {
                    if now >= d {
                        expired.push(*ip);
                    }
                }
            }
        }
        for ip in expired {
            let _ = self.peer_restart_done(ip);
        }
    }

    /// Hand IGP topology facts to BGP-LS export (plain data copied from
    /// the real IGP state by the coordinator; see `IgpTopologyFact`).
    pub fn set_bgp_ls_facts(&mut self, facts: Vec<IgpTopologyFact>) {
        self.bgp_ls_facts = facts;
    }

    /// Encode the current BGP-LS topology as NLRI bodies (RFC 7752).
    pub fn bgp_ls_nlri(&self) -> Vec<BgpLsNlri> {
        let mut out = Vec::new();
        for f in &self.bgp_ls_facts {
            let mut local = Vec::new();
            local.extend_from_slice(&f.node_id.to_be_bytes());
            if let Some(remote) = f.remote_node_id {
                let mut rem = Vec::new();
                rem.extend_from_slice(&remote.to_be_bytes());
                out.push(BgpLsNlri { nlri_type: 2, protocol_id: f.protocol_id, identifier: 0, local, remote: rem, prefix: None });
            } else if let Some((p, len, is_v6)) = f.prefix {
                out.push(BgpLsNlri {
                    nlri_type: if is_v6 { 4 } else { 3 },
                    protocol_id: f.protocol_id,
                    identifier: 0,
                    local,
                    remote: Vec::new(),
                    prefix: Some((p, len)),
                });
            } else {
                out.push(BgpLsNlri { nlri_type: 1, protocol_id: f.protocol_id, identifier: 0, local, remote: Vec::new(), prefix: None });
            }
        }
        out
    }

    /// Add a FlowSpec rule received from a peer (RFC 5575). The rule is
    /// stored; the coordinator applies it via its ACL hook.
    pub fn add_flowspec_rule(&mut self, rule: FlowSpecRule) {
        self.flowspec_rules.push(rule);
    }

    /// Drain pending IPv4 RIB updates.
    pub fn route_updates(&mut self) -> Vec<RouteUpdate> {
        std::mem::take(&mut self.pending_v4)
    }

    /// Drain pending IPv6 RIB updates.
    pub fn route6_updates(&mut self) -> Vec<Route6Update> {
        std::mem::take(&mut self.pending_v6)
    }

    /// Render the MP-BGP configuration lines (round-trip via the CLI).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.local_as == 0 {
            return lines;
        }
        lines.push(format!("router bgp {}", self.local_as));
        if let Some(confed) = &self.confederation {
            lines.push(format!(" bgp confederation identifier {}", confed.confed_id));
            let members: Vec<String> = confed.members.iter().map(|m| m.to_string()).collect();
            lines.push(format!(" bgp confederation peers {}", members.join(" ")));
        }
        for (name, (rd, import_rt, export_rt)) in &self.vrfs {
            lines.push(format!(" vrf {}", name));
            lines.push(format!("  rd {}:{}",
                match rd.rd_type { 0 => (rd.admin & 0xffff).to_string(), _ => rd.admin.to_string() },
                rd.assigned));
            for rt in import_rt {
                lines.push(format!("  route-target import {}", rt));
            }
            for rt in export_rt {
                lines.push(format!("  route-target export {}", rt));
            }
        }
        for peer in self.peers.values() {
            lines.push(format!(" neighbor {} remote-as {}", crate::format_ip(peer.ip), peer.remote_as));
            for af in &peer.families {
                lines.push(format!("  address-family {} {}", af.afi, af.safi));
            }
            if peer.rr_client {
                lines.push(format!("  neighbor {} route-reflector-client", crate::format_ip(peer.ip)));
            }
        }
        lines.push(" exit".to_string());
        lines
    }

    /// Render `show` output from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!("MP-BGP local AS {}", self.local_as));
        for peer in self.peers.values() {
            let fams: Vec<String> = peer.families.iter().map(|f| format!("{}/{}", f.afi, f.safi)).collect();
            lines.push(format!(
                " peer {} remote-as {} families [{}] paths {} rr-client {}",
                crate::format_ip(peer.ip),
                peer.remote_as,
                fams.join(","),
                peer.paths.len(),
                peer.rr_client
            ));
        }
        lines.push(format!(" best paths {}  backup paths {}  best-external {}", self.best.len(), self.backup.len(), self.best_external.len()));
        lines.push(format!(" flowspec rules {}", self.flowspec_rules.len()));
        lines.push(format!(" bgp-ls facts {}", self.bgp_ls_facts.len()));
        lines
    }
}

/// Compare two paths for best-path selection: `Ordering::Less` means
/// `a` is the better path (RFC 4271 §9.1.2.2).
pub fn compare_paths(a: &MpPath, b: &MpPath) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    if a.local_pref != b.local_pref {
        return b.local_pref.cmp(&a.local_pref);
    }
    if a.as_path_len != b.as_path_len {
        return a.as_path_len.cmp(&b.as_path_len);
    }
    if a.origin != b.origin {
        return a.origin.cmp(&b.origin);
    }
    if a.med != b.med {
        return a.med.cmp(&b.med);
    }
    if a.external != b.external {
        return if a.external { Less } else { Greater };
    }
    if a.peer_id != b.peer_id {
        return a.peer_id.cmp(&b.peer_id);
    }
    a.peer_ip.cmp(&b.peer_ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_path(nlri: Vec<u8>, af: AddressFamily, next_hop: u128, local_pref: u32, as_len: usize, external: bool, peer_id: u32) -> MpPath {
        MpPath {
            nlri,
            af,
            rd: None,
            next_hop,
            next_hop_v6: false,
            local_pref,
            as_path_len: as_len,
            as_path: Vec::new(),
            pmsi: None,
            med: 0,
            origin: 0,
            external,
            peer_id,
            peer_ip: peer_id,
            communities: Vec::new(),
            ext_communities: Vec::new(),
            large_communities: Vec::new(),
            path_id: None,
            labels: Vec::new(),
            stale: false,
        }
    }

    #[test]
    fn rd_encode_decode_round_trip() {
        for rd in [RouteDistinguisher::as2(65000, 100), RouteDistinguisher::ipv4(0x0a000001, 7), RouteDistinguisher::as4(131072, 9)] {
            let b = rd.encode();
            assert_eq!(RouteDistinguisher::decode(&b), Some(rd));
        }
        assert_eq!(RouteDistinguisher::decode(&[0, 9, 0, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn vpnv4_nlri_round_trip() {
        let nlri = VpnNlri { rd: RouteDistinguisher::as2(65000, 1), prefix: 0x0a010000, len: 24, labels: vec![100], is_v6: false };
        let b = nlri.encode();
        let d = VpnNlri::decode(&b, false).unwrap();
        assert_eq!(d, nlri);
    }

    #[test]
    fn vpnv4_nlri_two_labels_round_trip() {
        let nlri = VpnNlri { rd: RouteDistinguisher::as2(65000, 1), prefix: 0x0a010000, len: 24, labels: vec![100, 200], is_v6: false };
        let b = nlri.encode();
        let d = VpnNlri::decode(&b, false).unwrap();
        assert_eq!(d.labels, vec![100, 200]);
        assert_eq!(d.prefix, 0x0a010000);
    }

    #[test]
    fn vpnv6_nlri_round_trip() {
        let nlri = VpnNlri {
            rd: RouteDistinguisher::as2(65000, 1),
            prefix: 0x20010db8000000000000000000000000,
            len: 48,
            labels: vec![100],
            is_v6: true,
        };
        let b = nlri.encode();
        let d = VpnNlri::decode(&b, true).unwrap();
        assert_eq!(d, nlri);
    }

    #[test]
    fn evpn_rt2_round_trip() {
        let nlri = EvpnNlri::MacIp {
            rd: RouteDistinguisher::as2(65000, 1),
            esi: [0; 10],
            etag: 0,
            mac_len: 48,
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            ip_len: 32,
            ip: Some(0x0a010001),
            label1: 100,
            label2: None,
        };
        let b = nlri.encode();
        assert_eq!(EvpnNlri::decode(&b), Some(nlri));
    }

    #[test]
    fn evpn_rt5_round_trip() {
        let nlri = EvpnNlri::IpPrefix {
            rd: RouteDistinguisher::as2(65000, 1),
            esi: [0; 10],
            etag: 0,
            ip_len: 24,
            ip: 0x0a020000,
            gw_len: 32,
            gw: Some(0x0a020001),
            label: 200,
        };
        let b = nlri.encode();
        assert_eq!(EvpnNlri::decode(&b), Some(nlri));
    }

    #[test]
    fn evpn_unknown_type_rejected() {
        // Route type 1 (Ethernet auto-discovery) is not implemented.
        assert_eq!(EvpnNlri::decode(&[1, 0]), None);
    }

    #[test]
    fn flowspec_nlri_round_trip() {
        let rule = FlowSpecRule {
            components: vec![
                (1, vec![24, 10, 1, 0]),
                (3, vec![0x06]),
                (5, vec![0x00, 0x50]),
            ],
            rate_limit: Some(0),
            redirect_rt: None,
            traffic_action: None,
            mark_dscp: None,
        };
        let b = rule.encode_nlri();
        let d = FlowSpecRule::decode_nlri(&b).unwrap();
        assert_eq!(d.components, rule.components);
    }

    #[test]
    fn bgp_ls_nlri_round_trip() {
        for nlri in [
            BgpLsNlri { nlri_type: 1, protocol_id: 3, identifier: 0, local: vec![0, 0, 0, 1], remote: vec![], prefix: None },
            BgpLsNlri { nlri_type: 2, protocol_id: 3, identifier: 0, local: vec![0, 0, 0, 1], remote: vec![0, 0, 0, 2], prefix: None },
            BgpLsNlri { nlri_type: 3, protocol_id: 3, identifier: 0, local: vec![0, 0, 0, 1], remote: vec![], prefix: Some((0x0a010000, 24)) },
        ] {
            let b = nlri.encode();
            assert_eq!(BgpLsNlri::decode(&b), Some(nlri));
        }
    }

    #[test]
    fn communities_parse_and_render() {
        let c = Community::parse("65000:100").unwrap();
        assert_eq!(c.to_string(), "65000:100");
        assert_eq!(Community::parse("70000:1"), None);
        let lc = LargeCommunity::parse("65000:1:2").unwrap();
        assert_eq!(lc.to_string(), "65000:1:2");
        assert_eq!(LargeCommunity::decode(&lc.encode()), Some(lc));
        let rt = ExtendedCommunity::route_target(65000, 100);
        assert!(rt.is_route_target());
    }

    #[test]
    fn mvpn_rejected() {
        let mut s = MpBgpState::new(65000);
        let err = s.add_peer(0x0a000001, 65001, vec![AddressFamily::new(1, 5)]).unwrap_err();
        assert!(err.contains("MVPN"));
    }

    #[test]
    fn best_path_prefers_local_pref_then_as_path() {
        let af = AddressFamily::vpnv4();
        let nlri = vec![0xaa];
        let mut s = MpBgpState::new(65000);
        s.add_peer(0x0a000001, 65001, vec![af]).unwrap();
        s.add_peer(0x0a000002, 65002, vec![af]).unwrap();
        let p1 = test_path(nlri.clone(), af, 0x0a000001, 100, 3, true, 0x0a000001);
        let p2 = test_path(nlri.clone(), af, 0x0a000002, 200, 5, true, 0x0a000002);
        s.receive_path(0x0a000001, p1).unwrap();
        s.receive_path(0x0a000002, p2).unwrap();
        // Higher LOCAL_PREF wins despite the longer AS_PATH.
        assert_eq!(s.best_path(af, &nlri).unwrap().next_hop, 0x0a000002);
        // PIC backup is the other path (different next hop).
        assert_eq!(s.backup_path(af, &nlri).unwrap().next_hop, 0x0a000001);
        // Best-external is the best eBGP path.
        assert_eq!(s.best_external_path(af, &nlri).unwrap().next_hop, 0x0a000002);
    }

    #[test]
    fn graceful_restart_stale_then_drop() {
        let af = AddressFamily::vpnv4();
        let nlri = vec![0xbb];
        let mut s = MpBgpState::new(65000);
        s.add_peer(0x0a000001, 65001, vec![af]).unwrap();
        s.receive_path(0x0a000001, test_path(nlri.clone(), af, 0x0a000001, 100, 1, true, 0x0a000001)).unwrap();
        assert!(s.best_path(af, &nlri).is_some());
        let now = Instant::now();
        s.peer_restarting(0x0a000001, now).unwrap();
        // Stale paths are excluded from best-path selection.
        assert!(s.best_path(af, &nlri).is_none());
        s.peer_restart_done(0x0a000001).unwrap();
        assert!(s.best_path(af, &nlri).is_none());
    }

    #[test]
    fn two_instance_vpnv4_nlri_exchange() {
        // Two MP-BGP states exchange a real encoded vpnv4 NLRI: A
        // encodes, B decodes and installs it as a best path.
        let af = AddressFamily::vpnv4();
        let rd = RouteDistinguisher::as2(65000, 1);
        let nlri = VpnNlri { rd, prefix: 0x0a030000, len: 24, labels: vec![300], is_v6: false };
        let wire = nlri.encode();
        let mut b_state = MpBgpState::new(65001);
        b_state.add_vrf("RED", rd, vec![ExtendedCommunity::route_target(65000, 1)], vec![ExtendedCommunity::route_target(65000, 1)]);
        b_state.add_peer(0x0a000001, 65000, vec![af]).unwrap();
        let decoded = VpnNlri::decode(&wire, false).unwrap();
        let path = MpPath {
            nlri: wire.clone(),
            af,
            rd: Some(rd),
            next_hop: 0x0a000001,
            next_hop_v6: false,
            local_pref: 100,
            as_path_len: 1,
            as_path: vec![65000],
            pmsi: None,
            med: 0,
            origin: 0,
            external: true,
            peer_id: 0x0a000001,
            peer_ip: 0x0a000001,
            communities: vec![],
            ext_communities: vec![ExtendedCommunity::route_target(65000, 1)],
            large_communities: vec![],
            path_id: None,
            labels: decoded.labels.clone(),
            stale: false,
        };
        b_state.receive_path(0x0a000001, path).unwrap();
        assert!(b_state.best_path(af, &wire).is_some());
        let updates = b_state.route_updates();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].prefix, 0x0a030000);
        assert_eq!(updates[0].vrf, "RED");
        assert_eq!(updates[0].next_hop, Some(0x0a000001));
    }

    #[test]
    fn bgp_ls_export_from_plain_facts() {
        let mut s = MpBgpState::new(65000);
        s.set_bgp_ls_facts(vec![
            IgpTopologyFact { node_id: 0x0a000001, protocol_id: 3, remote_node_id: None, prefix: None },
            IgpTopologyFact { node_id: 0x0a000001, protocol_id: 3, remote_node_id: Some(0x0a000002), prefix: None },
            IgpTopologyFact { node_id: 0x0a000001, protocol_id: 3, remote_node_id: None, prefix: Some((0x0a010000, 24, false)) },
        ]);
        let nlris = s.bgp_ls_nlri();
        assert_eq!(nlris.len(), 3);
        assert_eq!(nlris[0].nlri_type, 1);
        assert_eq!(nlris[1].nlri_type, 2);
        assert_eq!(nlris[2].nlri_type, 3);
        for n in &nlris {
            assert_eq!(BgpLsNlri::decode(&n.encode()), Some(n.clone()));
        }
    }

    #[test]
    fn save_and_show_render_real_state() {
        let mut s = MpBgpState::new(65000);
        s.add_peer(0x0a000001, 65001, vec![AddressFamily::vpnv4()]).unwrap();
        s.set_rr_client(0x0a000001, Some(0x0a000001)).unwrap();
        let lines = s.save_lines();
        assert!(lines.iter().any(|l| l.contains("router bgp 65000")));
        assert!(lines.iter().any(|l| l.contains("route-reflector-client")));
        let show = s.show_lines();
        assert!(show.iter().any(|l| l.contains("rr-client true")));
    }
}
