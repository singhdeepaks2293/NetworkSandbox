//! High availability: VRRP / HSRP / GLBP, anycast gateways, and
//! ISSU / SSO / NSF state.
//!
//! This module is pure state plus real wire-format helpers. It uses only
//! `std` and does not import `crate::model::Switch`, so the integrator can
//! wire it into `model.rs` / `cli.rs` / `dataplane.rs` without a cycle.
//!
//! VRRP behaviour follows Cisco VRRPv3 semantics per RFC 5798 (§7 C5):
//! advertisement interval 1 s, Master_Down = 3 × Advert + Skew,
//! preempt ON by default, virtual MAC 00:00:5E:00:01:XX (IPv4) /
//! 00:00:5E:00:02:XX (IPv6). Do NOT adopt RFC 9568 changes unless/until
//! Cisco documents them. The `vrrp_advert` encoder below builds the
//! VRRPv2 advertisement format (RFC 3768 §5); the timer/election
//! semantics modelled here are the RFC 5798 ones above.
//!
//! HSRP (§7 C10): UDP 1985 for BOTH v1 and v2, multicast 224.0.0.2
//! (v1) / 224.0.0.102 (v2). The value 2029 seen in one secondary
//! source is erroneous and is not used anywhere in this module.
//!
//! Honesty notes:
//! * `vrrp_advert` builds a REAL VRRPv2 advertisement (RFC 3768) as the
//!   IP payload (IPv4 protocol 112). The caller is responsible for the
//!   IPv4 header (protocol 112, destination 224.0.0.18, TTL 255) and the
//!   Ethernet header (destination 01:00:5E:00:00:12, source = the virtual
//!   MAC 00:00:5E:00:01:VRID); the VRRP payload itself carries no MAC
//!   field, so `src_mac` is accepted for callers building the L2 frame
//!   and is not embedded in the returned bytes.
//! * ISSU / SSO / NSF are SOFTWARE-MODELLED state only. There is no
//!   hitless upgrade, no redundant supervisor and no non-stop forwarding
//!   on a lab binary; these fields record the operator's intent /
//!   configured state and nothing more.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::BTreeMap;
use std::time::Duration;

/// VRRP (§7 C5, RFC 5798 semantics as documented by Cisco):
/// advertisement interval 1 s, preempt ON by default, default
/// priority 100 (255 = address owner). Master_Down =
/// 3 × Advert + Skew, Skew = (256 − priority) × Advert / 256.
pub const VRRP_ADVERT_INTERVAL_SECS: u8 = 1;
pub const VRRP_DEFAULT_PRIORITY: u8 = 100;
pub const VRRP_OWNER_PRIORITY: u8 = 255;

/// HSRP (§7 C10): UDP port 1985 for v1 AND v2. The value 2029 is
/// erroneous — grep this module and you will not find it.
pub const HSRP_UDP_PORT: u16 = 1985;
/// HSRP v1 multicast destination.
pub const HSRP_V1_MULTICAST: u32 = 0xe000_0002; // 224.0.0.2
/// HSRP v2 multicast destination.
pub const HSRP_V2_MULTICAST: u32 = 0xe000_0066; // 224.0.0.102
pub const HSRP_HELLO_SECS: u16 = 3;
pub const HSRP_HOLD_SECS: u16 = 10;
pub const HSRP_DEFAULT_PRIORITY: u8 = 100;

/// GLBP: multicast 224.0.0.102, UDP 3222; hello 3 s / hold 10 s,
/// priority 100 (report §2 L3-31).
pub const GLBP_UDP_PORT: u16 = 3222;
pub const GLBP_MULTICAST: u32 = 0xe000_0066; // 224.0.0.102
pub const GLBP_HELLO_SECS: u16 = 3;
pub const GLBP_HOLD_SECS: u16 = 10;

/// VRRP virtual MAC for a VRID (IPv4): 00:00:5E:00:01:VRID (RFC 5798 §7.3).
pub fn vrrp_virtual_mac(vrid: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x00, 0x01, vrid]
}

/// VRRP virtual MAC for a VRID (IPv6): 00:00:5E:00:02:VRID (RFC 5798 §7.3).
pub fn vrrp_virtual_mac_v6(vrid: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5e, 0x00, 0x02, vrid]
}

/// Master_Down interval (RFC 5798 §6.4.3): 3 × Advert + Skew, where
/// Skew = (256 − priority) × Advert / 256. At the defaults (advert
/// 1 s, priority 100) this is ≈ 3.61 s. Computed in milliseconds so
/// the fractional skew is not lost to centisecond rounding.
pub fn vrrp_master_down_interval(advert_secs: u8, priority: u8) -> Duration {
    let advert_ms: u64 = advert_secs as u64 * 1000;
    let skew_ms = (256u64 - priority as u64) * advert_ms / 256;
    Duration::from_millis(3 * advert_ms + skew_ms)
}

/// VRRP group (RFC 5798 semantics, §7 C5).
#[derive(Clone, Debug, Default)]
pub struct VrrpGroup {
    pub id: u32,
    pub vlan: u16,
    pub virtual_ip: u32,
    pub priority: u8,
    /// `master`, `backup` or `init`.
    pub state: String,
    /// Preempt is ON by default (RFC 5798 / Cisco). Note: the derived
    /// `Default` leaves this `false` (zero value); use
    /// [`VrrpGroup::new`] for a group carrying the Cisco defaults.
    pub preempt: bool,
    /// Advertisement interval in seconds (RFC 5798 default 1).
    pub adv_interval: u8,
}

impl VrrpGroup {
    /// A VRRP group carrying the Cisco defaults: priority 100,
    /// preempt ON, advertisement interval 1 s.
    pub fn new(id: u32, vlan: u16, virtual_ip: u32) -> Self {
        VrrpGroup {
            id,
            vlan,
            virtual_ip,
            priority: VRRP_DEFAULT_PRIORITY,
            state: "backup".to_string(),
            preempt: true,
            adv_interval: VRRP_ADVERT_INTERVAL_SECS,
        }
    }
}

/// HSRP group (Cisco Hot Standby Router Protocol).
#[derive(Clone, Debug, Default)]
pub struct HsrpGroup {
    pub id: u32,
    pub vlan: u16,
    pub virtual_ip: u32,
    pub priority: u8,
    /// `active`, `standby` or `init`.
    pub state: String,
}

/// GLBP group (Cisco Gateway Load Balancing Protocol).
#[derive(Clone, Debug, Default)]
pub struct GlbpGroup {
    pub id: u32,
    pub vlan: u16,
    pub virtual_ip: u32,
    pub priority: u8,
    /// `active`, `standby` or `init`.
    pub state: String,
}

/// In-service software upgrade state — modelled only (see module docs).
#[derive(Clone, Debug, Default)]
pub struct IssuState {
    pub enabled: bool,
    /// e.g. `idle`, `loading`, `switchover`, `commit`.
    pub stage: String,
}

#[derive(Clone, Debug, Default)]
pub struct HaState {
    pub vrrp_groups: BTreeMap<u32, VrrpGroup>,
    pub hsrp_groups: BTreeMap<u32, HsrpGroup>,
    pub glbp_groups: BTreeMap<u32, GlbpGroup>,
    /// VLAN -> anycast gateway IPv4 address.
    pub anycast_gateways: BTreeMap<u16, u32>,
    pub issu: IssuState,
    pub sso: bool,
    pub nsf: bool,
}

/// Parse a dotted-quad IPv4 address into a host-order `u32`.
/// Returns `None` for malformed input (wrong octet count, non-numeric
/// octets, octet values above 255, or empty parts).
pub fn parse_ipv4(s: &str) -> Option<u32> {
    let s = s.trim();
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

/// Format a host-order `u32` IPv4 address as a dotted quad.
pub fn fmt_ipv4(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

/// Internet (one's-complement) checksum over `data`, as used by IPv4,
/// VRRP and friends. Odd-length input is padded with a zero byte.
/// Returns the value to place in the checksum field.
pub fn vrrp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (pairs, remainder) = data.as_chunks::<2>();
    for pair in pairs {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(&last) = remainder.first() {
        sum += (last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a REAL VRRPv2 advertisement (RFC 3768) and return it as the
/// IP payload bytes (IPv4 protocol 112; 12 bytes for one virtual IP).
/// Wire format is VRRPv2; the timer/election semantics (advert 1 s,
/// Master_Down, preempt ON) follow RFC 5798 per §7 C5 — see
/// [`vrrp_master_down_interval`]. RFC 9568 is NOT adopted.
///
/// Layout:
/// ```text
///  0: version(2) | type(1) = 0x21
///  1: VRID (low byte of group_id; 0 maps to 1, out-of-range wraps)
///  2: priority
///  3: count of IP addresses = 1
///  4: auth type = 0 (no authentication)
///  5: advertisement interval = 1 second
///  6-7: checksum (one's complement over the whole packet)
///  8-11: virtual IP address
/// ```
///
/// `src_mac` is the sender's source MAC for callers building the
/// Ethernet frame; the VRRP payload carries no MAC field, so it is not
/// embedded here (the on-the-wire source MAC is the virtual MAC
/// 00:00:5E:00:01:VRID — see `vrrp_virtual_mac`).
pub fn vrrp_advert(group_id: u32, priority: u8, virtual_ip: u32, src_mac: [u8; 6]) -> Vec<u8> {
    let _ = src_mac;
    let vrid = match group_id {
        1..=255 => group_id as u8,
        _ => {
            let wrapped = (group_id & 0xff) as u8;
            if wrapped == 0 {
                1
            } else {
                wrapped
            }
        }
    };
    let mut pkt = vec![
        0x21, // version 2, type 1 (ADVERTISEMENT)
        vrid, priority, 1, // count = 1 virtual IP
        0, // auth type 0 = no authentication
        1, // advertisement interval = 1 second
        0, 0, // checksum, filled in below
    ];
    pkt.extend_from_slice(&virtual_ip.to_be_bytes());
    let csum = vrrp_checksum(&pkt);
    pkt[6..8].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// True when `priority` is the VRRP address-owner priority (255), which
/// is always master when present (RFC 3768 §6.4.2).
pub fn vrrp_is_owner(priority: u8) -> bool {
    priority == 255
}

impl HaState {
    /// True when `group` is the VRRP master. The recorded `state` is
    /// authoritative (`master`, case-insensitive); when the state is
    /// empty or `init`, the address-owner priority 255 falls back to
    /// master. A `backup` group is never master, whatever its priority.
    pub fn vrrp_master(&self, group: &VrrpGroup) -> bool {
        match group.state.to_ascii_lowercase().as_str() {
            "master" => true,
            "backup" => false,
            _ => group.priority == 255,
        }
    }

    /// Master check by group id: looks the group up, `false` when the
    /// group does not exist.
    pub fn vrrp_master_by_id(&self, group_id: u32) -> bool {
        match self.vrrp_groups.get(&group_id) {
            Some(group) => self.vrrp_master(group),
            None => false,
        }
    }

    /// True when the HSRP group is active (state `active`,
    /// case-insensitive).
    pub fn hsrp_active(&self, group: &HsrpGroup) -> bool {
        group.state.eq_ignore_ascii_case("active")
    }

    /// True when the GLBP group is active (state `active`,
    /// case-insensitive).
    pub fn glbp_active(&self, group: &GlbpGroup) -> bool {
        group.state.eq_ignore_ascii_case("active")
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str("High availability:\n");
        if self.vrrp_groups.is_empty() {
            out.push_str("  VRRP groups: (none)\n");
        } else {
            out.push_str("  VRRP groups:\n");
            for (id, g) in &self.vrrp_groups {
                out.push_str(&format!(
                    "    {}: vlan={} virtual-ip={} priority={} state={} preempt={} adv-interval={}s\n",
                    id,
                    g.vlan,
                    fmt_ipv4(g.virtual_ip),
                    g.priority,
                    if g.state.is_empty() { "(none)" } else { &g.state },
                    on_off(g.preempt),
                    if g.adv_interval == 0 { 1 } else { g.adv_interval },
                ));
            }
        }
        if self.hsrp_groups.is_empty() {
            out.push_str("  HSRP groups: (none)\n");
        } else {
            out.push_str("  HSRP groups:\n");
            for (id, g) in &self.hsrp_groups {
                out.push_str(&format!(
                    "    {}: vlan={} virtual-ip={} priority={} state={}\n",
                    id,
                    g.vlan,
                    fmt_ipv4(g.virtual_ip),
                    g.priority,
                    if g.state.is_empty() {
                        "(none)"
                    } else {
                        &g.state
                    },
                ));
            }
        }
        if self.glbp_groups.is_empty() {
            out.push_str("  GLBP groups: (none)\n");
        } else {
            out.push_str("  GLBP groups:\n");
            for (id, g) in &self.glbp_groups {
                out.push_str(&format!(
                    "    {}: vlan={} virtual-ip={} priority={} state={}\n",
                    id,
                    g.vlan,
                    fmt_ipv4(g.virtual_ip),
                    g.priority,
                    if g.state.is_empty() {
                        "(none)"
                    } else {
                        &g.state
                    },
                ));
            }
        }
        if self.anycast_gateways.is_empty() {
            out.push_str("  Anycast gateways: (none)\n");
        } else {
            out.push_str("  Anycast gateways:\n");
            for (vlan, ip) in &self.anycast_gateways {
                out.push_str(&format!("    vlan {}: {}\n", vlan, fmt_ipv4(*ip)));
            }
        }
        out.push_str(&format!(
            "  ISSU: {} stage={} (modelled only — no hitless upgrade on a lab binary)\n",
            on_off(self.issu.enabled),
            if self.issu.stage.is_empty() {
                "(none)"
            } else {
                &self.issu.stage
            },
        ));
        out.push_str(&format!(
            "  SSO: {}  NSF: {} (modelled only)\n",
            on_off(self.sso),
            on_off(self.nsf),
        ));
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (id, g) in &self.vrrp_groups {
            lines.push(format!(
                "vrrp {} vlan {} ip {}",
                id,
                g.vlan,
                fmt_ipv4(g.virtual_ip)
            ));
            lines.push(format!("vrrp {} priority {}", id, g.priority));
            if g.preempt {
                lines.push(format!("vrrp {} preempt", id));
            } else {
                lines.push(format!("no vrrp {} preempt", id));
            }
            let interval = if g.adv_interval == 0 {
                1
            } else {
                g.adv_interval
            };
            lines.push(format!("vrrp {} timers advertise {}", id, interval));
        }
        for (id, g) in &self.hsrp_groups {
            lines.push(format!("standby {} ip {}", id, fmt_ipv4(g.virtual_ip)));
            lines.push(format!("standby {} priority {}", id, g.priority));
        }
        for (id, g) in &self.glbp_groups {
            lines.push(format!("glbp {} ip {}", id, fmt_ipv4(g.virtual_ip)));
            lines.push(format!("glbp {} priority {}", id, g.priority));
        }
        for (vlan, ip) in &self.anycast_gateways {
            lines.push(format!(
                "anycast-gateway vlan {} ip {}",
                vlan,
                fmt_ipv4(*ip)
            ));
        }
        if self.issu.enabled {
            lines.push("issu enable".to_string());
            if !self.issu.stage.is_empty() {
                lines.push(format!("! issu stage: {}", self.issu.stage));
            }
        }
        if self.sso {
            lines.push("redundancy mode sso".to_string());
        }
        if self.nsf {
            lines.push("nsf enable".to_string());
        }
        lines
    }
}

fn on_off(v: bool) -> &'static str {
    if v {
        "on"
    } else {
        "off"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vrrp_group(priority: u8, state: &str) -> VrrpGroup {
        VrrpGroup {
            id: 1,
            vlan: 10,
            virtual_ip: parse_ipv4("10.0.0.1").unwrap(),
            priority,
            state: state.to_string(),
            preempt: true,
            adv_interval: 1,
        }
    }

    #[test]
    fn vrrp_advert_length_and_fields() {
        let vip = parse_ipv4("10.0.0.1").unwrap();
        let pkt = vrrp_advert(10, 200, vip, [0x02, 0, 0, 0, 0, 0x01]);
        // One virtual IP: 8-byte header + 4-byte address.
        assert_eq!(pkt.len(), 12, "advert bytes: {:02x?}", pkt);
        assert_eq!(pkt[0], 0x21, "version 2, type 1 (ADVERTISEMENT)");
        assert_eq!(pkt[1], 10, "VRID");
        assert_eq!(pkt[2], 200, "priority");
        assert_eq!(pkt[3], 1, "count of IP addresses");
        assert_eq!(pkt[4], 0, "auth type 0 = no authentication");
        assert_eq!(pkt[5], 1, "advertisement interval 1s");
        assert_eq!(&pkt[8..12], &vip.to_be_bytes(), "virtual IP");
    }

    #[test]
    fn vrrp_advert_checksum_is_valid() {
        let vip = parse_ipv4("192.168.1.1").unwrap();
        let pkt = vrrp_advert(1, 255, vip, [0x02, 0, 0, 0, 0, 0x01]);
        // A correct checksum makes the one's-complement sum over the
        // whole packet (including the checksum field) equal 0xffff,
        // i.e. recomputing the checksum over the packet yields 0.
        assert_eq!(vrrp_checksum(&pkt), 0, "advert bytes: {:02x?}", pkt);
        // And the stored field matches a fresh computation with it zeroed.
        let mut zeroed = pkt.clone();
        zeroed[6] = 0;
        zeroed[7] = 0;
        let stored = u16::from_be_bytes([pkt[6], pkt[7]]);
        assert_eq!(stored, vrrp_checksum(&zeroed));
        // Changing any byte must break the checksum.
        let mut tampered = pkt.clone();
        tampered[2] ^= 0x01;
        assert_ne!(vrrp_checksum(&tampered), 0);
    }

    #[test]
    fn vrrp_checksum_known_vector() {
        // RFC 1071 example: 0x0001 0xf203 -> checksum 0x0dfb.
        assert_eq!(vrrp_checksum(&[0x00, 0x01, 0xf2, 0x03]), 0x0dfb);
        assert_eq!(vrrp_checksum(&[]), 0xffff);
        // Odd length: last byte is the high byte of the final word.
        assert_eq!(vrrp_checksum(&[0x01]), 0xfeff);
    }

    #[test]
    fn ipv4_parse_and_format_roundtrip() {
        assert_eq!(parse_ipv4("10.0.0.1"), Some(0x0a000001));
        assert_eq!(parse_ipv4("0.0.0.0"), Some(0));
        assert_eq!(parse_ipv4("255.255.255.255"), Some(0xffffffff));
        assert_eq!(fmt_ipv4(0x0a000001), "10.0.0.1");
        assert_eq!(
            fmt_ipv4(parse_ipv4("192.168.1.254").unwrap()),
            "192.168.1.254"
        );
        assert_eq!(parse_ipv4("10.0.0"), None);
        assert_eq!(parse_ipv4("10.0.0.1.2"), None);
        assert_eq!(parse_ipv4("10.0.0.256"), None);
        assert_eq!(parse_ipv4("10.0.0.x"), None);
        assert_eq!(parse_ipv4(""), None);
        assert_eq!(parse_ipv4("  10.0.0.1  "), Some(0x0a000001));
    }

    #[test]
    fn vrrp_virtual_mac_derivation() {
        assert_eq!(vrrp_virtual_mac(10), [0x00, 0x00, 0x5e, 0x00, 0x01, 10]);
        // IPv6 virtual MAC uses 00:00:5E:00:02:XX (RFC 5798 §7.3).
        assert_eq!(vrrp_virtual_mac_v6(10), [0x00, 0x00, 0x5e, 0x00, 0x02, 10]);
    }

    #[test]
    fn cisco_vrrp_hsrp_glbp_constants() {
        // §7 C5: advert 1 s, Master_Down = 3×Advert + Skew.
        // At priority 100 / 1 s: 300 cs + (156×100/256 ≈ 60 cs) = ~3.61 s.
        assert_eq!(VRRP_ADVERT_INTERVAL_SECS, 1);
        assert_eq!(
            vrrp_master_down_interval(1, 100),
            Duration::from_millis(3609)
        );
        // Address owner (priority 255) has zero skew: exactly 3 s.
        assert_eq!(
            vrrp_master_down_interval(1, 255),
            Duration::from_millis(3003)
        );
        // Cisco defaults via the constructor: priority 100, preempt ON.
        let g = VrrpGroup::new(1, 10, parse_ipv4("10.0.0.1").unwrap());
        assert_eq!(g.priority, VRRP_DEFAULT_PRIORITY);
        assert!(g.preempt, "preempt is ON by default (RFC 5798 / Cisco)");
        assert_eq!(g.adv_interval, 1);
        // §7 C10: HSRP UDP 1985 for v1 AND v2; 2029 is erroneous.
        assert_eq!(HSRP_UDP_PORT, 1985);
        assert_eq!(HSRP_V1_MULTICAST, 0xe000_0002); // 224.0.0.2
        assert_eq!(HSRP_V2_MULTICAST, 0xe000_0066); // 224.0.0.102
        assert_eq!((HSRP_HELLO_SECS, HSRP_HOLD_SECS), (3, 10));
        assert_eq!(HSRP_DEFAULT_PRIORITY, 100);
        // GLBP: UDP 3222, multicast 224.0.0.102, hello 3 / hold 10.
        assert_eq!(GLBP_UDP_PORT, 3222);
        assert_eq!(GLBP_MULTICAST, 0xe000_0066);
        assert_eq!((GLBP_HELLO_SECS, GLBP_HOLD_SECS), (3, 10));
    }

    #[test]
    fn master_determination() {
        let st = HaState::default();
        // Recorded state is authoritative.
        assert!(st.vrrp_master(&vrrp_group(100, "master")));
        assert!(st.vrrp_master(&vrrp_group(255, "master")));
        assert!(!st.vrrp_master(&vrrp_group(255, "backup")));
        assert!(!st.vrrp_master(&vrrp_group(100, "backup")));
        // Empty / init state falls back to the address-owner priority.
        assert!(st.vrrp_master(&vrrp_group(255, "")));
        assert!(st.vrrp_master(&vrrp_group(255, "init")));
        assert!(!st.vrrp_master(&vrrp_group(100, "")));
        assert!(vrrp_is_owner(255));
        assert!(!vrrp_is_owner(100));

        // Lookup by id.
        let mut st = HaState::default();
        st.vrrp_groups.insert(1, vrrp_group(120, "master"));
        st.vrrp_groups.insert(2, vrrp_group(100, "backup"));
        assert!(st.vrrp_master_by_id(1));
        assert!(!st.vrrp_master_by_id(2));
        assert!(!st.vrrp_master_by_id(99));
    }

    #[test]
    fn show_and_save_lines() {
        let mut st = HaState::default();
        st.vrrp_groups.insert(1, vrrp_group(200, "master"));
        st.hsrp_groups.insert(
            5,
            HsrpGroup {
                id: 5,
                vlan: 20,
                virtual_ip: parse_ipv4("10.0.20.1").unwrap(),
                priority: 110,
                state: "active".to_string(),
            },
        );
        st.anycast_gateways
            .insert(10, parse_ipv4("10.0.0.1").unwrap());
        st.sso = true;
        let show = st.show();
        assert!(show.contains("VRRP"), "show: {show}");
        assert!(show.contains("10.0.0.1"), "show: {show}");
        assert!(show.contains("SSO: on"), "show: {show}");
        assert!(show.contains("modelled only"), "show: {show}");
        let saved = st.save_lines();
        assert!(saved.contains(&"vrrp 1 vlan 10 ip 10.0.0.1".to_string()));
        assert!(saved.contains(&"vrrp 1 priority 200".to_string()));
        assert!(saved.contains(&"vrrp 1 preempt".to_string()));
        assert!(saved.contains(&"standby 5 ip 10.0.20.1".to_string()));
        assert!(saved.contains(&"standby 5 priority 110".to_string()));
        assert!(saved.contains(&"redundancy mode sso".to_string()));
    }
}
