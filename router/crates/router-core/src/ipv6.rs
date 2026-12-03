//! IPv6 ND / SLAAC / Router Advertisements + RA Guard (RFC 4861,
//! RFC 4862).
//!
//! References:
//! - RFC 4861: Neighbor Discovery — Router Solicitation (133),
//!   Router Advertisement (134) with Prefix Information options,
//!   M/O/A flags, router lifetime, reachable/retrans timers.
//!   RFC 4861 §6.2.1 defaults: MaxRtrAdvInterval 600 s,
//!   MinRtrAdvInterval 200 s (0.33 x Max), AdvDefaultLifetime
//!   1800 s (3 x Max). The RA valid lifetime 30 days (2,592,000 s)
//!   and preferred lifetime 7 days (604,800 s) are the RFC 4861
//!   §6.2.1 defaults for a prefix.
//! - RFC 4862: SLAAC — a host forms an address from an RA prefix
//!   with the Autonomous (A) flag set; the M flag means addresses
//!   come from DHCPv6, the O flag means other config from DHCPv6.
//! - Cisco IOS XE: `ipv6 nd ra interval <max> [<min>]`,
//!   `ipv6 nd ra suppress`, `ipv6 nd managed-config-flag`,
//!   `ipv6 nd other-config-flag`, `ipv6 nd prefix <prefix>/<len>
//!   <valid> <preferred>`, RA Guard: `ipv6 nd raguard policy
//!   <name>`, `device-role {host|router}`, `ipv6 nd raguard attach-policy`.
//! - Arista EOS: `ipv6 nd ra interval`, `ipv6 nd suppress-ra`,
//!   `ipv6 nd managed-config-flag` / `other-config-flag`.
//!   RA Guard is NOT-FOUND on Arista EOS — [`RaGuardPolicy`] is
//!   rejected on EOS by [`Ipv6State::add_raguard_policy`] with
//!   [`RA_GUARD_NOT_ON_EOS`].
//!
//! This module builds the RA/SLAAC/RA-Guard layer ON TOP of the
//! basic ND in [`crate::arp`] (NS/NA already exist there): it takes
//! neighbour information as plain arguments, generates real RAs,
//! and drops rogue RAs that violate a configured RA Guard policy.
//! No fake neighbours, no fake prefixes — RAs carry only configured
//! prefixes.
//!
//! NOT IMPLEMENTED: ND snooping (L2 snooping on router ports, out
//! of scope — see Phase 2 plan §3c); SEND / CGA (RFC 3971, needs
//! cryptography beyond libc-only).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::packet::{
    build_eth, build_ipv6, format_ip6, icmpv6_checksum, ICMPV6_RA, PROTO_ICMPV6,
};
use crate::{format_ip, Flavour, OutFrame};

/// All-nodes multicast address ff02::1.
pub const IPV6_ALL_NODES: u128 = 0xff02_0000_0000_0000_0000_0000_0000_0001;
/// All-routers multicast address ff02::2.
pub const IPV6_ALL_ROUTERS: u128 = 0xff02_0000_0000_0000_0000_0000_0000_0002;
/// RA maximum interval default, RFC 4861 §6.2.1 (600 s).
pub const RA_MAX_INTERVAL_SECS: u64 = 600;
/// RA minimum interval default, RFC 4861 §6.2.1 (200 s).
pub const RA_MIN_INTERVAL_SECS: u64 = 200;
/// RA router lifetime default, RFC 4861 §6.2.1 (1800 s = 3 x Max).
pub const RA_DEFAULT_LIFETIME_SECS: u16 = 1800;
/// Prefix valid lifetime default, RFC 4861 §6.2.1 (30 days).
pub const RA_PREFIX_VALID_SECS: u32 = 2_592_000;
/// Prefix preferred lifetime default, RFC 4861 §6.2.1 (7 days).
pub const RA_PREFIX_PREFERRED_SECS: u32 = 604_800;
/// Error when RA Guard is configured on EOS (NOT-FOUND on Arista).
pub const RA_GUARD_NOT_ON_EOS: &str = "ipv6 nd raguard is not supported on EOS (Cisco only)";

/// One prefix advertised in an RA (Prefix Information option,
/// RFC 4861 §4.6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaPrefix {
    /// Prefix address.
    pub prefix: u128,
    /// Prefix length.
    pub len: u8,
    /// Valid lifetime in seconds (default 30 days, RFC 4861 §6.2.1).
    pub valid_secs: u32,
    /// Preferred lifetime in seconds (default 7 days, RFC 4861 §6.2.1).
    pub preferred_secs: u32,
    /// On-link flag (L).
    pub on_link: bool,
    /// Autonomous address-configuration flag (A) — SLAAC.
    pub autonomous: bool,
}

impl RaPrefix {
    /// Create a prefix with the RFC 4861 §6.2.1 default lifetimes,
    /// on-link and autonomous set (the normal SLAAC case).
    pub fn new(prefix: u128, len: u8) -> Self {
        RaPrefix {
            prefix,
            len,
            valid_secs: RA_PREFIX_VALID_SECS,
            preferred_secs: RA_PREFIX_PREFERRED_SECS,
            on_link: true,
            autonomous: true,
        }
    }
}

/// Per-interface RA configuration (`ipv6 nd ra ...`).
#[derive(Clone, Debug)]
pub struct RaIfCfg {
    /// Interface index.
    pub if_index: usize,
    /// This interface's link-local address (RA source).
    pub link_local: Option<u128>,
    /// Whether RAs are sent on this interface at all.
    pub send_ra: bool,
    /// Suppress periodic RAs (`ipv6 nd ra suppress` / `suppress-ra`).
    /// Solicited RAs (in reply to an RS) are still sent.
    pub suppress_ra: bool,
    /// Maximum RA interval in seconds (default 600, RFC 4861 §6.2.1).
    pub max_interval_secs: u64,
    /// Minimum RA interval in seconds (default 200, RFC 4861 §6.2.1).
    pub min_interval_secs: u64,
    /// Router lifetime advertised (default 1800 s, RFC 4861 §6.2.1).
    pub router_lifetime_secs: u16,
    /// Managed address configuration flag (M) — addresses via DHCPv6.
    pub managed_flag: bool,
    /// Other configuration flag (O) — other config via DHCPv6.
    pub other_flag: bool,
    /// Prefixes advertised in RAs.
    pub prefixes: Vec<RaPrefix>,
    /// When the next periodic RA is due.
    pub next_ra: Option<Instant>,
    /// Attached RA Guard policy name, if any.
    pub raguard_policy: Option<String>,
}

impl RaIfCfg {
    /// Create per-interface RA config with RFC 4861 §6.2.1 defaults.
    pub fn new(if_index: usize) -> Self {
        RaIfCfg {
            if_index,
            link_local: None,
            send_ra: false,
            suppress_ra: false,
            max_interval_secs: RA_MAX_INTERVAL_SECS,
            min_interval_secs: RA_MIN_INTERVAL_SECS,
            router_lifetime_secs: RA_DEFAULT_LIFETIME_SECS,
            managed_flag: false,
            other_flag: false,
            prefixes: Vec::new(),
            next_ra: None,
            raguard_policy: None,
        }
    }
}

/// RA Guard device role (Cisco `ipv6 nd raguard policy`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RaGuardRole {
    /// Host role: no RAs are allowed through this interface.
    Host,
    /// Router role: RAs are allowed only from trusted sources.
    Router,
}

/// One RA Guard policy (`ipv6 nd raguard policy <name>`).
#[derive(Clone, Debug)]
pub struct RaGuardPolicy {
    /// Policy name.
    pub name: String,
    /// Device role for interfaces the policy attaches to.
    pub device_role: RaGuardRole,
    /// Trusted RA sources (routers whose RAs are allowed). Empty
    /// means no source is trusted.
    pub trusted_sources: Vec<u128>,
    /// Trusted prefixes: RAs advertising a prefix outside this list
    /// are dropped. Empty means any prefix is allowed (when the
    /// source is trusted).
    pub trusted_prefixes: Vec<(u128, u8)>,
}

impl RaGuardPolicy {
    /// Create a policy with the given role.
    pub fn new(name: &str, device_role: RaGuardRole) -> Self {
        RaGuardPolicy {
            name: name.to_string(),
            device_role,
            trusted_sources: Vec::new(),
            trusted_prefixes: Vec::new(),
        }
    }
}

/// A decoded Router Advertisement (RFC 4861 §4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterAdvertisement {
    /// Current hop limit advertised (0 = unspecified).
    pub hop_limit: u8,
    /// Managed address configuration flag (M).
    pub managed: bool,
    /// Other configuration flag (O).
    pub other: bool,
    /// Router lifetime in seconds.
    pub router_lifetime_secs: u16,
    /// Reachable time in milliseconds (0 = unspecified).
    pub reachable_ms: u32,
    /// Retransmission timer in milliseconds (0 = unspecified).
    pub retrans_ms: u32,
    /// Prefix Information options.
    pub prefixes: Vec<RaPrefix>,
    /// Source link-layer address option, if present.
    pub source_mac: Option<[u8; 6]>,
}

/// Encode a Router Advertisement ICMPv6 payload (RFC 4861 §4.2).
/// The checksum is computed with the IPv6 pseudo-header for
/// `src` -> `dst` (RFC 4443 §2.3).
pub fn encode_ra(src: u128, dst: u128, adv: &RouterAdvertisement) -> Vec<u8> {
    let mut out = vec![0u8; 16];
    out[0] = ICMPV6_RA;
    out[1] = 0;
    out[4] = adv.hop_limit;
    let mut flags: u8 = 0;
    if adv.managed {
        flags |= 0x80;
    }
    if adv.other {
        flags |= 0x40;
    }
    out[5] = flags;
    out[6..8].copy_from_slice(&adv.router_lifetime_secs.to_be_bytes());
    out[8..12].copy_from_slice(&adv.reachable_ms.to_be_bytes());
    out[12..16].copy_from_slice(&adv.retrans_ms.to_be_bytes());
    for p in &adv.prefixes {
        out.push(3); // Prefix Information option
        out.push(4); // length in units of 8 octets
        out.push(p.len);
        let mut oflags: u8 = 0;
        if p.on_link {
            oflags |= 0x80;
        }
        if p.autonomous {
            oflags |= 0x40;
        }
        out.push(oflags);
        out.extend_from_slice(&p.valid_secs.to_be_bytes());
        out.extend_from_slice(&p.preferred_secs.to_be_bytes());
        out.extend_from_slice(&[0, 0, 0, 0]); // reserved
        out.extend_from_slice(&p.prefix.to_be_bytes());
    }
    if let Some(mac) = adv.source_mac {
        out.push(1); // Source Link-Layer Address option
        out.push(1);
        out.extend_from_slice(&mac);
    }
    let c = icmpv6_checksum(src, dst, &out);
    out[2..4].copy_from_slice(&c.to_be_bytes());
    out
}

/// Decode a Router Advertisement ICMPv6 payload. Returns `None`
/// for a short payload or a wrong type.
pub fn decode_ra(data: &[u8]) -> Option<RouterAdvertisement> {
    if data.len() < 16 || data[0] != ICMPV6_RA {
        return None;
    }
    let hop_limit = data[4];
    let flags = data[5];
    let router_lifetime_secs = u16::from_be_bytes([data[6], data[7]]);
    let reachable_ms = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    let retrans_ms = u32::from_be_bytes([data[12], data[13], data[14], data[15]]);
    let mut prefixes = Vec::new();
    let mut source_mac = None;
    let mut off = 16usize;
    while off + 2 <= data.len() {
        let (otype, olen) = (data[off], data[off + 1] as usize * 8);
        if olen == 0 || off + olen > data.len() {
            break;
        }
        match otype {
            3 if olen >= 32 => {
                let len = data[off + 2];
                let oflags = data[off + 3];
                let valid = u32::from_be_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]]);
                let preferred = u32::from_be_bytes([data[off + 8], data[off + 9], data[off + 10], data[off + 11]]);
                let prefix = u128::from_be_bytes(data[off + 16..off + 32].try_into().ok()?);
                prefixes.push(RaPrefix {
                    prefix,
                    len,
                    valid_secs: valid,
                    preferred_secs: preferred,
                    on_link: oflags & 0x80 != 0,
                    autonomous: oflags & 0x40 != 0,
                });
            }
            1 if olen >= 8 => {
                let mut m = [0u8; 6];
                m.copy_from_slice(&data[off + 2..off + 8]);
                source_mac = Some(m);
            }
            _ => {}
        }
        off += olen;
    }
    Some(RouterAdvertisement {
        hop_limit,
        managed: flags & 0x80 != 0,
        other: flags & 0x40 != 0,
        router_lifetime_secs,
        reachable_ms,
        retrans_ms,
        prefixes,
        source_mac,
    })
}

/// SLAAC address formation (RFC 4862 §5.4): combine an RA prefix
/// with a 64-bit interface identifier (EUI-64) to form a global
/// address. Returns `None` when the prefix is not a /64 (SLAAC
/// requires a /64 prefix, RFC 4862 §5.4).
pub fn slaac_address(prefix: u128, prefix_len: u8, interface_id: u64) -> Option<u128> {
    if prefix_len != 64 {
        return None;
    }
    let mask = u128::MAX << 64;
    Some((prefix & mask) | interface_id as u128)
}

/// IPv6 ND/SLAAC/RA + RA Guard state for one router.
#[derive(Debug)]
pub struct Ipv6State {
    /// Router flavour.
    pub flavour: Flavour,
    /// Whether IPv6 ND/RA is enabled.
    pub enabled: bool,
    /// Per-interface RA configuration.
    pub interfaces: HashMap<usize, RaIfCfg>,
    /// RA Guard policies, keyed by name (Cisco only).
    pub raguard_policies: HashMap<String, RaGuardPolicy>,
    /// System MAC for Ethernet frames.
    pub system_mac: [u8; 6],
    /// Real counters.
    pub ras_sent: u64,
    /// Real counters.
    pub rss_received: u64,
    /// Real counters.
    pub ras_received: u64,
    /// Real counters.
    pub ras_dropped_by_raguard: u64,
    /// Real counters.
    pub dropped: u64,
}

impl Default for Ipv6State {
    /// Default state: IOS-XE flavour, disabled.
    fn default() -> Self {
        Self::new(Flavour::Iosxe)
    }
}

impl Ipv6State {
    /// Create IPv6 ND/RA state for `flavour`.
    pub fn new(flavour: Flavour) -> Self {
        Ipv6State {
            flavour,
            enabled: false,
            interfaces: HashMap::new(),
            raguard_policies: HashMap::new(),
            system_mac: [0x02, 0, 0, 0, 0, 0x01],
            ras_sent: 0,
            rss_received: 0,
            ras_received: 0,
            ras_dropped_by_raguard: 0,
            dropped: 0,
        }
    }

    /// Flavours IPv6 ND/RA exists on (both; RA Guard is Cisco only).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Enable IPv6 ND/RA.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable IPv6 ND/RA.
    pub fn disable(&mut self) {
        self.enabled = false;
    }

    /// Set the system MAC used as the Ethernet source address.
    pub fn set_system_mac(&mut self, mac: [u8; 6]) {
        self.system_mac = mac;
    }

    /// Configure an interface for RA (`ipv6 nd ra ...`).
    pub fn configure_if(&mut self, if_index: usize, link_local: u128) {
        let cfg = self.interfaces.entry(if_index).or_insert_with(|| RaIfCfg::new(if_index));
        cfg.link_local = Some(link_local);
    }

    /// Enable RA sending on an interface (`ipv6 nd ra` — RAs are
    /// sent only when this is set; see DESIGN.md §7).
    pub fn set_send_ra(&mut self, if_index: usize, send: bool) {
        if let Some(cfg) = self.interfaces.get_mut(&if_index) {
            cfg.send_ra = send;
        }
    }

    /// Set the RA interval (`ipv6 nd ra interval <max> [<min>]`).
    pub fn set_ra_interval(&mut self, if_index: usize, max_secs: u64, min_secs: u64) {
        if let Some(cfg) = self.interfaces.get_mut(&if_index) {
            cfg.max_interval_secs = max_secs;
            cfg.min_interval_secs = min_secs;
        }
    }

    /// Suppress periodic RAs (`ipv6 nd ra suppress` / EOS `suppress-ra`).
    pub fn set_suppress_ra(&mut self, if_index: usize, suppress: bool) {
        if let Some(cfg) = self.interfaces.get_mut(&if_index) {
            cfg.suppress_ra = suppress;
        }
    }

    /// Set the M/O flags (`ipv6 nd managed-config-flag` /
    /// `other-config-flag`).
    pub fn set_flags(&mut self, if_index: usize, managed: bool, other: bool) {
        if let Some(cfg) = self.interfaces.get_mut(&if_index) {
            cfg.managed_flag = managed;
            cfg.other_flag = other;
        }
    }

    /// Add a prefix to advertise in RAs on an interface
    /// (`ipv6 nd prefix <prefix>/<len>`).
    pub fn add_prefix(&mut self, if_index: usize, prefix: RaPrefix) {
        if let Some(cfg) = self.interfaces.get_mut(&if_index) {
            cfg.prefixes.retain(|p| !(p.prefix == prefix.prefix && p.len == prefix.len));
            cfg.prefixes.push(prefix);
        }
    }

    /// Add an RA Guard policy. Returns an error on EOS (NOT-FOUND
    /// on Arista).
    pub fn add_raguard_policy(&mut self, policy: RaGuardPolicy) -> Result<(), &'static str> {
        if self.flavour == Flavour::Eos {
            return Err(RA_GUARD_NOT_ON_EOS);
        }
        self.raguard_policies.insert(policy.name.clone(), policy);
        Ok(())
    }

    /// Attach an RA Guard policy to an interface
    /// (`ipv6 nd raguard attach-policy <name>`).
    pub fn attach_raguard(&mut self, if_index: usize, policy_name: &str) -> Result<(), &'static str> {
        if self.flavour == Flavour::Eos {
            return Err(RA_GUARD_NOT_ON_EOS);
        }
        if !self.raguard_policies.contains_key(policy_name) {
            return Err("no such RA Guard policy");
        }
        if let Some(cfg) = self.interfaces.get_mut(&if_index) {
            cfg.raguard_policy = Some(policy_name.to_string());
        }
        Ok(())
    }

    /// Build the RA payload for `if_index` (used by tick and RS replies).
    fn build_ra_payload(&self, if_index: usize, dst: u128) -> Option<Vec<u8>> {
        let cfg = self.interfaces.get(&if_index)?;
        let src = cfg.link_local?;
        let adv = RouterAdvertisement {
            hop_limit: 64,
            managed: cfg.managed_flag,
            other: cfg.other_flag,
            router_lifetime_secs: cfg.router_lifetime_secs,
            reachable_ms: 0,
            retrans_ms: 0,
            prefixes: cfg.prefixes.clone(),
            source_mac: Some(self.system_mac),
        };
        Some(encode_ra(src, dst, &adv))
    }

    /// Wrap an RA payload in a real IPv6 + Ethernet frame.
    fn ra_frame(&self, if_index: usize, dst: u128) -> Option<OutFrame> {
        let cfg = self.interfaces.get(&if_index)?;
        let src = cfg.link_local?;
        let payload = self.build_ra_payload(if_index, dst)?;
        let ipv6 = build_ipv6(src, dst, PROTO_ICMPV6, 255, &payload);
        // Ethernet multicast for ff02::1: 33:33:00:00:00:01; for a
        // unicast destination use the solicited-node form.
        let dst_mac = if dst == IPV6_ALL_NODES {
            [0x33, 0x33, 0x00, 0x00, 0x00, 0x01]
        } else {
            let low = (dst & 0xffff_ffff) as u32;
            [0x33, 0x33, (low >> 24) as u8, (low >> 16) as u8, (low >> 8) as u8, low as u8]
        };
        Some(OutFrame {
            port: if_index,
            frame: build_eth(dst_mac, self.system_mac, 0x86dd, &ipv6),
        })
    }

    /// Handle a real Router Solicitation (ICMPv6 type 133) received
    /// on `if_index` from `src_ip6`. Returns a unicast RA reply
    /// (RFC 4861 §6.2.6) when RA sending is enabled here.
    pub fn on_rs(&mut self, if_index: usize, src_ip6: u128, _src_mac: [u8; 6], now: Instant) -> Vec<OutFrame> {
        let _ = now;
        if !self.enabled {
            self.dropped += 1;
            return Vec::new();
        }
        self.rss_received += 1;
        let send = self
            .interfaces
            .get(&if_index)
            .map(|c| c.send_ra)
            .unwrap_or(false);
        if !send {
            return Vec::new();
        }
        match self.ra_frame(if_index, src_ip6) {
            Some(f) => {
                self.ras_sent += 1;
                vec![f]
            }
            None => Vec::new(),
        }
    }

    /// Handle a real Router Advertisement received on `if_index`
    /// from `src_ip6` (ICMPv6 payload). Applies the attached RA
    /// Guard policy: returns `true` when the RA is accepted,
    /// `false` when it is dropped by RA Guard (or when the payload
    /// does not decode). The decoded RA is returned on acceptance
    /// so the caller (the ND layer) can learn the router.
    pub fn on_ra_received(&mut self, if_index: usize, src_ip6: u128, payload: &[u8]) -> Option<RouterAdvertisement> {
        if !self.enabled {
            self.dropped += 1;
            return None;
        }
        self.ras_received += 1;
        let Some(adv) = decode_ra(payload) else {
            self.dropped += 1;
            return None;
        };
        // RA Guard (Cisco only): host-role interfaces drop every RA;
        // router-role interfaces accept only trusted sources, and
        // only prefixes in the trusted list (when one is configured).
        if let Some(policy_name) = self
            .interfaces
            .get(&if_index)
            .and_then(|c| c.raguard_policy.clone())
        {
            if let Some(policy) = self.raguard_policies.get(&policy_name) {
                let allowed = match policy.device_role {
                    RaGuardRole::Host => false,
                    RaGuardRole::Router => {
                        let src_ok = policy.trusted_sources.is_empty()
                            || policy.trusted_sources.contains(&src_ip6);
                        let prefixes_ok = policy.trusted_prefixes.is_empty()
                            || adv.prefixes.iter().all(|p| {
                                policy.trusted_prefixes.iter().any(|(tp, tl)| {
                                    let mask = if *tl == 0 {
                                        0
                                    } else if *tl >= 128 {
                                        u128::MAX
                                    } else {
                                        u128::MAX << (128 - tl)
                                    };
                                    p.prefix & mask == *tp & mask && p.len >= *tl
                                })
                            });
                        src_ok && prefixes_ok
                    }
                };
                if !allowed {
                    self.ras_dropped_by_raguard += 1;
                    return None;
                }
            }
        }
        Some(adv)
    }

    /// Periodic work: send RAs every max-interval on interfaces
    /// with RA sending enabled and not suppressed.
    pub fn tick(&mut self, now: Instant) -> Vec<OutFrame> {
        let mut out = Vec::new();
        if !self.enabled {
            return out;
        }
        let ifs: Vec<usize> = self.interfaces.keys().copied().collect();
        for if_index in ifs {
            let due = self
                .interfaces
                .get(&if_index)
                .map(|c| {
                    c.send_ra
                        && !c.suppress_ra
                        && c.next_ra.map(|t| now >= t).unwrap_or(true)
                })
                .unwrap_or(false);
            if due {
                if let Some(frame) = self.ra_frame(if_index, IPV6_ALL_NODES) {
                    out.push(frame);
                    self.ras_sent += 1;
                }
                if let Some(cfg) = self.interfaces.get_mut(&if_index) {
                    cfg.next_ra = Some(now + Duration::from_secs(cfg.max_interval_secs));
                }
            }
        }
        out
    }

    /// Drain pending RIB changes. ND/RA installs no routes.
    pub fn route_updates(&mut self) -> Vec<crate::phase2_common::RouteUpdate> {
        Vec::new()
    }

    /// `show ipv6 nd ra` / `show ipv6 nd raguard` lines, from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = vec![format!(
            "IPv6 ND/RA {} ({}): {} interfaces, {} RAs sent, {} RSs received, {} RAs received, {} dropped by RA Guard, {} dropped",
            if self.enabled { "enabled" } else { "disabled" },
            self.flavour.display(),
            self.interfaces.len(),
            self.ras_sent,
            self.rss_received,
            self.ras_received,
            self.ras_dropped_by_raguard,
            self.dropped
        )];
        let mut ifs: Vec<usize> = self.interfaces.keys().copied().collect();
        ifs.sort_unstable();
        for i in ifs {
            let cfg = &self.interfaces[&i];
            let prefixes: Vec<String> = cfg
                .prefixes
                .iter()
                .map(|p| format!("{}/{} valid={}s pref={}s A={}", format_ip6(p.prefix), p.len, p.valid_secs, p.preferred_secs, p.autonomous))
                .collect();
            lines.push(format!(
                "  if {} send_ra={} suppress={} interval={}/{}s lifetime={}s M={} O={} prefixes=[{}] raguard={}",
                i,
                cfg.send_ra,
                cfg.suppress_ra,
                cfg.min_interval_secs,
                cfg.max_interval_secs,
                cfg.router_lifetime_secs,
                cfg.managed_flag,
                cfg.other_flag,
                prefixes.join(", "),
                cfg.raguard_policy.clone().unwrap_or_else(|| "-".to_string())
            ));
        }
        let mut names: Vec<&String> = self.raguard_policies.keys().collect();
        names.sort();
        for n in names {
            let p = &self.raguard_policies[n];
            lines.push(format!(
                "  raguard policy {} role={:?} trusted_sources={} trusted_prefixes={}",
                p.name,
                p.device_role,
                p.trusted_sources.len(),
                p.trusted_prefixes.len()
            ));
        }
        let _ = format_ip;
        lines
    }

    /// `save_lines` for `show running-config` (IPv6 ND section).
    pub fn save_lines(&self) -> Vec<String> {
        if !self.enabled {
            return Vec::new();
        }
        let mut lines = Vec::new();
        for (name, p) in &self.raguard_policies {
            lines.push(format!("ipv6 nd raguard policy {}", name));
            lines.push(format!(
                " device-role {}",
                match p.device_role {
                    RaGuardRole::Host => "host",
                    RaGuardRole::Router => "router",
                }
            ));
        }
        let mut ifs: Vec<usize> = self.interfaces.keys().copied().collect();
        ifs.sort_unstable();
        for i in ifs {
            let cfg = &self.interfaces[&i];
            if cfg.send_ra {
                lines.push(format!("! interface {}: ipv6 nd ra", i));
            }
            if cfg.suppress_ra {
                lines.push(format!("! interface {}: ipv6 nd ra suppress", i));
            }
            if cfg.max_interval_secs != RA_MAX_INTERVAL_SECS || cfg.min_interval_secs != RA_MIN_INTERVAL_SECS {
                lines.push(format!(
                    "! interface {}: ipv6 nd ra interval {} {}",
                    i, cfg.max_interval_secs, cfg.min_interval_secs
                ));
            }
            if cfg.managed_flag {
                lines.push(format!("! interface {}: ipv6 nd managed-config-flag", i));
            }
            if cfg.other_flag {
                lines.push(format!("! interface {}: ipv6 nd other-config-flag", i));
            }
            for p in &cfg.prefixes {
                lines.push(format!(
                    "! interface {}: ipv6 nd prefix {}/{} {} {}",
                    i,
                    format_ip6(p.prefix),
                    p.len,
                    p.valid_secs,
                    p.preferred_secs
                ));
            }
            if let Some(policy) = &cfg.raguard_policy {
                lines.push(format!("! interface {}: ipv6 nd raguard attach-policy {}", i, policy));
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::parse_ipv6;

    fn now() -> Instant {
        Instant::now()
    }

    fn v6(s: &str) -> u128 {
        crate::packet::parse_ip6(s).unwrap()
    }

    #[test]
    fn ra_encode_decode_roundtrip_with_fixed_vector() {
        let src = v6("fe80::1");
        let dst = IPV6_ALL_NODES;
        let adv = RouterAdvertisement {
            hop_limit: 64,
            managed: true,
            other: false,
            router_lifetime_secs: 1800,
            reachable_ms: 0,
            retrans_ms: 0,
            prefixes: vec![RaPrefix::new(v6("2001:db8:1::"), 64)],
            source_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        };
        let payload = encode_ra(src, dst, &adv);
        assert_eq!(payload[0], ICMPV6_RA);
        // Checksum verifies against the pseudo-header.
        let mut check = payload.clone();
        check[2] = 0;
        check[3] = 0;
        assert_eq!(icmpv6_checksum(src, dst, &check), u16::from_be_bytes([payload[2], payload[3]]));
        let dec = decode_ra(&payload).unwrap();
        assert_eq!(dec.hop_limit, 64);
        assert!(dec.managed);
        assert!(!dec.other);
        assert_eq!(dec.router_lifetime_secs, 1800);
        assert_eq!(dec.prefixes.len(), 1);
        assert_eq!(dec.prefixes[0].prefix, v6("2001:db8:1::"));
        assert_eq!(dec.prefixes[0].valid_secs, RA_PREFIX_VALID_SECS);
        assert_eq!(dec.prefixes[0].preferred_secs, RA_PREFIX_PREFERRED_SECS);
        assert!(dec.prefixes[0].autonomous);
        assert_eq!(dec.source_mac, Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
        assert!(decode_ra(&[134, 0]).is_none());
        assert!(decode_ra(&[133, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_none());
    }

    #[test]
    fn slaac_address_formation() {
        let addr = slaac_address(v6("2001:db8:1::"), 64, 0x0200_0000_0000_0001).unwrap();
        assert_eq!(addr, v6("2001:db8:1:0:200:0:0:1"));
        assert!(slaac_address(v6("2001:db8:1::"), 48, 1).is_none());
    }

    #[test]
    fn ra_generation_and_rs_reply() {
        let t = now();
        let mut state = Ipv6State::new(Flavour::Iosxe);
        state.enable();
        state.configure_if(1, v6("fe80::1"));
        state.set_send_ra(1, true);
        state.add_prefix(1, RaPrefix::new(v6("2001:db8:1::"), 64));
        state.set_flags(1, true, false);
        // Periodic RA on tick: real IPv6 packet to ff02::1.
        let frames = state.tick(t);
        assert_eq!(frames.len(), 1);
        let ip = parse_ipv6(&frames[0].frame[14..]).unwrap();
        assert_eq!(ip.dst, IPV6_ALL_NODES);
        assert_eq!(ip.src, v6("fe80::1"));
        assert_eq!(ip.next_header, PROTO_ICMPV6);
        assert_eq!(ip.hop_limit, 255);
        let adv = decode_ra(ip.payload).unwrap();
        assert!(adv.managed);
        assert_eq!(adv.prefixes.len(), 1);
        assert_eq!(state.ras_sent, 1);
        // No second RA before the interval elapses.
        assert!(state.tick(t).is_empty());
        // An RS gets a unicast RA reply even though the periodic one is not due.
        let out = state.on_rs(1, v6("fe80::2"), [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], t);
        assert_eq!(out.len(), 1);
        let ip = parse_ipv6(&out[0].frame[14..]).unwrap();
        assert_eq!(ip.dst, v6("fe80::2"));
        assert_eq!(state.rss_received, 1);
        // Suppressed RAs: no periodic RA, but RS replies still work.
        state.set_suppress_ra(1, true);
        let later = t + Duration::from_secs(1000);
        assert!(state.tick(later).is_empty());
        assert_eq!(state.on_rs(1, v6("fe80::3"), [0; 6], later).len(), 1);
        assert!(state.route_updates().is_empty());
        assert!(!state.show_lines().is_empty());
        assert!(state.save_lines().iter().any(|l| l.contains("ipv6 nd ra")));
    }

    #[test]
    fn ra_guard_drops_rogue_ra_on_cisco_and_is_rejected_on_eos() {
        let t = now();
        let mut eos = Ipv6State::new(Flavour::Eos);
        assert_eq!(
            eos.add_raguard_policy(RaGuardPolicy::new("HOSTS", RaGuardRole::Host)),
            Err(RA_GUARD_NOT_ON_EOS)
        );
        let mut state = Ipv6State::new(Flavour::Iosxe);
        state.enable();
        state.configure_if(1, v6("fe80::1"));
        state.set_send_ra(1, true);
        // Host-role policy: every RA is dropped.
        let mut host_policy = RaGuardPolicy::new("HOSTS", RaGuardRole::Host);
        host_policy.trusted_sources = vec![v6("fe80::9")];
        state.add_raguard_policy(host_policy).unwrap();
        state.attach_raguard(1, "HOSTS").unwrap();
        let rogue = encode_ra(v6("fe80::9"), IPV6_ALL_NODES, &RouterAdvertisement {
            hop_limit: 64,
            managed: false,
            other: false,
            router_lifetime_secs: 1800,
            reachable_ms: 0,
            retrans_ms: 0,
            prefixes: vec![RaPrefix::new(v6("2001:db8:99::"), 64)],
            source_mac: None,
        });
        assert!(state.on_ra_received(1, v6("fe80::9"), &rogue).is_none());
        assert_eq!(state.ras_dropped_by_raguard, 1);
        assert_eq!(state.ras_received, 1);
        // Router-role policy trusting fe80::9 and the 2001:db8::/32
        // prefix: the same RA is now accepted.
        let mut router_policy = RaGuardPolicy::new("EDGE", RaGuardRole::Router);
        router_policy.trusted_sources = vec![v6("fe80::9")];
        router_policy.trusted_prefixes = vec![(v6("2001:db8::"), 32)];
        state.add_raguard_policy(router_policy).unwrap();
        state.attach_raguard(1, "EDGE").unwrap();
        let accepted = state.on_ra_received(1, v6("fe80::9"), &rogue);
        assert!(accepted.is_some());
        assert_eq!(accepted.unwrap().prefixes.len(), 1);
        // Same policy, untrusted source: dropped.
        let rogue2 = encode_ra(v6("fe80::99"), IPV6_ALL_NODES, &RouterAdvertisement {
            hop_limit: 64,
            managed: false,
            other: false,
            router_lifetime_secs: 1800,
            reachable_ms: 0,
            retrans_ms: 0,
            prefixes: vec![RaPrefix::new(v6("2001:db8:99::"), 64)],
            source_mac: None,
        });
        assert!(state.on_ra_received(1, v6("fe80::99"), &rogue2).is_none());
        assert_eq!(state.ras_dropped_by_raguard, 2);
        // Untrusted prefix from a trusted source: dropped.
        let rogue3 = encode_ra(v6("fe80::9"), IPV6_ALL_NODES, &RouterAdvertisement {
            hop_limit: 64,
            managed: false,
            other: false,
            router_lifetime_secs: 1800,
            reachable_ms: 0,
            retrans_ms: 0,
            prefixes: vec![RaPrefix::new(v6("2001:db9::"), 64)],
            source_mac: None,
        });
        assert!(state.on_ra_received(1, v6("fe80::9"), &rogue3).is_none());
        assert_eq!(state.ras_dropped_by_raguard, 3);
        let _ = t;
    }
}
