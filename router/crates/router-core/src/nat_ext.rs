//! NAT extensions — EOS dynamic NAT, twice NAT, VRF-aware NAT, NAT64.
//!
//! Extends [`crate::nat::NatState`] (the Phase 1 engine: IOS-XE static /
//! pool / PAT and EOS interface-applied statics). This module adds the
//! forms Phase 1 left out:
//!
//! - **EOS dynamic NAT** (verified in the v2 inventory, Drones Router
//!   Feature Inventory v2): `ip nat profile <name>` +
//!   `ip nat source dynamic <acl> … overload` +
//!   `ip nat service-profile <name>` — the dynamic overload form
//!   `nat.rs` records as NOT-FOUND in Phase 1. The service profile
//!   supplies the global (overload) address, exactly as the EOS
//!   dynamic form does: the profile binds an ACL to an egress
//!   interface whose address is overloaded.
//! - **Twice NAT**: an inside-source rewrite *and* an inside-destination
//!   rewrite applied in the same pass (Cisco `ip nat inside source
//!   static` + `ip nat inside destination static` on the same packet).
//! - **VRF-aware NAT**: one translation table per VRF, so the same
//!   inside-local address in two VRFs translates independently.
//! - **NAT64** (RFC 6146 stateful, RFC 6052 stateless prefix): the
//!   well-known prefix `64:ff9b::/96` (RFC 8215) for stateless
//!   translation, plus a stateful translation table backed by an IPv4
//!   pool with PAT ports.
//!
//! NOT IMPLEMENTED: **rotary NAT** — obsolete (Cisco removed the
//! `ip nat inside source list … rotary` form's use; load distribution
//! is done with pools / SLB now). See [`ROTARY_NOT_IMPLEMENTED`].
//!
//! REAL only: entries are created ONLY from real packets passed to
//! [`NatExtState::translate_out`] / [`NatExtState::translate_in`] /
//! [`NatExtState::translate_twice_out`] /
//! [`NatExtState::translate_twice_in`] and the NAT64 translators.
//! `show` output renders the tables only. No entry is ever invented.
//!
//! This module never references `crate::model::Router` (Phase 2 plan
//! §5). The coordinator keeps one `NatExtState` per router and calls
//! the `translate_*` methods from the forwarding path.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::nat::{
    NatEntry, DNS_TIMEOUT_SECS, ICMP_TIMEOUT_SECS, PAT_FIRST_PORT, PROTO_ICMP, PROTO_TCP,
    PROTO_UDP, TCP_TIMEOUT_SECS, UDP_TIMEOUT_SECS,
};
use crate::packet::{format_ip, format_ip6};

/// Rotary NAT is obsolete and NOT IMPLEMENTED: Cisco's rotary form
/// (`ip nat inside source list <acl> pool <pool> rotary`) distributed
/// connections across a pool by rotating the global address; pools
/// without `rotary` and PAT cover the same use. The CLI must reject
/// `rotary` with the flavour's invalid-input error.
pub const ROTARY_NOT_IMPLEMENTED: &str =
    "rotary NAT is obsolete and not implemented; use a pool or PAT overload instead";

/// Well-known NAT64 prefix `64:ff9b::/96` (RFC 8215), host-order `u128`.
pub const NAT64_WKP: u128 = 0x0064_ff9b_0000_0000_0000_0000_0000_0000;
/// NAT64 well-known prefix length (RFC 8215).
pub const NAT64_WKP_LEN: u8 = 96;

/// One EOS dynamic NAT profile: `ip nat profile <name>` + the
/// `ip nat source dynamic <acl> … overload` binding + the
/// `ip nat service-profile` that supplies the global address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EosNatProfile {
    /// Profile name (`ip nat profile <name>`).
    pub name: String,
    /// Source ACL name gating the dynamic translation (`None` = all).
    pub acl: Option<String>,
    /// `overload` (PAT) on this profile.
    pub overload: bool,
    /// Service-profile name (`ip nat service-profile <name>`).
    pub service_profile: Option<String>,
    /// Global address the profile overloads (the service profile's
    /// egress-interface address). `None` = profile not yet bound.
    pub global_address: Option<u32>,
}

impl EosNatProfile {
    /// Create a profile with no ACL gate and no service profile yet.
    pub fn new(name: &str) -> Self {
        EosNatProfile {
            name: name.to_string(),
            acl: None,
            overload: false,
            service_profile: None,
            global_address: None,
        }
    }
}

/// One twice-NAT rule: an inside-source rewrite and an
/// inside-destination rewrite that apply together. `inside_dst_local`
/// is the destination address as the inside host knows it; `inside_dst`
/// is the real outside address it maps to. `proto` restricts the rule
/// to one protocol (`None` = any).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TwiceNatRule {
    /// Inside source address (local view).
    pub inside_src: u32,
    /// Inside source address after translation (global view).
    pub inside_src_global: u32,
    /// Destination address as seen from inside (local view).
    pub inside_dst_local: u32,
    /// Real destination address (global view).
    pub inside_dst: u32,
    /// Protocol the rule applies to, or `None` for any.
    pub proto: Option<u8>,
}

/// One stateful NAT64 translation-table entry (RFC 6146 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nat64Entry {
    /// Inside IPv6 host address.
    pub v6: u128,
    /// IPv4 pool address assigned to it.
    pub v4: u32,
    /// Protocol (TCP/UDP/ICMP).
    pub proto: u8,
    /// Inside (IPv6-side) source port, 0 for ICMP.
    pub v6_port: u16,
    /// Translated (IPv4-side) source port, 0 for ICMP.
    pub v4_port: u16,
    /// Outside IPv4 peer address.
    pub peer_v4: u32,
    /// Outside peer port.
    pub peer_port: u16,
    /// When this entry expires (last-use + per-protocol timeout).
    pub expires: Instant,
}

/// Stateful NAT64 state (RFC 6146): the well-known prefix plus an
/// IPv4 pool and a translation table.
#[derive(Clone, Debug)]
pub struct Nat64State {
    /// Translation prefix (default the well-known prefix, RFC 8215).
    pub prefix: u128,
    /// IPv4 pool range for stateful translation.
    pub pool_start: u32,
    pub pool_end: u32,
    /// Next pool address to hand out (round-robin).
    pub pool_next: u32,
    /// Live stateful translation table.
    pub entries: Vec<Nat64Entry>,
    /// Per-protocol timeouts, seconds (same Cisco defaults as NAT44).
    pub tcp_timeout_secs: u64,
    pub udp_timeout_secs: u64,
    pub icmp_timeout_secs: u64,
}

impl Default for Nat64State {
    fn default() -> Self {
        Nat64State {
            prefix: NAT64_WKP,
            pool_start: 0,
            pool_end: 0,
            pool_next: 0,
            entries: Vec::new(),
            tcp_timeout_secs: TCP_TIMEOUT_SECS,
            udp_timeout_secs: UDP_TIMEOUT_SECS,
            icmp_timeout_secs: ICMP_TIMEOUT_SECS,
        }
    }
}

impl Nat64State {
    /// Create NAT64 state with the well-known prefix and no pool yet
    /// (stateful translation needs a pool — see
    /// [`NatExtState::set_nat64_pool`]).
    pub fn new() -> Self {
        Self::default()
    }

    /// Timeout for a protocol.
    pub fn timeout_for(&self, proto: u8) -> Duration {
        Duration::from_secs(match proto {
            PROTO_TCP => self.tcp_timeout_secs,
            PROTO_UDP => self.udp_timeout_secs,
            PROTO_ICMP => self.icmp_timeout_secs,
            _ => self.tcp_timeout_secs,
        })
    }
}

/// NAT-extension state for one router: EOS dynamic profiles, twice-NAT
/// rules, per-VRF translation tables, and NAT64.
#[derive(Debug)]
pub struct NatExtState {
    /// EOS dynamic NAT profiles, by name.
    pub profiles: Vec<EosNatProfile>,
    /// Per-VRF overload (PAT) global address: VRF name -> global IPv4.
    /// Set from the VRF's NAT configuration; the VRF's table lives in
    /// [`NatExtState::tables`].
    pub vrf_overload: HashMap<String, u32>,
    /// Per-VRF translation tables (VRF name -> entries). The
    /// `"default"` VRF is the global table.
    pub tables: HashMap<String, Vec<NatEntry>>,
    /// Twice-NAT rules (checked in order; first match wins).
    pub twice_rules: Vec<TwiceNatRule>,
    /// NAT64 state (prefix + pool + stateful table).
    pub nat64: Nat64State,
    /// Next PAT port to try per (global address, protocol), sequential
    /// from 1024 and collision-checked (each global address has its
    /// own 1024–65535 port space).
    pub next_pat_port: HashMap<(u32, u8), u16>,
    /// Per-protocol timeouts, seconds (Cisco defaults, configurable).
    pub tcp_timeout_secs: u64,
    pub udp_timeout_secs: u64,
    pub icmp_timeout_secs: u64,
    pub dns_timeout_secs: u64,
    /// Maximum entries per VRF table (`None` = unlimited).
    pub max_entries: Option<usize>,
    /// Statistics (real translated/dropped packets only).
    pub hits: u64,
    pub misses: u64,
    /// Peak table size across all VRFs (for `show` output).
    pub peak_translations: usize,
}

impl Default for NatExtState {
    fn default() -> Self {
        NatExtState {
            profiles: Vec::new(),
            vrf_overload: HashMap::new(),
            tables: HashMap::new(),
            twice_rules: Vec::new(),
            nat64: Nat64State::default(),
            next_pat_port: HashMap::new(),
            tcp_timeout_secs: TCP_TIMEOUT_SECS,
            udp_timeout_secs: UDP_TIMEOUT_SECS,
            icmp_timeout_secs: ICMP_TIMEOUT_SECS,
            dns_timeout_secs: DNS_TIMEOUT_SECS,
            max_entries: None,
            hits: 0,
            misses: 0,
            peak_translations: 0,
        }
    }
}

impl NatExtState {
    /// Create NAT-extension state with the Cisco default timeouts.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours this module serves: both (EOS dynamic form + the
    /// shared twice-NAT / VRF-NAT / NAT64 engines).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Add an EOS dynamic NAT profile (`ip nat profile <name>`).
    /// Returns false when a profile of that name already exists.
    pub fn add_profile(&mut self, profile: EosNatProfile) -> bool {
        if self.profiles.iter().any(|p| p.name == profile.name) {
            return false;
        }
        self.profiles.push(profile);
        true
    }

    /// Bind a profile to its dynamic form:
    /// `ip nat source dynamic <acl> … overload` with the
    /// service-profile's global address (`ip nat service-profile`).
    /// Returns false when no profile of that name exists.
    pub fn set_eos_dynamic(
        &mut self,
        profile_name: &str,
        acl: Option<&str>,
        overload: bool,
        service_profile: Option<&str>,
        global_address: u32,
    ) -> bool {
        let Some(p) = self
            .profiles
            .iter_mut()
            .find(|p| p.name == profile_name)
        else {
            return false;
        };
        p.acl = acl.map(str::to_string);
        p.overload = overload;
        p.service_profile = service_profile.map(str::to_string);
        p.global_address = Some(global_address);
        true
    }

    /// Set a per-VRF PAT overload address (`ip nat …` in a VRF).
    pub fn set_vrf_overload(&mut self, vrf: &str, global: u32) {
        self.vrf_overload.insert(vrf.to_string(), global);
    }

    /// Add a twice-NAT rule.
    pub fn add_twice_rule(&mut self, rule: TwiceNatRule) {
        if !self.twice_rules.contains(&rule) {
            self.twice_rules.push(rule);
        }
    }

    /// Set the NAT64 stateful pool (`nat64 … pool <start> <end>`).
    pub fn set_nat64_pool(&mut self, start: u32, end: u32) {
        self.nat64.pool_start = start;
        self.nat64.pool_end = end;
        self.nat64.pool_next = start;
    }

    /// Override the per-protocol timeouts (seconds).
    pub fn set_timeouts(&mut self, tcp: u64, udp: u64, icmp: u64, dns: u64) {
        self.tcp_timeout_secs = tcp;
        self.udp_timeout_secs = udp;
        self.icmp_timeout_secs = icmp;
        self.dns_timeout_secs = dns;
    }

    /// Timeout for a protocol (DNS is UDP/53 — the caller passes
    /// `is_dns = true` for that case).
    pub fn timeout_for(&self, proto: u8, is_dns: bool) -> Duration {
        let secs = match proto {
            PROTO_TCP => self.tcp_timeout_secs,
            PROTO_UDP => {
                if is_dns {
                    self.dns_timeout_secs
                } else {
                    self.udp_timeout_secs
                }
            }
            PROTO_ICMP => self.icmp_timeout_secs,
            _ => self.tcp_timeout_secs,
        };
        Duration::from_secs(secs)
    }

    /// Remove expired entries from every VRF table and the NAT64
    /// table (called from the 1 s tick).
    pub fn tick(&mut self, now: Instant) {
        for table in self.tables.values_mut() {
            table.retain(|e| e.is_static || e.expires > now);
        }
        self.nat64.entries.retain(|e| e.expires > now);
    }

    /// Number of live (unexpired) translations across all VRFs.
    pub fn active_count(&self, now: Instant) -> usize {
        self.tables
            .values()
            .flat_map(|t| t.iter())
            .filter(|e| e.is_static || e.expires > now)
            .count()
    }

    fn note_entry(&mut self) {
        let total: usize = self.tables.values().map(|t| t.len()).sum();
        if total > self.peak_translations {
            self.peak_translations = total;
        }
    }

    /// Allocate the next free PAT port for `global`/`proto` in one
    /// VRF table, sequential from 1024 and collision-checked.
    /// Returns `None` when all 1024–65535 are in use for that
    /// (global, protocol) pair. An associated function taking the
    /// port counters by reference (not a `&mut self` method) so
    /// callers can hold a table borrow while allocating.
    fn alloc_pat_port(
        table: &[NatEntry],
        global: u32,
        proto: u8,
        now: Instant,
        next_ports: &mut HashMap<(u32, u8), u16>,
    ) -> Option<u16> {
        let next = next_ports.entry((global, proto)).or_insert(PAT_FIRST_PORT);
        for _ in 0..(65535 - PAT_FIRST_PORT + 1) {
            let cand = *next;
            *next = if *next == 65535 {
                PAT_FIRST_PORT
            } else {
                *next + 1
            };
            let clash = table.iter().any(|e| {
                e.inside_global == global
                    && e.proto == proto
                    && e.global_port == cand
                    && (e.is_static || e.expires > now)
            });
            if !clash {
                return Some(cand);
            }
        }
        None
    }

    /// Translate an inside->outside packet in `vrf` (egress on an
    /// outside interface): rewrite `(src, sport)` to the global
    /// address/port, using the EOS dynamic profile (PAT overload) or
    /// the VRF's overload address.
    ///
    /// `acl_permitted` must be true when the packet matched the
    /// profile's source ACL; when an ACL is configured and the packet
    /// did not match, no dynamic entry is created. Returns the new
    /// `(src, sport)`, or `None` when no mapping applies.
    // 8 arguments is the natural translate signature (VRF + 5 packet
    // fields + ACL verdict + clock); grouping them would churn the
    // forwarder.
    #[allow(clippy::too_many_arguments)]
    pub fn translate_out(
        &mut self,
        vrf: &str,
        src: u32,
        dst: u32,
        proto: u8,
        sport: u16,
        dport: u16,
        acl_permitted: bool,
        now: Instant,
    ) -> Option<(u32, u16)> {
        let timeout = self.timeout_for(proto, dport == 53 || sport == 53);
        // 1. Existing dynamic entry in this VRF's table (refresh on use).
        if let Some(table) = self.tables.get_mut(vrf) {
            if let Some(e) = table.iter_mut().find(|e| {
                !e.is_static
                    && e.inside_local == src
                    && e.inside_port == sport
                    && e.proto == proto
                    && e.outside_global == dst
                    && e.expires > now
            }) {
                e.expires = now + timeout;
                e.hits += 1;
                self.hits += 1;
                return Some((e.inside_global, e.global_port));
            }
            if let Some(e) = table.iter_mut().find(|e| {
                !e.is_static
                    && e.inside_local == src
                    && e.inside_port == sport
                    && e.proto == proto
                    && e.expires > now
            }) {
                e.expires = now + timeout;
                e.hits += 1;
                self.hits += 1;
                return Some((e.inside_global, e.global_port));
            }
        }
        // 2. New dynamic entry — EOS profile overload first, then the
        //    VRF overload address.
        let global = self
            .profiles
            .iter()
            .find(|p| p.overload && p.global_address.is_some())
            .and_then(|p| {
                if p.acl.is_some() && !acl_permitted {
                    None
                } else {
                    p.global_address
                }
            })
            .or_else(|| self.vrf_overload.get(vrf).copied());
        let Some(global) = global else {
            self.misses += 1;
            return None;
        };
        if self.profiles.iter().any(|p| p.acl.is_some()) && !acl_permitted {
            self.misses += 1;
            return None;
        }
        if let Some(max) = self.max_entries {
            if self.active_count(now) >= max {
                self.misses += 1;
                return None;
            }
        }
        let table = self.tables.entry(vrf.to_string()).or_default();
        let gport = Self::alloc_pat_port(table, global, proto, now, &mut self.next_pat_port)?;
        let entry = NatEntry {
            inside_local: src,
            inside_global: global,
            outside_local: dst,
            outside_global: dst,
            proto,
            inside_port: sport,
            global_port: gport,
            outside_port: dport,
            expires: now + timeout,
            is_static: false,
            hits: 1,
        };
        table.push(entry);
        self.note_entry();
        self.hits += 1;
        Some((global, gport))
    }

    /// Translate an outside->inside packet in `vrf` (ingress on an
    /// outside interface): rewrite `(dst, dport)` back to the inside
    /// address/port. Returns the new `(dst, dport)`, or `None` when no
    /// table entry in this VRF matches.
    // 8 arguments is the natural translate signature (VRF + 5 packet
    // fields + clock); grouping them would churn the forwarder.
    #[allow(clippy::too_many_arguments)]
    pub fn translate_in(
        &mut self,
        vrf: &str,
        src: u32,
        dst: u32,
        proto: u8,
        sport: u16,
        dport: u16,
        now: Instant,
    ) -> Option<(u32, u16)> {
        let timeout = self.timeout_for(proto, sport == 53 || dport == 53);
        let Some(table) = self.tables.get_mut(vrf) else {
            self.misses += 1;
            return None;
        };
        if let Some(e) = table.iter_mut().find(|e| {
            !e.is_static
                && e.inside_global == dst
                && e.global_port == dport
                && e.proto == proto
                && e.expires > now
        }) {
            e.expires = now + timeout;
            e.hits += 1;
            self.hits += 1;
            return Some((e.inside_local, e.inside_port));
        }
        // Static VRF-table entry (e.g. recorded by twice NAT): the
        // mapping persists while its rule is configured, so it never
        // expires; the port is preserved (address-only translation).
        if let Some(e) = table.iter_mut().find(|e| {
            e.is_static && e.inside_global == dst && e.global_port == dport && e.proto == proto
        }) {
            e.hits += 1;
            self.hits += 1;
            return Some((e.inside_local, e.inside_port));
        }
        if proto == PROTO_ICMP {
            if let Some(e) = table.iter_mut().find(|e| {
                !e.is_static && e.inside_global == dst && e.proto == PROTO_ICMP && e.expires > now
            }) {
                e.expires = now + timeout;
                e.hits += 1;
                self.hits += 1;
                return Some((e.inside_local, 0));
            }
        }
        let _ = src;
        let _ = sport;
        self.misses += 1;
        None
    }

    /// Twice NAT, inside->outside: rewrite the source (inside-source
    /// rule) AND the destination (inside-destination rule) in the
    /// same pass. Returns `((new_src, new_sport), (new_dst, new_dport))`,
    /// or `None` when no twice-NAT rule matches this packet.
    ///
    /// The source rewrite is address-only (the rule's global address,
    /// port preserved) and is recorded as a static entry in this VRF's
    /// table — keyed by the rule's global address and the real
    /// destination — so the reply path
    /// ([`NatExtState::translate_twice_in`]) finds it. The destination
    /// rewrite is stateless (the rule itself is the mapping).
    // 8 arguments is the natural translate signature; see above.
    #[allow(clippy::too_many_arguments)]
    pub fn translate_twice_out(
        &mut self,
        vrf: &str,
        src: u32,
        dst: u32,
        proto: u8,
        sport: u16,
        dport: u16,
        acl_permitted: bool,
        now: Instant,
    ) -> Option<((u32, u16), (u32, u16))> {
        let _ = acl_permitted;
        let rule = *self.twice_rules.iter().find(|r| {
            r.inside_src == src
                && r.inside_dst_local == dst
                && (r.proto.is_none() || r.proto == Some(proto))
        })?;
        // Record the source rewrite as a static VRF-table entry so the
        // reply path can reverse it (see `translate_in`'s static
        // branch). The entry persists while the rule is configured.
        let timeout = self.timeout_for(proto, dport == 53 || sport == 53);
        let table = self.tables.entry(vrf.to_string()).or_default();
        if !table.iter().any(|e| {
            e.is_static
                && e.inside_local == src
                && e.inside_global == rule.inside_src_global
                && e.inside_port == sport
                && e.outside_global == rule.inside_dst
                && e.proto == proto
        }) {
            table.push(NatEntry {
                inside_local: src,
                inside_global: rule.inside_src_global,
                outside_local: rule.inside_dst,
                outside_global: rule.inside_dst,
                proto,
                inside_port: sport,
                global_port: sport,
                outside_port: dport,
                expires: now + timeout,
                is_static: true,
                hits: 1,
            });
            self.note_entry();
        }
        self.hits += 1;
        Some(((rule.inside_src_global, sport), (rule.inside_dst, dport)))
    }

    /// Twice NAT, outside->inside (reply path): undo both rewrites —
    /// the destination (global source of the original packet) back to
    /// the inside-local source, and the source (real outside address)
    /// back to the inside-local destination view.
    // 8 arguments is the natural translate signature; see above.
    #[allow(clippy::too_many_arguments)]
    pub fn translate_twice_in(
        &mut self,
        vrf: &str,
        src: u32,
        dst: u32,
        proto: u8,
        sport: u16,
        dport: u16,
        now: Instant,
    ) -> Option<((u32, u16), (u32, u16))> {
        // The reply's destination is the global source address; the
        // VRF table knows the inside-local source and port.
        let (isrc, isport) = self.translate_in(vrf, src, dst, proto, sport, dport, now)?;
        // The reply's source is the real outside address; the rule
        // maps it back to the inside-local destination view.
        let rule = *self.twice_rules.iter().find(|r| {
            r.inside_src == isrc
                && r.inside_dst == src
                && (r.proto.is_none() || r.proto == Some(proto))
        })?;
        Some(((rule.inside_dst_local, sport), (isrc, isport)))
    }

    // ---- NAT64 (RFC 6052 stateless, RFC 6146 stateful) -----------------

    /// Stateless NAT64 (RFC 6052 §2.2): embed an IPv4 address in the
    /// configured prefix (default the well-known prefix `64:ff9b::/96`,
    /// RFC 8215). Pure function.
    pub fn nat64_stateless_v4_to_v6(&self, v4: u32) -> u128 {
        self.nat64.prefix | u128::from(v4)
    }

    /// Stateless NAT64, reverse (RFC 6052 §2.2): extract the IPv4
    /// address from an IPv6 address in the prefix. Returns `None`
    /// when the address is outside the prefix.
    pub fn nat64_stateless_v6_to_v4(&self, v6: u128) -> Option<u32> {
        let mask: u128 = if NAT64_WKP_LEN >= 128 {
            u128::MAX
        } else {
            u128::MAX << (128 - NAT64_WKP_LEN)
        };
        if v6 & mask != self.nat64.prefix & mask {
            return None;
        }
        Some((v6 & 0xffff_ffff) as u32)
    }

    /// Stateful NAT64, IPv6 -> IPv4 (RFC 6146 §3.2): the inside IPv6
    /// source is translated to a pool IPv4 address + PAT port, and the
    /// destination (an IPv6 address embedding the real IPv4 peer in
    /// the well-known prefix) is translated to that IPv4 peer.
    /// Returns `(src_v4, sport_v4, dst_v4, dport)` — the destination
    /// port is unchanged. Returns `None` when no pool is configured,
    /// the destination is outside the prefix, or the pool is
    /// exhausted.
    // 7 arguments is the natural translate signature; see above.
    #[allow(clippy::too_many_arguments)]
    pub fn nat64_translate_out6(
        &mut self,
        v6src: u128,
        v6dst: u128,
        proto: u8,
        sport: u16,
        dport: u16,
        now: Instant,
    ) -> Option<(u32, u16, u32, u16)> {
        let dst_v4 = self.nat64_stateless_v6_to_v4(v6dst)?;
        // Existing stateful entry (refresh on use).
        let timeout = self.nat64.timeout_for(proto);
        if let Some(e) = self.nat64.entries.iter_mut().find(|e| {
            e.v6 == v6src && e.v6_port == sport && e.proto == proto && e.peer_v4 == dst_v4 && e.expires > now
        }) {
            e.expires = now + timeout;
            return Some((e.v4, e.v4_port, e.peer_v4, e.peer_port));
        }
        // New entry: pool address + PAT port.
        if self.nat64.pool_start == 0 || self.nat64.pool_end < self.nat64.pool_start {
            return None;
        }
        let count = self
            .nat64
            .pool_end
            .wrapping_sub(self.nat64.pool_start)
            .wrapping_add(1);
        let mut pool_addr = None;
        for _ in 0..count {
            let cand = self.nat64.pool_next;
            self.nat64.pool_next = if self.nat64.pool_next >= self.nat64.pool_end {
                self.nat64.pool_start
            } else {
                self.nat64.pool_next + 1
            };
            let in_use = self
                .nat64
                .entries
                .iter()
                .any(|e| e.v4 == cand && e.proto == proto && e.expires > now);
            if !in_use {
                pool_addr = Some(cand);
                break;
            }
        }
        let pool_addr = pool_addr?;
        // PAT port, collision-checked within the NAT64 table (each
        // pool address has its own port space, like NAT44).
        let next = self
            .next_pat_port
            .entry((pool_addr, proto))
            .or_insert(PAT_FIRST_PORT);
        let mut gport = None;
        for _ in 0..(65535 - PAT_FIRST_PORT + 1) {
            let cand = *next;
            *next = if *next == 65535 {
                PAT_FIRST_PORT
            } else {
                *next + 1
            };
            let clash = self.nat64.entries.iter().any(|e| {
                e.v4 == pool_addr && e.proto == proto && e.v4_port == cand && e.expires > now
            });
            if !clash {
                gport = Some(cand);
                break;
            }
        }
        let gport = gport?;
        self.nat64.entries.push(Nat64Entry {
            v6: v6src,
            v4: pool_addr,
            proto,
            v6_port: sport,
            v4_port: gport,
            peer_v4: dst_v4,
            peer_port: dport,
            expires: now + timeout,
        });
        self.hits += 1;
        Some((pool_addr, gport, dst_v4, dport))
    }

    /// Stateful NAT64, IPv4 -> IPv6 (RFC 6146 §3.2, reply path): the
    /// IPv4 destination (a pool address + PAT port) maps back to the
    /// inside IPv6 host, and the IPv4 source maps to the well-known
    /// prefix embedding of the peer. Returns
    /// `(src_v6, sport, dst_v6, dport)`. Returns `None` when no
    /// stateful entry matches.
    pub fn nat64_translate_in4(
        &mut self,
        v4src: u32,
        v4dst: u32,
        proto: u8,
        _sport: u16,
        dport: u16,
        now: Instant,
    ) -> Option<(u128, u16, u128, u16)> {
        // The reply's source port is the entry's peer port, not the
        // packet's source port (`_sport` is unused); the entry is
        // keyed by the pool address + PAT port.
        let src_v6 = self.nat64_stateless_v4_to_v6(v4src);
        let timeout = self.nat64.timeout_for(proto);
        let e = self.nat64.entries.iter_mut().find(|e| {
            e.v4 == v4dst && e.v4_port == dport && e.proto == proto && e.peer_v4 == v4src && e.expires > now
        })?;
        e.expires = now + timeout;
        Some((src_v6, e.peer_port, e.v6, e.v6_port))
    }

    /// `show ip nat translations` lines for the extension tables,
    /// from the tables only (per VRF, then NAT64).
    pub fn show_lines(&self, now: Instant) -> Vec<String> {
        let mut lines = vec![
            "Pro Inside global      Inside local       Outside local      Outside global  VRF"
                .to_string(),
        ];
        let mut vrfs: Vec<&String> = self.tables.keys().collect();
        vrfs.sort();
        for vrf in vrfs {
            let mut entries: Vec<&NatEntry> = self.tables[vrf]
                .iter()
                .filter(|e| e.is_static || e.expires > now)
                .collect();
            entries.sort_by_key(|e| (e.proto, e.inside_local, e.inside_port));
            for e in entries {
                let proto = match e.proto {
                    PROTO_TCP => "tcp",
                    PROTO_UDP => "udp",
                    PROTO_ICMP => "icmp",
                    _ => "---",
                };
                lines.push(format!(
                    "{proto:<4}{:<19}{:<19}{:<19}{:<19}{vrf}",
                    format!("{}:{}", format_ip(e.inside_global), e.global_port),
                    format!("{}:{}", format_ip(e.inside_local), e.inside_port),
                    format!("{}:{}", format_ip(e.outside_local), e.outside_port),
                    format!("{}:{}", format_ip(e.outside_global), e.outside_port),
                ));
            }
        }
        if !self.nat64.entries.is_empty() {
            lines.push(format!(
                "NAT64 (prefix {}/{}): {} stateful entries",
                format_ip6(self.nat64.prefix),
                NAT64_WKP_LEN,
                self.nat64
                    .entries
                    .iter()
                    .filter(|e| e.expires > now)
                    .count()
            ));
            let mut entries: Vec<&Nat64Entry> = self
                .nat64
                .entries
                .iter()
                .filter(|e| e.expires > now)
                .collect();
            entries.sort_by_key(|e| (e.proto, e.v6, e.v6_port));
            for e in entries {
                let proto = match e.proto {
                    PROTO_TCP => "tcp",
                    PROTO_UDP => "udp",
                    PROTO_ICMP => "icmp",
                    _ => "---",
                };
                lines.push(format!(
                    "{proto} {}:{} -> {}:{}  peer {}:{}",
                    format_ip6(e.v6),
                    e.v6_port,
                    format_ip(e.v4),
                    e.v4_port,
                    format_ip(e.peer_v4),
                    e.peer_port
                ));
            }
        }
        lines.push(format!(
            "Hits: {}  Misses: {}  Active: {}  Peak: {}",
            self.hits,
            self.misses,
            self.active_count(now),
            self.peak_translations
        ));
        lines
    }

    /// `save_lines` for `show running-config` (NAT-extension section
    /// only). EOS dynamic form, twice-NAT rules, VRF overloads and the
    /// NAT64 pool render as real commands; rotary NAT is never
    /// rendered (it is not implemented).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for p in &self.profiles {
            lines.push(format!("ip nat profile {}", p.name));
            if let Some(acl) = &p.acl {
                let mut line = format!("ip nat source dynamic {} access-list {}", p.name, acl);
                if p.overload {
                    line.push_str(" overload");
                }
                lines.push(line);
            } else if p.overload {
                lines.push(format!("ip nat source dynamic {} overload", p.name));
            }
            if let Some(sp) = &p.service_profile {
                lines.push(format!("ip nat service-profile {}", sp));
            }
        }
        for (vrf, global) in &self.vrf_overload {
            lines.push(format!(
                "ip nat vrf {} overload {}",
                vrf,
                format_ip(*global)
            ));
        }
        for r in &self.twice_rules {
            let proto = match r.proto {
                Some(PROTO_TCP) => " tcp",
                Some(PROTO_UDP) => " udp",
                Some(PROTO_ICMP) => " icmp",
                _ => "",
            };
            lines.push(format!(
                "ip nat twice{} {} {} {} {}",
                proto,
                format_ip(r.inside_src),
                format_ip(r.inside_src_global),
                format_ip(r.inside_dst_local),
                format_ip(r.inside_dst)
            ));
        }
        if self.nat64.pool_start != 0 {
            lines.push(format!(
                "nat64 pool {} {}",
                format_ip(self.nat64.pool_start),
                format_ip(self.nat64.pool_end)
            ));
            lines.push(format!(
                "nat64 prefix {}/{}",
                format_ip6(self.nat64.prefix),
                NAT64_WKP_LEN
            ));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn ip6(s: &str) -> u128 {
        crate::packet::parse_ip6(s).unwrap()
    }

    fn now() -> Instant {
        Instant::now()
    }

    #[test]
    fn eos_dynamic_overload_pat() {
        let mut nat = NatExtState::new();
        nat.add_profile(EosNatProfile::new("DYN"));
        assert!(nat.set_eos_dynamic("DYN", Some("10"), true, Some("SP1"), ip("203.0.113.1")));
        let t = now();
        let a = nat
            .translate_out("default", ip("10.0.0.1"), ip("198.51.100.7"), PROTO_TCP, 50000, 80, true, t)
            .unwrap();
        let b = nat
            .translate_out("default", ip("10.0.0.2"), ip("198.51.100.7"), PROTO_TCP, 50000, 80, true, t)
            .unwrap();
        assert_eq!(a, (ip("203.0.113.1"), 1024));
        assert_eq!(b, (ip("203.0.113.1"), 1025));
        // Reverse works.
        assert_eq!(
            nat.translate_in("default", ip("198.51.100.7"), ip("203.0.113.1"), PROTO_TCP, 80, 1024, t)
                .unwrap(),
            (ip("10.0.0.1"), 50000)
        );
        // ACL did not permit: no entry.
        assert!(nat
            .translate_out("default", ip("10.0.0.3"), ip("198.51.100.7"), PROTO_TCP, 50001, 80, false, t)
            .is_none());
        // Unknown profile: set fails.
        assert!(!nat.set_eos_dynamic("NOPE", None, true, None, ip("203.0.113.9")));
        // save_lines renders the EOS dynamic form.
        let lines = nat.save_lines();
        assert!(lines.iter().any(|l| l == "ip nat profile DYN"));
        assert!(lines
            .iter()
            .any(|l| l == "ip nat source dynamic DYN access-list 10 overload"));
        assert!(lines.iter().any(|l| l == "ip nat service-profile SP1"));
    }

    #[test]
    fn twice_nat_double_rewrite_both_directions() {
        let mut nat = NatExtState::new();
        nat.add_twice_rule(TwiceNatRule {
            inside_src: ip("10.0.0.1"),
            inside_src_global: ip("203.0.113.1"),
            inside_dst_local: ip("192.0.2.5"),
            inside_dst: ip("198.51.100.5"),
            proto: None,
        });
        let t = now();
        // Inside -> outside: BOTH ends rewritten in the same pass.
        let ((nsrc, nsport), (ndst, ndport)) = nat
            .translate_twice_out("default", ip("10.0.0.1"), ip("192.0.2.5"), PROTO_TCP, 50000, 80, true, t)
            .unwrap();
        assert_eq!((nsrc, nsport), (ip("203.0.113.1"), 50000));
        assert_eq!((ndst, ndport), (ip("198.51.100.5"), 80));
        // Reply: both rewrites undone.
        let ((rsrc, rsport), (rdst, rdport)) = nat
            .translate_twice_in("default", ip("198.51.100.5"), ip("203.0.113.1"), PROTO_TCP, 80, 50000, t)
            .unwrap();
        assert_eq!((rsrc, rsport), (ip("192.0.2.5"), 80));
        assert_eq!((rdst, rdport), (ip("10.0.0.1"), 50000));
        // No rule matches a different destination: nothing translated.
        assert!(nat
            .translate_twice_out("default", ip("10.0.0.1"), ip("192.0.2.9"), PROTO_TCP, 50001, 80, true, t)
            .is_none());
    }

    #[test]
    fn vrf_nat_tables_are_independent() {
        let mut nat = NatExtState::new();
        nat.set_vrf_overload("RED", ip("203.0.113.10"));
        nat.set_vrf_overload("BLUE", ip("203.0.113.20"));
        let t = now();
        // Same inside-local address in two VRFs -> different globals.
        let red = nat
            .translate_out("RED", ip("10.0.0.1"), ip("198.51.100.7"), PROTO_TCP, 50000, 80, true, t)
            .unwrap();
        let blue = nat
            .translate_out("BLUE", ip("10.0.0.1"), ip("198.51.100.7"), PROTO_TCP, 50000, 80, true, t)
            .unwrap();
        assert_eq!(red, (ip("203.0.113.10"), 1024));
        assert_eq!(blue, (ip("203.0.113.20"), 1024));
        // Reverse in each VRF finds its own host (same global port,
        // different VRF table).
        assert_eq!(
            nat.translate_in("RED", ip("198.51.100.7"), ip("203.0.113.10"), PROTO_TCP, 80, 1024, t)
                .unwrap(),
            (ip("10.0.0.1"), 50000)
        );
        assert_eq!(
            nat.translate_in("BLUE", ip("198.51.100.7"), ip("203.0.113.20"), PROTO_TCP, 80, 1024, t)
                .unwrap(),
            (ip("10.0.0.1"), 50000)
        );
        // A VRF with no overload configured translates nothing.
        assert!(nat
            .translate_out("GREEN", ip("10.0.0.1"), ip("198.51.100.7"), PROTO_TCP, 50000, 80, true, t)
            .is_none());
        assert_eq!(nat.active_count(t), 2);
    }

    #[test]
    fn nat64_stateless_prefix_round_trip() {
        let nat = NatExtState::new();
        assert_eq!(nat.nat64.prefix, NAT64_WKP);
        let v6 = nat.nat64_stateless_v4_to_v6(ip("192.0.2.33"));
        assert_eq!(v6, ip6("64:ff9b::192.0.2.33"));
        assert_eq!(nat.nat64_stateless_v6_to_v4(v6), Some(ip("192.0.2.33")));
        // Outside the prefix: no translation.
        assert_eq!(nat.nat64_stateless_v6_to_v4(ip6("2001:db8::1")), None);
    }

    #[test]
    fn nat64_stateful_v6_to_v4_and_back() {
        let mut nat = NatExtState::new();
        // No pool yet: stateful translation refuses honestly.
        let t = now();
        assert!(nat
            .nat64_translate_out6(
                ip6("2001:db8::10"),
                ip6("64:ff9b::c000:0201"),
                PROTO_TCP,
                40000,
                80,
                t
            )
            .is_none());
        nat.set_nat64_pool(ip("203.0.113.100"), ip("203.0.113.101"));
        let out = nat
            .nat64_translate_out6(
                ip6("2001:db8::10"),
                ip6("64:ff9b::c000:0201"),
                PROTO_TCP,
                40000,
                80,
                t,
            )
            .unwrap();
        assert_eq!(out, (ip("203.0.113.100"), 1024, ip("192.0.2.1"), 80));
        // Reply path: IPv4 -> IPv6 restores both ends.
        let back = nat
            .nat64_translate_in4(ip("192.0.2.1"), ip("203.0.113.100"), PROTO_TCP, 80, 1024, t)
            .unwrap();
        assert_eq!(
            back,
            (
                ip6("64:ff9b::c000:0201"),
                80,
                ip6("2001:db8::10"),
                40000
            )
        );
        // Destination outside the well-known prefix: no translation.
        assert!(nat
            .nat64_translate_out6(
                ip6("2001:db8::10"),
                ip6("2001:db8::99"),
                PROTO_TCP,
                40001,
                80,
                t
            )
            .is_none());
        assert_eq!(nat.nat64.entries.len(), 1);
    }

    #[test]
    fn nat_ext_entries_expire_and_show_is_real() {
        let mut nat = NatExtState::new();
        nat.set_vrf_overload("default", ip("203.0.113.1"));
        let t = now();
        nat.translate_out("default", ip("10.0.0.1"), ip("198.51.100.7"), PROTO_UDP, 50000, 53, true, t)
            .unwrap();
        // DNS (UDP/53) uses the 60 s DNS timeout.
        assert_eq!(nat.active_count(t + Duration::from_secs(59)), 1);
        assert_eq!(nat.active_count(t + Duration::from_secs(61)), 0);
        nat.tick(t + Duration::from_secs(61));
        assert!(nat.tables["default"].is_empty());
        // show_lines renders only live entries.
        nat.translate_out("default", ip("10.0.0.1"), ip("198.51.100.7"), PROTO_TCP, 50000, 80, true, t)
            .unwrap();
        let lines = nat.show_lines(t);
        assert!(lines.iter().any(|l| l.contains("203.0.113.1:1024")));
        assert!(lines.iter().any(|l| l.contains("10.0.0.1:50000")));
    }

    #[test]
    fn rotary_nat_is_not_implemented() {
        assert!(ROTARY_NOT_IMPLEMENTED.contains("obsolete"));
        assert!(ROTARY_NOT_IMPLEMENTED.contains("not implemented"));
        // The extension state has no rotary configuration at all.
        let nat = NatExtState::new();
        assert!(nat.save_lines().iter().all(|l| !l.contains("rotary")));
    }

    #[test]
    fn nat_ext_flavours_both() {
        assert_eq!(
            NatExtState::flavours(),
            &[Flavour::Eos, Flavour::Iosxe]
        );
    }
}
