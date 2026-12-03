//! NAT — static + dynamic PAT translating REAL forwarded packets.
//!
//! References:
//! - Cisco IOS XE NAT command reference, `ip nat translation`
//!   (timeout defaults): `tcp-timeout` 86,400 s (24 h), `udp-timeout`
//!   **300 s (5 min)**, `dns-timeout` 60 s, `icmp-timeout` 60 s,
//!   `syn-timeout` 60 s, `finrst-timeout` 60 s, plain `timeout`
//!   86,400 s. These were verified against the Cisco command reference
//!   (secondary sources agree); the brief's "60 s UDP" figure is
//!   WRONG — 60 s is DNS/ICMP, not UDP. The code therefore uses
//!   300 s for UDP and every timeout is configurable via the
//!   `*_timeout_secs` fields / `set_timeouts`.
//! - Cisco IOS XE NAT: `ip nat inside` / `ip nat outside` on
//!   interfaces; `ip nat inside source static <in> <out>` (incl. the
//!   `tcp <in> <port> <out> <port>` form); `ip nat pool …` +
//!   `ip nat inside source list <acl> pool <pool>` /
//!   `… interface <if> overload` (PAT).
//! - Arista EOS (fidelity-matrix §4 / eos-router.md): interface-applied
//!   NAT — `ip nat source static <in> <out>` on the egress interface;
//!   `ip nat pool …` + `range …`; **no Cisco-style dynamic/PAT
//!   overload form was found in the EOS docs** (NOT-FOUND), so the
//!   EOS dynamic form is NOT IMPLEMENTED here: EOS static entries
//!   are supported (recorded with the applying interface), EOS
//!   pool/overload is rejected by the CLI via the feature registry.
//!   The shared translation table below supports both flavours'
//!   static forms; dynamic PAT is the IOS-XE form only.
//!
//! REAL only: entries are created ONLY from real forwarded packets
//! passed to [`NatState::translate_out`] / [`NatState::translate_in`]
//! (or the packet-byte wrappers [`NatState::translate_packet_out`] /
//! [`NatState::translate_packet_in`]); `show` output is rendered from
//! the table only. No entry is ever invented, and no packet is
//! translated without a matching static rule, pool, or overload
//! configuration.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::{format_ip, ip_checksum, transport_checksum};

/// Default TCP translation timeout, seconds (Cisco default 86,400 = 24 h).
pub const TCP_TIMEOUT_SECS: u64 = 86_400;
/// Default UDP translation timeout, seconds (Cisco default 300 = 5 min).
/// NOT 60 s: 60 s is the DNS/ICMP timeout (see module docs).
pub const UDP_TIMEOUT_SECS: u64 = 300;
/// Default ICMP translation timeout, seconds (Cisco default 60).
pub const ICMP_TIMEOUT_SECS: u64 = 60;
/// Default DNS translation timeout, seconds (Cisco default 60).
pub const DNS_TIMEOUT_SECS: u64 = 60;
/// First PAT port allocated (Cisco PAT uses 1024–65535).
pub const PAT_FIRST_PORT: u16 = 1024;

/// IP protocol numbers used by NAT.
pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

/// One live translation-table entry.
///
/// `inside_local`/`inside_global` are the inside host's real and
/// translated addresses; `outside_local`/`outside_global` are the
/// outside peer as seen inside / as it really is (they differ only
/// when outside (destination) NAT is configured).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatEntry {
    pub inside_local: u32,
    pub inside_global: u32,
    pub outside_local: u32,
    pub outside_global: u32,
    pub proto: u8,
    /// Inside (local) source port, 0 for ICMP/static address-only.
    pub inside_port: u16,
    /// Translated (global) source port, 0 for ICMP/static address-only.
    pub global_port: u16,
    /// Outside peer port.
    pub outside_port: u16,
    /// When this entry expires (last-use + per-protocol timeout).
    pub expires: Instant,
    /// True for a static mapping (never expires while configured).
    pub is_static: bool,
    /// Packets translated through this entry.
    pub hits: u64,
}

/// A dynamic NAT pool: a contiguous range of global addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NatPool {
    pub name: String,
    pub start: u32,
    pub end: u32,
    /// Next address to hand out (round-robin within the range).
    pub next: u32,
}

impl NatPool {
    /// Create a pool over the inclusive range `start..=end`.
    pub fn new(name: &str, start: u32, end: u32) -> Self {
        NatPool {
            name: name.to_string(),
            start,
            end,
            next: start,
        }
    }

    /// Hand out the next free address in the pool, skipping addresses
    /// already in use by `in_use`. Returns `None` when exhausted.
    pub fn alloc(&mut self, in_use: &[u32]) -> Option<u32> {
        let count = self.end.wrapping_sub(self.start).wrapping_add(1);
        for _ in 0..count {
            let cand = self.next;
            self.next = if self.next >= self.end {
                self.start
            } else {
                self.next + 1
            };
            if !in_use.contains(&cand) {
                return Some(cand);
            }
        }
        None
    }
}

/// NAT state for one router (one VRF — the `default` VRF in v1; the
/// CLI/forwarding layer keeps one `NatState` per VRF if VRF NAT is
/// ever added).
#[derive(Debug)]
pub struct NatState {
    /// Static address mappings, `inside -> global` (DESIGN.md §9).
    /// Applies to both flavours; EOS entries additionally record
    /// their applying interface in [`NatState::static_if`].
    pub static_map: Vec<(u32, u32)>,
    /// Static port mappings: (inside ip, inside port, global ip,
    /// global port, proto) — IOS-XE `ip nat inside source static
    /// tcp <in> <port> <out> <port>`.
    pub static_port_map: Vec<(u32, u16, u32, u16, u8)>,
    /// EOS interface-applied statics: inside ip -> egress interface
    /// index the `ip nat source static` line was applied on.
    pub static_if: HashMap<u32, usize>,
    /// Dynamic NAT pools, by name.
    pub pools: Vec<NatPool>,
    /// Name of the pool used for dynamic (non-overload) NAT, if any.
    pub dynamic_pool: Option<String>,
    /// PAT (overload) enabled, with the global address to overload.
    pub overload: bool,
    pub overload_global: Option<u32>,
    /// ACL name gating dynamic/PAT translations (IOS-XE
    /// `ip nat inside source list <acl> …`). The ACL itself is
    /// evaluated by the caller (`acl::check`); NAT stores only the
    /// name, and the caller must pass `acl_permitted = true` only
    /// when the packet matched the list. `None` = no ACL gate.
    pub overload_acl: Option<String>,
    /// Live translation table.
    pub translations: Vec<NatEntry>,
    /// Per-protocol timeouts, seconds (Cisco defaults, configurable).
    pub tcp_timeout_secs: u64,
    pub udp_timeout_secs: u64,
    pub icmp_timeout_secs: u64,
    pub dns_timeout_secs: u64,
    /// Maximum table entries (`ip nat translation max-entries`);
    /// `None` = unlimited (Cisco default).
    pub max_entries: Option<usize>,
    /// Next PAT port to try (sequential from 1024, collision-checked).
    pub next_pat_port: u16,
    /// Statistics (real translated/dropped packets only).
    pub hits: u64,
    pub misses: u64,
    /// Peak table size (for `show ip nat statistics`).
    pub peak_translations: usize,
}

impl Default for NatState {
    fn default() -> Self {
        NatState {
            static_map: Vec::new(),
            static_port_map: Vec::new(),
            static_if: HashMap::new(),
            pools: Vec::new(),
            dynamic_pool: None,
            overload: false,
            overload_global: None,
            overload_acl: None,
            translations: Vec::new(),
            tcp_timeout_secs: TCP_TIMEOUT_SECS,
            udp_timeout_secs: UDP_TIMEOUT_SECS,
            icmp_timeout_secs: ICMP_TIMEOUT_SECS,
            dns_timeout_secs: DNS_TIMEOUT_SECS,
            max_entries: None,
            next_pat_port: PAT_FIRST_PORT,
            hits: 0,
            misses: 0,
            peak_translations: 0,
        }
    }
}

impl NatState {
    /// Create NAT state with the Cisco default timeouts.
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the per-protocol timeouts (seconds), e.g. from
    /// `ip nat translation tcp-timeout <n>` / `udp-timeout <n>` /
    /// `icmp-timeout <n>` / `dns-timeout <n>`.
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

    /// Add an IOS-XE global static mapping
    /// (`ip nat inside source static <inside> <global>`).
    pub fn add_static(&mut self, inside: u32, global: u32) {
        if !self.static_map.contains(&(inside, global)) {
            self.static_map.push((inside, global));
        }
    }

    /// Add an EOS interface-applied static mapping
    /// (`ip nat source static <inside> <global>` on interface
    /// `if_index`). The mapping itself is the same table entry as
    /// the IOS-XE form; the interface is recorded so `show` can
    /// report the applying interface (EOS `show ip nat translation`
    /// has an `Intf` column).
    pub fn add_eos_static(&mut self, inside: u32, global: u32, if_index: usize) {
        self.add_static(inside, global);
        self.static_if.insert(inside, if_index);
    }

    /// Remove a static mapping. Returns true if one was removed.
    pub fn remove_static(&mut self, inside: u32) -> bool {
        let before = self.static_map.len();
        self.static_map.retain(|(i, _)| *i != inside);
        self.static_if.remove(&inside);
        self.static_port_map.retain(|(i, _, _, _, _)| *i != inside);
        before != self.static_map.len()
    }

    /// Add an IOS-XE static port mapping
    /// (`ip nat inside source static tcp|udp <in> <iport> <out> <oport>`).
    pub fn add_static_port(&mut self, inside: u32, iport: u16, global: u32, oport: u16, proto: u8) {
        let key = (inside, iport, global, oport, proto);
        if !self.static_port_map.contains(&key) {
            self.static_port_map.push(key);
        }
    }

    /// Add a pool (`ip nat pool <name> <start> <end> …`).
    pub fn add_pool(&mut self, name: &str, start: u32, end: u32) {
        if self.pools.iter().any(|p| p.name == name) {
            return;
        }
        self.pools.push(NatPool::new(name, start, end));
    }

    /// Configure dynamic NAT from a pool
    /// (`ip nat inside source list <acl> pool <pool>`).
    pub fn set_dynamic_pool(&mut self, pool: &str, acl: Option<&str>) {
        self.dynamic_pool = Some(pool.to_string());
        self.overload_acl = acl.map(str::to_string);
    }

    /// Configure PAT overload
    /// (`ip nat inside source list <acl> interface <if> overload`),
    /// overloading the given global (interface) address.
    pub fn set_overload(&mut self, global: u32, acl: Option<&str>) {
        self.overload = true;
        self.overload_global = Some(global);
        self.overload_acl = acl.map(str::to_string);
    }

    /// Remove expired entries (called from the 1 s tick).
    pub fn expire(&mut self, now: Instant) {
        self.translations.retain(|e| e.is_static || e.expires > now);
    }

    /// Number of live (unexpired) translations at `now`.
    pub fn active_count(&self, now: Instant) -> usize {
        self.translations
            .iter()
            .filter(|e| e.is_static || e.expires > now)
            .count()
    }

    fn note_entry(&mut self) {
        if self.translations.len() > self.peak_translations {
            self.peak_translations = self.translations.len();
        }
    }

    /// Allocate the next free PAT port for `global`/`proto`,
    /// sequential from 1024 and collision-checked against the live
    /// table. Returns `None` when all 1024–65535 are in use.
    pub fn alloc_pat_port(&mut self, global: u32, proto: u8, now: Instant) -> Option<u16> {
        for _ in 0..(65535 - PAT_FIRST_PORT + 1) {
            let cand = self.next_pat_port;
            self.next_pat_port = if self.next_pat_port == 65535 {
                PAT_FIRST_PORT
            } else {
                self.next_pat_port + 1
            };
            let clash = self.translations.iter().any(|e| {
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

    /// Translate an inside->outside packet (egress on an outside
    /// interface): rewrite `(src, sport)` to the global address/port.
    ///
    /// `acl_permitted` must be true when the packet matched the
    /// configured source list; when a list is configured and the
    /// packet did not match, the caller must pass false and no
    /// dynamic entry is created (static entries are not ACL-gated).
    /// Returns the new `(src, sport)`, or `None` when no mapping
    /// applies (packet is not translated — the forwarder drops it
    /// or forwards it untranslated per its own policy; NAT itself
    /// never invents a mapping).
    // 8 arguments is the natural translate signature (5 packet fields
    // + ACL verdict + clock); grouping them would churn the forwarder.
    #[allow(clippy::too_many_arguments)]
    pub fn translate_out(
        &mut self,
        src: u32,
        dst: u32,
        proto: u8,
        sport: u16,
        dport: u16,
        acl_permitted: bool,
        now: Instant,
    ) -> Option<(u32, u16)> {
        // 1. Static port mapping (most specific).
        if let Some((_, _, g, gp, _)) = self
            .static_port_map
            .iter()
            .find(|(i, ip, _, _, p)| *i == src && *ip == sport && *p == proto)
            .copied()
        {
            self.hits += 1;
            return Some((g, gp));
        }
        // 2. Static address mapping (address-only; port unchanged).
        if let Some((_, g)) = self.static_map.iter().find(|(i, _)| *i == src).copied() {
            self.hits += 1;
            let timeout = self.timeout_for(proto, dport == 53 || sport == 53);
            if let Some(e) = self
                .translations
                .iter_mut()
                .find(|e| e.inside_local == src && e.outside_global == dst && e.proto == proto)
            {
                e.expires = now + timeout;
                e.hits += 1;
            } else {
                self.translations.push(NatEntry {
                    inside_local: src,
                    inside_global: g,
                    outside_local: dst,
                    outside_global: dst,
                    proto,
                    inside_port: sport,
                    global_port: sport,
                    outside_port: dport,
                    expires: now + self.timeout_for(proto, dport == 53 || sport == 53),
                    is_static: true,
                    hits: 1,
                });
                self.note_entry();
            }
            return Some((g, sport));
        }
        // 3. Existing dynamic entry (refresh on use).
        let timeout = self.timeout_for(proto, dport == 53 || sport == 53);
        if let Some(e) = self.translations.iter_mut().find(|e| {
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
            let out = (e.inside_global, e.global_port);
            return Some(out);
        }
        if let Some(e) = self.translations.iter_mut().find(|e| {
            !e.is_static
                && e.inside_local == src
                && e.inside_port == sport
                && e.proto == proto
                && e.expires > now
        }) {
            // Same inside flow to a different outside peer: reuse the
            // global port (PAT binding is per inside flow, not per peer).
            e.expires = now + timeout;
            e.hits += 1;
            self.hits += 1;
            return Some((e.inside_global, e.global_port));
        }
        // 4. New dynamic entry — only with an ACL permit when a list
        //    is configured, and only while under max-entries.
        if self.overload_acl.is_some() && !acl_permitted {
            self.misses += 1;
            return None;
        }
        if let Some(max) = self.max_entries {
            if self.active_count(now) >= max {
                self.misses += 1;
                return None;
            }
        }
        if self.overload {
            let global = self.overload_global?;
            let gport = self.alloc_pat_port(global, proto, now)?;
            let entry = NatEntry {
                inside_local: src,
                inside_global: global,
                outside_local: dst,
                outside_global: dst,
                proto,
                inside_port: sport,
                global_port: gport,
                outside_port: dport,
                expires: now + self.timeout_for(proto, dport == 53 || sport == 53),
                is_static: false,
                hits: 1,
            };
            self.translations.push(entry);
            self.note_entry();
            self.hits += 1;
            return Some((global, gport));
        }
        if let Some(pool_name) = self.dynamic_pool.clone() {
            let in_use: Vec<u32> = self
                .translations
                .iter()
                .filter(|e| e.expires > now)
                .map(|e| e.inside_global)
                .collect();
            let pool = self.pools.iter_mut().find(|p| p.name == pool_name)?;
            let global = pool.alloc(&in_use)?;
            let entry = NatEntry {
                inside_local: src,
                inside_global: global,
                outside_local: dst,
                outside_global: dst,
                proto,
                inside_port: sport,
                global_port: sport,
                outside_port: dport,
                expires: now + self.timeout_for(proto, dport == 53 || sport == 53),
                is_static: false,
                hits: 1,
            };
            self.translations.push(entry);
            self.note_entry();
            self.hits += 1;
            return Some((global, sport));
        }
        self.misses += 1;
        None
    }

    /// Translate an outside->inside packet (ingress on an outside
    /// interface): rewrite `(dst, dport)` — the packet's destination
    /// — back to the inside address/port. `dst`/`dport` are the
    /// packet's current (global) destination. Returns the new
    /// `(dst, dport)`, or `None` when no table entry matches (the
    /// packet is not for a translated host).
    pub fn translate_in(
        &mut self,
        src: u32,
        dst: u32,
        proto: u8,
        sport: u16,
        dport: u16,
        now: Instant,
    ) -> Option<(u32, u16)> {
        // Static port mapping, reverse.
        if let Some((i, ip, _, _, _)) = self
            .static_port_map
            .iter()
            .find(|(_, _, g, gp, p)| *g == dst && *gp == dport && *p == proto)
            .copied()
        {
            self.hits += 1;
            return Some((i, ip));
        }
        // Static address mapping, reverse.
        if let Some((i, _)) = self.static_map.iter().find(|(_, g)| *g == dst).copied() {
            self.hits += 1;
            return Some((i, dport));
        }
        // Dynamic entry, reverse (global port is the key).
        let timeout = self.timeout_for(proto, sport == 53 || dport == 53);
        if let Some(e) = self.translations.iter_mut().find(|e| {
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
        // ICMP: match by inside global address when the port is 0
        // (echo id is carried in the ICMP payload, not a port).
        if proto == PROTO_ICMP {
            let timeout = self.timeout_for(proto, false);
            if let Some(e) = self.translations.iter_mut().find(|e| {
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

    /// Rewrite a real IPv4 packet in place for the inside->outside
    /// direction: parse the header, call [`NatState::translate_out`],
    /// rewrite the source address/port and recompute the IPv4 and
    /// TCP/UDP checksums. Returns true when the packet was
    /// translated; false leaves the packet untouched.
    pub fn translate_packet_out(
        &mut self,
        pkt: &mut [u8],
        acl_permitted: bool,
        now: Instant,
    ) -> bool {
        let Some((src, dst, proto, sport, dport, ihl)) = parse_ipv4_transport(pkt) else {
            return false;
        };
        let Some((nsrc, nsport)) =
            self.translate_out(src, dst, proto, sport, dport, acl_permitted, now)
        else {
            return false;
        };
        rewrite_ipv4_src(pkt, ihl, nsrc, nsport, proto);
        true
    }

    /// Rewrite a real IPv4 packet in place for the outside->inside
    /// direction (see [`NatState::translate_packet_out`]).
    pub fn translate_packet_in(&mut self, pkt: &mut [u8], now: Instant) -> bool {
        let Some((src, dst, proto, sport, dport, ihl)) = parse_ipv4_transport(pkt) else {
            return false;
        };
        let Some((ndst, ndport)) = self.translate_in(src, dst, proto, sport, dport, now) else {
            return false;
        };
        rewrite_ipv4_dst(pkt, ihl, ndst, ndport, proto);
        true
    }

    /// `show ip nat translations` lines, from the table only.
    /// IOS-XE column order: `Pro Inside global Inside local
    /// Outside local Outside global`.
    pub fn translation_lines(&self, now: Instant) -> Vec<String> {
        let mut lines = vec![
            "Pro Inside global      Inside local       Outside local      Outside global"
                .to_string(),
        ];
        let mut entries: Vec<&NatEntry> = self
            .translations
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
            let ig = format!("{}:{}", format_ip(e.inside_global), e.global_port);
            let il = format!("{}:{}", format_ip(e.inside_local), e.inside_port);
            let ol = format!("{}:{}", format_ip(e.outside_local), e.outside_port);
            let og = format!("{}:{}", format_ip(e.outside_global), e.outside_port);
            lines.push(format!("{proto:<4}{ig:<19}{il:<19}{ol:<19}{og}"));
        }
        // Static mappings with no live entry yet are still real
        // configuration, but per the REAL rule they are NOT shown as
        // translations until a packet creates an entry — the table
        // above is the whole truth.
        lines
    }

    /// `show ip nat statistics` lines, from real counters only.
    pub fn statistics_lines(&self, now: Instant) -> Vec<String> {
        let mut lines = vec![
            format!("Total active translations: {}", self.active_count(now)),
            format!("Peak translations: {}", self.peak_translations),
            format!("Hits: {}  Misses: {}", self.hits, self.misses),
        ];
        for p in &self.pools {
            lines.push(format!(
                "Pool {}: {} - {}",
                p.name,
                format_ip(p.start),
                format_ip(p.end)
            ));
        }
        if self.overload {
            lines.push(format!(
                "Overload (PAT) enabled, global address: {}",
                self.overload_global
                    .map(format_ip)
                    .unwrap_or_else(|| "-".to_string())
            ));
        }
        lines
    }

    /// `save_lines` for `show running-config` (NAT section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (i, g) in &self.static_map {
            if let Some(if_idx) = self.static_if.get(i) {
                lines.push(format!(
                    "! EOS interface-applied static (interface index {if_idx}): ip nat source static {} {}",
                    format_ip(*i),
                    format_ip(*g)
                ));
            } else {
                lines.push(format!(
                    "ip nat inside source static {} {}",
                    format_ip(*i),
                    format_ip(*g)
                ));
            }
        }
        for (i, ip, g, gp, proto) in &self.static_port_map {
            let p = match *proto {
                PROTO_TCP => "tcp",
                PROTO_UDP => "udp",
                _ => "tcp",
            };
            lines.push(format!(
                "ip nat inside source static {p} {} {ip} {} {gp}",
                format_ip(*i),
                format_ip(*g)
            ));
        }
        for p in &self.pools {
            lines.push(format!(
                "ip nat pool {} {} {} netmask 255.255.255.0",
                p.name,
                format_ip(p.start),
                format_ip(p.end)
            ));
        }
        if self.overload {
            if let Some(g) = self.overload_global {
                lines.push(format!(
                    "ip nat inside source list {} interface overload ! global {}",
                    self.overload_acl.clone().unwrap_or_default(),
                    format_ip(g)
                ));
            }
        }
        lines
    }
}

/// Parse an IPv4 packet's (src, dst, proto, sport, dport, header_len).
/// Returns `None` for a short/non-IPv4 packet or a non-TCP/UDP/ICMP
/// packet. Ports are 0 for ICMP.
fn parse_ipv4_transport(pkt: &[u8]) -> Option<(u32, u32, u8, u16, u16, usize)> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if pkt.len() < ihl || ihl < 20 {
        return None;
    }
    let src = u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
    let dst = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
    let proto = pkt[9];
    let (sport, dport) = match proto {
        PROTO_TCP | PROTO_UDP => {
            if pkt.len() < ihl + 4 {
                return None;
            }
            (
                u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]),
                u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]),
            )
        }
        PROTO_ICMP => (0, 0),
        _ => return None,
    };
    Some((src, dst, proto, sport, dport, ihl))
}

/// Rewrite the IPv4 source address/port in place and fix checksums.
fn rewrite_ipv4_src(pkt: &mut [u8], ihl: usize, nsrc: u32, nsport: u16, proto: u8) {
    pkt[12..16].copy_from_slice(&nsrc.to_be_bytes());
    if proto == PROTO_TCP || proto == PROTO_UDP {
        pkt[ihl..ihl + 2].copy_from_slice(&nsport.to_be_bytes());
        fix_transport_checksum(pkt, ihl, proto);
    }
    fix_ip_checksum(pkt, ihl);
}

/// Rewrite the IPv4 destination address/port in place and fix checksums.
fn rewrite_ipv4_dst(pkt: &mut [u8], ihl: usize, ndst: u32, ndport: u16, proto: u8) {
    pkt[16..20].copy_from_slice(&ndst.to_be_bytes());
    if proto == PROTO_TCP || proto == PROTO_UDP {
        pkt[ihl + 2..ihl + 4].copy_from_slice(&ndport.to_be_bytes());
        fix_transport_checksum(pkt, ihl, proto);
    }
    fix_ip_checksum(pkt, ihl);
}

fn fix_ip_checksum(pkt: &mut [u8], ihl: usize) {
    pkt[10] = 0;
    pkt[11] = 0;
    let c = ip_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&c.to_be_bytes());
}

fn fix_transport_checksum(pkt: &mut [u8], ihl: usize, proto: u8) {
    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let payload_len = total.saturating_sub(ihl).min(pkt.len().saturating_sub(ihl));
    if payload_len < 4 {
        return;
    }
    let (src, dst) = (
        u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]),
        u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]),
    );
    let off = match proto {
        PROTO_TCP => 16,
        PROTO_UDP => 6,
        _ => return,
    };
    if payload_len <= off + 1 {
        return;
    }
    let mut payload = pkt[ihl..ihl + payload_len].to_vec();
    payload[off] = 0;
    payload[off + 1] = 0;
    let c = transport_checksum(src, dst, proto, &payload);
    // UDP checksum 0 means "not computed" on the wire; a computed
    // 0 is transmitted as 0xffff (RFC 768).
    let c = if proto == PROTO_UDP && c == 0 {
        0xffff
    } else {
        c
    };
    pkt[ihl + off..ihl + off + 2].copy_from_slice(&c.to_be_bytes());
}

/// Build a minimal real IPv4/TCP packet (test/helper use): header +
/// TCP header with correct checksums, no options, no payload.
pub fn build_ipv4_tcp(src: u32, dst: u32, sport: u16, dport: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_TCP;
    pkt[12..16].copy_from_slice(&src.to_be_bytes());
    pkt[16..20].copy_from_slice(&dst.to_be_bytes());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[32] = 0x50; // data offset 5
    pkt[33] = 0x02; // SYN
    fix_ip_checksum(&mut pkt, 20);
    fix_transport_checksum(&mut pkt, 20, PROTO_TCP);
    pkt
}

/// Build a minimal real IPv4/UDP packet (test/helper use).
pub fn build_ipv4_udp(src: u32, dst: u32, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total = 20 + 8 + payload.len();
    let mut pkt = vec![0u8; total];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&1u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_UDP;
    pkt[12..16].copy_from_slice(&src.to_be_bytes());
    pkt[16..20].copy_from_slice(&dst.to_be_bytes());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    fix_ip_checksum(&mut pkt, 20);
    fix_transport_checksum(&mut pkt, 20, PROTO_UDP);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{format_ip, parse_ip};
    use std::time::Duration;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn now() -> Instant {
        Instant::now()
    }

    #[test]
    fn nat_timeouts_match_cisco_defaults() {
        // Verified against the Cisco `ip nat translation` command
        // reference: TCP 86400, UDP 300, ICMP 60, DNS 60.
        // (The brief's "60 s UDP" is the DNS/ICMP value, not UDP.)
        let n = NatState::new();
        assert_eq!(n.tcp_timeout_secs, 86_400);
        assert_eq!(n.udp_timeout_secs, 300);
        assert_eq!(n.icmp_timeout_secs, 60);
        assert_eq!(n.dns_timeout_secs, 60);
    }

    #[test]
    fn nat_static_translates_real_packet_and_back() {
        let mut nat = NatState::new();
        nat.add_static(ip("192.168.1.50"), ip("203.0.113.10"));
        let t = now();
        // Real IPv4/TCP packet, inside -> outside.
        let mut pkt = build_ipv4_tcp(ip("192.168.1.50"), ip("198.51.100.7"), 49200, 80);
        assert!(nat.translate_packet_out(&mut pkt, true, t));
        assert_eq!(
            u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]),
            ip("203.0.113.10")
        );
        assert_eq!(u16::from_be_bytes([pkt[20], pkt[21]]), 49200);
        // A real table entry exists.
        assert_eq!(nat.translations.len(), 1);
        assert_eq!(nat.translations[0].inside_local, ip("192.168.1.50"));
        assert_eq!(nat.translations[0].inside_global, ip("203.0.113.10"));
        // Reverse translation on the reply packet.
        let mut reply = build_ipv4_tcp(ip("198.51.100.7"), ip("203.0.113.10"), 80, 49200);
        assert!(nat.translate_packet_in(&mut reply, t));
        assert_eq!(
            u32::from_be_bytes([reply[16], reply[17], reply[18], reply[19]]),
            ip("192.168.1.50")
        );
        assert_eq!(u16::from_be_bytes([reply[22], reply[23]]), 49200);
        // Checksums are valid after rewriting.
        assert_eq!(ip_checksum(&reply[..20]), 0);
    }

    #[test]
    fn nat_static_port_mapping() {
        let mut nat = NatState::new();
        nat.add_static_port(ip("192.168.1.50"), 443, ip("203.0.113.5"), 443, PROTO_TCP);
        let t = now();
        let out = nat
            .translate_out(
                ip("192.168.1.50"),
                ip("198.51.100.7"),
                PROTO_TCP,
                443,
                8443,
                true,
                t,
            )
            .unwrap();
        assert_eq!(out, (ip("203.0.113.5"), 443));
        let back = nat
            .translate_in(
                ip("198.51.100.7"),
                ip("203.0.113.5"),
                PROTO_TCP,
                8443,
                443,
                t,
            )
            .unwrap();
        assert_eq!(back, (ip("192.168.1.50"), 443));
    }

    #[test]
    fn nat_pat_allocates_sequential_collision_checked_ports() {
        let mut nat = NatState::new();
        nat.set_overload(ip("203.0.113.1"), Some("1"));
        let t = now();
        let a = nat
            .translate_out(
                ip("192.168.1.10"),
                ip("198.51.100.7"),
                PROTO_TCP,
                50000,
                80,
                true,
                t,
            )
            .unwrap();
        let b = nat
            .translate_out(
                ip("192.168.1.11"),
                ip("198.51.100.7"),
                PROTO_TCP,
                50000,
                80,
                true,
                t,
            )
            .unwrap();
        assert_eq!(a, (ip("203.0.113.1"), 1024));
        assert_eq!(b, (ip("203.0.113.1"), 1025));
        assert_ne!(a.1, b.1);
        // Reverse works for both flows.
        assert_eq!(
            nat.translate_in(
                ip("198.51.100.7"),
                ip("203.0.113.1"),
                PROTO_TCP,
                80,
                1024,
                t
            )
            .unwrap(),
            (ip("192.168.1.10"), 50000)
        );
        assert_eq!(
            nat.translate_in(
                ip("198.51.100.7"),
                ip("203.0.113.1"),
                PROTO_TCP,
                80,
                1025,
                t
            )
            .unwrap(),
            (ip("192.168.1.11"), 50000)
        );
        // Same inside host, same flow: same global port reused.
        let a2 = nat
            .translate_out(
                ip("192.168.1.10"),
                ip("198.51.100.8"),
                PROTO_TCP,
                50000,
                443,
                true,
                t,
            )
            .unwrap();
        assert_eq!(a2.1, 1024);
    }

    #[test]
    fn nat_pat_acl_gate_and_no_config_means_no_translation() {
        let mut nat = NatState::new();
        nat.set_overload(ip("203.0.113.1"), Some("1"));
        let t = now();
        // ACL did not permit: no entry, no translation.
        assert!(nat
            .translate_out(
                ip("192.168.1.10"),
                ip("198.51.100.7"),
                PROTO_TCP,
                50000,
                80,
                false,
                t
            )
            .is_none());
        assert!(nat.translations.is_empty());
        // No NAT configured at all: nothing translated.
        let mut bare = NatState::new();
        assert!(bare
            .translate_out(
                ip("192.168.1.10"),
                ip("198.51.100.7"),
                PROTO_TCP,
                50000,
                80,
                true,
                t
            )
            .is_none());
    }

    #[test]
    fn nat_dynamic_pool_allocates_addresses() {
        let mut nat = NatState::new();
        nat.add_pool("PUB", ip("203.0.113.10"), ip("203.0.113.11"));
        nat.set_dynamic_pool("PUB", None);
        let t = now();
        let a = nat
            .translate_out(
                ip("192.168.1.10"),
                ip("198.51.100.7"),
                PROTO_TCP,
                50000,
                80,
                true,
                t,
            )
            .unwrap();
        let b = nat
            .translate_out(
                ip("192.168.1.11"),
                ip("198.51.100.7"),
                PROTO_TCP,
                50001,
                80,
                true,
                t,
            )
            .unwrap();
        assert_ne!(a.0, b.0);
        // Pool exhausted: third host gets nothing (no invented address).
        assert!(nat
            .translate_out(
                ip("192.168.1.12"),
                ip("198.51.100.7"),
                PROTO_TCP,
                50002,
                80,
                true,
                t
            )
            .is_none());
    }

    #[test]
    fn nat_udp_entry_expires_after_300s_tcp_after_24h() {
        let mut nat = NatState::new();
        nat.set_overload(ip("203.0.113.1"), None);
        let t = now();
        nat.translate_out(
            ip("192.168.1.10"),
            ip("198.51.100.7"),
            PROTO_UDP,
            50000,
            53,
            true,
            t,
        )
        .unwrap();
        // DNS (UDP/53) uses the 60 s DNS timeout.
        assert_eq!(nat.active_count(t + Duration::from_secs(59)), 1);
        assert_eq!(nat.active_count(t + Duration::from_secs(61)), 0);
        nat.translate_out(
            ip("192.168.1.10"),
            ip("198.51.100.7"),
            PROTO_UDP,
            50001,
            1234,
            true,
            t,
        )
        .unwrap();
        assert_eq!(nat.active_count(t + Duration::from_secs(299)), 1);
        assert_eq!(nat.active_count(t + Duration::from_secs(301)), 0);
        nat.translate_out(
            ip("192.168.1.10"),
            ip("198.51.100.7"),
            PROTO_TCP,
            50000,
            80,
            true,
            t,
        )
        .unwrap();
        assert_eq!(nat.active_count(t + Duration::from_secs(86_399)), 1);
        assert_eq!(nat.active_count(t + Duration::from_secs(86_401)), 0);
    }

    #[test]
    fn nat_show_comes_from_table_only() {
        let mut nat = NatState::new();
        nat.add_static(ip("192.168.1.50"), ip("203.0.113.10"));
        let t = now();
        // No packet yet: no translation line (config alone is not a
        // translation).
        assert_eq!(nat.translation_lines(t).len(), 1); // header only
        nat.translate_out(
            ip("192.168.1.50"),
            ip("198.51.100.7"),
            PROTO_TCP,
            49200,
            80,
            true,
            t,
        );
        let lines = nat.translation_lines(t);
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("203.0.113.10:49200"));
        assert!(lines[1].contains("192.168.1.50:49200"));
        let _ = format_ip(ip("10.0.0.1"));
    }

    #[test]
    fn nat_eos_static_records_interface() {
        let mut nat = NatState::new();
        nat.add_eos_static(ip("10.24.1.10"), ip("168.32.14.15"), 6);
        assert_eq!(nat.static_if.get(&ip("10.24.1.10")), Some(&6));
        let t = now();
        assert_eq!(
            nat.translate_out(
                ip("10.24.1.10"),
                ip("198.51.100.7"),
                PROTO_TCP,
                40000,
                80,
                true,
                t
            )
            .unwrap()
            .0,
            ip("168.32.14.15")
        );
    }
}
