//! Phase 2 wiring area W4 overlays (mpbgp, mpls, sr, srv6, vxlan, tunnel).
//!
//! Wiring contract (see `phase2_wire.rs`): every hook returns `None` /
//! `false` / empty for anything this area does not own. CLI commands
//! must be byte-faithful per flavour (v2 inventory) and gated on the
//! feature flag (`rt.features.is_enabled("<id>")`); `show` renders
//! real state only; `save_lines` must round-trip through `load_config`.
//! Pure Rust, libc only, no new crates. REAL or NOT IMPLEMENTED only.
//!
//! Design notes (W4 integration):
//! - The BGP address-family submode is `Mode::BgpAf(asn)` (Phase 1),
//!   which carries only the ASN, and `MpBgpState` has no "current AF"
//!   field. The current AF is therefore derived from the session
//!   history: the most recent `address-family ...` line before a
//!   mode-exit line (`router bgp`, `exit-address-family`, `exit`,
//!   `end`, `configure terminal`). History is pushed before dispatch
//!   (`cli.rs`), so the scan is per-session and needs no new state.
//!   The same history-scan pattern resolves the current BGP VRF (under
//!   `router bgp`), the current MPLS VRF (global `vrf` line), the
//!   current VXLAN VNI (`vxlan vni` line) and the current SR-TE policy.
//!   A proper `current_af` field on `MpBgpState` is requested as a
//!   shared-file change (see the coordinator report); the scan is the
//!   working implementation until then.
//! - `interface Tunnel<n>` / `interface Vxlan1` / `interface nve1`
//!   need a `Mode::Tunnel` / `Mode::Vxlan` variant that does not exist
//!   in the foundation. The submode parsers are provided here as
//!   `tunnel_if_hook` / `vxlan_if_hook` (ready to plug into the mode
//!   dispatch) and tested directly; until the coordinator adds the
//!   modes, `interface Tunnel<n>` etc. return the flavour invalid
//!   error honestly (Phase 1 `cmd_interface`).
//! - Enable verbs with no engine-visible state of their own
//!   (`segment-routing mpls`, `mpls traffic-eng tunnels`,
//!   `ip nhrp map multicast dynamic`, `bgp default ipv4-unicast`,
//!   `vxlan udp-port 4789`) are accepted when they are part of a
//!   supported feature's standard config; the durable state is the
//!   following configuration line (SRGB, RSVP LSPs, NHRP entries).
//!   Anything that would change per-peer/per-AF forwarding state with
//!   no backing field in the module (`neighbor ... send-community`,
//!   `neighbor ... default-originate` / `maximum-routes` in an MP AF)
//!   is rejected with an honest `% ... not implemented` line instead
//!   of being accepted and dropped (configured-not-operational is
//!   banned). A `send-community` field on `MpPeer` is requested as a
//!   shared-file change.
//! - UNVERIFIED-DEFAULTs honoured here: LDP hello 5 / hold 15
//!   (secondary-only, module constants); SRv6 GIB 0x0001-0xDFFF / LIB
//!   0xE000-0xFFFF (secondary, RFC 9603 text); SRGB has NO default
//!   (errors until configured); Cisco `segment-routing srv6` CLI form
//!   is UNVERIFIED (used as documented, flagged in the report).
//! - NI (never faked): RPKI/origin-validation, BMP, MVPN SAFI,
//!   VPLS, Flex-Algo, TI-LFA, DCI as a distinct feature, IPsec/IKEv2/
//!   ESP (`tunnel protection ipsec` is rejected honestly; the tunnel
//!   stays unencrypted), DMVPN on EOS (EOS gets GRE only).
//! - MPLS label stacks on the wire use the module's own codec
//!   convention (`sr.rs` `impose_stack`/`parse_stack`: label in bits
//!   31-12, bottom-of-stack in bit 0). NOTE: that puts BoS in bit 0,
//!   while RFC 3032 puts it in bit 8 (TTL in bits 7-0); the frame hook
//!   follows the module codec so it interoperates with the modules,
//!   and the deviation is flagged for the coordinator.

use std::time::{Duration, Instant};

use crate::cli::{Mode, Session};
use crate::dataplane::Io;
use crate::model::{Route, Route6, Router};
use crate::mpbgp::{AddressFamily, ExtendedCommunity, MpPath, RouteDistinguisher, VpnNlri};
use crate::mpls::{LdpHello, LdpLabelMapping, RsvpMessage, LDP_PORT};
use crate::packet::{
    build_eth, build_ipv4, parse_ipv4, parse_ipv6, EthFrame, Ipv4Packet, Ipv6Packet,
};
use crate::phase2_common::{Route6Update, RouteUpdate};
use crate::phase2_wire::ForwardAction;
use crate::srv6::{Srh, Srv6Behaviour};
use crate::tunnel::{GreHeader, NhrpPacket};
use crate::vxlan::{FloodMode, VXLAN_PORT};

/// IPv4 protocol number for GRE (RFC 2784).
const PROTO_GRE: u8 = 47;
/// IPv4 protocol number for RSVP (RFC 2205).
const PROTO_RSVP: u8 = 46;
/// EtherType for MPLS unicast (RFC 3032).
const ETHERTYPE_MPLS_UNICAST: u16 = 0x8847;
/// EtherType for MPLS multicast (RFC 3032).
const ETHERTYPE_MPLS_MULTICAST: u16 = 0x8848;
/// IPv4 EtherType.
const ETHERTYPE_IPV4: u16 = 0x0800;
/// IPv6 EtherType.
const ETHERTYPE_IPV6: u16 = 0x86dd;
/// LDP link-Hello multicast group (RFC 5036 §2.5.2): 224.0.0.2.
const LDP_HELLO_MCAST: u32 = 0xe000_0002;
/// Ethernet multicast MAC for 224.0.0.2.
const LDP_HELLO_MAC: [u8; 6] = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x02];
/// GRE protocol type for NHRP (RFC 2332).
const GRE_PROTO_NHRP: u16 = 0x2001;
/// GRE protocol type for IPv4.
const GRE_PROTO_IPV4: u16 = 0x0800;
/// IPv6 next-header value for the Routing header (RFC 8200).
const IPV6_NH_ROUTING: u8 = 43;

// ---------------------------------------------------------------------------
// Small parsing helpers
// ---------------------------------------------------------------------------

/// Parse a decimal `u32` (rejects empty / trailing junk via `str::parse`).
fn parse_u32(s: &str) -> Option<u32> {
    s.parse().ok()
}

/// Parse a decimal `u16`.
fn parse_u16(s: &str) -> Option<u16> {
    s.parse().ok()
}

/// Parse `a.b.c.d/len` (EOS CIDR form).
fn parse_cidr(s: &str) -> Option<(u32, u8)> {
    let (ip, len) = s.split_once('/')?;
    let ip = crate::parse_ip(ip)?;
    let len: u8 = len.parse().ok()?;
    if len > 32 {
        return None;
    }
    Some((ip, len))
}

/// Parse an `ip address` argument list: `ip/len` or `ip mask`.
/// Returns `(ip, len)`.
fn parse_addr_args(args: &[&str]) -> Option<(u32, u8)> {
    if args.len() == 1 {
        parse_cidr(args[0])
    } else if args.len() == 2 {
        let ip = crate::parse_ip(args[0])?;
        let mask = crate::parse_ip(args[1])?;
        Some((ip, mask_len(mask)?))
    } else {
        None
    }
}

/// Prefix length for a contiguous netmask, or `None` for a bad mask.
fn mask_len(mask: u32) -> Option<u8> {
    if mask == 0 {
        return Some(0);
    }
    let mut len = 0u8;
    let mut seen_zero = false;
    for i in (0..32).rev() {
        let bit = (mask >> i) & 1 == 1;
        if bit {
            if seen_zero {
                return None;
            }
            len += 1;
        } else {
            seen_zero = true;
        }
    }
    Some(len)
}

/// Parse an IPv6 address in colon-hex form (with `::` compression),
/// or a bare 32-hex-digit string (the module save form, no colons).
/// Returns the address in host order.
fn parse_ipv6_text(s: &str) -> Option<u128> {
    if !s.contains(':') {
        // Bare hex (module save form, e.g. `20010db80000...`).
        if s.len() > 32 || s.is_empty() || !s.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        return u128::from_str_radix(s, 16).ok();
    }
    // Colon form, with at most one `::`.
    let (head, tail) = match s.split_once("::") {
        Some((h, t)) => {
            if t.contains("::") {
                return None;
            }
            (h, Some(t))
        }
        None => (s, None),
    };
    let parse_groups = |part: &str| -> Option<Vec<u16>> {
        if part.is_empty() {
            return Some(Vec::new());
        }
        part.split(':')
            .map(|g| u16::from_str_radix(g, 16).ok())
            .collect()
    };
    let head_g = parse_groups(head)?;
    let tail_g = match tail {
        Some(t) => parse_groups(t)?,
        None => Vec::new(),
    };
    let mut groups = [0u16; 8];
    if tail.is_some() {
        if head_g.len() + tail_g.len() > 7 {
            return None;
        }
        let zeros = 8 - head_g.len() - tail_g.len();
        let mut i = 0;
        for g in &head_g {
            groups[i] = *g;
            i += 1;
        }
        i += zeros;
        for g in &tail_g {
            groups[i] = *g;
            i += 1;
        }
    } else {
        if head_g.len() != 8 {
            return None;
        }
        groups.copy_from_slice(&head_g);
    }
    let mut out: u128 = 0;
    for g in groups {
        out = (out << 16) | g as u128;
    }
    Some(out)
}

/// Parse `prefix/len` for IPv6 (colon form or bare hex).
fn parse_cidr6(s: &str) -> Option<(u128, u8)> {
    let (ip, len) = s.split_once('/')?;
    let ip = parse_ipv6_text(ip)?;
    let len: u8 = len.parse().ok()?;
    if len > 128 {
        return None;
    }
    Some((ip, len))
}

/// Parse a MAC address in colon form (`aa:bb:cc:dd:ee:ff`).
fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

/// Render a MAC address in colon form.
fn fmt_mac(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":")
}

/// Parse a route distinguisher `admin:assigned`: `65001:100` (type 0,
/// 2-byte AS), `10.0.0.1:100` (type 1, IPv4 admin), `131072:100`
/// (type 2, 4-byte AS). NOTE: the module `save_lines` render a type-1
/// RD admin as a bare decimal u32, which is indistinguishable from a
/// type-2 RD on reload; only type-0 RDs round-trip exactly (see the
/// coordinator report).
fn parse_rd(s: &str) -> Option<RouteDistinguisher> {
    let (admin_s, assigned_s) = s.split_once(':')?;
    let assigned: u32 = assigned_s.parse().ok()?;
    if admin_s.contains('.') {
        let admin = crate::parse_ip(admin_s)?;
        return Some(RouteDistinguisher::ipv4(admin, assigned as u16));
    }
    let admin: u32 = admin_s.parse().ok()?;
    if admin <= 0xffff {
        Some(RouteDistinguisher::as2(admin as u16, assigned))
    } else {
        Some(RouteDistinguisher::as4(admin, assigned as u16))
    }
}

/// Parse a route-target / extended community: `65001:100` (RT form)
/// or 16 hex chars (the module save form, raw 8 bytes).
fn parse_ext_community(s: &str) -> Option<ExtendedCommunity> {
    if let Some((a, b)) = s.split_once(':') {
        let asn: u16 = a.parse().ok()?;
        let num: u32 = b.parse().ok()?;
        return Some(ExtendedCommunity::route_target(asn, num));
    }
    if s.len() == 16 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut bytes = [0u8; 8];
        for i in 0..8 {
            bytes[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(ExtendedCommunity(bytes));
    }
    None
}

/// Parse an MP-BGP address family from CLI words: `vpnv4 [unicast]`,
/// `vpnv6 [unicast]`, `evpn`, `l2vpn evpn`, `flowspec [unicast]`,
/// `link-state`, `ipv4 unicast|multicast`, `ipv6 unicast`, or the
/// numeric save form `AFI SAFI`. Returns `None` on bad input.
fn parse_af(words: &[&str]) -> Option<AddressFamily> {
    if words.is_empty() {
        return None;
    }
    // Numeric save form: `address-family <afi> <safi>`.
    if let (Some(afi), Some(safi)) = (
        words.first().and_then(|w| w.parse::<u16>().ok()),
        words.get(1).and_then(|w| w.parse::<u8>().ok()),
    ) {
        if words.len() == 2 {
            return Some(AddressFamily::new(afi, safi));
        }
        return None;
    }
    let rest = &words[1..];
    let only_unicast = |r: &[&str]| r.is_empty() || r == ["unicast"];
    match words[0] {
        "vpnv4" if only_unicast(rest) => Some(AddressFamily::vpnv4()),
        "vpnv6" if only_unicast(rest) => Some(AddressFamily::vpnv6()),
        "evpn" if rest.is_empty() => Some(AddressFamily::evpn()),
        "l2vpn" if rest == ["evpn"] => Some(AddressFamily::evpn()),
        "flowspec" if only_unicast(rest) => Some(AddressFamily::flowspec()),
        "link-state" if rest.is_empty() => Some(AddressFamily::bgp_ls()),
        "ipv4" if rest == ["unicast"] => Some(AddressFamily::new(1, 1)),
        "ipv4" if rest == ["multicast"] => Some(AddressFamily::new(1, 2)),
        "ipv6" if rest == ["unicast"] => Some(AddressFamily::new(2, 1)),
        _ => None,
    }
}

/// Vendor name for an address family (for `show` output).
fn af_name(af: AddressFamily) -> &'static str {
    if af == AddressFamily::vpnv4() {
        "vpnv4"
    } else if af == AddressFamily::vpnv6() {
        "vpnv6"
    } else if af == AddressFamily::evpn() {
        "evpn"
    } else if af == AddressFamily::flowspec() {
        "flowspec"
    } else if af == AddressFamily::bgp_ls() {
        "link-state"
    } else if af.afi == 1 && af.safi == 1 {
        "ipv4 unicast"
    } else if af.afi == 2 && af.safi == 1 {
        "ipv6 unicast"
    } else {
        "unknown"
    }
}

/// One-line honest error (a `%` line, like the flavour errors) for a
/// module error or a NOT IMPLEMENTED rejection.
fn err_line(msg: &str) -> Vec<String> {
    vec![format!("% {}", msg)]
}

// ---------------------------------------------------------------------------
// History-scan helpers (see the module doc header)
// ---------------------------------------------------------------------------

/// Lines that end the current submode context for history scans.
fn is_mode_exit(line: &str) -> bool {
    let first = line.split_whitespace().next().unwrap_or("");
    matches!(line, "exit" | "end" | "configure terminal")
        || first == "exit-address-family"
        || line.starts_with("router bgp")
        || line.starts_with("router ospf")
        || line.starts_with("router isis")
        || line.starts_with("interface ")
}

/// The most recent `address-family ...` line in the session history
/// (the AF of the `BgpAf` submode we are in), or `None`.
fn current_af(sess: &Session) -> Option<AddressFamily> {
    for line in sess.history.iter().rev() {
        if is_mode_exit(line) {
            return None;
        }
        if let Some(rest) = line.strip_prefix("address-family ") {
            let words: Vec<&str> = rest.split_whitespace().collect();
            return parse_af(&words);
        }
    }
    None
}

/// The most recent `vrf <name>` line in the session history (the BGP
/// VRF context under `router bgp`), or `None`.
fn current_bgp_vrf(sess: &Session) -> Option<String> {
    for line in sess.history.iter().rev() {
        if is_mode_exit(line) {
            return None;
        }
        if let Some(rest) = line.strip_prefix("vrf ") {
            let name = rest.split_whitespace().next()?;
            return Some(name.to_string());
        }
    }
    None
}

/// The most recent `vrf <name>` line at global level (the MPLS VRF
/// context), or `None`. Stops at any line that starts a new top-level
/// section.
fn current_mpls_vrf(sess: &Session) -> Option<String> {
    for line in sess.history.iter().rev() {
        if is_mode_exit(line)
            || line.starts_with("mpls ")
            || line.starts_with("segment-routing")
            || line.starts_with("vxlan ")
            || line.starts_with("pseudowire ")
        {
            return None;
        }
        if let Some(rest) = line.strip_prefix("vrf ") {
            let name = rest.split_whitespace().next()?;
            return Some(name.to_string());
        }
    }
    None
}

/// The most recent `vxlan vni <id> ...` line (the VNI context for an
/// `anycast-gateway` line), or `None`.
fn current_vxlan_vni(sess: &Session) -> Option<u32> {
    for line in sess.history.iter().rev() {
        if is_mode_exit(line) || line.starts_with("segment-routing") || line.starts_with("mpls ") {
            return None;
        }
        if let Some(rest) = line.strip_prefix("vxlan vni ") {
            let id = rest.split_whitespace().next().and_then(parse_u32)?;
            return Some(id);
        }
    }
    None
}

/// The most recent `segment-routing traffic-eng policy color <c>
/// endpoint <ip>` line (the SR-TE policy context for `binding-sid` /
/// `candidate-path` lines), or `None`.
fn current_srte_policy(sess: &Session) -> Option<(u32, u32)> {
    for line in sess.history.iter().rev() {
        if is_mode_exit(line) || line.starts_with("mpls ") || line.starts_with("vxlan ") {
            return None;
        }
        if line.starts_with("segment-routing traffic-eng policy ") {
            let mut color = None;
            let mut endpoint = None;
            let words: Vec<&str> = line.split_whitespace().collect();
            let mut i = 0;
            while i < words.len() {
                match words[i] {
                    "color" => color = words.get(i + 1).and_then(|w| parse_u32(w)),
                    "endpoint" => endpoint = words.get(i + 1).and_then(|w| crate::parse_ip(w)),
                    _ => {}
                }
                i += 1;
            }
            if let (Some(c), Some(e)) = (color, endpoint) {
                return Some((c, e));
            }
            return None;
        }
    }
    None
}

/// The most recent `interface Tunnel<n>` line (the tunnel context for
/// `tunnel_if_hook`), or `None`.
fn current_tunnel(sess: &Session) -> Option<u32> {
    for line in sess.history.iter().rev() {
        if line == "exit" || line == "end" || line == "configure terminal" {
            return None;
        }
        if let Some(rest) = line.strip_prefix("interface Tunnel") {
            return rest.parse().ok();
        }
        if line.starts_with("interface ") {
            return None;
        }
    }
    None
}

/// The most recent `interface Vxlan<n>` / `interface nve<n>` line
/// (the VXLAN interface context for `vxlan_if_hook`), or `None`.
fn current_vxlan_if(sess: &Session) -> Option<String> {
    for line in sess.history.iter().rev() {
        if line == "exit" || line == "end" || line == "configure terminal" {
            return None;
        }
        if line.starts_with("interface Vxlan") || line.starts_with("interface nve") {
            return Some(line["interface ".len()..].to_string());
        }
        if line.starts_with("interface ") {
            return None;
        }
    }
    None
}

/// Keep `rt.mpbgp` in step with the Phase 1 BGP state: local AS from
/// the `router bgp` mode, router-ID from `bgp router-id`.
fn sync_mpbgp_from_bgp(rt: &mut Router, asn: u32) {
    rt.mpbgp.local_as = asn;
    if let Some(id) = rt.bgp.router_id {
        rt.mpbgp.router_id = Some(id);
    }
}

/// Ensure an MP-BGP peer exists for `ip`, creating it from the Phase 1
/// neighbour record (remote AS) when needed. Never replaces an
/// existing peer (that would drop its paths).
fn ensure_mp_peer(rt: &mut Router, ip: u32, af: AddressFamily) -> Result<(), String> {
    if rt.mpbgp.peers.contains_key(&ip) {
        let peer = rt.mpbgp.peers.get_mut(&ip).unwrap();
        if !peer.families.contains(&af) {
            peer.families.push(af);
        }
        return Ok(());
    }
    let remote_as = rt
        .bgp
        .neighbours
        .get(&ip)
        .map(|n| n.remote_as)
        .ok_or_else(|| {
            "no such BGP neighbour (configure neighbor <ip> remote-as first)".to_string()
        })?;
    rt.mpbgp.add_peer(ip, remote_as, vec![af])
}

/// The loopback IPv4 address for `Loopback<n>` (or `None`).
fn loopback_ipv4(rt: &Router, n: usize) -> Option<u32> {
    rt.loopbacks.get(n).and_then(|l| l.ipv4).map(|(ip, _)| ip)
}

/// Resolve a tunnel/VTEP source reference: an IPv4 address, or
/// `Loopback<n>` (the loopback's IPv4 address).
fn parse_source_ref(rt: &Router, s: &str) -> Option<u32> {
    if let Some(ip) = crate::parse_ip(s) {
        return Some(ip);
    }
    if let Some(n) = crate::flavour::Flavour::parse_loopback(s) {
        return loopback_ipv4(rt, n);
    }
    None
}

/// Disable a feature and its dependents, keeping module state in step
/// (mirrors `cmd_feature_disable` in `cli.rs`, whose
/// `sync_feature_state` is private to that file).
fn disable_feature(rt: &mut Router, id: &str) {
    if let Ok(newly) = rt.features.disable_with_dependents(id) {
        for f in &newly {
            crate::phase2_wire::sync_feature_hook(rt, f, false);
        }
    }
}

/// Global-config hook: return `Some(output)` ONLY for commands this
/// area owns (first token, or a multi-word form under a Phase 1 first
/// token such as `ip dhcp pool`). Return `None` for everything else —
/// the Phase 1 command table runs next.
pub fn global_hook(
    rt: &mut Router,
    _io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "mpls" => Some(global_mpls(rt, sess, &toks[1..], negate)),
        "segment-routing" => Some(global_segment_routing(rt, sess, &toks[1..], negate)),
        "vxlan" => Some(global_vxlan(rt, sess, &toks[1..], negate)),
        "l2vpn" => Some(global_l2vpn(rt, sess, &toks[1..], negate)),
        "vrf" => {
            // Bare `vrf <name>` is the MPLS L3VPN VRF context (module
            // save form). Phase 1 owns the longer forms (`vrf
            // definition <name>` / `vrf instance <name>`), so those
            // must fall through — claiming them here would break
            // Phase 1 VRF configuration.
            if toks.len() == 2 {
                Some(global_mpls_vrf(rt, sess, &toks[1..], negate))
            } else {
                None
            }
        }
        "rd" => Some(global_mpls_rd(rt, sess, &toks[1..], negate)),
        "route-target" => Some(global_mpls_rt(rt, sess, &toks[1..], negate)),
        "pseudowire" => Some(global_pseudowire(rt, sess, &toks[1..], negate)),
        "anycast-gateway" => Some(global_anycast_gateway(rt, sess, &toks[1..], negate)),
        "anycast-gateway-mac" => Some(global_anycast_gateway_mac(rt, sess, &toks[1..], negate)),
        "global-block" => Some(global_srgb(rt, sess, &toks[1..], negate)),
        "prefix-sid" => Some(global_prefix_sid(rt, sess, &toks[1..], negate)),
        "binding-sid" => Some(global_binding_sid(rt, sess, &toks[1..], negate)),
        "candidate-path" => Some(global_candidate_path(rt, sess, &toks[1..], negate)),
        "router" => {
            // `router srv6` (EOS form) has no submode in the foundation
            // yet (see the coordinator report); the flattened
            // `segment-routing srv6 ...` forms below cover the same
            // state. Anything else belongs to Phase 1 (`router bgp` /
            // `router ospf`) or another area.
            if toks.get(1).map(|t| *t == "srv6").unwrap_or(false) {
                Some(err_line("router srv6 submode is not implemented yet: use the segment-routing srv6 locator/sid forms (see the coordinator report for the Mode::RouterSrv6 change request)"))
            } else {
                None
            }
        }
        "interface" => {
            // `interface Tunnel<n>` / `interface Vxlan<n>` /
            // `interface nve<n>` need a Mode variant that does not exist
            // yet (see the header notes); Phase 1 answers invalid
            // honestly until the coordinator adds it.
            None
        }
        _ => None,
    }
}

/// `mpls ...` at global level (Cisco `mpls ip` / `mpls ldp ...`;
/// EOS `mpls ip` / `mpls ldp ...`).
fn global_mpls(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return crate::cli::incomplete(rt);
    }
    match args[0] {
        "ip" => {
            if args.len() != 1 {
                return crate::cli::invalid(rt);
            }
            if negate {
                rt.mpls = crate::mpls::MplsState::default();
                disable_feature(rt, "mpls");
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::enable_feature_quiet(rt, "mpls");
            crate::cli::enable_feature_quiet(rt, "mpls-ldp");
            rt.mpls.enable_ldp();
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        "ldp" => global_mpls_ldp(rt, sess, &args[1..], negate),
        "label" => {
            // `mpls label protocol ldp` (Cisco) — LDP is the only label
            // protocol modelled; TDP is NOT IMPLEMENTED.
            if args.len() == 3 && args[1] == "protocol" {
                match args[2] {
                    "ldp" => {
                        if negate {
                            rt.mpls.disable_ldp();
                            crate::cli::mark_dirty(rt);
                            return Vec::new();
                        }
                        crate::cli::enable_feature_quiet(rt, "mpls");
                        crate::cli::enable_feature_quiet(rt, "mpls-ldp");
                        rt.mpls.enable_ldp();
                        crate::cli::mark_dirty(rt);
                        Vec::new()
                    }
                    "tdp" => err_line("mpls label protocol tdp is not implemented: LDP only"),
                    _ => crate::cli::invalid(rt),
                }
            } else {
                crate::cli::invalid(rt)
            }
        }
        "traffic-eng" => {
            // `mpls traffic-eng tunnels` (Cisco RSVP-TE enable verb).
            if args.len() == 2 && args[1] == "tunnels" {
                if negate {
                    rt.mpls.rsvp_lsps.clear();
                    disable_feature(rt, "rsvp-te");
                    crate::cli::mark_dirty(rt);
                    return Vec::new();
                }
                crate::cli::enable_feature_quiet(rt, "mpls");
                crate::cli::enable_feature_quiet(rt, "rsvp-te");
                crate::cli::mark_dirty(rt);
                Vec::new()
            } else {
                crate::cli::invalid(rt)
            }
        }
        _ => crate::cli::invalid(rt),
    }
}

/// `mpls ldp ...` at global level.
fn global_mpls_ldp(
    rt: &mut Router,
    _sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.is_empty() {
        // Bare `mpls ldp` enables LDP.
        if negate {
            rt.mpls.disable_ldp();
            crate::cli::mark_dirty(rt);
            return Vec::new();
        }
        crate::cli::enable_feature_quiet(rt, "mpls");
        crate::cli::enable_feature_quiet(rt, "mpls-ldp");
        rt.mpls.enable_ldp();
        crate::cli::mark_dirty(rt);
        return Vec::new();
    }
    match args[0] {
        "router-id" => {
            // `mpls ldp router-id <ip|Loopback<n>> [force]`
            if args.len() < 2 || args.len() > 3 || (args.len() == 3 && args[2] != "force") {
                return crate::cli::invalid(rt);
            }
            if negate {
                rt.mpls.lsr_id = 0;
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            let id = match parse_source_ref(rt, args[1]) {
                Some(ip) => ip,
                None => return crate::cli::invalid(rt),
            };
            rt.mpls.lsr_id = id;
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        "hello" => {
            // Save form: `mpls ldp hello interval <n>`.
            if args.len() == 3 && args[1] == "interval" {
                let n = match parse_u64(args[2]) {
                    Some(n) if n >= 1 => n,
                    _ => return crate::cli::invalid(rt),
                };
                if negate {
                    rt.mpls.hello_interval_secs = crate::mpls::LDP_HELLO_INTERVAL_SECS;
                } else {
                    rt.mpls.hello_interval_secs = n;
                }
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::invalid(rt)
        }
        "hold-time" => {
            // Save form: `mpls ldp hold-time <n>`.
            if args.len() == 2 {
                let n = match parse_u64(args[1]) {
                    Some(n) if n >= 1 => n,
                    _ => return crate::cli::invalid(rt),
                };
                if negate {
                    rt.mpls.hello_hold_secs = crate::mpls::LDP_HELLO_HOLD_SECS;
                } else {
                    rt.mpls.hello_hold_secs = n;
                }
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::invalid(rt)
        }
        "discovery" => {
            // Cisco form: `mpls ldp discovery hello interval <n>` /
            // `mpls ldp discovery hello holdtime <n>`.
            if args.len() >= 3 && args[1] == "hello" {
                match args[2] {
                    "interval" if args.len() == 4 => {
                        let n = match parse_u64(args[3]) {
                            Some(n) if n >= 1 => n,
                            _ => return crate::cli::invalid(rt),
                        };
                        if negate {
                            rt.mpls.hello_interval_secs = crate::mpls::LDP_HELLO_INTERVAL_SECS;
                        } else {
                            rt.mpls.hello_interval_secs = n;
                        }
                        crate::cli::mark_dirty(rt);
                        Vec::new()
                    }
                    "holdtime" if args.len() == 4 => {
                        let n = match parse_u64(args[3]) {
                            Some(n) if n >= 1 => n,
                            _ => return crate::cli::invalid(rt),
                        };
                        if negate {
                            rt.mpls.hello_hold_secs = crate::mpls::LDP_HELLO_HOLD_SECS;
                        } else {
                            rt.mpls.hello_hold_secs = n;
                        }
                        crate::cli::mark_dirty(rt);
                        Vec::new()
                    }
                    _ => crate::cli::invalid(rt),
                }
            } else {
                crate::cli::invalid(rt)
            }
        }
        "autoconfig" | "sync" => {
            // `mpls ldp autoconfig` / `mpls ldp sync` (Cisco IGP sync):
            // no backing state in the module; the LDP/IGP sync state
            // machine is NOT IMPLEMENTED.
            err_line("mpls ldp autoconfig/sync (LDP-IGP synchronisation) is not implemented")
        }
        _ => crate::cli::invalid(rt),
    }
}

/// Parse a decimal `u64`.
fn parse_u64(s: &str) -> Option<u64> {
    s.parse().ok()
}

/// `segment-routing ...` at global level (Cisco `segment-routing
/// mpls` / `segment-routing srv6` — the Cisco SRv6 form is
/// UNVERIFIED; EOS uses `router srv6`, see `global_hook`).
fn global_segment_routing(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.is_empty() {
        return crate::cli::incomplete(rt);
    }
    match args[0] {
        "mpls" => {
            if args.len() == 1 {
                // Bare enable verb (see the header notes); the durable
                // state is the SRGB, set by `global-block`.
                if negate {
                    return crate::cli::invalid(rt);
                }
                crate::cli::enable_feature_quiet(rt, "mpls");
                crate::cli::enable_feature_quiet(rt, "sr-mpls");
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            match args[1] {
                "global-block" => global_srgb(rt, sess, &args[2..], negate),
                _ => crate::cli::invalid(rt),
            }
        }
        "srv6" => global_srv6(rt, sess, &args[1..], negate),
        "traffic-eng" => {
            // `segment-routing traffic-eng policy [name] color <c>
            // endpoint <ip>` (save form drops the name).
            if args.len() >= 2 && args[1] == "policy" {
                let rest = &args[2..];
                let mut color = None;
                let mut endpoint = None;
                let mut i = 0;
                while i < rest.len() {
                    match rest[i] {
                        "color" => color = rest.get(i + 1).and_then(|w| parse_u32(w)),
                        "endpoint" => endpoint = rest.get(i + 1).and_then(|w| crate::parse_ip(w)),
                        _ => {}
                    }
                    i += 1;
                }
                let (color, endpoint) = match (color, endpoint) {
                    (Some(c), Some(e)) => (c, e),
                    _ => return crate::cli::invalid(rt),
                };
                if negate {
                    rt.sr.policies.remove(&(color, endpoint));
                    crate::cli::mark_dirty(rt);
                    return Vec::new();
                }
                crate::cli::enable_feature_quiet(rt, "mpls");
                crate::cli::enable_feature_quiet(rt, "sr-mpls");
                // Headend is our own address; the module does not save
                // it, so it is not part of the round-trip (see report).
                let headend = rt.mpls.lsr_id;
                return match rt.sr.add_policy(headend, color, endpoint) {
                    Ok(_) => {
                        crate::cli::mark_dirty(rt);
                        Vec::new()
                    }
                    Err(e) => err_line(&e),
                };
            }
            crate::cli::invalid(rt)
        }
        "prefix-sid" => global_prefix_sid(rt, sess, &args[1..], negate),
        _ => crate::cli::invalid(rt),
    }
}

/// `global-block <base> <end>` (after `segment-routing mpls`, or the
/// save form on its own line). There is NO SRGB default: the SRGB
/// must be configured explicitly.
fn global_srgb(rt: &mut Router, _sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.len() != 2 {
        return crate::cli::invalid(rt);
    }
    if negate {
        rt.sr.srgb = None;
        rt.sr.next_binding_sid = None;
        crate::cli::mark_dirty(rt);
        return Vec::new();
    }
    let (base, end) = match (parse_u32(args[0]), parse_u32(args[1])) {
        (Some(b), Some(e)) if e >= b => (b, e),
        _ => return crate::cli::invalid(rt),
    };
    crate::cli::enable_feature_quiet(rt, "mpls");
    crate::cli::enable_feature_quiet(rt, "sr-mpls");
    match rt.sr.set_srgb(base, end - base + 1) {
        Ok(()) => {
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        Err(e) => err_line(&e),
    }
}

/// `segment-routing prefix-sid <prefix>/<len> index <n> [node]` — the
/// flattened wire form (the module save form `prefix-sid index <n>
/// node <bool>` carries no prefix and cannot round-trip; see the
/// report). Also accepts a bare `prefix-sid index <n> node <bool>`
/// line only as an error (no prefix to attach it to).
fn global_prefix_sid(
    rt: &mut Router,
    _sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    // Module save form (no prefix): cannot be applied honestly.
    if args.first().map(|a| *a == "index").unwrap_or(false) {
        return err_line("prefix-sid index without a prefix cannot be applied: configure segment-routing prefix-sid <prefix>/<len> index <n>");
    }
    if args.is_empty() {
        return crate::cli::incomplete(rt);
    }
    let (prefix, len, is_v6) = if args[0].contains(':') {
        match parse_cidr6(args[0]) {
            Some((p, l)) => (p, l, true),
            None => return crate::cli::invalid(rt),
        }
    } else if let Some((p, l)) = parse_cidr(args[0]) {
        (p as u128, l, false)
    } else {
        // Bare-hex IPv6 (module save form, no colons).
        match parse_cidr6(args[0]) {
            Some((p, l)) => (p, l, true),
            None => return crate::cli::invalid(rt),
        }
    };
    let mut index = None;
    let mut node = false;
    let mut i = 1;
    while i < args.len() {
        match args[i] {
            "index" => {
                index = args.get(i + 1).and_then(|w| parse_u32(w));
                i += 1; // skip the index value as well
            }
            "node" => {
                // Bare `node` means a node SID; the save form emits
                // `node true` / `node false`, so an explicit boolean
                // after it is consumed when present.
                node = match args.get(i + 1).copied() {
                    Some("false") => {
                        i += 1;
                        false
                    }
                    Some("true") => {
                        i += 1;
                        true
                    }
                    _ => true,
                };
            }
            _ => return crate::cli::invalid(rt),
        }
        i += 1;
    }
    let index = match index {
        Some(n) => n,
        None => return crate::cli::invalid(rt),
    };
    if negate {
        rt.sr.prefix_sids.remove(&(prefix, len));
        crate::cli::mark_dirty(rt);
        return Vec::new();
    }
    crate::cli::enable_feature_quiet(rt, "mpls");
    crate::cli::enable_feature_quiet(rt, "sr-mpls");
    match rt.sr.alloc_prefix_sid(prefix, len, is_v6, index, node) {
        Ok(_) => {
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        Err(e) => err_line(&e),
    }
}

/// `binding-sid <n>` (after an SR-TE policy line; history scan).
fn global_binding_sid(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.len() != 1 {
        return crate::cli::invalid(rt);
    }
    let (color, endpoint) = match current_srte_policy(sess) {
        Some(p) => p,
        None => return crate::cli::invalid(rt),
    };
    let policy = match rt.sr.policies.get_mut(&(color, endpoint)) {
        Some(p) => p,
        None => return crate::cli::invalid(rt),
    };
    if negate {
        policy.binding_sid = None;
    } else {
        policy.binding_sid = match parse_u32(args[0]) {
            Some(n) => Some(n),
            None => return crate::cli::invalid(rt),
        };
    }
    crate::cli::mark_dirty(rt);
    Vec::new()
}

/// `candidate-path preference <p> sid-list [a, b, ...]` (after an
/// SR-TE policy line; history scan). The sid-list is the Rust Debug
/// rendering the module save form emits.
fn global_candidate_path(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.len() < 2 || args[0] != "preference" {
        return crate::cli::invalid(rt);
    }
    let pref = match parse_u32(args[1]) {
        Some(p) => p,
        None => return crate::cli::invalid(rt),
    };
    if args.len() < 3 || args[2] != "sid-list" {
        return crate::cli::invalid(rt);
    }
    let list_s = args[3..].join(" ");
    let list_s = list_s.trim().trim_start_matches('[').trim_end_matches(']');
    let mut sids = Vec::new();
    if !list_s.trim().is_empty() {
        for part in list_s.split(',') {
            match part.trim().parse::<u32>() {
                Ok(n) => sids.push(n),
                Err(_) => return crate::cli::invalid(rt),
            }
        }
    }
    let (color, endpoint) = match current_srte_policy(sess) {
        Some(p) => p,
        None => return crate::cli::invalid(rt),
    };
    if negate {
        if let Some(policy) = rt.sr.policies.get_mut(&(color, endpoint)) {
            policy.candidate_paths.retain(|p| p.preference != pref);
            crate::cli::mark_dirty(rt);
        }
        return Vec::new();
    }
    match rt.sr.add_candidate_path(color, endpoint, pref, sids) {
        Ok(()) => {
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        Err(e) => err_line(&e),
    }
}

/// `segment-routing srv6 ...` (Cisco form — UNVERIFIED exact CLI; see
/// the header notes) and the module save forms:
/// `locator <hex>/<len>/<block>:<node>`, `micro-segment block <hex>`,
/// `sid <hex> behavior <End|End.DT4|End.DT6> vrf <name>`.
fn global_srv6(rt: &mut Router, _sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        // Bare `segment-routing srv6` enable verb (Cisco form).
        if negate {
            return crate::cli::invalid(rt);
        }
        crate::cli::enable_feature_quiet(rt, "srv6");
        crate::cli::mark_dirty(rt);
        return Vec::new();
    }
    match args[0] {
        "locator" => {
            // `locator <prefix>/<len>/<block_bits>:<node_bits>`
            if args.len() != 2 {
                return crate::cli::invalid(rt);
            }
            let (prefix_s, rest) = match args[1].split_once('/') {
                Some((p, r)) => (p, r),
                None => return crate::cli::invalid(rt),
            };
            let (len_s, bits_s) = match rest.split_once('/') {
                Some((l, b)) => (l, b),
                None => return crate::cli::invalid(rt),
            };
            let (block_s, node_s) = match bits_s.split_once(':') {
                Some((b, n)) => (b, n),
                None => return crate::cli::invalid(rt),
            };
            let (prefix, len, block_bits, node_bits) = match (
                parse_ipv6_text(prefix_s),
                len_s.parse::<u8>().ok(),
                block_s.parse::<u8>().ok(),
                node_s.parse::<u8>().ok(),
            ) {
                (Some(p), Some(l), Some(b), Some(n)) => (p, l, b, n),
                _ => return crate::cli::invalid(rt),
            };
            if negate {
                rt.srv6
                    .locators
                    .retain(|l| !(l.prefix == prefix && l.len == len));
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::enable_feature_quiet(rt, "srv6");
            match rt.srv6.add_locator(prefix, len, block_bits, node_bits) {
                Ok(()) => {
                    crate::cli::mark_dirty(rt);
                    Vec::new()
                }
                Err(e) => err_line(&e),
            }
        }
        "micro-segment" => {
            // `micro-segment block <8 hex>` (uSID F3216 domain).
            if args.len() == 3 && args[1] == "block" {
                let block = match u32::from_str_radix(args[2], 16) {
                    Ok(b) => b,
                    Err(_) => return crate::cli::invalid(rt),
                };
                if negate {
                    rt.srv6.usid_enabled = false;
                    rt.srv6.usid_block = None;
                    crate::cli::mark_dirty(rt);
                    return Vec::new();
                }
                crate::cli::enable_feature_quiet(rt, "srv6");
                rt.srv6.enable_usid(block);
                crate::cli::mark_dirty(rt);
                Vec::new()
            } else {
                crate::cli::invalid(rt)
            }
        }
        "sid" => {
            // `sid <addr> behavior <End|End.DT4|End.DT6> vrf <name>`
            let mut sid = None;
            let mut behaviour = None;
            let mut vrf = "default";
            let mut i = 1;
            while i < args.len() {
                match args[i] {
                    "behavior" => {
                        behaviour = match args.get(i + 1).copied() {
                            Some("End") | Some("end") => Some(Srv6Behaviour::End),
                            Some("End.DT4") | Some("end.dt4") => Some(Srv6Behaviour::EndDt4),
                            Some("End.DT6") | Some("end.dt6") => Some(Srv6Behaviour::EndDt6),
                            _ => return crate::cli::invalid(rt),
                        };
                        i += 2;
                    }
                    "vrf" => {
                        vrf = match args.get(i + 1) {
                            Some(v) => v,
                            None => return crate::cli::invalid(rt),
                        };
                        i += 2;
                    }
                    _ if sid.is_none() && i == 1 => {
                        sid = parse_ipv6_text(args[i]);
                        if sid.is_none() {
                            return crate::cli::invalid(rt);
                        }
                        i += 1;
                    }
                    _ => return crate::cli::invalid(rt),
                }
            }
            let (sid, behaviour) = match (sid, behaviour) {
                (Some(s), Some(b)) => (s, b),
                _ => return crate::cli::invalid(rt),
            };
            if negate {
                rt.srv6.local_sids.remove(&sid);
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::enable_feature_quiet(rt, "srv6");
            match rt.srv6.alloc_local_sid(sid, behaviour, vrf) {
                Ok(()) => {
                    crate::cli::mark_dirty(rt);
                    Vec::new()
                }
                Err(e) => err_line(&e),
            }
        }
        _ => crate::cli::invalid(rt),
    }
}

/// Ensure the VNI bound to `vlan` exists and is EVPN-enabled;
/// returns its VNI id. The EVPN instance context is keyed by local
/// VLAN (EOS `vlan <v>` under router bgp, IOS-XE instance number =
/// local VLAN in this engine's vlan-based service).
fn evpn_instance_vni(rt: &mut Router, vlan: u16) -> Option<u32> {
    let vni = rt.vxlan.vni_for_vlan(vlan)?;
    crate::cli::enable_feature_quiet(rt, "evpn");
    if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
        v.evpn_enabled = true;
    }
    Some(vni)
}

/// `l2vpn evpn instance <vlan> vlan-based` (IOS-XE global).
fn global_l2vpn(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.len() == 4 && args[0] == "evpn" && args[1] == "instance" && args[3] == "vlan-based" {
        let vlan = match parse_u16(args[2]) {
            Some(v) if (1..=4094).contains(&v) => v,
            _ => return crate::cli::invalid(rt),
        };
        if negate {
            if let Some(vni) = rt.vxlan.vni_for_vlan(vlan) {
                if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
                    v.evpn_enabled = false;
                }
            }
            crate::cli::mark_dirty(rt);
            return Vec::new();
        }
        if evpn_instance_vni(rt, vlan).is_none() {
            return err_line("no VNI bound to that VLAN yet (configure member vni first)");
        }
        sess.mode = Mode::EvpnInstance(vlan, false);
        crate::cli::mark_dirty(rt);
        return Vec::new();
    }
    crate::cli::invalid(rt)
}

/// One command inside an EVPN instance context (both flavours):
/// `encapsulation vxlan`, `rd auto|<rd>`,
/// `route-target both|import|export auto|<rt>`.
fn evpn_instance_cmd(rt: &mut Router, vlan: u16, toks: &[&str], negate: bool) -> Vec<String> {
    let Some(vni_id) = evpn_instance_vni(rt, vlan) else {
        return err_line("no VNI bound to that VLAN yet");
    };
    match toks {
        ["encapsulation", "vxlan"] => {
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        ["encapsulation", _] => err_line("only encapsulation vxlan is implemented"),
        ["rd", "auto"] => {
            if let Some(v) = rt.vxlan.vnis.get_mut(&vni_id) {
                if negate { v.rd_auto = false; } else { v.rd_auto = true; v.rd = None; }
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        ["rd", text] => {
            let rd = match RouteDistinguisher::parse(text) {
                Some(r) => r,
                None => return crate::cli::invalid(rt),
            };
            if let Some(v) = rt.vxlan.vnis.get_mut(&vni_id) {
                if negate { v.rd = None; } else { v.rd = Some(rd); v.rd_auto = false; }
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        ["route-target", dir, "auto"] if matches!(*dir, "both" | "import" | "export") => {
            if let Some(v) = rt.vxlan.vnis.get_mut(&vni_id) {
                if negate {
                    v.rt_auto = false;
                } else {
                    v.rt_auto = true;
                    v.rt_import.clear();
                    v.rt_export.clear();
                }
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        ["route-target", dir, text] if matches!(*dir, "both" | "import" | "export") => {
            let comm = match ExtendedCommunity::parse_route_target(text) {
                Some(c) => c,
                None => return crate::cli::invalid(rt),
            };
            if let Some(v) = rt.vxlan.vnis.get_mut(&vni_id) {
                v.rt_auto = false;
                let apply = |list: &mut Vec<ExtendedCommunity>| {
                    if negate {
                        list.retain(|c| *c != comm);
                    } else if !list.contains(&comm) {
                        list.push(comm);
                    }
                };
                match *dir {
                    "both" => { apply(&mut v.rt_import); apply(&mut v.rt_export); }
                    "import" => apply(&mut v.rt_import),
                    _ => apply(&mut v.rt_export),
                }
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        _ => crate::cli::invalid(rt),
    }
}

/// `vxlan ...` at global level (module save forms; EOS Vxlan1 /
/// IOS-XE nve1 submode forms live in `vxlan_if_hook`).
fn global_vxlan(rt: &mut Router, _sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return crate::cli::incomplete(rt);
    }
    match args[0] {
        "source-interface" => {
            // `vxlan source-interface <ip|Loopback<n>>`
            if args.len() != 2 {
                return crate::cli::invalid(rt);
            }
            if negate {
                rt.vxlan.source_ip = None;
                rt.vxlan.source_interface = None;
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            let ip = match parse_source_ref(rt, args[1]) {
                Some(ip) => ip,
                None => return crate::cli::invalid(rt),
            };
            crate::cli::enable_feature_quiet(rt, "vxlan");
            rt.vxlan.set_source(ip);
            rt.vxlan.source_interface = if crate::parse_ip(args[1]).is_some() {
                None
            } else {
                Some(args[1].to_string())
            };
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        "udp-port" => {
            // `vxlan udp-port 4789` — the module hardcodes UDP 4789
            // (RFC 7348 §5); any other port cannot be honoured.
            if args.len() != 2 {
                return crate::cli::invalid(rt);
            }
            match args[1] {
                "4789" => {
                    crate::cli::mark_dirty(rt);
                    Vec::new()
                }
                _ => err_line("vxlan udp-port other than 4789 is not implemented (RFC 7348)"),
            }
        }
        "vni" => {
            // `vxlan vni <id> [vlan <v>] [vrf <name>]`
            if args.len() < 2 {
                return crate::cli::incomplete(rt);
            }
            let id = match parse_u32(args[1]) {
                Some(n) => n,
                None => return crate::cli::invalid(rt),
            };
            // `vxlan vni <n> flood evpn|vtep <ip>` (save + EOS form).
            if args.len() >= 3 && args[2] == "flood" {
                crate::cli::enable_feature_quiet(rt, "vxlan");
                if args.len() == 4 && args[3] == "evpn" {
                    crate::cli::enable_feature_quiet(rt, "evpn");
                    match rt.vxlan.vnis.get_mut(&id) {
                        Some(v) => {
                            v.flood_mode = if negate { FloodMode::Static } else { FloodMode::Evpn };
                            if !negate { v.evpn_enabled = true; }
                            crate::cli::mark_dirty(rt);
                            return Vec::new();
                        }
                        None => return crate::cli::invalid(rt),
                    }
                }
                if args.len() == 5 && args[3] == "vtep" {
                    let ip = match crate::parse_ip(args[4]) {
                        Some(ip) => ip,
                        None => return crate::cli::invalid(rt),
                    };
                    match rt.vxlan.vnis.get_mut(&id) {
                        Some(v) => {
                            if negate {
                                v.static_flood_vteps.retain(|x| *x != ip);
                            } else if !v.static_flood_vteps.contains(&ip) {
                                v.static_flood_vteps.push(ip);
                            }
                            crate::cli::mark_dirty(rt);
                            return Vec::new();
                        }
                        None => return crate::cli::invalid(rt),
                    }
                }
                return crate::cli::invalid(rt);
            }
            if negate {
                rt.vxlan.vnis.remove(&id);
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            let mut vlan = None;
            let mut vrf = "default";
            let mut ingress_replication = true;
            let mut i = 2;
            while i < args.len() {
                match args[i] {
                    "vlan" => {
                        vlan = match args.get(i + 1).and_then(|w| parse_u16(w)) {
                            Some(v) => Some(v),
                            None => return crate::cli::invalid(rt),
                        };
                        i += 2;
                    }
                    "vrf" => {
                        vrf = match args.get(i + 1) {
                            Some(v) => v,
                            None => return crate::cli::invalid(rt),
                        };
                        i += 2;
                    }
                    "no-ingress-replication" => {
                        ingress_replication = false;
                        i += 1;
                    }
                    _ => return crate::cli::invalid(rt),
                }
            }
            crate::cli::enable_feature_quiet(rt, "vxlan");
            rt.vxlan.add_vni(id, vlan, vrf, None, None);
            if let Some(v) = rt.vxlan.vnis.get_mut(&id) {
                v.ingress_replication = ingress_replication;
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        "flood" => {
            // `vxlan flood vtep <ip>` switch-wide static list (save form).
            if args.len() == 3 && args[1] == "vtep" {
                let ip = match crate::parse_ip(args[2]) {
                    Some(ip) => ip,
                    None => return crate::cli::invalid(rt),
                };
                crate::cli::enable_feature_quiet(rt, "vxlan");
                if negate {
                    rt.vxlan.remove_static_flood(ip);
                } else {
                    rt.vxlan.add_static_flood(ip);
                }
                crate::cli::mark_dirty(rt);
                Vec::new()
            } else {
                crate::cli::invalid(rt)
            }
        }
        "ingress-replication" => {
            if args.len() == 3 && args[1] == "protocol" && matches!(args[2], "static" | "bgp") {
                rt.vxlan.ingress_replication_bgp = args[2] == "bgp" && !negate;
                crate::cli::mark_dirty(rt);
                Vec::new()
            } else {
                crate::cli::invalid(rt)
            }
        }
        "evpn-instance" => {
            // Save form: `vxlan evpn-instance vlan <v> vni <n>` then
            // rd/route-target lines, then `exit`. Enters the EVPN
            // instance mode so the following lines land there.
            if args.len() == 5 && args[1] == "vlan" && args[3] == "vni" {
                let (vlan, id) = match (parse_u16(args[2]), parse_u32(args[4])) {
                    (Some(v), Some(n)) => (v, n),
                    _ => return crate::cli::invalid(rt),
                };
                crate::cli::enable_feature_quiet(rt, "vxlan");
                rt.vxlan.add_vni(id, Some(vlan), "default", None, None);
                if evpn_instance_vni(rt, vlan).is_none() {
                    return crate::cli::invalid(rt);
                }
                _sess.mode = Mode::EvpnInstance(vlan, false);
                crate::cli::mark_dirty(rt);
                Vec::new()
            } else {
                crate::cli::invalid(rt)
            }
        }
        "vlan" => {
            // EOS flattened form: `vxlan vlan <v> vni <n>`.
            if args.len() == 4 && args[2] == "vni" {
                let (vlan, id) = match (parse_u16(args[1]), parse_u32(args[3])) {
                    (Some(v), Some(n)) => (v, n),
                    _ => return crate::cli::invalid(rt),
                };
                if negate {
                    rt.vxlan.vnis.remove(&id);
                    crate::cli::mark_dirty(rt);
                    return Vec::new();
                }
                crate::cli::enable_feature_quiet(rt, "vxlan");
                rt.vxlan.add_vni(id, Some(vlan), "default", None, None);
                crate::cli::mark_dirty(rt);
                Vec::new()
            } else {
                crate::cli::invalid(rt)
            }
        }
        _ => crate::cli::invalid(rt),
    }
}

/// Bare `vrf <name>` at global level: the MPLS L3VPN VRF context
/// (module save form). Phase 1 `vrf definition` / `vrf instance`
/// use longer forms and are not claimed here.
fn global_mpls_vrf(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.len() != 1 {
        return crate::cli::invalid(rt);
    }
    let name = args[0];
    if negate {
        rt.mpls.vrfs.remove(name);
        crate::cli::mark_dirty(rt);
        return Vec::new();
    }
    crate::cli::enable_feature_quiet(rt, "mpls");
    crate::cli::enable_feature_quiet(rt, "mpls-l3vpn");
    // Placeholder RD 0:0 until the `rd` line that follows in the
    // save sequence (or interactive use) sets it.
    rt.mpls.vrfs.entry(name.to_string()).or_insert((
        RouteDistinguisher::as2(0, 0),
        Vec::new(),
        Vec::new(),
    ));
    let _ = sess;
    crate::cli::mark_dirty(rt);
    Vec::new()
}

/// `rd <admin>:<assigned>` at global level (MPLS VRF context;
/// history scan for the VRF name).
fn global_mpls_rd(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.len() != 1 {
        return crate::cli::invalid(rt);
    }
    let name = match current_mpls_vrf(sess) {
        Some(n) => n,
        None => return crate::cli::invalid(rt),
    };
    if negate {
        if let Some((rd, _, _)) = rt.mpls.vrfs.get_mut(&name) {
            *rd = RouteDistinguisher::as2(0, 0);
            crate::cli::mark_dirty(rt);
        }
        return Vec::new();
    }
    let rd = match parse_rd(args[0]) {
        Some(r) => r,
        None => return crate::cli::invalid(rt),
    };
    match rt.mpls.vrfs.get_mut(&name) {
        Some((r, _, _)) => {
            *r = rd;
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        None => crate::cli::invalid(rt),
    }
}

/// `route-target import|export <rt>` at global level (MPLS VRF
/// context; history scan for the VRF name).
fn global_mpls_rt(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.len() != 2 {
        return crate::cli::invalid(rt);
    }
    let name = match current_mpls_vrf(sess) {
        Some(n) => n,
        None => return crate::cli::invalid(rt),
    };
    let rt_comm = match parse_ext_community(args[1]) {
        Some(c) => c,
        None => return crate::cli::invalid(rt),
    };
    let vrf = match rt.mpls.vrfs.get_mut(&name) {
        Some(v) => v,
        None => return crate::cli::invalid(rt),
    };
    let list = match args[0] {
        "import" => &mut vrf.1,
        "export" => &mut vrf.2,
        _ => return crate::cli::invalid(rt),
    };
    if negate {
        list.retain(|c| *c != rt_comm.0);
    } else if !list.contains(&rt_comm.0) {
        list.push(rt_comm.0);
    }
    crate::cli::mark_dirty(rt);
    Vec::new()
}

/// `pseudowire <vc-id> peer <ip> [label <n>]` (module save form for
/// VPWS; the Cisco `l2vpn xconnect context` form needs a submode —
/// see the report).
fn global_pseudowire(
    rt: &mut Router,
    _sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.len() < 3 || args[1] != "peer" {
        return crate::cli::invalid(rt);
    }
    let vc = match parse_u32(args[0]) {
        Some(n) => n,
        None => return crate::cli::invalid(rt),
    };
    let peer = match crate::parse_ip(args[2]) {
        Some(ip) => ip,
        None => return crate::cli::invalid(rt),
    };
    let mut label = None;
    let mut i = 3;
    while i < args.len() {
        match args[i] {
            "label" => {
                label = match args.get(i + 1).and_then(|w| parse_u32(w)) {
                    Some(n) => Some(n),
                    None => return crate::cli::invalid(rt),
                };
                i += 2;
            }
            _ => return crate::cli::invalid(rt),
        }
    }
    if negate {
        rt.mpls.pseudowires.remove(&vc);
        crate::cli::mark_dirty(rt);
        return Vec::new();
    }
    crate::cli::enable_feature_quiet(rt, "mpls");
    crate::cli::enable_feature_quiet(rt, "mpls-l2vpn");
    match rt.mpls.add_pseudowire(vc, peer, false) {
        Ok(_) => {
            if let Some(l) = label {
                if let Some(pw) = rt.mpls.pseudowires.get_mut(&vc) {
                    pw.local_label = l;
                }
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        Err(e) => err_line(&e),
    }
}

/// `anycast-gateway <ip>` (after a `vxlan vni` line; history scan).
/// Accepts dotted IPv4, colon IPv6, or bare hex (module save form).
fn global_anycast_gateway(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.len() != 1 {
        return crate::cli::invalid(rt);
    }
    let id = match current_vxlan_vni(sess) {
        Some(n) => n,
        None => return crate::cli::invalid(rt),
    };
    let gw: u128 = if args[0].contains('.') {
        match crate::parse_ip(args[0]) {
            Some(ip) => ip as u128,
            None => return crate::cli::invalid(rt),
        }
    } else {
        match parse_ipv6_text(args[0]) {
            Some(ip) => ip,
            None => return crate::cli::invalid(rt),
        }
    };
    match rt.vxlan.vnis.get_mut(&id) {
        Some(vni) => {
            vni.gateway_ip = if negate { None } else { Some(gw) };
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        None => crate::cli::invalid(rt),
    }
}

/// `anycast-gateway-mac <mac>` (wire-layer save form — the module
/// save form drops the anycast gateway MAC; history scan for the VNI).
fn global_anycast_gateway_mac(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.len() != 1 {
        return crate::cli::invalid(rt);
    }
    let id = match current_vxlan_vni(sess) {
        Some(n) => n,
        None => return crate::cli::invalid(rt),
    };
    let mac = match parse_mac(args[0]) {
        Some(m) => m,
        None => return crate::cli::invalid(rt),
    };
    match rt.vxlan.vnis.get_mut(&id) {
        Some(vni) => {
            vni.gateway_mac = if negate { None } else { Some(mac) };
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        None => crate::cli::invalid(rt),
    }
}

/// Interface-config hook (same contract as `global_hook`).
pub fn if_hook(
    rt: &mut Router,
    _io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "mpls" => {
            // `mpls ip` on an interface enables LDP. NOTE: the module
            // has no per-interface LDP state, so this enables LDP
            // box-wide and hellos go out of every oper-up interface
            // (see the coordinator report for the change request);
            // `no mpls ip` on an interface is therefore invalid —
            // use global `no mpls ip`.
            if toks.len() == 2 && toks[1] == "ip" {
                if negate {
                    return Some(err_line("no mpls ip on an interface is not implemented: per-interface LDP state is not modelled; use global no mpls ip"));
                }
                crate::cli::enable_feature_quiet(rt, "mpls");
                crate::cli::enable_feature_quiet(rt, "mpls-ldp");
                rt.mpls.enable_ldp();
                crate::cli::mark_dirty(rt);
                return Some(Vec::new());
            }
            if toks.len() == 3 && toks[1] == "traffic-eng" && toks[2] == "tunnels" {
                // `mpls traffic-eng tunnels` on an interface (RSVP-TE).
                if negate {
                    return Some(crate::cli::invalid(rt));
                }
                crate::cli::enable_feature_quiet(rt, "mpls");
                crate::cli::enable_feature_quiet(rt, "rsvp-te");
                crate::cli::mark_dirty(rt);
                return Some(Vec::new());
            }
            Some(crate::cli::invalid(rt))
        }
        "node-segment" => {
            // EOS loopback: `node-segment ipv4 index <n>` /
            // `node-segment ipv6 index <n>` (SR prefix-SID).
            if toks.len() != 4 || toks[2] != "index" {
                return Some(crate::cli::invalid(rt));
            }
            let index = match parse_u32(toks[3]) {
                Some(n) => n,
                None => return Some(crate::cli::invalid(rt)),
            };
            let (prefix, len, is_v6) = match (sess.mode.clone(), toks[1]) {
                (Mode::IfConfig(crate::cli::IfRef::Loopback(n)), "ipv4") => {
                    match loopback_ipv4(rt, n) {
                        Some(ip) => (ip as u128, 32, false),
                        None => return Some(err_line("loopback has no IPv4 address")),
                    }
                }
                (Mode::IfConfig(crate::cli::IfRef::Loopback(n)), "ipv6") => {
                    match rt.loopbacks.get(n).and_then(|l| l.ipv6.first()) {
                        Some((ip, l)) => (*ip, *l, true),
                        None => return Some(err_line("loopback has no IPv6 address")),
                    }
                }
                _ => return Some(crate::cli::invalid(rt)),
            };
            if negate {
                rt.sr.prefix_sids.remove(&(prefix, len));
                crate::cli::mark_dirty(rt);
                return Some(Vec::new());
            }
            crate::cli::enable_feature_quiet(rt, "mpls");
            crate::cli::enable_feature_quiet(rt, "sr-mpls");
            match rt.sr.alloc_prefix_sid(prefix, len, is_v6, index, true) {
                Ok(_) => {
                    crate::cli::mark_dirty(rt);
                    Some(Vec::new())
                }
                Err(e) => Some(err_line(&e)),
            }
        }
        _ => None,
    }
}

/// Subinterface-config hook.
pub fn subif_hook(
    rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "mpls" => {
            // `mpls ip` on a subinterface: same box-wide LDP enable
            // as on a physical interface (see `if_hook`).
            if toks.len() == 2 && toks[1] == "ip" {
                if negate {
                    return Some(err_line("no mpls ip on a subinterface is not implemented: per-interface LDP state is not modelled; use global no mpls ip"));
                }
                crate::cli::enable_feature_quiet(rt, "mpls");
                crate::cli::enable_feature_quiet(rt, "mpls-ldp");
                rt.mpls.enable_ldp();
                crate::cli::mark_dirty(rt);
                return Some(Vec::new());
            }
            Some(crate::cli::invalid(rt))
        }
        _ => None,
    }
}

/// `router ospf` submode hook.
pub fn ospf_hook(
    rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "segment-routing" => {
            // `segment-routing mpls` under `router ospf` (SR-OSPF).
            if toks.len() == 2 && toks[1] == "mpls" {
                if negate {
                    return Some(crate::cli::invalid(rt));
                }
                crate::cli::enable_feature_quiet(rt, "mpls");
                crate::cli::enable_feature_quiet(rt, "sr-mpls");
                crate::cli::mark_dirty(rt);
                return Some(Vec::new());
            }
            Some(crate::cli::invalid(rt))
        }
        _ => None,
    }
}

/// `router bgp` submode hook.
pub fn bgp_hook(
    rt: &mut Router,
    _io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    let asn = match sess.mode.clone() {
        Mode::RouterBgp(a) => a,
        _ => return None,
    };
    sync_mpbgp_from_bgp(rt, asn);
    match toks[0] {
        "address-family" => {
            // Phase 1 owns `address-family ipv4 unicast`.
            if toks[1..] == ["ipv4"] || toks[1..] == ["ipv4", "unicast"] {
                return None;
            }
            Some(bgp_address_family(rt, sess, &toks[1..], negate))
        }
        "bgp" => bgp_global_cmd(rt, sess, &toks[1..], negate),
        "graceful-restart" => Some(bgp_graceful_restart(rt, &toks[1..], negate)),
        // `vrf <name>` is owned by W3 (`cmd_bgp_vrf`): a context
        // line that auto-creates the VRF in every store. It must
        // NOT change mode, or the MP-BGP save format (VRF blocks
        // inside the `router bgp` section) breaks on reload.
        "rd" => Some(bgp_rd(rt, sess, &toks[1..], negate)),
        "route-target" => Some(bgp_route_target(rt, sess, &toks[1..], negate)),
        "neighbor" => bgp_neighbor_bgp_mode(rt, &toks[1..], negate),
        "vlan" => {
            // EOS EVPN instance: `vlan <local-vlan>` under router bgp.
            if rt.flavour != crate::flavour::Flavour::Eos || toks.len() != 2 {
                return Some(crate::cli::invalid(rt));
            }
            let vlan = match parse_u16(toks[1]) {
                Some(v) if (1..=4094).contains(&v) => v,
                _ => return Some(crate::cli::invalid(rt)),
            };
            if negate {
                if let Some(vni) = rt.vxlan.vni_for_vlan(vlan) {
                    if let Some(v) = rt.vxlan.vnis.get_mut(&vni) {
                        v.evpn_enabled = false;
                    }
                }
                crate::cli::mark_dirty(rt);
                return Some(Vec::new());
            }
            if evpn_instance_vni(rt, vlan).is_none() {
                return Some(err_line("no VNI bound to that VLAN yet (configure vxlan vlan <v> vni <n> first)"));
            }
            sess.mode = Mode::EvpnInstance(vlan, true);
            crate::cli::mark_dirty(rt);
            Some(Vec::new())
        }
        _ => None,
    }
}

/// `address-family ...` under `router bgp`.
fn bgp_address_family(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    let asn = match sess.mode.clone() {
        Mode::RouterBgp(a) => a,
        _ => return crate::cli::invalid(rt),
    };
    if args.is_empty() {
        return crate::cli::incomplete(rt);
    }
    let af = match parse_af(args) {
        Some(a) => a,
        None => return crate::cli::invalid(rt),
    };
    // Families with no RIB drain / no module support.
    if af.afi == 1 && af.safi == 2 {
        return err_line("address-family ipv4 multicast is not implemented");
    }
    if af.afi == 2 && af.safi == 1 {
        return err_line("address-family ipv6 unicast is not implemented: plain IPv6 unicast BGP has no RIB drain in this engine (vpnv6 is implemented)");
    }
    if af.is_mvpn() {
        return err_line("MVPN SAFI (AFI 1/5) is not implemented: needs PIM + MVPN");
    }
    if args[0] == "nsap" || args[0] == "rtfilter" {
        return err_line("address-family nsap/rtfilter is not implemented");
    }
    if negate {
        // `no address-family <af>`: drop the AF from every peer and
        // drop its paths (best / backup / best-external / per-peer).
        remove_af(rt, af);
        crate::cli::mark_dirty(rt);
        return Vec::new();
    }
    crate::cli::enable_feature_quiet(rt, "mp-bgp");
    if af == AddressFamily::evpn() {
        crate::cli::enable_feature_quiet(rt, "evpn");
    }
    // Numeric save form (`address-family <afi> <safi>`): the module
    // save output emits one such line per peer, right after that
    // peer's `neighbor ... remote-as` line, so the AF also belongs to
    // the most recently configured neighbour. The named vendor form
    // does NOT do this (activation is explicit via `neighbor ...
    // activate` in the AF submode).
    let numeric =
        args.len() == 2 && args[0].parse::<u16>().is_ok() && args[1].parse::<u8>().is_ok();
    if numeric {
        associate_af_with_last_neighbor(rt, sess, af);
    }
    sess.mode = Mode::BgpAf(asn);
    Vec::new()
}

/// Drop one address family from every peer and from the best /
/// backup / best-external tables (`no address-family <af>`).
fn remove_af(rt: &mut Router, af: AddressFamily) {
    for peer in rt.mpbgp.peers.values_mut() {
        peer.families.retain(|f| *f != af);
        peer.add_path.retain(|f| *f != af);
        peer.paths.retain(|(f, _), _| *f != af);
    }
    rt.mpbgp.best.retain(|(f, _), _| *f != af);
    rt.mpbgp.backup.retain(|(f, _), _| *f != af);
    rt.mpbgp.best_external.retain(|(f, _), _| *f != af);
}

/// Associate `af` with the most recently configured `neighbor ...
/// remote-as` line in the session history (module save form: one
/// `address-family <afi> <safi>` line per peer, right after that
/// peer's `neighbor ... remote-as` line). Stops at a mode boundary
/// (`router bgp`, `exit`, `end`) so a stale neighbour from an
/// earlier block is never claimed. Other `neighbor ...` lines
/// (`add-path`, `route-reflector-client`, `activate`, ...) are
/// skipped, not treated as peer declarations: an `address-family`
/// line for the same peer follows them, and the peer declaration
/// is the `remote-as` line underneath.
fn associate_af_with_last_neighbor(rt: &mut Router, sess: &Session, af: AddressFamily) {
    for line in sess.history.iter().rev() {
        if line.starts_with("router bgp") || line == "exit" || line == "end" {
            break;
        }
        if let Some(rest) = line.strip_prefix("neighbor ") {
            let words: Vec<&str> = rest.split_whitespace().collect();
            if words.len() >= 3 && words[1] == "remote-as" {
                if let Some(ip) = crate::parse_ip(words[0]) {
                    let _ = ensure_mp_peer(rt, ip, af);
                }
                break;
            }
            // Any other `neighbor ...` line: not a peer declaration;
            // keep scanning for the `remote-as` line underneath.
        }
    }
}

/// `bgp ...` under `router bgp`: confederation, cluster-id,
/// `default ipv4-unicast`, graceful-restart. Returns `None` for forms
/// Phase 1 owns (`bgp router-id`) or does not know, so Phase 1 runs
/// next.
fn bgp_global_cmd(
    rt: &mut Router,
    _sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if args.is_empty() {
        return Some(crate::cli::incomplete(rt));
    }
    match args[0] {
        "confederation" => {
            if args.len() >= 2 && args[1] == "identifier" {
                if args.len() != 3 {
                    return Some(crate::cli::invalid(rt));
                }
                if negate {
                    rt.mpbgp.confederation = None;
                    crate::cli::mark_dirty(rt);
                    return Some(Vec::new());
                }
                let id = match parse_u32(args[2]) {
                    Some(n) => n,
                    None => return Some(crate::cli::invalid(rt)),
                };
                let members = rt
                    .mpbgp
                    .confederation
                    .as_ref()
                    .map(|c| c.members.clone())
                    .unwrap_or_default();
                return Some(match rt.mpbgp.set_confederation(id, members) {
                    Ok(()) => {
                        crate::cli::mark_dirty(rt);
                        Vec::new()
                    }
                    Err(e) => err_line(&e),
                });
            }
            if args.len() >= 2 && args[1] == "peers" {
                if args.len() < 3 {
                    return Some(crate::cli::incomplete(rt));
                }
                if negate {
                    if let Some(c) = rt.mpbgp.confederation.as_mut() {
                        c.members.clear();
                    }
                    crate::cli::mark_dirty(rt);
                    return Some(Vec::new());
                }
                let mut members = Vec::new();
                for w in &args[2..] {
                    match parse_u32(w) {
                        Some(n) => members.push(n),
                        None => return Some(crate::cli::invalid(rt)),
                    }
                }
                let id = rt
                    .mpbgp
                    .confederation
                    .as_ref()
                    .map(|c| c.confed_id)
                    .unwrap_or(0);
                return Some(match rt.mpbgp.set_confederation(id, members) {
                    Ok(()) => {
                        crate::cli::mark_dirty(rt);
                        Vec::new()
                    }
                    Err(e) => err_line(&e),
                });
            }
            Some(crate::cli::invalid(rt))
        }
        "cluster-id" => {
            // `bgp cluster-id <ip>` (route-reflector cluster ID).
            if args.len() != 2 {
                return Some(crate::cli::invalid(rt));
            }
            if negate {
                if let Some(r) = rt.mpbgp.reflector.as_mut() {
                    r.cluster_id = None;
                }
                crate::cli::mark_dirty(rt);
                return Some(Vec::new());
            }
            let id = match crate::parse_ip(args[1]) {
                Some(ip) => ip,
                None => return Some(crate::cli::invalid(rt)),
            };
            let refl = rt
                .mpbgp
                .reflector
                .get_or_insert(crate::mpbgp::RouteReflector {
                    cluster_id: None,
                    clients: Vec::new(),
                });
            refl.cluster_id = Some(id);
            crate::cli::mark_dirty(rt);
            Some(Vec::new())
        }
        "default" => {
            // `bgp default ipv4-unicast` / `no bgp default
            // ipv4-unicast`: neighbours are NOT auto-activated for
            // ipv4 unicast in this engine (Phase 1 `activated`
            // defaults to false), so the `no` form is already the
            // behaviour and the bare form has nothing to change.
            // Accepted as a documented no-op (see the report).
            if args.len() == 2 && args[1] == "ipv4-unicast" {
                crate::cli::mark_dirty(rt);
                Some(Vec::new())
            } else {
                Some(crate::cli::invalid(rt))
            }
        }
        "graceful-restart" => Some(bgp_graceful_restart(rt, &args[1..], negate)),
        // `bgp router-id` and anything else: Phase 1 owns it.
        _ => None,
    }
}

/// `bgp graceful-restart [restart-time <n>]` (Cisco) /
/// `graceful-restart [restart-time <n>]` (EOS) under `router bgp`.
/// Sets the restart time on every configured MP peer (default 120 s).
fn bgp_graceful_restart(rt: &mut Router, args: &[&str], negate: bool) -> Vec<String> {
    let secs: u16 = if args.is_empty() {
        120
    } else if args.len() == 2 && args[0] == "restart-time" {
        match args[1].parse::<u16>() {
            Ok(n) if n >= 1 => n,
            _ => return crate::cli::invalid(rt),
        }
    } else {
        return crate::cli::invalid(rt);
    };
    if negate {
        for peer in rt.mpbgp.peers.values_mut() {
            peer.graceful_restart.restart_time_secs = 120;
        }
        // `no bgp graceful-restart` disables GR (the W6 store
        // records 0 = disabled); the peers fall back to the 120 s
        // default.
        rt.gr.bgp.restart_time_secs = 0;
        crate::cli::mark_dirty(rt);
        return Vec::new();
    }
    for peer in rt.mpbgp.peers.values_mut() {
        peer.graceful_restart.restart_time_secs = secs;
    }
    // Single writer for this form: the global GR store (read by
    // `show graceful-restart` and W6's save) tracks the same value
    // as the per-peer MP-BGP timers.
    rt.gr.bgp.restart_time_secs = secs as u64;
    crate::cli::enable_feature_quiet(rt, "graceful-restart");
    crate::cli::mark_dirty(rt);
    Vec::new()
}

/// `rd <admin>:<assigned>` under `router bgp` (BGP VRF context;
/// history scan for the VRF name). Writes the MP-BGP store and
/// mirrors into the vrf2 store + the model VRF's `rd` string, so
/// the global VRF path and the BGP path stay in sync (W3 owns the
/// `vrf` context line; this is the other writer).
fn bgp_rd(rt: &mut Router, sess: &mut Session, args: &[&str], negate: bool) -> Vec<String> {
    if args.len() != 1 {
        return crate::cli::invalid(rt);
    }
    let name = match current_bgp_vrf(sess) {
        Some(n) => n,
        None => return crate::cli::invalid(rt),
    };
    if negate {
        if let Some((rd, _, _)) = rt.mpbgp.vrfs.get_mut(&name) {
            *rd = RouteDistinguisher::as2(0, 0);
            crate::cli::mark_dirty(rt);
        }
        let _ = rt.vrf2.clear_rd(&name);
        if let Some(v) = rt.vrfs.iter_mut().find(|v| v.name == name) {
            v.rd = None;
        }
        return Vec::new();
    }
    let rd = match parse_rd(args[0]) {
        Some(r) => r,
        None => return crate::cli::invalid(rt),
    };
    match rt.mpbgp.vrfs.get_mut(&name) {
        Some((r, _, _)) => {
            *r = rd;
            // Mirror into vrf2 + the model VRF (best effort: a
            // value with no vrf2 form keeps the MP-BGP value only).
            if let Some(vrd) = vrf2_rd(&rd) {
                rt.vrf2.add_vrf(&name);
                let _ = rt.vrf2.set_rd(&name, vrd);
                if let Some(v) = rt.vrfs.iter_mut().find(|v| v.name == name) {
                    v.rd = Some(vrd.render());
                }
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        None => crate::cli::invalid(rt),
    }
}

/// Convert an MP-BGP wire RD into the vrf2 form. Returns `None`
/// when the assigned number cannot fit the vrf2 constructor (a
/// 4-byte ASN or IP RD with nn > 16 bits).
fn vrf2_rd(rd: &RouteDistinguisher) -> Option<crate::vrf2::RouteDistinguisher> {
    match rd.rd_type {
        0 | 2 => crate::vrf2::RouteDistinguisher::asn(rd.admin, rd.assigned).ok(),
        1 => crate::vrf2::RouteDistinguisher::ip(rd.admin, rd.assigned).ok(),
        _ => None,
    }
}

/// `route-target import|export <rt>` under `router bgp` (BGP VRF
/// context; history scan for the VRF name).
fn bgp_route_target(
    rt: &mut Router,
    sess: &mut Session,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.len() != 2 {
        return crate::cli::invalid(rt);
    }
    let name = match current_bgp_vrf(sess) {
        Some(n) => n,
        None => return crate::cli::invalid(rt),
    };
    let comm = match parse_ext_community(args[1]) {
        Some(c) => c,
        None => return crate::cli::invalid(rt),
    };
    let vrf = match rt.mpbgp.vrfs.get_mut(&name) {
        Some(v) => v,
        None => return crate::cli::invalid(rt),
    };
    let list = match args[0] {
        "import" => &mut vrf.1,
        "export" => &mut vrf.2,
        _ => return crate::cli::invalid(rt),
    };
    if negate {
        list.retain(|c| *c != comm);
    } else if !list.contains(&comm) {
        list.push(comm);
    }
    // Mirror into the vrf2 store when the target parses as a
    // vrf2 RD (the common `ASN:nn` / `IP:nn` form); raw-hex
    // extended communities stay MP-BGP-only.
    if let Some(target) = crate::vrf2::RouteDistinguisher::parse(args[1]) {
        rt.vrf2.add_vrf(&name);
        if negate {
            if args[0] == "import" {
                rt.vrf2.remove_import_rt(&name, &target);
            } else {
                rt.vrf2.remove_export_rt(&name, &target);
            }
        } else if args[0] == "import" {
            let _ = rt.vrf2.add_import_rt(&name, target);
        } else {
            let _ = rt.vrf2.add_export_rt(&name, target);
        }
    }
    crate::cli::mark_dirty(rt);
    Vec::new()
}

/// `neighbor ...` under `router bgp` (MP forms only). Returns `None`
/// for everything Phase 1 owns (`neighbor <ip> remote-as`,
/// `update-source`, ...), so Phase 1 runs next.
fn bgp_neighbor_bgp_mode(rt: &mut Router, args: &[&str], negate: bool) -> Option<Vec<String>> {
    if args.len() < 2 {
        return Some(crate::cli::invalid(rt));
    }
    let ip = match crate::parse_ip(args[0]) {
        Some(ip) => ip,
        None => return Some(crate::cli::invalid(rt)),
    };
    match args[1] {
        "route-reflector-client" => {
            // Save form: `neighbor <ip> route-reflector-client` at
            // bgp-mode level (one-space indent in the module save).
            if args.len() != 2 {
                return Some(crate::cli::invalid(rt));
            }
            if negate {
                if let Some(peer) = rt.mpbgp.peers.get_mut(&ip) {
                    peer.rr_client = false;
                }
                if let Some(r) = rt.mpbgp.reflector.as_mut() {
                    r.clients.retain(|c| *c != ip);
                }
                crate::cli::mark_dirty(rt);
                return Some(Vec::new());
            }
            crate::cli::enable_feature_quiet(rt, "mp-bgp");
            if !rt.mpbgp.peers.contains_key(&ip) {
                match rt.bgp.neighbours.get(&ip).map(|n| n.remote_as) {
                    Some(remote_as) => {
                        let _ = rt.mpbgp.add_peer(ip, remote_as, Vec::new());
                    }
                    None => return Some(crate::cli::invalid(rt)),
                }
            }
            Some(match rt.mpbgp.set_rr_client(ip, None) {
                Ok(()) => {
                    crate::cli::mark_dirty(rt);
                    Vec::new()
                }
                Err(e) => err_line(&e),
            })
        }
        _ => None,
    }
}

/// BGP address-family submode hook.
pub fn bgp_af_hook(
    rt: &mut Router,
    _io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    // Phase 1 owns the ipv4-unicast AF; this hook only claims MP AFs.
    let af = current_af(sess)?;
    if af.afi == 1 && af.safi == 1 {
        return None;
    }
    Some(bgp_af_cmd(rt, sess, af, toks, negate))
}

/// One command inside an MP-BGP address-family submode.
fn bgp_af_cmd(
    rt: &mut Router,
    sess: &mut Session,
    af: AddressFamily,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    match toks[0] {
        "neighbor" => bgp_af_neighbor(rt, sess, af, &toks[1..], negate),
        "address-family" => {
            // Save-form accommodation: the module save output emits
            // one `address-family <afi> <safi>` line per peer, so a
            // second peer's (or a second AF's) line arrives while
            // still inside the AF submode. Parse it, associate it
            // with the most recently declared `neighbor ... remote-as`
            // line, and let the history scan make it the current AF
            // for the lines that follow. The association always runs:
            // the same AF can appear for a different peer right after
            // that peer's `remote-as` line, so "same AF as current"
            // does not mean "same peer".
            let new_af = match parse_af(&toks[1..]) {
                Some(a) => a,
                None => return crate::cli::invalid(rt),
            };
            if negate {
                remove_af(rt, new_af);
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::enable_feature_quiet(rt, "mp-bgp");
            if new_af == AddressFamily::evpn() {
                crate::cli::enable_feature_quiet(rt, "evpn");
            }
            associate_af_with_last_neighbor(rt, sess, new_af);
            Vec::new()
        }
        "network" => {
            // No origination API for MP AFs in the module (vpnv4/vpnv6
            // routes come from VRFs / received paths).
            let _ = sess;
            err_line("network is not implemented in MP-BGP address families: vpnv4/vpnv6 routes come from VRF imports and received paths")
        }
        // `exit-address-family` never reaches here: `current_af`
        // returns `None` for it (it is a mode-exit line), so Phase 1
        // handles it.
        _ => crate::cli::invalid(rt),
    }
}

/// `neighbor ...` inside an MP-BGP address-family submode.
fn bgp_af_neighbor(
    rt: &mut Router,
    _sess: &mut Session,
    af: AddressFamily,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if args.len() < 2 {
        return crate::cli::incomplete(rt);
    }
    let ip = match crate::parse_ip(args[0]) {
        Some(ip) => ip,
        None => return crate::cli::invalid(rt),
    };
    match args[1] {
        "activate" => {
            if args.len() != 2 {
                return crate::cli::invalid(rt);
            }
            if negate {
                if let Some(peer) = rt.mpbgp.peers.get_mut(&ip) {
                    peer.families.retain(|f| *f != af);
                    peer.paths.retain(|(f, _), _| *f != af);
                }
                rt.mpbgp.best.retain(|(f, _), _| *f != af);
                rt.mpbgp.backup.retain(|(f, _), _| *f != af);
                rt.mpbgp.best_external.retain(|(f, _), _| *f != af);
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::enable_feature_quiet(rt, "mp-bgp");
            match ensure_mp_peer(rt, ip, af) {
                Ok(()) => {
                    crate::cli::mark_dirty(rt);
                    Vec::new()
                }
                Err(e) => err_line(&e),
            }
        }
        "route-reflector-client" => {
            if args.len() != 2 {
                return crate::cli::invalid(rt);
            }
            if negate {
                if let Some(peer) = rt.mpbgp.peers.get_mut(&ip) {
                    peer.rr_client = false;
                }
                if let Some(r) = rt.mpbgp.reflector.as_mut() {
                    r.clients.retain(|c| *c != ip);
                }
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            match ensure_mp_peer(rt, ip, af) {
                Ok(()) => match rt.mpbgp.set_rr_client(ip, None) {
                    Ok(()) => {
                        crate::cli::mark_dirty(rt);
                        Vec::new()
                    }
                    Err(e) => err_line(&e),
                },
                Err(e) => err_line(&e),
            }
        }
        "send-community" => {
            if args.len() != 2 {
                return crate::cli::invalid(rt);
            }
            match ensure_mp_peer(rt, ip, af) {
                Ok(()) => {
                    if let Some(peer) = rt.mpbgp.peers.get_mut(&ip) {
                        peer.send_community = !negate;
                    }
                    crate::cli::mark_dirty(rt);
                    Vec::new()
                }
                Err(e) => err_line(&e),
            }
        }
        "add-path" => {
            // `neighbor <ip> add-path [send|receive] [all]` — the
            // module records the AF as add-path enabled for the peer.
            if args.len() > 4 {
                return crate::cli::invalid(rt);
            }
            if negate {
                if let Some(peer) = rt.mpbgp.peers.get_mut(&ip) {
                    peer.add_path.retain(|f| *f != af);
                    crate::cli::mark_dirty(rt);
                }
                return Vec::new();
            }
            match ensure_mp_peer(rt, ip, af) {
                Ok(()) => match rt.mpbgp.enable_add_path(ip, af) {
                    Ok(()) => {
                        crate::cli::mark_dirty(rt);
                        Vec::new()
                    }
                    Err(e) => err_line(&e),
                },
                Err(e) => err_line(&e),
            }
        }
        "remote-as" => {
            // Save-form accommodation: the module save output emits
            // the next neighbour's `neighbor ... remote-as` line
            // while still inside the AF submode (one-space indent).
            // Accept it here so the reload works (see the report).
            if args.len() != 3 {
                return crate::cli::invalid(rt);
            }
            let remote_as = match parse_u32(args[2]) {
                Some(n) => n,
                None => return crate::cli::invalid(rt),
            };
            if negate {
                return crate::cli::invalid(rt);
            }
            // Mirror the Phase 1 neighbour record.
            rt.bgp
                .neighbours
                .insert(ip, crate::bgp::BgpNeighbour::new(ip, remote_as, false));
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        "default-originate" | "maximum-routes" => {
            // No backing state in the module for MP AFs.
            err_line("neighbor default-originate / maximum-routes is not implemented in MP-BGP address families (no origination / prefix-limit state in MpPeer)")
        }
        _ => crate::cli::invalid(rt),
    }
}

/// `ip access-list` submode hook.
pub fn acl_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// `vrf` submode hook.
pub fn vrf_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// `vrf address-family` submode hook.
pub fn vrf_af_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// `line` submode hook.
pub fn line_hook(
    _rt: &mut Router,
    _io: &Io,
    _sess: &mut Session,
    _toks: &[&str],
    _negate: bool,
) -> Option<Vec<String>> {
    None
}

/// New-submode hook: called for every Phase 2 `Mode` variant.
/// This area owns `segment-routing mpls` under `router isis`
/// (W1 owns the ISIS commands themselves); `do`/`end`/`exit` and
/// `no <cmd>` are handled for that mode so the submode stays usable
/// in this scratch copy. `Mode::Tunnel` / `Mode::Vxlan` do not exist
/// yet — see `tunnel_if_hook` / `vxlan_if_hook` and the report.
pub fn mode_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match sess.mode.clone() {
        Mode::RouterIsis(_) => {
            if let Some(out) = crate::cli::config_common(rt, io, sess, toks, Mode::GlobalConfig) {
                return Some(out);
            }
            if toks[0] == "no" {
                if toks.len() < 2 {
                    return Some(crate::cli::incomplete(rt));
                }
                return mode_hook(rt, io, sess, &toks[1..], true);
            }
            match toks[0] {
                "segment-routing" => {
                    if toks.len() == 2 && toks[1] == "mpls" {
                        if negate {
                            return Some(crate::cli::invalid(rt));
                        }
                        crate::cli::enable_feature_quiet(rt, "mpls");
                        crate::cli::enable_feature_quiet(rt, "sr-mpls");
                        crate::cli::mark_dirty(rt);
                        return Some(Vec::new());
                    }
                    Some(crate::cli::invalid(rt))
                }
                _ => None,
            }
        }
        Mode::Vxlan(_) => vxlan_if_hook(rt, io, sess, toks, negate),
        Mode::EvpnInstance(vlan, to_bgp) => {
            // Exit parent: router-bgp for EOS `vlan` under
            // `router bgp`; global for IOS-XE instance and the
            // flattened save form.
            let parent = if to_bgp { Mode::RouterBgp(rt.bgp.local_as) } else { Mode::GlobalConfig };
            if let Some(out) = crate::cli::config_common(rt, io, sess, toks, parent) {
                return Some(out);
            }
            if toks[0] == "no" {
                if toks.len() < 2 {
                    return Some(crate::cli::incomplete(rt));
                }
                return Some(evpn_instance_cmd(rt, vlan, &toks[1..], true));
            }
            Some(evpn_instance_cmd(rt, vlan, toks, negate))
        }
        _ => None,
    }
}

/// Tunnel-interface configuration (`interface Tunnel<n>`), ready to
/// plug into the `Mode::Tunnel` dispatch the coordinator adds. The
/// tunnel number comes from the session history (the most recent
/// `interface Tunnel<n>` line). Tested directly until the mode lands.
pub fn tunnel_if_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    if let Some(out) = crate::cli::config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    if toks[0] == "no" {
        if toks.len() < 2 {
            return Some(crate::cli::incomplete(rt));
        }
        return tunnel_if_hook(rt, io, sess, &toks[1..], true);
    }
    let number = match &sess.mode {
        Mode::Tunnel(n) => Some(*n),
        _ => current_tunnel(sess),
    };
    let number = match number {
        Some(n) => n,
        None => return Some(crate::cli::invalid(rt)),
    };
    Some(tunnel_if_cmd(rt, io, sess, number, toks, negate))
}

/// Enter `interface Tunnel<n>` mode (called from
/// `cmd_interface`): creates the tunnel entry on first use.
pub fn enter_tunnel_mode(rt: &mut Router, sess: &mut Session, number: u32) {
    ensure_tunnel(rt, number);
    crate::cli::enable_feature_quiet(rt, "gre");
    sess.mode = Mode::Tunnel(number);
}

/// One command inside `interface Tunnel<n>`.
fn tunnel_if_cmd(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    number: u32,
    toks: &[&str],
    negate: bool,
) -> Vec<String> {
    match toks[0] {
        "tunnel" => tunnel_cmd(rt, io, number, &toks[1..], negate),
        "ip" => {
            // `ip address <ip>/<len>|<ip> <mask>` — the tunnel address.
            // The module save form writes `ip address <ip> /<len>`
            // (space before the slash); accept that too.
            if toks.len() >= 2 && toks[1] == "address" {
                let (ip, len) = if toks.len() == 4 && toks[3].starts_with('/') {
                    match (crate::parse_ip(toks[2]), toks[3][1..].parse::<u8>().ok()) {
                        (Some(ip), Some(len)) if len <= 32 => (ip, len),
                        _ => return crate::cli::invalid(rt),
                    }
                } else {
                    match parse_addr_args(&toks[2..]) {
                        Some(v) => v,
                        None => return crate::cli::invalid(rt),
                    }
                };
                ensure_tunnel(rt, number);
                if negate {
                    if let Some(t) = rt.tunnel.tunnels.get_mut(&number) {
                        t.tunnel_ip = None;
                    }
                    crate::cli::mark_dirty(rt);
                    return Vec::new();
                }
                return match rt.tunnel.set_tunnel_ip(number, ip, len) {
                    Ok(()) => {
                        crate::cli::mark_dirty(rt);
                        Vec::new()
                    }
                    Err(e) => err_line(&e),
                };
            }
            if toks.len() >= 2 && toks[1] == "nhrp" {
                return nhrp_cmd(rt, io, sess, number, &toks[2..], negate);
            }
            // EOS `ip security profile <name>` on the tunnel
            // (GRE-over-IPsec / VTI on vEOS Router / CloudEOS
            // only): binds the named EOS profile, same as
            // `tunnel protection ipsec profile` on Cisco.
            if toks.len() == 4 && toks[1] == "security" && toks[2] == "profile" {
                if rt.flavour != crate::flavour::Flavour::Eos {
                    return crate::cli::invalid(rt);
                }
                let name = toks[3];
                if negate {
                    let _ = rt.tunnel.remove_ipsec_protection(number);
                    rt.ipsec.crypto.eos_tunnel_profiles.remove(&number);
                    crate::cli::mark_dirty(rt);
                    return Vec::new();
                }
                if !rt.ipsec.crypto.eos_profiles.contains_key(name) {
                    return err_line(&format!("ip security profile '{name}' does not exist"));
                }
                return match rt.tunnel.apply_ipsec_protection(number, name) {
                    Ok(()) => {
                        rt.ipsec
                            .crypto
                            .eos_tunnel_profiles
                            .insert(number, name.to_string());
                        crate::cli::enable_feature_quiet(rt, "ipsec");
                        crate::cli::mark_dirty(rt);
                        Vec::new()
                    }
                    Err(e) => err_line(&e),
                };
            }
            crate::cli::invalid(rt)
        }
        _ => crate::cli::invalid(rt),
    }
}

/// Create the tunnel entry on first use (source 0 = unset until
/// `tunnel source` runs). Never overwrites an existing tunnel.
fn ensure_tunnel(rt: &mut Router, number: u32) {
    if !rt.tunnel.tunnels.contains_key(&number) {
        let _ = rt.tunnel.add_tunnel(number, 0, None, false);
    }
}

/// `tunnel ...` inside `interface Tunnel<n>`.
fn tunnel_cmd(rt: &mut Router, _io: &Io, number: u32, args: &[&str], negate: bool) -> Vec<String> {
    if args.is_empty() {
        return crate::cli::incomplete(rt);
    }
    match args[0] {
        "source" => {
            if args.len() != 2 {
                return crate::cli::invalid(rt);
            }
            let src = match parse_source_ref(rt, args[1]) {
                Some(ip) => ip,
                None => return crate::cli::invalid(rt),
            };
            ensure_tunnel(rt, number);
            if negate {
                if let Some(t) = rt.tunnel.tunnels.get_mut(&number) {
                    t.source = 0;
                }
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::enable_feature_quiet(rt, "gre");
            if let Some(t) = rt.tunnel.tunnels.get_mut(&number) {
                t.source = src;
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        "destination" => {
            if args.len() != 2 {
                return crate::cli::invalid(rt);
            }
            let dst = match crate::parse_ip(args[1]) {
                Some(ip) => ip,
                None => return crate::cli::invalid(rt),
            };
            ensure_tunnel(rt, number);
            if negate {
                if let Some(t) = rt.tunnel.tunnels.get_mut(&number) {
                    t.destination = None;
                }
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::enable_feature_quiet(rt, "gre");
            if let Some(t) = rt.tunnel.tunnels.get_mut(&number) {
                t.destination = Some(dst);
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        "mode" => {
            // `tunnel mode gre ip` / `tunnel mode gre multipoint`.
            if args.len() == 3 && args[1] == "gre" && args[2] == "ip" {
                ensure_tunnel(rt, number);
                if let Some(t) = rt.tunnel.tunnels.get_mut(&number) {
                    t.multipoint = false;
                }
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            if args.len() == 3 && args[1] == "gre" && args[2] == "multipoint" {
                if !rt.tunnel.supports_dmvpn() {
                    return err_line("tunnel mode gre multipoint (DMVPN) is not supported on this flavour (NOT-FOUND on Arista): EOS gets GRE only");
                }
                ensure_tunnel(rt, number);
                crate::cli::enable_feature_quiet(rt, "gre");
                crate::cli::enable_feature_quiet(rt, "dmvpn");
                if let Some(t) = rt.tunnel.tunnels.get_mut(&number) {
                    t.multipoint = true;
                }
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::invalid(rt)
        }
        "key" => {
            if args.len() != 2 {
                return crate::cli::invalid(rt);
            }
            let key = match parse_u32(args[1]) {
                Some(n) => n,
                None => return crate::cli::invalid(rt),
            };
            ensure_tunnel(rt, number);
            if negate {
                if let Some(t) = rt.tunnel.tunnels.get_mut(&number) {
                    t.key = None;
                }
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            match rt.tunnel.set_key(number, key) {
                Ok(()) => {
                    crate::cli::mark_dirty(rt);
                    Vec::new()
                }
                Err(e) => err_line(&e),
            }
        }
        "protection" => {
            // `tunnel protection ipsec profile <name>` (VTI,
            // GRE-over-IPsec) is Cisco-only: EOS uses
            // `ip security profile` on the tunnel instead.
            if rt.flavour != crate::flavour::Flavour::Iosxe {
                return crate::cli::invalid(rt);
            }
            // Binds the named `crypto ipsec
            // profile`; IKE installs a transport-mode SA for the
            // tunnel destination and `encap_protected` ESP-wraps
            // the GRE packets. EOS uses `ip security profile`
            // on the tunnel instead (see `ip_security_cmd`).
            if args.len() == 4 && args[1] == "ipsec" && args[2] == "profile" {
                let name = args[3];
                if negate {
                    let _ = rt.tunnel.remove_ipsec_protection(number);
                    rt.ipsec.crypto.tunnel_profiles.remove(&number);
                    crate::cli::mark_dirty(rt);
                    return Vec::new();
                }
                if !rt.ipsec.crypto.ipsec_profiles.contains_key(name) {
                    return err_line(&format!(
                        "crypto ipsec profile '{name}' does not exist"
                    ));
                }
                return match rt.tunnel.apply_ipsec_protection(number, name) {
                    Ok(()) => {
                        rt.ipsec
                            .crypto
                            .tunnel_profiles
                            .insert(number, name.to_string());
                        crate::cli::enable_feature_quiet(rt, "ipsec");
                        crate::cli::mark_dirty(rt);
                        Vec::new()
                    }
                    Err(e) => err_line(&e),
                };
            }
            crate::cli::invalid(rt)
        }
        "path-mtu-discovery" => {
            // EOS `tunnel path-mtu-discovery`: no backing state;
            // accepted as a prerequisite keyword (PMTUD has no
            // engine-visible effect here).
            if args.len() == 1 {
                crate::cli::mark_dirty(rt);
                Vec::new()
            } else {
                crate::cli::invalid(rt)
            }
        }
        _ => crate::cli::invalid(rt),
    }
}

/// `ip nhrp ...` inside `interface Tunnel<n>` (DMVPN, IOS-XE only).
fn nhrp_cmd(
    rt: &mut Router,
    io: &Io,
    _sess: &mut Session,
    number: u32,
    args: &[&str],
    negate: bool,
) -> Vec<String> {
    if !rt.tunnel.supports_dmvpn() {
        return err_line("ip nhrp (DMVPN) is not supported on this flavour (NOT-FOUND on Arista): EOS gets GRE only");
    }
    if args.is_empty() {
        return crate::cli::incomplete(rt);
    }
    match args[0] {
        "map" => {
            // `ip nhrp map multicast dynamic` (prerequisite keyword)
            // or `ip nhrp map <tunnel-ip> <nbma-ip>` (static mapping).
            if args.len() == 3 && args[1] == "multicast" && args[2] == "dynamic" {
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            if args.len() == 3 {
                let (tun, nbma) = match (crate::parse_ip(args[1]), crate::parse_ip(args[2])) {
                    (Some(t), Some(n)) => (t, n),
                    _ => return crate::cli::invalid(rt),
                };
                if negate {
                    rt.tunnel.nhrp_cache.remove(&tun);
                    crate::cli::mark_dirty(rt);
                    return Vec::new();
                }
                rt.tunnel.nhrp_cache.insert(
                    tun,
                    crate::tunnel::NhrpEntry {
                        proto_addr: tun,
                        nbma_addr: nbma,
                        registered: false,
                        expires_at: None,
                    },
                );
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::invalid(rt)
        }
        "network-id" => {
            // `ip nhrp network-id <n>`: DMVPN scoping id; no backing
            // field in the module — accepted as a prerequisite
            // keyword for a DMVPN tunnel.
            if args.len() == 2 && parse_u32(args[1]).is_some() {
                crate::cli::mark_dirty(rt);
                Vec::new()
            } else {
                crate::cli::invalid(rt)
            }
        }
        "nhs" => {
            // `ip nhrp nhs <hub-tunnel-ip>`: sets the hub and (when a
            // static NBMA mapping for the hub exists) sends a real
            // NHRP Registration Request immediately.
            if args.len() != 2 {
                return crate::cli::invalid(rt);
            }
            let hub = match crate::parse_ip(args[1]) {
                Some(ip) => ip,
                None => return crate::cli::invalid(rt),
            };
            if negate {
                rt.tunnel.nhrp_hub = None;
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            crate::cli::enable_feature_quiet(rt, "gre");
            crate::cli::enable_feature_quiet(rt, "dmvpn");
            rt.tunnel.nhrp_hub = Some(hub);
            crate::cli::mark_dirty(rt);
            send_nhrp_registration(rt, io, number);
            Vec::new()
        }
        "shortcut" => {
            // `ip nhrp shortcut` (DMVPN Phase 3) / `no ...` (Phase 2).
            if args.len() != 1 {
                return crate::cli::invalid(rt);
            }
            rt.tunnel.dmvpn_phase = if negate { 2 } else { 3 };
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        "redirect" => {
            // `ip nhrp redirect` (hub redirects spokes, Phase 3).
            if args.len() != 1 {
                return crate::cli::invalid(rt);
            }
            if !negate {
                rt.tunnel.dmvpn_phase = 3;
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        _ => crate::cli::invalid(rt),
    }
}

/// Send an NHRP Registration Request for `number` to its hub (when
/// the hub's NBMA address is known from a static mapping). Used when
/// `ip nhrp nhs` is configured.
fn send_nhrp_registration(rt: &mut Router, io: &Io, number: u32) {
    let hub = match rt.tunnel.nhrp_hub {
        Some(h) => h,
        None => return,
    };
    let nbma = match rt.tunnel.nhrp_lookup(hub) {
        Some(n) => n,
        None => return,
    };
    let pkt = match rt.tunnel.build_registration(number) {
        Ok(p) => p,
        Err(_) => return,
    };
    let gre = GreHeader {
        checksum_present: false,
        key_present: false,
        sequence_present: false,
        key: None,
        sequence: None,
        protocol: GRE_PROTO_NHRP,
    };
    let mut gre_bytes = gre.encode();
    gre_bytes.extend_from_slice(&pkt.encode());
    let src = match rt.tunnel.tunnels.get(&number) {
        Some(t) => t.source,
        None => return,
    };
    if src == 0 {
        return;
    }
    let ip_bytes = build_ipv4(src, nbma, PROTO_GRE, 64, &gre_bytes, 0);
    // The egress port is the interface that owns the source address;
    // fall back to port 1 when it cannot be resolved.
    let (port, src_mac) = match rt.own_ipv4s().into_iter().find(|(ip, _, _, _)| *ip == src) {
        Some((_, idx, mac, _)) => (idx, mac),
        None => match rt.interface(1) {
            Some(i) => (1, i.mac),
            None => return,
        },
    };
    let dst_mac = match crate::arp::lookup(rt, nbma) {
        Some(m) => m,
        None => return,
    };
    let frame = build_eth(dst_mac, src_mac, ETHERTYPE_IPV4, &ip_bytes);
    io.send(port, &frame);
}

/// VXLAN-interface configuration (`interface Vxlan<n>` on EOS,
/// `interface nve<n>` on IOS-XE), ready to plug into the
/// `Mode::Vxlan` dispatch the coordinator adds. The interface name
/// comes from the session history. Tested directly until the mode lands.
pub fn vxlan_if_hook(
    rt: &mut Router,
    io: &Io,
    sess: &mut Session,
    toks: &[&str],
    negate: bool,
) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    if let Some(out) = crate::cli::config_common(rt, io, sess, toks, Mode::GlobalConfig) {
        return Some(out);
    }
    if toks[0] == "no" {
        if toks.len() < 2 {
            return Some(crate::cli::incomplete(rt));
        }
        return vxlan_if_hook(rt, io, sess, &toks[1..], true);
    }
    if !matches!(sess.mode, Mode::Vxlan(_)) && current_vxlan_if(sess).is_none() {
        return Some(crate::cli::invalid(rt));
    }
    Some(vxlan_if_cmd(rt, sess, toks, negate))
}

/// One command inside `interface Vxlan<n>` / `interface nve<n>`.
fn vxlan_if_cmd(rt: &mut Router, _sess: &mut Session, toks: &[&str], negate: bool) -> Vec<String> {
    match toks[0] {
        "vxlan" => {
            // EOS: `vxlan source-interface Loopback0`,
            // `vxlan udp-port 4789`, `vxlan vlan <v> vni <n>`,
            // `vxlan vni <n> flood evpn`.
            if toks.len() < 2 {
                return crate::cli::incomplete(rt);
            }
            match toks[1] {
                "source-interface" => {
                    if toks.len() != 3 {
                        return crate::cli::invalid(rt);
                    }
                    if negate {
                        rt.vxlan.source_ip = None;
                        rt.vxlan.source_interface = None;
                        crate::cli::mark_dirty(rt);
                        return Vec::new();
                    }
                    let ip = match parse_source_ref(rt, toks[2]) {
                        Some(ip) => ip,
                        None => return crate::cli::invalid(rt),
                    };
                    crate::cli::enable_feature_quiet(rt, "vxlan");
                    rt.vxlan.set_source(ip);
                    rt.vxlan.source_interface = if crate::parse_ip(toks[2]).is_some() { None } else { Some(toks[2].to_string()) };
                    crate::cli::mark_dirty(rt);
                    Vec::new()
                }
                "flood" => {
                    // EOS `vxlan flood vtep <ip>` static list.
                    if toks.len() == 4 && toks[2] == "vtep" {
                        let ip = match crate::parse_ip(toks[3]) {
                            Some(ip) => ip,
                            None => return crate::cli::invalid(rt),
                        };
                        crate::cli::enable_feature_quiet(rt, "vxlan");
                        if negate {
                            rt.vxlan.remove_static_flood(ip);
                        } else {
                            rt.vxlan.add_static_flood(ip);
                        }
                        crate::cli::mark_dirty(rt);
                        return Vec::new();
                    }
                    crate::cli::invalid(rt)
                }
                "udp-port" => {
                    if toks.len() != 3 {
                        return crate::cli::invalid(rt);
                    }
                    match toks[2] {
                        "4789" => Vec::new(),
                        _ => {
                            err_line("vxlan udp-port other than 4789 is not implemented (RFC 7348)")
                        }
                    }
                }
                "vlan" => {
                    // `vxlan vlan <v> vni <n>`
                    if toks.len() != 5 || toks[3] != "vni" {
                        return crate::cli::invalid(rt);
                    }
                    let (vlan, id) = match (parse_u16(toks[2]), parse_u32(toks[4])) {
                        (Some(v), Some(n)) => (v, n),
                        _ => return crate::cli::invalid(rt),
                    };
                    if negate {
                        rt.vxlan.vnis.remove(&id);
                        crate::cli::mark_dirty(rt);
                        return Vec::new();
                    }
                    crate::cli::enable_feature_quiet(rt, "vxlan");
                    rt.vxlan.add_vni(id, Some(vlan), "default", None, None);
                    crate::cli::mark_dirty(rt);
                    Vec::new()
                }
                "vni" => {
                    // EOS `vxlan vni <n> flood evpn`.
                    if toks.len() == 5 && toks[3] == "flood" && toks[4] == "evpn" {
                        let id = match parse_u32(toks[2]) {
                            Some(n) => n,
                            None => return crate::cli::invalid(rt),
                        };
                        crate::cli::enable_feature_quiet(rt, "evpn");
                        match rt.vxlan.vnis.get_mut(&id) {
                            Some(v) => {
                                v.flood_mode = if negate { FloodMode::Static } else { FloodMode::Evpn };
                                if !negate { v.evpn_enabled = true; }
                                crate::cli::mark_dirty(rt);
                                return Vec::new();
                            }
                            None => return crate::cli::invalid(rt),
                        }
                    }
                    crate::cli::invalid(rt)
                }
                _ => crate::cli::invalid(rt),
            }
        }
        "source-interface" => {
            // Cisco NVE: `source-interface Loopback0`
            if toks.len() != 2 {
                return crate::cli::invalid(rt);
            }
            if negate {
                rt.vxlan.source_ip = None;
                rt.vxlan.source_interface = None;
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            let ip = match parse_source_ref(rt, toks[1]) {
                Some(ip) => ip,
                None => return crate::cli::invalid(rt),
            };
            crate::cli::enable_feature_quiet(rt, "vxlan");
            rt.vxlan.set_source(ip);
            rt.vxlan.source_interface = if crate::parse_ip(toks[1]).is_some() { None } else { Some(toks[1].to_string()) };
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        "host-reachability" => {
            // Cisco NVE: `host-reachability protocol bgp` (EVPN
            // control plane — prerequisite keyword).
            if toks.len() == 3 && toks[1] == "protocol" && toks[2] == "bgp" {
                crate::cli::enable_feature_quiet(rt, "evpn");
                crate::cli::mark_dirty(rt);
                Vec::new()
            } else {
                crate::cli::invalid(rt)
            }
        }
        "member" => {
            // Cisco NVE: `member vni <n> [vrf <name>|mcast-group <ip>]`
            if toks.len() < 3 || toks[1] != "vni" {
                return crate::cli::invalid(rt);
            }
            let id = match parse_u32(toks[2]) {
                Some(n) => n,
                None => return crate::cli::invalid(rt),
            };
            if negate {
                rt.vxlan.vnis.remove(&id);
                crate::cli::mark_dirty(rt);
                return Vec::new();
            }
            let mut vrf = "default";
            let mut vlan = None;
            let mut ingress = false;
            let mut i = 3;
            while i < toks.len() {
                match toks[i] {
                    "vrf" => {
                        vrf = match toks.get(i + 1) {
                            Some(v) => v,
                            None => return crate::cli::invalid(rt),
                        };
                        i += 2;
                    }
                    "vlan" => {
                        vlan = match toks.get(i + 1).and_then(|w| parse_u16(w)) {
                            Some(v) if (1..=4094).contains(&v) => Some(v),
                            _ => return crate::cli::invalid(rt),
                        };
                        i += 2;
                    }
                    "ingress-replication" => {
                        ingress = true;
                        i += 1;
                    }
                    "mcast-group" => {
                        return err_line("member vni mcast-group is not implemented: multicast underlay is not implemented (ingress replication is used)");
                    }
                    _ => return crate::cli::invalid(rt),
                }
            }
            crate::cli::enable_feature_quiet(rt, "vxlan");
            rt.vxlan.add_vni(id, vlan, vrf, None, None);
            if let Some(v) = rt.vxlan.vnis.get_mut(&id) {
                if ingress {
                    v.ingress_replication = true;
                }
                // IOS-XE: flood mode follows the switch-wide
                // ingress-replication protocol.
                if rt.vxlan.ingress_replication_bgp {
                    v.flood_mode = FloodMode::Evpn;
                    v.evpn_enabled = true;
                }
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        "peer-ip" => {
            // Cisco NVE static peer: `peer-ip <ip>`.
            if toks.len() != 2 {
                return crate::cli::invalid(rt);
            }
            let ip = match crate::parse_ip(toks[1]) {
                Some(ip) => ip,
                None => return crate::cli::invalid(rt),
            };
            crate::cli::enable_feature_quiet(rt, "vxlan");
            if negate {
                rt.vxlan.remove_static_flood(ip);
            } else {
                rt.vxlan.add_static_flood(ip);
            }
            crate::cli::mark_dirty(rt);
            Vec::new()
        }
        "ingress-replication" => {
            // Cisco NVE: `ingress-replication protocol static|bgp`.
            if toks.len() == 3 && toks[1] == "protocol" && matches!(toks[2], "static" | "bgp") {
                let bgp_mode = toks[2] == "bgp" && !negate;
                rt.vxlan.ingress_replication_bgp = bgp_mode;
                if bgp_mode {
                    crate::cli::enable_feature_quiet(rt, "evpn");
                }
                for v in rt.vxlan.vnis.values_mut() {
                    v.flood_mode = if bgp_mode { FloodMode::Evpn } else { FloodMode::Static };
                    if bgp_mode {
                        v.evpn_enabled = true;
                    }
                }
                crate::cli::mark_dirty(rt);
                Vec::new()
            } else {
                crate::cli::invalid(rt)
            }
        }
        _ => crate::cli::invalid(rt),
    }
}

/// Privileged/user EXEC hook: `reload`, `traceroute`, `watch`,
/// `copy ... tftp:` and other exec commands this area owns.
/// Return `None` for everything else.
pub fn exec_hook(_rt: &mut Router, _io: &Io, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// Top-level `show` hook: `show isis ...`, `show bfd ...`, etc.
/// Return `None` for shows this area does not own.
pub fn show_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "bgp" => Some(show_bgp(rt, &toks[1..])),
        "mpls" => Some(show_mpls(rt, &toks[1..])),
        "vxlan" => Some(show_vxlan(rt, &toks[1..])),
        "nve" => {
            if toks.len() >= 2 && toks[1] == "peers" {
                Some(show_nve_peers(rt))
            } else if toks.len() >= 2 && toks[1] == "vni" {
                Some(show_vxlan(rt, &["vni"]))
            } else if toks.len() == 1 {
                Some(show_vxlan(rt, &[]))
            } else {
                None
            }
        }
        "mac" => {
            if toks.len() >= 2 && toks[1] == "address-table" {
                Some(show_mac_table(rt))
            } else {
                None
            }
        }
        "l2vpn" => {
            if toks.len() >= 2 && (toks[1] == "xconnect" || toks[1] == "evpn") {
                Some(show_l2vpn(rt, toks[1]))
            } else {
                None
            }
        }
        "segment-routing" => {
            if toks.len() >= 2 && toks[1] == "srv6" {
                Some(show_srv6(rt, &toks[2..]))
            } else {
                Some(rt.sr.show_lines())
            }
        }
        "srv6" => Some(show_srv6(rt, &toks[1..])),
        "dmvpn" => Some(show_dmvpn(rt)),
        "interfaces" => {
            if toks.len() >= 2 && toks[1] == "tunnel" {
                Some(show_interfaces_tunnel(rt, toks.get(2).copied()))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// `show bgp ...` (top level): `show bgp vpnv4/vpnv6/evpn/l2vpn/
/// flowspec/link-state [unicast] [all|summary]`, `show bgp summary`.
fn show_bgp(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return show_mpbgp_summary(rt);
    }
    match args[0] {
        "vpnv4" => show_mpbgp_af(rt, AddressFamily::vpnv4(), &args[1..]),
        "vpnv6" => show_mpbgp_af(rt, AddressFamily::vpnv6(), &args[1..]),
        "evpn" => show_mpbgp_af(rt, AddressFamily::evpn(), &args[1..]),
        "l2vpn" => {
            if args.len() >= 2 && args[1] == "evpn" {
                show_mpbgp_af(rt, AddressFamily::evpn(), &args[2..])
            } else {
                vec!["% Invalid input".to_string()]
            }
        }
        "flowspec" => show_mpbgp_af(rt, AddressFamily::flowspec(), &args[1..]),
        "link-state" => show_mpbgp_af(rt, AddressFamily::bgp_ls(), &args[1..]),
        "ipv6" => err_line("show bgp ipv6 unicast is not implemented: plain IPv6 unicast BGP has no RIB drain in this engine (vpnv6 is implemented)"),
        "summary" => show_mpbgp_summary(rt),
        _ => vec!["% Invalid input".to_string()],
    }
}

/// `show bgp <af>` detail (or `summary`).
fn show_mpbgp_af(rt: &Router, af: AddressFamily, args: &[&str]) -> Vec<String> {
    let summary = args.contains(&"summary");
    // EVPN route-type filter: `route-type mac-ip|imet|ip-prefix`
    // (EOS) / plain `mac-ip|imet` accepted too.
    let mut route_type: Option<u8> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "unicast" | "all" | "summary" => i += 1,
            "route-type" => {
                route_type = match args.get(i + 1).copied() {
                    Some("mac-ip") => Some(2),
                    Some("imet") | Some("inclusive-multicast") => Some(3),
                    Some("ip-prefix") => Some(5),
                    _ => return vec!["% Invalid input".to_string()],
                };
                i += 2;
            }
            "mac-ip" => { route_type = Some(2); i += 1; }
            "imet" => { route_type = Some(3); i += 1; }
            _ => return vec!["% Invalid input".to_string()],
        }
    }
    let mut out = Vec::new();
    out.push(format!(
        "MP-BGP local AS {}  address-family {}",
        rt.mpbgp.local_as,
        af_name(af)
    ));
    for peer in rt.mpbgp.peers.values() {
        if !peer.families.contains(&af) {
            continue;
        }
        let paths = peer.paths.iter().filter(|((f, _), _)| *f == af).count();
        let state = rt.bgp.neighbours.get(&peer.ip)
            .map(|n| format!("{:?}", n.state))
            .unwrap_or_else(|| "-".to_string());
        out.push(format!(
            " neighbor {} remote-as {} state {} rr-client {} add-path {} paths {}",
            crate::format_ip(peer.ip),
            peer.remote_as,
            state,
            peer.rr_client,
            peer.add_path.contains(&af),
            paths
        ));
    }
    if summary {
        let n = rt.mpbgp.best.iter().filter(|((f, _), _)| *f == af).count();
        out.push(format!(" best paths {} (family {})", n, af_name(af)));
        return out;
    }
    let mut best: Vec<(&Vec<u8>, &MpPath)> = rt.mpbgp.best.iter()
        .filter(|((f, _), _)| *f == af)
        .map(|((_, nlri), path)| (nlri, path))
        .collect();
    best.sort_by(|a, b| a.0.cmp(b.0));
    for (nlri, path) in best {
        if let Some(want) = route_type {
            if nlri.first().copied() != Some(want) {
                continue;
            }
        }
        out.push(format!(" {}", mp_path_line(rt, af, nlri, path)));
    }
    if af == AddressFamily::evpn() {
        // Locally originated routes (Adj-RIB-Out desired set).
        for route in crate::evpn::desired_originated(rt) {
            if let Some(want) = route_type {
                if route.nlri.route_type() != want {
                    continue;
                }
            }
            let rts: Vec<String> = route.ext_communities.iter().map(|c| c.render()).collect();
            out.push(format!(
                " *>i{} next-hop {} rt [{}] local originated",
                crate::evpn::render_nlri(&route.nlri),
                crate::format_ip(route.next_hop),
                rts.join(" ")
            ));
        }
    }
    if af == AddressFamily::flowspec() {
        for rule in &rt.mpbgp.flowspec_rules {
            out.push(format!(" flowspec rule {:?}", rule));
        }
    }
    if af == AddressFamily::bgp_ls() {
        for fact in &rt.mpbgp.bgp_ls_facts {
            out.push(format!(" bgp-ls fact {:?}", fact));
        }
    }
    out
}

/// One best-path line for an MP-BGP AF show.
fn mp_path_line(_rt: &Router, af: AddressFamily, nlri: &[u8], path: &MpPath) -> String {
    let nh = if path.next_hop_v6 {
        format!("{:x}", path.next_hop)
    } else {
        crate::format_ip(path.next_hop as u32)
    };
    if af == AddressFamily::vpnv4() || af == AddressFamily::vpnv6() {
        if let Some(v) = VpnNlri::decode(nlri, af == AddressFamily::vpnv6()) {
            let pfx = if v.is_v6 {
                format!("{:x}/{}", v.prefix, v.len)
            } else {
                format!("{}/{}", crate::format_ip(v.prefix as u32), v.len)
            };
            let rd = format!("{}:{}", v.rd.admin, v.rd.assigned);
            let labels: Vec<String> = v.labels.iter().map(|l| l.to_string()).collect();
            return format!(
                "RD {} {} label [{}] next-hop {} local-pref {} med {}",
                rd,
                pfx,
                labels.join(","),
                nh,
                path.local_pref,
                path.med
            );
        }
    }
    if af == AddressFamily::evpn() {
        if let Some(n) = crate::mpbgp::EvpnNlri::decode(nlri) {
            let rts: Vec<String> = path.ext_communities.iter().map(|c| c.render()).collect();
            let pmsi = path.pmsi.as_ref().map(|p| format!(" pmsi type {} label {} tunnel {}", p.tunnel_type, p.label, p.tunnel_ipv4().map(crate::format_ip).unwrap_or_else(|| "-".to_string()))).unwrap_or_default();
            return format!(
                "*> {} next-hop {} rt [{}]{} as-path {:?} local-pref {}",
                crate::evpn::render_nlri(&n), nh, rts.join(" "), pmsi, path.as_path, path.local_pref
            );
        }
    }
    if af == AddressFamily::flowspec() {
        if let Some(rule) = crate::mpbgp::FlowSpecRule::decode_nlri(nlri) {
            return format!("flowspec {:?} next-hop {}", rule, nh);
        }
    }
    format!(
        "nlri {} next-hop {} local-pref {}",
        hex_bytes(nlri),
        nh,
        path.local_pref
    )
}

/// Hex rendering for undecodable NLRI bytes.
fn hex_bytes(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{:02x}", x))
        .collect::<Vec<_>>()
        .join("")
}

/// `show bgp summary` (all MP families).
fn show_mpbgp_summary(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!(
        "MP-BGP local AS {}  router-id {}",
        rt.mpbgp.local_as,
        rt.mpbgp
            .router_id
            .map(crate::format_ip)
            .unwrap_or_else(|| "-".to_string())
    ));
    for peer in rt.mpbgp.peers.values() {
        let fams: Vec<&str> = peer.families.iter().map(|f| af_name(*f)).collect();
        out.push(format!(
            " neighbor {} remote-as {} families [{}] paths {}",
            crate::format_ip(peer.ip),
            peer.remote_as,
            fams.join(","),
            peer.paths.len()
        ));
    }
    out.push(format!(
        " best paths {}  backup paths {}  best-external {}  flowspec rules {}  bgp-ls facts {}",
        rt.mpbgp.best.len(),
        rt.mpbgp.backup.len(),
        rt.mpbgp.best_external.len(),
        rt.mpbgp.flowspec_rules.len(),
        rt.mpbgp.bgp_ls_facts.len()
    ));
    if let Some(r) = &rt.mpbgp.reflector {
        out.push(format!(
            " route-reflector cluster-id {} clients {}",
            r.cluster_id
                .map(crate::format_ip)
                .unwrap_or_else(|| "-".to_string()),
            r.clients.len()
        ));
    }
    if let Some(c) = &rt.mpbgp.confederation {
        out.push(format!(
            " confederation {} members {:?}",
            c.confed_id, c.members
        ));
    }
    out
}

/// `show mpls ...`: `ldp neighbor|bindings`, `forwarding-table`,
/// `l3vpn [vrf NAME]`, `l2vpn`. (`show mpls interfaces` is NOT
/// implemented: per-interface MPLS state is not modelled — see the
/// report.)
fn show_mpls(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return rt.mpls.show_lines();
    }
    match args[0] {
        "ldp" => {
            if args.len() < 2 {
                return rt.mpls.show_lines();
            }
            match args[1] {
                "neighbor" => {
                    let mut out = vec![format!(
                        "MPLS LDP {}  LSR-ID {}  hello {}/{}s (secondary-only defaults)",
                        if rt.mpls.ldp_enabled {
                            "enabled"
                        } else {
                            "disabled"
                        },
                        crate::format_ip(rt.mpls.lsr_id),
                        rt.mpls.hello_interval_secs,
                        rt.mpls.hello_hold_secs
                    )];
                    for n in rt.mpls.neighbours.values() {
                        out.push(format!(
                            " neighbour {} state {:?} hold {} labels {} (ours {})",
                            crate::format_ip(n.lsr_id),
                            n.state,
                            n.hold_time,
                            n.advertised_labels.len(),
                            n.our_labels.len()
                        ));
                    }
                    out
                }
                "bindings" => {
                    let mut out = Vec::new();
                    for n in rt.mpls.neighbours.values() {
                        for ((pfx, len), label) in &n.advertised_labels {
                            out.push(format!(
                                " {} /{} label {} from {}",
                                crate::format_ip(*pfx),
                                len,
                                label,
                                crate::format_ip(n.lsr_id)
                            ));
                        }
                        for ((pfx, len), label) in &n.our_labels {
                            out.push(format!(
                                " {} /{} label {} advertised to {}",
                                crate::format_ip(*pfx),
                                len,
                                label,
                                crate::format_ip(n.lsr_id)
                            ));
                        }
                    }
                    if out.is_empty() {
                        out.push(" no LDP bindings".to_string());
                    }
                    out
                }
                _ => vec!["% Invalid input".to_string()],
            }
        }
        "forwarding-table" => {
            let mut out = vec![format!(
                "MPLS forwarding table: {} entries",
                rt.mpls.lfib.len()
            )];
            for (label, action) in &rt.mpls.lfib {
                out.push(format!(" label {} -> {:?}", label, action));
            }
            out
        }
        "l3vpn" => {
            let mut out = Vec::new();
            let filter = if args.len() == 3 && args[1] == "vrf" {
                Some(args[2])
            } else {
                None
            };
            for (name, (rd, import_rt, export_rt)) in &rt.mpls.vrfs {
                if let Some(f) = filter {
                    if f != name {
                        continue;
                    }
                }
                out.push(format!(
                    " vrf {} rd {}:{} import {:?} export {:?}",
                    name,
                    rd.admin,
                    rd.assigned,
                    import_rt.iter().map(hex8).collect::<Vec<_>>(),
                    export_rt.iter().map(hex8).collect::<Vec<_>>()
                ));
            }
            for (name, (rd, import_rt, export_rt)) in &rt.mpbgp.vrfs {
                if let Some(f) = filter {
                    if f != name {
                        continue;
                    }
                }
                out.push(format!(
                    " vrf {} (bgp) rd {}:{} import [{}] export [{}]",
                    name,
                    rd.admin,
                    rd.assigned,
                    import_rt
                        .iter()
                        .map(|c| c.render())
                        .collect::<Vec<_>>()
                        .join(","),
                    export_rt
                        .iter()
                        .map(|c| c.render())
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            if out.is_empty() {
                out.push(" no L3VPN VRFs".to_string());
            }
            out
        }
        "l2vpn" => show_l2vpn(rt, "l2vpn"),
        _ => vec!["% Invalid input".to_string()],
    }
}

/// Hex rendering for a raw 8-byte extended community.
fn hex8(b: &[u8; 8]) -> String {
    b.iter()
        .map(|x| format!("{:02x}", x))
        .collect::<Vec<_>>()
        .join("")
}

/// `show mpls l2vpn` / `show l2vpn xconnect|evpn`.
fn show_l2vpn(rt: &Router, which: &str) -> Vec<String> {
    if which == "evpn" {
        return show_mpbgp_af(rt, AddressFamily::evpn(), &[]);
    }
    let mut out = vec![format!("Pseudowires: {}", rt.mpls.pseudowires.len())];
    for pw in rt.mpls.pseudowires.values() {
        out.push(format!(
            " pseudowire {} peer {} local-label {} remote-label {:?} up {}",
            pw.vc_id,
            crate::format_ip(pw.peer),
            pw.local_label,
            pw.remote_label,
            pw.up
        ));
    }
    out
}

/// MAC address table (both flavours): local port vs remote VTEP,
/// static/flood-and-learn vs EVPN source.
fn show_mac_table(rt: &Router) -> Vec<String> {
    let mut out = vec![
        format!("MAC address table: {} entries", rt.vxlan.mac_table.len()),
        " Vlan/VNI  MAC Address       Type        Ports/VTEP          IP".to_string(),
    ];
    let mut entries: Vec<_> = rt.vxlan.mac_table.iter().collect();
    entries.sort_by_key(|((d, mac), _)| (format!("{:?}", d), *mac));
    for ((domain, mac), e) in entries {
        let dom = match domain {
            crate::vxlan::MacDomain::Vlan(v) => format!("vlan {}", v),
            crate::vxlan::MacDomain::Vni(v) => format!("vni {}", v),
        };
        let (typ, where_) = match e.location {
            crate::vxlan::MacLocation::Local(p) => (
                "dynamic".to_string(),
                rt.interface(p).map(|i| i.name.clone()).unwrap_or_else(|| format!("port {}", p)),
            ),
            crate::vxlan::MacLocation::Remote(vtep) => (
                if e.from_evpn { "evpn".to_string() } else { "vxlan".to_string() },
                format!("vtep {}", crate::format_ip(vtep)),
            ),
        };
        out.push(format!(
            " {:<10} {:<18} {:<11} {:<20} {}",
            dom,
            fmt_mac(mac),
            typ,
            where_,
            e.ip.map(crate::format_ip).unwrap_or_else(|| "-".to_string())
        ));
    }
    out
}

/// `show vxlan [vni|vtep|address-table|interface]` (EOS) /
/// `show nve [vni|peers]` (IOS-XE, mapped here).
fn show_vxlan(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        let mut out = rt.vxlan.show_lines();
        out.extend(show_nve_peers(rt));
        return out;
    }
    match args[0] {
        "vni" => {
            let mut out = vec![format!("VNIs: {}", rt.vxlan.vnis.len())];
            let mut vnis: Vec<_> = rt.vxlan.vnis.values().collect();
            vnis.sort_by_key(|v| v.id);
            for vni in vnis {
                let flood: Vec<String> = rt.vxlan.flood_list(vni.id).iter().map(|ip| crate::format_ip(*ip)).collect();
                out.push(format!(
                    " vni {} vlan {} vrf {} flood {} [{}] encap {} decap {} bum {} mtu-drops {} no-route-drops {} no-arp-drops {} decap-drops {}",
                    vni.id,
                    vni.vlan.map(|v| v.to_string()).unwrap_or_else(|| "-".to_string()),
                    vni.vrf,
                    crate::bridge::flood_mode_name(vni.flood_mode),
                    flood.join(" "),
                    vni.counters.encap_packets,
                    vni.counters.decap_packets,
                    vni.counters.bum_replicated,
                    vni.counters.mtu_drops,
                    vni.counters.no_route_drops,
                    vni.counters.no_arp_drops,
                    vni.counters.decap_drops,
                ));
            }
            out
        }
        "address-table" => show_mac_table(rt),
        "vtep" | "peers" => show_nve_peers(rt),
        "interface" => {
            vec![format!(
                "VXLAN source {} ({})",
                rt.vxlan.source_ip.map(crate::format_ip).unwrap_or_else(|| "-".to_string()),
                rt.vxlan.source_interface.clone().unwrap_or_else(|| "-".to_string())
            )]
        }
        _ => vec!["% Invalid input".to_string()],
    }
}

/// `show nve peers` / `show vxlan vtep`: remote VTEPs with the
/// source of each flood-list membership (static vs EVPN).
fn show_nve_peers(rt: &Router) -> Vec<String> {
    let mut out = vec![format!("VTEP peers: {}", rt.vxlan.vteps.len())];
    let mut vteps: Vec<_> = rt.vxlan.vteps.values().collect();
    vteps.sort_by_key(|v| v.ip);
    for vtep in vteps {
        out.push(format!(
            " peer {} vnis {:?} static {:?} evpn {:?} macs {}",
            crate::format_ip(vtep.ip as u32),
            vtep.vnis,
            vtep.static_vnis,
            vtep.evpn_vnis,
            vtep.macs.values().map(|v| v.len()).sum::<usize>()
        ));
    }
    // Switch-wide static list even before any VTEP record exists.
    for ip in &rt.vxlan.static_flood_vteps {
        if !rt.vxlan.vteps.contains_key(&(*ip as u128)) {
            out.push(format!(" peer {} static (configured)", crate::format_ip(*ip)));
        }
    }
    out
}

/// `show srv6 [locator|sid|capabilities|domain|route]`.
fn show_srv6(rt: &Router, args: &[&str]) -> Vec<String> {
    if args.is_empty() {
        return rt.srv6.show_lines();
    }
    match args[0] {
        "locator" => {
            let mut out = vec![format!("SRv6 locators: {}", rt.srv6.locators.len())];
            for l in &rt.srv6.locators {
                out.push(format!(
                    " locator {:x}/{} block-bits {} node-bits {}",
                    l.prefix, l.len, l.block_bits, l.node_bits
                ));
            }
            out
        }
        "sid" | "route" => {
            let mut out = vec![format!("SRv6 local SIDs: {}", rt.srv6.local_sids.len())];
            for sid in rt.srv6.local_sids.values() {
                out.push(format!(
                    " sid {:x} {:?} vrf {}",
                    sid.sid, sid.behaviour, sid.vrf
                ));
            }
            out
        }
        "capabilities" => {
            vec![
                "SRv6 capabilities: uSID F3216".to_string(),
                " GIB 0x0001-0xDFFF  LIB 0xE000-0xFFFF (secondary, RFC 9603 text — UNVERIFIED-DEFAULT)".to_string(),
                format!(" uSID domain {} block {:?}", if rt.srv6.usid_enabled { "enabled" } else { "disabled" }, rt.srv6.usid_block.map(|b| format!("{:08x}", b))),
                " Cisco SRv6 CLI form UNVERIFIED (documented segment-routing srv6 form used)".to_string(),
            ]
        }
        "domain" => {
            vec![format!(
                "SRv6 uSID domain {} block {:?}",
                if rt.srv6.usid_enabled {
                    "enabled"
                } else {
                    "disabled"
                },
                rt.srv6.usid_block.map(|b| format!("{:08x}", b))
            )]
        }
        _ => vec!["% Invalid input".to_string()],
    }
}

/// `show dmvpn [detail]`.
fn show_dmvpn(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    out.push(format!(
        "DMVPN phase {} hub {:?}",
        rt.tunnel.dmvpn_phase,
        rt.tunnel.nhrp_hub.map(crate::format_ip)
    ));
    out.extend(rt.tunnel.show_lines());
    out
}

/// `show interfaces tunnel [n]`.
fn show_interfaces_tunnel(rt: &Router, num: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    for t in rt.tunnel.tunnels.values() {
        if let Some(n) = num {
            if n.parse::<u32>().ok() != Some(t.number) {
                continue;
            }
        }
        out.push(format!(
            "Tunnel{} is {}  source {} destination {} multipoint {} key {:?}",
            t.number,
            if t.up { "up" } else { "down" },
            crate::format_ip(t.source),
            t.destination
                .map(crate::format_ip)
                .unwrap_or_else(|| "-".to_string()),
            t.multipoint,
            t.key
        ));
        if let Some((ip, len)) = t.tunnel_ip {
            out.push(format!("  tunnel address {}/{}", crate::format_ip(ip), len));
        }
    }
    if out.is_empty() {
        out.push(" no tunnels configured".to_string());
    }
    out
}

/// `show ip ...` subcommand hook.
pub fn show_ip_hook(rt: &Router, toks: &[&str]) -> Option<Vec<String>> {
    if toks.is_empty() {
        return None;
    }
    match toks[0] {
        "bgp" => {
            // Only the MP AF forms; plain `show ip bgp ...` belongs
            // to Phase 1.
            if toks.len() >= 2 {
                match toks[1] {
                    "vpnv4" => return Some(show_mpbgp_af(rt, AddressFamily::vpnv4(), &toks[2..])),
                    "vpnv6" => return Some(show_mpbgp_af(rt, AddressFamily::vpnv6(), &toks[2..])),
                    "evpn" => return Some(show_mpbgp_af(rt, AddressFamily::evpn(), &toks[2..])),
                    "l2vpn" => {
                        if toks.len() >= 3 && toks[2] == "evpn" {
                            return Some(show_mpbgp_af(rt, AddressFamily::evpn(), &toks[3..]));
                        }
                        return Some(vec!["% Invalid input".to_string()]);
                    }
                    "flowspec" => {
                        return Some(show_mpbgp_af(rt, AddressFamily::flowspec(), &toks[2..]))
                    }
                    "link-state" => {
                        return Some(show_mpbgp_af(rt, AddressFamily::bgp_ls(), &toks[2..]))
                    }
                    _ => return None,
                }
            }
            None
        }
        "nhrp" => {
            // `show ip nhrp [detail]`
            let mut out = vec![format!(
                "NHRP cache: {} entries  hub {:?}  DMVPN phase {}",
                rt.tunnel.nhrp_cache.len(),
                rt.tunnel.nhrp_hub.map(crate::format_ip),
                rt.tunnel.dmvpn_phase
            )];
            for e in rt.tunnel.nhrp_cache.values() {
                out.push(format!(
                    " {} -> {} registered {}",
                    crate::format_ip(e.proto_addr),
                    crate::format_ip(e.nbma_addr),
                    e.registered
                ));
            }
            Some(out)
        }
        _ => None,
    }
}

/// `show ipv6 ...` subcommand hook.
pub fn show_ipv6_hook(_rt: &Router, _toks: &[&str]) -> Option<Vec<String>> {
    None
}

/// `?` help for the Phase 2 modes this area owns.
/// Return `Some((title, entries))` for an owned mode, else `None`.
/// This area owns no new modes yet (`Mode::Tunnel` / `Mode::Vxlan`
/// are pending — see the report), so this is `None`.
pub fn mode_help(mode: &Mode) -> Option<(&'static str, Vec<crate::cli::HelpEntry>)> {
    match mode {
        Mode::Vxlan(_) => Some(("VXLAN interface commands", vec![
            ("vxlan source-interface Loopback0", "VTEP source (EOS)"),
            ("vxlan vlan <vlan> vni <vni>", "map VLAN to VNI (EOS)"),
            ("vxlan flood vtep <ip>", "static flood list (EOS)"),
            ("vxlan vni <vni> flood evpn", "EVPN flood list (EOS)"),
            ("source-interface Loopback0", "VTEP source (IOS-XE)"),
            ("member vni <vni> vlan <vlan> ingress-replication", "bind VNI (IOS-XE)"),
            ("peer-ip <ip>", "static peer (IOS-XE)"),
            ("ingress-replication protocol static|bgp", "flood protocol (IOS-XE)"),
        ])),
        Mode::EvpnInstance(..) => Some(("EVPN instance commands", vec![
            ("rd auto", "auto route distinguisher"),
            ("route-target both auto", "auto route target"),
            ("encapsulation vxlan", "VXLAN encapsulation (IOS-XE)"),
        ])),
        _ => None,
    }
}

/// Append this area's `save_lines` sections to the running-config.
/// Sections start with `"!"` and use the module's `save_lines()`.
/// The MP-BGP section is emitted LAST: its save form ends with
/// ` exit`, which leaves the router in `RouterBgp` mode, and a
/// following indented section (SRv6 / VXLAN lines start indented)
/// would then execute in the wrong mode on reload. Emitting it last
/// is safe because `load_config` ends with `end`.
/// Two wire-layer repairs are applied so that every saved line parses
/// back through `load_config`: SR prefix-SIDs (the module save form
/// `prefix-sid index <n> node <bool>` carries no prefix, so those
/// lines are replaced by `segment-routing prefix-sid <prefix>/<len>
/// index <n> node ...`, see `global_prefix_sid`); MPLS LSR-ID (the
/// module does not save `lsr_id`, so the wire layer emits
/// `mpls ldp router-id <ip>` when one is configured); VXLAN
/// anycast-gateway MAC (the module does not save `gateway_mac`, so
/// the wire layer emits `anycast-gateway-mac` right after the
/// matching `anycast-gateway` line).
/// Strip the leading whitespace from the first line of a save
/// section. `load_config` only calls `exit_to_global` for
/// unindented lines, and the section before this one may have left
/// the router in a submode (Phase 1's `line vty` section does); a
/// section whose first line is indented would then execute in the
/// wrong mode. Every W4 global-level section's first line is a
/// global-config command in this wire layer, so unindenting it is
/// correct. (The MP-BGP section is excluded: its indented lines
/// must stay indented so they execute inside `router bgp`.)
fn unindent_first(lines: &mut [String]) {
    if let Some(first) = lines.first_mut() {
        let trimmed = first.trim_start().to_string();
        *first = trimmed;
    }
}

pub fn save_hook(rt: &Router, out: &mut Vec<String>) {
    // MPLS (+ LSR-ID, + VRF route-targets — the module save form
    // drops them; they are re-emitted after each VRF's `rd` line in
    // the 16-hex form the parser accepts).
    let mut mpls = rt.mpls.save_lines();
    if rt.mpls.lsr_id != 0 {
        mpls.push(format!(
            " mpls ldp router-id {}",
            crate::format_ip(rt.mpls.lsr_id)
        ));
    }
    let mut mpls_fixed: Vec<String> = Vec::new();
    let mut current_vrf: Option<String> = None;
    for line in mpls {
        let trimmed = line.trim_start();
        if let Some(name) = trimmed.strip_prefix("vrf ") {
            current_vrf = Some(name.trim().to_string());
        }
        let is_rd = trimmed.starts_with("rd ");
        mpls_fixed.push(line);
        if is_rd {
            if let Some(name) = &current_vrf {
                if let Some((_, imp, exp)) = rt.mpls.vrfs.get(name) {
                    for c in imp {
                        mpls_fixed.push(format!("  route-target import {}", hex8(c)));
                    }
                    for c in exp {
                        mpls_fixed.push(format!("  route-target export {}", hex8(c)));
                    }
                }
            }
        }
    }
    let mut mpls = mpls_fixed;
    if !mpls.is_empty() {
        unindent_first(&mut mpls);
        out.push("!".to_string());
        out.extend(mpls);
    }
    // SR-MPLS (prefix-SID lines replaced by the prefixed form).
    let sr_raw = rt.sr.save_lines();
    let mut sr: Vec<String> = sr_raw
        .into_iter()
        .filter(|l| !l.trim_start().starts_with("prefix-sid index"))
        .collect();
    for ((prefix, len), sid) in &rt.sr.prefix_sids {
        let pfx = if sid.is_v6 {
            format!("{:x}/{}", prefix, len)
        } else {
            format!("{}/{}", crate::format_ip(*prefix as u32), len)
        };
        sr.push(format!(
            " segment-routing prefix-sid {} index {} node {}",
            pfx, sid.index, sid.node_sid
        ));
    }
    if !sr.is_empty() {
        unindent_first(&mut sr);
        out.push("!".to_string());
        out.extend(sr);
    }
    // SRv6.
    let mut srv6 = rt.srv6.save_lines();
    if !srv6.is_empty() {
        unindent_first(&mut srv6);
        out.push("!".to_string());
        out.extend(srv6);
    }
    // VXLAN / EVPN (+ anycast-gateway MAC, inserted after the
    // matching anycast-gateway line so the history scan resolves the
    // right VNI on reload).
    let vx_raw = rt.vxlan.save_lines();
    if !vx_raw.is_empty() {
        out.push("!".to_string());
        // First line unindented (see unindent_first): the VXLAN
        // section's lines are global-level commands.
        let mut first = true;
        let mut current_vni: Option<u32> = None;
        for line in vx_raw {
            let trimmed = line.trim_start();
            if let Some(rest) = trimmed.strip_prefix("vxlan vni ") {
                current_vni = rest.split_whitespace().next().and_then(parse_u32);
            }
            let is_gw = trimmed.starts_with("anycast-gateway ");
            if first {
                out.push(trimmed.to_string());
                first = false;
            } else {
                out.push(line);
            }
            if is_gw {
                if let Some(id) = current_vni {
                    if let Some(vni) = rt.vxlan.vnis.get(&id) {
                        if let Some(mac) = vni.gateway_mac {
                            out.push(format!("  anycast-gateway-mac {}", fmt_mac(&mac)));
                        }
                    }
                }
            }
        }
    }
    // Tunnels (GRE / DMVPN). NOTE: these lines need the
    // `Mode::Tunnel` dispatch to reload through the CLI (see the
    // report); the lines themselves are the module's save form.
    let tun = rt.tunnel.save_lines();
    if !tun.is_empty() {
        out.push("!".to_string());
        out.extend(tun);
    }
    // MP-BGP (last: see the header note on the trailing ` exit`).
    // Repairs for module save gaps, applied while scanning the
    // module's lines:
    // - `bgp cluster-id` is not saved: emit it right after
    //   `router bgp` (the CLI creates the reflector if needed).
    // - add-path is not saved: after each peer's
    //   `address-family <afi> <safi>` line, emit
    //   `neighbor <ip> add-path` when that peer has add-path for
    //   that AF (the line runs inside the AF submode the
    //   address-family line just entered).
    // - graceful-restart restart-time is not saved: emit it just
    //   before the trailing ` exit`, after an `exit-address-family`
    //   when the section entered an AF submode (the line needs
    //   `router bgp` mode and peers to already exist).
    let mp_raw = rt.mpbgp.save_lines();
    if !mp_raw.is_empty() {
        let has_af = mp_raw
            .iter()
            .any(|l| l.trim_start().starts_with("address-family "));
        let gr_time = rt.mpbgp.peers.values().find_map(|p| {
            let t = p.graceful_restart.restart_time_secs;
            if t != 120 {
                Some(t)
            } else {
                None
            }
        });
        let mut mp: Vec<String> = Vec::new();
        let mut current_peer: Option<u32> = None;
        for line in mp_raw {
            let trimmed = line.trim_start();
            if trimmed.starts_with("router bgp ") {
                mp.push(line);
                if let Some(r) = &rt.mpbgp.reflector {
                    if let Some(cid) = r.cluster_id {
                        mp.push(format!(" bgp cluster-id {}", crate::format_ip(cid)));
                    }
                }
                continue;
            }
            if trimmed == "exit" {
                if has_af {
                    mp.push(" exit-address-family".to_string());
                }
                if let Some(t) = gr_time {
                    mp.push(format!(" bgp graceful-restart restart-time {}", t));
                }
                mp.push(line);
                continue;
            }
            if let Some(rest) = trimmed.strip_prefix("neighbor ") {
                let words: Vec<&str> = rest.split_whitespace().collect();
                if words.len() >= 3 && words[1] == "remote-as" {
                    current_peer = crate::parse_ip(words[0]);
                }
            }
            let af_rest = trimmed
                .strip_prefix("address-family ")
                .map(|s| s.to_string());
            mp.push(line);
            if let Some(rest) = af_rest {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if parts.len() == 2 {
                    if let (Ok(afi), Ok(safi)) = (parts[0].parse::<u16>(), parts[1].parse::<u8>()) {
                        let af = AddressFamily::new(afi, safi);
                        if let Some(peer_ip) = current_peer {
                            if let Some(peer) = rt.mpbgp.peers.get(&peer_ip) {
                                if peer.add_path.contains(&af) {
                                    mp.push(format!(
                                        "  neighbor {} add-path",
                                        crate::format_ip(peer_ip)
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
        out.push("!".to_string());
        out.extend(mp);
    }
}

/// 1 s dataplane tick: drive protocol timers, send `OutFrame`s via
/// `io`, drain `route_updates()` into the RIB, expire state.
pub fn tick_hook(rt: &mut Router, io: &Io, now: Instant) {
    // MP-BGP graceful-restart timers only (contract note).
    rt.mpbgp.tick(now);
    // LDP adjacency expiry.
    rt.mpls.tick(now);
    // SR / SRv6 / VXLAN have no-op ticks (contract note).
    rt.sr.tick(now);
    rt.srv6.tick(now);
    rt.vxlan.tick(now);
    // NHRP cache expiry.
    rt.tunnel.tick(now);
    // LDP Hellos (only with an LSR-ID configured; hellos go out of
    // every oper-up interface with an IPv4 address — per-interface
    // LDP scoping is not modelled, see the report).
    send_ldp_hellos(rt, io, now);
    // Drain RIB updates (v4 + v6) from every module.
    drain_routes(rt);
    // Legacy originated queue is drained and discarded: real
    // origination is the desired set advertised by BGP flush_evpn
    // and shown as local originated. Never insert fake best paths.
    let _ = rt.vxlan.take_originated();
}

/// Send LDP link Hellos (UDP 646 to 224.0.0.2) when due.
fn send_ldp_hellos(rt: &mut Router, io: &Io, now: Instant) {
    if !rt.mpls.ldp_enabled || rt.mpls.lsr_id == 0 {
        return;
    }
    let due = match rt.mpls.last_hello {
        None => true,
        Some(t) => now.duration_since(t) >= Duration::from_secs(rt.mpls.hello_interval_secs),
    };
    if !due {
        return;
    }
    rt.mpls.last_hello = Some(now);
    let payload = rt.mpls.build_hello(false).encode();
    let ifs: Vec<(usize, u32, [u8; 6])> = rt
        .interfaces
        .iter()
        .filter(|i| i.oper_up())
        .filter_map(|i| i.ipv4.map(|(ip, _)| (i.index, ip, i.mac)))
        .collect();
    for (port, src_ip, src_mac) in ifs {
        let ip_bytes =
            crate::dataplane::build_ipv4_udp(src_ip, LDP_HELLO_MCAST, LDP_PORT, LDP_PORT, &payload);
        let frame = build_eth(LDP_HELLO_MAC, src_mac, ETHERTYPE_IPV4, &ip_bytes);
        io.send(port, &frame);
        if let Some(iface) = rt.interface_mut(port) {
            iface.counters.tx_packets += 1;
            iface.counters.tx_bytes += frame.len() as u64;
        }
    }
}

/// Install one v4 route update into the RIB.
fn install_v4(rt: &mut Router, u: RouteUpdate) {
    rt.rib.install(Route {
        prefix: u.prefix,
        len: u.len,
        vrf: u.vrf,
        next_hop: u.next_hop,
        out_if: u.out_if,
        admin_distance: u.admin_distance,
        metric: u.metric,
        protocol: u.protocol,
        tag: u.tag,
        vlan: None,
    });
}

/// Install one v6 route update into the IPv6 RIB.
fn install_v6(rt: &mut Router, u: Route6Update) {
    rt.v6rib.install(Route6 {
        prefix: u.prefix,
        len: u.len,
        vrf: u.vrf,
        next_hop: u.next_hop,
        out_if: u.out_if,
        admin_distance: u.admin_distance,
        metric: u.metric,
        protocol: u.protocol,
    });
}

/// Drain every module's pending RIB updates into the RIBs.
fn drain_routes(rt: &mut Router) {
    for u in rt.mpbgp.route_updates() {
        install_v4(rt, u);
    }
    for u in rt.mpbgp.route6_updates() {
        install_v6(rt, u);
    }
    for u in rt.mpls.route_updates() {
        install_v4(rt, u);
    }
    for u in rt.mpls.route6_updates() {
        install_v6(rt, u);
    }
    for u in rt.vxlan.route_updates() {
        install_v4(rt, u);
    }
    for u in rt.tunnel.route_updates() {
        install_v4(rt, u);
    }
}

/// Non-IP frame hook (IS-IS LLC multicast). Return `true` when the
/// frame was consumed.
pub fn frame_hook(rt: &mut Router, io: &Io, port: usize, eth: &EthFrame<'_>) -> bool {
    if eth.ethertype != ETHERTYPE_MPLS_UNICAST && eth.ethertype != ETHERTYPE_MPLS_MULTICAST {
        return false;
    }
    if !rt.features.is_enabled("mpls") {
        return false;
    }
    // Parse the label stack (module convention: label in bits 31-12,
    // bottom-of-stack in bit 0 — see the header note on the RFC 3032
    // deviation) and forward label by label.
    let mut rest: &[u8] = eth.payload;
    let mut stack: Vec<u32> = Vec::new();
    loop {
        if rest.len() < 4 {
            return true; // truncated label stack: consume (drop)
        }
        let v = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
        stack.push(v >> 12);
        rest = &rest[4..];
        if v & 1 == 1 {
            break;
        }
        if stack.len() > 8 {
            return true; // absurd stack depth: consume (drop)
        }
    }
    mpls_forward(rt, io, port, eth, &stack, rest)
}

/// Resolve (egress interface, next hop) for a route, mirroring
/// Phase 1 (`forward.rs`): a route's `out_if` wins, otherwise the
/// egress is the interface owning the connected route to the
/// next hop. A directly-connected route (no next hop) resolves to
/// its own interface with the destination as the "next hop" for
/// ARP purposes.
fn resolve_egress(
    rt: &Router,
    next_hop: Option<u32>,
    out_if: Option<usize>,
    dst: u32,
) -> Option<(usize, u32)> {
    match (out_if, next_hop) {
        (Some(o), Some(n)) => Some((o, n)),
        (Some(o), None) => Some((o, dst)),
        (None, Some(n)) => crate::forward::egress_if_for(rt, n).map(|o| (o, n)),
        (None, None) => None,
    }
}

/// MPLS label forwarding for one frame: pop/swap against the LFIB.
fn mpls_forward(
    rt: &mut Router,
    io: &Io,
    port: usize,
    eth: &EthFrame<'_>,
    stack: &[u32],
    inner: &[u8],
) -> bool {
    let Some(&top) = stack.first() else {
        return true;
    };
    let action = match rt.mpls.forward_label(top) {
        Some(a) => a.clone(),
        None => return true, // unknown label: consume (drop)
    };
    match action {
        crate::mpls::LabelAction::Pop { next_hop, out_if } => {
            // Penultimate-hop / egress pop: strip the top label and
            // deliver the rest (still-labelled frames recurse through
            // the LFIB; an IP packet goes to the action's egress, or
            // is re-injected into the real dataplane when the action
            // names no egress — i.e. the packet is for us).
            if stack.len() > 1 {
                let rest_stack = &stack[1..];
                return mpls_forward(rt, io, port, eth, rest_stack, inner);
            }
            let (ethertype, payload) = match parse_ipv4(inner) {
                Some(_) => (ETHERTYPE_IPV4, inner),
                None => match parse_ipv6(inner) {
                    Some(_) => (ETHERTYPE_IPV6, inner),
                    None => return true,
                },
            };
            match (next_hop, out_if) {
                (Some(nh), Some(o)) => {
                    let dst_mac = match crate::arp::lookup(rt, nh) {
                        Some(m) => m,
                        None => return true,
                    };
                    let src_mac = match rt.interface(o) {
                        Some(i) => i.mac,
                        None => return true,
                    };
                    let frame = build_eth(dst_mac, src_mac, ethertype, payload);
                    io.send(o, &frame);
                    if let Some(iface) = rt.interface_mut(o) {
                        iface.counters.tx_packets += 1;
                        iface.counters.tx_bytes += frame.len() as u64;
                    }
                    true
                }
                _ => {
                    let our_mac = rt.interface(port).map(|i| i.mac).unwrap_or(rt.system_mac);
                    let frame = build_eth(our_mac, eth.src, ethertype, payload);
                    crate::dataplane::handle_frame(rt, io, port, &frame);
                    true
                }
            }
        }
        crate::mpls::LabelAction::Swap {
            out_label,
            next_hop,
            out_if,
        } => {
            // Swap the top label and forward toward the egress. The
            // module's `on_label_mapping` records no egress in the
            // LFIB action (next_hop/out_if are None), so the wire
            // layer resolves it from the FEC this label was
            // advertised for (the neighbour's advertised label for
            // (prefix, len)), then the RIB; an action that does carry
            // an egress wins. Egress resolution mirrors Phase 1: a
            // route's `out_if` wins, otherwise the interface owning
            // the connected route to the next hop.
            let (o, nh) = match (out_if, next_hop) {
                (Some(o), Some(n)) => (o, n),
                _ => {
                    let fec = rt.mpls.neighbours.values().find_map(|n| {
                        n.advertised_labels
                            .iter()
                            .find(|(_, l)| **l == top)
                            .map(|((p, l), _)| (*p, *l))
                    });
                    let Some((prefix, _len)) = fec else {
                        return true; // no FEC for this label: consume
                    };
                    let route = match rt.rib.lookup(prefix, "default") {
                        Some(r) => r,
                        None => return true,
                    };
                    match resolve_egress(rt, route.next_hop, route.out_if, prefix) {
                        Some(v) => v,
                        None => return true,
                    }
                }
            };
            let dst_mac = match crate::arp::lookup(rt, nh) {
                Some(m) => m,
                None => return true,
            };
            let src_mac = match rt.interface(o) {
                Some(i) => i.mac,
                None => return true,
            };
            let mut new_stack = vec![out_label];
            new_stack.extend_from_slice(&stack[1..]);
            let mut payload = crate::sr::SrState::impose_stack(&new_stack);
            payload.extend_from_slice(inner);
            let frame = build_eth(dst_mac, src_mac, ETHERTYPE_MPLS_UNICAST, &payload);
            io.send(o, &frame);
            if let Some(iface) = rt.interface_mut(o) {
                iface.counters.tx_packets += 1;
                iface.counters.tx_bytes += frame.len() as u64;
            }
            true
        }
        crate::mpls::LabelAction::Push { .. } => {
            // A labelled frame never takes a Push action (Push is for
            // IP packets at ingress): consume (drop).
            true
        }
    }
}

/// IPv4 protocol hook (EIGRP/RIP/BFD/LDP/GRE/VXLAN/PIM/IGMP/DHCP
/// server/MSDP ...). Return `true` when the packet was consumed.
pub fn ipv4_hook(rt: &mut Router, io: &Io, port: usize, ip: &Ipv4Packet<'_>) -> bool {
    // LDP (UDP/TCP 646).
    if ip.proto == crate::packet::PROTO_UDP || ip.proto == crate::packet::PROTO_TCP {
        let parts = if ip.proto == crate::packet::PROTO_UDP {
            udp_parts(ip)
        } else {
            tcp_parts(ip)
        };
        if let Some((sport, dport, payload)) = parts {
            if sport == LDP_PORT || dport == LDP_PORT {
                if !rt.features.is_enabled("mpls-ldp") {
                    return false;
                }
                return handle_ldp_pdu(rt, payload);
            }
            // VXLAN (UDP 4789).
            if ip.proto == crate::packet::PROTO_UDP && dport == VXLAN_PORT {
                if !rt.features.is_enabled("vxlan") {
                    return false;
                }
                return handle_vxlan(rt, io, port, ip, payload);
            }
        }
    }
    // GRE (proto 47).
    if ip.proto == PROTO_GRE {
        if !rt.features.is_enabled("gre") {
            return false;
        }
        return handle_gre(rt, io, port, ip);
    }
    // RSVP (proto 46).
    if ip.proto == PROTO_RSVP {
        if !rt.features.is_enabled("rsvp-te") {
            return false;
        }
        return handle_rsvp(rt, io, port, ip);
    }
    false
}

/// Split a UDP segment into (sport, dport, payload).
fn udp_parts<'a>(ip: &'a Ipv4Packet<'a>) -> Option<(u16, u16, &'a [u8])> {
    if ip.payload.len() < 8 {
        return None;
    }
    let sport = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
    let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
    Some((sport, dport, &ip.payload[8..]))
}

/// Split a TCP segment into (sport, dport, payload).
fn tcp_parts<'a>(ip: &'a Ipv4Packet<'a>) -> Option<(u16, u16, &'a [u8])> {
    if ip.payload.len() < 20 {
        return None;
    }
    let sport = u16::from_be_bytes([ip.payload[0], ip.payload[1]]);
    let dport = u16::from_be_bytes([ip.payload[2], ip.payload[3]]);
    let off = ((ip.payload[12] >> 4) * 4) as usize;
    if off < 20 || ip.payload.len() < off {
        return None;
    }
    Some((sport, dport, &ip.payload[off..]))
}

/// Handle one LDP PDU (Hello or Label Mapping) from UDP/TCP 646.
fn handle_ldp_pdu(rt: &mut Router, pdu: &[u8]) -> bool {
    if let Some(hello) = LdpHello::decode(pdu) {
        let now = Instant::now();
        rt.mpls.on_hello(hello, now);
        return true;
    }
    if let Some(mapping) = LdpLabelMapping::decode(pdu) {
        if pdu.len() >= 8 {
            let lsr = u32::from_be_bytes([pdu[4], pdu[5], pdu[6], pdu[7]]);
            let _ = rt.mpls.on_label_mapping(lsr, mapping);
        }
        return true;
    }
    // Addressed to LDP but undecodable: consume (drop) rather than
    // letting it fall through to an ICMP error.
    true
}

/// Handle one VXLAN UDP/4789 packet: bridge decap (VNI->VLAN,
/// MAC learning, split horizon, local egress).
fn handle_vxlan(
    rt: &mut Router,
    io: &Io,
    port: usize,
    ip: &Ipv4Packet<'_>,
    payload: &[u8],
) -> bool {
    crate::bridge::on_vxlan_packet(rt, io, port, ip.src, ip.dst, payload);
    true
}

/// Handle one GRE packet (proto 47).
fn handle_gre(rt: &mut Router, io: &Io, port: usize, ip: &Ipv4Packet<'_>) -> bool {
    let (hdr, hlen) = match GreHeader::decode(ip.payload) {
        Some(v) => v,
        None => return true, // malformed GRE: consume (drop)
    };
    let inner = &ip.payload[hlen..];
    match hdr.protocol {
        GRE_PROTO_NHRP => handle_nhrp(rt, io, port, ip, inner),
        GRE_PROTO_IPV4 => {
            // Find the tunnel this packet was sent to (our tunnel
            // source address is the destination).
            let num = rt
                .tunnel
                .tunnels
                .values()
                .find(|t| t.source == ip.dst)
                .map(|t| t.number);
            match num {
                Some(n) => match rt.tunnel.decap(n, ip.payload) {
                    Some(inner_ip) => {
                        reinject_ipv4(rt, io, port, Some(ip.src), &inner_ip);
                        true
                    }
                    None => true, // key mismatch etc.: consume (drop)
                },
                None => true, // GRE to an unknown tunnel endpoint
            }
        }
        _ => true, // GRE with an unhandled protocol type: consume
    }
}

/// Re-inject a decapsulated IPv4 packet into the real dataplane
/// (local delivery or forwarding). The Ethernet source MAC comes
/// from the ARP table for the outer sender (the tunnel peer) when
/// `outer_src` is `Some`; when `None` (e.g. SRv6 decap, where the
/// outer source is IPv6) the ingress interface MAC is used as a
/// documented fallback (the src MAC only feeds ARP learning / ICMP
/// errors).
fn reinject_ipv4(rt: &mut Router, io: &Io, port: usize, outer_src: Option<u32>, inner_ip: &[u8]) {
    if parse_ipv4(inner_ip).is_none() {
        return;
    }
    let our_mac = rt.interface(port).map(|i| i.mac).unwrap_or(rt.system_mac);
    let src_mac = outer_src
        .and_then(|s| crate::arp::lookup(rt, s))
        .unwrap_or(our_mac);
    let frame = build_eth(our_mac, src_mac, ETHERTYPE_IPV4, inner_ip);
    crate::dataplane::handle_frame(rt, io, port, &frame);
}

/// Handle one NHRP packet carried in GRE (protocol 0x2001).
fn handle_nhrp(rt: &mut Router, io: &Io, port: usize, ip: &Ipv4Packet<'_>, payload: &[u8]) -> bool {
    if !rt.tunnel.supports_dmvpn() {
        return true; // DMVPN NOT-FOUND on this flavour: consume (drop)
    }
    let pkt = match NhrpPacket::decode(payload) {
        Some(p) => p,
        None => return true,
    };
    let reply = rt.tunnel.on_nhrp(&pkt, Instant::now(), ip.src);
    if let Some(rep) = reply {
        // Send the reply as GRE/NHRP back to the sender's NBMA, from
        // the tunnel whose source is this packet's destination.
        let gre = GreHeader {
            checksum_present: false,
            key_present: false,
            sequence_present: false,
            key: None,
            sequence: None,
            protocol: GRE_PROTO_NHRP,
        };
        let mut gre_bytes = gre.encode();
        gre_bytes.extend_from_slice(&rep.encode());
        let src = rt
            .tunnel
            .tunnels
            .values()
            .find(|t| t.source == ip.dst)
            .map(|t| t.source)
            .unwrap_or(0);
        if src == 0 {
            return true;
        }
        let ip_bytes = build_ipv4(src, ip.src, PROTO_GRE, 64, &gre_bytes, 0);
        let (out_port, src_mac) = match rt.own_ipv4s().into_iter().find(|(a, _, _, _)| *a == src) {
            Some((_, idx, mac, _)) => (idx, mac),
            None => match rt.interface(port) {
                Some(i) => (port, i.mac),
                None => return true,
            },
        };
        let dst_mac = match crate::arp::lookup(rt, ip.src) {
            Some(m) => m,
            None => return true,
        };
        let frame = build_eth(dst_mac, src_mac, ETHERTYPE_IPV4, &ip_bytes);
        io.send(out_port, &frame);
    }
    true
}

/// Handle one RSVP packet (proto 46): Path -> allocate a label and
/// return a Resv; Resv for a known LSP is a confirmation (consumed).
fn handle_rsvp(rt: &mut Router, io: &Io, port: usize, ip: &Ipv4Packet<'_>) -> bool {
    let msg = match RsvpMessage::decode(ip.payload) {
        Some(m) => m,
        None => return true,
    };
    match msg.msg_type {
        1 => {
            // Path: allocate a label, record the LSP, send the Resv.
            match rt.mpls.on_rsvp_path(&msg) {
                Ok(resv) => {
                    let bytes = resv.encode();
                    let src = rt.mpls.lsr_id;
                    if src == 0 {
                        return true;
                    }
                    let ip_bytes = build_ipv4(src, ip.src, PROTO_RSVP, 64, &bytes, 0);
                    let (out_port, src_mac) =
                        match rt.own_ipv4s().into_iter().find(|(a, _, _, _)| *a == src) {
                            Some((_, idx, mac, _)) => (idx, mac),
                            None => match rt.interface(port) {
                                Some(i) => (port, i.mac),
                                None => return true,
                            },
                        };
                    let dst_mac = match crate::arp::lookup(rt, ip.src) {
                        Some(m) => m,
                        None => return true,
                    };
                    let frame = build_eth(dst_mac, src_mac, ETHERTYPE_IPV4, &ip_bytes);
                    io.send(out_port, &frame);
                    true
                }
                Err(_) => true,
            }
        }
        2 => true, // Resv: confirmation for a headend LSP; consumed.
        _ => true,
    }
}

/// IPv6 protocol hook (OSPFv3/RIPng/PIM/MLD/DHCPv6 ...).
/// Return `true` when the packet was consumed.
pub fn ipv6_hook(rt: &mut Router, io: &Io, port: usize, ip: &Ipv6Packet<'_>) -> bool {
    if ip.next_header != IPV6_NH_ROUTING {
        return false;
    }
    if !rt.features.is_enabled("srv6") {
        return false;
    }
    handle_srv6(rt, io, port, ip)
}

/// Handle one IPv6 packet carrying a Segment Routing Header (SRH,
/// RFC 8754): process it against the local SIDs.
fn handle_srv6(rt: &mut Router, io: &Io, port: usize, ip: &Ipv6Packet<'_>) -> bool {
    let mut srh = match Srh::decode(ip.payload) {
        Some(s) => s,
        None => return false,
    };
    // Only packets whose destination is one of our local SIDs are
    // SRv6-processed here; transit SRH packets fall through to the
    // normal IPv6 path.
    if !rt.srv6.local_sids.contains_key(&ip.dst) {
        return false;
    }
    match rt.srv6.process_srh(&mut srh, ip.dst) {
        crate::srv6::SrhAction::ForwardTo(next) => {
            // Rebuild the IPv6 packet with the new destination and
            // the advanced SRH, then forward it via the IPv6 FIB.
            // The SRH occupies 8 + hdr_ext_len*8 bytes (RFC 8754 §2).
            let srh_len = 8 + srh.hdr_ext_len as usize * 8;
            let srh_bytes = srh.encode();
            let mut payload =
                Vec::with_capacity(srh_bytes.len() + ip.payload.len().saturating_sub(srh_len));
            payload.extend_from_slice(&srh_bytes);
            payload.extend_from_slice(&ip.payload[srh_len..]);
            let out = build_ipv6_packet(
                ip.src,
                next,
                srh.next_header,
                ip.hop_limit.saturating_sub(1),
                &payload,
            );
            crate::forward::forward_ipv6_bytes(rt, io, port, &out, "default", None, None);
            true
        }
        crate::srv6::SrhAction::Decapsulate(vrf) => {
            // Strip the SRH and deliver the inner packet (End.DT4 /
            // End.DT6, or End with no segments left).
            let srh_len = 8 + srh.hdr_ext_len as usize * 8;
            let inner = &ip.payload[srh_len..];
            let _ = vrf;
            match srh.next_header {
                4 => {
                    // Inner IPv4.
                    reinject_ipv4(rt, io, port, None, inner);
                    true
                }
                41 => {
                    // Inner IPv6.
                    reinject_ipv6(rt, io, port, ip.src, inner);
                    true
                }
                _ => true, // unknown inner protocol: consume (drop)
            }
        }
        crate::srv6::SrhAction::NotLocal | crate::srv6::SrhAction::Malformed => false,
    }
}

/// Build an IPv6 packet (helper around `packet::build_ipv6`).
fn build_ipv6_packet(
    src: u128,
    dst: u128,
    next_header: u8,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    crate::packet::build_ipv6(src, dst, next_header, hop_limit, payload)
}

/// Re-inject a decapsulated IPv6 packet into the real dataplane.
fn reinject_ipv6(rt: &mut Router, io: &Io, port: usize, outer_src: u128, inner_ip: &[u8]) {
    if parse_ipv6(inner_ip).is_none() {
        return;
    }
    let our_mac = rt.interface(port).map(|i| i.mac).unwrap_or(rt.system_mac);
    // IPv6 neighbour MACs come from the ND cache; fall back to the
    // ingress interface MAC (see `reinject_ipv4`).
    let src_mac = our_mac;
    let _ = outer_src;
    let frame = build_eth(our_mac, src_mac, ETHERTYPE_IPV6, inner_ip);
    crate::dataplane::handle_frame(rt, io, port, &frame);
}

/// Forwarding-path hook, before the RIB lookup: PBR may redirect,
/// ZBFW/uRPF may drop. Return `None` for packets this area does not own.
pub fn forward_hook(
    _rt: &mut Router,
    _in_port: usize,
    _src_mac: [u8; 6],
    _vlan: Option<u16>,
    _ip: &Ipv4Packet<'_>,
) -> Option<ForwardAction> {
    None
}

/// NAT-in hook: return `true` when `bytes` was translated by a Phase 2
/// NAT extension (EOS dynamic / twice / NAT64); the legacy NAT is
/// skipped then.
pub fn nat_in_hook(_rt: &mut Router, _bytes: &mut Vec<u8>, _now: Instant) -> bool {
    false
}

/// NAT-out hook: return `true` when `bytes` was translated by a Phase 2
/// NAT extension; the legacy NAT is skipped then.
pub fn nat_out_hook(
    _rt: &mut Router,
    _bytes: &mut Vec<u8>,
    _acl_permitted: bool,
    _now: Instant,
) -> bool {
    false
}

/// Egress QoS hook: return `Some(false)` to hold/drop the packet
/// (shaper queue or WRED drop — the hook owns its counters),
/// `Some(true)` to send it now, `None` when no Phase 2 QoS policy
/// applies to this packet.
pub fn egress_qos_hook(
    _rt: &mut Router,
    _out_if: usize,
    _frame: &[u8],
    _now: Instant,
) -> Option<crate::phase2_wire::EgressOutcome> {
    None
}

/// Keep module `enabled` flags in step with feature flags
/// (called from `cli::sync_feature_state` for every newly
/// enabled/disabled feature, including dependency cascades).
/// Enabling needs nothing (the CLI commands set module state); a
/// disable must actually stop the protocol and drop its state.
pub fn sync_feature_hook(rt: &mut Router, id: &str, enabled: bool) {
    if enabled {
        return;
    }
    match id {
        "mp-bgp" => rt.mpbgp = crate::mpbgp::MpBgpState::default(),
        "mpls" => rt.mpls = crate::mpls::MplsState::default(),
        "mpls-ldp" => rt.mpls.disable_ldp(),
        "mpls-l3vpn" => {
            rt.mpls.vrfs.clear();
            rt.mpbgp.vrfs.clear();
        }
        "mpls-l2vpn" => rt.mpls.pseudowires.clear(),
        "rsvp-te" => rt.mpls.rsvp_lsps.clear(),
        "sr-mpls" => rt.sr = crate::sr::SrState::default(),
        "srv6" => rt.srv6 = crate::srv6::Srv6State::default(),
        "l2-bridging" => {
            for iface in rt.interfaces.iter_mut() {
                iface.access_vlan = None;
            }
            rt.vxlan.mac_table.retain(|(d, _), _| matches!(d, crate::vxlan::MacDomain::Vni(_)));
        }
        "vxlan" => rt.vxlan = crate::vxlan::VxlanState::default(),
        "evpn" => {
            // Keep local bridge MACs; drop EVPN-installed state.
            rt.vxlan.mac_table.retain(|_, e| !e.from_evpn);
            for vtep in rt.vxlan.vteps.values_mut() {
                vtep.evpn_vnis.clear();
            }
            for v in rt.vxlan.vnis.values_mut() {
                v.evpn_enabled = false;
                if v.flood_mode == FloodMode::Evpn {
                    v.flood_mode = FloodMode::Static;
                }
            }
            rt.vxlan.ingress_replication_bgp = false;
            rt.vxlan.originated.clear();
            for peer in rt.mpbgp.peers.values_mut() {
                peer.families.retain(|f| *f != AddressFamily::evpn());
                peer.paths.retain(|(f, _), _| *f != AddressFamily::evpn());
            }
            rt.mpbgp
                .best
                .retain(|(f, _), _| *f != AddressFamily::evpn());
            rt.mpbgp
                .backup
                .retain(|(f, _), _| *f != AddressFamily::evpn());
            rt.mpbgp
                .best_external
                .retain(|(f, _), _| *f != AddressFamily::evpn());
        }
        "gre" => {
            rt.tunnel.tunnels.clear();
            rt.tunnel.nhrp_cache.clear();
            rt.tunnel.nhrp_hub = None;
        }
        "dmvpn" => {
            rt.tunnel.nhrp_cache.clear();
            rt.tunnel.nhrp_hub = None;
        }
        _ => {}
    }
}

/// Extra lines for `show ip protocols` from this area's protocols.
pub fn ip_protocols_lines(rt: &Router) -> Vec<String> {
    let mut out = Vec::new();
    if rt.mpbgp.local_as != 0 {
        out.push(format!("MP-BGP (AS {}) is running", rt.mpbgp.local_as));
    }
    if rt.mpls.ldp_enabled {
        out.push(format!(
            "MPLS LDP is running (LSR-ID {})",
            crate::format_ip(rt.mpls.lsr_id)
        ));
    }
    if rt.sr.srgb.is_some() {
        out.push("Segment Routing (SR-MPLS) is running".to_string());
    }
    if !rt.srv6.locators.is_empty() {
        out.push(format!(
            "SRv6 is running ({} locators)",
            rt.srv6.locators.len()
        ));
    }
    if rt.vxlan.source_ip.is_some() {
        out.push(format!("VXLAN is running ({} VNIs)", rt.vxlan.vnis.len()));
    }
    out
}

// ---------------------------------------------------------------------------
// Tests (W4 integration)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{execute, Session};
    use crate::dataplane::{handle_frame, Io};
    use crate::flavour::Flavour;
    use crate::packet::{build_eth, build_ipv4, parse_eth, parse_ipv4, ETHERTYPE_IPV4, PROTO_ICMP};
    use std::sync::Arc;

    fn ip(s: &str) -> u32 {
        crate::parse_ip(s).unwrap()
    }

    /// Run a command, asserting it produced no `%` error line.
    fn run_ok(rt: &mut Router, io: &Io, cmd: &str) {
        let out = execute(rt, io, cmd);
        for l in &out {
            assert!(!l.starts_with('%'), "command {cmd:?} failed: {l}");
        }
    }

    /// Run a command, asserting it produced a `%` error line, and
    /// return the output.
    fn run_err(rt: &mut Router, io: &Io, cmd: &str) -> Vec<String> {
        let out = execute(rt, io, cmd);
        assert!(
            out.iter().any(|l| l.starts_with('%')),
            "command {cmd:?} should have failed, got {out:?}"
        );
        out
    }

    /// A router at the privileged-exec prompt.
    fn priv_rt(flavour: Flavour) -> (Router, Arc<Io>) {
        let io = Io::capture();
        let mut rt = Router::with_test_ports(flavour, 2);
        run_ok(&mut rt, &io, "enable");
        (rt, io)
    }

    /// A router at the global-config prompt.
    fn config_rt(flavour: Flavour) -> (Router, Arc<Io>) {
        let (mut rt, io) = priv_rt(flavour);
        run_ok(&mut rt, &io, "configure terminal");
        (rt, io)
    }

    /// Save the running config and reload it into a fresh router of
    /// the same flavour; assert the reload logged no config errors,
    /// and return the fresh router.
    fn reload(rt: &Router) -> Router {
        let text = crate::config::save_lines(rt).join("\n");
        let io = Io::capture();
        let mut rt2 = Router::with_test_ports(rt.flavour, 2);
        crate::config::load_config(&mut rt2, &io, &text);
        let errs: Vec<&String> = rt2
            .log
            .iter()
            .filter(|l| l.starts_with("config:"))
            .collect();
        assert!(
            errs.is_empty(),
            "reload errors: {errs:?}\nconfig was:\n{text}"
        );
        rt2
    }

    /// Give port 1 an IPv4 address and rebuild the connected routes.
    fn set_port1(rt: &mut Router, addr: &str, len: u8) {
        rt.interfaces[0].ipv4 = Some((ip(addr), len));
        rt.rebuild_connected();
    }

    /// Build an ICMP echo request (type 8) with a real checksum.
    fn echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        let mut echo = vec![8u8, 0, 0, 0];
        echo.extend_from_slice(&id.to_be_bytes());
        echo.extend_from_slice(&seq.to_be_bytes());
        echo.extend_from_slice(payload);
        let c = crate::ip_checksum(&echo);
        echo[2..4].copy_from_slice(&c.to_be_bytes());
        echo
    }

    // -- (a) CLI parse + save/load round-trip ------------------------

    #[test]
    fn mpls_ldp_cli_roundtrip_both_flavours() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            run_ok(&mut rt, &io, "mpls ip");
            run_ok(&mut rt, &io, "mpls ldp router-id 10.0.0.1");
            run_ok(&mut rt, &io, "mpls ldp hello interval 10");
            run_ok(&mut rt, &io, "mpls ldp hold-time 30");
            run_ok(&mut rt, &io, "mpls label protocol ldp");
            run_ok(&mut rt, &io, "vrf CUST");
            run_ok(&mut rt, &io, "rd 65000:1");
            run_ok(&mut rt, &io, "route-target import 65000:1");
            run_ok(&mut rt, &io, "route-target export 65000:2");
            run_ok(&mut rt, &io, "pseudowire 100 peer 10.0.0.2 label 200");
            assert_eq!(rt.mpls.lsr_id, ip("10.0.0.1"));
            assert!(rt.mpls.ldp_enabled);
            assert_eq!(rt.mpls.hello_interval_secs, 10);
            assert_eq!(rt.mpls.hello_hold_secs, 30);
            let (rd, imp, exp) = rt.mpls.vrfs.get("CUST").expect("CUST vrf");
            assert_eq!(*rd, RouteDistinguisher::as2(65000, 1));
            assert_eq!(imp.len(), 1);
            assert_eq!(exp.len(), 1);
            let pw = rt.mpls.pseudowires.get(&100).expect("pw 100");
            assert_eq!(pw.local_label, 200);
            assert_eq!(pw.peer, ip("10.0.0.2"));

            let rt2 = reload(&rt);
            assert_eq!(rt2.mpls.lsr_id, ip("10.0.0.1"));
            assert!(rt2.mpls.ldp_enabled);
            assert_eq!(rt2.mpls.hello_interval_secs, 10);
            assert_eq!(rt2.mpls.hello_hold_secs, 30);
            let (rd2, imp2, exp2) = rt2.mpls.vrfs.get("CUST").expect("CUST vrf after reload");
            assert_eq!(*rd2, RouteDistinguisher::as2(65000, 1));
            assert_eq!(imp2.len(), 1);
            assert_eq!(exp2.len(), 1);
            let pw2 = rt2.mpls.pseudowires.get(&100).expect("pw 100 after reload");
            assert_eq!(pw2.local_label, 200);
            // The re-saved config is stable (save is idempotent).
            let mut s1 = crate::config::save_lines(&rt);
            let mut s2 = crate::config::save_lines(&rt2);
            s1.sort();
            s2.sort();
            assert_eq!(s1, s2);
        }
    }

    #[test]
    fn sr_mpls_cli_roundtrip() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "mpls ldp router-id 10.0.0.1");
        run_ok(&mut rt, &io, "segment-routing mpls");
        run_ok(
            &mut rt,
            &io,
            "segment-routing mpls global-block 16000 23999",
        );
        run_ok(
            &mut rt,
            &io,
            "segment-routing prefix-sid 10.0.0.1/32 index 1 node",
        );
        run_ok(
            &mut rt,
            &io,
            "segment-routing traffic-eng policy color 100 endpoint 10.0.0.2",
        );
        run_ok(&mut rt, &io, "binding-sid 17000");
        run_ok(
            &mut rt,
            &io,
            "candidate-path preference 100 sid-list [16001, 16002]",
        );
        let srgb = rt.sr.srgb.expect("SRGB set");
        assert_eq!((srgb.base, srgb.end()), (16000, 23999));
        let sid = rt
            .sr
            .prefix_sids
            .get(&(ip("10.0.0.1") as u128, 32))
            .expect("prefix-sid");
        assert_eq!((sid.index, sid.node_sid), (1, true));
        let pol = rt
            .sr
            .policies
            .get(&(100, ip("10.0.0.2")))
            .expect("SR-TE policy");
        assert_eq!(pol.binding_sid, Some(17000));
        assert_eq!(pol.candidate_paths.len(), 1);
        assert_eq!(pol.candidate_paths[0].sid_list, vec![16001, 16002]);

        let rt2 = reload(&rt);
        let srgb2 = rt2.sr.srgb.expect("SRGB after reload");
        assert_eq!((srgb2.base, srgb2.end()), (16000, 23999));
        let sid2 = rt2
            .sr
            .prefix_sids
            .get(&(ip("10.0.0.1") as u128, 32))
            .expect("prefix-sid after reload");
        assert_eq!((sid2.index, sid2.node_sid), (1, true));
        let pol2 = rt2
            .sr
            .policies
            .get(&(100, ip("10.0.0.2")))
            .expect("policy after reload");
        assert_eq!(pol2.binding_sid, Some(17000));
        assert_eq!(pol2.candidate_paths.len(), 1);
        assert_eq!(pol2.candidate_paths[0].sid_list, vec![16001, 16002]);
    }

    #[test]
    fn srv6_cli_roundtrip() {
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(
            &mut rt,
            &io,
            "segment-routing srv6 locator 2001:db8:1::/48/32:16",
        );
        run_ok(
            &mut rt,
            &io,
            "segment-routing srv6 micro-segment block 00010000",
        );
        run_ok(
            &mut rt,
            &io,
            "segment-routing srv6 sid 2001:db8:1:1::1 behavior End.DT4 vrf CUST",
        );
        assert_eq!(rt.srv6.locators.len(), 1);
        assert_eq!(rt.srv6.locators[0].block_bits, 32);
        assert_eq!(rt.srv6.locators[0].node_bits, 16);
        assert!(rt.srv6.usid_enabled);
        assert_eq!(rt.srv6.usid_block, Some(0x0001_0000));
        let sid_addr = parse_ipv6_text("2001:db8:1:1::1").unwrap();
        let sid = rt.srv6.local_sids.get(&sid_addr).expect("local SID");
        assert_eq!(sid.behaviour, Srv6Behaviour::EndDt4);
        assert_eq!(sid.vrf, "CUST");

        let rt2 = reload(&rt);
        assert_eq!(rt2.srv6.locators.len(), 1);
        assert_eq!(rt2.srv6.locators[0].len, 48);
        assert!(rt2.srv6.usid_enabled);
        assert_eq!(rt2.srv6.usid_block, Some(0x0001_0000));
        let sid2 = rt2
            .srv6
            .local_sids
            .get(&sid_addr)
            .expect("local SID after reload");
        assert_eq!(sid2.behaviour, Srv6Behaviour::EndDt4);
        assert_eq!(sid2.vrf, "CUST");
    }

    #[test]
    fn vxlan_cli_roundtrip() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "vxlan source-interface 10.0.0.1");
        run_ok(&mut rt, &io, "vxlan vni 10000 vlan 10 vrf default");
        run_ok(&mut rt, &io, "anycast-gateway 10.1.0.1");
        run_ok(&mut rt, &io, "anycast-gateway-mac 02:00:00:00:00:01");
        assert_eq!(rt.vxlan.source_ip, Some(ip("10.0.0.1")));
        let vni = rt.vxlan.vnis.get(&10000).expect("VNI 10000");
        assert_eq!(vni.vlan, Some(10));
        assert_eq!(vni.gateway_ip, Some(ip("10.1.0.1") as u128));
        assert_eq!(vni.gateway_mac, Some([0x02, 0, 0, 0, 0, 0x01]));

        let rt2 = reload(&rt);
        assert_eq!(rt2.vxlan.source_ip, Some(ip("10.0.0.1")));
        let vni2 = rt2.vxlan.vnis.get(&10000).expect("VNI 10000 after reload");
        assert_eq!(vni2.vlan, Some(10));
        assert_eq!(vni2.gateway_ip, Some(ip("10.1.0.1") as u128));
        assert_eq!(vni2.gateway_mac, Some([0x02, 0, 0, 0, 0, 0x01]));
    }

    #[test]
    fn mpbgp_cli_roundtrip_both_flavours() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            run_ok(&mut rt, &io, "router bgp 65000");
            run_ok(&mut rt, &io, "bgp router-id 10.0.0.1");
            run_ok(&mut rt, &io, "neighbor 10.0.0.2 remote-as 65001");
            run_ok(&mut rt, &io, "neighbor 10.0.0.3 remote-as 65002");
            run_ok(&mut rt, &io, "address-family vpnv4 unicast");
            run_ok(&mut rt, &io, "neighbor 10.0.0.2 activate");
            run_ok(&mut rt, &io, "neighbor 10.0.0.2 route-reflector-client");
            run_ok(&mut rt, &io, "neighbor 10.0.0.2 add-path");
            run_ok(&mut rt, &io, "exit-address-family");
            run_ok(&mut rt, &io, "address-family l2vpn evpn");
            run_ok(&mut rt, &io, "neighbor 10.0.0.2 activate");
            run_ok(&mut rt, &io, "neighbor 10.0.0.3 activate");
            run_ok(&mut rt, &io, "exit-address-family");
            run_ok(&mut rt, &io, "bgp confederation identifier 65000");
            run_ok(&mut rt, &io, "bgp confederation peers 65001 65002");
            run_ok(&mut rt, &io, "bgp graceful-restart restart-time 180");
            run_ok(&mut rt, &io, "bgp cluster-id 10.0.0.1");
            run_ok(&mut rt, &io, "vrf CUST");
            run_ok(&mut rt, &io, "rd 65000:1");
            run_ok(&mut rt, &io, "route-target import 65000:1");
            run_ok(&mut rt, &io, "route-target export 65000:2");
            run_ok(&mut rt, &io, "exit");
            assert_eq!(rt.mpbgp.local_as, 65000);
            assert_eq!(rt.mpbgp.router_id, Some(ip("10.0.0.1")));
            let p2 = rt.mpbgp.peers.get(&ip("10.0.0.2")).expect("peer .2");
            assert!(p2.families.contains(&AddressFamily::vpnv4()));
            assert!(p2.families.contains(&AddressFamily::evpn()));
            assert!(p2.rr_client);
            assert!(p2.add_path.contains(&AddressFamily::vpnv4()));
            assert_eq!(p2.graceful_restart.restart_time_secs, 180);
            let p3 = rt.mpbgp.peers.get(&ip("10.0.0.3")).expect("peer .3");
            assert!(p3.families.contains(&AddressFamily::evpn()));
            assert!(!p3.families.contains(&AddressFamily::vpnv4()));
            let confed = rt.mpbgp.confederation.as_ref().expect("confederation");
            assert_eq!(
                (confed.confed_id, confed.members.as_slice()),
                (65000, [65001, 65002].as_slice())
            );
            assert_eq!(
                rt.mpbgp.reflector.as_ref().and_then(|r| r.cluster_id),
                Some(ip("10.0.0.1"))
            );
            let (rd, imp, exp) = rt.mpbgp.vrfs.get("CUST").expect("CUST vrf");
            assert_eq!(*rd, RouteDistinguisher::as2(65000, 1));
            assert_eq!(imp.len(), 1);
            assert_eq!(exp.len(), 1);

            let rt2 = reload(&rt);
            assert_eq!(rt2.mpbgp.local_as, 65000);
            assert_eq!(rt2.mpbgp.router_id, Some(ip("10.0.0.1")));
            let p2b = rt2
                .mpbgp
                .peers
                .get(&ip("10.0.0.2"))
                .expect("peer .2 after reload");
            assert!(p2b.families.contains(&AddressFamily::vpnv4()));
            assert!(p2b.families.contains(&AddressFamily::evpn()));
            assert!(p2b.rr_client);
            assert!(p2b.add_path.contains(&AddressFamily::vpnv4()));
            assert_eq!(p2b.graceful_restart.restart_time_secs, 180);
            assert_eq!(
                rt2.mpbgp.reflector.as_ref().and_then(|r| r.cluster_id),
                Some(ip("10.0.0.1"))
            );
            let p3b = rt2
                .mpbgp
                .peers
                .get(&ip("10.0.0.3"))
                .expect("peer .3 after reload");
            assert!(p3b.families.contains(&AddressFamily::evpn()));
            assert!(!p3b.families.contains(&AddressFamily::vpnv4()));
            let confed2 = rt2
                .mpbgp
                .confederation
                .as_ref()
                .expect("confederation after reload");
            assert_eq!(
                (confed2.confed_id, confed2.members.as_slice()),
                (65000, [65001, 65002].as_slice())
            );
            let (rd2, imp2, exp2) = rt2.mpbgp.vrfs.get("CUST").expect("CUST vrf after reload");
            assert_eq!(*rd2, RouteDistinguisher::as2(65000, 1));
            assert_eq!(imp2.len(), 1);
            assert_eq!(exp2.len(), 1);
        }
    }

    /// Tunnel config through `tunnel_if_hook` directly (there is no
    /// `Mode::Tunnel` yet — see the report). The session history
    /// carries the `interface Tunnel<n>` line, exactly as the mode
    /// dispatch will once it lands.
    fn tunnel_sess(number: u32) -> Session {
        let mut sess = Session::new();
        sess.mode = Mode::GlobalConfig;
        sess.privilege = 15;
        sess.history.push(format!("interface Tunnel{number}"));
        sess
    }

    fn tunnel_ok(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str]) {
        let out =
            tunnel_if_hook(rt, io, sess, toks, false).expect("tunnel_if_hook claims the line");
        for l in &out {
            assert!(!l.starts_with('%'), "tunnel command {toks:?} failed: {l}");
        }
    }

    fn tunnel_err(rt: &mut Router, io: &Io, sess: &mut Session, toks: &[&str]) -> Vec<String> {
        let out =
            tunnel_if_hook(rt, io, sess, toks, false).expect("tunnel_if_hook claims the line");
        assert!(
            out.iter().any(|l| l.starts_with('%')),
            "tunnel command {toks:?} should have failed, got {out:?}"
        );
        out
    }

    #[test]
    fn tunnel_gre_cli_direct_both_flavours() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = priv_rt(flavour);
            let mut sess = tunnel_sess(0);
            tunnel_ok(&mut rt, &io, &mut sess, &["tunnel", "source", "10.0.0.1"]);
            tunnel_ok(
                &mut rt,
                &io,
                &mut sess,
                &["tunnel", "destination", "10.0.0.2"],
            );
            tunnel_ok(&mut rt, &io, &mut sess, &["tunnel", "mode", "gre", "ip"]);
            tunnel_ok(&mut rt, &io, &mut sess, &["tunnel", "key", "1234"]);
            tunnel_ok(&mut rt, &io, &mut sess, &["ip", "address", "172.16.0.1/30"]);
            let t = rt.tunnel.tunnels.get(&0).expect("Tunnel0");
            assert_eq!(t.source, ip("10.0.0.1"));
            assert_eq!(t.destination, Some(ip("10.0.0.2")));
            assert_eq!(t.key, Some(1234));
            assert_eq!(t.tunnel_ip, Some((ip("172.16.0.1"), 30)));
            assert!(!t.multipoint);
        }
    }

    #[test]
    fn dmvpn_cli_direct_iosxe_only() {
        // IOS-XE: DMVPN forms parse.
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        let mut sess = tunnel_sess(0);
        tunnel_ok(&mut rt, &io, &mut sess, &["tunnel", "source", "10.0.0.1"]);
        tunnel_ok(
            &mut rt,
            &io,
            &mut sess,
            &["tunnel", "mode", "gre", "multipoint"],
        );
        tunnel_ok(&mut rt, &io, &mut sess, &["ip", "address", "172.16.0.1/30"]);
        tunnel_ok(
            &mut rt,
            &io,
            &mut sess,
            &["ip", "nhrp", "map", "multicast", "dynamic"],
        );
        tunnel_ok(&mut rt, &io, &mut sess, &["ip", "nhrp", "network-id", "1"]);
        tunnel_ok(
            &mut rt,
            &io,
            &mut sess,
            &["ip", "nhrp", "map", "172.16.0.2", "10.0.0.2"],
        );
        assert!(rt.tunnel.tunnels.get(&0).expect("Tunnel0").multipoint);
        assert_eq!(
            rt.tunnel
                .nhrp_cache
                .get(&ip("172.16.0.2"))
                .map(|e| e.nbma_addr),
            Some(ip("10.0.0.2"))
        );
        // EOS: DMVPN is rejected honestly (NOT-FOUND on Arista).
        let (mut rt2, io2) = priv_rt(Flavour::Eos);
        let mut sess2 = tunnel_sess(0);
        let out = tunnel_err(
            &mut rt2,
            &io2,
            &mut sess2,
            &["tunnel", "mode", "gre", "multipoint"],
        );
        assert!(out.iter().any(|l| l.contains("not supported")), "{out:?}");
        let out = tunnel_err(
            &mut rt2,
            &io2,
            &mut sess2,
            &["ip", "nhrp", "nhs", "172.16.0.2"],
        );
        assert!(out.iter().any(|l| l.contains("not supported")), "{out:?}");
    }

    #[test]
    fn tunnel_protection_ipsec_binds_profile() {
        // IOS-XE: `tunnel protection ipsec profile <name>` binds
        // a configured `crypto ipsec profile`.
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        let mut sess = tunnel_sess(0);
        tunnel_ok(&mut rt, &io, &mut sess, &["tunnel", "source", "10.0.0.1"]);
        // Unknown profile: rejected, nothing bound.
        let out = tunnel_err(
            &mut rt,
            &io,
            &mut sess,
            &["tunnel", "protection", "ipsec", "profile", "P1"],
        );
        assert!(out.iter().any(|l| l.contains("does not exist")), "{out:?}");
        assert!(rt.tunnel.tunnels.get(&0).unwrap().ipsec_profile.is_none());
        // Create the profile via the real CLI, then bind it.
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "crypto ipsec profile P1");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "end");
        tunnel_ok(
            &mut rt,
            &io,
            &mut sess,
            &["tunnel", "protection", "ipsec", "profile", "P1"],
        );
        assert_eq!(
            rt.tunnel.tunnels.get(&0).unwrap().ipsec_profile.as_deref(),
            Some("P1")
        );
        assert_eq!(
            rt.ipsec.crypto.tunnel_profiles.get(&0).map(String::as_str),
            Some("P1")
        );
        // `no` form unbinds.
        tunnel_ok(
            &mut rt,
            &io,
            &mut sess,
            &["no", "tunnel", "protection", "ipsec", "profile", "P1"],
        );
        assert!(rt.tunnel.tunnels.get(&0).unwrap().ipsec_profile.is_none());
        assert!(!rt.ipsec.crypto.tunnel_profiles.contains_key(&0));

        // EOS: the Cisco form is invalid; `ip security profile`
        // binds an EOS profile instead.
        let (mut rt, io) = priv_rt(Flavour::Eos);
        let mut sess = tunnel_sess(0);
        tunnel_ok(&mut rt, &io, &mut sess, &["tunnel", "source", "10.0.0.1"]);
        let out = tunnel_err(
            &mut rt,
            &io,
            &mut sess,
            &["tunnel", "protection", "ipsec", "profile", "P1"],
        );
        assert!(out.iter().any(|l| l.starts_with('%')), "{out:?}");
        run_ok(&mut rt, &io, "configure terminal");
        run_ok(&mut rt, &io, "ip security");
        run_ok(&mut rt, &io, "profile P1");
        run_ok(&mut rt, &io, "exit");
        run_ok(&mut rt, &io, "end");
        tunnel_ok(&mut rt, &io, &mut sess, &["ip", "security", "profile", "P1"]);
        assert_eq!(
            rt.tunnel.tunnels.get(&0).unwrap().ipsec_profile.as_deref(),
            Some("P1")
        );
        assert_eq!(
            rt.ipsec.crypto.eos_tunnel_profiles.get(&0).map(String::as_str),
            Some("P1")
        );
    }

    #[test]
    fn tunnel_and_vxlan_interface_modes() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            run_ok(&mut rt, &io, "interface Tunnel0");
            assert_eq!(rt.session.mode, crate::cli::Mode::Tunnel(0));
            // Tunnel subcommands work through the real CLI.
            run_ok(&mut rt, &io, "tunnel source 10.0.0.1");
            assert_eq!(
                rt.tunnel.tunnels.get(&0).map(|t| t.source),
                Some(ip("10.0.0.1"))
            );
            run_ok(&mut rt, &io, "exit");
        }
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "interface Vxlan1");
        assert_eq!(rt.session.mode, crate::cli::Mode::Vxlan(1));
        run_ok(&mut rt, &io, "exit");
        run_err(&mut rt, &io, "interface nve1");
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "interface nve1");
        assert_eq!(rt.session.mode, crate::cli::Mode::Vxlan(1));
        run_ok(&mut rt, &io, "exit");
        run_err(&mut rt, &io, "interface Vxlan1");
    }

    /// VXLAN interface config through `vxlan_if_hook` directly (no
    /// `Mode::Vxlan` yet — see the report).
    fn vxlan_sess(ifname: &str) -> Session {
        let mut sess = Session::new();
        sess.mode = Mode::GlobalConfig;
        sess.privilege = 15;
        sess.history.push(format!("interface {ifname}"));
        sess
    }

    #[test]
    fn vxlan_if_cli_direct() {
        let (mut rt, io) = priv_rt(Flavour::Eos);
        let mut sess = vxlan_sess("Vxlan1");
        let out = vxlan_if_hook(
            &mut rt,
            &io,
            &mut sess,
            &["vxlan", "source-interface", "10.0.0.1"],
            false,
        )
        .expect("vxlan_if_hook claims the line");
        assert!(out.iter().all(|l| !l.starts_with('%')), "{out:?}");
        let out = vxlan_if_hook(
            &mut rt,
            &io,
            &mut sess,
            &["vxlan", "vlan", "10", "vni", "10000"],
            false,
        )
        .expect("vxlan_if_hook claims the line");
        assert!(out.iter().all(|l| !l.starts_with('%')), "{out:?}");
        // `vxlan vni <n> flood evpn` selects EVPN flood mode.
        let out = vxlan_if_hook(
            &mut rt,
            &io,
            &mut sess,
            &["vxlan", "vni", "10000", "flood", "evpn"],
            false,
        )
        .expect("vxlan_if_hook claims the line");
        assert!(out.iter().all(|l| !l.starts_with('%')), "{out:?}");
        assert_eq!(rt.vxlan.vnis[&10000].flood_mode, FloodMode::Evpn);
        assert_eq!(rt.vxlan.source_ip, Some(ip("10.0.0.1")));
        assert_eq!(rt.vxlan.vnis.get(&10000).and_then(|v| v.vlan), Some(10));
    }

    // -- (c) honest errors / NOT IMPLEMENTED -------------------------

    #[test]
    fn srgb_unconfigured_errors_honestly() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        let out = run_err(
            &mut rt,
            &io,
            "segment-routing prefix-sid 10.0.0.1/32 index 1 node",
        );
        assert!(out.iter().any(|l| l.contains("SRGB")), "{out:?}");
        let show = execute(&mut rt, &io, "do show segment-routing");
        assert!(
            show.iter().any(|l| l.contains("SRGB not configured")),
            "{show:?}"
        );
    }

    #[test]
    fn mpbgp_rejections() {
        for flavour in [Flavour::Eos, Flavour::Iosxe] {
            let (mut rt, io) = config_rt(flavour);
            run_ok(&mut rt, &io, "router bgp 65000");
            run_ok(&mut rt, &io, "neighbor 10.0.0.2 remote-as 65001");
            // Bad AF -> flavour error string.
            let out = run_err(&mut rt, &io, "address-family bogus");
            let expect = match flavour {
                Flavour::Eos => "% Invalid input",
                Flavour::Iosxe => "% Invalid input detected at '^' marker.",
            };
            assert!(
                out.iter().any(|l| l == expect),
                "{out:?} (expected {expect:?})"
            );
            // IPv6 unicast / IPv4 multicast / MVPN: no RIB drain.
            let out = run_err(&mut rt, &io, "address-family ipv6 unicast");
            assert!(out.iter().any(|l| l.contains("not implemented")), "{out:?}");
            let out = run_err(&mut rt, &io, "address-family ipv4 multicast");
            assert!(out.iter().any(|l| l.contains("not implemented")), "{out:?}");
            // Unknown subcommand -> flavour error string.
            let out = run_err(&mut rt, &io, "address-family vpnv4 unicast bogus");
            assert!(out.iter().any(|l| l.starts_with('%')), "{out:?}");
            // Inside an MP AF: send-community works; default-originate NI.
            run_ok(&mut rt, &io, "address-family vpnv4 unicast");
            run_ok(&mut rt, &io, "neighbor 10.0.0.2 send-community");
            assert!(rt.mpbgp.peers[&ip("10.0.0.2")].send_community);
            let out = run_err(&mut rt, &io, "neighbor 10.0.0.2 default-originate");
            assert!(out.iter().any(|l| l.contains("not implemented")), "{out:?}");
            let out = run_err(&mut rt, &io, "neighbor 10.0.0.2 frobnicate");
            assert!(out.iter().any(|l| l.starts_with('%')), "{out:?}");
        }
    }

    #[test]
    fn misc_rejections() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        let out = run_err(&mut rt, &io, "mpls label protocol tdp");
        assert!(out.iter().any(|l| l.contains("not implemented")), "{out:?}");
        let out = run_err(&mut rt, &io, "vxlan udp-port 4790");
        assert!(out.iter().any(|l| l.contains("not implemented")), "{out:?}");
        let out = run_err(&mut rt, &io, "segment-routing frobnicate");
        assert!(out.iter().any(|l| l.starts_with('%')), "{out:?}");
        let out = run_err(&mut rt, &io, "mpls frobnicate");
        assert!(out.iter().any(|l| l.starts_with('%')), "{out:?}");
        // `show bgp <unknown>` -> invalid, not canned output.
        let out = run_err(&mut rt, &io, "do show bgp bogus");
        assert!(out.iter().any(|l| l.starts_with('%')), "{out:?}");
        // `show mpls interfaces` is intentionally unimplemented (no
        // per-interface MPLS state is modelled).
        let out = execute(&mut rt, &io, "do show mpls interfaces");
        assert!(out.iter().any(|l| l.starts_with('%')), "{out:?}");
    }

    #[test]
    fn feature_disable_resets_w4_state() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        run_ok(&mut rt, &io, "mpls ip");
        run_ok(&mut rt, &io, "mpls ldp router-id 10.0.0.1");
        assert!(rt.mpls.ldp_enabled);
        assert_eq!(rt.mpls.lsr_id, ip("10.0.0.1"));
        run_ok(&mut rt, &io, "no feature mpls");
        assert!(!rt.mpls.ldp_enabled);
        assert_eq!(rt.mpls.lsr_id, 0);
        // Re-enabling does not resurrect the old state.
        run_ok(&mut rt, &io, "feature mpls");
        assert_eq!(rt.mpls.lsr_id, 0);
    }

    #[test]
    fn phase1_vrf_forms_still_work() {
        // Regression guard for the `vrf` global-hook claim: Phase 1's
        // longer VRF forms must still reach Phase 1.
        let (mut rt, io) = config_rt(Flavour::Iosxe);
        run_ok(&mut rt, &io, "vrf definition BLUE");
        let out = execute(&mut rt, &io, "do show vrf");
        assert!(out.iter().any(|l| l.contains("BLUE")), "{out:?}");
    }

    // -- (b) two-instance real-event proofs --------------------------

    /// Two EOS routers with port 1 back-to-back (10.0.0.1/30 <->
    /// 10.0.0.2/30), ARP pre-learned, LDP enabled with router-IDs.
    fn ldp_pair() -> (Router, Arc<Io>, Router, Arc<Io>) {
        let (mut a, io_a) = config_rt(Flavour::Eos);
        let (mut b, io_b) = config_rt(Flavour::Eos);
        set_port1(&mut a, "10.0.0.1", 30);
        set_port1(&mut b, "10.0.0.2", 30);
        let now = Instant::now();
        a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, now);
        b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, now);
        run_ok(&mut a, &io_a, "mpls ip");
        run_ok(&mut a, &io_a, "mpls ldp router-id 10.0.0.1");
        run_ok(&mut b, &io_b, "mpls ip");
        run_ok(&mut b, &io_b, "mpls ldp router-id 10.0.0.2");
        (a, io_a, b, io_b)
    }

    #[test]
    fn ldp_adjacency_and_label_exchange() {
        let (mut a, io_a, mut b, io_b) = ldp_pair();
        // Tick A: a real LDP Hello (UDP 646 -> 224.0.0.2) is emitted.
        crate::phase2_wire::tick_hook(&mut a, &io_a, Instant::now());
        let hellos = io_a.take_captured();
        assert_eq!(
            hellos.len(),
            1,
            "A should send exactly one Hello, got {}",
            hellos.len()
        );
        let hello_frame = parse_eth(&hellos[0].1).unwrap();
        assert_eq!(hello_frame.dst, LDP_HELLO_MAC);
        let hello_ip = parse_ipv4(hello_frame.payload).unwrap();
        assert_eq!(hello_ip.dst, LDP_HELLO_MCAST);
        assert_eq!(hello_ip.proto, crate::packet::PROTO_UDP);
        // Deliver it to B: a real adjacency appears (HelloReceived).
        // NOTE: the LDP session itself (TCP/646 + Initialization) is
        // not modelled on the wire — `session_up` is a module API the
        // coordinator drives when the TCP session exists. The Hello
        // exchange and the label exchange below are real.
        handle_frame(&mut b, &io_b, 1, &hellos[0].1);
        let nb = b
            .mpls
            .neighbours
            .get(&ip("10.0.0.1"))
            .expect("B sees A's Hello");
        assert_eq!(nb.state, crate::mpls::LdpAdjState::HelloReceived);
        // Tick B: its Hello reaches A.
        crate::phase2_wire::tick_hook(&mut b, &io_b, Instant::now());
        let hellos_b = io_b.take_captured();
        assert_eq!(
            hellos_b.len(),
            1,
            "B should send exactly one Hello, got {}",
            hellos_b.len()
        );
        handle_frame(&mut a, &io_a, 1, &hellos_b[0].1);
        let na = a
            .mpls
            .neighbours
            .get(&ip("10.0.0.2"))
            .expect("A sees B's Hello");
        assert_eq!(na.state, crate::mpls::LdpAdjState::HelloReceived);

        // Label exchange: A advertises a label for 10.1.0.0/24 to B
        // in a real encoded Label Mapping PDU (UDP 646).
        let mapping = a
            .mpls
            .advertise_label(ip("10.0.0.2"), ip("10.1.0.0"), 24)
            .expect("advertise");
        let label = mapping.label;
        let pdu = mapping.encode(ip("10.0.0.1"));
        let udp = crate::dataplane::build_ipv4_udp(
            ip("10.0.0.1"),
            ip("10.0.0.2"),
            LDP_PORT,
            LDP_PORT,
            &pdu,
        );
        let frame = build_eth(
            b.interfaces[0].mac,
            a.interfaces[0].mac,
            ETHERTYPE_IPV4,
            &udp,
        );
        handle_frame(&mut b, &io_b, 1, &frame);
        let nb = b
            .mpls
            .neighbours
            .get(&ip("10.0.0.1"))
            .expect("neighbour still there");
        assert_eq!(
            nb.advertised_labels.get(&(ip("10.1.0.0"), 24)),
            Some(&label)
        );
        // The LFIB holds a Swap entry for the learned label.
        assert!(matches!(
            b.mpls.forward_label(label),
            Some(crate::mpls::LabelAction::Swap { .. })
        ));

        // MPLS forwarding (Swap): a labelled frame for 10.1.0.0/24
        // arriving at B is swapped and forwarded toward A.
        run_ok(&mut b, &io_b, "ip route 10.1.0.0/24 10.0.0.1");
        let inner = build_ipv4(
            ip("10.9.0.1"),
            ip("10.1.0.5"),
            PROTO_ICMP,
            64,
            &echo_request(1, 1, b"swap"),
            1,
        );
        let mut payload = crate::sr::SrState::impose_stack(&[label]);
        payload.extend_from_slice(&inner);
        let mpls_frame = build_eth(
            b.interfaces[0].mac,
            a.interfaces[0].mac,
            ETHERTYPE_MPLS_UNICAST,
            &payload,
        );
        handle_frame(&mut b, &io_b, 1, &mpls_frame);
        let out = io_b.take_captured();
        assert_eq!(
            out.len(),
            1,
            "B should forward exactly one swapped frame, got {}",
            out.len()
        );
        let fwd = parse_eth(&out[0].1).unwrap();
        assert_eq!(fwd.ethertype, ETHERTYPE_MPLS_UNICAST);
        assert_eq!(fwd.dst, a.interfaces[0].mac);
        // The forwarded frame carries a one-label stack (first 4
        // payload bytes) followed by the inner IP packet.
        let stack = crate::sr::SrState::parse_stack(&fwd.payload[..4]).expect("label stack parses");
        assert_eq!(stack.len(), 1);
        assert_eq!(stack[0].0, label);
        assert!(stack[0].1, "bottom-of-stack set");
        let inner_fwd = parse_ipv4(&fwd.payload[4..]).expect("inner IP packet");
        assert_eq!(inner_fwd.dst, ip("10.1.0.5"));

        // MPLS forwarding (Pop): A allocated the label for its local
        // prefix, so a frame to A with that label is popped and the
        // inner ICMP echo is delivered locally (echo reply out).
        b.features.enable_with_deps("icmp").unwrap();
        a.features.enable_with_deps("icmp").unwrap();
        a.features.enable_with_deps("ipv4-routing").unwrap();
        let inner2 = build_ipv4(
            ip("10.9.0.1"),
            ip("10.0.0.1"),
            PROTO_ICMP,
            64,
            &echo_request(2, 1, b"pop"),
            1,
        );
        let mut payload2 = crate::sr::SrState::impose_stack(&[label]);
        payload2.extend_from_slice(&inner2);
        let mpls_frame2 = build_eth(
            a.interfaces[0].mac,
            b.interfaces[0].mac,
            ETHERTYPE_MPLS_UNICAST,
            &payload2,
        );
        handle_frame(&mut a, &io_a, 1, &mpls_frame2);
        let replies = io_a.take_captured();
        assert_eq!(
            replies.len(),
            1,
            "A should emit exactly one echo reply, got {}",
            replies.len()
        );
        let rep = parse_eth(&replies[0].1).unwrap();
        let rep_ip = parse_ipv4(rep.payload).unwrap();
        assert_eq!(rep_ip.src, ip("10.0.0.1"));
        assert_eq!(rep_ip.dst, ip("10.9.0.1"));
        assert_eq!(rep_ip.payload[0], 0, "ICMP echo reply");
    }

    #[test]
    fn vxlan_vtep_exchange() {
        let (mut a, io_a) = config_rt(Flavour::Eos);
        let (mut b, io_b) = config_rt(Flavour::Eos);
        set_port1(&mut a, "10.0.0.1", 30);
        set_port1(&mut b, "10.0.0.2", 30);
        let now = Instant::now();
        a.arp.learn(ip("10.0.0.2"), b.interfaces[0].mac, 1, now);
        b.arp.learn(ip("10.0.0.1"), a.interfaces[0].mac, 1, now);
        b.features.enable_with_deps("ipv4-routing").unwrap();
        b.features.enable_with_deps("icmp").unwrap();
        b.features.enable_with_deps("arp").unwrap();
        run_ok(&mut a, &io_a, "vxlan source-interface 10.0.0.1");
        run_ok(&mut a, &io_a, "vxlan vni 10000 vlan 10 vrf default");
        run_ok(&mut a, &io_a, "vxlan flood vtep 10.0.0.2");
        run_ok(&mut b, &io_b, "vxlan source-interface 10.0.0.2");
        run_ok(&mut b, &io_b, "vxlan vni 10000 vlan 10 vrf default");
        run_ok(&mut b, &io_b, "vxlan flood vtep 10.0.0.1");

        // Inner frame: ICMP echo request from a host behind A to B's
        // VTEP address. A encapsulates it in a real VXLAN packet.
        let host_mac = [0x02, 0, 0, 0, 0, 0xaa];
        let inner_ip = build_ipv4(
            ip("10.1.0.1"),
            ip("10.0.0.2"),
            PROTO_ICMP,
            64,
            &echo_request(7, 1, b"vxlan"),
            1,
        );
        let inner = build_eth(b.interfaces[0].mac, host_mac, ETHERTYPE_IPV4, &inner_ip);
        let out = a
            .vxlan
            .encap_to(10000, ip("10.0.0.2"), &inner)
            .expect("encap_to");
        assert_eq!(out.dst.port(), VXLAN_PORT);
        let udp = crate::dataplane::build_ipv4_udp(
            ip("10.0.0.1"),
            ip("10.0.0.2"),
            VXLAN_PORT,
            VXLAN_PORT,
            &out.payload,
        );
        let frame = build_eth(
            b.interfaces[0].mac,
            a.interfaces[0].mac,
            ETHERTYPE_IPV4,
            &udp,
        );
        // B decapsulates and delivers the inner frame: an ICMP echo
        // reply comes back out of B.
        handle_frame(&mut b, &io_b, 1, &frame);
        let replies = io_b.take_captured();
        assert_eq!(
            replies.len(),
            1,
            "B should emit exactly one echo reply, got {}",
            replies.len()
        );
        let rep = parse_eth(&replies[0].1).unwrap();
        assert_eq!(rep.dst, host_mac);
        let rep_ip = parse_ipv4(rep.payload).unwrap();
        assert_eq!(rep_ip.src, ip("10.0.0.2"));
        assert_eq!(rep_ip.dst, ip("10.1.0.1"));
        assert_eq!(rep_ip.payload[0], 0, "ICMP echo reply");
    }

    /// One IOS-XE tunnel endpoint configured through
    /// `tunnel_if_hook` (no `Mode::Tunnel` yet): `src` is the tunnel
    /// source, `tun_ip` the tunnel address.
    fn dmvpn_endpoint(src: &str, tun_ip: &str) -> (Router, Arc<Io>) {
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        rt.interfaces[0].admin_up = true;
        set_port1(&mut rt, src, 30);
        let mut sess = tunnel_sess(0);
        tunnel_ok(&mut rt, &io, &mut sess, &["tunnel", "source", src]);
        tunnel_ok(
            &mut rt,
            &io,
            &mut sess,
            &["tunnel", "mode", "gre", "multipoint"],
        );
        tunnel_ok(&mut rt, &io, &mut sess, &["ip", "address", tun_ip]);
        (rt, io)
    }

    #[test]
    fn nhrp_spoke_hub_registration() {
        // Hub H (10.0.0.2, tunnel 172.16.0.2) and spoke S (10.0.0.1,
        // tunnel 172.16.0.1), port 1 back-to-back, ARP pre-learned.
        let (mut hub, io_h) = dmvpn_endpoint("10.0.0.2", "172.16.0.2/30");
        let (mut spoke, io_s) = dmvpn_endpoint("10.0.0.1", "172.16.0.1/30");
        let now = Instant::now();
        hub.arp
            .learn(ip("10.0.0.1"), spoke.interfaces[0].mac, 1, now);
        spoke
            .arp
            .learn(ip("10.0.0.2"), hub.interfaces[0].mac, 1, now);
        // Spoke: static NBMA mapping for the hub, then the NHS —
        // configuring the NHS sends a real Registration Request.
        let mut sess = tunnel_sess(0);
        tunnel_ok(
            &mut spoke,
            &io_s,
            &mut sess,
            &["ip", "nhrp", "map", "multicast", "dynamic"],
        );
        tunnel_ok(
            &mut spoke,
            &io_s,
            &mut sess,
            &["ip", "nhrp", "network-id", "1"],
        );
        tunnel_ok(
            &mut spoke,
            &io_s,
            &mut sess,
            &["ip", "nhrp", "map", "172.16.0.2", "10.0.0.2"],
        );
        tunnel_ok(
            &mut spoke,
            &io_s,
            &mut sess,
            &["ip", "nhrp", "nhs", "172.16.0.2"],
        );
        let sent = io_s.take_captured();
        assert_eq!(
            sent.len(),
            1,
            "spoke should send exactly one registration, got {}",
            sent.len()
        );
        let req_eth = parse_eth(&sent[0].1).unwrap();
        let req_ip = parse_ipv4(req_eth.payload).unwrap();
        assert_eq!(
            (req_ip.src, req_ip.dst, req_ip.proto),
            (ip("10.0.0.1"), ip("10.0.0.2"), PROTO_GRE)
        );
        let (gre, hlen) = GreHeader::decode(req_ip.payload).expect("GRE header");
        assert_eq!(gre.protocol, GRE_PROTO_NHRP);
        let req = NhrpPacket::decode(&req_ip.payload[hlen..]).expect("NHRP packet");
        assert_eq!(
            req.packet_type,
            crate::tunnel::NHRP_TYPE_REGISTRATION_REQUEST
        );
        assert_eq!(req.src_proto_addr, ip("172.16.0.1"));
        assert_eq!(req.src_nbma_addr, ip("10.0.0.1"));
        assert_eq!(req.dst_proto_addr, ip("172.16.0.2"));

        // Deliver it to the hub: the spoke is registered, and a real
        // Registration Reply is sent back.
        handle_frame(&mut hub, &io_h, 1, &sent[0].1);
        let entry = hub
            .tunnel
            .nhrp_cache
            .get(&ip("172.16.0.1"))
            .expect("hub registered the spoke");
        assert_eq!(entry.nbma_addr, ip("10.0.0.1"));
        assert!(entry.registered);
        let replies = io_h.take_captured();
        assert_eq!(
            replies.len(),
            1,
            "hub should send exactly one reply, got {}",
            replies.len()
        );
        let rep_eth = parse_eth(&replies[0].1).unwrap();
        let rep_ip = parse_ipv4(rep_eth.payload).unwrap();
        assert_eq!((rep_ip.src, rep_ip.dst), (ip("10.0.0.2"), ip("10.0.0.1")));
        let (gre2, hlen2) = GreHeader::decode(rep_ip.payload).expect("GRE header");
        assert_eq!(gre2.protocol, GRE_PROTO_NHRP);
        let rep = NhrpPacket::decode(&rep_ip.payload[hlen2..]).expect("NHRP packet");
        assert_eq!(rep.packet_type, crate::tunnel::NHRP_TYPE_REGISTRATION_REPLY);
        assert_eq!(rep.dst_proto_addr, ip("172.16.0.1"));

        // The reply reaches the spoke and is consumed (a Registration
        // Reply carries no state for the spoke in this engine).
        handle_frame(&mut spoke, &io_s, 1, &replies[0].1);
        assert!(io_s.take_captured().is_empty());
        assert_eq!(
            spoke
                .tunnel
                .nhrp_cache
                .get(&ip("172.16.0.2"))
                .map(|e| e.nbma_addr),
            Some(ip("10.0.0.2"))
        );
        // `show ip nhrp` on the hub renders the real registration.
        let out = execute(&mut hub, &io_h, "show ip nhrp");
        assert!(out.iter().any(|l| l.contains("172.16.0.1")), "{out:?}");
    }

    #[test]
    fn vpnv4_nlri_exchange_and_rib_install() {
        let (mut a, io_a) = config_rt(Flavour::Eos);
        let (mut b, io_b) = config_rt(Flavour::Eos);
        // MP-BGP: A (AS 65000) <-> B (AS 65001), vpnv4 activated both
        // ways; both have VRF CUST with RD 65000:1.
        for (rt, io, asn, peer, ras) in [
            (&mut a, &io_a, 65000u32, "10.0.0.2", 65001u32),
            (&mut b, &io_b, 65001u32, "10.0.0.1", 65000u32),
        ] {
            run_ok(rt, io, &format!("router bgp {asn}"));
            run_ok(rt, io, &format!("neighbor {peer} remote-as {ras}"));
            run_ok(rt, io, "address-family vpnv4 unicast");
            run_ok(rt, io, &format!("neighbor {peer} activate"));
            run_ok(rt, io, "exit-address-family");
            run_ok(rt, io, "vrf CUST");
            run_ok(rt, io, "rd 65000:1");
            run_ok(rt, io, "route-target import 65000:1");
            run_ok(rt, io, "route-target export 65000:1");
            run_ok(rt, io, "exit");
        }
        // A vpnv4 NLRI arrives at B from A over the (module-level)
        // BGP session state: RD 65000:1, 10.1.0.0/24, label 100.
        // The BGP UPDATE wire codec itself lives in bgp.rs (Phase 1)
        // and is not re-implemented here; `receive_path` is the
        // session-state entry point the coordinator drives.
        let rd = RouteDistinguisher::as2(65000, 1);
        let vpn = VpnNlri {
            rd,
            prefix: ip("10.1.0.0") as u128,
            len: 24,
            labels: vec![100],
            is_v6: false,
        };
        let path = MpPath {
            nlri: vpn.encode(),
            af: AddressFamily::vpnv4(),
            rd: Some(rd),
            next_hop: ip("10.0.0.1") as u128,
            next_hop_v6: false,
            local_pref: 100,
            as_path_len: 1,
            as_path: vec![65000],
            pmsi: None,
            med: 0,
            origin: 0,
            external: true,
            peer_id: ip("10.0.0.1"),
            peer_ip: ip("10.0.0.1"),
            communities: Vec::new(),
            ext_communities: vec![ExtendedCommunity::route_target(65000, 1)],
            large_communities: Vec::new(),
            path_id: None,
            labels: vec![100],
            stale: false,
        };
        b.mpbgp
            .receive_path(ip("10.0.0.1"), path)
            .expect("receive_path");
        assert!(b
            .mpbgp
            .best
            .contains_key(&(AddressFamily::vpnv4(), vpn.encode())));
        // The tick drains the update into the right VRF's RIB.
        crate::phase2_wire::tick_hook(&mut b, &io_b, Instant::now());
        let route = b
            .rib
            .lookup(ip("10.1.0.5"), "CUST")
            .expect("vpnv4 route in CUST");
        assert_eq!(route.next_hop, Some(ip("10.0.0.1")));
        assert_eq!(route.admin_distance, 200);
        assert_eq!(route.protocol, "B");
        // And `show bgp vpnv4 unicast` renders the real best path.
        // (B is in GlobalConfig after `exit`; `do` runs the show.)
        let out = execute(&mut b, &io_b, "do show bgp vpnv4 unicast");
        assert!(out.iter().any(|l| l.contains("10.1.0.0/24")), "{out:?}");

        // EVPN origination: a local MAC in an EVPN-enabled VNI is
        // in the desired originated set (advertised by BGP tick;
        // never inserted as a fake local best path).
        b.features.enable_with_deps("evpn").unwrap();
        b.bgp.router_id = Some(ip("10.0.0.2"));
        run_ok(&mut b, &io_b, "vxlan source-interface 10.0.0.2");
        run_ok(&mut b, &io_b, "vxlan vni 10000 vlan 10 vrf CUST");
        run_ok(&mut b, &io_b, "vxlan vni 10000 flood evpn");
        let mac = [0x02, 0, 0, 0, 0, 0x10];
        b.vxlan.learn_local(10, mac, 1, Some(ip("10.2.0.1")), Instant::now());
        crate::phase2_wire::tick_hook(&mut b, &io_b, Instant::now());
        let desired = crate::evpn::desired_originated(&b);
        assert!(desired.iter().any(|r| r.nlri.route_type() == 2), "{desired:?}");
        assert!(desired.iter().any(|r| r.nlri.route_type() == 3), "{desired:?}");
        let out = execute(&mut b, &io_b, "do show bgp l2vpn evpn");
        assert!(out.iter().any(|l| l.contains("10000")), "{out:?}");
    }

    #[test]
    fn srv6_end_dt4_decap() {
        let (mut rt, io) = config_rt(Flavour::Eos);
        set_port1(&mut rt, "10.0.0.1", 30);
        rt.features.enable_with_deps("ipv4-routing").unwrap();
        rt.features.enable_with_deps("icmp").unwrap();
        run_ok(
            &mut rt,
            &io,
            "segment-routing srv6 locator 2001:db8:1::/48/32:16",
        );
        run_ok(
            &mut rt,
            &io,
            "segment-routing srv6 sid 2001:db8:1:1::1 behavior End.DT4 vrf default",
        );
        let sid = parse_ipv6_text("2001:db8:1:1::1").unwrap();
        // An SRH packet to the local SID, carrying an inner IPv4
        // ICMP echo request to this router.
        let inner = build_ipv4(
            ip("10.9.0.1"),
            ip("10.0.0.1"),
            PROTO_ICMP,
            64,
            &echo_request(3, 1, b"srv6"),
            1,
        );
        let srh = Srh::new(4, &[sid]);
        let mut payload = srh.encode();
        payload.extend_from_slice(&inner);
        let src6 = parse_ipv6_text("2001:db8:2::1").unwrap();
        let v6 = crate::packet::build_ipv6(src6, sid, IPV6_NH_ROUTING, 64, &payload);
        let frame = build_eth(
            rt.interfaces[0].mac,
            [0x02, 0, 0, 0, 0, 0xbb],
            ETHERTYPE_IPV6,
            &v6,
        );
        handle_frame(&mut rt, &io, 1, &frame);
        // The SRH is stripped and the inner echo is answered.
        let replies = io.take_captured();
        assert_eq!(
            replies.len(),
            1,
            "expected exactly one echo reply, got {}",
            replies.len()
        );
        let rep = parse_eth(&replies[0].1).unwrap();
        let rep_ip = parse_ipv4(rep.payload).unwrap();
        assert_eq!(rep_ip.src, ip("10.0.0.1"));
        assert_eq!(rep_ip.dst, ip("10.9.0.1"));
        assert_eq!(rep_ip.payload[0], 0, "ICMP echo reply");
    }

    #[test]
    fn tunnel_save_lines_round_trip() {
        // Tunnel save lines reload cleanly now that Mode::Tunnel
        // exists (the `interface Tunnel<n>` block and its
        // sub-lines all replay through the real CLI).
        let (mut rt, io) = priv_rt(Flavour::Iosxe);
        let mut sess = tunnel_sess(0);
        tunnel_ok(&mut rt, &io, &mut sess, &["tunnel", "source", "10.0.0.1"]);
        tunnel_ok(
            &mut rt,
            &io,
            &mut sess,
            &["tunnel", "destination", "10.0.0.2"],
        );
        tunnel_ok(&mut rt, &io, &mut sess, &["ip", "address", "172.16.0.1/30"]);
        let text = crate::config::save_lines(&rt).join("\n");
        assert!(text.contains("interface Tunnel0"), "{text}");
        assert!(text.contains("tunnel source 10.0.0.1"), "{text}");
        let rt2 = reload(&rt);
        let t = rt2.tunnel.tunnels.get(&0).expect("Tunnel0 reloaded");
        assert_eq!(t.source, ip("10.0.0.1"));
        assert_eq!(t.destination, Some(ip("10.0.0.2")));
        assert_eq!(t.tunnel_ip, Some((ip("172.16.0.1"), 30)));
    }
}
