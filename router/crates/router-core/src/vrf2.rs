//! VRF route distinguishers / route targets and VRF-aware protocols.
//!
//! References:
//! - Cisco IOS XE: `vrf definition <name>` (global config) with
//!   `rd <ASN:nn|IP:nn>`, `route-target {import|export|both}
//!   <ASN:nn|IP:nn>` and `address-family ipv4` under the VRF
//!   definition; `import vrf <name>` / `export vrf <name>` for
//!   leaking between VRFs; per-VRF protocol instances run under
//!   `address-family ipv4 vrf <name>` (BGP) or `router ospf <id>
//!   vrf <name>` (OSPF).
//! - Arista EOS: `vrf instance <NAME>`; the RD and route targets
//!   live under the BGP VRF address family — `router bgp <as>`,
//!   `vrf <NAME>`, `rd <ASN:nn|IP:nn>`,
//!   `route-target {import|export} <ASN:nn|IP:nn>`.
//!   (EOS also has `vrf <NAME>` under `router bgp` for the
//!   per-VRF BGP instance; OSPF runs per-VRF under
//!   `router ospf <id> vrf <NAME>`.)
//!
//! RD/RT format (RFC 4364 §4.2): `ASN:nn` (2-byte ASN with a
//! 32-bit `nn`, or 4-byte ASN with a 16-bit `nn`) or `IP:nn`
//! (IPv4 address with a 16-bit `nn`). The same value space is
//! used for route targets; an export RT of the source VRF that
//! matches an import RT of the destination VRF is what makes a
//! route leak between VRFs.
//!
//! Route leaking here is the *policy* half: given a route in a
//! source VRF, [`Vrf2State::export_routes`] produces the copies
//! for every VRF whose import RTs intersect the source VRF's
//! export RTs. The actual RIB install (and any route-map
//! filtering) is the coordinator's — `redist.rs` owns the
//! route-map half of leaking. A VRF with no export RTs exports
//! nothing; a VRF with no import RTs imports nothing; a route
//! never leaks to its own VRF. No RTs configured means no leak,
//! never a silent leak-everything.
//!
//! REAL only: RD/RT values, VRF definitions and protocol
//! registrations are real configured state; leaking is computed
//! from the configured RT sets.

use std::collections::HashMap;

use crate::features::BOTH;
use crate::flavour::Flavour;
use crate::phase2_common::RouteUpdate;
use crate::{format_ip, parse_ip};

/// Flavours this module serves: both (the engine is flavour-neutral;
/// the CLI spelling differs — see [`Vrf2State::save_lines_flavour`]).
pub fn flavours() -> &'static [Flavour] {
    BOTH
}

/// Which form an RD/RT value takes (RFC 4364 §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RdKind {
    /// `ASN:nn` — `high` is the ASN, `low` is `nn`.
    Asn,
    /// `IP:nn` — `high` is the IPv4 address, `low` is `nn`.
    Ip,
}

/// A route distinguisher (and, by the same format, a route target).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RouteDistinguisher {
    /// ASN form or IP form.
    pub kind: RdKind,
    /// ASN (for [`RdKind::Asn`]) or IPv4 address (for [`RdKind::Ip`]).
    pub high: u32,
    /// The `nn` part.
    pub low: u32,
}

impl RouteDistinguisher {
    /// Build an `ASN:nn` value. For a 2-byte ASN `low` may be up
    /// to 2^32-1; for a 4-byte ASN `low` must fit in 16 bits — the
    /// constructor enforces that when `high` exceeds 65535.
    pub fn asn(asn: u32, nn: u32) -> Result<Self, String> {
        if asn > 0xffff && nn > 0xffff {
            return Err(
                "4-byte ASN route distinguisher requires nn to fit in 16 bits".to_string(),
            );
        }
        Ok(RouteDistinguisher {
            kind: RdKind::Asn,
            high: asn,
            low: nn,
        })
    }

    /// Build an `IP:nn` value (`nn` must fit in 16 bits).
    pub fn ip(addr: u32, nn: u32) -> Result<Self, String> {
        if nn > 0xffff {
            return Err("IP route distinguisher requires nn to fit in 16 bits".to_string());
        }
        Ok(RouteDistinguisher {
            kind: RdKind::Ip,
            high: addr,
            low: nn,
        })
    }

    /// Parse `ASN:nn` or `IP:nn` (`192.0.2.1:100`). Returns `None`
    /// on malformed input or out-of-range `nn`.
    pub fn parse(s: &str) -> Option<Self> {
        let (head, tail) = s.rsplit_once(':')?;
        let nn: u32 = tail.parse().ok()?;
        if head.contains('.') {
            let addr = parse_ip(head)?;
            Self::ip(addr, nn).ok()
        } else {
            let asn: u32 = head.parse().ok()?;
            Self::asn(asn, nn).ok()
        }
    }

    /// Render as the CLI spells it (`65001:100`, `192.0.2.1:100`).
    pub fn render(&self) -> String {
        match self.kind {
            RdKind::Asn => format!("{}:{}", self.high, self.low),
            RdKind::Ip => format!("{}:{}", format_ip(self.high), self.low),
        }
    }
}

/// A route target: same value space as a route distinguisher
/// (RFC 4364 §4.2), used for import/export policy.
pub type RouteTarget = RouteDistinguisher;

/// One VRF definition: its RD, its route targets, and which
/// protocols run inside it.
#[derive(Clone, Debug)]
pub struct VrfDef {
    /// VRF name (`"default"` is the global table).
    pub name: String,
    /// Route distinguisher (`None` = not configured; the VRF
    /// cannot take part in MP-BGP VPNv4 until one is set).
    pub rd: Option<RouteDistinguisher>,
    /// Route targets this VRF imports.
    pub import_rts: Vec<RouteTarget>,
    /// Route targets this VRF exports.
    pub export_rts: Vec<RouteTarget>,
    /// Protocol instances running in this VRF (`"ospf"`, `"bgp"`,
    /// `"rip"`, `"isis"`, `"eigrp"`, `"static"`, …).
    pub protocols: Vec<String>,
    /// Optional description.
    pub description: Option<String>,
}

impl VrfDef {
    /// Create a VRF definition with no RD, no RTs and no protocols.
    pub fn new(name: &str) -> Self {
        VrfDef {
            name: name.to_string(),
            rd: None,
            import_rts: Vec::new(),
            export_rts: Vec::new(),
            protocols: Vec::new(),
            description: None,
        }
    }

    /// True when this VRF imports route target `rt`.
    pub fn imports(&self, rt: &RouteTarget) -> bool {
        self.import_rts.contains(rt)
    }

    /// True when this VRF exports route target `rt`.
    pub fn exports(&self, rt: &RouteTarget) -> bool {
        self.export_rts.contains(rt)
    }

    /// True when this VRF imports at least one of the source's
    /// export RTs (the leak condition, RFC 4364 §4.3.2).
    pub fn imports_any_of(&self, source: &VrfDef) -> bool {
        source.export_rts.iter().any(|rt| self.imports(rt))
    }
}

/// VRF RD/RT state and the VRF-aware protocol registry.
#[derive(Debug)]
pub struct Vrf2State {
    /// VRF definitions, keyed by name. The `"default"` VRF is
    /// always present (the global table).
    pub vrfs: HashMap<String, VrfDef>,
    /// Local BGP AS, used only to render the EOS `router bgp`
    /// block in [`Vrf2State::save_lines_flavour`] (EOS puts the
    /// RD/RTs under the BGP VRF address family). `None` = unknown.
    pub bgp_as: Option<u32>,
}

impl Default for Vrf2State {
    fn default() -> Self {
        let mut vrfs = HashMap::new();
        vrfs.insert("default".to_string(), VrfDef::new("default"));
        Vrf2State {
            vrfs,
            bgp_as: None,
        }
    }
}

impl Vrf2State {
    /// Create VRF state with only the `default` VRF.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the local BGP AS (for EOS config rendering only).
    pub fn set_bgp_as(&mut self, asn: u32) {
        self.bgp_as = Some(asn);
    }

    /// Add a VRF (no-op when it already exists). Returns true when
    /// a new VRF was created.
    pub fn add_vrf(&mut self, name: &str) -> bool {
        if self.vrfs.contains_key(name) {
            return false;
        }
        self.vrfs.insert(name.to_string(), VrfDef::new(name));
        true
    }

    /// Remove a VRF. The `default` VRF cannot be removed.
    /// Returns true if one was removed.
    pub fn remove_vrf(&mut self, name: &str) -> bool {
        if name == "default" {
            return false;
        }
        self.vrfs.remove(name).is_some()
    }

    /// Look up a VRF definition.
    pub fn get(&self, name: &str) -> Option<&VrfDef> {
        self.vrfs.get(name)
    }

    /// Look up a VRF definition (mutable).
    pub fn get_mut(&mut self, name: &str) -> Option<&mut VrfDef> {
        self.vrfs.get_mut(name)
    }

    /// Set a VRF's route distinguisher. Returns an error when the
    /// VRF does not exist.
    pub fn set_rd(&mut self, vrf: &str, rd: RouteDistinguisher) -> Result<(), String> {
        let Some(def) = self.vrfs.get_mut(vrf) else {
            return Err(format!("no such vrf {vrf}"));
        };
        def.rd = Some(rd);
        Ok(())
    }

    /// Clear a VRF's route distinguisher. Returns an error when
    /// the VRF does not exist.
    pub fn clear_rd(&mut self, vrf: &str) -> Result<(), String> {
        let Some(def) = self.vrfs.get_mut(vrf) else {
            return Err(format!("no such vrf {vrf}"));
        };
        def.rd = None;
        Ok(())
    }

    /// Add a route target to a VRF's import list (no duplicate).
    /// Returns an error when the VRF does not exist.
    pub fn add_import_rt(&mut self, vrf: &str, rt: RouteTarget) -> Result<(), String> {
        let Some(def) = self.vrfs.get_mut(vrf) else {
            return Err(format!("no such vrf {vrf}"));
        };
        if !def.import_rts.contains(&rt) {
            def.import_rts.push(rt);
        }
        Ok(())
    }

    /// Add a route target to a VRF's export list (no duplicate).
    /// Returns an error when the VRF does not exist.
    pub fn add_export_rt(&mut self, vrf: &str, rt: RouteTarget) -> Result<(), String> {
        let Some(def) = self.vrfs.get_mut(vrf) else {
            return Err(format!("no such vrf {vrf}"));
        };
        if !def.export_rts.contains(&rt) {
            def.export_rts.push(rt);
        }
        Ok(())
    }

    /// Add a route target to both the import and export lists
    /// (`route-target both`).
    pub fn add_rt_both(&mut self, vrf: &str, rt: RouteTarget) -> Result<(), String> {
        self.add_import_rt(vrf, rt)?;
        self.add_export_rt(vrf, rt)
    }

    /// Remove a route target from a VRF's import list. Returns
    /// true when one was removed.
    pub fn remove_import_rt(&mut self, vrf: &str, rt: &RouteTarget) -> bool {
        let Some(def) = self.vrfs.get_mut(vrf) else {
            return false;
        };
        let before = def.import_rts.len();
        def.import_rts.retain(|r| r != rt);
        before != def.import_rts.len()
    }

    /// Remove a route target from a VRF's export list. Returns
    /// true when one was removed.
    pub fn remove_export_rt(&mut self, vrf: &str, rt: &RouteTarget) -> bool {
        let Some(def) = self.vrfs.get_mut(vrf) else {
            return false;
        };
        let before = def.export_rts.len();
        def.export_rts.retain(|r| r != rt);
        before != def.export_rts.len()
    }

    /// Register a protocol instance as running in `vrf`
    /// (`"ospf"`, `"bgp"`, `"rip"`, `"isis"`, `"eigrp"`).
    /// Returns an error when the VRF does not exist.
    pub fn register_protocol(&mut self, vrf: &str, proto: &str) -> Result<(), String> {
        let Some(def) = self.vrfs.get_mut(vrf) else {
            return Err(format!("no such vrf {vrf}"));
        };
        if !def.protocols.iter().any(|p| p == proto) {
            def.protocols.push(proto.to_string());
        }
        Ok(())
    }

    /// Remove a protocol instance from `vrf`. Returns true when
    /// one was registered.
    pub fn unregister_protocol(&mut self, vrf: &str, proto: &str) -> bool {
        let Some(def) = self.vrfs.get_mut(vrf) else {
            return false;
        };
        let before = def.protocols.len();
        def.protocols.retain(|p| p != proto);
        before != def.protocols.len()
    }

    /// The protocols running in `vrf` (empty slice when the VRF
    /// does not exist).
    pub fn protocols_in(&self, vrf: &str) -> &[String] {
        self.vrfs
            .get(vrf)
            .map(|d| d.protocols.as_slice())
            .unwrap_or(&[])
    }

    /// True when routes may leak from `from_vrf` to `to_vrf`:
    /// both VRFs exist, they are different VRFs, and the
    /// destination imports at least one of the source's export
    /// route targets.
    pub fn import_matches(&self, from_vrf: &str, to_vrf: &str) -> bool {
        if from_vrf == to_vrf {
            return false;
        }
        let (Some(from), Some(to)) = (self.vrfs.get(from_vrf), self.vrfs.get(to_vrf)) else {
            return false;
        };
        to.imports_any_of(from)
    }

    /// Leak one route from `from_vrf` to `to_vrf`: returns a copy
    /// of the route with `vrf` set to `to_vrf` when
    /// [`Vrf2State::import_matches`] holds, else `None`. No
    /// route-map is applied here — `redist.rs` owns the route-map
    /// half of leaking.
    pub fn leak(&self, route: &RouteUpdate, from_vrf: &str, to_vrf: &str) -> Option<RouteUpdate> {
        if !self.import_matches(from_vrf, to_vrf) {
            return None;
        }
        let mut out = route.clone();
        out.vrf = to_vrf.to_string();
        Some(out)
    }

    /// Export one route from its VRF to every VRF that imports
    /// one of the source VRF's export route targets. The source
    /// VRF is taken from `route.vrf`. Returns the leaked copies
    /// (empty when the source VRF has no export RTs, or nothing
    /// imports them). A VRF with no RD configured still exports
    /// by RT matching — the RD is a VPNv4 identifier, not a leak
    /// gate — but `show_lines` flags VRFs that export without an
    /// RD, since MP-BGP cannot carry those routes.
    pub fn export_routes(&self, route: &RouteUpdate) -> Vec<RouteUpdate> {
        let Some(from) = self.vrfs.get(&route.vrf) else {
            return Vec::new();
        };
        if from.export_rts.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut names: Vec<&String> = self.vrfs.keys().collect();
        names.sort_unstable();
        for name in names {
            if name == &route.vrf {
                continue;
            }
            if let Some(leaked) = self.leak(route, &route.vrf, name) {
                out.push(leaked);
            }
        }
        out
    }

    /// `show vrf detail` lines, computed from real state.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut names: Vec<&String> = self.vrfs.keys().collect();
        names.sort_unstable();
        for name in names {
            let def = &self.vrfs[name];
            let rd = def
                .rd
                .map(|r| r.render())
                .unwrap_or_else(|| "not configured".to_string());
            lines.push(format!("VRF {}: RD {}", def.name, rd));
            let import = def
                .import_rts
                .iter()
                .map(RouteTarget::render)
                .collect::<Vec<_>>()
                .join(", ");
            let export = def
                .export_rts
                .iter()
                .map(RouteTarget::render)
                .collect::<Vec<_>>()
                .join(", ");
            lines.push(format!("  Route-target import: {}", if import.is_empty() { "(none)" } else { &import }));
            lines.push(format!("  Route-target export: {}", if export.is_empty() { "(none)" } else { &export }));
            if !def.export_rts.is_empty() && def.rd.is_none() {
                lines.push("  Warning: exports route-targets but has no RD (MP-BGP cannot carry these routes)".to_string());
            }
            let protos = def.protocols.join(", ");
            lines.push(format!(
                "  Protocols: {}",
                if protos.is_empty() { "(none)" } else { &protos }
            ));
            if let Some(d) = &def.description {
                lines.push(format!("  Description: {d}"));
            }
        }
        lines
    }

    /// `save_lines` for `show running-config` (VRF section only),
    /// in the Cisco form (`vrf definition` + `rd` +
    /// `route-target`). For the EOS form use
    /// [`Vrf2State::save_lines_flavour`].
    pub fn save_lines(&self) -> Vec<String> {
        self.save_lines_flavour(Flavour::Iosxe)
    }

    /// `save_lines` in the given flavour's form.
    ///
    /// - Cisco: `vrf definition <name>` + `rd …` +
    ///   `route-target import/export/both …` (+ `address-family
    ///   ipv4` block omitted — the coordinator owns the
    ///   address-family framing).
    /// - EOS: `vrf instance <NAME>` for the instance itself, and
    ///   the RD/RTs under `router bgp <as>` / `vrf <NAME>` — the
    ///   BGP block is rendered only when the AS is known (see
    ///   [`Vrf2State::set_bgp_as`]); without it, a comment records
    ///   that the RD/RTs belong under `router bgp`, rather than
    ///   emitting a block with an invented AS.
    pub fn save_lines_flavour(&self, flavour: Flavour) -> Vec<String> {
        let mut lines = Vec::new();
        let mut names: Vec<&String> = self.vrfs.keys().collect();
        names.sort_unstable();
        for name in names {
            if name.as_str() == "default" {
                continue; // the global table has no definition block
            }
            let def = &self.vrfs[name];
            match flavour {
                Flavour::Iosxe => {
                    lines.push(format!("vrf definition {}", def.name));
                    if let Some(d) = &def.description {
                        lines.push(format!(" description {d}"));
                    }
                    if let Some(rd) = def.rd {
                        lines.push(format!(" rd {}", rd.render()));
                    }
                    for rt in &def.import_rts {
                        if def.export_rts.contains(rt) {
                            lines.push(format!(" route-target both {}", rt.render()));
                        } else {
                            lines.push(format!(" route-target import {}", rt.render()));
                        }
                    }
                    for rt in &def.export_rts {
                        if !def.import_rts.contains(rt) {
                            lines.push(format!(" route-target export {}", rt.render()));
                        }
                    }
                    lines.push(" !".to_string());
                }
                Flavour::Eos => {
                    lines.push(format!("vrf instance {}", def.name));
                    if let Some(d) = &def.description {
                        lines.push(format!(" description {d}"));
                    }
                    match self.bgp_as {
                        Some(asn) => {
                            lines.push(format!("router bgp {asn}"));
                            lines.push(format!("   vrf {}", def.name));
                            if let Some(rd) = def.rd {
                                lines.push(format!("      rd {}", rd.render()));
                            }
                            for rt in &def.import_rts {
                                lines.push(format!("      route-target import {}", rt.render()));
                            }
                            for rt in &def.export_rts {
                                lines.push(format!("      route-target export {}", rt.render()));
                            }
                        }
                        None => {
                            lines.push(
                                "! (RD/route-targets live under router bgp vrf <name>; no local AS configured)"
                                    .to_string(),
                            );
                        }
                    }
                }
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phase2_common::RouteUpdate;
    use crate::parse_ip;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn route(vrf: &str, prefix: &str) -> RouteUpdate {
        RouteUpdate {
            prefix: ip(prefix),
            len: 24,
            vrf: vrf.to_string(),
            next_hop: Some(ip("10.0.0.1")),
            out_if: Some(1),
            admin_distance: 200,
            metric: 0,
            protocol: "B",
            tag: None,
        }
    }

    #[test]
    fn rd_parse_and_render() {
        assert_eq!(
            RouteDistinguisher::parse("65001:100"),
            Some(RouteDistinguisher {
                kind: RdKind::Asn,
                high: 65001,
                low: 100
            })
        );
        assert_eq!(
            RouteDistinguisher::parse("192.0.2.1:100"),
            Some(RouteDistinguisher {
                kind: RdKind::Ip,
                high: ip("192.0.2.1"),
                low: 100
            })
        );
        assert_eq!(
            RouteDistinguisher::parse("65001:100").unwrap().render(),
            "65001:100"
        );
        assert_eq!(
            RouteDistinguisher::parse("192.0.2.1:100").unwrap().render(),
            "192.0.2.1:100"
        );
        assert_eq!(RouteDistinguisher::parse("65001"), None);
        assert_eq!(RouteDistinguisher::parse("65001:abc"), None);
        assert_eq!(RouteDistinguisher::parse("999.0.0.1:100"), None);
        // 4-byte ASN with a >16-bit nn is rejected.
        assert!(RouteDistinguisher::asn(131072, 70000).is_err());
        assert!(RouteDistinguisher::asn(131072, 100).is_ok());
        assert!(RouteDistinguisher::asn(65001, 4_000_000_000).is_ok());
        // IP form with a >16-bit nn is rejected.
        assert!(RouteDistinguisher::ip(ip("192.0.2.1"), 70000).is_err());
        assert!(RouteDistinguisher::ip(ip("192.0.2.1"), 100).is_ok());
    }

    #[test]
    fn vrf_rd_rt_import_export() {
        let mut st = Vrf2State::new();
        assert!(st.get("default").is_some());
        assert!(st.add_vrf("RED"));
        assert!(!st.add_vrf("RED"), "adding twice is a no-op");
        assert!(st.add_vrf("BLUE"));
        let rt = RouteDistinguisher::parse("65001:100").unwrap();
        st.set_rd("RED", rt).unwrap();
        st.add_export_rt("RED", rt).unwrap();
        st.add_import_rt("BLUE", rt).unwrap();
        assert_eq!(st.get("RED").unwrap().rd, Some(rt));
        assert!(st.get("RED").unwrap().exports(&rt));
        assert!(st.get("BLUE").unwrap().imports(&rt));
        // No duplicate RTs.
        st.add_export_rt("RED", rt).unwrap();
        assert_eq!(st.get("RED").unwrap().export_rts.len(), 1);
        // route-target both adds to both lists.
        let rt2 = RouteDistinguisher::parse("65001:200").unwrap();
        st.add_rt_both("RED", rt2).unwrap();
        assert!(st.get("RED").unwrap().imports(&rt2));
        assert!(st.get("RED").unwrap().exports(&rt2));
        // Unknown VRF: error, no silent creation.
        assert!(st.set_rd("GHOST", rt).is_err());
        assert!(st.add_import_rt("GHOST", rt).is_err());
        assert!(st.register_protocol("GHOST", "ospf").is_err());
        // The default VRF cannot be removed.
        assert!(!st.remove_vrf("default"));
        assert!(st.remove_vrf("BLUE"));
        assert!(!st.remove_vrf("BLUE"));
        assert!(st.get("BLUE").is_none());
    }

    #[test]
    fn vrf_route_leaking_via_rt_intersection() {
        let mut st = Vrf2State::new();
        st.add_vrf("RED");
        st.add_vrf("BLUE");
        st.add_vrf("GREEN");
        let rt_red = RouteDistinguisher::parse("65001:100").unwrap();
        let rt_blue = RouteDistinguisher::parse("65001:200").unwrap();
        st.add_export_rt("RED", rt_red).unwrap();
        st.add_import_rt("BLUE", rt_red).unwrap();
        // GREEN imports a different RT: no leak from RED.
        st.add_import_rt("GREEN", rt_blue).unwrap();
        assert!(st.import_matches("RED", "BLUE"));
        assert!(!st.import_matches("RED", "GREEN"));
        assert!(!st.import_matches("BLUE", "RED"), "leak is directional");
        assert!(!st.import_matches("RED", "RED"), "never leaks to itself");
        assert!(!st.import_matches("RED", "GHOST"));
        let r = route("RED", "10.1.0.0");
        let leaked = st.leak(&r, "RED", "BLUE").expect("RTs intersect");
        assert_eq!(leaked.vrf, "BLUE");
        assert_eq!(leaked.prefix, r.prefix);
        assert_eq!(leaked.next_hop, r.next_hop);
        assert!(st.leak(&r, "RED", "GREEN").is_none());
        // export_routes fans out to every importing VRF.
        let all = st.export_routes(&r);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].vrf, "BLUE");
        // A route in a VRF with no export RTs exports nothing.
        let r2 = route("BLUE", "10.2.0.0");
        assert!(st.export_routes(&r2).is_empty());
        // A route in an unknown VRF exports nothing.
        let r3 = route("GHOST", "10.3.0.0");
        assert!(st.export_routes(&r3).is_empty());
    }

    #[test]
    fn vrf_aware_protocol_registry() {
        let mut st = Vrf2State::new();
        st.add_vrf("RED");
        st.register_protocol("RED", "ospf").unwrap();
        st.register_protocol("RED", "bgp").unwrap();
        st.register_protocol("default", "bgp").unwrap();
        assert_eq!(st.protocols_in("RED"), ["ospf", "bgp"]);
        assert_eq!(st.protocols_in("default"), ["bgp"]);
        // No duplicate registrations.
        st.register_protocol("RED", "ospf").unwrap();
        assert_eq!(st.protocols_in("RED").len(), 2);
        assert!(st.unregister_protocol("RED", "ospf"));
        assert!(!st.unregister_protocol("RED", "ospf"));
        assert_eq!(st.protocols_in("RED"), ["bgp"]);
        assert!(st.protocols_in("GHOST").is_empty());
    }

    #[test]
    fn vrf_save_and_show_lines_both_flavours() {
        let mut st = Vrf2State::new();
        st.add_vrf("RED");
        let rt = RouteDistinguisher::parse("65001:100").unwrap();
        st.set_rd("RED", rt).unwrap();
        st.add_rt_both("RED", rt).unwrap();
        st.register_protocol("RED", "ospf").unwrap();
        // Cisco form.
        let cisco = st.save_lines_flavour(Flavour::Iosxe);
        assert!(cisco.iter().any(|l| l == "vrf definition RED"));
        assert!(cisco.iter().any(|l| l == " rd 65001:100"));
        assert!(cisco
            .iter()
            .any(|l| l == " route-target both 65001:100"));
        // Default save_lines is the Cisco form.
        assert_eq!(st.save_lines(), cisco);
        // EOS form without an AS: instance line + honest comment,
        // never a block with an invented AS.
        let eos = st.save_lines_flavour(Flavour::Eos);
        assert!(eos.iter().any(|l| l == "vrf instance RED"));
        assert!(eos.iter().any(|l| l.contains("no local AS configured")));
        assert!(!eos.iter().any(|l| l.starts_with("router bgp")));
        // EOS form with an AS: full BGP VRF block.
        st.set_bgp_as(65001);
        let eos2 = st.save_lines_flavour(Flavour::Eos);
        assert!(eos2.iter().any(|l| l == "router bgp 65001"));
        assert!(eos2.iter().any(|l| l == "   vrf RED"));
        assert!(eos2.iter().any(|l| l == "      rd 65001:100"));
        assert!(eos2
            .iter()
            .any(|l| l == "      route-target import 65001:100"));
        // Show lines render RD, RTs and protocols, and warn when a
        // VRF exports without an RD.
        let mut st2 = Vrf2State::new();
        st2.add_vrf("NO-RD");
        st2.add_export_rt("NO-RD", rt).unwrap();
        let shown = st2.show_lines();
        assert!(shown.iter().any(|l| l.contains("VRF NO-RD")));
        assert!(shown.iter().any(|l| l.contains("no RD")));
        assert!(shown
            .iter()
            .any(|l| l.contains("Warning: exports route-targets but has no RD")));
        let shown1 = st.show_lines();
        assert!(shown1
            .iter()
            .any(|l| l.contains("VRF RED: RD 65001:100")));
        assert!(shown1.iter().any(|l| l.contains("Protocols: ospf")));
    }
}
