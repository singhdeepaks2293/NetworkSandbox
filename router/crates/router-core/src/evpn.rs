//! EVPN control plane coordinator (RFC 7432, RFC 8365, RFC 4760).
//!
//! REAL: Type 2 MAC/IP and Type 3 inclusive-multicast origination
//! from the bridge MAC table / configured VNIs, auto RD
//! (router-id:VNI) and auto RT (local-AS:VNI, import by RT suffix so
//! leaves in different ASes pair up), explicit RD/RT, encapsulation
//! extended community (VXLAN tunnel type 8), PMSI tunnel attribute
//! (ingress replication, tunnel type 6, VNI in the label field),
//! RT import filtering, received-route installation into the bridge
//! MAC table and flood list, withdrawal/session-down cleanup via
//! recomputation from the MP-BGP Adj-RIB-In.
//!
//! Advertisement transport (MP_REACH/MP_UNREACH over the real BGP
//! TCP session) lives in `crate::bgp`; this module computes the
//! desired originated set and diffs are sent by the BGP tick.
//!
//! NOT IMPLEMENTED: Type 1/4 multihoming, MAC mobility sequence,
//! ARP suppression, Type 5 origination from the RIB (codec +
//! consumption exist; no L3 VNI routing), route reflection of EVPN
//! routes to other peers (originated routes only).

use std::collections::HashSet;
use std::time::Instant;

use crate::model::Router;
use crate::mpbgp::{AddressFamily, EvpnNlri, ExtendedCommunity, PmsiTunnel, RouteDistinguisher};
use crate::vxlan::{FloodMode, MacDomain, MacEntry, MacLocation, Vni};

/// One originated EVPN route ready for MP-BGP advertisement.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EvpnRoute {
    /// NLRI (Type 2 or Type 3).
    pub nlri: EvpnNlri,
    /// Extended communities: export RT(s) + encapsulation (VXLAN).
    pub ext_communities: Vec<ExtendedCommunity>,
    /// PMSI tunnel attribute (Type 3 only).
    pub pmsi: Option<PmsiTunnel>,
    /// MP_REACH next hop: our VTEP address.
    pub next_hop: u32,
}

impl EvpnRoute {
    /// Wire NLRI bytes (Adj-RIB-Out key).
    pub fn key(&self) -> Vec<u8> {
        self.nlri.encode()
    }
}

/// RD for a VNI: explicit, else auto router-id:VNI (RFC 8365
/// §5.1.2), else the legacy global RD.
pub fn rd_for(rt: &Router, vni: &Vni) -> Option<RouteDistinguisher> {
    if let Some(rd) = vni.rd {
        return Some(rd);
    }
    if vni.rd_auto || vni.evpn_enabled {
        if let Some(rid) = crate::bgp::bgp_router_id(rt) {
            if vni.id <= 0xffff {
                return Some(RouteDistinguisher::ipv4(rid, vni.id as u16));
            }
        }
    }
    rt.vxlan.rd
}

/// Export RTs for a VNI: explicit, else auto local-AS:VNI.
pub fn export_rts(rt: &Router, vni: &Vni) -> Vec<ExtendedCommunity> {
    if !vni.rt_export.is_empty() {
        return vni.rt_export.clone();
    }
    match ExtendedCommunity::auto_route_target(rt.bgp.local_as, vni.id) {
        Some(rt_ec) => vec![rt_ec],
        None => Vec::new(),
    }
}

/// Does a received route's RT set import into this VNI? Explicit
/// import list wins; auto import accepts any RT whose assigned
/// number equals the VNI (leaves run different ASes in the lab, so
/// 65011:10010 must import into the AS 65012 leaf and vice versa).
pub fn rt_imports(vni: &Vni, ext_communities: &[ExtendedCommunity]) -> bool {
    let rts: Vec<&ExtendedCommunity> =
        ext_communities.iter().filter(|c| c.is_route_target()).collect();
    if rts.is_empty() {
        return false;
    }
    if !vni.rt_import.is_empty() {
        return rts.iter().any(|c| vni.rt_import.contains(c));
    }
    rts.iter().any(|c| c.rt_suffix() == Some(vni.id))
}

/// The full set of EVPN routes this router should currently
/// originate: one Type 3 per EVPN-flood VNI, one Type 2 per local
/// MAC in an EVPN-enabled VNI (including MACs learned before EVPN
/// was enabled — the stage-3 transition).
pub fn desired_originated(rt: &Router) -> Vec<EvpnRoute> {
    let mut out = Vec::new();
    if !rt.features.is_enabled("evpn") {
        return out;
    }
    let Some(source) = rt.vxlan.source_ip else {
        return out;
    };
    let mut vnis: Vec<&Vni> = rt.vxlan.vnis.values().collect();
    vnis.sort_by_key(|v| v.id);
    for vni in vnis {
        if !vni.evpn_enabled && vni.flood_mode != FloodMode::Evpn {
            continue;
        }
        let Some(rd) = rd_for(rt, vni) else {
            continue;
        };
        let mut ext = export_rts(rt, vni);
        if ext.is_empty() {
            continue;
        }
        ext.push(ExtendedCommunity::encapsulation_vxlan());
        if vni.flood_mode == FloodMode::Evpn {
            out.push(EvpnRoute {
                nlri: EvpnNlri::InclusiveMulticast {
                    rd,
                    etag: 0,
                    ip_len: 32,
                    ip: source as u128,
                },
                ext_communities: ext.clone(),
                pmsi: Some(PmsiTunnel::ingress_replication(vni.id, source)),
                next_hop: source,
            });
        }
        // Type 2 for every local MAC in this VNI.
        let mut macs: Vec<([u8; 6], Option<u32>)> = rt
            .vxlan
            .mac_table
            .iter()
            .filter(|((d, _), e)| {
                *d == MacDomain::Vni(vni.id) && matches!(e.location, MacLocation::Local(_))
            })
            .map(|((_, mac), e)| (*mac, e.ip))
            .collect();
        macs.sort();
        for (mac, ip) in macs {
            out.push(EvpnRoute {
                nlri: EvpnNlri::MacIp {
                    rd,
                    esi: [0; 10],
                    etag: 0,
                    mac_len: 48,
                    mac,
                    ip_len: if ip.is_some() { 32 } else { 0 },
                    ip: ip.map(|v| v as u128),
                    label1: vni.id,
                    label2: None,
                },
                ext_communities: ext.clone(),
                pmsi: None,
                next_hop: source,
            });
        }
    }
    out
}

/// Recompute EVPN-installed bridge state (remote MACs + Type 3
/// flood list) from every peer's Adj-RIB-In. Called after any MP
/// UPDATE, withdrawal, or session teardown, so stale state cannot
/// survive the route that created it.
pub fn recompute_received(rt: &mut Router) {
    // Desired dynamic state from received routes.
    let mut want_macs: Vec<(u32, [u8; 6], u32, Option<u32>)> = Vec::new(); // vni, mac, vtep, ip
    let mut want_flood: Vec<(u32, u32)> = Vec::new(); // vni, vtep
    let mut rt5: Vec<(EvpnNlri, u128)> = Vec::new();
    let evpn_af = AddressFamily::evpn();
    // Collect first (immutable borrow), then mutate.
    let mut received: Vec<(EvpnNlri, Vec<ExtendedCommunity>, Option<PmsiTunnel>, u32)> = Vec::new();
    for peer in rt.mpbgp.peers.values() {
        for ((af, raw), path) in &peer.paths {
            if *af != evpn_af {
                continue;
            }
            if let Some(nlri) = EvpnNlri::decode(raw) {
                received.push((
                    nlri,
                    path.ext_communities.clone(),
                    path.pmsi.clone(),
                    path.next_hop as u32,
                ));
            }
        }
    }
    for (nlri, ext, pmsi, next_hop) in &received {
        // Encapsulation must be VXLAN when present (RFC 8365).
        let encap_ok = ext
            .iter()
            .filter_map(|c| c.tunnel_type())
            .all(|t| t == 8);
        if !encap_ok {
            continue;
        }
        match nlri {
            EvpnNlri::MacIp { mac, ip, label1, .. } => {
                let vni = *label1;
                if let Some(v) = rt.vxlan.vnis.get(&vni) {
                    if rt_imports(v, ext) && Some(*next_hop) != rt.vxlan.source_ip {
                        want_macs.push((vni, *mac, *next_hop, ip.map(|v| v as u32)));
                    }
                }
            }
            EvpnNlri::InclusiveMulticast { ip, .. } => {
                // VNI from the PMSI label field; fall back to RT suffix.
                let vni = pmsi
                    .as_ref()
                    .filter(|p| p.tunnel_type == 6)
                    .map(|p| p.label)
                    .or_else(|| {
                        ext.iter()
                            .filter(|c| c.is_route_target())
                            .find_map(|c| c.rt_suffix())
                    });
                if let Some(vni) = vni {
                    if let Some(v) = rt.vxlan.vnis.get(&vni) {
                        if rt_imports(v, ext) {
                            let vtep = pmsi
                                .as_ref()
                                .and_then(|p| p.tunnel_ipv4())
                                .unwrap_or(*ip as u32);
                            if Some(vtep) != rt.vxlan.source_ip {
                                want_flood.push((vni, vtep));
                            }
                        }
                    }
                }
            }
            EvpnNlri::IpPrefix { label, .. } => {
                if let Some(v) = rt.vxlan.vnis.get(label) {
                    if rt_imports(v, ext) {
                        rt5.push((nlri.clone(), *next_hop as u128));
                    }
                }
            }
        }
    }
    // Install / refresh wanted MACs.
    let want_keys: HashSet<(MacDomain, [u8; 6])> = want_macs
        .iter()
        .map(|(vni, mac, _, _)| (MacDomain::Vni(*vni), *mac))
        .collect();
    for (vni, mac, vtep, ip) in &want_macs {
        let key = (MacDomain::Vni(*vni), *mac);
        match rt.vxlan.mac_table.get_mut(&key) {
            Some(e) => {
                // A locally learned MAC wins over a remote claim
                // (the host is here; the peer's route is stale).
                if !matches!(e.location, MacLocation::Local(_)) {
                    e.location = MacLocation::Remote(*vtep);
                    e.from_evpn = true;
                    if ip.is_some() {
                        e.ip = *ip;
                    }
                }
            }
            None => {
                rt.vxlan.mac_table.insert(
                    key,
                    MacEntry {
                        location: MacLocation::Remote(*vtep),
                        ip: *ip,
                        last_seen: Instant::now(),
                        from_evpn: true,
                        data_plane: false,
                    },
                );
            }
        }
        let v = rt.vxlan.vteps.entry(*vtep as u128).or_insert(crate::vxlan::Vtep {
            ip: *vtep as u128,
            is_v6: false,
            vnis: Vec::new(),
            macs: std::collections::HashMap::new(),
            evpn_vnis: Vec::new(),
            static_vnis: Vec::new(),
        });
        if !v.vnis.contains(vni) {
            v.vnis.push(*vni);
        }
        let macs = v.macs.entry(*vni).or_default();
        if !macs.contains(mac) {
            macs.push(*mac);
        }
    }
    // Remove EVPN MACs whose route is gone; keep data-plane-learned
    // ones as flood-and-learn entries until they age out.
    rt.vxlan.mac_table.retain(|key, e| {
        if e.from_evpn && !want_keys.contains(key) {
            if e.data_plane {
                e.from_evpn = false;
                true
            } else {
                false
            }
        } else {
            true
        }
    });
    // Flood list: rebuild evpn_vnis per VTEP from wanted set.
    for vtep in rt.vxlan.vteps.values_mut() {
        vtep.evpn_vnis.clear();
    }
    for (vni, vtep) in &want_flood {
        let v = rt.vxlan.vteps.entry(*vtep as u128).or_insert(crate::vxlan::Vtep {
            ip: *vtep as u128,
            is_v6: false,
            vnis: Vec::new(),
            macs: std::collections::HashMap::new(),
            evpn_vnis: Vec::new(),
            static_vnis: Vec::new(),
        });
        if !v.evpn_vnis.contains(vni) {
            v.evpn_vnis.push(*vni);
        }
        if !v.vnis.contains(vni) {
            v.vnis.push(*vni);
        }
    }
    // Type 5 consumption (RIB queue drained by the wire tick).
    for (nlri, nh) in rt5 {
        let _ = rt.vxlan.consume_evpn(&nlri, nh);
    }
}

/// Human-readable one-line rendering of an EVPN route for show.
pub fn render_nlri(nlri: &EvpnNlri) -> String {
    match nlri {
        EvpnNlri::MacIp { rd, mac, ip, label1, .. } => format!(
            "[2]:[{}]:[{}]:[{}]:[{}]",
            rd.render(),
            crate::packet::format_mac(*mac),
            ip.map(|v| crate::format_ip(v as u32))
                .unwrap_or_else(|| "-".to_string()),
            label1
        ),
        EvpnNlri::InclusiveMulticast { rd, etag, ip, .. } => format!(
            "[3]:[{}]:[{}]:[{}]",
            rd.render(),
            etag,
            crate::format_ip(*ip as u32)
        ),
        EvpnNlri::IpPrefix { rd, ip, ip_len, label, .. } => format!(
            "[5]:[{}]:[{}/{}]:[{}]",
            rd.render(),
            crate::format_ip(*ip as u32),
            ip_len,
            label
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flavour::Flavour;
    use crate::mpbgp::MpPath;

    fn ip(s: &str) -> u32 {
        crate::parse_ip(s).unwrap()
    }

    fn leaf(asn: u32, rid: &str, vlan: u16) -> Router {
        let mut rt = Router::with_test_ports(Flavour::Eos, 3);
        rt.bgp.enabled = true;
        rt.bgp.local_as = asn;
        rt.bgp.router_id = Some(ip(rid));
        rt.features.enable_with_deps("evpn").unwrap();
        rt.vxlan.set_source(ip(rid));
        rt.vxlan.add_vni(10010, Some(vlan), "default", None, None);
        let v = rt.vxlan.vnis.get_mut(&10010).unwrap();
        v.evpn_enabled = true;
        v.rd_auto = true;
        v.rt_auto = true;
        v.flood_mode = FloodMode::Evpn;
        rt
    }

    #[test]
    fn desired_originated_rt3_and_rt2() {
        let mut rt = leaf(65011, "10.0.0.2", 10);
        rt.vxlan.learn_local(10, [0x02, 0, 0, 0, 0, 0x11], 2, Some(ip("10.10.1.11")), Instant::now());
        let routes = desired_originated(&rt);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].nlri.route_type(), 3);
        assert_eq!(routes[0].pmsi.as_ref().unwrap().tunnel_type, 6);
        assert_eq!(routes[0].pmsi.as_ref().unwrap().label, 10010);
        assert_eq!(routes[1].nlri.route_type(), 2);
        // Auto RD router-id:VNI, auto RT AS:VNI, encap VXLAN.
        assert_eq!(routes[1].nlri.rd().render(), "10.0.0.2:10010");
        assert!(routes[1].ext_communities.iter().any(|c| c.render() == "65011:10010"));
        assert!(routes[1].ext_communities.iter().any(|c| c.tunnel_type() == Some(8)));
    }

    #[test]
    fn recompute_received_imports_cross_as_and_cleans_up() {
        let mut a = leaf(65011, "10.0.0.2", 10);
        a.vxlan.learn_local(10, [0x02, 0, 0, 0, 0, 0x11], 2, Some(ip("10.10.1.11")), Instant::now());
        let routes = desired_originated(&a);
        let mut b = leaf(65012, "10.0.0.3", 110);
        b.mpbgp.add_peer(ip("10.0.0.2"), 65011, vec![AddressFamily::evpn()]).unwrap();
        for r in &routes {
            b.mpbgp.receive_path(ip("10.0.0.2"), MpPath {
                nlri: r.key(),
                af: AddressFamily::evpn(),
                rd: Some(r.nlri.rd()),
                next_hop: r.next_hop as u128,
                next_hop_v6: false,
                local_pref: 100,
                as_path_len: 1,
                as_path: vec![65011],
                pmsi: r.pmsi.clone(),
                med: 0,
                origin: 0,
                external: true,
                peer_id: ip("10.0.0.2"),
                peer_ip: ip("10.0.0.2"),
                communities: Vec::new(),
                ext_communities: r.ext_communities.clone(),
                large_communities: Vec::new(),
                path_id: None,
                labels: Vec::new(),
                stale: false,
            }).unwrap();
        }
        recompute_received(&mut b);
        // Flood list + MAC installed despite different local AS/VLAN.
        assert_eq!(b.vxlan.flood_list(10010), vec![ip("10.0.0.2")]);
        let e = b.vxlan.mac_table.get(&(MacDomain::Vni(10010), [0x02, 0, 0, 0, 0, 0x11])).unwrap();
        assert_eq!(e.location, MacLocation::Remote(ip("10.0.0.2")));
        assert!(e.from_evpn);
        assert_eq!(e.ip, Some(ip("10.10.1.11")));
        // Withdraw everything: state disappears.
        for r in &routes {
            b.mpbgp.withdraw_path(ip("10.0.0.2"), AddressFamily::evpn(), &r.key()).unwrap();
        }
        recompute_received(&mut b);
        assert!(b.vxlan.flood_list(10010).is_empty());
        assert!(!b.vxlan.mac_table.contains_key(&(MacDomain::Vni(10010), [0x02, 0, 0, 0, 0, 0x11])));
    }
}
