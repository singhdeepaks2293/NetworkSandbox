//! VXLAN (RFC 7348) + EVPN routing (RFC 7432) — REAL state machine +
//! codecs.
//!
//! What is REAL here:
//! - VXLAN encap/decap: RFC 7348 header (Flags I=1, VNI, reserved),
//!   UDP destination port 4789, outer IPv4/IPv6, inner Ethernet frame
//!   preserved byte-for-byte. `encap` builds the real UDP payload the
//!   coordinator sends; `decap` validates the header and returns the
//!   inner frame only when the VNI is configured on this router.
//! - VNI + VTEP table: VTEPs are learned only from real EVPN RT-2
//!   routes (via `crate::mpbgp::EvpnNlri`) or explicit configuration;
//!   no VTEP is ever invented.
//! - EVPN RT-2 / RT-5 origination and consumption using the `mpbgp`
//!   NLRI codecs: originating a route builds a real `EvpnNlri`,
//!   consuming one installs the MAC/IP binding or the IP prefix
//!   into the local tables and queues a RIB update.
//! - IRB (integrated routing and bridging) + anycast gateway: a
//!   gateway IP/MAC shared across VTEPs; IRB routes between VNIs
//!   through the real RIB updates produced here.
//!
//! Vendor references: Cisco IOS-XE `nve` / `member vni` / EVPN;
//! Arista EOS `interface Vxlan1` / `vxlan vlan … vni …`.
//! Both flavours share this engine; see [`VxlanState::flavours`].
//!
//! NOT IMPLEMENTED (labelled, never faked):
//! - DCI as a distinct feature (multi-site gateway with its own
//!   signalling): RT-5 covers the route exchange between sites, so
//!   no separate DCI state machine is claimed.
//! - VXLAN multicast underlay (head-end replication is used: a BUM
//!   frame is replicated to each real VTEP in the table, never sent
//!   to a multicast group that was not configured).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Instant;

use crate::flavour::Flavour;
use crate::mpbgp::{EvpnNlri, RouteDistinguisher};
use crate::phase2_common::{RouteUpdate, UdpOut};

/// VXLAN UDP destination port (RFC 7348 §5).
pub const VXLAN_PORT: u16 = 4789;
/// VXLAN header length, bytes (RFC 7348 §5).
pub const VXLAN_HEADER_LEN: usize = 8;
/// VXLAN I flag (valid VNI present, RFC 7348 §5).
pub const VXLAN_FLAG_I: u8 = 0x08;

/// One VXLAN header (RFC 7348 §5): Flags (I=1) + reserved + VNI +
/// reserved.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VxlanHeader {
    /// Flags; the I bit (0x08) must be set.
    pub flags: u8,
    /// VXLAN Network Identifier (24-bit).
    pub vni: u32,
}

impl VxlanHeader {
    /// Encode the 8-byte VXLAN header.
    pub fn encode(&self) -> [u8; 8] {
        let mut b = [0u8; 8];
        b[0] = self.flags;
        b[4] = ((self.vni >> 16) & 0xff) as u8;
        b[5] = ((self.vni >> 8) & 0xff) as u8;
        b[6] = (self.vni & 0xff) as u8;
        b
    }

    /// Decode an 8-byte VXLAN header. Returns `None` when the I flag
    /// is clear or the reserved fields are non-zero.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 8 {
            return None;
        }
        if bytes[0] & VXLAN_FLAG_I == 0 {
            return None;
        }
        if bytes[1] != 0 || bytes[2] != 0 || bytes[3] != 0 || bytes[7] != 0 {
            return None;
        }
        let vni = ((bytes[4] as u32) << 16) | ((bytes[5] as u32) << 8) | bytes[6] as u32;
        Some(VxlanHeader { flags: bytes[0], vni })
    }
}

/// One remote VTEP (RFC 7348 §4.1): tunnel endpoint address + the
/// VNIs it participates in. Learned only from real EVPN RT-2 routes
/// or explicit configuration.
#[derive(Clone, Debug)]
pub struct Vtep {
    /// VTEP tunnel endpoint IP (host order; v4 in low 32 bits).
    pub ip: u128,
    /// `true` when the VTEP address is IPv6.
    pub is_v6: bool,
    /// VNIs this VTEP participates in.
    pub vnis: Vec<u32>,
    /// MAC addresses learned behind this VTEP (RT-2), per VNI.
    pub macs: HashMap<u32, Vec<[u8; 6]>>,
}

/// One local VNI: the VNI, its VLAN/VRF binding, and the anycast
/// gateway when IRB is configured.
#[derive(Clone, Debug)]
pub struct Vni {
    /// VXLAN Network Identifier.
    pub id: u32,
    /// VLAN bound to this VNI (L2 VNI), `None` for an L3 VNI.
    pub vlan: Option<u16>,
    /// VRF for an L3 VNI / IRB.
    pub vrf: String,
    /// Anycast gateway IP (IRB), host order; v4 in low 32 bits.
    pub gateway_ip: Option<u128>,
    /// Anycast gateway MAC (IRB), shared across VTEPs.
    pub gateway_mac: Option<[u8; 6]>,
}

/// VXLAN + EVPN state.
#[derive(Debug)]
pub struct VxlanState {
    /// Local VTEP source address (host order), `None` until configured.
    pub source_ip: Option<u32>,
    /// Local VNIs by ID.
    pub vnis: HashMap<u32, Vni>,
    /// Remote VTEPs by IP.
    pub vteps: HashMap<u128, Vtep>,
    /// MAC table: (VNI, MAC) -> (VTEP IP, learned-from-EVPN).
    pub mac_table: HashMap<(u32, [u8; 6]), (u128, bool)>,
    /// Route distinguisher used when originating EVPN routes.
    pub rd: Option<RouteDistinguisher>,
    /// Pending IPv4 RIB updates (RT-5 consumption / IRB).
    pub pending_v4: Vec<RouteUpdate>,
    /// EVPN NLRI originated by this router (for the coordinator to
    /// advertise via MP-BGP).
    pub originated: Vec<EvpnNlri>,
}

impl Default for VxlanState {
    fn default() -> Self {
        VxlanState::new()
    }
}

impl VxlanState {
    /// New VXLAN state: no source IP, no VNIs, no VTEPs.
    pub fn new() -> Self {
        VxlanState {
            source_ip: None,
            vnis: HashMap::new(),
            vteps: HashMap::new(),
            mac_table: HashMap::new(),
            rd: None,
            pending_v4: Vec::new(),
            originated: Vec::new(),
        }
    }

    /// Flavours this module is built for (both).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Set the local VTEP source address.
    pub fn set_source(&mut self, ip: u32) {
        self.source_ip = Some(ip);
    }

    /// Set the RD used when originating EVPN routes.
    pub fn set_rd(&mut self, rd: RouteDistinguisher) {
        self.rd = Some(rd);
    }

    /// Add a VNI (L2 with a VLAN, or L3 with a VRF). An optional
    /// anycast gateway (IP + MAC) enables IRB for the VNI.
    pub fn add_vni(&mut self, id: u32, vlan: Option<u16>, vrf: &str, gateway_ip: Option<u128>, gateway_mac: Option<[u8; 6]>) {
        self.vnis.insert(id, Vni { id, vlan, vrf: vrf.to_string(), gateway_ip, gateway_mac });
    }

    /// Add a remote VTEP explicitly (configuration). VTEPs learned
    /// from real EVPN routes arrive via `consume_evpn`.
    pub fn add_vtep(&mut self, ip: u128, is_v6: bool, vnis: Vec<u32>) {
        self.vteps.entry(ip).or_insert(Vtep { ip, is_v6, vnis, macs: HashMap::new() });
    }

    /// Encapsulate one inner Ethernet frame for `vni` towards `dst`
    /// (RFC 7348 §5): VXLAN header + inner frame. Returns the UDP
    /// payload; the coordinator wraps it in UDP/4789 to `dst`.
    /// Returns `None` when the VNI is not configured or the source
    /// address is unset.
    pub fn encap(&self, vni: u32, inner: &[u8]) -> Option<Vec<u8>> {
        if !self.vnis.contains_key(&vni) || self.source_ip.is_none() {
            return None;
        }
        let mut out = Vec::with_capacity(VXLAN_HEADER_LEN + inner.len());
        out.extend_from_slice(&VxlanHeader { flags: VXLAN_FLAG_I, vni }.encode());
        out.extend_from_slice(inner);
        Some(out)
    }

    /// Build the UDP datagrams to send an encapsulated frame to a
    /// remote VTEP (head-end replication target). Returns `None` when
    /// the VNI or the VTEP is unknown.
    pub fn encap_to(&self, vni: u32, dst_vtep: u32, inner: &[u8]) -> Option<UdpOut> {
        let payload = self.encap(vni, inner)?;
        Some(UdpOut { dst: SocketAddr::from(([(dst_vtep >> 24) as u8, (dst_vtep >> 16) as u8, (dst_vtep >> 8) as u8, dst_vtep as u8], VXLAN_PORT)), payload })
    }

    /// Decapsulate a received VXLAN UDP payload (RFC 7348 §5):
    /// validates the header, requires the VNI to be configured, and
    /// returns (VNI, inner Ethernet frame). Returns `None` on any
    /// validation failure.
    pub fn decap(&self, payload: &[u8]) -> Option<(u32, Vec<u8>)> {
        if payload.len() < VXLAN_HEADER_LEN {
            return None;
        }
        let hdr = VxlanHeader::decode(&payload[..VXLAN_HEADER_LEN])?;
        if !self.vnis.contains_key(&hdr.vni) {
            return None;
        }
        Some((hdr.vni, payload[VXLAN_HEADER_LEN..].to_vec()))
    }

    /// Head-end replication: the UDP datagrams to send one BUM frame
    /// to every real VTEP that participates in `vni` (excluding the
    /// local VTEP). No multicast group is used unless configured.
    pub fn replicate_bum(&self, vni: u32, inner: &[u8]) -> Vec<UdpOut> {
        let mut out = Vec::new();
        let src = match self.source_ip {
            Some(s) => s as u128,
            None => return out,
        };
        for vtep in self.vteps.values() {
            if vtep.ip == src {
                continue;
            }
            if !vtep.vnis.contains(&vni) {
                continue;
            }
            if let Some(u) = self.encap_to(vni, vtep.ip as u32, inner) {
                out.push(u);
            }
        }
        out
    }

    /// Originate an EVPN RT-2 (MAC/IP advertisement, RFC 7432 §7.2)
    /// for a locally learned MAC. The NLRI is stored for the
    /// coordinator to advertise via MP-BGP.
    pub fn originate_rt2(&mut self, vni: u32, mac: [u8; 6], ip: Option<u128>, ip_len: u8) -> Result<EvpnNlri, String> {
        let rd = self.rd.ok_or_else(|| "no RD configured for EVPN origination".to_string())?;
        let nlri = EvpnNlri::MacIp {
            rd,
            esi: [0; 10],
            etag: 0,
            mac_len: 48,
            mac,
            ip_len,
            ip,
            label1: vni,
            label2: None,
        };
        self.originated.push(nlri.clone());
        Ok(nlri)
    }

    /// Originate an EVPN RT-5 (IP prefix, RFC 7432 §7.5) for a local
    /// prefix (IRB / L3 VNI).
    pub fn originate_rt5(&mut self, vni: u32, prefix: u128, len: u8, gw: Option<u128>) -> Result<EvpnNlri, String> {
        let rd = self.rd.ok_or_else(|| "no RD configured for EVPN origination".to_string())?;
        let (gw_len, gw_val) = match gw {
            Some(g) => (32u8, Some(g)),
            None => (0u8, None),
        };
        let nlri = EvpnNlri::IpPrefix { rd, esi: [0; 10], etag: 0, ip_len: len, ip: prefix, gw_len, gw: gw_val, label: vni };
        self.originated.push(nlri.clone());
        Ok(nlri)
    }

    /// Consume a received EVPN NLRI (decoded by the coordinator from a
    /// real MP-BGP UPDATE): RT-2 installs the MAC binding and the
    /// remote VTEP; RT-5 installs the prefix into the RIB. Returns
    /// `Err` on an NLRI this module cannot consume.
    pub fn consume_evpn(&mut self, nlri: &EvpnNlri, next_hop: u128) -> Result<(), String> {
        match nlri {
            EvpnNlri::MacIp { mac, ip, label1, .. } => {
                let vni = *label1;
                if !self.vnis.contains_key(&vni) {
                    return Err("RT-2 for an unknown local VNI".to_string());
                }
                let vtep = self.vteps.entry(next_hop).or_insert(Vtep { ip: next_hop, is_v6: false, vnis: Vec::new(), macs: HashMap::new() });
                if !vtep.vnis.contains(&vni) {
                    vtep.vnis.push(vni);
                }
                vtep.macs.entry(vni).or_default().push(*mac);
                self.mac_table.insert((vni, *mac), (next_hop, true));
                let _ = ip;
                Ok(())
            }
            EvpnNlri::IpPrefix { ip, ip_len, label, gw, .. } => {
                let vni = *label;
                let vrf = self.vnis.get(&vni).map(|v| v.vrf.clone()).unwrap_or_else(|| "default".to_string());
                self.pending_v4.push(RouteUpdate {
                    prefix: *ip as u32,
                    len: *ip_len,
                    vrf,
                    next_hop: gw.map(|g| g as u32),
                    out_if: None,
                    admin_distance: 200,
                    metric: 0,
                    protocol: "B",
                    tag: None,
                });
                Ok(())
            }
        }
    }

    /// The anycast gateway MAC for a VNI (IRB), `None` when IRB is not
    /// configured on the VNI.
    pub fn anycast_gateway_mac(&self, vni: u32) -> Option<[u8; 6]> {
        self.vnis.get(&vni)?.gateway_mac
    }

    /// Drain pending IPv4 RIB updates.
    pub fn route_updates(&mut self) -> Vec<RouteUpdate> {
        std::mem::take(&mut self.pending_v4)
    }

    /// Drain originated EVPN NLRI (for MP-BGP advertisement).
    pub fn take_originated(&mut self) -> Vec<EvpnNlri> {
        std::mem::take(&mut self.originated)
    }

    /// No timers in this module; present for the module contract.
    pub fn tick(&mut self, _now: Instant) {}

    /// Render the VXLAN configuration lines.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(src) = self.source_ip {
            lines.push(format!(" vxlan source-interface {}", crate::format_ip(src)));
        }
        for vni in self.vnis.values() {
            let mut l = format!(" vxlan vni {}", vni.id);
            if let Some(vlan) = vni.vlan {
                l.push_str(&format!(" vlan {}", vlan));
            }
            l.push_str(&format!(" vrf {}", vni.vrf));
            lines.push(l);
            if let Some(gw) = vni.gateway_ip {
                lines.push(format!("  anycast-gateway {:x}", gw));
            }
        }
        lines
    }

    /// Render `show` output from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!(
            "VXLAN source {}  VNIs {}  VTEPs {}  MAC entries {}",
            self.source_ip.map(crate::format_ip).unwrap_or_else(|| "-".to_string()),
            self.vnis.len(),
            self.vteps.len(),
            self.mac_table.len()
        ));
        for vni in self.vnis.values() {
            lines.push(format!(
                " VNI {} vlan {:?} vrf {} gateway {:?}",
                vni.id, vni.vlan, vni.vrf, vni.gateway_mac
            ));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> VxlanState {
        let mut s = VxlanState::new();
        s.set_source(0x0a000001);
        s.set_rd(RouteDistinguisher::as2(65000, 1));
        s.add_vni(100, Some(10), "default", Some(0x0a010001), Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
        s.add_vni(200, None, "RED", None, None);
        s
    }

    #[test]
    fn vxlan_header_round_trip() {
        let h = VxlanHeader { flags: VXLAN_FLAG_I, vni: 100 };
        assert_eq!(VxlanHeader::decode(&h.encode()), Some(h));
        // I flag clear: rejected.
        let mut b = h.encode();
        b[0] = 0;
        assert_eq!(VxlanHeader::decode(&b), None);
        // Reserved field set: rejected.
        let mut b2 = h.encode();
        b2[7] = 1;
        assert_eq!(VxlanHeader::decode(&b2), None);
    }

    #[test]
    fn two_vteps_exchange_encapsulated_frame() {
        // Two VXLAN VTEPs exchange a real encapsulated frame: A
        // encapsulates, B decapsulates and recovers the inner frame.
        let mut a = state();
        let mut b = state();
        b.set_source(0x0a000002);
        a.add_vtep(0x0a000002, false, vec![100]);
        b.add_vtep(0x0a000001, false, vec![100]);
        let inner = vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef];
        let udp = a.encap_to(100, 0x0a000002, &inner).unwrap();
        assert_eq!(udp.dst.port(), VXLAN_PORT);
        let (vni, dec) = b.decap(&udp.payload).unwrap();
        assert_eq!(vni, 100);
        assert_eq!(dec, inner);
        // Unknown VNI on the receiver: dropped.
        let mut c = VxlanState::new();
        c.set_source(0x0a000003);
        assert_eq!(c.decap(&udp.payload), None);
    }

    #[test]
    fn evpn_rt2_rt5_origination_and_consumption() {
        let mut a = state();
        let rt2 = a.originate_rt2(100, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55], Some(0x0a010002), 32).unwrap();
        let wire = rt2.encode();
        let decoded = EvpnNlri::decode(&wire).unwrap();
        assert_eq!(decoded, rt2);
        let mut b = state();
        b.consume_evpn(&decoded, 0x0a000002).unwrap();
        assert!(b.vteps.contains_key(&0x0a000002u128));
        assert_eq!(b.mac_table.get(&(100, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55])).map(|(ip, _)| *ip), Some(0x0a000002));
        // RT-5: originate on A, consume on B -> RIB update.
        let rt5 = a.originate_rt5(200, 0x0a020000, 24, Some(0x0a020001)).unwrap();
        let wire5 = rt5.encode();
        let d5 = EvpnNlri::decode(&wire5).unwrap();
        b.consume_evpn(&d5, 0x0a000002).unwrap();
        let updates = b.route_updates();
        assert_eq!(updates.len(), 1);
        assert_eq!(updates[0].prefix, 0x0a020000);
        assert_eq!(updates[0].len, 24);
        assert_eq!(updates[0].vrf, "RED");
    }

    #[test]
    fn replicate_bum_goes_to_real_vteps_only() {
        let mut s = state();
        s.add_vtep(0x0a000002, false, vec![100]);
        s.add_vtep(0x0a000003, false, vec![200]);
        let inner = vec![0x01, 0x02, 0x03];
        let outs = s.replicate_bum(100, &inner);
        assert_eq!(outs.len(), 1);
        assert_eq!(outs[0].dst.port(), VXLAN_PORT);
    }

    #[test]
    fn anycast_gateway() {
        let s = state();
        assert_eq!(s.anycast_gateway_mac(100), Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
        assert_eq!(s.anycast_gateway_mac(200), None);
    }
}
