//! VXLAN (RFC 7348) + EVPN (RFC 7432/8365) state.
//!
//! REAL here:
//! - VXLAN header codec (I flag, 24-bit VNI, UDP 4789).
//! - L2 bridge MAC table shared by plain access-VLAN bridging,
//!   static VXLAN flood-and-learn and EVPN: local port entries,
//!   remote VTEP entries (data-plane learned or EVPN Type 2),
//!   ARP/IPv4 snooped IP bindings, 300 s ageing (Cisco default).
//! - Static ingress-replication flood list (per-switch default plus
//!   per-VNI override) and EVPN Type 3 learned flood list.
//! - Per-VNI EVPN instance state: RD/RT (auto or explicit), flood
//!   mode, counters. Origination/advertisement lives in
//!   `crate::evpn`; frame forwarding in `crate::bridge`.
//!
//! NOT IMPLEMENTED (labelled, never faked): VXLAN multicast underlay,
//! EVPN multihoming (RT-1/RT-4), MAC mobility sequence, ARP
//! suppression, L3 VNI/IRB dataplane routing.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::mpbgp::{EvpnNlri, ExtendedCommunity, RouteDistinguisher};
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


/// MAC ageing time: Cisco default 300 seconds.
pub const MAC_AGING: Duration = Duration::from_secs(300);

/// How BUM traffic for a VNI finds its replication list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FloodMode {
    /// Static remote-VTEP list (article stage 1).
    Static,
    /// EVPN Type 3 (IMET) learned list (stage 3).
    Evpn,
}

/// Bridge domain key: a plain VLAN before/without a VNI binding, or
/// the VNI once bound. Entries migrate VLAN -> VNI when the binding
/// appears, so MACs learned pre-VXLAN stay visible and are
/// originated into EVPN when it is enabled later.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum MacDomain {
    /// Local VLAN only (no VNI bound yet).
    Vlan(u16),
    /// VXLAN VNI.
    Vni(u32),
}

/// Where a MAC lives.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MacLocation {
    /// Local access port (1-based interface index).
    Local(usize),
    /// Behind a remote VTEP.
    Remote(u32),
}

/// One bridge MAC-table entry.
#[derive(Clone, Debug)]
pub struct MacEntry {
    /// Local port or remote VTEP.
    pub location: MacLocation,
    /// Snooped / EVPN-advertised host IPv4, when known.
    pub ip: Option<u32>,
    /// Last data-plane sighting (ageing base for learned entries).
    pub last_seen: Instant,
    /// Installed from an EVPN Type 2 route (not aged; route-controlled).
    pub from_evpn: bool,
    /// Also seen in the data plane (survives EVPN withdrawal as a
    /// flood-and-learn entry until it ages out).
    pub data_plane: bool,
}

/// Per-VNI forwarding counters (real frames only).
#[derive(Clone, Copy, Debug, Default)]
pub struct VniCounters {
    /// Frames encapsulated towards a VTEP.
    pub encap_packets: u64,
    /// Inner bytes encapsulated.
    pub encap_bytes: u64,
    /// Frames decapsulated from a VTEP.
    pub decap_packets: u64,
    /// Inner bytes decapsulated.
    pub decap_bytes: u64,
    /// BUM copies replicated to VTEPs.
    pub bum_replicated: u64,
    /// Drops: outer packet exceeded egress MTU (DF set, no fragment).
    pub mtu_drops: u64,
    /// Drops: no route to the VTEP.
    pub no_route_drops: u64,
    /// Drops: next-hop ARP unresolved.
    pub no_arp_drops: u64,
    /// Drops: unknown VNI / untrusted source VTEP on decap.
    pub decap_drops: u64,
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
    /// VNIs this VTEP joined via EVPN Type 3 (dynamic flood list).
    pub evpn_vnis: Vec<u32>,
    /// VNIs this VTEP was configured for statically.
    pub static_vnis: Vec<u32>,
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
    /// BUM flood-list source for this VNI.
    pub flood_mode: FloodMode,
    /// Ingress replication enabled for this VNI (Cisco
    /// `member vni ... ingress-replication`; EOS flood list implies it).
    pub ingress_replication: bool,
    /// Per-VNI static flood override; empty = use switch default list.
    pub static_flood_vteps: Vec<u32>,
    /// EVPN instance configured for this VNI (RD/RT context present).
    pub evpn_enabled: bool,
    /// Explicit RD; `None` + `rd_auto` = router-id:VNI.
    pub rd: Option<RouteDistinguisher>,
    /// `rd auto` configured.
    pub rd_auto: bool,
    /// Explicit import RTs; empty + `rt_auto` = suffix-match auto import.
    pub rt_import: Vec<ExtendedCommunity>,
    /// Explicit export RTs; empty + `rt_auto` = local-AS:VNI.
    pub rt_export: Vec<ExtendedCommunity>,
    /// `route-target both auto` configured.
    pub rt_auto: bool,
    /// Forwarding counters.
    pub counters: VniCounters,
}

impl Vni {
    fn new(id: u32, vlan: Option<u16>, vrf: &str, gateway_ip: Option<u128>, gateway_mac: Option<[u8; 6]>) -> Self {
        Vni {
            id,
            vlan,
            vrf: vrf.to_string(),
            gateway_ip,
            gateway_mac,
            flood_mode: FloodMode::Static,
            ingress_replication: true,
            static_flood_vteps: Vec::new(),
            evpn_enabled: false,
            rd: None,
            rd_auto: false,
            rt_import: Vec::new(),
            rt_export: Vec::new(),
            rt_auto: false,
            counters: VniCounters::default(),
        }
    }
}

/// VXLAN + EVPN state.
#[derive(Debug)]
pub struct VxlanState {
    /// Local VTEP source address (host order), `None` until configured.
    pub source_ip: Option<u32>,
    /// Source interface name as configured (`Loopback0`), for save.
    pub source_interface: Option<String>,
    /// Switch-wide static flood list (article remote-vtep-list /
    /// Cisco `peer-ip`): applies to every static-mode VNI without a
    /// per-VNI override.
    pub static_flood_vteps: Vec<u32>,
    /// IOS-XE `ingress-replication protocol static|bgp` (switch-wide;
    /// per-VNI flood_mode is the operative state).
    pub ingress_replication_bgp: bool,
    /// Local VNIs by ID.
    pub vnis: HashMap<u32, Vni>,
    /// Remote VTEPs by IP.
    pub vteps: HashMap<u128, Vtep>,
    /// Bridge MAC table: (domain, MAC) -> entry. Local and remote,
    /// data-plane learned and EVPN installed, one table.
    pub mac_table: HashMap<(MacDomain, [u8; 6]), MacEntry>,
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
            source_interface: None,
            static_flood_vteps: Vec::new(),
            ingress_replication_bgp: false,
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
        // Re-issuing a VNI (stage 2 VLAN renumber) updates the
        // binding but must not wipe flood mode, EVPN instance state
        // or counters.
        if let Some(v) = self.vnis.get_mut(&id) {
            if vlan.is_some() {
                v.vlan = vlan;
            }
            if vrf != "default" || v.vrf == "default" {
                v.vrf = vrf.to_string();
            }
            if gateway_ip.is_some() {
                v.gateway_ip = gateway_ip;
            }
            if gateway_mac.is_some() {
                v.gateway_mac = gateway_mac;
            }
            return;
        }
        self.vnis.insert(id, Vni::new(id, vlan, vrf, gateway_ip, gateway_mac));
    }

    /// VNI bound to a local VLAN, if any.
    pub fn vni_for_vlan(&self, vlan: u16) -> Option<u32> {
        self.vnis.values().find(|v| v.vlan == Some(vlan)).map(|v| v.id)
    }

    /// Bridge domain for a local VLAN (VNI when bound, else VLAN).
    pub fn domain_for_vlan(&self, vlan: u16) -> MacDomain {
        match self.vni_for_vlan(vlan) {
            Some(vni) => MacDomain::Vni(vni),
            None => MacDomain::Vlan(vlan),
        }
    }

    /// Learn/refresh a local MAC on an access port. Returns true
    /// when the entry is new or moved (EVPN re-origination trigger).
    pub fn learn_local(&mut self, vlan: u16, mac: [u8; 6], port: usize, ip: Option<u32>, now: Instant) -> bool {
        let domain = self.domain_for_vlan(vlan);
        // Migrate a pre-binding VLAN-keyed entry into the VNI domain.
        if let MacDomain::Vni(_) = domain {
            if let Some(old) = self.mac_table.remove(&(MacDomain::Vlan(vlan), mac)) {
                self.mac_table.entry((domain, mac)).or_insert(old);
            }
        }
        match self.mac_table.get_mut(&(domain, mac)) {
            Some(e) => {
                let moved = e.location != MacLocation::Local(port);
                e.location = MacLocation::Local(port);
                e.from_evpn = false;
                e.data_plane = true;
                e.last_seen = now;
                if ip.is_some() && e.ip != ip {
                    e.ip = ip;
                    return true;
                }
                moved
            }
            None => {
                self.mac_table.insert((domain, mac), MacEntry { location: MacLocation::Local(port), ip, last_seen: now, from_evpn: false, data_plane: true });
                true
            }
        }
    }

    /// Learn/refresh a remote MAC behind a VTEP from the data plane
    /// (flood-and-learn). Does not override an EVPN-installed entry
    /// for the same VTEP; a different VTEP is a MAC move.
    pub fn learn_remote(&mut self, vni: u32, mac: [u8; 6], vtep: u32, ip: Option<u32>, now: Instant) {
        let key = (MacDomain::Vni(vni), mac);
        match self.mac_table.get_mut(&key) {
            Some(e) => {
                if e.location == MacLocation::Remote(vtep) {
                    e.data_plane = true;
                    e.last_seen = now;
                    if ip.is_some() {
                        e.ip = ip;
                    }
                } else if !e.from_evpn {
                    e.location = MacLocation::Remote(vtep);
                    e.data_plane = true;
                    e.last_seen = now;
                    if ip.is_some() {
                        e.ip = ip;
                    }
                }
            }
            None => {
                self.mac_table.insert(key, MacEntry { location: MacLocation::Remote(vtep), ip, last_seen: now, from_evpn: false, data_plane: true });
            }
        }
        let v = self.vteps.entry(vtep as u128).or_insert(Vtep { ip: vtep as u128, is_v6: false, vnis: Vec::new(), macs: HashMap::new(), evpn_vnis: Vec::new(), static_vnis: Vec::new() });
        if !v.vnis.contains(&vni) {
            v.vnis.push(vni);
        }
    }

    /// Flood list for a VNI under its current flood mode: static
    /// list (per-VNI override else switch default) or EVPN Type 3
    /// learned VTEPs. Local source is always excluded.
    pub fn flood_list(&self, vni: u32) -> Vec<u32> {
        let mut out: Vec<u32> = Vec::new();
        let Some(v) = self.vnis.get(&vni) else { return out };
        if !v.ingress_replication {
            return out;
        }
        match v.flood_mode {
            FloodMode::Static => {
                let list = if v.static_flood_vteps.is_empty() { &self.static_flood_vteps } else { &v.static_flood_vteps };
                for ip in list {
                    if Some(*ip) != self.source_ip && !out.contains(ip) {
                        out.push(*ip);
                    }
                }
            }
            FloodMode::Evpn => {
                for vtep in self.vteps.values() {
                    if vtep.evpn_vnis.contains(&vni) {
                        let ip = vtep.ip as u32;
                        if Some(ip) != self.source_ip && !out.contains(&ip) {
                            out.push(ip);
                        }
                    }
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Is `vtep` trusted to send us frames for `vni`? Static mode:
    /// on the static list. EVPN mode: Type 3 learned, or it has an
    /// EVPN Type 2 MAC installed for this VNI.
    pub fn vtep_trusted(&self, vni: u32, vtep: u32) -> bool {
        if self.flood_list(vni).contains(&vtep) {
            return true;
        }
        match self.vnis.get(&vni) {
            Some(v) if v.flood_mode == FloodMode::Evpn => self.mac_table.iter().any(|((d, _), e)| *d == MacDomain::Vni(vni) && e.from_evpn && e.location == MacLocation::Remote(vtep)),
            _ => false,
        }
    }

    /// Age out data-plane learned entries (300 s). EVPN-installed
    /// entries are route-controlled and never aged here. Returns
    /// the number removed (local removals trigger EVPN withdrawal
    /// via the sync diff in `crate::evpn`).
    pub fn age_mac_table(&mut self, now: Instant) -> usize {
        let before = self.mac_table.len();
        self.mac_table.retain(|_, e| e.from_evpn || now.duration_since(e.last_seen) < MAC_AGING);
        before - self.mac_table.len()
    }

    /// Add a remote VTEP explicitly (configuration). VTEPs learned
    /// from real EVPN routes arrive via `consume_evpn`.
    pub fn add_vtep(&mut self, ip: u128, is_v6: bool, vnis: Vec<u32>) {
        let v = self.vteps.entry(ip).or_insert(Vtep { ip, is_v6, vnis: Vec::new(), macs: HashMap::new(), evpn_vnis: Vec::new(), static_vnis: Vec::new() });
        for vni in vnis {
            if !v.vnis.contains(&vni) {
                v.vnis.push(vni);
            }
            if !v.static_vnis.contains(&vni) {
                v.static_vnis.push(vni);
            }
        }
    }

    /// Add a switch-wide static flood VTEP (idempotent).
    pub fn add_static_flood(&mut self, ip: u32) {
        if !self.static_flood_vteps.contains(&ip) {
            self.static_flood_vteps.push(ip);
        }
        let vnis: Vec<u32> = self.vnis.keys().copied().collect();
        self.add_vtep(ip as u128, false, vnis);
    }

    /// Remove a switch-wide static flood VTEP.
    pub fn remove_static_flood(&mut self, ip: u32) {
        self.static_flood_vteps.retain(|x| *x != ip);
        if let Some(v) = self.vteps.get_mut(&(ip as u128)) {
            v.static_vnis.clear();
        }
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
        self.flood_list(vni).into_iter().filter_map(|ip| self.encap_to(vni, ip, inner)).collect()
    }

    /// Originate an EVPN RT-2 (MAC/IP advertisement, RFC 7432 §7.2)
    /// for a locally learned MAC. The NLRI is stored for the
    /// coordinator to advertise via MP-BGP.
    pub fn originate_rt2(&mut self, vni: u32, mac: [u8; 6], ip: Option<u128>, ip_len: u8) -> Result<EvpnNlri, String> {
        let rd = self.vnis.get(&vni).and_then(|v| v.rd).or(self.rd).ok_or_else(|| "no RD configured for EVPN origination".to_string())?;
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
        let rd = self.vnis.get(&vni).and_then(|v| v.rd).or(self.rd).ok_or_else(|| "no RD configured for EVPN origination".to_string())?;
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
                let vtep = self.vteps.entry(next_hop).or_insert(Vtep { ip: next_hop, is_v6: false, vnis: Vec::new(), macs: HashMap::new(), evpn_vnis: Vec::new(), static_vnis: Vec::new() });
                if !vtep.vnis.contains(&vni) {
                    vtep.vnis.push(vni);
                }
                let macs = vtep.macs.entry(vni).or_default();
                if !macs.contains(mac) {
                    macs.push(*mac);
                }
                let key = (MacDomain::Vni(vni), *mac);
                let ip4 = ip.map(|v| v as u32);
                match self.mac_table.get_mut(&key) {
                    Some(e) => {
                        e.location = MacLocation::Remote(next_hop as u32);
                        e.from_evpn = true;
                        if ip4.is_some() {
                            e.ip = ip4;
                        }
                    }
                    None => {
                        self.mac_table.insert(key, MacEntry { location: MacLocation::Remote(next_hop as u32), ip: ip4, last_seen: Instant::now(), from_evpn: true, data_plane: false });
                    }
                }
                Ok(())
            }
            EvpnNlri::InclusiveMulticast { ip, .. } => {
                // VNI comes from the PMSI label / RT import in the
                // coordinator (`crate::evpn::recompute_received`);
                // here we only record the VTEP itself.
                self.vteps.entry(*ip).or_insert(Vtep { ip: *ip, is_v6: false, vnis: Vec::new(), macs: HashMap::new(), evpn_vnis: Vec::new(), static_vnis: Vec::new() });
                Ok(())
            }
            EvpnNlri::IpPrefix { ip, ip_len, label, gw, .. } => {
                let vni = *label;
                let vrf = self.vnis.get(&vni).map(|v| v.vrf.clone()).unwrap_or_else(|| "default".to_string());
                let upd = RouteUpdate {
                    prefix: *ip as u32,
                    len: *ip_len,
                    vrf,
                    next_hop: gw.map(|g| g as u32).or(Some(next_hop as u32)),
                    out_if: None,
                    admin_distance: 200,
                    metric: 0,
                    protocol: "B",
                    tag: None,
                };
                // Recompute calls this repeatedly; queue once.
                if !self.pending_v4.iter().any(|u| u.prefix == upd.prefix && u.len == upd.len && u.vrf == upd.vrf && u.next_hop == upd.next_hop) {
                    self.pending_v4.push(upd);
                }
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

    /// MAC ageing timer (300 s, Cisco default).
    pub fn tick(&mut self, now: Instant) {
        self.age_mac_table(now);
    }

    /// Render the VXLAN configuration lines.
    pub fn save_lines(&self) -> Vec<String> {
        // Flattened global form: reloads through `global_vxlan` in
        // wire_w4.rs regardless of which flavour configured it.
        let mut lines = Vec::new();
        if let Some(src) = self.source_ip {
            match &self.source_interface {
                Some(name) => lines.push(format!(" vxlan source-interface {}", name)),
                None => lines.push(format!(" vxlan source-interface {}", crate::format_ip(src))),
            }
        }
        let mut vnis: Vec<&Vni> = self.vnis.values().collect();
        vnis.sort_by_key(|v| v.id);
        for vni in vnis {
            let mut l = format!(" vxlan vni {}", vni.id);
            if let Some(vlan) = vni.vlan {
                l.push_str(&format!(" vlan {}", vlan));
            }
            l.push_str(&format!(" vrf {}", vni.vrf));
            if !vni.ingress_replication {
                l.push_str(" no-ingress-replication");
            }
            lines.push(l);
            if let Some(gw) = vni.gateway_ip {
                lines.push(format!("  anycast-gateway {}", crate::format_ip(gw as u32)));
            }
            if vni.flood_mode == FloodMode::Evpn {
                lines.push(format!(" vxlan vni {} flood evpn", vni.id));
            }
            for ip in &vni.static_flood_vteps {
                lines.push(format!(" vxlan vni {} flood vtep {}", vni.id, crate::format_ip(*ip)));
            }
            if vni.evpn_enabled {
                if let Some(vlan) = vni.vlan {
                    lines.push(format!(" vxlan evpn-instance vlan {} vni {}", vlan, vni.id));
                    if vni.rd_auto {
                        lines.push("  rd auto".to_string());
                    } else if let Some(rd) = vni.rd {
                        lines.push(format!("  rd {}", rd.render()));
                    }
                    if vni.rt_auto {
                        lines.push("  route-target both auto".to_string());
                    } else {
                        for rt in &vni.rt_import {
                            lines.push(format!("  route-target import {}", rt.render()));
                        }
                        for rt in &vni.rt_export {
                            lines.push(format!("  route-target export {}", rt.render()));
                        }
                    }
                    lines.push(" exit".to_string());
                }
            }
        }
        for ip in &self.static_flood_vteps {
            lines.push(format!(" vxlan flood vtep {}", crate::format_ip(*ip)));
        }
        if self.ingress_replication_bgp {
            lines.push(" vxlan ingress-replication protocol bgp".to_string());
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
        let mut vnis: Vec<&Vni> = self.vnis.values().collect();
        vnis.sort_by_key(|v| v.id);
        for vni in vnis {
            let flood: Vec<String> = self.flood_list(vni.id).iter().map(|ip| crate::format_ip(*ip)).collect();
            lines.push(format!(
                " VNI {} vlan {} vrf {} flood {} [{}] encap {} decap {} bum {} mtu-drops {} no-route-drops {} no-arp-drops {} decap-drops {}",
                vni.id,
                vni.vlan.map(|v| v.to_string()).unwrap_or_else(|| "-".to_string()),
                vni.vrf,
                match vni.flood_mode { FloodMode::Static => "static", FloodMode::Evpn => "evpn" },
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
        assert_eq!(b.mac_table.get(&(MacDomain::Vni(100), [0x00, 0x11, 0x22, 0x33, 0x44, 0x55])).map(|e| e.location), Some(MacLocation::Remote(0x0a000002)));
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
        s.add_static_flood(0x0a000002);
        s.vnis.get_mut(&100).unwrap().static_flood_vteps = vec![0x0a000002];
        s.vnis.get_mut(&200).unwrap().static_flood_vteps = vec![0x0a000003];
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
