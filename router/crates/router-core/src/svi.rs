//! SVI / IRB — switched virtual interfaces, both flavours.
//!
//! References:
//! - Arista EOS: `interface Vlan<n>` with `ip address`, `ip virtual-router
//!   address` (VARP, see `varp.rs`), `show interfaces vlan`.
//! - Cisco IOS-XE: on a pure router (ISR/ASR) there is NO
//!   `interface Vlan<n>` — the SVI equivalent is `interface BDI<n>`
//!   (Bridge-Domain Interface) bound to a bridge domain via an EVC
//!   service instance (`service instance <n> ethernet`,
//!   `encapsulation dot1q <vlan>`, `bridge-domain <n>`). Cisco
//!   `interface Vlan` exists only on switching platforms (Catalyst /
//!   ISR with a switch module), so this module ENFORCES the split:
//!   EOS gets `Vlan<n>`, IOS-XE gets `BDI<n>` + EVC, and any attempt
//!   to create the other flavour's form is rejected with an error
//!   (never silently accepted).
//!
//! Pure config/state: an SVI/BDI holds its id, IP, VRF and admin
//! state, and renders `show interfaces vlan` / `show interfaces bdi`
//! data from that state. Forwarding integration (actually routing
//! packets via the SVI/BDI) is the coordinator's job — the RIB
//! connected-route install happens there, not here. No fake
//! neighbours or counters: the interface counters are zero until
//! the dataplane reports real traffic.

use crate::flavour::Flavour;
use crate::format_ip;

/// Which SVI form a flavour uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SviKind {
    /// EOS `interface Vlan<n>`.
    Vlan,
    /// Cisco `interface BDI<n>` + EVC service instance.
    Bdi,
}

impl SviKind {
    /// The SVI kind for a flavour (EOS = Vlan, IOS-XE = BDI).
    pub fn for_flavour(flavour: Flavour) -> Self {
        match flavour {
            Flavour::Eos => SviKind::Vlan,
            Flavour::Iosxe => SviKind::Bdi,
        }
    }
}

/// EVC service-instance binding for a Cisco BDI (IEEE 802.1Q).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvcBinding {
    /// Service instance number on the member interface.
    pub service_instance: u16,
    /// Member interface name, e.g. `GigabitEthernet0/0`.
    pub member_if: String,
    /// 802.1Q VLAN id carried by the EVC.
    pub dot1q_vlan: u16,
    /// Bridge-domain number the BDI is bound to.
    pub bridge_domain: u16,
}

/// One SVI (EOS Vlan) or BDI (Cisco) interface.
#[derive(Clone, Debug)]
pub struct Svi {
    /// The flavour this interface belongs to.
    pub flavour: Flavour,
    /// VLAN id (EOS) or bridge-domain id (Cisco BDI number).
    pub id: u16,
    /// IPv4 address + prefix length, if configured.
    pub ipv4: Option<(u32, u8)>,
    /// IPv6 addresses, if configured.
    pub ipv6: Vec<(u128, u8)>,
    /// VRF name (`"default"` for the global table).
    pub vrf: String,
    /// Administrative state (true = no shutdown).
    pub admin_up: bool,
    /// EVC binding (Cisco BDI only; `None` on EOS Vlan).
    pub evc: Option<EvcBinding>,
    /// Interface description, if configured.
    pub description: Option<String>,
}

impl Svi {
    /// Create an SVI/BDI for the flavour's own kind. Use
    /// [`SviState::add_vlan`] / [`SviState::add_bdi`] instead when
    /// flavour enforcement is required.
    pub fn new(flavour: Flavour, id: u16) -> Self {
        Svi {
            flavour,
            id,
            ipv4: None,
            ipv6: Vec::new(),
            vrf: "default".to_string(),
            admin_up: true,
            evc: None,
            description: None,
        }
    }

    /// The kind of this interface (Vlan on EOS, BDI on IOS-XE).
    pub fn kind(&self) -> SviKind {
        SviKind::for_flavour(self.flavour)
    }

    /// CLI name, e.g. `Vlan10` (EOS) or `BDI10` (IOS-XE).
    pub fn if_name(&self) -> String {
        match self.kind() {
            SviKind::Vlan => format!("Vlan{}", self.id),
            SviKind::Bdi => format!("BDI{}", self.id),
        }
    }

    /// True when the interface is operationally up: admin up AND
    /// (for a BDI) bound to a bridge domain via an EVC. An EOS
    /// Vlan with no member ports in the VLAN is down in real life;
    /// the coordinator reports member presence — here a Vlan with
    /// no IP is still reported admin-up but `oper_up()` stays
    /// false until an address is configured, which is the honest
    /// minimum this state machine can know on its own.
    pub fn oper_up(&self) -> bool {
        if !self.admin_up {
            return false;
        }
        match self.kind() {
            SviKind::Vlan => self.ipv4.is_some() || !self.ipv6.is_empty(),
            SviKind::Bdi => self.evc.is_some(),
        }
    }
}

/// SVI / BDI state for one router.
#[derive(Debug)]
pub struct SviState {
    /// Flavour (drives Vlan vs BDI enforcement).
    pub flavour: Flavour,
    /// All SVI/BDI interfaces.
    pub interfaces: Vec<Svi>,
}

impl Default for SviState {
    fn default() -> Self {
        SviState {
            flavour: Flavour::Eos,
            interfaces: Vec::new(),
        }
    }
}

impl SviState {
    /// Create empty SVI state for a flavour.
    pub fn new(flavour: Flavour) -> Self {
        SviState {
            flavour,
            interfaces: Vec::new(),
        }
    }

    /// Flavours this feature exists on (both, each with its own form).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Create an EOS `interface Vlan<n>`. Rejected on IOS-XE:
    /// a pure ISR/ASR has no `interface Vlan` — use BDI.
    pub fn add_vlan(&mut self, vlan: u16) -> Result<(), String> {
        if self.flavour != Flavour::Eos {
            return Err(
                "interface Vlan is not supported on IOS-XE routers; use interface BDI with an EVC service instance"
                    .to_string(),
            );
        }
        if vlan == 0 || vlan > 4094 {
            return Err(format!("Invalid VLAN id {vlan} (valid range 1-4094)"));
        }
        if self.interfaces.iter().any(|s| s.id == vlan) {
            return Err(format!("Vlan{vlan} already exists"));
        }
        self.interfaces.push(Svi::new(self.flavour, vlan));
        Ok(())
    }

    /// Create a Cisco `interface BDI<n>`. Rejected on EOS:
    /// EOS uses `interface Vlan<n>`, not BDI.
    pub fn add_bdi(&mut self, bdi: u16) -> Result<(), String> {
        if self.flavour != Flavour::Iosxe {
            return Err(
                "interface BDI is not supported on EOS; use interface Vlan".to_string(),
            );
        }
        if bdi == 0 || bdi > 4094 {
            return Err(format!("Invalid bridge-domain id {bdi} (valid range 1-4094)"));
        }
        if self.interfaces.iter().any(|s| s.id == bdi) {
            return Err(format!("BDI{bdi} already exists"));
        }
        self.interfaces.push(Svi::new(self.flavour, bdi));
        Ok(())
    }

    /// Find an SVI/BDI (mutable) by id.
    pub fn get_mut(&mut self, id: u16) -> Option<&mut Svi> {
        self.interfaces.iter_mut().find(|s| s.id == id)
    }

    /// Find an SVI/BDI by id.
    pub fn get(&self, id: u16) -> Option<&Svi> {
        self.interfaces.iter().find(|s| s.id == id)
    }

    /// Bind an EVC service instance to a BDI (IOS-XE only).
    /// The BDI becomes operationally up once bound.
    pub fn bind_evc(&mut self, bdi: u16, evc: EvcBinding) -> Result<(), String> {
        if self.flavour != Flavour::Iosxe {
            return Err("EVC service instances are IOS-XE only".to_string());
        }
        if evc.dot1q_vlan == 0 || evc.dot1q_vlan > 4094 {
            return Err(format!(
                "Invalid dot1q VLAN {} (valid range 1-4094)",
                evc.dot1q_vlan
            ));
        }
        let Some(svi) = self.get_mut(bdi) else {
            return Err(format!("BDI{bdi} does not exist"));
        };
        svi.evc = Some(evc);
        Ok(())
    }

    /// Set the IPv4 address on an SVI/BDI.
    pub fn set_ip(&mut self, id: u16, ip: u32, len: u8) -> Result<(), String> {
        if len > 32 {
            return Err(format!("Invalid prefix length /{len}"));
        }
        let Some(svi) = self.get_mut(id) else {
            return Err(format!("Interface id {id} does not exist"));
        };
        svi.ipv4 = Some((ip, len));
        Ok(())
    }

    /// Remove an SVI/BDI. Returns true when one was removed.
    pub fn remove(&mut self, id: u16) -> bool {
        let before = self.interfaces.len();
        self.interfaces.retain(|s| s.id != id);
        before != self.interfaces.len()
    }

    /// `show interfaces vlan` (EOS) / `show interfaces bdi`
    /// (IOS-XE) lines, from real configured state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for svi in &self.interfaces {
            let oper = if svi.oper_up() { "up" } else { "down" };
            let admin = if svi.admin_up { "up" } else { "administratively down" };
            lines.push(format!(
                "{} is {}, line protocol is {}",
                svi.if_name(),
                admin,
                oper
            ));
            if let Some(desc) = &svi.description {
                lines.push(format!("  Description: {desc}"));
            }
            match svi.ipv4 {
                Some((ip, len)) => lines.push(format!(
                    "  Internet address is {}/{}",
                    format_ip(ip),
                    len
                )),
                None => lines.push("  No Internet address".to_string()),
            }
            if !svi.ipv6.is_empty() {
                lines.push(format!("  IPv6 addresses: {}", svi.ipv6.len()));
            }
            lines.push(format!("  VRF: {}", svi.vrf));
            if let Some(evc) = &svi.evc {
                lines.push(format!(
                    "  EVC service instance {} on {} dot1q {} bridge-domain {}",
                    evc.service_instance, evc.member_if, evc.dot1q_vlan, evc.bridge_domain
                ));
            }
        }
        if lines.is_empty() {
            lines.push("No SVI/BDI interfaces configured".to_string());
        }
        lines
    }

    /// `show running-config` lines for the SVI/BDI section.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for svi in &self.interfaces {
            lines.push(format!("interface {}", svi.if_name()));
            if let Some(desc) = &svi.description {
                lines.push(format!("   description {desc}"));
            }
            if let Some((ip, len)) = svi.ipv4 {
                match self.flavour {
                    Flavour::Eos => {
                        lines.push(format!("   ip address {}/{}", format_ip(ip), len));
                    }
                    Flavour::Iosxe => {
                        lines.push(format!(
                            "   ip address {} {}",
                            format_ip(ip),
                            crate::portchannel::mask_string(len)
                        ));
                    }
                }
            }
            if svi.vrf != "default" {
                match self.flavour {
                    Flavour::Eos => lines.push(format!("   vrf {}", svi.vrf)),
                    Flavour::Iosxe => {
                        lines.push(format!("   vrf forwarding {}", svi.vrf));
                    }
                }
            }
            if !svi.admin_up {
                lines.push("   shutdown".to_string());
            }
            lines.push("!".to_string());
            if let Some(evc) = &svi.evc {
                lines.push(format!("interface {}", evc.member_if));
                lines.push(format!(
                    "   service instance {} ethernet",
                    evc.service_instance
                ));
                lines.push(format!("      encapsulation dot1q {}", evc.dot1q_vlan));
                lines.push(format!("      bridge-domain {}", evc.bridge_domain));
                lines.push("!".to_string());
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eos_vlan_create_set_ip_show_save() {
        let mut st = SviState::new(Flavour::Eos);
        st.add_vlan(10).unwrap();
        assert!(st.add_vlan(10).is_err());
        assert!(st.add_vlan(0).is_err());
        assert!(st.add_vlan(4095).is_err());
        st.set_ip(10, crate::parse_ip("192.168.10.1").unwrap(), 24)
            .unwrap();
        let svi = st.get(10).unwrap();
        assert_eq!(svi.if_name(), "Vlan10");
        assert!(svi.oper_up());
        let show = st.show_lines().join("\n");
        assert!(show.contains("Vlan10 is up, line protocol is up"));
        assert!(show.contains("192.168.10.1/24"));
        let save = st.save_lines().join("\n");
        assert!(save.contains("interface Vlan10"));
        assert!(save.contains("ip address 192.168.10.1/24"));
    }

    #[test]
    fn eos_vlan_without_ip_is_not_oper_up() {
        let mut st = SviState::new(Flavour::Eos);
        st.add_vlan(20).unwrap();
        assert!(!st.get(20).unwrap().oper_up());
        assert!(st.show_lines().join("\n").contains("No Internet address"));
    }

    #[test]
    fn iosxe_vlan_rejected_bdi_required() {
        let mut st = SviState::new(Flavour::Iosxe);
        let err = st.add_vlan(10).unwrap_err();
        assert!(err.contains("BDI"), "{err}");
        st.add_bdi(10).unwrap();
        assert_eq!(st.get(10).unwrap().if_name(), "BDI10");
        // BDI is down until an EVC binds it.
        assert!(!st.get(10).unwrap().oper_up());
        st.bind_evc(
            10,
            EvcBinding {
                service_instance: 1,
                member_if: "GigabitEthernet0/0".to_string(),
                dot1q_vlan: 10,
                bridge_domain: 10,
            },
        )
        .unwrap();
        assert!(st.get(10).unwrap().oper_up());
        let save = st.save_lines().join("\n");
        assert!(save.contains("interface BDI10"));
        assert!(save.contains("service instance 1 ethernet"));
        assert!(save.contains("encapsulation dot1q 10"));
        assert!(save.contains("bridge-domain 10"));
    }

    #[test]
    fn eos_bdi_rejected_and_evc_rejected() {
        let mut st = SviState::new(Flavour::Eos);
        assert!(st.add_bdi(10).is_err());
        assert!(st
            .bind_evc(
                10,
                EvcBinding {
                    service_instance: 1,
                    member_if: "Ethernet1".to_string(),
                    dot1q_vlan: 10,
                    bridge_domain: 10,
                }
            )
            .is_err());
    }

    #[test]
    fn bdi_evc_validation() {
        let mut st = SviState::new(Flavour::Iosxe);
        st.add_bdi(10).unwrap();
        assert!(st
            .bind_evc(
                10,
                EvcBinding {
                    service_instance: 1,
                    member_if: "GigabitEthernet0/0".to_string(),
                    dot1q_vlan: 4095,
                    bridge_domain: 10,
                }
            )
            .is_err());
        assert!(st
            .bind_evc(
                99,
                EvcBinding {
                    service_instance: 1,
                    member_if: "GigabitEthernet0/0".to_string(),
                    dot1q_vlan: 10,
                    bridge_domain: 10,
                }
            )
            .is_err());
    }

    #[test]
    fn svi_remove_and_empty_show() {
        let mut st = SviState::new(Flavour::Eos);
        assert!(st.show_lines().join("\n").contains("No SVI/BDI"));
        st.add_vlan(5).unwrap();
        assert!(st.remove(5));
        assert!(!st.remove(5));
        assert!(st.set_ip(5, 0, 24).is_err());
    }

    #[test]
    fn svi_kind_per_flavour() {
        assert_eq!(SviKind::for_flavour(Flavour::Eos), SviKind::Vlan);
        assert_eq!(SviKind::for_flavour(Flavour::Iosxe), SviKind::Bdi);
    }
}
