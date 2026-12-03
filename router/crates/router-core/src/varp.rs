//! VARP — Virtual-Address Redundancy Protocol (Arista-proprietary).
//!
//! References:
//! - Arista EOS VARP: `ip address virtual <vip>/<len>` (primary
//!   plus secondary virtual addresses) on an interface, `ipv6
//!   address virtual <vip>/<len>`, and the global
//!   `ip virtual-router mac-address mlag-peer | <mac>` setting.
//!   VARP is active-active anycast: EVERY router configured with
//!   the same virtual IP answers ARP for it at the same time, all
//!   using the same shared virtual MAC, so hosts' traffic is spread
//!   across all VARP routers and there is no election, no standby,
//!   and no takeover. A router that activates a virtual address
//!   sends a gratuitous ARP for it so neighbours learn the
//!   VIP -> virtual-MAC binding.
//! - Default virtual MAC: Arista documents the VARP virtual MAC as
//!   `00:1c:73:xx:xx:xx`, where the last three octets are derived
//!   from the virtual IP address. This implementation derives it
//!   exactly that way (last three octets of the primary virtual
//!   IPv4 address) unless a global virtual-router MAC is
//!   configured, which overrides it. The derivation is labelled
//!   here because the v1 research did not re-verify it against an
//!   arista.com page in this build.
//!
//! FLAVOUR GATE: VARP is Arista-proprietary and NOT-FOUND on Cisco
//! IOS-XE. [`VarpState::flavours`] returns EOS only; the registry
//! and CLI must enforce the gate at integration.
//!
//! REAL only: a virtual address is Active only after
//! [`VarpState::activate`] is called with a real interface-up input
//! (the coordinator calls it from real link state), and the
//! gratuitous ARP is emitted exactly once per activation. There is
//! no election and no peer protocol — VARP has no hellos — so state
//! changes only on real configuration / link inputs. ARP answers
//! come from [`VarpState::arp_reply_mac`], which returns the shared
//! virtual MAC only for a virtual address that is currently Active.

use std::time::Instant;

use crate::flavour::Flavour;
use crate::{format_ip, OutFrame};

/// Flavours VARP exists on: EOS only (NOT-FOUND on Cisco IOS-XE).
pub const VARP_FLAVOURS: &[Flavour] = &[Flavour::Eos];

/// VARP virtual-MAC OUI (Arista): `00:1c:73`.
pub const VARP_MAC_PREFIX: [u8; 3] = [0x00, 0x1c, 0x73];

/// State of one virtual address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VarpAddrState {
    /// Configured but the interface is down / not activated.
    Inactive,
    /// Active: this router answers ARP for the address with the
    /// shared virtual MAC.
    Active,
}

impl VarpAddrState {
    /// Human-readable state name for `show` output.
    pub fn name(self) -> &'static str {
        match self {
            VarpAddrState::Inactive => "Inactive",
            VarpAddrState::Active => "Active",
        }
    }
}

/// One virtual address (IPv4 primary/secondary, or IPv6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarpAddress {
    /// IPv4 virtual address (host-order `u32`), if this is an IPv4
    /// virtual address.
    pub ipv4: Option<u32>,
    /// IPv4 prefix length, when `ipv4` is set.
    pub ipv4_len: u8,
    /// IPv6 virtual address, if this is an IPv6 virtual address.
    pub ipv6: Option<u128>,
    /// IPv6 prefix length, when `ipv6` is set.
    pub ipv6_len: u8,
    /// True for a secondary virtual address (`ip address virtual
    /// secondary` / additional `ipv6 address virtual` line).
    pub secondary: bool,
    /// Current state.
    pub state: VarpAddrState,
    /// True once the activation gratuitous ARP has been emitted for
    /// the current activation (re-armed on deactivation).
    pub garp_sent: bool,
}

impl VarpAddress {
    /// Create an IPv4 virtual address.
    pub fn v4(ip: u32, len: u8, secondary: bool) -> Self {
        VarpAddress {
            ipv4: Some(ip),
            ipv4_len: len,
            ipv6: None,
            ipv6_len: 0,
            secondary,
            state: VarpAddrState::Inactive,
            garp_sent: false,
        }
    }

    /// Create an IPv6 virtual address.
    pub fn v6(ip: u128, len: u8, secondary: bool) -> Self {
        VarpAddress {
            ipv4: None,
            ipv4_len: 0,
            ipv6: Some(ip),
            ipv6_len: len,
            secondary,
            state: VarpAddrState::Inactive,
            garp_sent: false,
        }
    }

    /// Human-readable address for `show` output.
    pub fn display(&self) -> String {
        match (self.ipv4, self.ipv6) {
            (Some(ip), _) => format!("{}/{}", format_ip(ip), self.ipv4_len),
            (_, Some(ip)) => format!("{:x}/{}", ip, self.ipv6_len),
            _ => "none".to_string(),
        }
    }
}

/// One interface's VARP configuration.
#[derive(Clone, Debug)]
pub struct VarpInterface {
    /// Interface index (1-based).
    pub if_index: usize,
    /// Virtual addresses on this interface.
    pub addresses: Vec<VarpAddress>,
    /// Real interface link state (set by the coordinator from real
    /// link polling). Virtual addresses activate only while up.
    pub link_up: bool,
}

impl VarpInterface {
    /// Create VARP state for an interface (link down initially).
    pub fn new(if_index: usize) -> Self {
        VarpInterface {
            if_index,
            addresses: Vec::new(),
            link_up: false,
        }
    }

    /// Add an IPv4 virtual address (replaces the same address).
    /// Returns true if the address was newly added.
    pub fn add_v4(&mut self, ip: u32, len: u8, secondary: bool) -> bool {
        if self
            .addresses
            .iter()
            .any(|a| a.ipv4 == Some(ip) && a.ipv4_len == len)
        {
            return false;
        }
        self.addresses.push(VarpAddress::v4(ip, len, secondary));
        true
    }

    /// Add an IPv6 virtual address (replaces the same address).
    /// Returns true if the address was newly added.
    pub fn add_v6(&mut self, ip: u128, len: u8, secondary: bool) -> bool {
        if self
            .addresses
            .iter()
            .any(|a| a.ipv6 == Some(ip) && a.ipv6_len == len)
        {
            return false;
        }
        self.addresses.push(VarpAddress::v6(ip, len, secondary));
        true
    }

    /// Remove an IPv4 virtual address. Returns true if one was removed.
    pub fn remove_v4(&mut self, ip: u32) -> bool {
        let before = self.addresses.len();
        self.addresses.retain(|a| a.ipv4 != Some(ip));
        before != self.addresses.len()
    }

    /// Remove an IPv6 virtual address. Returns true if one was removed.
    pub fn remove_v6(&mut self, ip: u128) -> bool {
        let before = self.addresses.len();
        self.addresses.retain(|a| a.ipv6 != Some(ip));
        before != self.addresses.len()
    }

    /// Primary (first non-secondary) IPv4 virtual address, if any.
    pub fn primary_v4(&self) -> Option<u32> {
        self.addresses
            .iter()
            .find(|a| a.ipv4.is_some() && !a.secondary)
            .and_then(|a| a.ipv4)
    }
}

/// VARP state for one router.
#[derive(Debug, Default)]
pub struct VarpState {
    /// Per-interface VARP configuration.
    pub interfaces: Vec<VarpInterface>,
    /// Global virtual-router MAC (`ip virtual-router mac-address`),
    /// overriding the derived default when set.
    pub global_mac: Option<[u8; 6]>,
    /// Gratuitous ARPs emitted (activations).
    pub garp_count: u64,
}

impl VarpState {
    /// Create empty VARP state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours VARP exists on: EOS only (NOT-FOUND on IOS-XE).
    pub fn flavours() -> &'static [Flavour] {
        VARP_FLAVOURS
    }

    /// Find an interface's VARP state (mutable), creating it when
    /// missing.
    pub fn interface_mut(&mut self, if_index: usize) -> &mut VarpInterface {
        if !self.interfaces.iter().any(|i| i.if_index == if_index) {
            self.interfaces.push(VarpInterface::new(if_index));
        }
        self.interfaces
            .iter_mut()
            .find(|i| i.if_index == if_index)
            .expect("just inserted")
    }

    /// Find an interface's VARP state (shared).
    pub fn interface(&self, if_index: usize) -> Option<&VarpInterface> {
        self.interfaces.iter().find(|i| i.if_index == if_index)
    }

    /// Set the global virtual-router MAC address
    /// (`ip virtual-router mac-address <mac>`). Pass `None` to clear
    /// it (back to the derived default).
    pub fn set_global_mac(&mut self, mac: Option<[u8; 6]>) {
        self.global_mac = mac;
    }

    /// The shared virtual MAC for an interface: the configured
    /// global virtual-router MAC when set, else the derived default
    /// `00:1c:73:xx:xx:xx` from the interface's primary virtual
    /// IPv4 address (last three octets), else the Arista fallback
    /// `00:1c:73:00:00:01` when the interface has no IPv4 virtual
    /// address yet.
    pub fn virtual_mac(&self, if_index: usize) -> [u8; 6] {
        if let Some(mac) = self.global_mac {
            return mac;
        }
        match self.interface(if_index).and_then(|i| i.primary_v4()) {
            Some(vip) => {
                let b = vip.to_be_bytes();
                [0x00, 0x1c, 0x73, b[1], b[2], b[3]]
            }
            None => [0x00, 0x1c, 0x73, 0x00, 0x00, 0x01],
        }
    }

    /// Set real link state for an interface. A link-up transition
    /// activates that interface's virtual addresses (emitting their
    /// gratuitous ARPs); a link-down transition deactivates them.
    /// Outbound frames are appended to `out`.
    pub fn set_link_up(&mut self, if_index: usize, up: bool, out: &mut Vec<OutFrame>) {
        let vmac = self.virtual_mac(if_index);
        let iface = self.interface_mut(if_index);
        if iface.link_up == up {
            return;
        }
        iface.link_up = up;
        if up {
            for a in iface.addresses.iter_mut() {
                a.state = VarpAddrState::Active;
                a.garp_sent = false;
            }
            // Emit one gratuitous ARP per active IPv4 virtual
            // address (IPv6 uses ND; no ARP frame exists for it).
            let vips: Vec<u32> = iface
                .addresses
                .iter()
                .filter_map(|a| a.ipv4)
                .collect();
            for a in iface.addresses.iter_mut() {
                if a.ipv4.is_some() {
                    a.garp_sent = true;
                }
            }
            let n = vips.len() as u64;
            for vip in vips {
                out.push(OutFrame {
                    port: if_index,
                    frame: crate::ha::build_gratuitous_arp(vip, vmac),
                });
            }
            self.garp_count += n;
        } else {
            for a in iface.addresses.iter_mut() {
                a.state = VarpAddrState::Inactive;
                a.garp_sent = false;
            }
        }
    }

    /// Activate one interface's virtual addresses (same effect as a
    /// link-up transition; the coordinator calls this when the
    /// interface is already up and a new virtual address is added).
    /// Outbound frames are appended to `out`.
    pub fn activate(&mut self, if_index: usize, out: &mut Vec<OutFrame>) {
        let vmac = self.virtual_mac(if_index);
        let iface = self.interface_mut(if_index);
        if !iface.link_up {
            return;
        }
        let mut vips: Vec<u32> = Vec::new();
        for a in iface.addresses.iter_mut() {
            if a.state == VarpAddrState::Active && a.garp_sent {
                continue;
            }
            a.state = VarpAddrState::Active;
            if let Some(vip) = a.ipv4 {
                vips.push(vip);
                a.garp_sent = true;
            }
        }
        let n = vips.len() as u64;
        for vip in vips {
            out.push(OutFrame {
                port: if_index,
                frame: crate::ha::build_gratuitous_arp(vip, vmac),
            });
        }
        self.garp_count += n;
    }

    /// Deactivate one interface's virtual addresses (link-down
    /// equivalent without touching link state).
    pub fn deactivate(&mut self, if_index: usize) {
        if let Some(iface) = self.interfaces.iter_mut().find(|i| i.if_index == if_index) {
            for a in iface.addresses.iter_mut() {
                a.state = VarpAddrState::Inactive;
                a.garp_sent = false;
            }
        }
    }

    /// The virtual MAC to answer an ARP request for `target_ip`
    /// with, or `None` when `target_ip` is not an Active virtual
    /// address on `if_index`. The coordinator calls this from real
    /// ARP handling; VARP answers for every Active virtual address
    /// (active-active anycast — no election, no standby).
    pub fn arp_reply_mac(&self, if_index: usize, target_ip: u32) -> Option<[u8; 6]> {
        let iface = self.interface(if_index)?;
        let found = iface
            .addresses
            .iter()
            .any(|a| a.ipv4 == Some(target_ip) && a.state == VarpAddrState::Active);
        if found {
            Some(self.virtual_mac(if_index))
        } else {
            None
        }
    }

    /// The virtual MAC to answer a Neighbor Solicitation for
    /// `target_ip` (IPv6) with, or `None` when it is not an Active
    /// IPv6 virtual address on `if_index`.
    pub fn nd_reply_mac(&self, if_index: usize, target_ip: u128) -> Option<[u8; 6]> {
        let iface = self.interface(if_index)?;
        let found = iface
            .addresses
            .iter()
            .any(|a| a.ipv6 == Some(target_ip) && a.state == VarpAddrState::Active);
        if found {
            Some(self.virtual_mac(if_index))
        } else {
            None
        }
    }

    /// True when `ip` is an Active virtual address on `if_index`.
    pub fn is_virtual_ip(&self, if_index: usize, ip: u32) -> bool {
        self.arp_reply_mac(if_index, ip).is_some()
    }

    /// Tick: VARP has no timers of its own (no hellos, no election),
    /// so this is a no-op kept for the module contract; activation
    /// work happens in [`VarpState::set_link_up`] /
    /// [`VarpState::activate`]. The `out` vector is left untouched.
    pub fn tick(&mut self, _now: Instant, _out: &mut Vec<OutFrame>) {}

    /// Send outbound VARP frames through the dataplane `Io`.
    pub fn send_out(io: &crate::dataplane::Io, out: &[OutFrame]) {
        for f in out {
            io.send(f.port, &f.frame);
        }
    }

    /// `show ip virtual-router` lines, from real state only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for iface in &self.interfaces {
            let vmac = self.virtual_mac(iface.if_index);
            lines.push(format!(
                "Interface {}: virtual MAC {}, link {}",
                iface.if_index,
                crate::format_mac(vmac),
                if iface.link_up { "up" } else { "down" }
            ));
            for a in &iface.addresses {
                lines.push(format!(
                    "  virtual address {} ({}): state {}",
                    a.display(),
                    if a.secondary { "secondary" } else { "primary" },
                    a.state.name()
                ));
            }
        }
        if lines.is_empty() {
            lines.push("No VARP virtual addresses configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (VARP section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(mac) = self.global_mac {
            lines.push(format!(
                "! ip virtual-router mac-address {}",
                crate::format_mac(mac)
            ));
        }
        for iface in &self.interfaces {
            for a in &iface.addresses {
                if let Some(ip) = a.ipv4 {
                    lines.push(format!(
                        "! interface {}: ip address virtual {}/{}",
                        iface.if_index,
                        format_ip(ip),
                        a.ipv4_len
                    ));
                }
                if let Some(ip) = a.ipv6 {
                    lines.push(format!(
                        "! interface {}: ipv6 address virtual {:x}/{}",
                        iface.if_index,
                        ip,
                        a.ipv6_len
                    ));
                }
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse_ip;
    use std::time::Instant;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    #[test]
    fn flavours_eos_only_and_default_mac_derivation() {
        assert_eq!(VarpState::flavours(), &[Flavour::Eos]);
        let mut st = VarpState::new();
        st.interface_mut(1).add_v4(ip("10.0.0.254"), 24, false);
        // Derived default: 00:1c:73 + last three octets of 10.0.0.254.
        assert_eq!(st.virtual_mac(1), [0x00, 0x1c, 0x73, 0x00, 0x00, 0xfe]);
        // Global override wins over the derivation.
        st.set_global_mac(Some([0x00, 0x1c, 0x73, 0xaa, 0xbb, 0xcc]));
        assert_eq!(st.virtual_mac(1), [0x00, 0x1c, 0x73, 0xaa, 0xbb, 0xcc]);
        st.set_global_mac(None);
        assert_eq!(st.virtual_mac(1), [0x00, 0x1c, 0x73, 0x00, 0x00, 0xfe]);
        // No virtual address yet: fallback MAC.
        let empty = VarpState::new();
        assert_eq!(empty.virtual_mac(1), [0x00, 0x1c, 0x73, 0x00, 0x00, 0x01]);
    }

    #[test]
    fn two_varp_routers_both_active_same_vip_anycast() {
        let mut a = VarpState::new();
        let mut b = VarpState::new();
        for st in [&mut a, &mut b] {
            st.interface_mut(1).add_v4(ip("10.0.0.254"), 24, false);
            st.interface_mut(1).add_v4(ip("10.0.0.253"), 24, true);
            st.interface_mut(1)
                .add_v6(0x20010db8000000000000000000000001, 64, false);
        }
        // Both inactive before the link comes up: neither answers ARP.
        assert!(a.arp_reply_mac(1, ip("10.0.0.254")).is_none());
        assert!(b.arp_reply_mac(1, ip("10.0.0.254")).is_none());
        // Link up on both: BOTH become Active (active-active anycast
        // — no election, no standby) and both GARP the VIP.
        let mut out_a = Vec::new();
        let mut out_b = Vec::new();
        a.set_link_up(1, true, &mut out_a);
        b.set_link_up(1, true, &mut out_b);
        assert_eq!(a.arp_reply_mac(1, ip("10.0.0.254")), Some([0x00, 0x1c, 0x73, 0x00, 0x00, 0xfe]));
        assert_eq!(b.arp_reply_mac(1, ip("10.0.0.254")), Some([0x00, 0x1c, 0x73, 0x00, 0x00, 0xfe]));
        // Same VIP, same virtual MAC on both routers: anycast.
        assert_eq!(
            a.arp_reply_mac(1, ip("10.0.0.254")),
            b.arp_reply_mac(1, ip("10.0.0.254"))
        );
        // Secondary VIP is answered too; an unconfigured IP is not.
        assert!(a.arp_reply_mac(1, ip("10.0.0.253")).is_some());
        assert!(a.arp_reply_mac(1, ip("10.0.0.200")).is_none());
        // IPv6 virtual address answers ND with the same MAC.
        assert_eq!(
            a.nd_reply_mac(1, 0x20010db8000000000000000000000001),
            Some([0x00, 0x1c, 0x73, 0x00, 0x00, 0xfe])
        );
        // Each router emitted one GARP per IPv4 virtual address.
        assert_eq!(out_a.len(), 2);
        assert_eq!(out_b.len(), 2);
        for f in &out_a {
            let (smac, sip, tip) = crate::ha::parse_gratuitous_arp(&f.frame).unwrap();
            assert_eq!(smac, [0x00, 0x1c, 0x73, 0x00, 0x00, 0xfe]);
            assert_eq!(sip, tip);
            assert!(sip == ip("10.0.0.254") || sip == ip("10.0.0.253"));
        }
        assert_eq!(a.garp_count, 2);
    }

    #[test]
    fn link_down_deactivates_and_reactivation_regarps() {
        let mut st = VarpState::new();
        st.interface_mut(1).add_v4(ip("10.0.0.254"), 24, false);
        let mut out = Vec::new();
        st.set_link_up(1, true, &mut out);
        assert!(st.arp_reply_mac(1, ip("10.0.0.254")).is_some());
        assert_eq!(out.len(), 1);
        st.set_link_up(1, false, &mut out);
        assert!(st.arp_reply_mac(1, ip("10.0.0.254")).is_none());
        assert_eq!(
            st.interface(1).unwrap().addresses[0].state,
            VarpAddrState::Inactive
        );
        // Link back up: active again, and a fresh GARP is emitted.
        out.clear();
        st.set_link_up(1, true, &mut out);
        assert!(st.arp_reply_mac(1, ip("10.0.0.254")).is_some());
        assert_eq!(out.len(), 1);
        assert_eq!(st.garp_count, 2);
    }

    #[test]
    fn activate_after_adding_address_while_up() {
        let mut st = VarpState::new();
        let mut out = Vec::new();
        st.set_link_up(1, true, &mut out);
        assert!(out.is_empty(), "nothing configured yet");
        st.interface_mut(1).add_v4(ip("10.0.0.254"), 24, false);
        // New address added while up: still Inactive until activate().
        assert!(st.arp_reply_mac(1, ip("10.0.0.254")).is_none());
        st.activate(1, &mut out);
        assert!(st.arp_reply_mac(1, ip("10.0.0.254")).is_some());
        assert_eq!(out.len(), 1);
        // Second activate() is a no-op (GARP already sent).
        out.clear();
        st.activate(1, &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn add_remove_and_save_lines() {
        let mut st = VarpState::new();
        let iface = st.interface_mut(1);
        assert!(iface.add_v4(ip("10.0.0.254"), 24, false));
        assert!(!iface.add_v4(ip("10.0.0.254"), 24, false), "duplicate");
        assert!(iface.add_v6(0x20010db8000000000000000000000001, 64, false));
        assert!(st.interface_mut(1).remove_v4(ip("10.0.0.254")));
        assert!(!st.interface_mut(1).remove_v4(ip("10.0.0.254")));
        let save = st.save_lines().join("\n");
        assert!(save.contains("ipv6 address virtual"));
        assert!(!save.contains("10.0.0.254"));
        let mut out = Vec::new();
        st.set_link_up(1, true, &mut out);
        let show = st.show_lines().join("\n");
        assert!(show.contains("virtual MAC"));
        assert!(show.contains("Active"));
        // tick is a contract no-op.
        st.tick(Instant::now(), &mut out);
    }
}
