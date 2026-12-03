//! IP Source Guard (+ DHCP snooping, DAI) (Phase 2, worker W7),
//! both flavours for the engine.
//!
//! References:
//! - Cisco IOS XE: DHCP snooping (`ip dhcp snooping`, `ip dhcp
//!   snooping vlan <n>`, `ip dhcp snooping trust` on trusted
//!   ports) builds a binding database from real DHCP ACKs;
//!   `ip verify source [port-security]` (`ip verify source
//!   vlan dhcp-snooping [port-security]`) drops packets whose
//!   source IP (and, with `port-security`, source MAC) has no
//!   binding for the ingress port; Dynamic ARP Inspection (`ip
//!   arp inspection vlan <n>`, `ip arp inspection trust`)
//!   validates ARP packets against the same binding database
//!   (RFC 826 ARP, Cisco DAI: sender IP/MAC must match a binding
//!   for the ingress port/VLAN).
//! - Arista EOS: the engine is shared (the binding database,
//!   source verification and ARP validation are flavour-neutral
//!   state machines). **The EOS CLI for IP locking was
//!   UNVERIFIED in v1 research, so the EOS CLI for this feature
//!   stays NOT IMPLEMENTED with that reason; only the engine is
//!   delivered here.** The coordinator gates the CLI per flavour.
//!
//! REAL only: bindings are learned ONLY via
//! [`IpsgState::learn_binding`], which the coordinator calls
//! with the fields of a real DHCP ACK it actually received (the
//! module never synthesises a binding from configuration).
//! [`IpsgState::verify_source`] and [`IpsgState::validate_arp`]
//! consult only those real bindings. Expired bindings are
//! pruned by [`IpsgState::tick`].

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::flavour::Flavour;
use crate::format_ip;
use crate::packet::format_mac;

/// Flavours this engine exists on: both. (The EOS *CLI* for this
/// feature stays NI — see the module header.)
pub fn flavours() -> &'static [Flavour] {
    &[Flavour::Eos, Flavour::Iosxe]
}

/// One DHCP snooping binding: a leased (IP, MAC) on one port/VLAN.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnoopingBinding {
    /// Leased IPv4 address, host-order `u32`.
    pub ip: u32,
    /// Client MAC address.
    pub mac: [u8; 6],
    /// Interface index (1-based) the lease was seen on.
    pub if_index: usize,
    /// VLAN the lease was seen on.
    pub vlan: u16,
    /// True when this binding was configured statically (`ip source
    /// binding ...`) rather than learned from a DHCP ACK. Static
    /// bindings are persisted in the running-config; dynamic ones
    /// are not (they are re-learned from DHCP traffic).
    pub static_binding: bool,
    /// Instant the lease expires (from the DHCP ACK's lease time).
    pub expires: Instant,
}

impl SnoopingBinding {
    /// True when the binding is still live at `now`.
    pub fn is_live(&self, now: Instant) -> bool {
        self.expires > now
    }
}

/// Why a packet failed source verification or ARP validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpsgDropReason {
    /// No binding exists for the source IP.
    NoBinding,
    /// A binding exists for the source IP but on a different
    /// interface (or VLAN).
    WrongPort,
    /// A binding exists but the MAC does not match (port-security
    /// / DAI MAC check).
    MacMismatch,
    /// The binding exists but has expired.
    Expired,
}

/// Outcome of a source-guard / DAI check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpsgVerdict {
    /// The packet passes.
    Pass,
    /// The packet is dropped, for the given reason.
    Drop(IpsgDropReason),
}

impl IpsgVerdict {
    /// True when the packet passes.
    pub fn passes(self) -> bool {
        self == IpsgVerdict::Pass
    }
}

/// IP Source Guard + DHCP snooping + DAI state for one router.
#[derive(Debug, Default)]
pub struct IpsgState {
    /// DHCP snooping bindings, keyed by leased IP.
    pub bindings: HashMap<u32, SnoopingBinding>,
    /// Interfaces trusted for DHCP snooping / DAI (uplinks to the
    /// DHCP server / trusted ARP sources). Trusted ports are never
    /// validated.
    pub trusted: HashSet<usize>,
    /// VLANs with DHCP snooping enabled.
    pub snooping_vlans: HashSet<u16>,
    /// Interfaces with `ip verify source` enabled; the value is
    /// whether `port-security` (MAC check) is also on.
    pub verify_source: HashMap<usize, bool>,
    /// VLANs with DAI enabled.
    pub dai_vlans: HashSet<u16>,
    /// Real bindings learned (all time).
    pub learned_total: u64,
    /// Real bindings expired (all time).
    pub expired_total: u64,
    /// Real packets that passed source verification.
    pub verify_passed: u64,
    /// Real packets dropped by source verification.
    pub verify_dropped: u64,
    /// Real ARP packets that passed DAI.
    pub dai_passed: u64,
    /// Real ARP packets dropped by DAI.
    pub dai_dropped: u64,
}

impl IpsgState {
    /// Create empty IPSG state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable DHCP snooping on VLAN `vlan`.
    pub fn enable_snooping_vlan(&mut self, vlan: u16) {
        self.snooping_vlans.insert(vlan);
    }

    /// Disable DHCP snooping on VLAN `vlan`.
    pub fn disable_snooping_vlan(&mut self, vlan: u16) {
        self.snooping_vlans.remove(&vlan);
    }

    /// Enable DAI on VLAN `vlan`.
    pub fn enable_dai_vlan(&mut self, vlan: u16) {
        self.dai_vlans.insert(vlan);
    }

    /// Disable DAI on VLAN `vlan`.
    pub fn disable_dai_vlan(&mut self, vlan: u16) {
        self.dai_vlans.remove(&vlan);
    }

    /// Mark interface `if_index` trusted (DHCP snooping + DAI).
    pub fn trust(&mut self, if_index: usize) {
        self.trusted.insert(if_index);
    }

    /// Mark interface `if_index` untrusted.
    pub fn untrust(&mut self, if_index: usize) {
        self.trusted.remove(&if_index);
    }

    /// Enable `ip verify source` on interface `if_index`;
    /// `port_security` adds the source-MAC check.
    pub fn enable_verify_source(&mut self, if_index: usize, port_security: bool) {
        self.verify_source.insert(if_index, port_security);
    }

    /// Disable `ip verify source` on interface `if_index`.
    /// Returns true if it was enabled.
    pub fn disable_verify_source(&mut self, if_index: usize) -> bool {
        self.verify_source.remove(&if_index).is_some()
    }

    /// Learn a binding from a real DHCP ACK: the coordinator
    /// passes the ACK's leased IP, client MAC, ingress interface,
    /// VLAN and lease expiry (ACK time + lease time). A binding
    /// for the same IP is replaced (renewal / new lease). Does
    /// nothing when DHCP snooping is not enabled on the VLAN —
    /// snooping only learns on snooped VLANs.
    pub fn learn_binding(
        &mut self,
        ip: u32,
        mac: [u8; 6],
        if_index: usize,
        vlan: u16,
        lease_expiry: Instant,
    ) {
        if !self.snooping_vlans.contains(&vlan) {
            return;
        }
        let is_new = !self.bindings.contains_key(&ip);
        self.bindings.insert(
            ip,
            SnoopingBinding {
                ip,
                mac,
                if_index,
                vlan,
                static_binding: false,
                expires: lease_expiry,
            },
        );
        if is_new {
            self.learned_total += 1;
        }
    }

    /// Record a static binding (`ip source binding <ip> <mac> vlan
    /// <n> interface <if>`): a 1-year lease (effectively permanent
    /// for a lab router) flagged `static_binding`, so the save path
    /// persists it while dynamic bindings stay runtime-only. Does
    /// nothing when DHCP snooping is not enabled on the VLAN.
    pub fn learn_static_binding(&mut self, ip: u32, mac: [u8; 6], if_index: usize, vlan: u16) {
        if !self.snooping_vlans.contains(&vlan) {
            return;
        }
        let is_new = !self.bindings.contains_key(&ip);
        self.bindings.insert(
            ip,
            SnoopingBinding {
                ip,
                mac,
                if_index,
                vlan,
                static_binding: true,
                expires: Instant::now() + Duration::from_secs(365 * 86_400),
            },
        );
        if is_new {
            self.learned_total += 1;
        }
    }

    /// Remove the binding for `ip` (manual clear). Returns true
    /// if one was present.
    pub fn remove_binding(&mut self, ip: u32) -> bool {
        self.bindings.remove(&ip).is_some()
    }

    /// Look up the live binding for `ip` at `now` (`None` when
    /// there is none or it has expired).
    pub fn binding_for(&self, ip: u32, now: Instant) -> Option<&SnoopingBinding> {
        self.bindings.get(&ip).filter(|b| b.is_live(now))
    }

    /// Remove expired bindings. Returns the number removed.
    pub fn prune(&mut self, now: Instant) -> usize {
        let before = self.bindings.len();
        self.bindings.retain(|_, b| b.is_live(now));
        let removed = before - self.bindings.len();
        self.expired_total += removed as u64;
        removed
    }

    /// Timer tick: expire bindings.
    pub fn tick(&mut self, now: Instant) -> usize {
        self.prune(now)
    }

    /// Verify the source of a real packet arriving on interface
    /// `if_index` in VLAN `vlan`: `ip verify source
    /// [port-security]`. Passes when the interface has no
    /// verify-source configured, when it is trusted, or when a
    /// live binding exists for `src_ip` on this interface/VLAN
    /// (and, with `port-security`, the binding's MAC matches
    /// `src_mac`). Counters move only on real evaluations.
    pub fn verify_source(
        &mut self,
        if_index: usize,
        vlan: u16,
        src_ip: u32,
        src_mac: [u8; 6],
        now: Instant,
    ) -> IpsgVerdict {
        let Some(port_security) = self.verify_source.get(&if_index).copied() else {
            self.verify_passed += 1;
            return IpsgVerdict::Pass;
        };
        if self.trusted.contains(&if_index) {
            self.verify_passed += 1;
            return IpsgVerdict::Pass;
        }
        let verdict = match self.bindings.get(&src_ip) {
            None => IpsgVerdict::Drop(IpsgDropReason::NoBinding),
            Some(b) => {
                if !b.is_live(now) {
                    IpsgVerdict::Drop(IpsgDropReason::Expired)
                } else if b.if_index != if_index || b.vlan != vlan {
                    IpsgVerdict::Drop(IpsgDropReason::WrongPort)
                } else if port_security && b.mac != src_mac {
                    IpsgVerdict::Drop(IpsgDropReason::MacMismatch)
                } else {
                    IpsgVerdict::Pass
                }
            }
        };
        match verdict {
            IpsgVerdict::Pass => self.verify_passed += 1,
            IpsgVerdict::Drop(_) => self.verify_dropped += 1,
        }
        verdict
    }

    /// Validate a real ARP packet (DAI): sender `sender_ip` /
    /// `sender_mac` arriving on interface `if_index` in VLAN
    /// `vlan`. Passes when DAI is not enabled on the VLAN, when
    /// the interface is trusted, or when a live binding exists
    /// for the sender IP with the same MAC on this
    /// interface/VLAN. (The ARP target is not validated — Cisco
    /// DAI validates the sender binding; target validation is
    /// out of scope.) Counters move only on real evaluations.
    pub fn validate_arp(
        &mut self,
        if_index: usize,
        vlan: u16,
        sender_ip: u32,
        sender_mac: [u8; 6],
        now: Instant,
    ) -> IpsgVerdict {
        if !self.dai_vlans.contains(&vlan) || self.trusted.contains(&if_index) {
            self.dai_passed += 1;
            return IpsgVerdict::Pass;
        }
        let verdict = match self.bindings.get(&sender_ip) {
            None => IpsgVerdict::Drop(IpsgDropReason::NoBinding),
            Some(b) => {
                if !b.is_live(now) {
                    IpsgVerdict::Drop(IpsgDropReason::Expired)
                } else if b.if_index != if_index || b.vlan != vlan {
                    IpsgVerdict::Drop(IpsgDropReason::WrongPort)
                } else if b.mac != sender_mac {
                    IpsgVerdict::Drop(IpsgDropReason::MacMismatch)
                } else {
                    IpsgVerdict::Pass
                }
            }
        };
        match verdict {
            IpsgVerdict::Pass => self.dai_passed += 1,
            IpsgVerdict::Drop(_) => self.dai_dropped += 1,
        }
        verdict
    }

    /// `show ip dhcp snooping binding` lines, from live bindings
    /// only (expired bindings are pruned first).
    pub fn show_bindings_lines(&self, now: Instant) -> Vec<String> {
        let mut lines = Vec::new();
        let mut bindings: Vec<&SnoopingBinding> =
            self.bindings.values().filter(|b| b.is_live(now)).collect();
        bindings.sort_by_key(|b| b.ip);
        if bindings.is_empty() {
            lines.push("No DHCP snooping bindings".to_string());
            return lines;
        }
        lines.push("MacAddress          IpAddress       Lease(sec)  Type            VLAN  Interface".to_string());
        for b in bindings {
            lines.push(format!(
                "{:<20}{:<16}{:<12}{:<16}{:<6}{}",
                format_mac(b.mac),
                format_ip(b.ip),
                b.expires.saturating_duration_since(now).as_secs(),
                "dhcp-snooping",
                b.vlan,
                b.if_index
            ));
        }
        lines
    }

    /// `show ip verify source` / `show ip arp inspection`
    /// summary lines, with real counters.
    pub fn show_lines(&self, now: Instant) -> Vec<String> {
        let mut lines = Vec::new();
        let mut ifs: Vec<usize> = self.verify_source.keys().copied().collect();
        ifs.sort_unstable();
        for i in ifs {
            let ps = self.verify_source[&i];
            lines.push(format!(
                "Interface {}: ip verify source{}",
                i,
                if ps { " port-security" } else { "" }
            ));
        }
        let mut vlans: Vec<u16> = self.dai_vlans.iter().copied().collect();
        vlans.sort_unstable();
        for v in vlans {
            lines.push(format!("DAI enabled on VLAN {v}"));
        }
        lines.push(format!(
            "Bindings: {} live, {} learned, {} expired; verify-source {} passed / {} dropped; DAI {} passed / {} dropped",
            self.bindings.values().filter(|b| b.is_live(now)).count(),
            self.learned_total,
            self.expired_total,
            self.verify_passed,
            self.verify_dropped,
            self.dai_passed,
            self.dai_dropped
        ));
        lines.extend(self.show_bindings_lines(now));
        lines
    }

    /// `save_lines` for `show running-config` (IPSG section only).
    /// Dynamic bindings are NOT saved (runtime state, rebuilt from
    /// real DHCP ACKs after a restart). Static bindings
    /// (`SnoopingBinding::static_binding`) are rendered by the
    /// wire's save hook instead — the module cannot resolve
    /// interface indexes to CLI names.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.snooping_vlans.is_empty() {
            lines.push("ip dhcp snooping".to_string());
            let mut vlans: Vec<u16> = self.snooping_vlans.iter().copied().collect();
            vlans.sort_unstable();
            for v in vlans {
                lines.push(format!("ip dhcp snooping vlan {v}"));
            }
        }
        let mut vlans: Vec<u16> = self.dai_vlans.iter().copied().collect();
        vlans.sort_unstable();
        for v in vlans {
            lines.push(format!("ip arp inspection vlan {v}"));
        }
        let mut ifs: Vec<usize> = self.verify_source.keys().copied().collect();
        ifs.sort_unstable();
        for i in ifs {
            let ps = self.verify_source[&i];
            lines.push(format!(
                "! interface {}: ip verify source{}",
                i,
                if ps { " port-security" } else { "" }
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

    const MAC_A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const MAC_B: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x66];

    fn setup() -> IpsgState {
        let mut st = IpsgState::new();
        st.enable_snooping_vlan(10);
        st.enable_dai_vlan(10);
        st.enable_verify_source(1, true); // port-security on
        st.enable_verify_source(2, false); // IP-only
        st
    }

    #[test]
    fn ipsg_flavours_both_engine() {
        assert_eq!(flavours(), &[Flavour::Eos, Flavour::Iosxe]);
    }

    #[test]
    fn ipsg_binding_learned_only_from_real_ack_on_snooped_vlan() {
        let mut st = setup();
        let t0 = Instant::now();
        // VLAN 20 is not snooped: the ACK is ignored.
        st.learn_binding(ip("10.0.10.5"), MAC_A, 1, 20, t0 + Duration::from_secs(3600));
        assert!(st.bindings.is_empty());
        assert_eq!(st.learned_total, 0);
        // VLAN 10 is snooped: the binding is learned.
        st.learn_binding(ip("10.0.10.5"), MAC_A, 1, 10, t0 + Duration::from_secs(3600));
        assert_eq!(st.bindings.len(), 1);
        assert_eq!(st.learned_total, 1);
        // Renewal replaces the binding without double-counting.
        st.learn_binding(ip("10.0.10.5"), MAC_A, 1, 10, t0 + Duration::from_secs(7200));
        assert_eq!(st.bindings.len(), 1);
        assert_eq!(st.learned_total, 1);
        assert_eq!(
            st.binding_for(ip("10.0.10.5"), t0).unwrap().expires,
            t0 + Duration::from_secs(7200)
        );
    }

    #[test]
    fn ipsg_verify_source_ip_and_mac() {
        let mut st = setup();
        let t0 = Instant::now();
        st.learn_binding(ip("10.0.10.5"), MAC_A, 1, 10, t0 + Duration::from_secs(3600));
        st.learn_binding(ip("10.0.10.6"), MAC_A, 2, 10, t0 + Duration::from_secs(3600));
        // Interface 1 (port-security): IP + MAC must both match.
        assert!(st
            .verify_source(1, 10, ip("10.0.10.5"), MAC_A, t0)
            .passes());
        assert_eq!(
            st.verify_source(1, 10, ip("10.0.10.5"), MAC_B, t0),
            IpsgVerdict::Drop(IpsgDropReason::MacMismatch)
        );
        // Interface 2 (IP-only): MAC is not checked.
        assert!(st
            .verify_source(2, 10, ip("10.0.10.6"), MAC_B, t0)
            .passes());
        // No binding for this IP: dropped.
        assert_eq!(
            st.verify_source(1, 10, ip("10.0.10.99"), MAC_A, t0),
            IpsgVerdict::Drop(IpsgDropReason::NoBinding)
        );
        // Binding exists but on a different interface: dropped.
        assert_eq!(
            st.verify_source(2, 10, ip("10.0.10.5"), MAC_A, t0),
            IpsgVerdict::Drop(IpsgDropReason::WrongPort)
        );
        // Unconfigured interface: passes.
        assert!(st.verify_source(9, 10, ip("10.0.10.99"), MAC_A, t0).passes());
        assert_eq!(st.verify_passed, 3);
        assert_eq!(st.verify_dropped, 3);
    }

    #[test]
    fn ipsg_verify_source_expired_binding_drops() {
        let mut st = setup();
        let t0 = Instant::now();
        st.learn_binding(ip("10.0.10.5"), MAC_A, 1, 10, t0 + Duration::from_secs(60));
        assert!(st
            .verify_source(1, 10, ip("10.0.10.5"), MAC_A, t0 + Duration::from_secs(59))
            .passes());
        assert_eq!(
            st.verify_source(1, 10, ip("10.0.10.5"), MAC_A, t0 + Duration::from_secs(60)),
            IpsgVerdict::Drop(IpsgDropReason::Expired)
        );
        // tick prunes the expired binding.
        assert_eq!(st.tick(t0 + Duration::from_secs(60)), 1);
        assert!(st.bindings.is_empty());
        assert_eq!(st.expired_total, 1);
    }

    #[test]
    fn ipsg_dai_accept_and_reject() {
        let mut st = setup();
        let t0 = Instant::now();
        st.learn_binding(ip("10.0.10.5"), MAC_A, 1, 10, t0 + Duration::from_secs(3600));
        // Valid ARP: sender IP/MAC match the binding.
        assert!(st
            .validate_arp(1, 10, ip("10.0.10.5"), MAC_A, t0)
            .passes());
        // Spoofed MAC for a bound IP: dropped.
        assert_eq!(
            st.validate_arp(1, 10, ip("10.0.10.5"), MAC_B, t0),
            IpsgVerdict::Drop(IpsgDropReason::MacMismatch)
        );
        // Unbound sender IP: dropped.
        assert_eq!(
            st.validate_arp(1, 10, ip("10.0.10.99"), MAC_A, t0),
            IpsgVerdict::Drop(IpsgDropReason::NoBinding)
        );
        // Trusted interface: never validated.
        st.trust(3);
        assert!(st
            .validate_arp(3, 10, ip("10.0.10.99"), MAC_B, t0)
            .passes());
        // VLAN without DAI: never validated.
        assert!(st
            .validate_arp(1, 20, ip("10.0.10.99"), MAC_B, t0)
            .passes());
        assert_eq!(st.dai_passed, 3);
        assert_eq!(st.dai_dropped, 2);
    }

    #[test]
    fn ipsg_show_bindings_render_live_only() {
        let mut st = setup();
        let t0 = Instant::now();
        st.learn_binding(ip("10.0.10.5"), MAC_A, 1, 10, t0 + Duration::from_secs(3600));
        st.learn_binding(ip("10.0.10.6"), MAC_B, 1, 10, t0 + Duration::from_secs(30));
        let lines = st.show_bindings_lines(t0);
        assert!(lines.iter().any(|l| l.contains("10.0.10.5")));
        // format_mac renders Cisco aabb.ccdd.eeff form.
        assert!(lines.iter().any(|l| l.contains("0011.2233.4455")));
        // After 31 s the short lease is gone from show output.
        let lines = st.show_bindings_lines(t0 + Duration::from_secs(31));
        assert!(!lines.iter().any(|l| l.contains("10.0.10.6")));
        assert!(lines.iter().any(|l| l.contains("10.0.10.5")));
    }

    #[test]
    fn ipsg_save_lines_do_not_persist_dynamic_bindings() {
        let mut st = setup();
        st.learn_binding(
            ip("10.0.10.5"),
            MAC_A,
            1,
            10,
            Instant::now() + Duration::from_secs(3600),
        );
        let save = st.save_lines();
        assert!(save.iter().any(|l| l.contains("ip dhcp snooping vlan 10")));
        assert!(save.iter().any(|l| l.contains("ip arp inspection vlan 10")));
        assert!(save.iter().any(|l| l.contains("ip verify source port-security")));
        assert!(!save.iter().any(|l| l.contains("10.0.10.5")), "bindings are not saved");
    }

    #[test]
    fn static_binding_is_flagged_and_dynamic_is_not() {
        let mut st = setup();
        st.learn_static_binding(ip("10.0.10.5"), MAC_A, 1, 10);
        st.learn_binding(
            ip("10.0.10.6"),
            MAC_B,
            1,
            10,
            Instant::now() + Duration::from_secs(3600),
        );
        assert!(st.binding_for(ip("10.0.10.5"), Instant::now()).unwrap().static_binding);
        assert!(!st.binding_for(ip("10.0.10.6"), Instant::now()).unwrap().static_binding);
    }
}
