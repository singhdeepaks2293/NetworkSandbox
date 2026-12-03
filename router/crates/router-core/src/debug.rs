//! Debug commands, both flavours.
//!
//! References:
//! - Cisco IOS-XE: `debug ip ospf [hello|adj|events]`,
//!   `debug ip bgp [updates|events]`, `debug ip packet`,
//!   `debug ip icmp`, `show debugging`, `undebug all`.
//! - Arista EOS: `debug` exists but the EOS debug surface was
//!   UNVERIFIED in the v1 research, so this module implements the
//!   Cisco-style debug set on BOTH flavours and flags EOS extras
//!   as NOT IMPLEMENTED in the docs (an EOS-only `debug ...`
//!   form must be rejected by the CLI, not silently mapped onto
//!   the Cisco set).
//!
//! A debug flag gates emission: [`DebugState::emit`] appends a
//! real event line to `debug_log` ONLY when that module's flag is
//! on, and only for events the router actually generated (protocol
//! state changes, packet drops, timer expiries — the coordinator
//! calls `emit` at the real event sites). The coordinator drains
//! the log to syslog (`debug_log` is bounded so a chatty protocol
//! cannot grow memory without bound). `show debugging` renders
//! exactly the flags that are on — never a canned list.

/// Maximum debug-log lines kept (oldest dropped first).
pub const DEBUG_LOG_MAX: usize = 512;

/// A debuggable subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DebugModule {
    /// OSPFv2/v3 (RFC 2328 / RFC 5340).
    Ospf,
    /// BGP (RFC 4271).
    Bgp,
    /// IS-IS (ISO 10589 / RFC 1195).
    Isis,
    /// EIGRP (RFC 7868, Cisco only).
    Eigrp,
    /// RIP/RIPv2/RIPng (RFC 2453 / RFC 2080).
    Rip,
    /// PIM multicast (RFC 7761).
    Pim,
    /// IGMP/MLD (RFC 3376 / RFC 3810).
    Igmp,
    /// BFD (RFC 5880).
    Bfd,
    /// MPLS / LDP (RFC 5036).
    Mpls,
    /// Raw packet debugging (`debug ip packet`).
    Packet,
    /// ICMP (RFC 792).
    Icmp,
    /// ACL matches (`debug ip packet` detail is `Packet`; ACL
    /// logging itself lives in `acl2.rs` — this flag gates the
    /// debug-channel emission of ACL events).
    Acl,
    /// NAT translations.
    Nat,
    /// HSRP/VRRP (RFC 2281 / RFC 5798).
    Ha,
    /// SNMP agent.
    Snmp,
    /// DHCP relay/server.
    Dhcp,
    /// IKEv2 / ESP crypto (`debug crypto`, `debug crypto ikev2`,
    /// `debug crypto ipsec`).
    Crypto,
}

impl DebugModule {
    /// All debug modules, in `show debugging` order.
    pub fn all() -> &'static [DebugModule] {
        &[
            DebugModule::Ospf,
            DebugModule::Bgp,
            DebugModule::Isis,
            DebugModule::Eigrp,
            DebugModule::Rip,
            DebugModule::Pim,
            DebugModule::Igmp,
            DebugModule::Bfd,
            DebugModule::Mpls,
            DebugModule::Packet,
            DebugModule::Icmp,
            DebugModule::Acl,
            DebugModule::Nat,
            DebugModule::Ha,
            DebugModule::Snmp,
            DebugModule::Dhcp,
            DebugModule::Crypto,
        ]
    }

    /// Parse a module name as typed on the CLI
    /// (`ospf`, `ip ospf`, `bgp`, `ip bgp`, …).
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "ospf" | "ip ospf" => Some(DebugModule::Ospf),
            "bgp" | "ip bgp" => Some(DebugModule::Bgp),
            "isis" | "clns" => Some(DebugModule::Isis),
            "eigrp" | "ip eigrp" => Some(DebugModule::Eigrp),
            "rip" | "ip rip" => Some(DebugModule::Rip),
            "pim" | "ip pim" => Some(DebugModule::Pim),
            "igmp" | "ip igmp" => Some(DebugModule::Igmp),
            "bfd" => Some(DebugModule::Bfd),
            "mpls" | "ldp" => Some(DebugModule::Mpls),
            "packet" | "ip packet" => Some(DebugModule::Packet),
            "icmp" | "ip icmp" => Some(DebugModule::Icmp),
            "acl" | "ip access-list" | "access-list" => Some(DebugModule::Acl),
            "nat" | "ip nat" => Some(DebugModule::Nat),
            "ha" | "hsrp" | "vrrp" | "standby" => Some(DebugModule::Ha),
            "snmp" => Some(DebugModule::Snmp),
            "dhcp" | "ip dhcp" => Some(DebugModule::Dhcp),
            "crypto" | "crypto ikev2" | "crypto ipsec" | "ikev2" | "ipsec" => {
                Some(DebugModule::Crypto)
            }
            _ => None,
        }
    }

    /// Short CLI name for the module.
    pub fn name(self) -> &'static str {
        match self {
            DebugModule::Ospf => "ospf",
            DebugModule::Bgp => "bgp",
            DebugModule::Isis => "isis",
            DebugModule::Eigrp => "eigrp",
            DebugModule::Rip => "rip",
            DebugModule::Pim => "pim",
            DebugModule::Igmp => "igmp",
            DebugModule::Bfd => "bfd",
            DebugModule::Mpls => "mpls",
            DebugModule::Packet => "packet",
            DebugModule::Icmp => "icmp",
            DebugModule::Acl => "acl",
            DebugModule::Nat => "nat",
            DebugModule::Ha => "ha",
            DebugModule::Snmp => "snmp",
            DebugModule::Dhcp => "dhcp",
            DebugModule::Crypto => "crypto",
        }
    }

    /// Description for `show debugging`.
    pub fn description(self) -> &'static str {
        match self {
            DebugModule::Ospf => "OSPF debugging is on",
            DebugModule::Bgp => "BGP debugging is on",
            DebugModule::Isis => "IS-IS debugging is on",
            DebugModule::Eigrp => "EIGRP debugging is on",
            DebugModule::Rip => "RIP debugging is on",
            DebugModule::Pim => "PIM debugging is on",
            DebugModule::Igmp => "IGMP/MLD debugging is on",
            DebugModule::Bfd => "BFD debugging is on",
            DebugModule::Mpls => "MPLS debugging is on",
            DebugModule::Packet => "IP packet debugging is on",
            DebugModule::Icmp => "ICMP debugging is on",
            DebugModule::Acl => "ACL debugging is on",
            DebugModule::Nat => "NAT debugging is on",
            DebugModule::Ha => "HSRP/VRRP debugging is on",
            DebugModule::Snmp => "SNMP debugging is on",
            DebugModule::Dhcp => "DHCP debugging is on",
            DebugModule::Crypto => "Crypto (IKEv2/ESP) debugging is on",
        }
    }
}

/// Debug state for one router: enabled flags + the bounded log
/// the coordinator drains to syslog.
#[derive(Debug, Default)]
pub struct DebugState {
    /// Enabled modules, kept sorted for stable `show` output.
    pub enabled: Vec<DebugModule>,
    /// Real event lines emitted while their module was enabled.
    pub debug_log: Vec<String>,
}

impl DebugState {
    /// Create empty debug state (all flags off).
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours this feature exists on (both; Cisco-style set).
    pub fn flavours() -> &'static [crate::flavour::Flavour] {
        &[
            crate::flavour::Flavour::Eos,
            crate::flavour::Flavour::Iosxe,
        ]
    }

    /// Enable debugging for a module. Returns true when newly enabled.
    pub fn enable(&mut self, module: DebugModule) -> bool {
        if self.enabled.contains(&module) {
            return false;
        }
        self.enabled.push(module);
        self.enabled.sort();
        true
    }

    /// Enable debugging by CLI name. Returns an error for an
    /// unknown module (the CLI must reject it, not guess).
    pub fn enable_by_name(&mut self, name: &str) -> Result<(), String> {
        match DebugModule::from_name(name) {
            Some(m) => {
                self.enable(m);
                Ok(())
            }
            None => Err(format!("Unknown debug module '{name}'")),
        }
    }

    /// Disable debugging for a module. Returns true when it was on.
    pub fn disable(&mut self, module: DebugModule) -> bool {
        let before = self.enabled.len();
        self.enabled.retain(|m| *m != module);
        before != self.enabled.len()
    }

    /// Disable debugging by CLI name.
    pub fn disable_by_name(&mut self, name: &str) -> Result<bool, String> {
        match DebugModule::from_name(name) {
            Some(m) => Ok(self.disable(m)),
            None => Err(format!("Unknown debug module '{name}'")),
        }
    }

    /// `undebug all`: disable every debug flag. Returns how many
    /// were on.
    pub fn undebug_all(&mut self) -> usize {
        let n = self.enabled.len();
        self.enabled.clear();
        n
    }

    /// True when debugging is enabled for a module.
    pub fn is_enabled(&self, module: DebugModule) -> bool {
        self.enabled.contains(&module)
    }

    /// Emit a real event line for a module. The line is appended
    /// to `debug_log` ONLY when the module's flag is on; otherwise
    /// nothing happens (no log growth from disabled modules).
    /// Returns true when the line was logged.
    pub fn emit(&mut self, module: DebugModule, msg: &str) -> bool {
        if !self.is_enabled(module) {
            return false;
        }
        if self.debug_log.len() >= DEBUG_LOG_MAX {
            self.debug_log.remove(0);
        }
        self.debug_log
            .push(format!("[debug {}] {msg}", module.name()));
        true
    }

    /// Drain the debug log (coordinator forwards to syslog).
    /// Returns the lines and empties the log.
    pub fn drain_log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.debug_log)
    }

    /// `show debugging` lines: exactly the flags that are on.
    pub fn show_lines(&self) -> Vec<String> {
        if self.enabled.is_empty() {
            return vec!["No debugging is enabled".to_string()];
        }
        self.enabled
            .iter()
            .map(|m| m.description().to_string())
            .collect()
    }

    /// `show running-config` lines for the debug section
    /// (Cisco form on both flavours; EOS debug surface is
    /// UNVERIFIED — see module docs).
    pub fn save_lines(&self) -> Vec<String> {
        self.enabled
            .iter()
            .map(|m| format!("debug {}", m.name()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_enable_disable_and_show() {
        let mut st = DebugState::new();
        assert!(st.show_lines().join("\n").contains("No debugging"));
        assert!(st.save_lines().is_empty());
        assert!(st.enable(DebugModule::Ospf));
        assert!(!st.enable(DebugModule::Ospf), "second enable is a no-op");
        assert!(st.enable(DebugModule::Bgp));
        assert!(st.is_enabled(DebugModule::Ospf));
        let show = st.show_lines().join("\n");
        assert!(show.contains("OSPF debugging is on"), "{show}");
        assert!(show.contains("BGP debugging is on"), "{show}");
        assert!(!show.contains("RIP"), "{show}");
        let save = st.save_lines().join("\n");
        assert!(save.contains("debug ospf"));
        assert!(save.contains("debug bgp"));
        assert!(st.disable(DebugModule::Ospf));
        assert!(!st.disable(DebugModule::Ospf));
        assert!(!st.is_enabled(DebugModule::Ospf));
    }

    #[test]
    fn debug_emit_only_when_enabled_and_bounded() {
        let mut st = DebugState::new();
        assert!(!st.emit(DebugModule::Ospf, "hello received"));
        assert!(st.debug_log.is_empty());
        st.enable(DebugModule::Ospf);
        assert!(st.emit(DebugModule::Ospf, "hello received"));
        assert!(!st.emit(DebugModule::Bgp, "update received"));
        assert_eq!(st.debug_log.len(), 1);
        assert_eq!(st.debug_log[0], "[debug ospf] hello received");
        let drained = st.drain_log();
        assert_eq!(drained.len(), 1);
        assert!(st.debug_log.is_empty());
    }

    #[test]
    fn debug_log_bound_drops_oldest() {
        let mut st = DebugState::new();
        st.enable(DebugModule::Packet);
        for i in 0..DEBUG_LOG_MAX + 10 {
            st.emit(DebugModule::Packet, &format!("packet {i}"));
        }
        assert_eq!(st.debug_log.len(), DEBUG_LOG_MAX);
        assert!(st.debug_log[0].contains("packet 10"), "oldest dropped first");
        assert!(st.debug_log[DEBUG_LOG_MAX - 1].contains(&format!("packet {}", DEBUG_LOG_MAX + 9)));
    }

    #[test]
    fn debug_undebug_all() {
        let mut st = DebugState::new();
        st.enable(DebugModule::Ospf);
        st.enable(DebugModule::Rip);
        st.enable(DebugModule::Bfd);
        assert_eq!(st.undebug_all(), 3);
        assert_eq!(st.undebug_all(), 0);
        assert!(st.enabled.is_empty());
    }

    #[test]
    fn debug_module_names_parse() {
        assert_eq!(DebugModule::from_name("ospf"), Some(DebugModule::Ospf));
        assert_eq!(DebugModule::from_name("ip ospf"), Some(DebugModule::Ospf));
        assert_eq!(DebugModule::from_name("IP BGP"), Some(DebugModule::Bgp));
        assert_eq!(DebugModule::from_name("ip packet"), Some(DebugModule::Packet));
        assert_eq!(DebugModule::from_name("eigrp"), Some(DebugModule::Eigrp));
        assert_eq!(DebugModule::from_name("not-a-module"), None);
        let mut st = DebugState::new();
        assert!(st.enable_by_name("ospf").is_ok());
        assert!(st.enable_by_name("nope").is_err());
        assert!(st.disable_by_name("ospf").unwrap());
        assert!(st.disable_by_name("nope").is_err());
        assert_eq!(DebugModule::from_name("crypto"), Some(DebugModule::Crypto));
        assert_eq!(
            DebugModule::from_name("crypto ikev2"),
            Some(DebugModule::Crypto)
        );
        assert_eq!(
            DebugModule::from_name("crypto ipsec"),
            Some(DebugModule::Crypto)
        );
        assert_eq!(DebugModule::all().len(), 17);
    }
}
