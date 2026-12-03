//! Flavour tables: every EOS vs IOS-XE difference that is data, not engine.
//!
//! The CLI engine, config model, RIB and state machines never branch on the
//! flavour except through this table. A new flavour would be a new table.

use crate::cli::Mode;

/// BGP administrative-distance kind.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BgpAdKind {
    EBgp,
    IBgp,
    Local,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Flavour {
    Eos,
    Iosxe,
}

impl Flavour {
    pub fn from_id(id: &str) -> Option<Flavour> {
        match id {
            "eos" => Some(Flavour::Eos),
            "iosxe" => Some(Flavour::Iosxe),
            _ => None,
        }
    }

    pub fn id(&self) -> &'static str {
        match self {
            Flavour::Eos => "eos",
            Flavour::Iosxe => "iosxe",
        }
    }

    /// Display name used in version strings and docs.
    pub fn display(&self) -> &'static str {
        match self {
            Flavour::Eos => "EOS-flavour",
            Flavour::Iosxe => "IOS-XE-flavour",
        }
    }

    /// Drones-invented model string. Never a real vendor model.
    pub fn model(&self) -> &'static str {
        match self {
            Flavour::Eos => "DRN-7050X",
            Flavour::Iosxe => "DRN-9300",
        }
    }

    pub fn default_hostname(&self) -> &'static str {
        match self {
            Flavour::Eos => "router",
            Flavour::Iosxe => "Router",
        }
    }

    pub fn software_version(&self) -> &'static str {
        "Drones 1.0.0"
    }

    /// First line(s) of `show version`. Drones branding only.
    pub fn version_header(&self) -> String {
        match self {
            Flavour::Eos => format!("Drones {}", self.model()),
            Flavour::Iosxe => format!(
                "Drones {} Software, Version 1.0.0",
                self.display()
            ),
        }
    }

    // -- Error strings (verbatim from the research files) -----------------

    /// Ambiguous abbreviation. IOS echoes the input in quotes.
    pub fn err_ambiguous(&self, input: &str) -> String {
        match self {
            Flavour::Eos => "% Ambiguous command".to_string(),
            Flavour::Iosxe => format!("% Ambiguous command: \"{}\"", input),
        }
    }

    /// Unknown / wrong token. IOS prints a caret line under the offending
    /// token; `line` is the full input line as echoed (without prompt) and
    /// `col` is the byte offset of the offending token within it.
    pub fn err_invalid(&self, line: &str, col: usize) -> String {
        match self {
            Flavour::Eos => "% Invalid input".to_string(),
            Flavour::Iosxe => format!(
                "{}\n{}^\n% Invalid input detected at '^' marker.",
                line,
                " ".repeat(col)
            ),
        }
    }

    /// Missing required keywords/values.
    pub fn err_incomplete(&self) -> String {
        match self {
            // EOS has no documented interactive "% Incomplete command." string;
            // the secondary-sourced interactive string is "% Invalid input".
            Flavour::Eos => "% Invalid input".to_string(),
            Flavour::Iosxe => "% Incomplete command.".to_string(),
        }
    }

    /// A command that exists in the vendor CLI but is NOT IMPLEMENTED in
    /// this build (switching features, etc.). EOS documents "% Not supported"
    /// for unsupported commands; IOS has no such string, so the invalid-input
    /// form is used.
    pub fn err_not_supported(&self, line: &str, col: usize) -> String {
        match self {
            Flavour::Eos => "% Not supported".to_string(),
            Flavour::Iosxe => self.err_invalid(line, col),
        }
    }

    /// EOS: `% BGP is not running` when BGP is not configured.
    pub fn err_bgp_not_running(&self) -> String {
        "% BGP is not running".to_string()
    }

    // -- Routing defaults ---------------------------------------------------

    /// OSPF cost rule. EOS: flat default 10 (no ref-bw formula found).
    /// IOS-XE: cost = ref-bw / interface-bw, min 1.
    pub fn ospf_cost(&self, bw_mbps: u32, configured: Option<u32>) -> u32 {
        if let Some(c) = configured {
            return c;
        }
        match self {
            Flavour::Eos => 10,
            Flavour::Iosxe => std::cmp::max(1, 100 / bw_mbps.max(1)),
        }
    }

    pub fn ospf_ref_bw_mbps(&self) -> u32 {
        match self {
            Flavour::Eos => 0, // no ref-bw concept on EOS
            Flavour::Iosxe => 100,
        }
    }

    pub fn ospf_hello_default(&self) -> u32 {
        10
    }

    pub fn ospf_dead_default(&self) -> u32 {
        40
    }

    pub fn ospf_ad(&self) -> u8 {
        110
    }

    pub fn bgp_ad(&self, kind: BgpAdKind) -> u8 {
        match self {
            // EOS: 200/200/200 (secondary source, recorded in research).
            Flavour::Eos => 200,
            Flavour::Iosxe => match kind {
                BgpAdKind::EBgp => 20,
                BgpAdKind::IBgp => 200,
                BgpAdKind::Local => 200,
            },
        }
    }

    pub fn bgp_keepalive(&self) -> u16 {
        60
    }

    pub fn bgp_holdtime(&self) -> u16 {
        180
    }

    /// EOS neighbours are NOT auto-activated per address-family; IOS-XE
    /// activates IPv4 unicast by default.
    pub fn bgp_auto_activate_ipv4(&self) -> bool {
        match self {
            Flavour::Eos => false,
            Flavour::Iosxe => true,
        }
    }

    pub fn static_ad(&self) -> u8 {
        1
    }

    // -- Interface defaults -------------------------------------------------

    /// EOS ports default to L2 switchport; IOS-XE router ports are L3.
    pub fn iface_l2_by_default(&self) -> bool {
        match self {
            Flavour::Eos => true,
            Flavour::Iosxe => false,
        }
    }

    /// IOS-XE router interfaces are administratively DOWN by default
    /// (`shutdown` in running-config). EOS: absence of `shutdown` implies
    /// up (NOT-FOUND explicitly in research; up-by-default is the
    /// documented approximation).
    pub fn iface_admin_up_by_default(&self) -> bool {
        match self {
            Flavour::Eos => true,
            Flavour::Iosxe => false,
        }
    }

    pub fn iface_mtu_default(&self, kind: &str) -> u32 {
        match self {
            Flavour::Eos => match kind {
                "Loopback" => 65535,
                "Management" => 1500,
                _ => 9214, // EOS Ethernet (L2) MTU; IP MTU is 1500
            },
            Flavour::Iosxe => 1500,
        }
    }

    /// Default interface inventory created at first boot. These are Drones
    /// inventory choices (the research files do not fix an inventory).
    pub fn default_interfaces(&self) -> &'static [&'static str] {
        match self {
            Flavour::Eos => &["Ethernet1", "Ethernet2", "Management1", "Loopback0"],
            Flavour::Iosxe => &[
                "GigabitEthernet0/0/0",
                "GigabitEthernet0/0/1",
                "Loopback0",
            ],
        }
    }

    /// Default interface speed in Mbps (used for IOS OSPF cost).
    pub fn iface_speed_mbps(&self, canonical: &str) -> u32 {
        if canonical.starts_with("Loopback") {
            return 1000;
        }
        if canonical.starts_with("GigabitEthernet") {
            return 1000;
        }
        if canonical.starts_with("FastEthernet") {
            return 100;
        }
        if canonical.starts_with("Ethernet") {
            return 10000; // EOS 10G-class default
        }
        if canonical.starts_with("Port-Channel") || canonical.starts_with("Port-channel") {
            return 2000;
        }
        1000
    }

    // -- Prompts ------------------------------------------------------------

    /// Abbreviation used in EOS interface-mode prompts: Ethernet1 -> Et1.
    pub fn eos_iface_prompt_abbrev(name: &str) -> String {
        // Ethernet1/1.1 -> Et1/1.1 ; Port-Channel1 -> Po1 ; Loopback0 -> Lo0
        if let Some(rest) = name.strip_prefix("Ethernet") {
            format!("Et{}", rest)
        } else if let Some(rest) = name.strip_prefix("Port-Channel") {
            format!("Po{}", rest)
        } else if let Some(rest) = name.strip_prefix("Loopback") {
            format!("Lo{}", rest)
        } else if let Some(rest) = name.strip_prefix("Management") {
            format!("Ma{}", rest)
        } else {
            name.to_string()
        }
    }

    /// Full prompt string for the current mode (no trailing space; the CLI
    /// prints the prompt followed by a space before reading input).
    pub fn prompt(&self, hostname: &str, mode: &Mode) -> String {
        match self {
            Flavour::Eos => match mode {
                Mode::UserExec => format!("{}>", hostname),
                Mode::PrivExec => format!("{}#", hostname),
                Mode::Global => format!("{}(config)#", hostname),
                Mode::Iface(name) => format!(
                    "{}(config-if-{})#",
                    hostname,
                    Self::eos_iface_prompt_abbrev(name)
                ),
                Mode::Subif(name) => format!(
                    "{}(config-if-{})#",
                    hostname,
                    Self::eos_iface_prompt_abbrev(name)
                ),
                Mode::RouterOspf(_) => format!("{}(config-router-ospf)#", hostname),
                Mode::RouterBgp(_) => format!("{}(config-router-bgp)#", hostname),
                Mode::RouterBgpAf(_) => format!("{}(config-router-bgp-af)#", hostname),
                Mode::RouterBgpVrf(_, name) => {
                    format!("{}(config-router-bgp-vrf-{})#", hostname, name)
                }
                Mode::Acl(name) => format!("{}(config-acl-{})#", hostname, name),
                Mode::StdAcl(name) => format!("{}(config-std-acl-{})#", hostname, name),
                Mode::ExtAcl(name) => format!("{}(config-ext-acl-{})#", hostname, name),
                Mode::Vrf(name) => format!("{}(config-vrf-{})#", hostname, name),
                Mode::VrfAf(name) => format!("{}(config-vrf-af-{})#", hostname, name),
                Mode::Line(name) => format!("{}(config-line-{})#", hostname, name),
                Mode::MgmtSsh => format!("{}(config-mgmt-ssh)#", hostname),
                Mode::Role(name) => format!("{}(config-role-{})#", hostname, name),
                Mode::NatPool(name) => format!("{}(config-nat-pool-{})#", hostname, name),
            },
            Flavour::Iosxe => match mode {
                Mode::UserExec => format!("{}>", hostname),
                Mode::PrivExec => format!("{}#", hostname),
                Mode::Global => format!("{}(config)#", hostname),
                Mode::Iface(_) => format!("{}(config-if)#", hostname),
                Mode::Subif(_) => format!("{}(config-subif)#", hostname),
                Mode::RouterOspf(_) => format!("{}(config-router)#", hostname),
                Mode::RouterBgp(_) => format!("{}(config-router)#", hostname),
                Mode::RouterBgpAf(_) => format!("{}(config-router-af)#", hostname),
                Mode::RouterBgpVrf(_, _) => format!("{}(config-router-vrf)#", hostname),
                Mode::Acl(_) => format!("{}(config-ext-nacl)#", hostname),
                Mode::StdAcl(_) => format!("{}(config-std-nacl)#", hostname),
                Mode::ExtAcl(_) => format!("{}(config-ext-nacl)#", hostname),
                Mode::Vrf(_) => format!("{}(config-vrf)#", hostname),
                Mode::VrfAf(_) => format!("{}(config-vrf-af)#", hostname),
                Mode::Line(_) => format!("{}(config-line)#", hostname),
                Mode::MgmtSsh => format!("{}(config)#", hostname),
                Mode::Role(_) => format!("{}(config)#", hostname),
                Mode::NatPool(_) => format!("{}(config)#", hostname),
            },
        }
    }

    /// Syslog facility name used by this flavour in `show logging`.
    pub fn syslog_facility_default(&self) -> &'static str {
        match self {
            Flavour::Eos => "local4",
            Flavour::Iosxe => "local7",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Mode;

    #[test]
    fn prompts() {
        let eos = Flavour::Eos;
        assert_eq!(eos.prompt("router", &Mode::UserExec), "router>");
        assert_eq!(eos.prompt("router", &Mode::PrivExec), "router#");
        assert_eq!(eos.prompt("router", &Mode::Global), "router(config)#");
        assert_eq!(
            eos.prompt("router", &Mode::Iface("Ethernet1".into())),
            "router(config-if-Et1)#"
        );
        assert_eq!(
            eos.prompt("router", &Mode::Subif("Ethernet1/1.1".into())),
            "router(config-if-Et1/1.1)#"
        );
        let ios = Flavour::Iosxe;
        assert_eq!(ios.prompt("Router", &Mode::UserExec), "Router>");
        assert_eq!(
            ios.prompt("Router", &Mode::Iface("GigabitEthernet0/0/0".into())),
            "Router(config-if)#"
        );
        assert_eq!(ios.prompt("Router", &Mode::Subif("GigabitEthernet0/0/0.10".into())), "Router(config-subif)#");
    }

    #[test]
    fn errors() {
        assert_eq!(Flavour::Eos.err_ambiguous("con"), "% Ambiguous command");
        assert_eq!(
            Flavour::Iosxe.err_ambiguous("show con"),
            "% Ambiguous command: \"show con\""
        );
        assert_eq!(Flavour::Eos.err_incomplete(), "% Invalid input");
        assert_eq!(Flavour::Iosxe.err_incomplete(), "% Incomplete command.");
        assert_eq!(Flavour::Eos.ospf_cost(1000, None), 10);
        assert_eq!(Flavour::Iosxe.ospf_cost(1000, None), 1);
        assert_eq!(Flavour::Iosxe.ospf_cost(10, None), 10);
        // T1 (1.544 Mbps) is cost 64 in real IOS (100 Mbps / 1.544 Mbps),
        // but this API takes integer Mbps, so 1 Mbps -> 100/1 = 100.
        assert_eq!(Flavour::Iosxe.ospf_cost(1, None), 100);
        assert_eq!(Flavour::Iosxe.bgp_ad(BgpAdKind::EBgp), 20);
        assert_eq!(Flavour::Eos.bgp_ad(BgpAdKind::EBgp), 200);
    }
}
