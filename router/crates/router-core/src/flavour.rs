//! Flavour tables (DESIGN.md §2): EOS-flavour vs IOS-XE-flavour.
//!
//! Every CLI syntax difference lives here as data, never hardcoded in
//! `cli.rs`. Cisco values win where the vendors conflict (per the
//! NetworkSandbox rule); the EOS cost and BGP AD values below are the
//! DESIGN.md §2 contract values.

/// The two router flavours. Branding is Drones only: no Cisco/Arista
/// names appear in device output.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Flavour {
    /// EOS-flavour, model DRN-7050X.
    Eos,
    /// IOS-XE-flavour, model DRN-9300.
    Iosxe,
}

/// Which BGP address-family distance class a route belongs to (DESIGN.md §2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BgpAdKind {
    /// Route learned from an external BGP neighbour.
    EBgp,
    /// Route learned from an internal BGP neighbour.
    IBgp,
    /// Locally originated route (`network` statement).
    Local,
}

/// The static-route syntax a flavour uses (DESIGN.md §2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RouteSyntax {
    /// `ip route <prefix>/<len> <nexthop>` (EOS).
    Cidr,
    /// `ip route <prefix> <mask> <nexthop>` (IOS-XE).
    Mask,
}

impl Flavour {
    /// Short id used in config / logs: `"eos"` | `"iosxe"`.
    pub fn id(&self) -> &'static str {
        match self {
            Flavour::Eos => "eos",
            Flavour::Iosxe => "iosxe",
        }
    }

    /// Display name: `"EOS-flavour"` | `"IOS-XE-flavour"`.
    pub fn display(&self) -> &'static str {
        match self {
            Flavour::Eos => "EOS-flavour",
            Flavour::Iosxe => "IOS-XE-flavour",
        }
    }

    /// Drones-invented model string: `"DRN-7050X"` | `"DRN-9300"`.
    pub fn model(&self) -> &'static str {
        match self {
            Flavour::Eos => "DRN-7050X",
            Flavour::Iosxe => "DRN-9300",
        }
    }

    /// Prompt base hostname: `"router"` (EOS) | `"Router"` (IOS-XE).
    pub fn prompt_base(&self) -> &'static str {
        match self {
            Flavour::Eos => "router",
            Flavour::Iosxe => "Router",
        }
    }

    /// Static-route syntax for this flavour (DESIGN.md §2).
    pub fn ip_route_syntax(&self) -> RouteSyntax {
        match self {
            Flavour::Eos => RouteSyntax::Cidr,
            Flavour::Iosxe => RouteSyntax::Mask,
        }
    }

    /// OSPF interface cost (DESIGN.md §2).
    ///
    /// EOS: flat 10. IOS-XE: `max(1, ref_bw_mbps * 1000 / if_bw_kbps)`
    /// with a 100 Mbps reference bandwidth (Cisco default `auto-cost
    /// reference-bandwidth 100`).
    pub fn ospf_cost(&self, ref_bw_mbps: u32, if_bw_kbps: u32) -> u32 {
        match self {
            Flavour::Eos => 10,
            Flavour::Iosxe => (ref_bw_mbps
                .saturating_mul(1000)
                .checked_div(if_bw_kbps)
                .unwrap_or(0))
            .max(1),
        }
    }

    /// BGP administrative distance by route kind (DESIGN.md §2).
    ///
    /// EOS: 200/200/200. IOS-XE: eBGP 20, iBGP 200, local 200
    /// (Cisco defaults).
    pub fn bgp_ad(&self, kind: BgpAdKind) -> u8 {
        match self {
            Flavour::Eos => 200,
            Flavour::Iosxe => match kind {
                BgpAdKind::EBgp => 20,
                BgpAdKind::IBgp => 200,
                BgpAdKind::Local => 200,
            },
        }
    }

    /// Exact invalid-input error string for this flavour.
    pub fn invalid_input(&self) -> &'static str {
        match self {
            Flavour::Eos => "% Invalid input",
            Flavour::Iosxe => "% Invalid input detected at '^' marker.",
        }
    }

    /// Exact incomplete-command error string for this flavour.
    pub fn incomplete(&self) -> &'static str {
        match self {
            Flavour::Eos => "% Invalid input",
            Flavour::Iosxe => "% Incomplete command.",
        }
    }

    /// Exact ambiguous-command error string for this flavour.
    pub fn ambiguous(&self, cmd: &str) -> String {
        match self {
            Flavour::Eos => "% Ambiguous command".to_string(),
            Flavour::Iosxe => format!("% Ambiguous command: \"{}\"", cmd),
        }
    }

    /// Success text after a config save (DESIGN.md §2).
    ///
    /// EOS: `"Copy completed successfully."`. IOS-XE: `"[OK]"` (printed
    /// after `"Building configuration..."`).
    pub fn save_success(&self) -> &'static str {
        match self {
            Flavour::Eos => "Copy completed successfully.",
            Flavour::Iosxe => "[OK]",
        }
    }

    /// CLI name of physical port `index` (1-based).
    ///
    /// EOS: `Ethernet1`, `Ethernet2`, ... IOS-XE: `GigabitEthernet0/0`,
    /// `GigabitEthernet0/1`, ... (DESIGN.md §2).
    pub fn cli_name(&self, index: usize) -> String {
        match self {
            Flavour::Eos => format!("Ethernet{}", index),
            Flavour::Iosxe => format!("GigabitEthernet0/{}", index.saturating_sub(1)),
        }
    }

    /// Short EOS interface name used in prompts: `Et1`, `Et2`, ...
    /// IOS-XE prompts do not abbreviate the interface, so this returns
    /// the full CLI name for IOS-XE.
    pub fn short_name(&self, index: usize) -> String {
        match self {
            Flavour::Eos => format!("Et{}", index),
            Flavour::Iosxe => self.cli_name(index),
        }
    }

    /// CLI name of a subinterface: `Ethernet1.10` (EOS) or
    /// `GigabitEthernet0/0.10` (IOS-XE). The subinterface number is the
    /// VLAN id (DESIGN.md §2; the Drones fidelity matrix documents the
    /// EOS form `Ethernet1/1.1` with the VLAN carried by
    /// `encapsulation dot1q` — this core keys subinterfaces by VLAN, so
    /// the number shown here is the VLAN).
    pub fn subif_name(&self, index: usize, vlan: u16) -> String {
        format!("{}.{}", self.cli_name(index), vlan)
    }

    /// CLI name of a loopback: `Loopback0` (both flavours).
    pub fn loopback_name(&self, index: usize) -> String {
        format!("Loopback{}", index)
    }

    /// Interface-config prompt for a physical interface, e.g.
    /// `router(config-if-Et1)#` (EOS) or `Router(config-if)#` (IOS-XE).
    /// `hostname` is the configured hostname (prompt base by default).
    pub fn if_prompt(&self, hostname: &str, index: usize) -> String {
        match self {
            Flavour::Eos => format!("{}(config-if-{})#", hostname, self.short_name(index)),
            Flavour::Iosxe => format!("{}(config-if)#", hostname),
        }
    }

    /// Interface-config prompt for a subinterface, e.g.
    /// `router(config-if-Et1/1.1)#` (EOS; subinterface number and VLAN
    /// are both the VLAN id in this core) or `Router(config-subif)#`
    /// (IOS-XE). Follows the Drones fidelity-matrix prompt forms.
    pub fn subif_prompt(&self, hostname: &str, index: usize, vlan: u16) -> String {
        match self {
            Flavour::Eos => format!(
                "{}(config-if-{}/{}.{})#",
                hostname,
                self.short_name(index),
                vlan,
                vlan
            ),
            Flavour::Iosxe => format!("{}(config-subif)#", hostname),
        }
    }

    /// Parse a CLI interface name into `(port_index, subif_vlan)`.
    ///
    /// Accepts `Ethernet1`, `Et1`, `GigabitEthernet0/0`, `Gi0/0`,
    /// `GigabitEthernet0/0.10`, `Ethernet1.10`, and the EOS
    /// `Ethernet1/1.1` form (port/subif.vlan). Loopbacks parse as
    /// `(usize::MAX - index, None)` so callers can distinguish them;
    /// use [`Flavour::parse_loopback`] for a cleaner loopback check.
    /// Returns `None` for anything unrecognised.
    pub fn parse_interface(s: &str) -> Option<(usize, Option<u16>)> {
        let s = s.trim();
        // Split off a trailing ".<vlan>".
        let (base, vlan) = match s.rsplit_once('.') {
            Some((b, v)) if v.chars().all(|c| c.is_ascii_digit()) && !v.is_empty() => {
                (b, Some(v.parse::<u16>().ok()?))
            }
            _ => (s, None),
        };
        let low = base.to_ascii_lowercase();
        if let Some(rest) = low.strip_prefix("ethernet") {
            return parse_eos_port(rest, vlan);
        }
        if let Some(rest) = low.strip_prefix("et") {
            return parse_eos_port(rest, vlan);
        }
        if let Some(rest) = low
            .strip_prefix("gigabitethernet")
            .or_else(|| low.strip_prefix("gi"))
        {
            // Form: 0/<n> — slot 0 only in v1. Port 0 is valid
            // (GigabitEthernet0/0 is the first port, index 1).
            let rest = rest.trim_start_matches('0');
            let rest = rest.strip_prefix('/')?;
            let n: usize = rest.parse().ok()?;
            return Some((n + 1, vlan));
        }
        None
    }

    /// Parse a loopback name (`Loopback0`, `Lo0`) into its index.
    pub fn parse_loopback(s: &str) -> Option<usize> {
        let low = s.trim().to_ascii_lowercase();
        let rest = low
            .strip_prefix("loopback")
            .or_else(|| low.strip_prefix("lo"))?;
        rest.parse().ok()
    }
}

/// Parse the numeric tail of an EOS port name: `1` or `1/1` (subinterface
/// form, where the middle number is ignored — the VLAN after the dot is
/// the subinterface key).
fn parse_eos_port(rest: &str, vlan: Option<u16>) -> Option<(usize, Option<u16>)> {
    if let Some((port, _sub)) = rest.split_once('/') {
        let n: usize = port.parse().ok()?;
        if n == 0 {
            return None;
        }
        return Some((n, vlan));
    }
    let n: usize = rest.parse().ok()?;
    if n == 0 {
        return None;
    }
    Some((n, vlan))
}

impl std::fmt::Display for Flavour {
    /// Short vendor-family name: `EOS` / `IOS-XE`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Flavour::Eos => write!(f, "EOS"),
            Flavour::Iosxe => write!(f, "IOS-XE"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flavour_ids_and_models() {
        assert_eq!(Flavour::Eos.id(), "eos");
        assert_eq!(Flavour::Iosxe.id(), "iosxe");
        assert_eq!(Flavour::Eos.model(), "DRN-7050X");
        assert_eq!(Flavour::Iosxe.model(), "DRN-9300");
        assert_eq!(Flavour::Eos.prompt_base(), "router");
        assert_eq!(Flavour::Iosxe.prompt_base(), "Router");
    }

    #[test]
    fn ospf_cost_rules() {
        // EOS: flat 10 regardless of bandwidth.
        assert_eq!(Flavour::Eos.ospf_cost(100, 1_000_000), 10);
        assert_eq!(Flavour::Eos.ospf_cost(100, 10_000), 10);
        // IOS-XE: ref-bw formula, min 1 (Cisco auto-cost).
        assert_eq!(Flavour::Iosxe.ospf_cost(100, 1_000_000), 1);
        assert_eq!(Flavour::Iosxe.ospf_cost(100, 100_000), 1);
        assert_eq!(Flavour::Iosxe.ospf_cost(100, 10_000), 10);
        assert_eq!(Flavour::Iosxe.ospf_cost(100, 0), 1);
    }

    #[test]
    fn bgp_ad_rules() {
        assert_eq!(Flavour::Eos.bgp_ad(BgpAdKind::EBgp), 200);
        assert_eq!(Flavour::Eos.bgp_ad(BgpAdKind::IBgp), 200);
        assert_eq!(Flavour::Iosxe.bgp_ad(BgpAdKind::EBgp), 20);
        assert_eq!(Flavour::Iosxe.bgp_ad(BgpAdKind::IBgp), 200);
        assert_eq!(Flavour::Iosxe.bgp_ad(BgpAdKind::Local), 200);
    }

    #[test]
    fn error_strings_are_exact() {
        assert_eq!(Flavour::Eos.invalid_input(), "% Invalid input");
        assert_eq!(
            Flavour::Iosxe.invalid_input(),
            "% Invalid input detected at '^' marker."
        );
        assert_eq!(Flavour::Eos.incomplete(), "% Invalid input");
        assert_eq!(Flavour::Iosxe.incomplete(), "% Incomplete command.");
        assert_eq!(Flavour::Eos.ambiguous("sh"), "% Ambiguous command");
        assert_eq!(
            Flavour::Iosxe.ambiguous("sh"),
            "% Ambiguous command: \"sh\""
        );
        assert_eq!(
            Flavour::Eos.save_success(),
            "Copy completed successfully."
        );
        assert_eq!(Flavour::Iosxe.save_success(), "[OK]");
    }

    #[test]
    fn interface_naming() {
        assert_eq!(Flavour::Eos.cli_name(1), "Ethernet1");
        assert_eq!(Flavour::Eos.cli_name(3), "Ethernet3");
        assert_eq!(Flavour::Iosxe.cli_name(1), "GigabitEthernet0/0");
        assert_eq!(Flavour::Iosxe.cli_name(2), "GigabitEthernet0/1");
        assert_eq!(Flavour::Eos.subif_name(1, 10), "Ethernet1.10");
        assert_eq!(
            Flavour::Iosxe.subif_name(1, 10),
            "GigabitEthernet0/0.10"
        );
        assert_eq!(Flavour::Eos.loopback_name(0), "Loopback0");
        assert_eq!(Flavour::Eos.short_name(1), "Et1");
    }

    #[test]
    fn interface_prompts() {
        assert_eq!(Flavour::Eos.if_prompt("router", 1), "router(config-if-Et1)#");
        assert_eq!(
            Flavour::Iosxe.if_prompt("Router", 1),
            "Router(config-if)#"
        );
        assert_eq!(
            Flavour::Eos.subif_prompt("router", 1, 1),
            "router(config-if-Et1/1.1)#"
        );
        assert_eq!(
            Flavour::Iosxe.subif_prompt("Router", 1, 10),
            "Router(config-subif)#"
        );
    }

    #[test]
    fn parse_interface_forms() {
        assert_eq!(Flavour::parse_interface("Ethernet1"), Some((1, None)));
        assert_eq!(Flavour::parse_interface("Et2"), Some((2, None)));
        assert_eq!(Flavour::parse_interface("Ethernet1.10"), Some((1, Some(10))));
        assert_eq!(
            Flavour::parse_interface("GigabitEthernet0/0"),
            Some((1, None))
        );
        assert_eq!(
            Flavour::parse_interface("Gi0/1"),
            Some((2, None))
        );
        assert_eq!(
            Flavour::parse_interface("GigabitEthernet0/0.10"),
            Some((1, Some(10)))
        );
        assert_eq!(
            Flavour::parse_interface("Ethernet1/1.1"),
            Some((1, Some(1)))
        );
        assert_eq!(Flavour::parse_interface("Ethernet0"), None);
        assert_eq!(Flavour::parse_interface("FastEthernet0/0"), None);
        assert_eq!(Flavour::parse_interface("bogus"), None);
        assert_eq!(Flavour::parse_loopback("Loopback0"), Some(0));
        assert_eq!(Flavour::parse_loopback("Lo1"), Some(1));
        assert_eq!(Flavour::parse_loopback("Ethernet1"), None);
    }

    #[test]
    fn route_syntax() {
        assert_eq!(Flavour::Eos.ip_route_syntax(), RouteSyntax::Cidr);
        assert_eq!(Flavour::Iosxe.ip_route_syntax(), RouteSyntax::Mask);
    }
}

