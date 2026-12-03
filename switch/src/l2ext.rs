//! Extended Layer-2 features: private VLANs, QinQ, voice VLANs, VLAN
//! translation, VTP-style pruning, storm control, port security, static
//! MACs / MAC filters, and IGMP/MLD snooping VLAN membership.
//!
//! Plain data only (`std` + plain types): no dependency on
//! `crate::model::Switch`, so the integrator can embed [`L2ExtState`] in
//! the switch model without a module cycle.  Port numbers are the
//! 1-based port indices used everywhere else in this crate.
//!
//! `save_lines` emits IOS-style configuration lines (e.g.
//! `switchport voice vlan 100`, `storm-control broadcast level 10`).
//! Per-port lines are grouped under an `interface <index>` header, the
//! way IOS groups interface sub-commands; the integrator maps the index
//! to the real interface name when wiring these lines into
//! `running_config`.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::{BTreeMap, BTreeSet};

/// Format a MAC address as `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// A plain ordered list of VLAN IDs.
///
/// This is the stand-in for the model's `VlanSet` in this module: the
/// integrator adapts it when wiring pruning into the model (the task
/// forbids importing `model::VlanSet` here to avoid a cycle).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VlanList {
    pub vlans: Vec<u16>,
}

/// Alias kept so call sites can write the name used in the task spec.
pub type VlanSetLike = VlanList;

impl VlanList {
    pub fn new(vlans: Vec<u16>) -> Self {
        VlanList { vlans }
    }

    pub fn contains(&self, vlan: u16) -> bool {
        self.vlans.contains(&vlan)
    }

    pub fn is_empty(&self) -> bool {
        self.vlans.is_empty()
    }

    pub fn len(&self) -> usize {
        self.vlans.len()
    }

    /// Sorted, de-duplicated rendering, e.g. `10,20,30`.
    pub fn display(&self) -> String {
        let mut v = self.vlans.clone();
        v.sort_unstable();
        v.dedup();
        v.iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// A private VLAN: one primary VLAN with isolated/community secondaries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pvlan {
    pub primary: u16,
    /// `"isolated"` or `"community"`.
    pub kind: String,
    pub secondary: Vec<u16>,
}

/// 802.1ad QinQ (double tagging) on a port: one outer (S-)VLAN carrying
/// a set of inner (C-)VLANs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QinQ {
    pub outer: u16,
    pub inner: Vec<u16>,
}

/// Storm-control thresholds, as a percentage of link bandwidth, plus the
/// action taken when the threshold is exceeded (`"shutdown"`,
/// `"trap"`, `"drop"` / `"filter"`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StormCtl {
    pub broadcast_pct: u8,
    pub multicast_pct: u8,
    pub unknown_unicast_pct: u8,
    pub action: String,
}

/// Port security on one port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortSec {
    pub max_mac: u16,
    /// Violation action: `"shutdown"`, `"restrict"` or `"protect"`.
    pub violation: String,
    pub sticky: bool,
    /// MACs learned (or configured sticky) on this port.
    pub learned: BTreeSet<[u8; 6]>,
}

/// All extended-L2 state for the switch.
#[derive(Clone, Debug, Default)]
pub struct L2ExtState {
    /// Keyed by primary VLAN.
    pub pvlan: BTreeMap<u16, Pvlan>,
    /// Keyed by port index.
    pub qinq: BTreeMap<usize, QinQ>,
    /// Voice VLAN per port index.
    pub voice_vlans: BTreeMap<usize, u16>,
    /// (port, incoming VLAN) -> translated VLAN.
    pub vlan_translation: BTreeMap<(usize, u16), u16>,
    /// Pruned VLANs per port index.
    pub pruning: BTreeMap<usize, VlanSetLike>,
    pub storm_control: BTreeMap<usize, StormCtl>,
    pub port_security: BTreeMap<usize, PortSec>,
    /// Hard MAC-count limit per port (independent of port security).
    pub mac_limit: BTreeMap<usize, u16>,
    /// (VLAN, MAC) -> egress port index.
    pub static_macs: BTreeMap<(u16, [u8; 6]), usize>,
    /// MAC filter entries, as written (e.g. `deny 0011.2233.4455`).
    pub mac_filters: Vec<String>,
    pub igmp_snooping_vlans: BTreeSet<u16>,
    pub mld_snooping_vlans: BTreeSet<u16>,
    /// Port-security violations counted per port index.  Incremented by
    /// [`L2ExtState::port_sec_allows`] whenever a MAC is refused.
    pub violations: BTreeMap<usize, u64>,
}

impl L2ExtState {
    /// Translate a VLAN on ingress: the mapped VLAN if one is configured
    /// for `(port, vlan)`, otherwise the VLAN unchanged.
    pub fn translate(&self, port: usize, vlan: u16) -> u16 {
        self.vlan_translation
            .get(&(port, vlan))
            .copied()
            .unwrap_or(vlan)
    }

    /// Port-security admission check for `mac` on `port`.
    ///
    /// * No port-security entry for the port: allowed.
    /// * MAC already learned on the port: allowed.
    /// * Learned set not yet full (`learned.len() < max_mac`): the MAC is
    ///   learned (inserted into `learned`) and allowed.
    /// * Learned set full and the MAC is unknown: refused, and the
    ///   per-port violation counter is incremented.
    ///
    /// A `max_mac` of 0 therefore refuses every new MAC.
    pub fn port_sec_allows(&mut self, port: usize, mac: [u8; 6]) -> bool {
        let Some(sec) = self.port_security.get_mut(&port) else {
            return true;
        };
        if sec.learned.contains(&mac) {
            return true;
        }
        if (sec.learned.len() as u16) < sec.max_mac {
            sec.learned.insert(mac);
            return true;
        }
        *self.violations.entry(port).or_insert(0) += 1;
        false
    }

    /// Violation count recorded for `port` (0 if none).
    pub fn violations_for(&self, port: usize) -> u64 {
        self.violations.get(&port).copied().unwrap_or(0)
    }

    /// Storm-control check: does `pps` exceed the configured percentage
    /// threshold for `kind` on `port`?
    ///
    /// `kind` is `"broadcast"`, `"multicast"` or `"unknown-unicast"`
    /// (the prefixes `"bcast"` / `"mcast"` / `"unicast"` are accepted
    /// too).  The threshold is `pct * 10_000` pps, i.e. 1% = 10 kpps.
    /// A percentage of 0 means "no limit configured" and never exceeds;
    /// a port with no storm-control entry never exceeds either.
    pub fn storm_exceeds(&self, port: usize, kind: &str, pps: u64) -> bool {
        let Some(ctl) = self.storm_control.get(&port) else {
            return false;
        };
        let pct = match kind.to_ascii_lowercase().as_str() {
            "broadcast" | "bcast" | "b" => ctl.broadcast_pct,
            "multicast" | "mcast" | "m" => ctl.multicast_pct,
            "unknown-unicast" | "unknown_unicast" | "unknown" | "unicast" | "u" => {
                ctl.unknown_unicast_pct
            }
            _ => return false,
        };
        if pct == 0 {
            return false;
        }
        pps > pct as u64 * 10_000
    }

    /// Is `mac` statically configured (any VLAN) or filtered?
    pub fn is_static_mac(&self, vlan: u16, mac: [u8; 6]) -> bool {
        self.static_macs.contains_key(&(vlan, mac))
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str("Extended L2 features:\n");
        if self.pvlan.is_empty() {
            out.push_str("  private VLANs: none\n");
        } else {
            for (primary, p) in &self.pvlan {
                out.push_str(&format!(
                    "  private-vlan primary {} kind {} secondary [{}]\n",
                    primary,
                    if p.kind.is_empty() { "-" } else { &p.kind },
                    p.secondary
                        .iter()
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
        }
        if self.qinq.is_empty() {
            out.push_str("  QinQ: none\n");
        } else {
            for (port, q) in &self.qinq {
                out.push_str(&format!(
                    "  port {} QinQ outer {} inner [{}]\n",
                    port,
                    q.outer,
                    q.inner
                        .iter()
                        .map(|v| v.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
        }
        if self.voice_vlans.is_empty() {
            out.push_str("  voice VLANs: none\n");
        } else {
            for (port, vlan) in &self.voice_vlans {
                out.push_str(&format!("  port {} voice vlan {}\n", port, vlan));
            }
        }
        if !self.vlan_translation.is_empty() {
            out.push_str("  VLAN translation:\n");
            for ((port, from), to) in &self.vlan_translation {
                out.push_str(&format!("    port {} {} -> {}\n", port, from, to));
            }
        }
        if !self.pruning.is_empty() {
            out.push_str("  VTP pruning:\n");
            for (port, list) in &self.pruning {
                out.push_str(&format!("    port {} pruned [{}]\n", port, list.display()));
            }
        }
        if self.storm_control.is_empty() {
            out.push_str("  storm control: none\n");
        } else {
            for (port, ctl) in &self.storm_control {
                out.push_str(&format!(
                    "  port {} storm-control broadcast {}% multicast {}% unknown-unicast {}% action {}\n",
                    port,
                    ctl.broadcast_pct,
                    ctl.multicast_pct,
                    ctl.unknown_unicast_pct,
                    if ctl.action.is_empty() { "-" } else { &ctl.action }
                ));
            }
        }
        if self.port_security.is_empty() {
            out.push_str("  port security: none\n");
        } else {
            for (port, sec) in &self.port_security {
                out.push_str(&format!(
                    "  port {} port-security max {} violation {} sticky {} learned {} violations {}\n",
                    port,
                    sec.max_mac,
                    if sec.violation.is_empty() { "-" } else { &sec.violation },
                    sec.sticky,
                    sec.learned.len(),
                    self.violations_for(*port)
                ));
            }
        }
        if !self.mac_limit.is_empty() {
            out.push_str("  MAC limits:\n");
            for (port, limit) in &self.mac_limit {
                out.push_str(&format!("    port {} max {}\n", port, limit));
            }
        }
        if self.static_macs.is_empty() {
            out.push_str("  static MACs: none\n");
        } else {
            for ((vlan, mac), port) in &self.static_macs {
                out.push_str(&format!(
                    "  static {} vlan {} -> port {}\n",
                    format_mac(*mac),
                    vlan,
                    port
                ));
            }
        }
        if !self.mac_filters.is_empty() {
            out.push_str("  MAC filters:\n");
            for f in &self.mac_filters {
                out.push_str(&format!("    {}\n", f));
            }
        }
        out.push_str(&format!(
            "  IGMP snooping VLANs: [{}]\n",
            self.igmp_snooping_vlans
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ));
        out.push_str(&format!(
            "  MLD snooping VLANs: [{}]\n",
            self.mld_snooping_vlans
                .iter()
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(",")
        ));
        out
    }

    /// IOS-style configuration lines.  Per-port commands are grouped
    /// under `interface <index>` headers.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();

        for (primary, p) in &self.pvlan {
            lines.push(format!("vlan {} private-vlan primary", primary));
            for sec in &p.secondary {
                let kind = if p.kind.is_empty() {
                    "isolated"
                } else {
                    &p.kind
                };
                lines.push(format!("vlan {} private-vlan {}", sec, kind));
                lines.push(format!("private-vlan {} association {}", primary, sec));
            }
        }

        // Per-port blocks, in port order.
        let mut ports: BTreeSet<usize> = BTreeSet::new();
        ports.extend(self.qinq.keys());
        ports.extend(self.voice_vlans.keys());
        ports.extend(self.vlan_translation.keys().map(|(p, _)| p));
        ports.extend(self.pruning.keys());
        ports.extend(self.storm_control.keys());
        ports.extend(self.port_security.keys());
        ports.extend(self.mac_limit.keys());
        for port in ports {
            lines.push(format!("interface {}", port));
            if let Some(q) = self.qinq.get(&port) {
                lines.push(" switchport mode dot1q-tunnel".to_string());
                lines.push(format!(" switchport vlan mapping {} {}", q.outer, q.outer));
                if !q.inner.is_empty() {
                    lines.push(format!(
                        " switchport QinQ outer {} inner {}",
                        q.outer,
                        q.inner
                            .iter()
                            .map(|v| v.to_string())
                            .collect::<Vec<_>>()
                            .join(",")
                    ));
                }
            }
            if let Some(vlan) = self.voice_vlans.get(&port) {
                lines.push(format!(" switchport voice vlan {}", vlan));
            }
            for ((p, from), to) in &self.vlan_translation {
                if *p == port {
                    lines.push(format!(" switchport vlan mapping {} {}", from, to));
                }
            }
            if let Some(list) = self.pruning.get(&port) {
                if !list.is_empty() {
                    lines.push(format!(" switchport trunk pruning vlan {}", list.display()));
                }
            }
            if let Some(ctl) = self.storm_control.get(&port) {
                if ctl.broadcast_pct > 0 {
                    lines.push(format!(
                        " storm-control broadcast level {}",
                        ctl.broadcast_pct
                    ));
                }
                if ctl.multicast_pct > 0 {
                    lines.push(format!(
                        " storm-control multicast level {}",
                        ctl.multicast_pct
                    ));
                }
                if ctl.unknown_unicast_pct > 0 {
                    lines.push(format!(
                        " storm-control unicast level {}",
                        ctl.unknown_unicast_pct
                    ));
                }
                if !ctl.action.is_empty() {
                    lines.push(format!(" storm-control action {}", ctl.action));
                }
            }
            if let Some(sec) = self.port_security.get(&port) {
                lines.push(" switchport port-security".to_string());
                lines.push(format!(" switchport port-security maximum {}", sec.max_mac));
                if !sec.violation.is_empty() {
                    lines.push(format!(
                        " switchport port-security violation {}",
                        sec.violation
                    ));
                }
                if sec.sticky {
                    lines.push(" switchport port-security mac-address sticky".to_string());
                }
                for mac in &sec.learned {
                    if sec.sticky {
                        lines.push(format!(
                            " switchport port-security mac-address sticky {}",
                            format_mac(*mac)
                        ));
                    }
                }
            }
            if let Some(limit) = self.mac_limit.get(&port) {
                lines.push(format!(" switchport port-security maximum {}", limit));
            }
        }

        for ((vlan, mac), port) in &self.static_macs {
            lines.push(format!(
                "mac address-table static {} vlan {} interface {}",
                format_mac(*mac),
                vlan,
                port
            ));
        }
        for f in &self.mac_filters {
            lines.push(format!("mac address-table filter {}", f));
        }
        for vlan in &self.igmp_snooping_vlans {
            lines.push(format!("ip igmp snooping vlan {}", vlan));
        }
        for vlan in &self.mld_snooping_vlans {
            lines.push(format!("ipv6 mld snooping vlan {}", vlan));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const MAC_B: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
    const MAC_C: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];

    fn sample() -> L2ExtState {
        let mut s = L2ExtState::default();
        s.vlan_translation.insert((1, 10), 100);
        s.port_security.insert(
            1,
            PortSec {
                max_mac: 2,
                violation: "shutdown".to_string(),
                sticky: false,
                learned: BTreeSet::new(),
            },
        );
        s.storm_control.insert(
            1,
            StormCtl {
                broadcast_pct: 10,
                multicast_pct: 5,
                unknown_unicast_pct: 1,
                action: "shutdown".to_string(),
            },
        );
        s
    }

    #[test]
    fn translation_mapped_and_passthrough() {
        let s = sample();
        assert_eq!(s.translate(1, 10), 100);
        assert_eq!(s.translate(1, 20), 20, "unmapped VLAN passes through");
        assert_eq!(s.translate(2, 10), 10, "mapping is per-port");
    }

    #[test]
    fn port_security_limit_and_violation_count() {
        let mut s = sample();
        assert!(s.port_sec_allows(1, MAC_A));
        assert!(s.port_sec_allows(1, MAC_B));
        assert!(
            s.port_sec_allows(1, MAC_A),
            "already-learned MAC is allowed"
        );
        assert_eq!(s.violations_for(1), 0);
        assert!(!s.port_sec_allows(1, MAC_C), "third MAC exceeds max_mac 2");
        assert_eq!(s.violations_for(1), 1);
        assert!(!s.port_sec_allows(1, MAC_C), "still refused");
        assert_eq!(s.violations_for(1), 2);
        // A port with no port-security entry is unrestricted.
        assert!(s.port_sec_allows(9, MAC_C));
        assert_eq!(s.violations_for(9), 0);
    }

    #[test]
    fn port_security_zero_max_refuses_all_new() {
        let mut s = L2ExtState::default();
        s.port_security.insert(
            2,
            PortSec {
                max_mac: 0,
                violation: "restrict".to_string(),
                sticky: false,
                learned: BTreeSet::new(),
            },
        );
        assert!(!s.port_sec_allows(2, MAC_A));
        assert_eq!(s.violations_for(2), 1);
    }

    #[test]
    fn storm_threshold_pct_times_10000() {
        let s = sample();
        // broadcast 10% -> 100_000 pps threshold.
        assert!(!s.storm_exceeds(1, "broadcast", 100_000));
        assert!(s.storm_exceeds(1, "broadcast", 100_001));
        assert!(!s.storm_exceeds(1, "broadcast", 50_000));
        // multicast 5% -> 50_000 pps.
        assert!(s.storm_exceeds(1, "multicast", 50_001));
        assert!(!s.storm_exceeds(1, "multicast", 50_000));
        // unknown-unicast 1% -> 10_000 pps.
        assert!(s.storm_exceeds(1, "unknown-unicast", 10_001));
        assert!(!s.storm_exceeds(1, "unknown-unicast", 9_999));
        // Unknown kind / unconfigured port never exceeds.
        assert!(!s.storm_exceeds(1, "bogus", u64::MAX));
        assert!(!s.storm_exceeds(7, "broadcast", u64::MAX));
    }

    #[test]
    fn storm_zero_pct_is_no_limit() {
        let mut s = L2ExtState::default();
        s.storm_control.insert(
            3,
            StormCtl {
                broadcast_pct: 0,
                multicast_pct: 0,
                unknown_unicast_pct: 0,
                action: String::new(),
            },
        );
        assert!(!s.storm_exceeds(3, "broadcast", u64::MAX));
    }

    #[test]
    fn vlan_list_display_sorted_deduped() {
        let l = VlanList::new(vec![30, 10, 20, 10]);
        assert_eq!(l.display(), "10,20,30");
        assert!(l.contains(20));
        assert!(!l.contains(99));
    }

    #[test]
    fn show_and_save_lines_roundtrip_shape() {
        let mut s = sample();
        s.voice_vlans.insert(1, 100);
        s.pvlan.insert(
            100,
            Pvlan {
                primary: 100,
                kind: "isolated".to_string(),
                secondary: vec![101],
            },
        );
        s.static_macs.insert((10, MAC_A), 1);
        s.igmp_snooping_vlans.insert(10);
        let show = s.show();
        assert!(show.contains("voice vlan 100"));
        assert!(show.contains("private-vlan primary 100"));
        assert!(show.contains("00:11:22:33:44:55"));
        let lines = s.save_lines();
        assert!(lines
            .iter()
            .any(|l| l.contains("switchport voice vlan 100")));
        assert!(lines
            .iter()
            .any(|l| l.contains("storm-control broadcast level 10")));
        assert!(lines
            .iter()
            .any(|l| l.contains("switchport port-security maximum 2")));
        assert!(lines
            .iter()
            .any(|l| l.contains("switchport port-security violation shutdown")));
        assert!(lines
            .iter()
            .any(|l| l.contains("mac address-table static 00:11:22:33:44:55 vlan 10")));
        assert!(lines
            .iter()
            .any(|l| l.contains("private-vlan 100 association 101")));
        assert!(lines.iter().any(|l| l.contains("ip igmp snooping vlan 10")));
    }
}
