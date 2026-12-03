//! Spanning-tree extensions beyond the MSTP core in `stp.rs`: RSTP
//! mode, per-VLAN spanning tree (PVST+ trees), BPDU filter, Root Guard,
//! Loop Guard, UDLD and Bridge Assurance.
//!
//! Plain data only (`std` + plain types): no dependency on
//! `crate::model::Switch`, so the integrator can embed [`StpExtState`]
//! in the switch model without a module cycle.  Port numbers are the
//! 1-based port indices used everywhere else in this crate.
//!
//! Note on PVST+: the real IEEE BPDU encoding stays in `packet.rs`
//! (destination `01:80:C2:00:00:00`, LLC `42 42 03`).  Cisco PVST+
//! uses the multicast destination `01:00:0c:cc:cc:cd` with SNAP
//! framing (`AA AA 03`, OUI `00:00:0c`, PID `0x010b`); that framing
//! is modelled here only as the destination address returned by
//! [`pvst_bpdu_dst`] — see its documentation.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::{BTreeMap, BTreeSet};

/// Cisco PVST+ BPDU multicast destination (§7 C6): non-native VLAN
/// BPDUs go to 01:00:0c:cc:cc:cd (tagged); the native VLAN also sends
/// the IEEE BPDU to 01:80:C2:00:00:00. A pure-IEEE peer will not see
/// per-VLAN BPDUs on tagged VLANs — that is Cisco-intended interop
/// behaviour (PVST Simulation on Nexus bridges the gap).
/// Cisco Catalyst 9300 L2 guide 26.x:
/// https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/26-x/configuration_guide/lyr2/b_26x_lyr2_9300_cg.pdf
pub const PVST_BPDU_DST: [u8; 6] = [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd];

/// Format a MAC address as `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// One per-VLAN spanning tree (PVST+ / Rapid-PVST+ instance).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PvstTree {
    pub vlan: u16,
    /// Root bridge priority for this VLAN (priority + VLAN system-id
    /// extension are carried together on the wire; this field is the
    /// configured priority value).
    pub root_priority: u16,
    /// MAC of the root bridge for this VLAN.
    pub root_mac: [u8; 6],
    /// Tree state, e.g. `"forwarding"`, `"blocking"`, `"learning"`.
    pub state: String,
}

/// UDLD (UniDirectional Link Detection, Cisco) state for one port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UdldState {
    /// `"normal"` or `"aggressive"`.
    pub mode: String,
    /// `"bidirectional"`, `"undetermined"` or `"unidirectional"`.
    pub state: String,
    /// Neighbour's device ID (MAC) once a UDLD echo has been seen.
    pub neighbor: Option<[u8; 6]>,
}

/// Spanning-tree extension state for the switch.
#[derive(Clone, Debug, Default)]
pub struct StpExtState {
    /// RSTP (802.1w) enabled globally.  The MSTP core in `stp.rs`
    /// remains the default mode; this flag selects RSTP operation.
    pub rstp_enabled: bool,
    /// Per-VLAN spanning trees, keyed by VLAN.
    pub pvst_vlans: BTreeMap<u16, PvstTree>,
    /// Ports with BPDU filter: received BPDUs are dropped and none
    /// are sent.
    pub bpdu_filter_ports: BTreeSet<usize>,
    /// Ports with Root Guard: a superior BPDU on such a port is
    /// blocked (port goes root-inconsistent) instead of electing a
    /// new root.
    pub root_guard_ports: BTreeSet<usize>,
    /// Ports with Loop Guard: a port that stops receiving BPDUs is
    /// moved to loop-inconsistent (blocking) instead of forwarding.
    pub loop_guard_ports: BTreeSet<usize>,
    /// UDLD state per port index.
    pub udld_ports: BTreeMap<usize, UdldState>,
    /// Bridge Assurance enabled globally (requires all ports to
    /// exchange BPDUs; a port that stops receiving them blocks).
    pub bridge_assurance: bool,
}

impl StpExtState {
    /// Root priority of the PVST+ tree for `vlan`, if one is configured.
    pub fn pvst_root_for(&self, vlan: u16) -> Option<u16> {
        self.pvst_vlans.get(&vlan).map(|t| t.root_priority)
    }

    /// Root bridge MAC of the PVST+ tree for `vlan`, if configured.
    pub fn pvst_root_mac_for(&self, vlan: u16) -> Option<[u8; 6]> {
        self.pvst_vlans.get(&vlan).map(|t| t.root_mac)
    }

    /// Is BPDU filter enabled on `port`?
    pub fn bpdu_filtered(&self, port: usize) -> bool {
        self.bpdu_filter_ports.contains(&port)
    }

    /// Would Root Guard block a BPDU on `port`?
    ///
    /// `superior` is true when the received BPDU claims a better
    /// (superior) root than the current one.  Root Guard blocks only
    /// then: a superior BPDU on a root-guarded port puts the port in
    /// root-inconsistent state instead of changing the root.
    pub fn root_guard_blocks(&self, port: usize, superior: bool) -> bool {
        superior && self.root_guard_ports.contains(&port)
    }

    /// Is Loop Guard enabled on `port`?
    pub fn loop_guard_enabled(&self, port: usize) -> bool {
        self.loop_guard_ports.contains(&port)
    }

    /// UDLD state for `port`, if any.
    pub fn udld_for(&self, port: usize) -> Option<&UdldState> {
        self.udld_ports.get(&port)
    }

    /// Is the link on `port` UDLD-bidirectional?  A port with no UDLD
    /// entry is not UDLD-verified.
    pub fn udld_bidirectional(&self, port: usize) -> bool {
        self.udld_ports
            .get(&port)
            .map(|u| u.state == "bidirectional")
            .unwrap_or(false)
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Spanning-tree extensions: RSTP {} bridge-assurance {}\n",
            if self.rstp_enabled {
                "enabled"
            } else {
                "disabled"
            },
            if self.bridge_assurance {
                "enabled"
            } else {
                "disabled"
            }
        ));
        if self.pvst_vlans.is_empty() {
            out.push_str("  PVST+ trees: none\n");
        } else {
            for (vlan, t) in &self.pvst_vlans {
                out.push_str(&format!(
                    "  PVST+ vlan {} root-priority {} root {} state {}\n",
                    vlan,
                    t.root_priority,
                    format_mac(t.root_mac),
                    if t.state.is_empty() { "-" } else { &t.state }
                ));
            }
        }
        let fmt_set = |label: &str, set: &BTreeSet<usize>, out: &mut String| {
            out.push_str(&format!(
                "  {}: [{}]\n",
                label,
                set.iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        };
        fmt_set("BPDU-filter ports", &self.bpdu_filter_ports, &mut out);
        fmt_set("Root-guard ports", &self.root_guard_ports, &mut out);
        fmt_set("Loop-guard ports", &self.loop_guard_ports, &mut out);
        if self.udld_ports.is_empty() {
            out.push_str("  UDLD: none\n");
        } else {
            for (port, u) in &self.udld_ports {
                let neighbor = match u.neighbor {
                    Some(m) => format_mac(m),
                    None => "-".to_string(),
                };
                out.push_str(&format!(
                    "  UDLD port {} mode {} state {} neighbor {}\n",
                    port,
                    if u.mode.is_empty() { "-" } else { &u.mode },
                    if u.state.is_empty() { "-" } else { &u.state },
                    neighbor
                ));
            }
        }
        out
    }

    /// IOS-style configuration lines.  Per-port commands are grouped
    /// under `interface <index>` headers.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = Vec::new();
        if self.rstp_enabled {
            lines.push("spanning-tree mode rapid-pvst".to_string());
        }
        if self.bridge_assurance {
            lines.push("spanning-tree bridge assurance".to_string());
        }
        for (vlan, t) in &self.pvst_vlans {
            lines.push(format!(
                "spanning-tree vlan {} priority {}",
                vlan, t.root_priority
            ));
        }

        let mut ports: BTreeSet<usize> = BTreeSet::new();
        ports.extend(self.bpdu_filter_ports.iter());
        ports.extend(self.root_guard_ports.iter());
        ports.extend(self.loop_guard_ports.iter());
        ports.extend(self.udld_ports.keys());
        for port in ports {
            lines.push(format!("interface {}", port));
            if self.bpdu_filter_ports.contains(&port) {
                lines.push(" spanning-tree bpdufilter enable".to_string());
            }
            if self.root_guard_ports.contains(&port) {
                lines.push(" spanning-tree guard root".to_string());
            }
            if self.loop_guard_ports.contains(&port) {
                lines.push(" spanning-tree guard loop".to_string());
            }
            if let Some(u) = self.udld_ports.get(&port) {
                let mode = if u.mode.is_empty() { "normal" } else { &u.mode };
                lines.push(format!(" udld port {}", mode));
            }
        }
        lines
    }
}

/// RSTP proposal/agreement handshake (802.1w): a Designated port sends
/// a Proposal; the port that receives it replies with an Agreement —
/// but only a Root port does so (it is the port facing the root).
/// Returns `true` iff `port_role` is a root port, i.e. this port
/// replies Agreement to a Proposal.  Role matching is case-insensitive
/// and accepts `"root"`, `"root-port"` and `"rootport"`.
pub fn rstp_proposal_agreement(port_role: &str) -> bool {
    matches!(
        port_role.trim().to_ascii_lowercase().as_str(),
        "root" | "root-port" | "rootport" | "root_port"
    )
}

/// PVST+ BPDU destination address for `vlan`.
///
/// Always `01:00:0c:cc:cc:cd` (the VLAN is carried in the BPDU body,
/// not in the destination).  Modelled only: the real IEEE BPDU
/// encoding in `packet.rs` stays on `01:80:C2:00:00:00` with LLC
/// framing, and PVST+ SNAP framing (`AA AA 03`, OUI `00:00:0c`,
/// PID `0x010b`) is not emitted by this switch.
pub fn pvst_bpdu_dst(vlan: u16) -> [u8; 6] {
    let _ = vlan;
    PVST_BPDU_DST
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const MAC_B: [u8; 6] = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];

    fn sample() -> StpExtState {
        let mut s = StpExtState {
            rstp_enabled: true,
            ..Default::default()
        };
        s.pvst_vlans.insert(
            10,
            PvstTree {
                vlan: 10,
                root_priority: 4096,
                root_mac: MAC_A,
                state: "forwarding".to_string(),
            },
        );
        s.pvst_vlans.insert(
            20,
            PvstTree {
                vlan: 20,
                root_priority: 8192,
                root_mac: MAC_B,
                state: "blocking".to_string(),
            },
        );
        s.bpdu_filter_ports.insert(1);
        s.root_guard_ports.insert(2);
        s.loop_guard_ports.insert(3);
        s.udld_ports.insert(
            4,
            UdldState {
                mode: "aggressive".to_string(),
                state: "bidirectional".to_string(),
                neighbor: Some(MAC_B),
            },
        );
        s
    }

    #[test]
    fn pvst_tree_lookup() {
        let s = sample();
        assert_eq!(s.pvst_root_for(10), Some(4096));
        assert_eq!(s.pvst_root_for(20), Some(8192));
        assert_eq!(s.pvst_root_for(30), None, "no tree for VLAN 30");
        assert_eq!(s.pvst_root_mac_for(10), Some(MAC_A));
        assert_eq!(s.pvst_root_mac_for(99), None);
    }

    #[test]
    fn bpdu_filter() {
        let s = sample();
        assert!(s.bpdu_filtered(1));
        assert!(!s.bpdu_filtered(2));
    }

    #[test]
    fn root_guard_blocks_only_superior_bpdu() {
        let s = sample();
        assert!(
            s.root_guard_blocks(2, true),
            "superior BPDU on guarded port"
        );
        assert!(!s.root_guard_blocks(2, false), "inferior BPDU is harmless");
        assert!(
            !s.root_guard_blocks(1, true),
            "unguarded port elects normally"
        );
        assert!(!s.root_guard_blocks(99, true));
    }

    #[test]
    fn loop_guard_and_udld() {
        let s = sample();
        assert!(s.loop_guard_enabled(3));
        assert!(!s.loop_guard_enabled(2));
        assert!(s.udld_bidirectional(4));
        assert!(!s.udld_bidirectional(1));
        assert_eq!(s.udld_for(4).unwrap().mode, "aggressive");
    }

    #[test]
    fn proposal_agreement_only_root_port() {
        assert!(rstp_proposal_agreement("root"));
        assert!(rstp_proposal_agreement("Root"));
        assert!(rstp_proposal_agreement("root-port"));
        assert!(
            !rstp_proposal_agreement("designated"),
            "designated proposes, does not agree"
        );
        assert!(!rstp_proposal_agreement("alternate"));
        assert!(!rstp_proposal_agreement("backup"));
        assert!(!rstp_proposal_agreement(""));
    }

    #[test]
    fn pvst_bpdu_dst_is_cisco_multicast() {
        // Same destination for every VLAN; the VLAN lives in the BPDU body.
        assert_eq!(pvst_bpdu_dst(10), [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcd]);
        assert_eq!(pvst_bpdu_dst(4094), pvst_bpdu_dst(1));
    }

    #[test]
    fn show_and_save_lines() {
        let s = sample();
        let show = s.show();
        assert!(show.contains("PVST+ vlan 10 root-priority 4096"));
        assert!(show.contains("RSTP enabled"));
        assert!(show.contains("UDLD port 4 mode aggressive state bidirectional"));
        let lines = s.save_lines();
        assert!(lines
            .iter()
            .any(|l| l.contains("spanning-tree vlan 10 priority 4096")));
        assert!(lines
            .iter()
            .any(|l| l.contains("spanning-tree vlan 20 priority 8192")));
        assert!(lines
            .iter()
            .any(|l| l.contains("spanning-tree mode rapid-pvst")));
        assert!(lines.iter().any(|l| l.contains("spanning-tree guard root")));
        assert!(lines
            .iter()
            .any(|l| l.contains("spanning-tree bpdufilter enable")));
        assert!(lines.iter().any(|l| l.contains("spanning-tree guard loop")));
        assert!(lines.iter().any(|l| l.contains("udld port aggressive")));
    }
}
