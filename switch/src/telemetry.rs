//! Telemetry: SNMP (modelled), syslog, sFlow / NetFlow / IPFIX,
//! SPAN (port mirroring), and gNMI / NETCONF / RESTCONF / OpenConfig flags.
//!
//! This module is pure state plus formatting. It uses only `std` and does
//! not import `crate::model::Switch`, so the integrator can wire it into
//! `model.rs` / `cli.rs` / `dataplane.rs` without creating a cycle.
//!
//! Honesty notes:
//! * `snmp_get` is a MODELLED agent: it answers a handful of well-known
//!   system OIDs from in-memory state. It is not a real SNMP wire agent
//!   (no UDP/161 listener, no BER encoding, no SNMPv3 auth/privacy).
//! * `flow_record` builds a NetFlow/IPFIX-style record *string* and bumps
//!   in-memory counters. It does not export real flow datagrams.
//! * SPAN sessions describe mirroring intent (source ports -> destination
//!   port); actual frame copying is the dataplane's job, not this module's.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::BTreeMap;

/// SNMP agent state (modelled; see module docs).
#[derive(Clone, Debug, Default)]
pub struct SnmpState {
    pub community_ro: String,
    pub community_rw: String,
    pub v3_users: Vec<String>,
    pub traps: Vec<String>,
    pub contact: String,
    pub location: String,
}

/// One SPAN (port mirroring) session.
#[derive(Clone, Debug, Default)]
pub struct SpanSession {
    pub id: u32,
    pub sources: Vec<usize>,
    pub dest: usize,
    /// `local`, `rspan` or `erspan`.
    pub kind: String,
    /// e.g. `both`, `rx`, `tx`.
    pub direction: String,
}

#[derive(Clone, Debug, Default)]
pub struct TelemetryState {
    pub snmp: SnmpState,
    pub syslog_servers: Vec<String>,
    pub syslog_level: String,
    pub sflow_agent: Option<String>,
    pub sflow_rate: u32,
    pub netflow_collectors: Vec<String>,
    pub ipfix_collectors: Vec<String>,
    pub span_sessions: BTreeMap<u32, SpanSession>,
    pub gnmi_enabled: bool,
    pub netconf_enabled: bool,
    pub restconf_enabled: bool,
    pub openconfig: bool,
    pub counters: BTreeMap<String, u64>,
}

fn fmt_ipv4(ip: u32) -> String {
    format!(
        "{}.{}.{}.{}",
        (ip >> 24) & 0xff,
        (ip >> 16) & 0xff,
        (ip >> 8) & 0xff,
        ip & 0xff
    )
}

fn proto_name(proto: u8) -> &'static str {
    match proto {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        47 => "gre",
        89 => "ospf",
        132 => "sctp",
        _ => "other",
    }
}

impl TelemetryState {
    /// Destination port for `src_port` under SPAN session `session`,
    /// or `None` when the session does not exist or the port is not a
    /// source of that session.
    pub fn span_mirror(&self, session: u32, src_port: usize) -> Option<usize> {
        let sess = self.span_sessions.get(&session)?;
        if sess.sources.contains(&src_port) {
            Some(sess.dest)
        } else {
            None
        }
    }

    /// Build a NetFlow/IPFIX-style flow record string and bump counters.
    ///
    /// Counters bumped: `flow_records` (+1) and `flow_bytes` (+`bytes`),
    /// plus a per-protocol counter `flow_proto_<name>` (e.g. `flow_proto_tcp`).
    pub fn flow_record(&mut self, src_ip: u32, dst_ip: u32, proto: u8, bytes: u64) -> String {
        *self.counters.entry("flow_records".to_string()).or_insert(0) += 1;
        *self.counters.entry("flow_bytes".to_string()).or_insert(0) += bytes;
        let proto_key = format!("flow_proto_{}", proto_name(proto));
        *self.counters.entry(proto_key).or_insert(0) += 1;
        format!(
            "flow src={} dst={} proto={}({}) bytes={}",
            fmt_ipv4(src_ip),
            fmt_ipv4(dst_ip),
            proto_name(proto),
            proto,
            bytes
        )
    }

    /// Current value of a named counter, or 0 when it was never bumped.
    pub fn counter(&self, name: &str) -> u64 {
        self.counters.get(name).copied().unwrap_or(0)
    }

    /// Modelled SNMP GET. Answers system OIDs from in-memory state only;
    /// this is not a real SNMP wire agent (see module docs).
    ///
    /// Supported OIDs (with or without a leading `.`, with or without the
    /// trailing `.0` instance):
    /// * `1.3.6.1.2.1.1.1.0` sysDescr
    /// * `1.3.6.1.2.1.1.2.0` sysObjectID (modelled enterprise OID)
    /// * `1.3.6.1.2.1.1.3.0` sysUpTime (modelled: `0`, no clock in state)
    /// * `1.3.6.1.2.1.1.4.0` sysContact (from `snmp.contact`)
    /// * `1.3.6.1.2.1.1.5.0` sysName (modelled name)
    /// * `1.3.6.1.2.1.1.6.0` sysLocation (from `snmp.location`)
    ///
    /// Anything else returns `None`.
    pub fn snmp_get(&self, oid: &str) -> Option<String> {
        let oid = oid.trim().trim_start_matches('.');
        // Accept both the full instance OID (... .0) and the bare MIB
        // object OID (... without .0).
        let base = oid.strip_suffix(".0").unwrap_or(oid);
        match base {
            "1.3.6.1.2.1.1.1" => Some("NetworkSandbox Switch (modelled SNMP agent)".to_string()),
            "1.3.6.1.2.1.1.2" => Some("1.3.6.1.4.1.99999".to_string()),
            "1.3.6.1.2.1.1.3" => Some("0".to_string()),
            "1.3.6.1.2.1.1.4" => Some(if self.snmp.contact.is_empty() {
                "unset".to_string()
            } else {
                self.snmp.contact.clone()
            }),
            "1.3.6.1.2.1.1.5" => Some("NetworkSandbox-switch".to_string()),
            "1.3.6.1.2.1.1.6" => Some(if self.snmp.location.is_empty() {
                "unset".to_string()
            } else {
                self.snmp.location.clone()
            }),
            _ => None,
        }
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str("Telemetry:\n");
        out.push_str(&format!(
            "  SNMP: ro={} rw={} v3_users=[{}] traps=[{}] contact={} location={}\n",
            if self.snmp.community_ro.is_empty() {
                "(none)"
            } else {
                "(set)"
            },
            if self.snmp.community_rw.is_empty() {
                "(none)"
            } else {
                "(set)"
            },
            self.snmp.v3_users.join(", "),
            self.snmp.traps.join(", "),
            if self.snmp.contact.is_empty() {
                "(none)"
            } else {
                &self.snmp.contact
            },
            if self.snmp.location.is_empty() {
                "(none)"
            } else {
                &self.snmp.location
            },
        ));
        out.push_str(&format!(
            "  Syslog: servers=[{}] level={}\n",
            self.syslog_servers.join(", "),
            if self.syslog_level.is_empty() {
                "(none)"
            } else {
                &self.syslog_level
            },
        ));
        out.push_str(&format!(
            "  sFlow: agent={} rate={}\n",
            self.sflow_agent.as_deref().unwrap_or("(none)"),
            self.sflow_rate,
        ));
        out.push_str(&format!(
            "  NetFlow collectors: [{}]\n",
            self.netflow_collectors.join(", ")
        ));
        out.push_str(&format!(
            "  IPFIX collectors: [{}]\n",
            self.ipfix_collectors.join(", ")
        ));
        if self.span_sessions.is_empty() {
            out.push_str("  SPAN sessions: (none)\n");
        } else {
            out.push_str("  SPAN sessions:\n");
            for (id, s) in &self.span_sessions {
                let sources: Vec<String> = s.sources.iter().map(|p| p.to_string()).collect();
                out.push_str(&format!(
                    "    {}: sources=[{}] dest={} kind={} direction={}\n",
                    id,
                    sources.join(", "),
                    s.dest,
                    if s.kind.is_empty() { "(none)" } else { &s.kind },
                    if s.direction.is_empty() {
                        "(none)"
                    } else {
                        &s.direction
                    },
                ));
            }
        }
        out.push_str(&format!(
            "  gNMI: {}  NETCONF: {}  RESTCONF: {}  OpenConfig: {}\n",
            on_off(self.gnmi_enabled),
            on_off(self.netconf_enabled),
            on_off(self.restconf_enabled),
            on_off(self.openconfig),
        ));
        if self.counters.is_empty() {
            out.push_str("  Counters: (none)\n");
        } else {
            out.push_str("  Counters:\n");
            for (k, v) in &self.counters {
                out.push_str(&format!("    {}: {}\n", k, v));
            }
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.snmp.community_ro.is_empty() {
            lines.push(format!(
                "snmp-server community {} RO",
                self.snmp.community_ro
            ));
        }
        if !self.snmp.community_rw.is_empty() {
            lines.push(format!(
                "snmp-server community {} RW",
                self.snmp.community_rw
            ));
        }
        for user in &self.snmp.v3_users {
            lines.push(format!("snmp-server user {} v3", user));
        }
        for trap in &self.snmp.traps {
            lines.push(format!("snmp-server enable traps {}", trap));
        }
        if !self.snmp.contact.is_empty() {
            lines.push(format!("snmp-server contact {}", self.snmp.contact));
        }
        if !self.snmp.location.is_empty() {
            lines.push(format!("snmp-server location {}", self.snmp.location));
        }
        for server in &self.syslog_servers {
            lines.push(format!("logging host {}", server));
        }
        if !self.syslog_level.is_empty() {
            lines.push(format!("logging trap {}", self.syslog_level));
        }
        if let Some(agent) = &self.sflow_agent {
            lines.push(format!("sflow agent {}", agent));
            if self.sflow_rate > 0 {
                lines.push(format!("sflow sampling-rate {}", self.sflow_rate));
            }
        }
        for collector in &self.netflow_collectors {
            lines.push(format!("ip flow-export destination {}", collector));
        }
        for collector in &self.ipfix_collectors {
            lines.push(format!("ipfix collector {}", collector));
        }
        for (id, s) in &self.span_sessions {
            for src in &s.sources {
                lines.push(format!("monitor session {} source port {}", id, src));
            }
            lines.push(format!(
                "monitor session {} destination port {}",
                id, s.dest
            ));
            if !s.kind.is_empty() {
                lines.push(format!("monitor session {} type {}", id, s.kind));
            }
            if !s.direction.is_empty() {
                lines.push(format!("monitor session {} direction {}", id, s.direction));
            }
        }
        if self.gnmi_enabled {
            lines.push("gnmi enable".to_string());
        }
        if self.netconf_enabled {
            lines.push("netconf enable".to_string());
        }
        if self.restconf_enabled {
            lines.push("restconf enable".to_string());
        }
        if self.openconfig {
            lines.push("openconfig enable".to_string());
        }
        lines
    }
}

fn on_off(v: bool) -> &'static str {
    if v {
        "on"
    } else {
        "off"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_span() -> TelemetryState {
        let mut st = TelemetryState::default();
        st.span_sessions.insert(
            1,
            SpanSession {
                id: 1,
                sources: vec![2, 3],
                dest: 9,
                kind: "local".to_string(),
                direction: "both".to_string(),
            },
        );
        st
    }

    #[test]
    fn span_mirror_lookup() {
        let st = state_with_span();
        assert_eq!(st.span_mirror(1, 2), Some(9));
        assert_eq!(st.span_mirror(1, 3), Some(9));
        // Port 4 is not a source of session 1.
        assert_eq!(st.span_mirror(1, 4), None);
        // Unknown session.
        assert_eq!(st.span_mirror(99, 2), None);
    }

    #[test]
    fn flow_record_counting() {
        let mut st = TelemetryState::default();
        let r1 = st.flow_record(0x0a000001, 0x0a000002, 6, 1500);
        assert!(r1.contains("10.0.0.1"), "record: {r1}");
        assert!(r1.contains("10.0.0.2"), "record: {r1}");
        assert!(r1.contains("tcp"), "record: {r1}");
        assert!(r1.contains("1500"), "record: {r1}");
        let r2 = st.flow_record(0x0a000001, 0x0a000003, 17, 500);
        assert!(r2.contains("udp"), "record: {r2}");
        assert_eq!(st.counter("flow_records"), 2);
        assert_eq!(st.counter("flow_bytes"), 2000);
        assert_eq!(st.counter("flow_proto_tcp"), 1);
        assert_eq!(st.counter("flow_proto_udp"), 1);
        assert_eq!(st.counter("no-such-counter"), 0);
    }

    #[test]
    fn snmp_get_known_and_unknown_oid() {
        let mut st = TelemetryState::default();
        st.snmp.contact = "netops@example.test".to_string();
        st.snmp.location = "lab-rack-1".to_string();
        assert_eq!(
            st.snmp_get("1.3.6.1.2.1.1.1.0").as_deref(),
            Some("NetworkSandbox Switch (modelled SNMP agent)")
        );
        assert_eq!(
            st.snmp_get("1.3.6.1.2.1.1.5.0").as_deref(),
            Some("NetworkSandbox-switch")
        );
        // sysUpTime is modelled as 0; sysContact/sysLocation come from state.
        assert_eq!(st.snmp_get("1.3.6.1.2.1.1.3.0").as_deref(), Some("0"));
        assert_eq!(
            st.snmp_get("1.3.6.1.2.1.1.4.0").as_deref(),
            Some("netops@example.test")
        );
        assert_eq!(
            st.snmp_get("1.3.6.1.2.1.1.6.0").as_deref(),
            Some("lab-rack-1")
        );
        // Bare OID (no trailing .0) and leading-dot forms also work.
        assert!(st.snmp_get("1.3.6.1.2.1.1.1").is_some());
        assert!(st.snmp_get(".1.3.6.1.2.1.1.5.0").is_some());
        // Unknown OIDs return None.
        assert_eq!(st.snmp_get("1.3.6.1.2.1.1.99.0"), None);
        assert_eq!(st.snmp_get("1.3.6.1.2.1.2.1.0"), None);
        assert_eq!(st.snmp_get("not-an-oid"), None);
    }

    #[test]
    fn show_and_save_lines() {
        let mut st = state_with_span();
        st.snmp.community_ro = "public".to_string();
        st.syslog_servers.push("10.0.0.53".to_string());
        st.syslog_level = "informational".to_string();
        st.netflow_collectors.push("10.0.0.100:2055".to_string());
        st.gnmi_enabled = true;
        let show = st.show();
        assert!(show.contains("SNMP"), "show: {show}");
        assert!(show.contains("SPAN"), "show: {show}");
        assert!(show.contains("gNMI: on"), "show: {show}");
        let saved = st.save_lines();
        assert!(saved.contains(&"snmp-server community public RO".to_string()));
        assert!(saved.contains(&"logging host 10.0.0.53".to_string()));
        assert!(saved.contains(&"logging trap informational".to_string()));
        assert!(saved.contains(&"ip flow-export destination 10.0.0.100:2055".to_string()));
        assert!(saved.contains(&"monitor session 1 source port 2".to_string()));
        assert!(saved.contains(&"monitor session 1 destination port 9".to_string()));
        assert!(saved.contains(&"gnmi enable".to_string()));
    }
}
