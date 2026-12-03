//! Management plane: SSH, NTP/PTP, DNS, DHCP client/server/relay,
//! AAA, configuration checkpoints / rollback / diff, ZTP, and local users.
//!
//! This module is pure state plus formatting. It uses only `std` and does
//! not import `crate::model::Switch`, so the integrator can wire it into
//! `model.rs` / `cli.rs` / `dataplane.rs` without creating a cycle.
//!
//! Security note: `UserEntry` NEVER stores passwords — only the username,
//! privilege level and role. Password hashes / secrets belong in the
//! credential store, not in switch state or in `save_lines` output.

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::BTreeMap;

/// One DHCP server pool.
#[derive(Clone, Debug, Default)]
pub struct DhcpPool {
    pub name: String,
    pub network: String,
    pub range_start: String,
    pub range_end: String,
    pub gateway: String,
    pub dns: String,
}

/// AAA configuration: method (`local`, `radius`, `tacacs`, ...) plus the
/// AAA server addresses for that method.
#[derive(Clone, Debug, Default)]
pub struct AaaState {
    pub method: String,
    pub servers: Vec<String>,
}

/// A local user. NEVER stores a password (see module docs).
#[derive(Clone, Debug, Default)]
pub struct UserEntry {
    pub name: String,
    pub privilege: u8,
    pub role: String,
}

#[derive(Clone, Debug, Default)]
pub struct MgmtState {
    pub ssh_enabled: bool,
    pub ssh_port: u16,
    pub ntp_servers: Vec<String>,
    pub ntp_stratum: u8,
    pub ptp_mode: String,
    pub dns_servers: Vec<String>,
    pub domain: String,
    pub dhcp_client: bool,
    pub dhcp_server_pools: BTreeMap<String, DhcpPool>,
    pub dhcp_relay_servers: Vec<String>,
    pub aaa: AaaState,
    pub checkpoints: BTreeMap<String, String>,
    pub ztp_enabled: bool,
    pub users: BTreeMap<String, UserEntry>,
    /// Deterministic DHCP leases: client MAC -> allocated address.
    /// No lease expiry / persistence beyond this in-memory map.
    pub leases: BTreeMap<[u8; 6], String>,
}

/// Parse a dotted-quad IPv4 address into a host-order `u32`.
fn parse_ipv4(s: &str) -> Option<u32> {
    let s = s.trim();
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut ip: u32 = 0;
    for part in parts {
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let octet: u32 = part.parse().ok()?;
        if octet > 255 {
            return None;
        }
        ip = (ip << 8) | octet;
    }
    Some(ip)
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

/// FNV-1a 64-bit hash. Deterministic across runs (unlike `DefaultHasher`
/// / `RandomState`), which is what makes `dhcp_allocate` deterministic.
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Line diff between two configs, as a free function so callers without
/// a `MgmtState` can use it too. Lines in `b` but not in `a` are
/// prefixed `+`; lines in `a` but not in `b` are prefixed `-`
/// (removals first, in `a` order, then additions in `b` order).
/// Comparison is set-based: duplicate identical lines are reported once.
pub fn config_diff(a: &str, b: &str) -> Vec<String> {
    let a_lines: Vec<&str> = a.lines().collect();
    let b_lines: Vec<&str> = b.lines().collect();
    let mut out = Vec::new();
    for line in &a_lines {
        if !b_lines.contains(line) && !out.iter().any(|l: &String| l == &format!("-{}", line)) {
            out.push(format!("-{}", line));
        }
    }
    for line in &b_lines {
        if !a_lines.contains(line) && !out.iter().any(|l: &String| l == &format!("+{}", line)) {
            out.push(format!("+{}", line));
        }
    }
    out
}

impl MgmtState {
    /// Save the current config text under `name`, overwriting any
    /// checkpoint with the same name.
    pub fn checkpoint(&mut self, name: &str, config: &str) {
        self.checkpoints
            .insert(name.to_string(), config.to_string());
    }

    /// Return the config saved under `name`, or `None` when there is no
    /// such checkpoint. This is a plain restore of saved text; applying
    /// it to the running switch is the caller's job.
    pub fn rollback(&self, name: &str) -> Option<String> {
        self.checkpoints.get(name).cloned()
    }

    /// Line diff: lines in `b` not in `a` prefixed `+`, lines in `a`
    /// not in `b` prefixed `-`. See `config_diff` for the exact rules.
    pub fn diff(&self, a: &str, b: &str) -> Vec<String> {
        config_diff(a, b)
    }

    /// Deterministically allocate an address from pool `pool` for `mac`.
    ///
    /// The offset into the pool range is `FNV-1a(mac) % range_size`,
    /// where `range_size = range_end - range_start + 1` (inclusive).
    /// The same MAC always gets the same address from the same pool,
    /// and a repeat call returns the recorded lease. Different MACs may
    /// collide on the same address when the range is smaller than the
    /// number of clients — this is a lab model, not a full lease server.
    /// Returns `None` when the pool does not exist or its range is
    /// unparseable / empty (`range_end < range_start`).
    pub fn dhcp_allocate(&mut self, pool: &str, mac: [u8; 6]) -> Option<String> {
        // The pool must exist first: an unknown pool allocates nothing,
        // even for a MAC that already holds a lease from another pool.
        let pool_state = self.dhcp_server_pools.get(pool)?;
        if let Some(leased) = self.leases.get(&mac) {
            return Some(leased.clone());
        }
        let start = parse_ipv4(&pool_state.range_start)?;
        let end = parse_ipv4(&pool_state.range_end)?;
        if end < start {
            return None;
        }
        let range_size = (end as u64) - (start as u64) + 1;
        let offset = fnv1a_64(&mac) % range_size;
        let addr = fmt_ipv4(start + offset as u32);
        self.leases.insert(mac, addr.clone());
        Some(addr)
    }

    /// Look up the recorded lease for `mac`, if any.
    pub fn dhcp_lease(&self, mac: [u8; 6]) -> Option<&str> {
        self.leases.get(&mac).map(|s| s.as_str())
    }

    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str("Management:\n");
        out.push_str(&format!(
            "  SSH: {} port={}\n",
            on_off(self.ssh_enabled),
            self.ssh_port,
        ));
        out.push_str(&format!(
            "  NTP: servers=[{}] stratum={}\n",
            self.ntp_servers.join(", "),
            self.ntp_stratum,
        ));
        out.push_str(&format!(
            "  PTP mode: {}\n",
            if self.ptp_mode.is_empty() {
                "(none)"
            } else {
                &self.ptp_mode
            },
        ));
        out.push_str(&format!(
            "  DNS: servers=[{}] domain={}\n",
            self.dns_servers.join(", "),
            if self.domain.is_empty() {
                "(none)"
            } else {
                &self.domain
            },
        ));
        out.push_str(&format!(
            "  DHCP client: {}  relay servers: [{}]\n",
            on_off(self.dhcp_client),
            self.dhcp_relay_servers.join(", "),
        ));
        if self.dhcp_server_pools.is_empty() {
            out.push_str("  DHCP pools: (none)\n");
        } else {
            out.push_str("  DHCP pools:\n");
            for (name, p) in &self.dhcp_server_pools {
                out.push_str(&format!(
                    "    {}: network={} range={}-{} gateway={} dns={}\n",
                    name, p.network, p.range_start, p.range_end, p.gateway, p.dns,
                ));
            }
        }
        out.push_str(&format!(
            "  AAA: method={} servers=[{}]\n",
            if self.aaa.method.is_empty() {
                "(none)"
            } else {
                &self.aaa.method
            },
            self.aaa.servers.join(", "),
        ));
        if self.checkpoints.is_empty() {
            out.push_str("  Checkpoints: (none)\n");
        } else {
            let names: Vec<&str> = self.checkpoints.keys().map(|s| s.as_str()).collect();
            out.push_str(&format!("  Checkpoints: [{}]\n", names.join(", ")));
        }
        out.push_str(&format!("  ZTP: {}\n", on_off(self.ztp_enabled)));
        if self.users.is_empty() {
            out.push_str("  Users: (none)\n");
        } else {
            out.push_str("  Users:\n");
            for (name, u) in &self.users {
                out.push_str(&format!(
                    "    {}: privilege={} role={}\n",
                    name,
                    u.privilege,
                    if u.role.is_empty() { "(none)" } else { &u.role },
                ));
            }
        }
        out.push_str(&format!("  DHCP leases: {}\n", self.leases.len()));
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if self.ssh_enabled {
            lines.push("ip ssh server".to_string());
            if self.ssh_port != 0 && self.ssh_port != 22 {
                lines.push(format!("ip ssh port {}", self.ssh_port));
            }
        }
        for server in &self.ntp_servers {
            lines.push(format!("ntp server {}", server));
        }
        if !self.ptp_mode.is_empty() {
            lines.push(format!("ptp mode {}", self.ptp_mode));
        }
        for server in &self.dns_servers {
            lines.push(format!("ip name-server {}", server));
        }
        if !self.domain.is_empty() {
            lines.push(format!("ip domain-name {}", self.domain));
        }
        if self.dhcp_client {
            lines.push("ip address dhcp".to_string());
        }
        for (name, p) in &self.dhcp_server_pools {
            lines.push(format!("ip dhcp pool {}", name));
            if !p.network.is_empty() {
                lines.push(format!(" network {}", p.network));
            }
            if !p.range_start.is_empty() && !p.range_end.is_empty() {
                lines.push(format!(" address range {} {}", p.range_start, p.range_end));
            }
            if !p.gateway.is_empty() {
                lines.push(format!(" default-router {}", p.gateway));
            }
            if !p.dns.is_empty() {
                lines.push(format!(" dns-server {}", p.dns));
            }
        }
        for server in &self.dhcp_relay_servers {
            lines.push(format!("ip helper-address {}", server));
        }
        if !self.aaa.method.is_empty() {
            lines.push(format!(
                "aaa authentication login default {}",
                self.aaa.method
            ));
            for server in &self.aaa.servers {
                let kind = if self.aaa.method.contains("radius") {
                    "radius-server host"
                } else if self.aaa.method.contains("tacacs") {
                    "tacacs-server host"
                } else {
                    "aaa server"
                };
                lines.push(format!("{} {}", kind, server));
            }
        }
        if self.ztp_enabled {
            lines.push("ztp enable".to_string());
        }
        for (name, u) in &self.users {
            let mut line = format!("username {} privilege {}", name, u.privilege);
            if !u.role.is_empty() {
                line.push_str(&format!(" role {}", u.role));
            }
            lines.push(line);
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

    fn pool_state() -> MgmtState {
        let mut st = MgmtState::default();
        st.dhcp_server_pools.insert(
            "lan".to_string(),
            DhcpPool {
                name: "lan".to_string(),
                network: "10.0.0.0/24".to_string(),
                range_start: "10.0.0.100".to_string(),
                range_end: "10.0.0.199".to_string(),
                gateway: "10.0.0.1".to_string(),
                dns: "10.0.0.53".to_string(),
            },
        );
        st
    }

    #[test]
    fn checkpoint_and_rollback() {
        let mut st = MgmtState::default();
        assert_eq!(st.rollback("v1"), None);
        st.checkpoint("v1", "hostname sw1\nvlan 10\n");
        st.checkpoint("v2", "hostname sw1\nvlan 20\n");
        assert_eq!(
            st.rollback("v1").as_deref(),
            Some("hostname sw1\nvlan 10\n")
        );
        assert_eq!(
            st.rollback("v2").as_deref(),
            Some("hostname sw1\nvlan 20\n")
        );
        assert_eq!(st.rollback("v3"), None);
        // Overwriting a checkpoint replaces it.
        st.checkpoint("v1", "hostname sw2\n");
        assert_eq!(st.rollback("v1").as_deref(), Some("hostname sw2\n"));
    }

    #[test]
    fn diff_lines() {
        let st = MgmtState::default();
        let a = "hostname sw1\nvlan 10\nntp server 10.0.0.1\n";
        let b = "hostname sw1\nvlan 20\nntp server 10.0.0.1\nlogging host 10.0.0.2\n";
        let d = st.diff(a, b);
        assert!(d.contains(&"-vlan 10".to_string()), "diff: {d:?}");
        assert!(d.contains(&"+vlan 20".to_string()), "diff: {d:?}");
        assert!(
            d.contains(&"+logging host 10.0.0.2".to_string()),
            "diff: {d:?}"
        );
        assert!(!d.iter().any(|l| l.contains("hostname")), "diff: {d:?}");
        assert!(!d.iter().any(|l| l.contains("ntp server")), "diff: {d:?}");
        // Identical configs produce an empty diff.
        assert!(st.diff(a, a).is_empty());
        // Free-function form agrees with the method.
        assert_eq!(config_diff(a, b), d);
    }

    #[test]
    fn dhcp_allocation_deterministic_and_in_range() {
        let mut st = pool_state();
        let mac: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let first = st.dhcp_allocate("lan", mac).expect("allocation");
        // Deterministic: repeat calls (and a fresh state) give the same address.
        assert_eq!(
            st.dhcp_allocate("lan", mac).as_deref(),
            Some(first.as_str())
        );
        let mut fresh = pool_state();
        assert_eq!(
            fresh.dhcp_allocate("lan", mac).as_deref(),
            Some(first.as_str())
        );
        // In range 10.0.0.100-10.0.0.199.
        let ip = parse_ipv4(&first).expect("allocated address parses");
        assert!(
            (0x0a000064..=0x0a0000c7).contains(&ip),
            "allocated {first} out of range"
        );
        assert_eq!(st.dhcp_lease(mac), Some(first.as_str()));
        // A different MAC gets a (deterministic) address, also in range.
        let other = st
            .dhcp_allocate("lan", [0x02, 0, 0, 0, 0, 0x02])
            .expect("allocation for second mac");
        let ip2 = parse_ipv4(&other).expect("second address parses");
        assert!(
            (0x0a000064..=0x0a0000c7).contains(&ip2),
            "allocated {other}"
        );
        // Unknown pool, and a pool with a bad range, allocate nothing.
        assert_eq!(st.dhcp_allocate("no-such-pool", mac), None);
        let mut bad = MgmtState::default();
        bad.dhcp_server_pools.insert(
            "bad".to_string(),
            DhcpPool {
                name: "bad".to_string(),
                network: String::new(),
                range_start: "10.0.0.200".to_string(),
                range_end: "10.0.0.100".to_string(),
                gateway: String::new(),
                dns: String::new(),
            },
        );
        assert_eq!(bad.dhcp_allocate("bad", mac), None);
    }

    #[test]
    fn show_and_save_lines() {
        let mut st = pool_state();
        st.ssh_enabled = true;
        st.ssh_port = 2222;
        st.ntp_servers.push("10.0.0.1".to_string());
        st.dns_servers.push("10.0.0.53".to_string());
        st.domain = "lab.test".to_string();
        st.users.insert(
            "admin".to_string(),
            UserEntry {
                name: "admin".to_string(),
                privilege: 15,
                role: "admin".to_string(),
            },
        );
        st.checkpoint("v1", "hostname sw1\n");
        let show = st.show();
        assert!(show.contains("SSH: on"), "show: {show}");
        assert!(show.contains("admin"), "show: {show}");
        assert!(show.contains("Checkpoints: [v1]"), "show: {show}");
        let saved = st.save_lines();
        assert!(saved.contains(&"ip ssh server".to_string()));
        assert!(saved.contains(&"ip ssh port 2222".to_string()));
        assert!(saved.contains(&"ntp server 10.0.0.1".to_string()));
        assert!(saved.contains(&"ip name-server 10.0.0.53".to_string()));
        assert!(saved.contains(&"ip domain-name lab.test".to_string()));
        assert!(saved.contains(&"ip dhcp pool lan".to_string()));
        assert!(saved.contains(&" default-router 10.0.0.1".to_string()));
        assert!(saved.contains(&"username admin privilege 15 role admin".to_string()));
        // No password material anywhere in saved output.
        assert!(!saved.iter().any(|l| l.contains("password")));
    }
}
