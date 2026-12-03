//! Shared neighbour registry — EMULATED peer discovery.
//!
//! Each router publishes its identity, interfaces and protocol hello data to
//! a small line-based file in a shared directory (the Docker volume
//! `drones-lab-state`, or `<data-dir>/../lab-state` when run locally).
//! Peers read the directory once a second. There are no real LLDP/OSPF/BGP
//! frames on the wire in v1; every output derived from this registry is
//! labelled EMULATED in the docs. The format is deliberately line-based so
//! it can be inspected with `cat` and parsed without a JSON dependency.
//!
//! File: `<registry-dir>/<hostname>.reg`
//! ```text
//! router router
//! flavour eos
//! updated 1769900000
//! iface Ethernet1 10.0.0.1/30 up
//! ospf 1 10.0.0.1 area 0 hello 10 dead 40 network broadcast iface Ethernet1 addr 10.0.0.1
//! bgp 65001 10.0.0.1 neighbour 10.0.0.2
//! lldp on
//! cdp off
//! rib 10.1.0.0/24 connected
//! ```

use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug)]
pub struct RegIface {
    pub name: String,
    pub addrs: Vec<(Ipv4Addr, u8)>,
    pub up: bool,
}

#[derive(Clone, Debug)]
pub struct RegOspf {
    pub process: u32,
    pub router_id: Ipv4Addr,
    pub area: String,
    pub hello: u32,
    pub dead: u32,
    pub network: String,
    pub iface: String,
    pub addr: Ipv4Addr,
}

#[derive(Clone, Debug)]
pub struct RegBgp {
    pub asn: u32,
    pub router_id: Ipv4Addr,
    pub neighbours: Vec<Ipv4Addr>,
}

#[derive(Clone, Debug, Default)]
pub struct RegistryEntry {
    pub hostname: String,
    pub flavour: String,
    pub updated_unix: u64,
    pub ifaces: Vec<RegIface>,
    pub ospf: Vec<RegOspf>,
    pub bgp: Vec<RegBgp>,
    pub lldp: bool,
    pub cdp: bool,
    /// (prefix, len, source) — connected + static prefixes this router
    /// advertises to OSPF/BGP peers.
    pub rib: Vec<(Ipv4Addr, u8, String)>,
}

impl RegistryEntry {
    pub fn render(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("router {}\n", self.hostname));
        out.push_str(&format!("flavour {}\n", self.flavour));
        out.push_str(&format!("updated {}\n", self.updated_unix));
        for i in &self.ifaces {
            let addrs: Vec<String> = i
                .addrs
                .iter()
                .map(|(a, l)| format!("{}/{}", a, l))
                .collect();
            out.push_str(&format!(
                "iface {} {} {}\n",
                i.name,
                addrs.join(","),
                if i.up { "up" } else { "down" }
            ));
        }
        for o in &self.ospf {
            out.push_str(&format!(
                "ospf {} {} area {} hello {} dead {} network {} iface {} addr {}\n",
                o.process, o.router_id, o.area, o.hello, o.dead, o.network, o.iface, o.addr
            ));
        }
        for b in &self.bgp {
            let nbrs: Vec<String> = b.neighbours.iter().map(|a| a.to_string()).collect();
            out.push_str(&format!(
                "bgp {} {} neighbour {}\n",
                b.asn,
                b.router_id,
                nbrs.join(",")
            ));
        }
        out.push_str(&format!("lldp {}\n", if self.lldp { "on" } else { "off" }));
        out.push_str(&format!("cdp {}\n", if self.cdp { "on" } else { "off" }));
        for (p, l, src) in &self.rib {
            out.push_str(&format!("rib {}/{} {}\n", p, l, src));
        }
        out
    }

    pub fn parse(text: &str) -> Option<RegistryEntry> {
        let mut e = RegistryEntry::default();
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }
            match parts[0] {
                "router" if parts.len() >= 2 => e.hostname = parts[1].to_string(),
                "flavour" if parts.len() >= 2 => e.flavour = parts[1].to_string(),
                "updated" if parts.len() >= 2 => {
                    e.updated_unix = parts[1].parse().unwrap_or(0)
                }
                "iface" if parts.len() >= 4 => {
                    let mut addrs = Vec::new();
                    for a in parts[2].split(',') {
                        if let Some((ip, len)) = crate::net::parse_prefix(a) {
                            addrs.push((ip, len));
                        }
                    }
                    e.ifaces.push(RegIface {
                        name: parts[1].to_string(),
                        addrs,
                        up: parts[3] == "up",
                    });
                }
                "ospf" if parts.len() >= 15 => {
                    let router_id: Ipv4Addr = parts[2].parse().ok()?;
                    let addr: Ipv4Addr = parts[14].parse().ok()?;
                    e.ospf.push(RegOspf {
                        process: parts[1].parse().ok()?,
                        router_id,
                        area: parts[4].to_string(),
                        hello: parts[6].parse().ok()?,
                        dead: parts[8].parse().ok()?,
                        network: parts[10].to_string(),
                        iface: parts[12].to_string(),
                        addr,
                    });
                }
                "bgp" if parts.len() >= 4 => {
                    let router_id: Ipv4Addr = parts[2].parse().ok()?;
                    let mut neighbours = Vec::new();
                    if let Some(list) = parts.get(4) {
                        for a in list.split(',') {
                            if let Ok(ip) = a.parse::<Ipv4Addr>() {
                                neighbours.push(ip);
                            }
                        }
                    }
                    e.bgp.push(RegBgp {
                        asn: parts[1].parse().ok()?,
                        router_id,
                        neighbours,
                    });
                }
                "lldp" if parts.len() >= 2 => e.lldp = parts[1] == "on",
                "cdp" if parts.len() >= 2 => e.cdp = parts[1] == "on",
                "rib" if parts.len() >= 3 => {
                    if let Some((p, l)) = crate::net::parse_prefix(parts[1]) {
                        e.rib.push((p, l, parts[2].to_string()));
                    }
                }
                _ => {}
            }
        }
        if e.hostname.is_empty() {
            return None;
        }
        Some(e)
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Publish our entry (atomic-ish: write temp file, rename).
pub fn publish(dir: &Path, entry: &RegistryEntry) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(".{}.reg.tmp", entry.hostname));
    let dst = dir.join(format!("{}.reg", entry.hostname));
    fs::write(&tmp, entry.render())?;
    fs::rename(tmp, dst)?;
    Ok(())
}

/// Load all entries in the directory, dropping our own and stale ones
/// (older than 30 s).
pub fn load_all(dir: &Path, self_hostname: &str) -> Vec<RegistryEntry> {
    let mut out = Vec::new();
    let now = now_unix();
    let rd = match fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for ent in rd.flatten() {
        let p: PathBuf = ent.path();
        if p.extension().map(|e| e != "reg").unwrap_or(true) {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&p) {
            if let Some(e) = RegistryEntry::parse(&text) {
                if e.hostname == self_hostname {
                    continue;
                }
                if now.saturating_sub(e.updated_unix) > 30 {
                    continue;
                }
                out.push(e);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_parse_roundtrip() {
        let mut e = RegistryEntry {
            hostname: "router".to_string(),
            flavour: "eos".to_string(),
            updated_unix: 1769900000,
            ..Default::default()
        };
        e.ifaces.push(RegIface {
            name: "Ethernet1".to_string(),
            addrs: vec![("10.0.0.1".parse().unwrap(), 30)],
            up: true,
        });
        e.ospf.push(RegOspf {
            process: 1,
            router_id: "10.0.0.1".parse().unwrap(),
            area: "0".to_string(),
            hello: 10,
            dead: 40,
            network: "broadcast".to_string(),
            iface: "Ethernet1".to_string(),
            addr: "10.0.0.1".parse().unwrap(),
        });
        e.bgp.push(RegBgp {
            asn: 65001,
            router_id: "10.0.0.1".parse().unwrap(),
            neighbours: vec!["10.0.0.2".parse().unwrap()],
        });
        e.lldp = true;
        e.rib.push(("10.1.0.0".parse().unwrap(), 24, "connected".to_string()));
        let text = e.render();
        let back = RegistryEntry::parse(&text).unwrap();
        assert_eq!(back.hostname, "router");
        assert_eq!(back.ospf.len(), 1);
        assert_eq!(back.ospf[0].hello, 10);
        assert_eq!(back.bgp[0].asn, 65001);
        assert!(back.lldp);
        assert_eq!(back.rib.len(), 1);
    }
}
