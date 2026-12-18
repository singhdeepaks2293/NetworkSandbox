//! FortiGate-style virtual firewall (DRN-FGT) — config model.
//!
//! FortiOS 7.4 (7.4.1-era surface). Drones branding only: model DRN-FGT,
//! no Fortinet names or trademarks in device output.
//!
//! Design: a generic table/entry engine. Each config table is described by
//! a `TableSpec` (fields, validators, required fields, reference checks);
//! entries store ordered `set <field> <values>` pairs. Rendering
//! (`show` / `show full-configuration`) and re-parsing (startup-config
//! reload) go through the same field specs, so what is shown is what is
//! stored. Secrets are stored hashed (Drones `sha256$<salt>$<hex>` form,
//! see drones-core `hash_secret`) and rendered as
//! `set <field> ENC <hash>` — the ENC form matches FortiOS; only the hash
//! format is Drones-invented (documented in README.md).
//!
//! REAL vs NOT IMPLEMENTED (Phase 1): every table/field below is REAL.
//! Anything the research could not verify (research report §8) is NOT
//! implemented and rejected with an honest error, never invented.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::SystemTime;

// ---------------------------------------------------------------------------
// Errors (research §4.2 — best-evidenced FortiOS shapes, flagged UNVERIFIED)
// ---------------------------------------------------------------------------

/// `command parse error before '<token>'` + `Command fail. Return code -61`
pub fn parse_error(token: &str) -> String {
    format!(
        "command parse error before '{}'\nCommand fail. Return code -61",
        token
    )
}

/// `value parse error before '<value>'` + `Command fail. Return code -3`
pub fn value_error(value: &str) -> String {
    format!(
        "value parse error before '{}'\nCommand fail. Return code -3",
        value
    )
}

/// `entry not found in datasource` + `Command fail. Return code -3`
pub fn datasource_error() -> String {
    "entry not found in datasource\nCommand fail. Return code -3".to_string()
}

/// Drones honest-NI error (clearly our wording, never a fake vendor line).
pub fn not_implemented(reason: &str) -> String {
    format!("Command fail. Not implemented in this build: {}", reason)
}

// ---------------------------------------------------------------------------
// Field validation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum FieldKind {
    /// Free text (one token; quotes stripped by the tokenizer).
    Free,
    /// One of an enum list.
    Enum(&'static [&'static str]),
    /// IPv4 address.
    Ip,
    /// `<ip> <netmask>` or `<ip>/<prefix>` pair (stored normalized as
    /// `<ip> <netmask>`).
    IpMask,
    /// Integer in range.
    Int(i64, i64),
    /// `<low>[-<high>[:<srclow>-<srchigh>]]` port range, 0..=65535.
    PortRange,
    /// Secret: stored hashed, rendered `ENC <hash>`.
    Secret,
    /// Space-separated list of free tokens (member lists).
    List,
}

#[derive(Clone, Debug)]
pub struct FieldSpec {
    pub name: &'static str,
    pub kind: FieldKind,
    /// Rendered in `show full-configuration` when never set.
    pub default: Option<&'static str>,
    /// Rendered in plain `show` even when it equals the default
    /// (platform-created entries such as interface ip/allowaccess).
    pub always_show: bool,
}

impl FieldSpec {
    pub const fn free(name: &'static str) -> Self {
        FieldSpec {
            name,
            kind: FieldKind::Free,
            default: None,
            always_show: false,
        }
    }
    pub const fn en(
        name: &'static str,
        values: &'static [&'static str],
        default: &'static str,
    ) -> Self {
        FieldSpec {
            name,
            kind: FieldKind::Enum(values),
            default: Some(default),
            always_show: false,
        }
    }
    pub const fn en_nodefault(name: &'static str, values: &'static [&'static str]) -> Self {
        FieldSpec {
            name,
            kind: FieldKind::Enum(values),
            default: None,
            always_show: false,
        }
    }
    pub const fn int(name: &'static str, lo: i64, hi: i64) -> Self {
        FieldSpec {
            name,
            kind: FieldKind::Int(lo, hi),
            default: None,
            always_show: false,
        }
    }
}

/// Validate + normalize `set` values for one field. Returns the values to
/// store, or an error string (already in FortiOS error form).
pub fn validate_field(spec: &FieldSpec, values: &[String]) -> Result<Vec<String>, String> {
    match &spec.kind {
        FieldKind::Free => {
            if values.len() != 1 {
                return Err(value_error(&values.join(" ")));
            }
            Ok(values.to_vec())
        }
        FieldKind::List => {
            if values.is_empty() {
                return Err(value_error(""));
            }
            Ok(values.to_vec())
        }
        FieldKind::Enum(allowed) => {
            if values.len() != 1 || !allowed.contains(&values[0].as_str()) {
                return Err(value_error(&values.join(" ")));
            }
            Ok(values.to_vec())
        }
        FieldKind::Ip => {
            if values.len() != 1 || Ipv4Addr::from_str(&values[0]).is_err() {
                return Err(value_error(&values.join(" ")));
            }
            Ok(values.to_vec())
        }
        FieldKind::IpMask => match parse_ipmask(values) {
            Some((ip, mask)) => Ok(vec![ip.to_string(), mask.to_string()]),
            None => Err(value_error(&values.join(" "))),
        },
        FieldKind::Int(lo, hi) => {
            if values.len() != 1 {
                return Err(value_error(&values.join(" ")));
            }
            match values[0].parse::<i64>() {
                Ok(v) if v >= *lo && v <= *hi => Ok(values.to_vec()),
                _ => Err(value_error(&values[0])),
            }
        }
        FieldKind::PortRange => {
            if values.is_empty() || values.len() > 16 {
                return Err(value_error(&values.join(" ")));
            }
            for v in values {
                if parse_port_range(v).is_none() {
                    return Err(value_error(v));
                }
            }
            Ok(values.to_vec())
        }
        FieldKind::Secret => {
            // `set <field> <clear>` (hashed at commit) or
            // `set <field> ENC <hash>` (stored verbatim, startup-config reload).
            if values.len() == 1 || (values.len() == 2 && values[0] == "ENC") {
                Ok(values.to_vec())
            } else {
                Err(value_error(&values.join(" ")))
            }
        }
    }
}

/// Parse `<ip> <netmask>` or `<ip>/<prefix>` into (ip, netmask).
pub fn parse_ipmask(values: &[String]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if values.len() == 1 {
        let mut parts = values[0].splitn(2, '/');
        let ip = Ipv4Addr::from_str(parts.next()?).ok()?;
        let prefix: u32 = parts.next()?.parse().ok()?;
        if prefix > 32 {
            return None;
        }
        let mask = if prefix == 0 {
            0u32
        } else {
            u32::MAX << (32 - prefix)
        };
        return Some((ip, Ipv4Addr::from(mask)));
    }
    if values.len() == 2 {
        let ip = Ipv4Addr::from_str(&values[0]).ok()?;
        let mask = Ipv4Addr::from_str(&values[1]).ok()?;
        // Mask must be a contiguous-ones mask.
        let m = u32::from(mask);
        let inv = !m;
        if inv != 0 && (inv & inv.wrapping_add(1)) != 0 {
            return None;
        }
        return Some((ip, mask));
    }
    None
}

/// A parsed port range: (dst low, dst high, optional src low/high).
pub type PortRange = (u16, u16, Option<(u16, u16)>);

/// Parse `<low>[-<high>[:<srclow>-<srchigh>]]`; all ports 0..=65535.
pub fn parse_port_range(s: &str) -> Option<PortRange> {
    let (dst, src) = match s.split_once(':') {
        Some((d, s)) => (d, Some(s)),
        None => (s, None),
    };
    let (lo, hi) = match dst.split_once('-') {
        Some((a, b)) => (a.parse::<u16>().ok()?, b.parse::<u16>().ok()?),
        None => {
            let p = dst.parse::<u16>().ok()?;
            (p, p)
        }
    };
    if lo > hi {
        return None;
    }
    let src = match src {
        Some(r) => match r.split_once('-') {
            Some((a, b)) => {
                let a = a.parse::<u16>().ok()?;
                let b = b.parse::<u16>().ok()?;
                if a > b {
                    return None;
                }
                Some((a, b))
            }
            None => {
                let p = r.parse::<u16>().ok()?;
                Some((p, p))
            }
        },
        None => None,
    };
    Some((lo, hi, src))
}

pub fn ip_in_subnet(ip: Ipv4Addr, net: Ipv4Addr, mask: Ipv4Addr) -> bool {
    (u32::from(ip) & u32::from(mask)) == (u32::from(net) & u32::from(mask))
}

// ---------------------------------------------------------------------------
// Entries and tables
// ---------------------------------------------------------------------------

/// One `edit <key>` entry: ordered `set` fields.
#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub key: String,
    pub fields: Vec<(String, Vec<String>)>,
    /// Built-in entries (e.g. address `all`, predefined services) cannot
    /// be deleted.
    pub builtin: bool,
}

impl Entry {
    pub fn new(key: &str) -> Self {
        Entry {
            key: key.to_string(),
            fields: Vec::new(),
            builtin: false,
        }
    }

    pub fn get(&self, field: &str) -> Option<&[String]> {
        self.fields
            .iter()
            .find(|(f, _)| f == field)
            .map(|(_, v)| v.as_slice())
    }

    pub fn get1(&self, field: &str) -> Option<&str> {
        self.get(field).and_then(|v| v.first().map(|s| s.as_str()))
    }

    pub fn set(&mut self, field: &str, values: Vec<String>) {
        if let Some(slot) = self.fields.iter_mut().find(|(f, _)| f == field) {
            slot.1 = values;
        } else {
            self.fields.push((field.to_string(), values));
        }
    }

    pub fn unset(&mut self, field: &str) {
        self.fields.retain(|(f, _)| f != field);
    }
}

/// Sub-table inside an entry (`config match` in user group,
/// `config secondaryip` in system interface).
#[derive(Clone, Debug)]
pub struct SubTableSpec {
    pub name: &'static str,
    pub fields: &'static [FieldSpec],
}

#[derive(Clone, Debug)]
pub struct TableSpec {
    /// Full path, e.g. `system interface`, `firewall policy`.
    pub path: &'static str,
    /// Short name used in the prompt, e.g. `interface`, `policy`.
    pub short: &'static str,
    /// Singleton table (no `edit` key): `system console`, `system global`.
    pub singleton: bool,
    /// Numeric edit key (policies).
    pub numeric_key: bool,
    pub fields: &'static [FieldSpec],
    /// Fields that must be non-empty at `next`/`end`.
    pub required: &'static [&'static str],
    pub sub_tables: &'static [SubTableSpec],
}

impl TableSpec {
    pub fn field(&self, name: &str) -> Option<&FieldSpec> {
        self.fields.iter().find(|f| f.name == name)
    }
}

// --- field lists (FortiOS 7.4, verified per research report §4) ---

const IFACE_FIELDS: &[FieldSpec] = &[
    FieldSpec::free("vdom"),
    FieldSpec::en("mode", &["static", "dhcp", "pppoe"], "static"),
    FieldSpec {
        name: "ip",
        kind: FieldKind::IpMask,
        default: None,
        always_show: true,
    },
    FieldSpec {
        name: "allowaccess",
        kind: FieldKind::List,
        default: None,
        always_show: true,
    },
    FieldSpec::en("status", &["up", "down", "enable", "disable"], "up"),
    FieldSpec::free("alias"),
    FieldSpec::free("description"),
    FieldSpec::en(
        "type",
        &["physical", "vlan", "aggregate", "loopback", "tunnel"],
        "physical",
    ),
    FieldSpec::int("mtu", 1, 65535),
    FieldSpec::en(
        "speed",
        &[
            "auto",
            "10half",
            "10full",
            "100half",
            "100full",
            "1000full",
            "2500full",
            "5000full",
            "10000full",
            "40000full",
            "100000full",
        ],
        "auto",
    ),
    FieldSpec::en("role", &["lan", "wan", "dmz", "undefined"], "undefined"),
    FieldSpec::int("vlanid", 1, 4094),
    FieldSpec {
        name: "member",
        kind: FieldKind::List,
        default: None,
        always_show: false,
    },
];

const SECONDARYIP_FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "ip",
    kind: FieldKind::IpMask,
    default: None,
    always_show: false,
}];

const GLOBAL_FIELDS: &[FieldSpec] = &[FieldSpec::free("hostname")];

const CONSOLE_FIELDS: &[FieldSpec] = &[
    FieldSpec::en("output", &["standard", "more"], "standard"),
    FieldSpec::en("login", &["enable", "disable"], "enable"),
    FieldSpec::en("fortiexplorer", &["enable", "disable"], "disable"),
];

const ADMIN_FIELDS: &[FieldSpec] = &[
    FieldSpec::free("accprofile"),
    FieldSpec {
        name: "password",
        kind: FieldKind::Secret,
        default: None,
        always_show: false,
    },
    FieldSpec::free("trusthost1"),
    FieldSpec::free("trusthost2"),
    FieldSpec::free("trusthost3"),
    FieldSpec::free("trusthost4"),
    FieldSpec::free("trusthost5"),
    FieldSpec::free("trusthost6"),
    FieldSpec::free("trusthost7"),
    FieldSpec::free("trusthost8"),
    FieldSpec::free("trusthost9"),
    FieldSpec::free("trusthost10"),
    FieldSpec::free("vdom"),
    FieldSpec::en("wildcard", &["enable", "disable"], "disable"),
    FieldSpec::en("remote-auth", &["enable", "disable"], "disable"),
    FieldSpec::free("remote-group"),
    FieldSpec::en("force-password-change", &["enable", "disable"], "disable"),
    FieldSpec::free("schedule"),
    FieldSpec::free("ssh-public-key1"),
    FieldSpec::free("ssh-public-key2"),
    FieldSpec::free("ssh-public-key3"),
    FieldSpec::en(
        "two-factor",
        &["disable", "fortitoken", "email", "sms"],
        "disable",
    ),
    FieldSpec::en("accprofile-override", &["enable", "disable"], "disable"),
];

const ACCPROFILE_GROUPS: &[&str] = &[
    "secfabgrp",
    "ftviewgrp",
    "authgrp",
    "sysgrp",
    "netgrp",
    "loggrp",
    "fwgrp",
    "vpngrp",
    "utmgrp",
    "wanoptgrp",
    "wifi",
];

const ACCPROFILE_FIELDS: &[FieldSpec] = &[
    FieldSpec::en(
        "secfabgrp",
        &["none", "read", "read-write", "custom"],
        "none",
    ),
    FieldSpec::en(
        "ftviewgrp",
        &["none", "read", "read-write", "custom"],
        "none",
    ),
    FieldSpec::en("authgrp", &["none", "read", "read-write", "custom"], "none"),
    FieldSpec::en("sysgrp", &["none", "read", "read-write", "custom"], "none"),
    FieldSpec::en("netgrp", &["none", "read", "read-write", "custom"], "none"),
    FieldSpec::en("loggrp", &["none", "read", "read-write", "custom"], "none"),
    FieldSpec::en("fwgrp", &["none", "read", "read-write", "custom"], "none"),
    FieldSpec::en("vpngrp", &["none", "read", "read-write", "custom"], "none"),
    FieldSpec::en("utmgrp", &["none", "read", "read-write", "custom"], "none"),
    FieldSpec::en(
        "wanoptgrp",
        &["none", "read", "read-write", "custom"],
        "none",
    ),
    FieldSpec::en("wifi", &["none", "read", "read-write", "custom"], "none"),
    FieldSpec::en("admintimeout-override", &["enable", "disable"], "disable"),
    FieldSpec::en("cli-diagnose", &["enable", "disable"], "disable"),
    FieldSpec::en("cli-get", &["enable", "disable"], "disable"),
    FieldSpec::en("cli-show", &["enable", "disable"], "disable"),
    FieldSpec::en("cli-exec", &["enable", "disable"], "disable"),
    FieldSpec::en("cli-config", &["enable", "disable"], "disable"),
];

const RADIUS_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "server",
        kind: FieldKind::Ip,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "secret",
        kind: FieldKind::Secret,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "secondary-server",
        kind: FieldKind::Ip,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "secondary-secret",
        kind: FieldKind::Secret,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "tertiary-server",
        kind: FieldKind::Ip,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "tertiary-secret",
        kind: FieldKind::Secret,
        default: None,
        always_show: false,
    },
    FieldSpec::int("timeout", 1, 300),
    FieldSpec::en(
        "auth-type",
        &["auto", "ms_chap_v2", "ms_chap", "chap", "pap"],
        "auto",
    ),
    FieldSpec {
        name: "nas-ip",
        kind: FieldKind::Ip,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "source-ip",
        kind: FieldKind::Ip,
        default: None,
        always_show: false,
    },
    FieldSpec::int("radius-port", 0, 65535),
    FieldSpec::en("radius-coa", &["enable", "disable"], "disable"),
    FieldSpec::int("acct-interim-interval", 60, 86400),
    FieldSpec::en("all-usergroup", &["enable", "disable"], "disable"),
    FieldSpec::en("use-management-vdom", &["enable", "disable"], "disable"),
];

const TACACS_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "server",
        kind: FieldKind::Ip,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "key",
        kind: FieldKind::Secret,
        default: None,
        always_show: false,
    },
    // `auto` is a Drones tolerance (full authen-type list UNVERIFIED).
    FieldSpec::en("authen-type", &["ascii", "auto"], "ascii"),
    FieldSpec::en("authorization", &["enable", "disable"], "disable"),
    FieldSpec {
        name: "source-ip",
        kind: FieldKind::Ip,
        default: None,
        always_show: false,
    },
];

const GROUP_MATCH_FIELDS: &[FieldSpec] = &[
    FieldSpec::free("server-name"),
    FieldSpec::free("group-name"),
];

const GROUP_FIELDS: &[FieldSpec] = &[
    FieldSpec::int("id", 0, 4294967295),
    FieldSpec::en(
        "group-type",
        &["firewall", "fsso-service", "rsso", "guest"],
        "firewall",
    ),
    FieldSpec::int("authtimeout", 0, 86400),
    FieldSpec {
        name: "member",
        kind: FieldKind::List,
        default: None,
        always_show: false,
    },
];

const ADDRESS_FIELDS: &[FieldSpec] = &[
    // Phase 1 subset: ipmask | iprange | fqdn | geography. Other types are
    // rejected as invalid values (UNVERIFIED/NI, see README).
    FieldSpec::en(
        "type",
        &["ipmask", "iprange", "fqdn", "geography"],
        "ipmask",
    ),
    FieldSpec {
        name: "subnet",
        kind: FieldKind::IpMask,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "start-ip",
        kind: FieldKind::Ip,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "end-ip",
        kind: FieldKind::Ip,
        default: None,
        always_show: false,
    },
    FieldSpec::free("fqdn"),
    FieldSpec::free("country"),
    FieldSpec::free("comment"),
    FieldSpec::en("visibility", &["enable", "disable"], "enable"),
];

const ADDRGRP_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "member",
        kind: FieldKind::List,
        default: None,
        always_show: false,
    },
    FieldSpec::free("comment"),
];

const SERVICE_FIELDS: &[FieldSpec] = &[
    FieldSpec::en(
        "protocol",
        &[
            "TCP/UDP/SCTP",
            "ICMP",
            "ICMP6",
            "IP",
            "HTTP",
            "FTP",
            "CONNECT",
            "SOCKS-TCP",
            "SOCKS-UDP",
            "ALL",
        ],
        "TCP/UDP/SCTP",
    ),
    FieldSpec {
        name: "tcp-portrange",
        kind: FieldKind::PortRange,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "udp-portrange",
        kind: FieldKind::PortRange,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "sctp-portrange",
        kind: FieldKind::PortRange,
        default: None,
        always_show: false,
    },
    FieldSpec::int("icmptype", 0, 255),
    FieldSpec::int("icmpcode", 0, 255),
    FieldSpec::int("protocol-number", 0, 255),
    FieldSpec::int("session-ttl", 0, 4294967295),
    FieldSpec::en("visibility", &["enable", "disable"], "enable"),
    FieldSpec::free("comment"),
];

const SERVICE_GROUP_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "member",
        kind: FieldKind::List,
        default: None,
        always_show: false,
    },
    FieldSpec::free("comment"),
];

const POLICY_FIELDS: &[FieldSpec] = &[
    FieldSpec::free("name"),
    FieldSpec::free("uuid"),
    FieldSpec {
        name: "srcintf",
        kind: FieldKind::List,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "dstintf",
        kind: FieldKind::List,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "srcaddr",
        kind: FieldKind::List,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "dstaddr",
        kind: FieldKind::List,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "srcaddr6",
        kind: FieldKind::List,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "dstaddr6",
        kind: FieldKind::List,
        default: None,
        always_show: false,
    },
    FieldSpec {
        name: "service",
        kind: FieldKind::List,
        default: None,
        always_show: false,
    },
    FieldSpec::en("action", &["accept", "deny"], "accept"),
    FieldSpec::en("status", &["enable", "disable"], "enable"),
    FieldSpec::free("schedule"),
    FieldSpec::en("logtraffic", &["all", "utm", "disable"], "utm"),
    FieldSpec::en("logtraffic-start", &["enable", "disable"], "disable"),
    FieldSpec::en("nat", &["enable", "disable"], "disable"),
    FieldSpec::en("utm-status", &["enable", "disable"], "disable"),
    FieldSpec::en("inspection-mode", &["proxy", "flow"], "flow"),
    FieldSpec::en("internet-service", &["enable", "disable"], "disable"),
    FieldSpec::en("send-deny-packet", &["enable", "disable"], "disable"),
    FieldSpec::int("session-ttl", 0, 4294967295),
    FieldSpec::free("comments"),
];

pub fn table_specs() -> Vec<TableSpec> {
    vec![
        TableSpec {
            path: "system interface",
            short: "interface",
            singleton: false,
            numeric_key: false,
            fields: IFACE_FIELDS,
            required: &[],
            sub_tables: &[SubTableSpec {
                name: "secondaryip",
                fields: SECONDARYIP_FIELDS,
            }],
        },
        TableSpec {
            path: "system global",
            short: "global",
            singleton: true,
            numeric_key: false,
            fields: GLOBAL_FIELDS,
            required: &[],
            sub_tables: &[],
        },
        TableSpec {
            path: "system console",
            short: "console",
            singleton: true,
            numeric_key: false,
            fields: CONSOLE_FIELDS,
            required: &[],
            sub_tables: &[],
        },
        TableSpec {
            path: "system admin",
            short: "admin",
            singleton: false,
            numeric_key: false,
            fields: ADMIN_FIELDS,
            required: &[],
            sub_tables: &[],
        },
        TableSpec {
            path: "system accprofile",
            short: "accprofile",
            singleton: false,
            numeric_key: false,
            fields: ACCPROFILE_FIELDS,
            required: &[],
            sub_tables: &[],
        },
        TableSpec {
            path: "user radius",
            short: "radius",
            singleton: false,
            numeric_key: false,
            fields: RADIUS_FIELDS,
            required: &["server"],
            sub_tables: &[],
        },
        TableSpec {
            path: "user tacacs+",
            short: "tacacs+",
            singleton: false,
            numeric_key: false,
            fields: TACACS_FIELDS,
            required: &["server"],
            sub_tables: &[],
        },
        TableSpec {
            path: "user group",
            short: "group",
            singleton: false,
            numeric_key: false,
            fields: GROUP_FIELDS,
            required: &["member"],
            sub_tables: &[SubTableSpec {
                name: "match",
                fields: GROUP_MATCH_FIELDS,
            }],
        },
        TableSpec {
            path: "firewall address",
            short: "address",
            singleton: false,
            numeric_key: false,
            fields: ADDRESS_FIELDS,
            required: &[],
            sub_tables: &[],
        },
        TableSpec {
            path: "firewall addrgrp",
            short: "addrgrp",
            singleton: false,
            numeric_key: false,
            fields: ADDRGRP_FIELDS,
            required: &["member"],
            sub_tables: &[],
        },
        TableSpec {
            path: "firewall service custom",
            short: "service custom",
            singleton: false,
            numeric_key: false,
            fields: SERVICE_FIELDS,
            required: &[],
            sub_tables: &[],
        },
        TableSpec {
            path: "firewall service group",
            short: "service group",
            singleton: false,
            numeric_key: false,
            fields: SERVICE_GROUP_FIELDS,
            required: &["member"],
            sub_tables: &[],
        },
        TableSpec {
            path: "firewall policy",
            short: "policy",
            singleton: false,
            numeric_key: true,
            fields: POLICY_FIELDS,
            required: &["srcintf", "dstintf", "srcaddr", "dstaddr"],
            sub_tables: &[],
        },
    ]
}

/// `show` order (FortiOS order, from the local reference).
pub const SHOW_ORDER: &[&str] = &[
    "system global",
    "system interface",
    "system console",
    "system admin",
    "system accprofile",
    "user radius",
    "user tacacs+",
    "user group",
    "firewall address",
    "firewall addrgrp",
    "firewall service custom",
    "firewall service group",
    "firewall policy",
];

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// One config table: entries in insertion order.
#[derive(Clone, Debug, Default)]
pub struct Table {
    pub entries: Vec<Entry>,
}

impl Table {
    pub fn get(&self, key: &str) -> Option<&Entry> {
        self.entries.iter().find(|e| e.key == key)
    }
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Entry> {
        self.entries.iter_mut().find(|e| e.key == key)
    }
    pub fn upsert(&mut self, entry: Entry) {
        if let Some(slot) = self.entries.iter_mut().find(|e| e.key == entry.key) {
            *slot = entry;
        } else {
            self.entries.push(entry);
        }
    }
    pub fn remove(&mut self, key: &str) -> Option<Entry> {
        let pos = self.entries.iter().position(|e| e.key == key)?;
        Some(self.entries.remove(pos))
    }
}

pub struct FgtState {
    pub boot_time: SystemTime,
    pub data_dir: PathBuf,
    pub tables: BTreeMap<&'static str, Table>,
    /// Sub-table entries: (table path, entry key, sub-table name, sub key)
    /// -> entry. Only `match` (user group) and `secondaryip` (interface).
    pub sub_tables: BTreeMap<(String, String, String, String), Entry>,
    /// Policy lookup is the only session-creating proof in Phase 1; the
    /// session table stays empty (no dataplane) — rendered honestly.
    pub sessions: Vec<SessionRow>,
    pub next_policy_hint: u32,
}

#[derive(Clone, Debug)]
pub struct SessionRow {
    pub proto: u8,
    pub src: Ipv4Addr,
    pub sport: u16,
    pub dst: Ipv4Addr,
    pub dport: u16,
    pub policy_id: u32,
}

pub const VERSION_LINE: &str = "DRN-FGT v7.4.1,build2463,230830 (GA.F)";
pub const MODEL: &str = "DRN-FGT";
pub const SERIAL: &str = "DRN-FGT-000001";
pub const DEFAULT_ADMIN: &str = "admin";
pub const DEFAULT_PASSWORD: &str = "droneslab";

impl FgtState {
    pub fn new(data_dir: PathBuf) -> Self {
        let mut st = FgtState {
            boot_time: SystemTime::now(),
            data_dir,
            tables: BTreeMap::new(),
            sub_tables: BTreeMap::new(),
            sessions: Vec::new(),
            next_policy_hint: 1,
        };
        for spec in table_specs() {
            st.tables.insert(spec.path, Table::default());
        }
        st.seed_defaults();
        st
    }

    pub fn table(&self, path: &str) -> &Table {
        self.tables.get(path).expect("known table")
    }

    pub fn table_mut(&mut self, path: &str) -> &mut Table {
        self.tables.get_mut(path).expect("known table")
    }

    pub fn hostname(&self) -> String {
        self.table("system global")
            .get("global")
            .and_then(|e| e.get1("hostname"))
            .unwrap_or(MODEL)
            .to_string()
    }

    pub fn console_output(&self) -> String {
        self.table("system console")
            .get("console")
            .and_then(|e| e.get1("output"))
            .unwrap_or("standard")
            .to_string()
    }

    fn seed_defaults(&mut self) {
        // system global: hostname
        let mut g = Entry::new("global");
        g.set("hostname", vec![MODEL.to_string()]);
        self.table_mut("system global").upsert(g);
        // system console: output standard (D2: real box defaults to `more`;
        // Drones defaults to `standard` so Netmiko's disable_paging is a no-op).
        let mut c = Entry::new("console");
        c.set("output", vec!["standard".to_string()]);
        c.set("login", vec!["enable".to_string()]);
        c.set("fortiexplorer", vec!["disable".to_string()]);
        self.table_mut("system console").upsert(c);
        // Interfaces (D7).
        let mut p1 = Entry::new("port1");
        p1.set("mode", vec!["static".to_string()]);
        p1.set(
            "ip",
            vec!["10.0.0.1".to_string(), "255.255.255.0".to_string()],
        );
        p1.set(
            "allowaccess",
            vec!["ping".into(), "https".into(), "ssh".into()],
        );
        p1.set("status", vec!["up".to_string()]);
        p1.set("role", vec!["wan".to_string()]);
        p1.set("type", vec!["physical".to_string()]);
        self.table_mut("system interface").upsert(p1);
        let mut p2 = Entry::new("port2");
        p2.set("mode", vec!["static".to_string()]);
        p2.set(
            "ip",
            vec!["10.0.1.1".to_string(), "255.255.255.0".to_string()],
        );
        p2.set(
            "allowaccess",
            vec!["ping".into(), "https".into(), "ssh".into()],
        );
        p2.set("status", vec!["up".to_string()]);
        p2.set("role", vec!["lan".to_string()]);
        p2.set("type", vec!["physical".to_string()]);
        self.table_mut("system interface").upsert(p2);
        let mut p3 = Entry::new("port3");
        p3.set("mode", vec!["static".to_string()]);
        p3.set("status", vec!["up".to_string()]);
        p3.set("role", vec!["dmz".to_string()]);
        p3.set("type", vec!["physical".to_string()]);
        self.table_mut("system interface").upsert(p3);
        // Admin: default lab user, password hashed (seeded when no users
        // configured — same pattern as the routers).
        let mut admin = Entry::new(DEFAULT_ADMIN);
        admin.set("accprofile", vec!["super_admin".to_string()]);
        admin.set(
            "password",
            vec![drones_core::model::hash_secret("drones", DEFAULT_PASSWORD)],
        );
        admin.set("vdom", vec!["root".to_string()]);
        self.table_mut("system admin").upsert(admin);
        // Built-in accprofiles.
        let mut sa = Entry::new("super_admin");
        for g in ACCPROFILE_GROUPS {
            sa.set(g, vec!["read-write".to_string()]);
        }
        self.table_mut("system accprofile").upsert(sa);
        let mut pa = Entry::new("prof_admin");
        pa.set("sysgrp", vec!["read-write".to_string()]);
        pa.set("netgrp", vec!["read-write".to_string()]);
        pa.set("authgrp", vec!["read".to_string()]);
        pa.set("loggrp", vec!["read".to_string()]);
        pa.set("fwgrp", vec!["read".to_string()]);
        self.table_mut("system accprofile").upsert(pa);
        // Built-in address `all`.
        let mut all = Entry::new("all");
        all.builtin = true;
        all.set("type", vec!["ipmask".to_string()]);
        all.set("subnet", vec!["0.0.0.0".to_string(), "0.0.0.0".to_string()]);
        self.table_mut("firewall address").upsert(all);
        // Predefined services (documented subset — research §4.1).
        for (name, proto, tcp, udp, icmp) in [
            ("ALL", "ALL", "", "", ""),
            ("HTTP", "TCP/UDP/SCTP", "80", "", ""),
            ("HTTPS", "TCP/UDP/SCTP", "443", "", ""),
            ("DNS", "TCP/UDP/SCTP", "53", "53", ""),
            ("PING", "ICMP", "", "", "8"),
            ("FTP", "TCP/UDP/SCTP", "21", "", ""),
            ("SSH", "TCP/UDP/SCTP", "22", "", ""),
            ("TELNET", "TCP/UDP/SCTP", "23", "", ""),
        ] {
            let mut s = Entry::new(name);
            s.builtin = true;
            s.set("protocol", vec![proto.to_string()]);
            if !tcp.is_empty() {
                s.set("tcp-portrange", vec![tcp.to_string()]);
            }
            if !udp.is_empty() {
                s.set("udp-portrange", vec![udp.to_string()]);
            }
            if !icmp.is_empty() {
                s.set("icmptype", vec![icmp.to_string()]);
                s.set("icmpcode", vec!["0".to_string()]);
            }
            self.table_mut("firewall service custom").upsert(s);
        }
        // Built-in schedule name used as the policy default (no schedule
        // table in Phase 1; the name is accepted as a free value).
    }

    // -- reference helpers -------------------------------------------------

    pub fn interface_exists(&self, name: &str) -> bool {
        self.table("system interface").get(name).is_some()
    }

    pub fn address_exists(&self, name: &str) -> bool {
        self.table("firewall address").get(name).is_some()
            || self.table("firewall addrgrp").get(name).is_some()
    }

    pub fn service_exists(&self, name: &str) -> bool {
        self.table("firewall service custom").get(name).is_some()
            || self.table("firewall service group").get(name).is_some()
    }

    pub fn accprofile_exists(&self, name: &str) -> bool {
        self.table("system accprofile").get(name).is_some()
    }

    pub fn group_exists(&self, name: &str) -> bool {
        self.table("user group").get(name).is_some()
    }

    /// Next free policy id (edit 0 semantics).
    pub fn next_policy_id(&self) -> u32 {
        let mut max = 0u32;
        for e in &self.table("firewall policy").entries {
            if let Ok(id) = e.key.parse::<u32>() {
                if id > max {
                    max = id;
                }
            }
        }
        max + 1
    }

    // -- validation at commit time (next/end) ------------------------------

    /// Validate a draft entry before it is committed. Returns the error
    /// string (FortiOS form) or Ok.
    pub fn validate_entry(&self, path: &str, entry: &Entry) -> Result<(), String> {
        let spec = table_specs()
            .into_iter()
            .find(|s| s.path == path)
            .expect("known table");
        for req in spec.required {
            match entry.get(req) {
                Some(v) if !v.is_empty() => {}
                _ => return Err(value_error(req)),
            }
        }
        match path {
            "system admin" => {
                if let Some(p) = entry.get1("accprofile") {
                    if !self.accprofile_exists(p) {
                        return Err(datasource_error());
                    }
                }
                if let Some(g) = entry.get1("remote-group") {
                    if !self.group_exists(g) {
                        return Err(datasource_error());
                    }
                }
            }
            "system interface" => {
                if let Some(members) = entry.get("member") {
                    for m in members {
                        if !self.interface_exists(m) {
                            return Err(datasource_error());
                        }
                    }
                }
            }
            "firewall address" => {
                let ty = entry.get1("type").unwrap_or("ipmask");
                match ty {
                    "ipmask" => {
                        if entry.get("subnet").is_none() {
                            return Err(value_error("subnet"));
                        }
                    }
                    "iprange" => {
                        if entry.get("start-ip").is_none() || entry.get("end-ip").is_none() {
                            return Err(value_error("start-ip"));
                        }
                    }
                    "fqdn" => {
                        if entry.get("fqdn").is_none() {
                            return Err(value_error("fqdn"));
                        }
                    }
                    "geography" => match entry.get1("country") {
                        Some(c) if c.len() == 2 && c.chars().all(|ch| ch.is_ascii_alphabetic()) => {
                        }
                        _ => return Err(value_error("country")),
                    },
                    _ => {}
                }
            }
            "firewall addrgrp" | "firewall service group" => {
                let (table, is_addr) = if path == "firewall addrgrp" {
                    ("firewall address", true)
                } else {
                    ("firewall service custom", false)
                };
                if let Some(members) = entry.get("member") {
                    for m in members {
                        let ok = if is_addr {
                            self.address_exists(m)
                        } else {
                            self.service_exists(m)
                        };
                        if !ok {
                            let _ = table;
                            return Err(datasource_error());
                        }
                    }
                }
            }
            "firewall policy" => {
                if let Some(name) = entry.get1("name") {
                    if name.chars().count() > 35 {
                        return Err(value_error(name));
                    }
                }
                for f in ["srcintf", "dstintf"] {
                    if let Some(v) = entry.get(f) {
                        for i in v {
                            if !self.interface_exists(i) {
                                return Err(datasource_error());
                            }
                        }
                    }
                }
                for f in ["srcaddr", "dstaddr"] {
                    if let Some(v) = entry.get(f) {
                        for a in v {
                            if !self.address_exists(a) {
                                return Err(datasource_error());
                            }
                        }
                    }
                }
                if let Some(v) = entry.get("service") {
                    for s in v {
                        if !self.service_exists(s) {
                            return Err(datasource_error());
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Reject deleting an object that is referenced elsewhere, with the
    /// referencing object named (Drones decision — behaviour UNVERIFIED).
    pub fn delete_references(&self, path: &str, key: &str) -> Option<String> {
        match path {
            "system accprofile" => {
                for a in &self.table("system admin").entries {
                    if a.get1("accprofile") == Some(key) {
                        return Some(format!("system admin {}", a.key));
                    }
                }
            }
            "user radius" | "user tacacs+" => {
                for g in &self.table("user group").entries {
                    if let Some(m) = g.get("member") {
                        if m.iter().any(|x| x == key) {
                            return Some(format!("user group {}", g.key));
                        }
                    }
                }
                for gm in self.sub_tables.values() {
                    if gm.get1("server-name") == Some(key) {
                        return Some("user group match".to_string());
                    }
                }
            }
            "user group" => {
                for a in &self.table("system admin").entries {
                    if a.get1("remote-group") == Some(key) {
                        return Some(format!("system admin {}", a.key));
                    }
                }
            }
            "firewall address" | "firewall addrgrp" => {
                for g in &self.table("firewall addrgrp").entries {
                    if g.key != key {
                        if let Some(m) = g.get("member") {
                            if m.iter().any(|x| x == key) {
                                return Some(format!("firewall addrgrp {}", g.key));
                            }
                        }
                    }
                }
                for p in &self.table("firewall policy").entries {
                    for f in ["srcaddr", "dstaddr"] {
                        if let Some(v) = p.get(f) {
                            if v.iter().any(|x| x == key) {
                                return Some(format!("firewall policy {}", p.key));
                            }
                        }
                    }
                }
            }
            "firewall service custom" | "firewall service group" => {
                for g in &self.table("firewall service group").entries {
                    if g.key != key {
                        if let Some(m) = g.get("member") {
                            if m.iter().any(|x| x == key) {
                                return Some(format!("firewall service group {}", g.key));
                            }
                        }
                    }
                }
                for p in &self.table("firewall policy").entries {
                    if let Some(v) = p.get("service") {
                        if v.iter().any(|x| x == key) {
                            return Some(format!("firewall policy {}", p.key));
                        }
                    }
                }
            }
            "system interface" => {
                for p in &self.table("firewall policy").entries {
                    for f in ["srcintf", "dstintf"] {
                        if let Some(v) = p.get(f) {
                            if v.iter().any(|x| x == key) {
                                return Some(format!("firewall policy {}", p.key));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        None
    }

    // -- rendering -----------------------------------------------------------

    /// Render one entry as a config block. `full` includes default-valued
    /// fields; plain `show` renders only explicitly set (or always_show)
    /// fields.
    pub fn render_entry(spec: &TableSpec, entry: &Entry, full: bool, indent: &str) -> String {
        let mut out = String::new();
        out.push_str(&format!("{}edit \"{}\"\n", indent, entry.key));
        for f in spec.fields {
            let stored = entry.get(f.name);
            let values: Option<Vec<String>> = match stored {
                Some(v) => Some(v.to_vec()),
                None => {
                    if full {
                        f.default.map(|d| vec![d.to_string()])
                    } else {
                        None
                    }
                }
            };
            let values = match values {
                Some(v) => v,
                None => continue,
            };
            // Secret fields render as `ENC <hash>` (FortiOS form; the hash
            // format is Drones-invented — see module docs).
            let rendered: Vec<String> = if matches!(f.kind, FieldKind::Secret) {
                if stored.is_some() {
                    vec!["ENC".to_string(), values[0].clone()]
                } else {
                    continue;
                }
            } else {
                values
            };
            // In plain `show`, skip fields at their default unless the
            // field is marked always_show.
            if !full && stored.is_some() {
                if let Some(d) = f.default {
                    if rendered.len() == 1 && rendered[0] == d && !f.always_show {
                        continue;
                    }
                }
            }
            out.push_str(&format!(
                "{}    set {} {}\n",
                indent,
                f.name,
                rendered.join(" ")
            ));
        }
        // Sub-table entries.
        out
    }

    /// Render a whole table.
    pub fn render_table(&self, spec: &TableSpec, full: bool) -> String {
        let table = self.table(spec.path);
        let mut out = String::new();
        // FortiOS prints the `config ... end` wrapper even for an empty
        // table (verified against the local reference's render_table).
        out.push_str(&format!("config {}\n", spec.path));
        if spec.singleton {
            if let Some(entry) = table.entries.first() {
                for f in spec.fields {
                    let stored = entry.get(f.name);
                    let values: Option<Vec<String>> = match stored {
                        Some(v) => Some(v.to_vec()),
                        None => {
                            if full {
                                f.default.map(|d| vec![d.to_string()])
                            } else {
                                None
                            }
                        }
                    };
                    let values = match values {
                        Some(v) => v,
                        None => continue,
                    };
                    if !full && stored.is_some() {
                        if let Some(d) = f.default {
                            if values.len() == 1 && values[0] == d {
                                continue;
                            }
                        }
                    }
                    out.push_str(&format!("    set {} {}\n", f.name, values.join(" ")));
                }
            }
        } else {
            for entry in &table.entries {
                out.push_str(&Self::render_entry(spec, entry, full, ""));
                // Sub-table blocks.
                for sub in spec.sub_tables {
                    let mut subs: Vec<&Entry> = self
                        .sub_tables
                        .iter()
                        .filter(|(k, _)| k.0 == spec.path && k.1 == entry.key && k.2 == sub.name)
                        .map(|(_, v)| v)
                        .collect();
                    subs.sort_by_key(|e| e.key.clone());
                    if !subs.is_empty() {
                        out.push_str(&format!("    config {}\n", sub.name));
                        for se in subs {
                            out.push_str(&format!("        edit \"{}\"\n", se.key));
                            for f in sub.fields {
                                if let Some(v) = se.get(f.name) {
                                    out.push_str(&format!(
                                        "            set {} {}\n",
                                        f.name,
                                        v.join(" ")
                                    ));
                                }
                            }
                            out.push_str("        next\n");
                        }
                        out.push_str("    end\n");
                    }
                }
                out.push_str("    next\n");
            }
        }
        out.push_str("end\n");
        out
    }

    /// Render the whole configuration.
    pub fn render_full(&self, full: bool) -> String {
        let specs = table_specs();
        let mut out = String::new();
        for path in SHOW_ORDER {
            let spec = specs.iter().find(|s| s.path == *path).expect("known table");
            out.push_str(&self.render_table(spec, full));
        }
        out
    }

    /// Uptime in seconds.
    pub fn uptime_secs(&self) -> u64 {
        self.boot_time.elapsed().map(|d| d.as_secs()).unwrap_or(0)
    }

    /// `get system status` — vendor field order (research §4.1). DB lines
    /// carry `0.00000(2001-01-01 00:00)` placeholders: a lab device has no
    /// FortiGuard DBs (D11, labelled).
    pub fn get_system_status(&self) -> String {
        let uptime = self.uptime_secs();
        let (days, rem) = (uptime / 86400, uptime % 86400);
        let (hours, rem) = (rem / 3600, rem % 3600);
        let (mins, secs) = (rem / 60, rem % 60);
        let time = format_system_time(SystemTime::now());
        let policies = self.table("firewall policy").entries.len();
        format!(
            "Version: {version}\n\
             Virus-DB: 0.00000(2001-01-01 00:00)\n\
             Extended DB: 0.00000(2001-01-01 00:00)\n\
             IPS-DB: 0.00000(2001-01-01 00:00)\n\
             FortiClient application signature package: 0.00000(2001-01-01 00:00)\n\
             Serial-Number: {serial}\n\
             BIOS version: 05000000\n\
             Log hard disk: Not available\n\
             Hostname: {hostname}\n\
             Operation Mode: NAT\n\
             Current virtual domain: root\n\
             Max number of virtual domains: 10\n\
             Virtual domains status: 1 in NAT mode, 0 in TP mode\n\
             Virtual domain configuration: disable\n\
             FIPS-CC mode: disable\n\
             Current HA mode: standalone\n\
             Branch point: 2463\n\
             Release Version Information: 7.4.1\n\
             System time: {time}\n\
             Security Level: Low\n\
             Firmware Signature: certified\n\
             Last reboot reason: power on\n\
             Uptime: {days}d {hours}h {mins}m {secs}s\n\
             Firewall policies: {policies}\n",
            version = VERSION_LINE,
            serial = SERIAL,
            hostname = self.hostname(),
            time = time,
            days = days,
            hours = hours,
            mins = mins,
            secs = secs,
            policies = policies,
        )
    }

    /// `get system console` — exactly three lines (Netmiko #3353).
    pub fn get_system_console(&self) -> String {
        let entry = self.table("system console").get("console");
        let output = entry.and_then(|e| e.get1("output")).unwrap_or("standard");
        let login = entry.and_then(|e| e.get1("login")).unwrap_or("enable");
        format!("baudrate : 9600\noutput : {}\nlogin : {}\n", output, login)
    }

    /// `get system interface` — `== [ name ]` blocks.
    pub fn get_system_interface(&self) -> String {
        let mut out = String::new();
        for e in &self.table("system interface").entries {
            out.push_str(&format!("== [ {} ]\n", e.key));
            out.push_str(&format!("name: {} ", e.key));
            out.push_str(&format!("mode: {} ", e.get1("mode").unwrap_or("static")));
            if let Some(ip) = e.get("ip") {
                out.push_str(&format!("ip: {} {} ", ip[0], ip[1]));
            } else {
                out.push_str("ip: 0.0.0.0 0.0.0.0 ");
            }
            out.push_str(&format!("status: {} ", e.get1("status").unwrap_or("up")));
            out.push_str(&format!("type: {} ", e.get1("type").unwrap_or("physical")));
            out.push_str(&format!("mtu: {} ", e.get1("mtu").unwrap_or("1500")));
            out.push_str(&format!("speed: {} ", e.get1("speed").unwrap_or("auto")));
            if let Some(a) = e.get("allowaccess") {
                out.push_str(&format!("allowaccess: {} ", a.join(" ")));
            }
            if let Some(r) = e.get1("role") {
                out.push_str(&format!("role: {} ", r));
            }
            out.push_str("netbios-forward: disable ring-rx: 0 ring-tx: 0 ");
            out.push_str("netflow-sampler: disable sflow-sampler: disable ");
            out.push_str("src-check: enable explicit-web-proxy: disable wccp: disable ");
            out.push_str("drop-fragment: disable mtu-override: disable\n");
        }
        out
    }
}

/// `Mon Nov 25 20:08:29 2024` — real clock, FortiOS format.
pub fn format_system_time(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = secs.div_euclid(86400) + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    // Day 0 (1970-01-01) was a Thursday; days[0] is "Thu".
    let dow = days[(secs.div_euclid(86400)).rem_euclid(7) as usize];
    let month = months[(m - 1) as usize];
    let tod = secs.rem_euclid(86400);
    format!(
        "{} {} {} {:02}:{:02}:{:02} {}",
        dow,
        month,
        d,
        tod / 3600,
        (tod % 3600) / 60,
        tod % 60,
        year
    )
}

// ---------------------------------------------------------------------------
// Policy lookup — `diagnose firewall iprope lookup` (REAL pure function)
// ---------------------------------------------------------------------------

pub struct LookupHit {
    pub policy_id: u32,
    pub policy_name: Option<String>,
    pub action: String,
    pub dstintf: String,
}

pub fn proto_number(s: &str) -> Option<u8> {
    match s.to_ascii_lowercase().as_str() {
        "tcp" => Some(6),
        "udp" => Some(17),
        "icmp" => Some(1),
        "icmp6" => Some(58),
        _ => s.parse::<u8>().ok(),
    }
}

fn address_contains(st: &FgtState, name: &str, ip: Ipv4Addr) -> bool {
    // Address groups: match if any member matches.
    if let Some(g) = st.table("firewall addrgrp").get(name) {
        if let Some(m) = g.get("member") {
            return m.iter().any(|x| address_contains(st, x, ip));
        }
        return false;
    }
    let e = match st.table("firewall address").get(name) {
        Some(e) => e,
        None => return false,
    };
    match e.get1("type").unwrap_or("ipmask") {
        "ipmask" => match e.get("subnet") {
            Some(s) if s.len() == 2 => {
                let net = Ipv4Addr::from_str(s[0].as_str()).ok();
                let mask = Ipv4Addr::from_str(s[1].as_str()).ok();
                match (net, mask) {
                    (Some(n), Some(m)) => ip_in_subnet(ip, n, m),
                    _ => false,
                }
            }
            _ => false,
        },
        "iprange" => {
            let lo = e.get1("start-ip").and_then(|v| Ipv4Addr::from_str(v).ok());
            let hi = e.get1("end-ip").and_then(|v| Ipv4Addr::from_str(v).ok());
            match (lo, hi) {
                (Some(l), Some(h)) => ip >= l && ip <= h,
                _ => false,
            }
        }
        // fqdn / geography cannot be resolved on a lab device (no DNS,
        // no GeoIP DB): they never match. Documented in README.
        _ => false,
    }
}

fn service_matches(st: &FgtState, name: &str, proto: u8, dport: u16) -> bool {
    if let Some(g) = st.table("firewall service group").get(name) {
        if let Some(m) = g.get("member") {
            return m.iter().any(|x| service_matches(st, x, proto, dport));
        }
        return false;
    }
    let e = match st.table("firewall service custom").get(name) {
        Some(e) => e,
        None => return false,
    };
    match e.get1("protocol").unwrap_or("TCP/UDP/SCTP") {
        "ALL" => true,
        "ICMP" => proto == 1,
        "ICMP6" => proto == 58,
        "IP" => true,
        "TCP/UDP/SCTP" => {
            if proto == 6 {
                port_in_ranges(e.get("tcp-portrange"), dport)
            } else if proto == 17 {
                port_in_ranges(e.get("udp-portrange"), dport)
            } else if proto == 132 {
                port_in_ranges(e.get("sctp-portrange"), dport)
            } else {
                false
            }
        }
        // HTTP/FTP/CONNECT/SOCKS-* are application protocols over TCP;
        // match on TCP with the service's tcp-portrange (empty = any).
        _ => {
            if proto != 6 {
                return false;
            }
            match e.get("tcp-portrange") {
                Some(_) => port_in_ranges(e.get("tcp-portrange"), dport),
                None => true,
            }
        }
    }
}

fn port_in_ranges(ranges: Option<&[String]>, dport: u16) -> bool {
    match ranges {
        None => true, // no portrange set = any port
        Some(rs) => rs.iter().any(|r| match parse_port_range(r) {
            Some((lo, hi, _)) => dport >= lo && dport <= hi,
            None => false,
        }),
    }
}

/// First-match policy lookup (lowest policyid wins), or None for the
/// implicit deny. No routing table in Phase 1, so the egress interface is
/// the matching policy's first dstintf.
pub fn iprope_lookup(
    st: &FgtState,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    dport: u16,
    srcintf: &str,
) -> Option<LookupHit> {
    let mut policies: Vec<&Entry> = st.table("firewall policy").entries.iter().collect();
    policies.sort_by_key(|e| e.key.parse::<u32>().unwrap_or(u32::MAX));
    for p in policies {
        if p.get1("status").unwrap_or("enable") != "enable" {
            continue;
        }
        let srcintf_ok = p
            .get("srcintf")
            .map(|v| v.iter().any(|i| i == srcintf))
            .unwrap_or(false);
        if !srcintf_ok {
            continue;
        }
        let src_ok = p
            .get("srcaddr")
            .map(|v| v.iter().any(|a| address_contains(st, a, src)))
            .unwrap_or(false);
        if !src_ok {
            continue;
        }
        let dst_ok = p
            .get("dstaddr")
            .map(|v| v.iter().any(|a| address_contains(st, a, dst)))
            .unwrap_or(false);
        if !dst_ok {
            continue;
        }
        let svc_ok = match p.get("service") {
            Some(v) => v.iter().any(|s| service_matches(st, s, proto, dport)),
            None => true, // no service set = any service
        };
        if !svc_ok {
            continue;
        }
        let id = p.key.parse::<u32>().unwrap_or(0);
        return Some(LookupHit {
            policy_id: id,
            policy_name: p.get1("name").map(|s| s.to_string()),
            action: p.get1("action").unwrap_or("accept").to_string(),
            dstintf: p
                .get("dstintf")
                .and_then(|v| v.first().cloned())
                .unwrap_or_default(),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> FgtState {
        FgtState::new(PathBuf::from("/tmp/fgt-test-state"))
    }

    #[test]
    fn version_line_is_v74() {
        assert!(VERSION_LINE.contains("v7.4.1"));
        let st = state();
        let s = st.get_system_status();
        assert!(s.contains("Version: DRN-FGT v7.4.1,build2463,230830 (GA.F)"));
        assert!(s.contains("Virtual domain configuration: disable"));
        assert!(!s.contains("FortiGate-"));
    }

    #[test]
    fn console_three_lines_standard() {
        let st = state();
        assert_eq!(
            st.get_system_console(),
            "baudrate : 9600\noutput : standard\nlogin : enable\n"
        );
    }

    #[test]
    fn system_time_format() {
        // 2024-11-25 20:08:29 UTC is a Monday.
        let t = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1732565309);
        assert_eq!(format_system_time(t), "Mon Nov 25 20:08:29 2024");
    }

    #[test]
    fn ip_mask_parsing() {
        assert_eq!(
            parse_ipmask(&["10.0.0.0".into(), "255.255.255.0".into()]),
            Some((Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(255, 255, 255, 0)))
        );
        assert_eq!(
            parse_ipmask(&["10.0.0.0/24".into()]),
            Some((Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(255, 255, 255, 0)))
        );
        assert!(parse_ipmask(&["10.0.0.0/33".into()]).is_none());
        assert!(parse_ipmask(&["10.0.0.0".into(), "255.0.255.0".into()]).is_none());
    }

    #[test]
    fn port_range_parsing() {
        assert_eq!(parse_port_range("80"), Some((80, 80, None)));
        assert_eq!(parse_port_range("8000-8080"), Some((8000, 8080, None)));
        assert_eq!(
            parse_port_range("8000-8080:1000-2000"),
            Some((8000, 8080, Some((1000, 2000))))
        );
        assert!(parse_port_range("8080-8000").is_none());
        assert!(parse_port_range("70000").is_none());
    }

    #[test]
    fn iprope_first_match_and_deny() {
        let mut st = state();
        let mut addr = Entry::new("web-net");
        addr.set("type", vec!["ipmask".into()]);
        addr.set("subnet", vec!["10.0.1.0".into(), "255.255.255.0".into()]);
        st.table_mut("firewall address").upsert(addr);
        let mut pol = Entry::new("1");
        pol.set("srcintf", vec!["port1".into()]);
        pol.set("dstintf", vec!["port2".into()]);
        pol.set("srcaddr", vec!["all".into()]);
        pol.set("dstaddr", vec!["web-net".into()]);
        pol.set("service", vec!["HTTP".into()]);
        pol.set("action", vec!["accept".into()]);
        pol.set("status", vec!["enable".into()]);
        st.table_mut("firewall policy").upsert(pol);
        let hit = iprope_lookup(
            &st,
            Ipv4Addr::new(10, 0, 0, 5),
            Ipv4Addr::new(10, 0, 1, 10),
            6,
            80,
            "port1",
        );
        assert!(hit.is_some());
        assert_eq!(hit.unwrap().policy_id, 1);
        // Wrong port -> implicit deny.
        assert!(iprope_lookup(
            &st,
            Ipv4Addr::new(10, 0, 0, 5),
            Ipv4Addr::new(10, 0, 1, 10),
            6,
            22,
            "port1",
        )
        .is_none());
        // Wrong interface -> implicit deny.
        assert!(iprope_lookup(
            &st,
            Ipv4Addr::new(10, 0, 0, 5),
            Ipv4Addr::new(10, 0, 1, 10),
            6,
            80,
            "port3",
        )
        .is_none());
    }

    #[test]
    fn policy_reference_validation() {
        let st = state();
        let mut pol = Entry::new("1");
        pol.set("srcintf", vec!["port1".into()]);
        pol.set("dstintf", vec!["port2".into()]);
        pol.set("srcaddr", vec!["all".into()]);
        pol.set("dstaddr", vec!["no-such-addr".into()]);
        pol.set("service", vec!["HTTP".into()]);
        assert!(st.validate_entry("firewall policy", &pol).is_err());
        let mut pol2 = pol.clone();
        pol2.set("dstaddr", vec!["all".into()]);
        assert!(st.validate_entry("firewall policy", &pol2).is_ok());
    }

    #[test]
    fn delete_referenced_address_rejected() {
        let mut st = state();
        let mut pol = Entry::new("1");
        pol.set("srcintf", vec!["port1".into()]);
        pol.set("dstintf", vec!["port2".into()]);
        pol.set("srcaddr", vec!["all".into()]);
        pol.set("dstaddr", vec!["all".into()]);
        pol.set("service", vec!["HTTP".into()]);
        st.table_mut("firewall policy").upsert(pol);
        assert!(st.delete_references("firewall address", "all").is_some());
        assert!(st
            .delete_references("firewall address", "web-net")
            .is_none());
    }
}
