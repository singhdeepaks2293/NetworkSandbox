//! Drones virtual router — Junos-flavour CLI (DRN-JUN) — config model.
//!
//! Generic ordered statement tree + schema table. Every `set` path is
//! validated against the schema patterns below; rendering (hierarchical
//! `show configuration`, `| display set`, `show | compare`) and
//! re-parsing (persistence, first-boot) go through the same schema, so
//! what is shown is what is stored and round-trips exactly.
//!
//! Commit model (vendor semantics): edits touch the shared candidate
//! tree only; `commit` validates cross-references, then atomically
//! makes candidate the active tree and pushes the previous active onto
//! the rollback history (50 kept). Operational shows read ACTIVE only.
//! `commit confirmed` arms an automatic rollback deadline; a following
//! `commit`/`commit check` confirms, otherwise the next command after
//! the deadline reverts (lazy expiry — no tick thread; documented).
//!
//! Secrets are stored hashed (Drones `sha256$<salt>$<hex>`, see
//! drones-core `hash_secret`) and rendered as
//! `encrypted-password "sha256$..."` — only the hash format is
//! Drones-invented. No vendor names or trademarks in device output.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MODEL: &str = "DRN-JUN";
pub const DEFAULT_HOSTNAME: &str = "drone-jun";
pub const SERIAL: &str = "DRN-JUN-000001";
pub const VERSION: &str = "1.0R1";
pub const DEFAULT_ADMIN: &str = "admin";
pub const DEFAULT_PASSWORD: &str = "droneslab";
pub const MAX_ROLLBACKS: usize = 50;
/// Physical interfaces the virtual chassis presents (seeded in config).
pub const PHYSICAL_INTERFACES: &[&str] = &["ge-0/0/0", "ge-0/0/1", "ge-0/0/2", "ge-0/0/3", "lo0"];

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// "2026-12-09 02:30:00 UTC" from unix seconds.
pub fn format_datetime(ts: u64) -> String {
    let secs = ts % 86400;
    format!(
        "{} {:02}:{:02}:{:02} UTC",
        drones_core::syslog::iso_date(ts),
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Duration as `1d 02:03:04` / `02:03:04` / `03:04`.
pub fn format_duration(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / 86400,
        (secs % 86400) / 3600,
        (secs % 3600) / 60,
        secs % 60,
    );
    if d > 0 {
        format!("{}d {:02}:{:02}:{:02}", d, h, m, s)
    } else if h > 0 {
        format!("{}:{:02}:{:02}", h, m, s)
    } else {
        format!("{}:{:02}", m, s)
    }
}

// ---------------------------------------------------------------------------
// Statement tree
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Node {
    pub key: String,
    pub inactive: bool,
    pub children: Vec<Node>,
}

impl Node {
    pub fn new(key: &str) -> Self {
        Node {
            key: key.to_string(),
            inactive: false,
            children: Vec::new(),
        }
    }

    pub fn child(&self, key: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.key == key)
    }

    pub fn child_mut(&mut self, key: &str) -> Option<&mut Node> {
        self.children.iter_mut().find(|c| c.key == key)
    }

    /// Find node at path (relative to self), if present.
    pub fn find(&self, path: &[String]) -> Option<&Node> {
        let mut cur = self;
        for tok in path {
            cur = cur.child(tok)?;
        }
        Some(cur)
    }

    pub fn find_mut(&mut self, path: &[String]) -> Option<&mut Node> {
        let mut cur = self;
        for tok in path {
            cur = cur.child_mut(tok)?;
        }
        Some(cur)
    }

    /// Create nodes along path as needed; return the final node.
    pub fn ensure_path(&mut self, path: &[String]) -> &mut Node {
        let mut cur = self;
        for tok in path {
            if cur.child(tok).is_none() {
                cur.children.push(Node::new(tok));
            }
            cur = cur.child_mut(tok).unwrap();
        }
        cur
    }

    /// Delete node at path. Returns true if something was removed.
    /// Empty ancestors are pruned (vendor behaviour: deleting the last
    /// statement under a container removes the container).
    pub fn delete_path(&mut self, path: &[String]) -> bool {
        if path.is_empty() {
            return false;
        }
        fn rec(node: &mut Node, path: &[String]) -> bool {
            if path.len() == 1 {
                if let Some(pos) = node.children.iter().position(|c| c.key == path[0]) {
                    node.children.remove(pos);
                    return true;
                }
                return false;
            }
            if let Some(child) = node.child_mut(&path[0]) {
                let removed = rec(child, &path[1..]);
                if removed && child.children.is_empty() {
                    node.children.retain(|c| c.key != path[0]);
                }
                return removed;
            }
            false
        }
        rec(self, path)
    }

    /// Value of a leaf statement: `system host-name` -> `Some("drone-jun")`.
    /// Skips inactive statements (they do not take effect).
    pub fn leaf_value(&self, path: &[&str]) -> Option<String> {
        let owned: Vec<String> = path.iter().map(|s| s.to_string()).collect();
        let node = self.find(&owned)?;
        if node.inactive {
            return None;
        }
        node.children
            .iter()
            .find(|c| !c.inactive)
            .map(|c| c.key.clone())
    }

    pub fn has_flag(&self, path: &[&str]) -> bool {
        let owned: Vec<String> = path.iter().map(|s| s.to_string()).collect();
        match self.find(&owned) {
            Some(n) => !n.inactive,
            None => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Val {
    Name,
    HostName,
    Ip,
    Cidr,
    Cidr6,
    Asn,
    VlanId,
    UnitId,
    IfName,
    Class,
    RootLogin,
    Family,
    BgpType,
    IfMode,
    Mtu,
    Vni,
    Ttl,
    VniList,
    Secret,
    Text,
    Tz,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tok {
    Lit(&'static str),
    /// Identifier: names a container instance (unit 0, group ebgp, ...).
    Id(Val),
    /// Leaf value: final token of a leaf statement.
    Val(Val),
}

use Tok::{Id, Lit, Val as V};

#[derive(Clone, Copy, Debug)]
pub struct Pattern {
    pub toks: &'static [Tok],
    /// Leaf statement may hold several values (address, members).
    pub multi: bool,
}

const fn p(toks: &'static [Tok]) -> Pattern {
    Pattern { toks, multi: false }
}
const fn pm(toks: &'static [Tok]) -> Pattern {
    Pattern { toks, multi: true }
}

pub const SCHEMA: &[Pattern] = &[
    // system
    p(&[Lit("system"), Lit("host-name"), V(Val::HostName)]),
    p(&[Lit("system"), Lit("domain-name"), V(Val::Name)]),
    p(&[Lit("system"), Lit("time-zone"), V(Val::Tz)]),
    p(&[Lit("system"), Lit("services"), Lit("ssh")]),
    p(&[
        Lit("system"),
        Lit("services"),
        Lit("ssh"),
        Lit("root-login"),
        V(Val::RootLogin),
    ]),
    p(&[
        Lit("system"),
        Lit("root-authentication"),
        Lit("encrypted-password"),
        V(Val::Secret),
    ]),
    p(&[
        Lit("system"),
        Lit("login"),
        Lit("user"),
        Id(Val::Name),
        Lit("class"),
        V(Val::Class),
    ]),
    p(&[
        Lit("system"),
        Lit("login"),
        Lit("user"),
        Id(Val::Name),
        Lit("full-name"),
        V(Val::Text),
    ]),
    p(&[
        Lit("system"),
        Lit("login"),
        Lit("user"),
        Id(Val::Name),
        Lit("authentication"),
        Lit("encrypted-password"),
        V(Val::Secret),
    ]),
    // interfaces
    p(&[
        Lit("interfaces"),
        Id(Val::IfName),
        Lit("description"),
        V(Val::Text),
    ]),
    p(&[Lit("interfaces"), Id(Val::IfName), Lit("disable")]),
    p(&[Lit("interfaces"), Id(Val::IfName), Lit("mtu"), V(Val::Mtu)]),
    p(&[
        Lit("interfaces"),
        Id(Val::IfName),
        Lit("unit"),
        Id(Val::UnitId),
        Lit("description"),
        V(Val::Text),
    ]),
    p(&[
        Lit("interfaces"),
        Id(Val::IfName),
        Lit("unit"),
        Id(Val::UnitId),
        Lit("disable"),
    ]),
    p(&[
        Lit("interfaces"),
        Id(Val::IfName),
        Lit("unit"),
        Id(Val::UnitId),
        Lit("vlan-id"),
        V(Val::VlanId),
    ]),
    pm(&[
        Lit("interfaces"),
        Id(Val::IfName),
        Lit("unit"),
        Id(Val::UnitId),
        Lit("family"),
        Lit("inet"),
        Lit("address"),
        V(Val::Cidr),
    ]),
    pm(&[
        Lit("interfaces"),
        Id(Val::IfName),
        Lit("unit"),
        Id(Val::UnitId),
        Lit("family"),
        Lit("inet6"),
        Lit("address"),
        V(Val::Cidr6),
    ]),
    p(&[
        Lit("interfaces"),
        Id(Val::IfName),
        Lit("unit"),
        Id(Val::UnitId),
        Lit("family"),
        Lit("ethernet-switching"),
        Lit("interface-mode"),
        V(Val::IfMode),
    ]),
    pm(&[
        Lit("interfaces"),
        Id(Val::IfName),
        Lit("unit"),
        Id(Val::UnitId),
        Lit("family"),
        Lit("ethernet-switching"),
        Lit("vlan"),
        Lit("members"),
        V(Val::Name),
    ]),
    // routing-options
    p(&[
        Lit("routing-options"),
        Lit("static"),
        Lit("route"),
        Id(Val::Cidr),
        Lit("next-hop"),
        V(Val::Ip),
    ]),
    p(&[
        Lit("routing-options"),
        Lit("static"),
        Lit("route"),
        Id(Val::Cidr),
        Lit("discard"),
    ]),
    p(&[Lit("routing-options"), Lit("router-id"), V(Val::Ip)]),
    p(&[
        Lit("routing-options"),
        Lit("autonomous-system"),
        V(Val::Asn),
    ]),
    // protocols bgp
    p(&[
        Lit("protocols"),
        Lit("bgp"),
        Lit("group"),
        Id(Val::Name),
        Lit("type"),
        V(Val::BgpType),
    ]),
    p(&[
        Lit("protocols"),
        Lit("bgp"),
        Lit("group"),
        Id(Val::Name),
        Lit("peer-as"),
        V(Val::Asn),
    ]),
    p(&[
        Lit("protocols"),
        Lit("bgp"),
        Lit("group"),
        Id(Val::Name),
        Lit("local-address"),
        V(Val::Ip),
    ]),
    p(&[
        Lit("protocols"),
        Lit("bgp"),
        Lit("group"),
        Id(Val::Name),
        Lit("description"),
        V(Val::Text),
    ]),
    p(&[
        Lit("protocols"),
        Lit("bgp"),
        Lit("group"),
        Id(Val::Name),
        Lit("neighbor"),
        Id(Val::Ip),
        Lit("peer-as"),
        V(Val::Asn),
    ]),
    p(&[
        Lit("protocols"),
        Lit("bgp"),
        Lit("group"),
        Id(Val::Name),
        Lit("neighbor"),
        Id(Val::Ip),
        Lit("description"),
        V(Val::Text),
    ]),
    // vlans
    p(&[Lit("vlans"), Id(Val::Name), Lit("vlan-id"), V(Val::VlanId)]),
    p(&[
        Lit("vlans"),
        Id(Val::Name),
        Lit("l3-interface"),
        V(Val::Text),
    ]),
    p(&[
        Lit("vlans"),
        Id(Val::Name),
        Lit("description"),
        V(Val::Text),
    ]),
    // vlans vxlan (EVPN-VXLAN, Junos MAC-VRF default instance)
    p(&[
        Lit("vlans"),
        Id(Val::Name),
        Lit("vxlan"),
        Lit("vni"),
        V(Val::Vni),
    ]),
    // switch-options (EVPN-VXLAN VTEP identity)
    p(&[
        Lit("switch-options"),
        Lit("vtep-source-interface"),
        V(Val::Text),
    ]),
    p(&[
        Lit("switch-options"),
        Lit("route-distinguisher"),
        V(Val::Text),
    ]),
    p(&[Lit("switch-options"), Lit("vrf-target"), V(Val::Text)]),
    // protocols evpn
    p(&[
        Lit("protocols"),
        Lit("evpn"),
        Lit("encapsulation"),
        Lit("vxlan"),
    ]),
    pm(&[
        Lit("protocols"),
        Lit("evpn"),
        Lit("extended-vni-list"),
        V(Val::VniList),
    ]),
    // protocols bgp group extras
    p(&[
        Lit("protocols"),
        Lit("bgp"),
        Lit("group"),
        Id(Val::Name),
        Lit("local-as"),
        V(Val::Asn),
    ]),
    p(&[
        Lit("protocols"),
        Lit("bgp"),
        Lit("group"),
        Id(Val::Name),
        Lit("multihop"),
        Lit("ttl"),
        V(Val::Ttl),
    ]),
    p(&[
        Lit("protocols"),
        Lit("bgp"),
        Lit("group"),
        Id(Val::Name),
        Lit("family"),
        Lit("evpn"),
        Lit("signaling"),
    ]),
    p(&[
        Lit("protocols"),
        Lit("bgp"),
        Lit("group"),
        Id(Val::Name),
        Lit("family"),
        Lit("inet"),
        Lit("unicast"),
    ]),
    p(&[
        Lit("protocols"),
        Lit("bgp"),
        Lit("group"),
        Id(Val::Name),
        Lit("export"),
        V(Val::Name),
    ]),
    // policy-options (minimal: direct route-filter export)
    p(&[
        Lit("policy-options"),
        Lit("policy-statement"),
        Id(Val::Name),
        Lit("term"),
        Id(Val::Name),
        Lit("from"),
        Lit("protocol"),
        Lit("direct"),
    ]),
    p(&[
        Lit("policy-options"),
        Lit("policy-statement"),
        Id(Val::Name),
        Lit("term"),
        Id(Val::Name),
        Lit("from"),
        Lit("route-filter"),
        Id(Val::Cidr),
        Lit("exact"),
    ]),
    p(&[
        Lit("policy-options"),
        Lit("policy-statement"),
        Id(Val::Name),
        Lit("term"),
        Id(Val::Name),
        Lit("then"),
        Lit("accept"),
    ]),
];

/// Statements rendered as `keyword identifier {` (identifier collapsed
/// into the header line).
const ID_STATEMENTS: &[&str] = &[
    "unit",
    "group",
    "neighbor",
    "user",
    "route",
    "family",
    "policy-statement",
    "term",
    "route-filter",
];

pub fn validate_value(kind: Val, value: &str) -> Result<(), String> {
    let bad = |what: &str| Err(format!("invalid {}: '{}'", what, value));
    match kind {
        Val::Name | Val::Text | Val::Secret | Val::Tz => {
            if value.is_empty() {
                bad("value")
            } else {
                Ok(())
            }
        }
        Val::HostName => {
            if !value.is_empty()
                && value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
            {
                Ok(())
            } else {
                bad("host name")
            }
        }
        Val::Ip => Ipv4Addr::from_str(value)
            .map(|_| ())
            .map_err(|_| format!("invalid IPv4 address: '{}'", value)),
        Val::Cidr => parse_cidr(value).map(|_| ()),
        Val::Cidr6 => parse_cidr6(value).map(|_| ()),
        Val::Asn => match value.parse::<u32>() {
            Ok(n) if n >= 1 => Ok(()),
            _ => bad("autonomous-system number"),
        },
        Val::VlanId => match value.parse::<u32>() {
            Ok(n) if (1..=4094).contains(&n) => Ok(()),
            _ => bad("vlan-id (1..4094)"),
        },
        Val::UnitId => match value.parse::<u32>() {
            Ok(n) if n <= 16385 => Ok(()),
            _ => bad("unit id (0..16385)"),
        },
        Val::Mtu => match value.parse::<u32>() {
            Ok(n) if (256..=9192).contains(&n) => Ok(()),
            _ => bad("mtu (256..9192)"),
        },
        Val::IfName => {
            if valid_ifname(value) {
                Ok(())
            } else {
                bad("interface name")
            }
        }
        Val::Class => match value {
            "super-user" | "operator" | "read-only" | "unauthorized" => Ok(()),
            _ => bad("login class"),
        },
        Val::RootLogin => match value {
            "allow" | "deny" | "allow-password" => Ok(()),
            _ => bad("root-login value"),
        },
        Val::Family => match value {
            "inet" | "inet6" | "ethernet-switching" => Ok(()),
            _ => bad("family (inet, inet6, ethernet-switching)"),
        },
        Val::BgpType => match value {
            "external" | "internal" => Ok(()),
            _ => bad("bgp group type"),
        },
        Val::IfMode => match value {
            "access" | "trunk" => Ok(()),
            _ => bad("interface-mode"),
        },
        Val::Vni => match value.parse::<u32>() {
            Ok(n) if (1..=16_777_215).contains(&n) => Ok(()),
            _ => bad("vxlan vni (1..16777215)"),
        },
        Val::Ttl => match value.parse::<u32>() {
            Ok(n) if (1..=255).contains(&n) => Ok(()),
            _ => bad("ttl (1..255)"),
        },
        Val::VniList => {
            if value == "all" {
                Ok(())
            } else {
                validate_value(Val::Vni, value)
            }
        }
    }
}

pub fn valid_ifname(name: &str) -> bool {
    // ge-0/0/0, xe-0/0/1, et-0/0/2, lo0, irb, fxp0, ae0, em0, me0, vlan
    if name.is_empty() || name.len() > 32 {
        return false;
    }
    let mut chars = name.chars();
    if !chars
        .next()
        .map(|c| c.is_ascii_lowercase())
        .unwrap_or(false)
    {
        return false;
    }
    name.chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '/' || c == '.')
}

pub fn parse_cidr(value: &str) -> Result<(Ipv4Addr, u8), String> {
    let (ip, prefix) = value
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR prefix: '{}'", value))?;
    let ip = Ipv4Addr::from_str(ip).map_err(|_| format!("invalid IPv4 address: '{}'", ip))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| format!("invalid prefix length: '{}'", value))?;
    if prefix > 32 {
        return Err(format!("invalid prefix length: '{}'", value));
    }
    Ok((ip, prefix))
}

pub fn parse_cidr6(value: &str) -> Result<(Ipv6Addr, u8), String> {
    let (ip, prefix) = value
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR prefix: '{}'", value))?;
    let ip = Ipv6Addr::from_str(ip).map_err(|_| format!("invalid IPv6 address: '{}'", ip))?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| format!("invalid prefix length: '{}'", value))?;
    if prefix > 128 {
        return Err(format!("invalid prefix length: '{}'", value));
    }
    Ok((ip, prefix))
}

/// Network address of a CIDR, as `a.b.c.d/prefix`.
pub fn network_of(cidr: &str) -> Option<String> {
    let (ip, prefix) = parse_cidr(cidr).ok()?;
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let net = Ipv4Addr::from(u32::from(ip) & mask);
    Some(format!("{}/{}", net, prefix))
}

// ---------------------------------------------------------------------------
// Schema matching: canonicalize user tokens (unambiguous literal prefixes
// expand, as the vendor CLI completes on space) and validate values.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathKind {
    /// Complete leaf statement (flag or value).
    Leaf { multi: bool },
    /// Container prefix of some pattern (set/edit may target it).
    Container,
}

fn tok_matches(tok: &Tok, input: &str) -> bool {
    match tok {
        Tok::Lit(lit) => *lit == input,
        Tok::Id(kind) | Tok::Val(kind) => validate_value(*kind, input).is_ok(),
    }
}

/// Match input tokens against one pattern as a prefix. Returns how many
/// pattern tokens were consumed if every input token matches.
fn pattern_prefix_match(pattern: &Pattern, input: &[String]) -> bool {
    if input.len() > pattern.toks.len() {
        return false;
    }
    input
        .iter()
        .zip(pattern.toks.iter())
        .all(|(inp, tok)| tok_matches(tok, inp))
}

/// Expand unambiguous literal prefixes in `input` against the schema.
/// Identifiers/values pass through unchanged. Errors name the token.
pub fn canonicalize(input: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for (i, tok) in input.iter().enumerate() {
        // Literal candidates at this position given the prefix so far.
        let mut lits: Vec<&'static str> = Vec::new();
        let mut placeholder = false;
        for pattern in SCHEMA {
            if pattern.toks.len() <= i {
                continue;
            }
            if !pattern_prefix_match(
                &Pattern {
                    toks: &pattern.toks[..i.min(pattern.toks.len())],
                    multi: false,
                },
                &out,
            ) {
                continue;
            }
            match pattern.toks[i] {
                Tok::Lit(lit) => {
                    if !lits.contains(&lit) {
                        lits.push(lit);
                    }
                }
                Tok::Id(_) | Tok::Val(_) => placeholder = true,
            }
        }
        if lits.contains(&tok.as_str()) {
            out.push(tok.clone());
            continue;
        }
        let prefix_hits: Vec<&&str> = lits
            .iter()
            .filter(|l| l.starts_with(tok.as_str()))
            .collect();
        match prefix_hits.len() {
            1 if !placeholder => out.push(prefix_hits[0].to_string()),
            1 => {
                // A placeholder also fits here; prefer the literal only
                // when the token is not a valid identifier/value shape
                // for the placeholder kinds in play. Interface names,
                // IPs and numbers never prefix-match our keywords, so
                // this is unambiguous in practice.
                out.push(prefix_hits[0].to_string())
            }
            0 => out.push(tok.clone()),
            _ => {
                return Err(format!(
                    "'{}' is ambiguous.\nPossible completions:\n{}",
                    tok,
                    prefix_hits
                        .iter()
                        .map(|l| format!("  {}", l))
                        .collect::<Vec<_>>()
                        .join("\n")
                ))
            }
        }
    }
    Ok(out)
}

/// Classify a canonical path against the schema. `Err` carries a
/// Junos-shaped syntax error message (without caret; caller adds it).
pub fn classify_path(path: &[String]) -> Result<PathKind, String> {
    if path.is_empty() {
        return Ok(PathKind::Container);
    }
    // Exact leaf match?
    for pattern in SCHEMA {
        if pattern.toks.len() == path.len() && pattern_prefix_match(pattern, path) {
            return Ok(PathKind::Leaf {
                multi: pattern.multi,
            });
        }
    }
    // Container prefix of some pattern? Must not end where a value or
    // identifier is still owed (set system host-name / set ... unit).
    let mut is_prefix = false;
    let mut owes_value = false;
    for pattern in SCHEMA {
        if pattern.toks.len() > path.len() && pattern_prefix_match(pattern, path) {
            is_prefix = true;
            // Next pattern token is the final value and path ends at the
            // statement keyword: a value is still owed.
            if pattern.toks.len() == path.len() + 1 {
                if let Tok::Val(_) = pattern.toks[path.len()] {
                    owes_value = true;
                }
            }
            if let Tok::Id(_) = pattern.toks[path.len()] {
                // Identifier owed only if every continuation needs one
                // and path is not itself a complete container statement
                // (interfaces / vlans / group-name containers end here).
                // `set interfaces` and `set vlans` are complete; `set
                // ... unit` and `set ... neighbor` are not.
                if ID_STATEMENTS.contains(&path.last().map(|s| s.as_str()).unwrap_or("")) {
                    owes_value = true;
                }
            }
        }
    }
    if is_prefix {
        if owes_value {
            return Err("missing argument.".to_string());
        }
        return Ok(PathKind::Container);
    }
    // Diagnose: first token that no pattern accepts at its position.
    for i in 0..path.len() {
        let ok = SCHEMA.iter().any(|pattern| {
            pattern.toks.len() > i
                && pattern_prefix_match(
                    &Pattern {
                        toks: &pattern.toks[..=i],
                        multi: false,
                    },
                    &path[..=i],
                )
        });
        if !ok {
            // Value validation failure vs unknown keyword?
            for pattern in SCHEMA {
                if pattern.toks.len() > i
                    && pattern_prefix_match(
                        &Pattern {
                            toks: &pattern.toks[..i],
                            multi: false,
                        },
                        &path[..i],
                    )
                {
                    if let Tok::Id(kind) | Tok::Val(kind) = pattern.toks[i] {
                        validate_value(kind, &path[i])?;
                    }
                }
            }
            return Err(format!(
                "syntax error, expecting <statement> at '{}'",
                path[i]
            ));
        }
    }
    Err("syntax error".to_string())
}

/// Apply `set <path>` to a tree. Path must be canonical. Secrets are
/// hashed here so plaintext never reaches the tree or disk.
pub fn apply_set(tree: &mut Node, path: &[String]) -> Result<(), String> {
    match classify_path(path)? {
        PathKind::Container => {
            tree.ensure_path(path);
            Ok(())
        }
        PathKind::Leaf { multi } => {
            let last = path.last().unwrap();
            let is_flag = SCHEMA.iter().any(|pattern| {
                pattern.toks.len() == path.len()
                    && matches!(pattern.toks.last(), Some(Tok::Lit(_)))
                    && pattern_prefix_match(pattern, path)
            });
            if is_flag {
                tree.ensure_path(path);
                return Ok(());
            }
            // Value leaf: parent statement node holds value children.
            let parent_path = &path[..path.len() - 1];
            let mut value = last.clone();
            if parent_path.last().map(|s| s.as_str()) == Some("encrypted-password")
                && !value.starts_with("sha256$")
            {
                value = drones_core::model::hash_secret("drones", &value);
            }
            let parent = tree.ensure_path(parent_path);
            if multi {
                if parent.child(&value).is_none() {
                    parent.children.push(Node::new(&value));
                }
            } else {
                parent.children.retain(|c| c.inactive);
                if parent.child(&value).is_none() {
                    parent.children.push(Node::new(&value));
                }
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

fn quote_value(v: &str) -> String {
    if v.chars()
        .any(|c| c.is_whitespace() || "()[]{}!@#$%^&|\"'=?".contains(c))
    {
        format!("\"{}\"", v.replace('"', "\\\""))
    } else {
        v.to_string()
    }
}

fn is_value_statement(path: &[String]) -> bool {
    SCHEMA.iter().any(|pattern| {
        pattern.toks.len() == path.len() + 1
            && matches!(pattern.toks.last(), Some(Tok::Val(_)))
            && pattern_prefix_match(pattern, path)
    })
}

fn is_flag_leaf(path: &[String]) -> bool {
    SCHEMA.iter().any(|pattern| {
        pattern.toks.len() == path.len()
            && matches!(pattern.toks.last(), Some(Tok::Lit(_)))
            && pattern_prefix_match(pattern, path)
    })
}

/// Canonical `set ...` lines for a tree (plus `deactivate ...` lines).
pub fn display_set_lines(tree: &Node) -> Vec<String> {
    let mut sets = Vec::new();
    let mut deactivations = Vec::new();
    fn walk(
        node: &Node,
        path: &mut Vec<String>,
        sets: &mut Vec<String>,
        deactivations: &mut Vec<String>,
    ) {
        if node.inactive && !path.is_empty() {
            deactivations.push(format!(
                "deactivate {}",
                path.iter()
                    .map(|t| quote_value(t))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
        if is_flag_leaf(path) {
            sets.push(format!(
                "set {}",
                path.iter()
                    .map(|t| quote_value(t))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
            return;
        }
        if is_value_statement(path) {
            for v in &node.children {
                sets.push(format!(
                    "set {} {}",
                    path.iter()
                        .map(|t| quote_value(t))
                        .collect::<Vec<_>>()
                        .join(" "),
                    quote_value(&v.key)
                ));
                if v.inactive {
                    deactivations.push(format!(
                        "deactivate {} {}",
                        path.join(" "),
                        quote_value(&v.key)
                    ));
                }
            }
            return;
        }
        if node.children.is_empty() && !path.is_empty() {
            // Bare container statement (e.g. `set interfaces ge-0/0/1`,
            // `set protocols bgp group ebgp neighbor 10.0.0.0`).
            sets.push(format!(
                "set {}",
                path.iter()
                    .map(|t| quote_value(t))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
            return;
        }
        for child in &node.children {
            path.push(child.key.clone());
            walk(child, path, sets, deactivations);
            path.pop();
        }
    }
    walk(tree, &mut Vec::new(), &mut sets, &mut deactivations);
    sets.extend(deactivations);
    sets
}

/// Hierarchical rendering of a subtree (children of `node` at `path`).
pub fn render_hierarchical(node: &Node, path: &[String], indent: usize) -> String {
    let mut out = String::new();
    let pad = " ".repeat(indent);
    for child in &node.children {
        let mut cp = path.to_vec();
        cp.push(child.key.clone());
        let inactive = if child.inactive { "inactive: " } else { "" };
        if is_value_statement(&cp) {
            for v in &child.children {
                let vin = if v.inactive { "inactive: " } else { inactive };
                out.push_str(&format!(
                    "{}{}{} {};\n",
                    pad,
                    vin,
                    child.key,
                    quote_value(&v.key)
                ));
            }
        } else if is_flag_leaf(&cp) {
            out.push_str(&format!("{}{}{};\n", pad, inactive, child.key));
        } else if ID_STATEMENTS.contains(&child.key.as_str()) {
            for g in &child.children {
                let gin = if g.inactive { "inactive: " } else { inactive };
                let mut gp = cp.clone();
                gp.push(g.key.clone());
                out.push_str(&format!(
                    "{}{}{} {} {{\n",
                    pad,
                    gin,
                    child.key,
                    quote_value(&g.key)
                ));
                out.push_str(&render_hierarchical(g, &gp, indent + 4));
                out.push_str(&format!("{}}}\n", pad));
            }
        } else {
            out.push_str(&format!("{}{}{} {{\n", pad, inactive, child.key));
            out.push_str(&render_hierarchical(child, &cp, indent + 4));
            out.push_str(&format!("{}}}\n", pad));
        }
    }
    out
}

/// Set-line diff: lines only in `new` prefixed `+ `, only in `old`
/// prefixed `- `. Order follows the new tree, then removals.
pub fn compare_lines(old: &Node, new: &Node) -> Vec<String> {
    let old_lines = display_set_lines(old);
    let new_lines = display_set_lines(new);
    let old_set: BTreeSet<&String> = old_lines.iter().collect();
    let new_set: BTreeSet<&String> = new_lines.iter().collect();
    let mut out = Vec::new();
    for line in &new_lines {
        if !old_set.contains(line) {
            out.push(format!("+ {}", line));
        }
    }
    for line in &old_lines {
        if !new_set.contains(line) {
            out.push(format!("- {}", line));
        }
    }
    out
}

/// Tokenize a CLI line respecting double quotes.
pub fn tokenize(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                has = true;
            }
            '\\' if in_quotes => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            c => {
                cur.push(c);
                has = true;
            }
        }
    }
    if has || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Parse `set ...` / `deactivate ...` lines into a tree.
/// Returns (applied, errors).
pub fn parse_set_lines(tree: &mut Node, text: &str) -> (usize, Vec<String>) {
    let mut applied = 0;
    let mut errors = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let toks = tokenize(line);
        let result = match toks.first().map(|s| s.as_str()) {
            Some("set") if toks.len() > 1 => {
                canonicalize(&toks[1..]).and_then(|path| apply_set(tree, &path))
            }
            Some("deactivate") if toks.len() > 1 => {
                canonicalize(&toks[1..]).and_then(|path| match tree.find_mut(&path) {
                    Some(n) => {
                        n.inactive = true;
                        Ok(())
                    }
                    None => Err("statement not found".to_string()),
                })
            }
            _ => Err("expected 'set' or 'deactivate'".to_string()),
        };
        match result {
            Ok(()) => applied += 1,
            Err(e) => errors.push(format!("line {}: {} -> {}", i + 1, line, e)),
        }
    }
    (applied, errors)
}

// ---------------------------------------------------------------------------
// Operational extraction from the ACTIVE tree
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct UserInfo {
    pub name: String,
    pub class: Option<String>,
    pub password_hash: Option<String>,
}

pub fn users(tree: &Node) -> Vec<UserInfo> {
    let mut out = Vec::new();
    let login_path: Vec<String> = vec!["system".into(), "login".into(), "user".into()];
    if let Some(users_node) = tree.find(&login_path) {
        if users_node.inactive {
            return out;
        }
        for u in &users_node.children {
            if u.inactive {
                continue;
            }
            let get = |path: &[&str]| -> Option<String> {
                let mut full: Vec<String> = login_path.clone();
                full.push(u.key.clone());
                full.extend(path.iter().map(|s| s.to_string()));
                tree.find(&full)
                    .filter(|n| !n.inactive)
                    .and_then(|n| n.children.iter().find(|c| !c.inactive))
                    .map(|c| c.key.clone())
            };
            out.push(UserInfo {
                name: u.key.clone(),
                class: get(&["class"]),
                password_hash: get(&["authentication", "encrypted-password"]),
            });
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct UnitInfo {
    pub id: String,
    pub disabled: bool,
    pub description: Option<String>,
    pub vlan_id: Option<String>,
    pub addresses: Vec<String>,
    pub addresses6: Vec<String>,
    pub eth_switching: bool,
    pub interface_mode: Option<String>,
    pub vlan_members: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct IfaceInfo {
    pub name: String,
    pub disabled: bool,
    pub description: Option<String>,
    pub mtu: Option<String>,
    pub units: Vec<UnitInfo>,
}

fn leaf_under(tree: &Node, path: &[String]) -> Option<String> {
    tree.find(path)
        .filter(|n| !n.inactive)
        .and_then(|n| n.children.iter().find(|c| !c.inactive))
        .map(|c| c.key.clone())
}

fn values_under(tree: &Node, path: &[String]) -> Vec<String> {
    match tree.find(path) {
        Some(n) if !n.inactive => n
            .children
            .iter()
            .filter(|c| !c.inactive)
            .map(|c| c.key.clone())
            .collect(),
        _ => Vec::new(),
    }
}

fn flag_under(tree: &Node, path: &[String]) -> bool {
    tree.find(path).map(|n| !n.inactive).unwrap_or(false)
}

pub fn interfaces(tree: &Node) -> Vec<IfaceInfo> {
    let mut names: Vec<String> = PHYSICAL_INTERFACES.iter().map(|s| s.to_string()).collect();
    if let Some(ifaces) = tree.child("interfaces") {
        if !ifaces.inactive {
            for c in &ifaces.children {
                if !names.contains(&c.key) {
                    names.push(c.key.clone());
                }
            }
        }
    }
    names
        .into_iter()
        .map(|name| {
            let base = vec!["interfaces".to_string(), name.clone()];
            let disabled = flag_under(tree, &[base.clone(), vec!["disable".into()]].concat());
            let description =
                leaf_under(tree, &[base.clone(), vec!["description".into()]].concat());
            let mut units = Vec::new();
            let unit_path = [base.clone(), vec!["unit".into()]].concat();
            if let Some(unit_node) = tree.find(&unit_path) {
                if !unit_node.inactive {
                    for u in &unit_node.children {
                        if u.inactive {
                            continue;
                        }
                        let ub = [unit_path.clone(), vec![u.key.clone()]].concat();
                        let fam = |family: &str, rest: &[&str]| -> Vec<String> {
                            let mut p = ub.clone();
                            p.push("family".into());
                            p.push(family.into());
                            p.extend(rest.iter().map(|s| s.to_string()));
                            p
                        };
                        units.push(UnitInfo {
                            id: u.key.clone(),
                            disabled: flag_under(
                                tree,
                                &[ub.clone(), vec!["disable".into()]].concat(),
                            ),
                            description: leaf_under(
                                tree,
                                &[ub.clone(), vec!["description".into()]].concat(),
                            ),
                            vlan_id: leaf_under(
                                tree,
                                &[ub.clone(), vec!["vlan-id".into()]].concat(),
                            ),
                            addresses: values_under(tree, &fam("inet", &["address"])),
                            addresses6: values_under(tree, &fam("inet6", &["address"])),
                            eth_switching: tree
                                .find(&fam("ethernet-switching", &[]))
                                .map(|n| !n.inactive)
                                .unwrap_or(false),
                            interface_mode: leaf_under(
                                tree,
                                &fam("ethernet-switching", &["interface-mode"]),
                            ),
                            vlan_members: values_under(
                                tree,
                                &fam("ethernet-switching", &["vlan", "members"]),
                            ),
                        });
                    }
                }
            }
            units.sort_by(|a, b| {
                a.id.parse::<u32>()
                    .unwrap_or(0)
                    .cmp(&b.id.parse::<u32>().unwrap_or(0))
            });
            let mtu = leaf_under(tree, &[base, vec!["mtu".into()]].concat());
            IfaceInfo {
                name,
                disabled,
                description,
                mtu,
                units,
            }
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct RouteInfo {
    pub prefix: String,
    pub protocol: &'static str, // Direct / Local / Static
    pub preference: u32,
    pub next_hop: Option<String>,
    pub interface: Option<String>,
}

pub fn routes(tree: &Node) -> Vec<RouteInfo> {
    let mut out: Vec<RouteInfo> = Vec::new();
    for iface in interfaces(tree) {
        if iface.disabled {
            continue;
        }
        for unit in &iface.units {
            if unit.disabled {
                continue;
            }
            for addr in &unit.addresses {
                if let Some(net) = network_of(addr) {
                    out.push(RouteInfo {
                        prefix: net,
                        protocol: "Direct",
                        preference: 0,
                        next_hop: None,
                        interface: Some(format!("{}.{}", iface.name, unit.id)),
                    });
                }
                if let Ok((ip, _)) = parse_cidr(addr) {
                    out.push(RouteInfo {
                        prefix: format!("{}/32", ip),
                        protocol: "Local",
                        preference: 0,
                        next_hop: None,
                        interface: Some(format!("Local via {}.{}", iface.name, unit.id)),
                    });
                }
            }
        }
    }
    let static_path: Vec<String> = vec!["routing-options".into(), "static".into(), "route".into()];
    if let Some(routes_node) = tree.find(&static_path) {
        if !routes_node.inactive {
            for r in &routes_node.children {
                if r.inactive {
                    continue;
                }
                let base = [static_path.clone(), vec![r.key.clone()]].concat();
                let discard = flag_under(tree, &[base.clone(), vec!["discard".into()]].concat());
                let next_hop = leaf_under(tree, &[base, vec!["next-hop".into()]].concat());
                // Resolve egress interface by longest connected match.
                let mut egress = None;
                if let Some(nh) = &next_hop {
                    if let Ok(nh_ip) = Ipv4Addr::from_str(nh) {
                        let mut best = 0u8;
                        for route in out.iter().filter(|x| x.protocol == "Direct") {
                            if let Ok((net, plen)) = parse_cidr(&route.prefix) {
                                let mask: u32 = if plen == 0 {
                                    0
                                } else {
                                    u32::MAX << (32 - plen)
                                };
                                if u32::from(nh_ip) & mask == u32::from(net) && plen >= best {
                                    best = plen;
                                    egress = route.interface.clone();
                                }
                            }
                        }
                    }
                }
                out.push(RouteInfo {
                    prefix: r.key.clone(),
                    protocol: "Static",
                    preference: 5,
                    next_hop: if discard {
                        Some("discard".to_string())
                    } else {
                        next_hop
                    },
                    interface: egress,
                });
            }
        }
    }
    out.sort_by(|a, b| {
        a.prefix
            .cmp(&b.prefix)
            .then(a.preference.cmp(&b.preference))
    });
    out.dedup_by(|a, b| a.prefix == b.prefix && a.protocol == b.protocol);
    out
}

#[derive(Debug, Clone)]
pub struct BgpNeighborInfo {
    pub address: String,
    pub peer_as: Option<String>,
    pub description: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BgpGroupInfo {
    pub name: String,
    pub group_type: Option<String>,
    pub peer_as: Option<String>,
    pub local_as: Option<String>,
    pub local_address: Option<String>,
    pub multihop_ttl: Option<String>,
    pub family_evpn: bool,
    pub family_inet: bool,
    pub export: Option<String>,
    pub neighbors: Vec<BgpNeighborInfo>,
}

pub fn bgp_groups(tree: &Node) -> Vec<BgpGroupInfo> {
    let mut out = Vec::new();
    let group_path: Vec<String> = vec!["protocols".into(), "bgp".into(), "group".into()];
    if let Some(groups) = tree.find(&group_path) {
        if groups.inactive {
            return out;
        }
        for g in &groups.children {
            if g.inactive {
                continue;
            }
            let base = [group_path.clone(), vec![g.key.clone()]].concat();
            let mut neighbors = Vec::new();
            let neigh_path = [base.clone(), vec!["neighbor".into()]].concat();
            if let Some(neigh) = tree.find(&neigh_path) {
                if !neigh.inactive {
                    for n in &neigh.children {
                        if n.inactive {
                            continue;
                        }
                        let nb = [neigh_path.clone(), vec![n.key.clone()]].concat();
                        neighbors.push(BgpNeighborInfo {
                            address: n.key.clone(),
                            peer_as: leaf_under(
                                tree,
                                &[nb.clone(), vec!["peer-as".into()]].concat(),
                            ),
                            description: leaf_under(
                                tree,
                                &[nb, vec!["description".into()]].concat(),
                            ),
                        });
                    }
                }
            }
            out.push(BgpGroupInfo {
                name: g.key.clone(),
                group_type: leaf_under(tree, &[base.clone(), vec!["type".into()]].concat()),
                peer_as: leaf_under(tree, &[base.clone(), vec!["peer-as".into()]].concat()),
                local_as: leaf_under(tree, &[base.clone(), vec!["local-as".into()]].concat()),
                local_address: leaf_under(
                    tree,
                    &[base.clone(), vec!["local-address".into()]].concat(),
                ),
                multihop_ttl: leaf_under(
                    tree,
                    &[base.clone(), vec!["multihop".into(), "ttl".into()]].concat(),
                ),
                family_evpn: flag_under(
                    tree,
                    &[
                        base.clone(),
                        vec!["family".into(), "evpn".into(), "signaling".into()],
                    ]
                    .concat(),
                ),
                family_inet: flag_under(
                    tree,
                    &[
                        base.clone(),
                        vec!["family".into(), "inet".into(), "unicast".into()],
                    ]
                    .concat(),
                ),
                export: leaf_under(tree, &[base, vec!["export".into()]].concat()),
                neighbors,
            });
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct VlanInfo {
    pub name: String,
    pub vlan_id: Option<String>,
    pub vni: Option<String>,
}

pub fn vlans_info(tree: &Node) -> Vec<VlanInfo> {
    let mut out = Vec::new();
    if let Some(vlans) = tree.child("vlans") {
        if !vlans.inactive {
            for v in &vlans.children {
                if v.inactive {
                    continue;
                }
                out.push(VlanInfo {
                    name: v.key.clone(),
                    vlan_id: leaf_under(tree, &["vlans".into(), v.key.clone(), "vlan-id".into()]),
                    vni: leaf_under(
                        tree,
                        &["vlans".into(), v.key.clone(), "vxlan".into(), "vni".into()],
                    ),
                });
            }
        }
    }
    out
}

#[derive(Debug, Clone, Default)]
pub struct SwitchOptions {
    pub vtep_source_interface: Option<String>,
    pub route_distinguisher: Option<String>,
    pub vrf_target: Option<String>,
}

pub fn switch_options(tree: &Node) -> SwitchOptions {
    SwitchOptions {
        vtep_source_interface: tree.leaf_value(&["switch-options", "vtep-source-interface"]),
        route_distinguisher: tree.leaf_value(&["switch-options", "route-distinguisher"]),
        vrf_target: tree.leaf_value(&["switch-options", "vrf-target"]),
    }
}

#[derive(Debug, Clone, Default)]
pub struct EvpnConfig {
    pub encapsulation_vxlan: bool,
    pub extended_vni_list: Vec<String>,
}

pub fn evpn_config(tree: &Node) -> EvpnConfig {
    EvpnConfig {
        encapsulation_vxlan: flag_under(
            tree,
            &[
                "protocols".into(),
                "evpn".into(),
                "encapsulation".into(),
                "vxlan".into(),
            ],
        ),
        extended_vni_list: values_under(
            tree,
            &[
                "protocols".into(),
                "evpn".into(),
                "extended-vni-list".into(),
            ],
        ),
    }
}

/// Prefixes a policy-statement exports: route-filters under terms
/// that accept (direct protocol terms; minimal policy surface).
pub fn policy_export_prefixes(tree: &Node, policy: &str) -> Vec<String> {
    let mut out = Vec::new();
    let base: Vec<String> = vec![
        "policy-options".into(),
        "policy-statement".into(),
        policy.to_string(),
        "term".into(),
    ];
    if let Some(terms) = tree.find(&base) {
        if terms.inactive {
            return out;
        }
        for term in &terms.children {
            if term.inactive {
                continue;
            }
            let tb = [base.clone(), vec![term.key.clone()]].concat();
            let accepts = flag_under(
                tree,
                &[tb.clone(), vec!["then".into(), "accept".into()]].concat(),
            );
            if !accepts {
                continue;
            }
            let rf = [tb, vec!["from".into(), "route-filter".into()]].concat();
            if let Some(node) = tree.find(&rf) {
                if !node.inactive {
                    for c in &node.children {
                        if !c.inactive {
                            out.push(c.key.clone());
                        }
                    }
                }
            }
        }
    }
    out
}

/// Commit-time cross-reference validation. Errors in vendor shape:
/// `[edit <path>]\n  '<statement>;'\n  <message>`.
pub fn validate_commit(tree: &Node) -> Vec<String> {
    let mut errors = Vec::new();
    // At least one way in: a login user with password, or root-auth.
    let has_user = users(tree).iter().any(|u| u.password_hash.is_some());
    let has_root = tree
        .leaf_value(&["system", "root-authentication", "encrypted-password"])
        .is_some();
    if !has_user && !has_root {
        errors.push(
            "[edit system]\n  'login;'\n  missing mandatory statement: at least one login user with a password, or root-authentication"
                .to_string(),
        );
    }
    let local_as = tree.leaf_value(&["routing-options", "autonomous-system"]);
    for group in bgp_groups(tree) {
        for neigh in &group.neighbors {
            let peer_as = neigh.peer_as.clone().or_else(|| group.peer_as.clone());
            match &peer_as {
                None => errors.push(format!(
                    "[edit protocols bgp group {}]\n  'neighbor {};'\n  missing mandatory statement: 'peer-as'",
                    group.name, neigh.address
                )),
                Some(pa) => {
                    if group.group_type.as_deref() == Some("external") {
                        if let Some(local) = &local_as {
                            if pa == local {
                                errors.push(format!(
                                    "[edit protocols bgp group {}]\n  'neighbor {};'\n  external neighbor peer-as must differ from local autonomous-system {}",
                                    group.name, neigh.address, local
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    // vlans l3-interface must reference an existing unit.
    if let Some(vlans) = tree.child("vlans") {
        if !vlans.inactive {
            for v in &vlans.children {
                if v.inactive {
                    continue;
                }
                if let Some(l3) = leaf_under(
                    tree,
                    &["vlans".into(), v.key.clone(), "l3-interface".into()],
                ) {
                    let exists = l3.rsplit_once('.').map(|(iface, unit)| {
                        tree.find(&[
                            "interfaces".into(),
                            iface.to_string(),
                            "unit".into(),
                            unit.to_string(),
                        ])
                        .map(|n| !n.inactive)
                        .unwrap_or(false)
                    });
                    if exists != Some(true) {
                        errors.push(format!(
                            "[edit vlans {}]\n  'l3-interface {};'\n  referenced interface unit does not exist",
                            v.key, l3
                        ));
                    }
                }
            }
        }
    }
    // ethernet-switching vlan members must be defined vlans.
    let defined_vlans: Vec<String> = tree
        .child("vlans")
        .filter(|n| !n.inactive)
        .map(|n| {
            n.children
                .iter()
                .filter(|c| !c.inactive)
                .map(|c| c.key.clone())
                .collect()
        })
        .unwrap_or_default();
    for iface in interfaces(tree) {
        for unit in &iface.units {
            for member in &unit.vlan_members {
                if !defined_vlans.contains(member) {
                    errors.push(format!(
                        "[edit interfaces {} unit {} family ethernet-switching]\n  'vlan members {};'\n  referenced vlan is not defined",
                        iface.name, unit.id, member
                    ));
                }
            }
        }
    }
    // EVPN-VXLAN cross-checks (Junos requires VTEP identity when a
    // VLAN carries a VXLAN VNI or EVPN encapsulation is configured).
    let evpn = evpn_config(tree);
    let so = switch_options(tree);
    let vlan_list = vlans_info(tree);
    let has_vni = vlan_list.iter().any(|v| v.vni.is_some());
    if has_vni || evpn.encapsulation_vxlan {
        if so.vtep_source_interface.is_none() {
            errors.push(
                "[edit switch-options]\n  'vtep-source-interface;'\n  missing mandatory statement: EVPN-VXLAN requires a VTEP source interface"
                    .to_string(),
            );
        }
        if so.route_distinguisher.is_none() {
            errors.push(
                "[edit switch-options]\n  'route-distinguisher;'\n  missing mandatory statement: EVPN-VXLAN requires a route-distinguisher"
                    .to_string(),
            );
        }
        if so.vrf_target.is_none() {
            errors.push(
                "[edit switch-options]\n  'vrf-target;'\n  missing mandatory statement: EVPN-VXLAN requires a vrf-target"
                    .to_string(),
            );
        }
        if !evpn.encapsulation_vxlan {
            errors.push(
                "[edit protocols evpn]\n  'encapsulation;'\n  missing mandatory statement: vxlan vni configured without 'protocols evpn encapsulation vxlan'"
                    .to_string(),
            );
        }
    }
    for v in &vlan_list {
        if v.vni.is_some() && v.vlan_id.is_none() {
            errors.push(format!(
                "[edit vlans {}]\n  'vxlan vni;'\n  missing mandatory statement: 'vlan-id'",
                v.name
            ));
        }
    }
    for item in &evpn.extended_vni_list {
        if item != "all"
            && !vlan_list
                .iter()
                .any(|v| v.vni.as_deref() == Some(item.as_str()))
        {
            errors.push(format!(
                "[edit protocols evpn]\n  'extended-vni-list {};'\n  VNI is not defined under any vlan",
                item
            ));
        }
    }
    errors
}

// ---------------------------------------------------------------------------
// Device state
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct HistoryEntry {
    pub tree: Node,
    pub time: u64,
    pub user: String,
    pub comment: String,
}

#[derive(Clone, Debug)]
pub struct PendingConfirm {
    pub deadline: u64,
    pub revert_tree: Node,
}

pub struct JunState {
    pub boot_time: SystemTime,
    pub data_dir: PathBuf,
    pub active: Node,
    pub candidate: Node,
    /// history[0] is the current active config + its commit metadata.
    pub history: Vec<HistoryEntry>,
    pub pending_confirm: Option<PendingConfirm>,
    /// Usernames with a live SSH session (for `show system users`).
    pub sessions: Vec<String>,
    /// Router-core engine (dataplane/BGP/EVPN), when running as a
    /// lab node with ports. `None` in pure-CLI/test use: shows then
    /// render config-derived state only, honestly labelled.
    pub engine: Option<std::sync::Arc<crate::core::CoreEngine>>,
}

impl JunState {
    pub fn new(data_dir: PathBuf) -> Self {
        let tree = seeded_tree();
        JunState {
            boot_time: SystemTime::now(),
            data_dir,
            active: tree.clone(),
            candidate: tree.clone(),
            history: vec![HistoryEntry {
                tree,
                time: now_secs(),
                user: "system".to_string(),
                comment: "initial configuration".to_string(),
            }],
            pending_confirm: None,
            sessions: Vec::new(),
            engine: None,
        }
    }

    /// Push the ACTIVE tree into the core engine (commit / rollback
    /// expiry). No-op without an engine.
    pub fn apply_engine(&self) {
        if let Some(engine) = &self.engine {
            engine.apply(&self.active);
        }
    }

    pub fn hostname(&self) -> String {
        self.active
            .leaf_value(&["system", "host-name"])
            .unwrap_or_else(|| DEFAULT_HOSTNAME.to_string())
    }

    pub fn candidate_hostname(&self) -> String {
        self.candidate
            .leaf_value(&["system", "host-name"])
            .unwrap_or_else(|| DEFAULT_HOSTNAME.to_string())
    }

    pub fn dirty(&self) -> bool {
        display_set_lines(&self.candidate) != display_set_lines(&self.active)
    }

    pub fn uptime_secs(&self) -> u64 {
        self.boot_time.elapsed().map(|d| d.as_secs()).unwrap_or(0)
    }

    /// Lazy commit-confirmed expiry. Returns a note if it reverted.
    pub fn check_confirm_expiry(&mut self, now: u64) -> Option<String> {
        let expired = matches!(&self.pending_confirm, Some(p) if now >= p.deadline);
        if !expired {
            return None;
        }
        let pending = self.pending_confirm.take().unwrap();
        self.active = pending.revert_tree.clone();
        self.candidate = pending.revert_tree.clone();
        self.history.insert(
            0,
            HistoryEntry {
                tree: pending.revert_tree,
                time: now,
                user: "system".to_string(),
                comment: "commit confirmed rollback".to_string(),
            },
        );
        self.history.truncate(MAX_ROLLBACKS);
        self.apply_engine();
        Some("commit confirmed timeout expired; configuration rolled back".to_string())
    }

    /// Validate candidate without committing. Confirms a pending
    /// commit-confirmed on success (vendor semantics).
    pub fn commit_check(&mut self) -> Result<String, String> {
        let errors = validate_commit(&self.candidate);
        if errors.is_empty() {
            self.pending_confirm = None;
            Ok("configuration check succeeds".to_string())
        } else {
            Err(errors.join("\n"))
        }
    }

    /// Commit candidate -> active. `confirmed_minutes` arms auto-rollback.
    pub fn commit(
        &mut self,
        user: &str,
        comment: &str,
        confirmed_minutes: Option<u64>,
        now: u64,
    ) -> Result<String, String> {
        let errors = validate_commit(&self.candidate);
        if !errors.is_empty() {
            return Err(errors.join("\n"));
        }
        let previous = self.active.clone();
        self.active = self.candidate.clone();
        self.history.insert(
            0,
            HistoryEntry {
                tree: self.active.clone(),
                time: now,
                user: user.to_string(),
                comment: comment.to_string(),
            },
        );
        self.history.truncate(MAX_ROLLBACKS);
        self.apply_engine();
        match confirmed_minutes {
            Some(minutes) => {
                self.pending_confirm = Some(PendingConfirm {
                    deadline: now + minutes * 60,
                    revert_tree: previous,
                });
                Ok(format!(
                    "commit confirmed will be automatically rolled back in {} minutes unless confirmed\ncommit complete",
                    minutes
                ))
            }
            None => {
                self.pending_confirm = None;
                Ok("commit complete".to_string())
            }
        }
    }

    /// Load history[n] into candidate (0 = discard uncommitted changes).
    pub fn rollback(&mut self, n: usize) -> Result<String, String> {
        match self.history.get(n) {
            Some(entry) => {
                self.candidate = entry.tree.clone();
                Ok("load complete".to_string())
            }
            None => Err(format!(
                "error: rollback {} not available ({} saved configurations)",
                n,
                self.history.len()
            )),
        }
    }

    /// Authenticate against ACTIVE config users (+ root-authentication).
    pub fn authenticate(&self, user: &str, password: &str) -> bool {
        if user == "root" {
            if let Some(hash) =
                self.active
                    .leaf_value(&["system", "root-authentication", "encrypted-password"])
            {
                return drones_core::model::verify_secret(&hash, password);
            }
            return false;
        }
        users(&self.active)
            .iter()
            .find(|u| u.name == user)
            .and_then(|u| u.password_hash.as_ref())
            .map(|hash| drones_core::model::verify_secret(hash, password))
            .unwrap_or(false)
    }
}

/// Seeded first-boot tree: hostname, ssh service, admin user (password
/// from DRONES_ADMIN_PASSWORD if set, else the lab default — seeded
/// only because no users exist yet), physical interfaces, lo0.
pub fn seeded_tree() -> Node {
    let password = std::env::var("DRONES_ADMIN_PASSWORD")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| DEFAULT_PASSWORD.to_string());
    let lines = format!(
        "set system host-name {}\n\
         set system services ssh\n\
         set system login user {} class super-user\n\
         set system login user {} authentication encrypted-password {}\n\
         set interfaces ge-0/0/0\n\
         set interfaces ge-0/0/1\n\
         set interfaces ge-0/0/2\n\
         set interfaces ge-0/0/3\n\
         set interfaces lo0 unit 0 family inet address 127.0.0.1/32\n",
        DEFAULT_HOSTNAME,
        DEFAULT_ADMIN,
        DEFAULT_ADMIN,
        drones_core::model::hash_secret("drones", &password)
    );
    let mut tree = Node::default();
    let (_, errors) = parse_set_lines(&mut tree, &lines);
    debug_assert!(errors.is_empty(), "seed config must parse: {:?}", errors);
    tree
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree_from(lines: &str) -> Node {
        let mut tree = Node::default();
        let (_, errors) = parse_set_lines(&mut tree, lines);
        assert!(errors.is_empty(), "parse errors: {:?}", errors);
        tree
    }

    #[test]
    fn set_delete_deactivate_round_trip() {
        let tree = tree_from(
            "set system host-name r1\n\
             set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/31\n\
             set interfaces ge-0/0/0 unit 0 description \"uplink to core\"\n\
             set protocols bgp group ebgp neighbor 10.0.0.0\n\
             deactivate interfaces ge-0/0/0 unit 0 description\n",
        );
        let lines = display_set_lines(&tree);
        assert!(lines.contains(&"set system host-name r1".to_string()));
        assert!(lines.contains(
            &"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/31".to_string()
        ));
        assert!(lines.contains(&"set protocols bgp group ebgp neighbor 10.0.0.0".to_string()));
        assert!(lines
            .iter()
            .any(|l| l.starts_with("deactivate interfaces ge-0/0/0 unit 0 description")));
        // Round-trip: re-parsing display-set reproduces identical lines.
        let tree2 = tree_from(&lines.join("\n"));
        assert_eq!(display_set_lines(&tree2), lines);
    }

    #[test]
    fn delete_prunes_empty_ancestors() {
        let mut tree =
            tree_from("set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/31\n");
        let path: Vec<String> = [
            "interfaces",
            "ge-0/0/0",
            "unit",
            "0",
            "family",
            "inet",
            "address",
            "10.0.0.1/31",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert!(tree.delete_path(&path));
        assert!(display_set_lines(&tree).is_empty());
    }

    #[test]
    fn hierarchical_render() {
        let tree = tree_from(
            "set system host-name r1\n\
             set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/31\n\
             set interfaces ge-0/0/1 disable\n",
        );
        let out = render_hierarchical(&tree, &[], 0);
        assert!(out.contains("host-name r1;"), "{}", out);
        assert!(out.contains("ge-0/0/0 {"), "{}", out);
        assert!(out.contains("unit 0 {"), "{}", out);
        assert!(out.contains("family inet {"), "{}", out);
        assert!(out.contains("address 10.0.0.1/31;"), "{}", out);
        assert!(out.contains("disable;"), "{}", out);
    }

    #[test]
    fn compare_diff() {
        let a = tree_from("set system host-name r1\n");
        let b = tree_from("set system host-name r2\nset system domain-name lab\n");
        let diff = compare_lines(&a, &b);
        assert!(diff.contains(&"- set system host-name r1".to_string()));
        assert!(diff.contains(&"+ set system host-name r2".to_string()));
        assert!(diff.contains(&"+ set system domain-name lab".to_string()));
    }

    #[test]
    fn schema_rejects_bad_values() {
        for bad in [
            "set vlans v10 vlan-id 5000",
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/33",
            "set interfaces ge-0/0/0 unit 0 family inet6 address 10.0.0.1/31",
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching address 10.0.0.1/31",
            "set routing-options autonomous-system 0",
            "set system login user bob class wizard",
            "set frobnicate enable",
            "set interfaces ge-0/0/0 unit 99999 family inet address 10.0.0.1/31",
        ] {
            let mut tree = Node::default();
            let (_, errors) = parse_set_lines(&mut tree, bad);
            assert!(!errors.is_empty(), "should reject: {}", bad);
        }
        // inet6 with a real v6 prefix is accepted.
        let mut tree = Node::default();
        let (_, errors) = parse_set_lines(
            &mut tree,
            "set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
        );
        assert!(errors.is_empty(), "{:?}", errors);
    }

    #[test]
    fn secrets_are_hashed_never_plaintext() {
        let tree =
            tree_from("set system login user admin authentication encrypted-password hunter2\n");
        let lines = display_set_lines(&tree).join("\n");
        assert!(!lines.contains("hunter2"), "{}", lines);
        assert!(lines.contains("sha256$"), "{}", lines);
    }

    #[test]
    fn commit_validation_and_atomicity() {
        let mut state = JunState::new(PathBuf::from("/nonexistent-test-dir"));
        let before = display_set_lines(&state.active);
        // BGP neighbor without any peer-as must fail commit.
        let (_, errors) = parse_set_lines(
            &mut state.candidate,
            "set protocols bgp group ebgp neighbor 10.0.0.0\n",
        );
        assert!(errors.is_empty());
        let result = state.commit("admin", "", None, 1000);
        assert!(result.is_err());
        assert!(!result.unwrap_err().contains("commit complete"));
        assert_eq!(display_set_lines(&state.active), before);
        // Fix it and commit succeeds.
        let (_, _) = parse_set_lines(
            &mut state.candidate,
            "set protocols bgp group ebgp peer-as 65002\n",
        );
        assert_eq!(
            state.commit("admin", "", None, 1001).unwrap(),
            "commit complete"
        );
    }

    #[test]
    fn commit_validation_external_peer_as_and_vlan_member() {
        let mut state = JunState::new(PathBuf::from("/nonexistent-test-dir"));
        let (_, _) = parse_set_lines(
            &mut state.candidate,
            "set routing-options autonomous-system 65001\n\
             set protocols bgp group ebgp type external\n\
             set protocols bgp group ebgp peer-as 65001\n\
             set protocols bgp group ebgp neighbor 10.0.0.0\n",
        );
        assert!(state.commit("admin", "", None, 1000).is_err());

        let mut state = JunState::new(PathBuf::from("/nonexistent-test-dir"));
        let (_, _) = parse_set_lines(
            &mut state.candidate,
            "set interfaces ge-0/0/0 unit 0 family ethernet-switching vlan members nosuch\n",
        );
        assert!(state.commit("admin", "", None, 1000).is_err());
    }

    #[test]
    fn rollback_and_commit_confirmed_expiry() {
        let mut state = JunState::new(PathBuf::from("/nonexistent-test-dir"));
        let (_, _) = parse_set_lines(&mut state.candidate, "set system host-name r2\n");
        state.commit("admin", "", None, 1000).unwrap();
        assert_eq!(state.hostname(), "r2");
        // rollback 1 loads previous into candidate; commit restores it.
        state.rollback(1).unwrap();
        state.commit("admin", "", None, 1001).unwrap();
        assert_eq!(state.hostname(), DEFAULT_HOSTNAME);
        // rollback 0 discards uncommitted changes.
        let (_, _) = parse_set_lines(&mut state.candidate, "set system host-name r3\n");
        assert!(state.dirty());
        state.rollback(0).unwrap();
        assert!(!state.dirty());
        // commit confirmed expires lazily at deadline.
        let (_, _) = parse_set_lines(&mut state.candidate, "set system host-name r4\n");
        let msg = state.commit("admin", "", Some(1), 2000).unwrap();
        assert!(msg.contains("commit confirmed will be automatically rolled back in 1 minutes"));
        assert_eq!(state.hostname(), "r4");
        assert!(state.check_confirm_expiry(2059).is_none());
        assert!(state.check_confirm_expiry(2060).is_some());
        assert_eq!(state.hostname(), DEFAULT_HOSTNAME);
        // A following plain commit confirms instead of expiring.
        let (_, _) = parse_set_lines(&mut state.candidate, "set system host-name r5\n");
        state.commit("admin", "", Some(1), 3000).unwrap();
        state.commit("admin", "", None, 3010).unwrap();
        assert!(state.check_confirm_expiry(4000).is_none());
        assert_eq!(state.hostname(), "r5");
    }

    #[test]
    fn authenticate_seeded_admin() {
        let state = JunState::new(PathBuf::from("/nonexistent-test-dir"));
        assert!(state.authenticate(DEFAULT_ADMIN, DEFAULT_PASSWORD));
        assert!(!state.authenticate(DEFAULT_ADMIN, "wrong"));
        assert!(!state.authenticate("nosuch", DEFAULT_PASSWORD));
        assert!(!state.authenticate("root", DEFAULT_PASSWORD));
    }

    #[test]
    fn routes_connected_and_static() {
        let tree = tree_from(
            "set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/31\n\
             set routing-options static route 0.0.0.0/0 next-hop 10.0.0.0\n\
             set routing-options static route 192.168.0.0/16 discard\n",
        );
        let routes = routes(&tree);
        assert!(routes
            .iter()
            .any(|r| r.prefix == "10.0.0.0/31" && r.protocol == "Direct"));
        assert!(routes
            .iter()
            .any(|r| r.prefix == "10.0.0.1/32" && r.protocol == "Local"));
        let default = routes.iter().find(|r| r.prefix == "0.0.0.0/0").unwrap();
        assert_eq!(default.protocol, "Static");
        assert_eq!(default.preference, 5);
        assert_eq!(default.interface.as_deref(), Some("ge-0/0/0.0"));
        let discard = routes
            .iter()
            .find(|r| r.prefix == "192.168.0.0/16")
            .unwrap();
        assert_eq!(discard.next_hop.as_deref(), Some("discard"));
    }
}
