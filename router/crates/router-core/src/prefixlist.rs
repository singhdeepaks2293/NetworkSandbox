//! Prefix lists, AS-path access lists and community lists.
//!
//! References:
//! - Cisco IOS XE: `ip prefix-list <name> [seq <n>] {permit|deny}
//!   <prefix>/<len> [ge <n>] [le <n>]` (`show ip prefix-list`),
//!   `ip as-path access-list <n> {permit|deny} <regex>`
//!   (`show ip as-path-access-list`), `ip community-list <n|name>
//!   {permit|deny} <community>` — standard — and `ip community-list
//!   expanded <name> {permit|deny} <regex>` (`show ip community-list`).
//!   IPv6: `ipv6 prefix-list <name> [seq <n>] {permit|deny}
//!   <prefix>/<len> [ge <n>] [le <n>]`.
//! - Arista EOS: `ip prefix-list <NAME>`, `[seq] {permit|deny}
//!   <prefix>/<len> [ge <n>] [le <n>] [eq <n>]`; `ipv6 prefix-list`;
//!   `ip as-path access-list <NAME> {permit|deny} <regex>`;
//!   `ip community-list <NAME> {permit|deny} <community|regex>`
//!   (`standard` vs `expanded` form). EOS `eq <n>` is sugar for
//!   `ge <n> le <n>` and is normalised to that on input.
//!
//! Semantics (both vendors, identical here):
//! - Lists are evaluated top-down in ascending `seq` order, first
//!   match wins; no match means the implicit deny.
//! - Prefix-list entry: the route prefix must lie inside the entry
//!   prefix (the route is equal or more specific) AND the route's
//!   length must fall in `[ge, le]`, where an absent `ge`/`le`
//!   defaults to the entry length. `ge` must be `>=` the entry
//!   length and `le >= ge`; both are validated on construction
//!   (an invalid entry is rejected, never stored).
//! - AS-path / expanded-community regex is a deliberately small
//!   subset of the Cisco regular-expression language: `^` (start),
//!   `$` (end), `_` (AS boundary: start/end of string, space or
//!   comma), `.` (any one character), `.*` (any run), and literal
//!   characters (digits, `:`, `-`, letters). No character classes,
//!   alternation or `+`/`?` — a pattern using them is rejected at
//!   construction time, so a list can never silently match something
//!   its pattern did not mean.
//!
//! REAL only: every evaluation is computed from the configured
//! entries; there is no canned result and no default-accept.

use std::collections::HashMap;

use crate::features::BOTH;
use crate::flavour::Flavour;
use crate::packet::{format_ip6, parse_ip6};
use crate::{format_ip, parse_ip};

/// Flavours this module serves: both (route policy is flavour-neutral;
/// only the CLI spelling differs).
pub fn flavours() -> &'static [Flavour] {
    BOTH
}

/// Permit or deny (shared by all list kinds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlAction {
    /// Matching routes/packets are permitted.
    Permit,
    /// Matching routes/packets are denied.
    Deny,
}

impl PlAction {
    /// True for `permit`.
    pub fn allows(self) -> bool {
        self == PlAction::Permit
    }

    /// CLI keyword.
    pub fn keyword(self) -> &'static str {
        match self {
            PlAction::Permit => "permit",
            PlAction::Deny => "deny",
        }
    }
}

/// A BGP community: `ASN:value` (`65001:100`) or one of the
/// well-known communities (RFC 1997 / RFC 3765).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Community {
    /// `ASN:value`, stored as the two 16-bit halves.
    Std(u16, u16),
    /// `internet` — every route belongs to it (RFC 1997).
    Internet,
    /// `local-AS` — do not advertise outside the local AS.
    LocalAs,
    /// `no-advertise` — do not advertise to any peer.
    NoAdvertise,
    /// `no-export` — do not advertise outside the confederation/AS.
    NoExport,
}

impl Community {
    /// Parse `ASN:value`, `internet`, `local-AS`, `no-advertise` or
    /// `no-export`. Returns `None` on malformed input.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "internet" => return Some(Community::Internet),
            "local-AS" => return Some(Community::LocalAs),
            "no-advertise" => return Some(Community::NoAdvertise),
            "no-export" => return Some(Community::NoExport),
            _ => {}
        }
        let (a, b) = s.split_once(':')?;
        let asn: u32 = a.parse().ok()?;
        let val: u32 = b.parse().ok()?;
        if asn > 0xffff || val > 0xffff {
            return None;
        }
        Some(Community::Std(asn as u16, val as u16))
    }
}

impl std::fmt::Display for Community {
    /// Render as the CLI spells it (`65001:100`, `no-export`, …).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Community::Std(a, v) => write!(f, "{a}:{v}"),
            Community::Internet => write!(f, "internet"),
            Community::LocalAs => write!(f, "local-AS"),
            Community::NoAdvertise => write!(f, "no-advertise"),
            Community::NoExport => write!(f, "no-export"),
        }
    }
}

/// One IPv4 prefix-list entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixEntry {
    /// Sequence number; evaluation order is ascending `seq`.
    pub seq: u32,
    /// Permit or deny.
    pub action: PlAction,
    /// Entry prefix (host-order `u32`).
    pub prefix: u32,
    /// Entry prefix length.
    pub len: u8,
    /// `ge <n>`: minimum route length (defaults to `len`).
    pub ge: Option<u8>,
    /// `le <n>`: maximum route length (defaults to `len`).
    pub le: Option<u8>,
}

impl PrefixEntry {
    /// Build an entry, validating `ge`/`le`: `ge` must be `>= len`,
    /// `le` must be `>= ge`, both must be `<= 32`. The prefix is
    /// masked to `len` bits. Returns an error string on bad input
    /// instead of storing an entry that could never match (or that
    /// would match more than the operator wrote).
    pub fn new(
        seq: u32,
        action: PlAction,
        prefix: u32,
        len: u8,
        ge: Option<u8>,
        le: Option<u8>,
    ) -> Result<Self, String> {
        if len > 32 {
            return Err(format!("prefix length {len} exceeds 32"));
        }
        if let Some(g) = ge {
            if g < len {
                return Err(format!("ge {g} is less than prefix length {len}"));
            }
            if g > 32 {
                return Err(format!("ge {g} exceeds 32"));
            }
        }
        if let Some(l) = le {
            if l > 32 {
                return Err(format!("le {l} exceeds 32"));
            }
            if let Some(g) = ge {
                if l < g {
                    return Err(format!("le {l} is less than ge {g}"));
                }
            } else if l < len {
                return Err(format!("le {l} is less than prefix length {len}"));
            }
        }
        let mask: u32 = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        Ok(PrefixEntry {
            seq,
            action,
            prefix: prefix & mask,
            len,
            ge,
            le,
        })
    }

    /// True when the route `(prefix, len)` lies inside this entry's
    /// prefix and its length is within `[ge, le]`.
    pub fn matches(&self, prefix: u32, len: u8) -> bool {
        if len < self.len {
            return false; // route is less specific than the entry
        }
        let mask: u32 = if self.len == 0 {
            0
        } else {
            u32::MAX << (32 - self.len)
        };
        if prefix & mask != self.prefix {
            return false;
        }
        let lo = self.ge.unwrap_or(self.len);
        let hi = self.le.unwrap_or(self.len);
        len >= lo && len <= hi
    }
}

/// One IPv4 prefix list.
#[derive(Clone, Debug)]
pub struct PrefixList {
    /// List name.
    pub name: String,
    /// Entries in ascending `seq` order.
    pub entries: Vec<PrefixEntry>,
}

impl PrefixList {
    /// Create an empty list.
    pub fn new(name: &str) -> Self {
        PrefixList {
            name: name.to_string(),
            entries: Vec::new(),
        }
    }

    /// Insert an entry, keeping ascending `seq` order; an entry with
    /// an existing `seq` replaces it.
    pub fn add_entry(&mut self, entry: PrefixEntry) {
        if let Some(pos) = self.entries.iter().position(|e| e.seq == entry.seq) {
            self.entries[pos] = entry;
        } else {
            self.entries.push(entry);
            self.entries.sort_by_key(|e| e.seq);
        }
    }

    /// Remove the entry with sequence `seq`. Returns true if removed.
    pub fn remove_entry(&mut self, seq: u32) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.seq != seq);
        before != self.entries.len()
    }

    /// First match wins; no match is the implicit deny (`false`).
    pub fn evaluate(&self, prefix: u32, len: u8) -> bool {
        for e in &self.entries {
            if e.matches(prefix, len) {
                return e.action.allows();
            }
        }
        false
    }
}

/// One IPv6 prefix-list entry (same semantics as [`PrefixEntry`],
/// over 128-bit prefixes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prefix6Entry {
    /// Sequence number; evaluation order is ascending `seq`.
    pub seq: u32,
    /// Permit or deny.
    pub action: PlAction,
    /// Entry prefix (host-order `u128`).
    pub prefix: u128,
    /// Entry prefix length.
    pub len: u8,
    /// `ge <n>` (defaults to `len`).
    pub ge: Option<u8>,
    /// `le <n>` (defaults to `len`).
    pub le: Option<u8>,
}

impl Prefix6Entry {
    /// Build an entry, validating `ge`/`le` exactly as
    /// [`PrefixEntry::new`] does (bounds are 128 for IPv6).
    pub fn new(
        seq: u32,
        action: PlAction,
        prefix: u128,
        len: u8,
        ge: Option<u8>,
        le: Option<u8>,
    ) -> Result<Self, String> {
        if len > 128 {
            return Err(format!("prefix length {len} exceeds 128"));
        }
        if let Some(g) = ge {
            if g < len {
                return Err(format!("ge {g} is less than prefix length {len}"));
            }
            if g > 128 {
                return Err(format!("ge {g} exceeds 128"));
            }
        }
        if let Some(l) = le {
            if l > 128 {
                return Err(format!("le {l} exceeds 128"));
            }
            if let Some(g) = ge {
                if l < g {
                    return Err(format!("le {l} is less than ge {g}"));
                }
            } else if l < len {
                return Err(format!("le {l} is less than prefix length {len}"));
            }
        }
        let mask: u128 = if len == 0 { 0 } else { u128::MAX << (128 - len) };
        Ok(Prefix6Entry {
            seq,
            action,
            prefix: prefix & mask,
            len,
            ge,
            le,
        })
    }

    /// True when the route `(prefix, len)` lies inside this entry's
    /// prefix and its length is within `[ge, le]`.
    pub fn matches(&self, prefix: u128, len: u8) -> bool {
        if len < self.len {
            return false;
        }
        let mask: u128 = if self.len == 0 {
            0
        } else {
            u128::MAX << (128 - self.len)
        };
        if prefix & mask != self.prefix {
            return false;
        }
        let lo = self.ge.unwrap_or(self.len);
        let hi = self.le.unwrap_or(self.len);
        len >= lo && len <= hi
    }
}

/// One IPv6 prefix list.
#[derive(Clone, Debug)]
pub struct Prefix6List {
    /// List name.
    pub name: String,
    /// Entries in ascending `seq` order.
    pub entries: Vec<Prefix6Entry>,
}

impl Prefix6List {
    /// Create an empty list.
    pub fn new(name: &str) -> Self {
        Prefix6List {
            name: name.to_string(),
            entries: Vec::new(),
        }
    }

    /// Insert an entry, keeping ascending `seq` order; an entry with
    /// an existing `seq` replaces it.
    pub fn add_entry(&mut self, entry: Prefix6Entry) {
        if let Some(pos) = self.entries.iter().position(|e| e.seq == entry.seq) {
            self.entries[pos] = entry;
        } else {
            self.entries.push(entry);
            self.entries.sort_by_key(|e| e.seq);
        }
    }

    /// Remove the entry with sequence `seq`. Returns true if removed.
    pub fn remove_entry(&mut self, seq: u32) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.seq != seq);
        before != self.entries.len()
    }

    /// First match wins; no match is the implicit deny (`false`).
    pub fn evaluate(&self, prefix: u128, len: u8) -> bool {
        for e in &self.entries {
            if e.matches(prefix, len) {
                return e.action.allows();
            }
        }
        false
    }
}

/// One token of the AS-path / expanded-community regex subset.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ReTok {
    /// A literal character.
    Lit(char),
    /// `.`: any single character.
    Any,
    /// `.*`: any run of characters (including empty).
    AnyStar,
    /// `^`: start of the string.
    Start,
    /// `$`: end of the string.
    End,
    /// `_`: AS boundary — start/end of string, space or comma.
    Boundary,
}

/// Tokenise a regex-subset pattern. Rejects anything outside the
/// supported subset (`+`, `?`, `[`, `]`, `(`, `)`, `|`, `\`, `{`, `}`)
/// so an unsupported pattern is a configuration error, never a
/// silently different match.
fn tokenise(pattern: &str) -> Result<Vec<ReTok>, String> {
    let mut toks = Vec::new();
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '^' => toks.push(ReTok::Start),
            '$' => toks.push(ReTok::End),
            '_' => toks.push(ReTok::Boundary),
            '.' => {
                if chars.peek() == Some(&'*') {
                    chars.next();
                    toks.push(ReTok::AnyStar);
                } else {
                    toks.push(ReTok::Any);
                }
            }
            '+' | '?' | '[' | ']' | '(' | ')' | '|' | '\\' | '{' | '}' => {
                return Err(format!(
                    "regex operator '{c}' is not supported (subset: ^ $ _ . .* and literals)"
                ));
            }
            '*' => {
                return Err(
                    "'*' without a preceding '.' is not supported (use '.*')".to_string(),
                );
            }
            other => toks.push(ReTok::Lit(other)),
        }
    }
    Ok(toks)
}

/// True when position `pos` in `s` is an AS boundary: the start or
/// the end of the string, or adjacent to a space or comma (the Cisco
/// `_` definition).
fn is_boundary(s: &[char], pos: usize) -> bool {
    if pos == 0 || pos == s.len() {
        return true;
    }
    let cur = s[pos];
    let prev = s[pos - 1];
    cur == ' ' || cur == ',' || prev == ' ' || prev == ','
}

/// Recursive backtracking match of `toks[ti..]` against `s[pos..]`.
/// `anchored` is only used to keep the recursion honest about `$`:
/// the end anchor must see the real end of the string.
fn re_match_from(toks: &[ReTok], ti: usize, s: &[char], pos: usize) -> bool {
    if ti == toks.len() {
        return true; // pattern exhausted: unanchored match succeeds here
    }
    match &toks[ti] {
        ReTok::Start => pos == 0 && re_match_from(toks, ti + 1, s, pos),
        ReTok::End => pos == s.len() && re_match_from(toks, ti + 1, s, pos),
        ReTok::Boundary => is_boundary(s, pos) && re_match_from(toks, ti + 1, s, pos),
        ReTok::Lit(c) => {
            pos < s.len() && s[pos] == *c && re_match_from(toks, ti + 1, s, pos + 1)
        }
        ReTok::Any => pos < s.len() && re_match_from(toks, ti + 1, s, pos + 1),
        ReTok::AnyStar => {
            // Greedy-or-not does not matter for a boolean match: try
            // every split, longest first.
            for next in (pos..=s.len()).rev() {
                if re_match_from(toks, ti + 1, s, next) {
                    return true;
                }
            }
            false
        }
    }
}

/// Evaluate a regex-subset `pattern` against `text` (unanchored,
/// as Cisco AS-path matching is: the pattern may match anywhere in
/// the string unless it starts with `^`). Returns `false` on a
/// pattern outside the supported subset.
pub fn regex_match(pattern: &str, text: &str) -> bool {
    let toks = match tokenise(pattern) {
        Ok(t) => t,
        Err(_) => return false,
    };
    let s: Vec<char> = text.chars().collect();
    if matches!(toks.first(), Some(ReTok::Start)) {
        return re_match_from(&toks, 0, &s, 0);
    }
    // Unanchored: try every start position.
    for start in 0..=s.len() {
        if re_match_from(&toks, 0, &s, start) {
            return true;
        }
    }
    false
}

/// Validate a regex-subset pattern. `Ok(())` when the pattern is in
/// the supported subset, `Err(reason)` otherwise.
pub fn validate_regex(pattern: &str) -> Result<(), String> {
    tokenise(pattern).map(|_| ())
}

/// One AS-path access-list entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsPathEntry {
    /// Sequence number; evaluation order is ascending `seq`.
    pub seq: u32,
    /// Permit or deny.
    pub action: PlAction,
    /// Regex-subset pattern (validated on construction).
    pub pattern: String,
}

impl AsPathEntry {
    /// Build an entry, rejecting patterns outside the supported
    /// regex subset.
    pub fn new(seq: u32, action: PlAction, pattern: &str) -> Result<Self, String> {
        validate_regex(pattern)?;
        Ok(AsPathEntry {
            seq,
            action,
            pattern: pattern.to_string(),
        })
    }
}

/// One AS-path access list (Cisco numbered, EOS named — the engine
/// is the same; the name is whatever the CLI stored).
#[derive(Clone, Debug)]
pub struct AsPathList {
    /// List name (or number rendered as a string).
    pub name: String,
    /// Entries in ascending `seq` order.
    pub entries: Vec<AsPathEntry>,
}

impl AsPathList {
    /// Create an empty list.
    pub fn new(name: &str) -> Self {
        AsPathList {
            name: name.to_string(),
            entries: Vec::new(),
        }
    }

    /// Insert an entry, keeping ascending `seq` order; an entry with
    /// an existing `seq` replaces it.
    pub fn add_entry(&mut self, entry: AsPathEntry) {
        if let Some(pos) = self.entries.iter().position(|e| e.seq == entry.seq) {
            self.entries[pos] = entry;
        } else {
            self.entries.push(entry);
            self.entries.sort_by_key(|e| e.seq);
        }
    }

    /// Remove the entry with sequence `seq`. Returns true if removed.
    pub fn remove_entry(&mut self, seq: u32) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.seq != seq);
        before != self.entries.len()
    }

    /// First match wins against the space-joined AS path
    /// (`"65001 65002 65003"`); no match is the implicit deny.
    pub fn evaluate(&self, as_path: &[u32]) -> bool {
        let text = as_path
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        for e in &self.entries {
            if regex_match(&e.pattern, &text) {
                return e.action.allows();
            }
        }
        false
    }
}

/// What a community-list entry matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommunityMatch {
    /// A standard entry: one exact community value.
    Exact(Community),
    /// An expanded entry: a regex-subset pattern over the
    /// space-joined community string.
    Regex(String),
}

/// One community-list entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunityEntry {
    /// Sequence number; evaluation order is ascending `seq`.
    pub seq: u32,
    /// Permit or deny.
    pub action: PlAction,
    /// What this entry matches.
    pub value: CommunityMatch,
}

impl CommunityEntry {
    /// Build a standard entry for one exact community value.
    pub fn standard(seq: u32, action: PlAction, community: Community) -> Self {
        CommunityEntry {
            seq,
            action,
            value: CommunityMatch::Exact(community),
        }
    }

    /// Build an expanded entry, rejecting patterns outside the
    /// supported regex subset.
    pub fn expanded(seq: u32, action: PlAction, pattern: &str) -> Result<Self, String> {
        validate_regex(pattern)?;
        Ok(CommunityEntry {
            seq,
            action,
            value: CommunityMatch::Regex(pattern.to_string()),
        })
    }
}

/// One community list: standard (exact values) or expanded (regex).
#[derive(Clone, Debug)]
pub struct CommunityList {
    /// List name (or number rendered as a string).
    pub name: String,
    /// True for expanded (regex) lists.
    pub expanded: bool,
    /// Entries in ascending `seq` order.
    pub entries: Vec<CommunityEntry>,
}

impl CommunityList {
    /// Create an empty list (`expanded` selects the regex form).
    pub fn new(name: &str, expanded: bool) -> Self {
        CommunityList {
            name: name.to_string(),
            expanded,
            entries: Vec::new(),
        }
    }

    /// Insert an entry, keeping ascending `seq` order; an entry with
    /// an existing `seq` replaces it. A standard list rejects regex
    /// entries and an expanded list rejects exact entries.
    pub fn add_entry(&mut self, entry: CommunityEntry) -> Result<(), String> {
        let is_regex = matches!(entry.value, CommunityMatch::Regex(_));
        if self.expanded != is_regex {
            return Err(if self.expanded {
                "expanded community list takes regex entries, not exact communities"
                    .to_string()
            } else {
                "standard community list takes exact communities, not regex".to_string()
            });
        }
        if let Some(pos) = self.entries.iter().position(|e| e.seq == entry.seq) {
            self.entries[pos] = entry;
        } else {
            self.entries.push(entry);
            self.entries.sort_by_key(|e| e.seq);
        }
        Ok(())
    }

    /// Remove the entry with sequence `seq`. Returns true if removed.
    pub fn remove_entry(&mut self, seq: u32) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.seq != seq);
        before != self.entries.len()
    }

    /// First match wins; no match is the implicit deny.
    ///
    /// A standard entry matches when any of the route's communities
    /// equals it — except `internet`, which matches every route
    /// (RFC 1997: all routes belong to the Internet community).
    /// An expanded entry matches the space-joined community string
    /// against its regex.
    pub fn evaluate(&self, communities: &[Community]) -> bool {
        let joined = communities
            .iter()
            .map(Community::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        for e in &self.entries {
            let hit = match &e.value {
                CommunityMatch::Exact(c) => {
                    if *c == Community::Internet {
                        true
                    } else {
                        communities.contains(c)
                    }
                }
                CommunityMatch::Regex(p) => regex_match(p, &joined),
            };
            if hit {
                return e.action.allows();
            }
        }
        false
    }
}

/// All prefix / AS-path / community lists on the router.
#[derive(Debug, Default)]
pub struct PrefixListState {
    /// IPv4 prefix lists, keyed by name.
    pub prefix_lists: HashMap<String, PrefixList>,
    /// IPv6 prefix lists, keyed by name.
    pub prefix6_lists: HashMap<String, Prefix6List>,
    /// AS-path access lists, keyed by name/number.
    pub as_path_lists: HashMap<String, AsPathList>,
    /// Community lists, keyed by name/number.
    pub community_lists: HashMap<String, CommunityList>,
}

impl PrefixListState {
    /// Create empty list state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add (or replace) an IPv4 prefix list.
    pub fn add_prefix_list(&mut self, list: PrefixList) {
        self.prefix_lists.insert(list.name.clone(), list);
    }

    /// Add (or replace) an IPv6 prefix list.
    pub fn add_prefix6_list(&mut self, list: Prefix6List) {
        self.prefix6_lists.insert(list.name.clone(), list);
    }

    /// Add (or replace) an AS-path access list.
    pub fn add_as_path_list(&mut self, list: AsPathList) {
        self.as_path_lists.insert(list.name.clone(), list);
    }

    /// Add (or replace) a community list.
    pub fn add_community_list(&mut self, list: CommunityList) {
        self.community_lists.insert(list.name.clone(), list);
    }

    /// Remove a list of any kind by name. Returns true if removed.
    pub fn remove_list(&mut self, name: &str) -> bool {
        self.prefix_lists.remove(name).is_some()
            || self.prefix6_lists.remove(name).is_some()
            || self.as_path_lists.remove(name).is_some()
            || self.community_lists.remove(name).is_some()
    }

    /// Evaluate an IPv4 prefix against list `name`. A missing list
    /// matches nothing (`false`) — a route map referencing a list
    /// that does not exist never matches.
    pub fn evaluate_prefix(&self, name: &str, prefix: u32, len: u8) -> bool {
        self.prefix_lists
            .get(name)
            .map(|l| l.evaluate(prefix, len))
            .unwrap_or(false)
    }

    /// Evaluate an IPv6 prefix against list `name` (missing list
    /// matches nothing).
    pub fn evaluate_prefix6(&self, name: &str, prefix: u128, len: u8) -> bool {
        self.prefix6_lists
            .get(name)
            .map(|l| l.evaluate(prefix, len))
            .unwrap_or(false)
    }

    /// Evaluate an AS path against AS-path list `name` (missing list
    /// matches nothing).
    pub fn evaluate_as_path(&self, name: &str, as_path: &[u32]) -> bool {
        self.as_path_lists
            .get(name)
            .map(|l| l.evaluate(as_path))
            .unwrap_or(false)
    }

    /// Evaluate a route's communities against community list `name`
    /// (missing list matches nothing).
    pub fn evaluate_community(&self, name: &str, communities: &[Community]) -> bool {
        self.community_lists
            .get(name)
            .map(|l| l.evaluate(communities))
            .unwrap_or(false)
    }

    /// `show ip prefix-list` / `show ipv6 prefix-list` /
    /// `show ip as-path-access-list` / `show ip community-list`
    /// lines, computed from the configured entries only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut names: Vec<&str> = self.prefix_lists.keys().map(String::as_str).collect();
        names.sort_unstable();
        for name in names {
            let list = &self.prefix_lists[name];
            lines.push(format!("ip prefix-list {}:", list.name));
            for e in &list.entries {
                lines.push(format!("   {} {}", e.seq, prefix_entry_text(e)));
            }
        }
        let mut names: Vec<&str> = self.prefix6_lists.keys().map(String::as_str).collect();
        names.sort_unstable();
        for name in names {
            let list = &self.prefix6_lists[name];
            lines.push(format!("ipv6 prefix-list {}:", list.name));
            for e in &list.entries {
                lines.push(format!("   {} {}", e.seq, prefix6_entry_text(e)));
            }
        }
        let mut names: Vec<&str> = self.as_path_lists.keys().map(String::as_str).collect();
        names.sort_unstable();
        for name in names {
            let list = &self.as_path_lists[name];
            lines.push(format!("AS path access list {}:", list.name));
            for e in &list.entries {
                lines.push(format!("    {} {} {}", e.seq, e.action.keyword(), e.pattern));
            }
        }
        let mut names: Vec<&str> = self.community_lists.keys().map(String::as_str).collect();
        names.sort_unstable();
        for name in names {
            let list = &self.community_lists[name];
            let kind = if list.expanded { "expanded" } else { "standard" };
            lines.push(format!("Community {kind} list {}:", list.name));
            for e in &list.entries {
                let value = match &e.value {
                    CommunityMatch::Exact(c) => c.to_string(),
                    CommunityMatch::Regex(p) => p.clone(),
                };
                lines.push(format!("    {} {} {}", e.seq, e.action.keyword(), value));
            }
        }
        lines
    }

    /// `save_lines` for `show running-config` (list section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut names: Vec<&str> = self.prefix_lists.keys().map(String::as_str).collect();
        names.sort_unstable();
        for name in names {
            let list = &self.prefix_lists[name];
            for e in &list.entries {
                lines.push(format!(
                    "ip prefix-list {} seq {} {}",
                    list.name,
                    e.seq,
                    prefix_entry_text(e)
                ));
            }
        }
        let mut names: Vec<&str> = self.prefix6_lists.keys().map(String::as_str).collect();
        names.sort_unstable();
        for name in names {
            let list = &self.prefix6_lists[name];
            for e in &list.entries {
                lines.push(format!(
                    "ipv6 prefix-list {} seq {} {}",
                    list.name,
                    e.seq,
                    prefix6_entry_text(e)
                ));
            }
        }
        let mut names: Vec<&str> = self.as_path_lists.keys().map(String::as_str).collect();
        names.sort_unstable();
        for name in names {
            let list = &self.as_path_lists[name];
            for e in &list.entries {
                lines.push(format!(
                    "ip as-path access-list {} {} {}",
                    list.name,
                    e.action.keyword(),
                    e.pattern
                ));
            }
        }
        let mut names: Vec<&str> = self.community_lists.keys().map(String::as_str).collect();
        names.sort_unstable();
        for name in names {
            let list = &self.community_lists[name];
            for e in &list.entries {
                let value = match &e.value {
                    CommunityMatch::Exact(c) => c.to_string(),
                    CommunityMatch::Regex(p) => p.clone(),
                };
                if list.expanded {
                    lines.push(format!(
                        "ip community-list expanded {} {} {}",
                        list.name,
                        e.action.keyword(),
                        value
                    ));
                } else {
                    lines.push(format!(
                        "ip community-list {} {} {}",
                        list.name,
                        e.action.keyword(),
                        value
                    ));
                }
            }
        }
        lines
    }
}

/// Render one IPv4 prefix-list entry as the CLI spells it.
fn prefix_entry_text(e: &PrefixEntry) -> String {
    let mut text = format!(
        "{} {}/{}",
        e.action.keyword(),
        format_ip(e.prefix),
        e.len
    );
    if let Some(g) = e.ge {
        text.push_str(&format!(" ge {g}"));
    }
    if let Some(l) = e.le {
        text.push_str(&format!(" le {l}"));
    }
    text
}

/// Render one IPv6 prefix-list entry as the CLI spells it.
fn prefix6_entry_text(e: &Prefix6Entry) -> String {
    let mut text = format!(
        "{} {}/{}",
        e.action.keyword(),
        format_ip6(e.prefix),
        e.len
    );
    if let Some(g) = e.ge {
        text.push_str(&format!(" ge {g}"));
    }
    if let Some(l) = e.le {
        text.push_str(&format!(" le {l}"));
    }
    text
}

/// Parse `A.B.C.D/len` into `(prefix, len)`. Returns `None` on
/// malformed input.
pub fn parse_prefix(s: &str) -> Option<(u32, u8)> {
    let (addr, len) = s.split_once('/')?;
    let ip = parse_ip(addr)?;
    let len: u8 = len.parse().ok()?;
    if len > 32 {
        return None;
    }
    Some((ip, len))
}

/// Parse an IPv6 `prefix/len` into `(prefix, len)`. Returns `None`
/// on malformed input.
pub fn parse_prefix6(s: &str) -> Option<(u128, u8)> {
    let (addr, len) = s.split_once('/')?;
    let ip = parse_ip6(addr)?;
    let len: u8 = len.parse().ok()?;
    if len > 128 {
        return None;
    }
    Some((ip, len))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn ip6(s: &str) -> u128 {
        parse_ip6(s).unwrap()
    }

    #[test]
    fn prefix_entry_exact_and_ge_le() {
        // 10.0.0.0/8 ge 16 le 24: matches /16–/24 inside 10/8 only.
        let e = PrefixEntry::new(10, PlAction::Permit, ip("10.0.0.0"), 8, Some(16), Some(24))
            .unwrap();
        assert!(e.matches(ip("10.1.0.0"), 16));
        assert!(e.matches(ip("10.1.2.0"), 24));
        assert!(e.matches(ip("10.1.2.3"), 20));
        assert!(!e.matches(ip("10.0.0.0"), 8), "shorter than ge");
        assert!(!e.matches(ip("10.0.0.0"), 15), "shorter than ge");
        assert!(!e.matches(ip("10.0.0.0"), 25), "longer than le");
        assert!(!e.matches(ip("11.0.0.0"), 16), "outside the prefix");
        // Exact-length entry: only that length matches.
        let exact = PrefixEntry::new(10, PlAction::Permit, ip("192.168.1.0"), 24, None, None)
            .unwrap();
        assert!(exact.matches(ip("192.168.1.0"), 24));
        assert!(!exact.matches(ip("192.168.1.0"), 25), "more specific does not match exact");
        assert!(!exact.matches(ip("192.168.0.0"), 23), "less specific does not match");
    }

    #[test]
    fn prefix_entry_ge_le_edge_cases() {
        // ge == len and le == 32: everything at least as specific.
        let e = PrefixEntry::new(10, PlAction::Permit, ip("0.0.0.0"), 0, Some(0), Some(32))
            .unwrap();
        assert!(e.matches(ip("203.0.113.0"), 24));
        assert!(e.matches(ip("0.0.0.0"), 0));
        assert!(e.matches(ip("10.0.0.1"), 32));
        // ge == le == 24: only /24s.
        let host = PrefixEntry::new(10, PlAction::Permit, ip("10.0.0.0"), 8, Some(24), Some(24))
            .unwrap();
        assert!(host.matches(ip("10.9.8.0"), 24));
        assert!(!host.matches(ip("10.9.8.0"), 23));
        assert!(!host.matches(ip("10.9.8.0"), 25));
        // Host route entry.
        let h = PrefixEntry::new(10, PlAction::Permit, ip("10.0.0.1"), 32, None, None).unwrap();
        assert!(h.matches(ip("10.0.0.1"), 32));
        assert!(!h.matches(ip("10.0.0.2"), 32));
        // Validation rejects bad ge/le.
        assert!(PrefixEntry::new(10, PlAction::Permit, ip("10.0.0.0"), 8, Some(7), None).is_err());
        assert!(PrefixEntry::new(
            10,
            PlAction::Permit,
            ip("10.0.0.0"),
            8,
            Some(16),
            Some(15)
        )
        .is_err());
        assert!(PrefixEntry::new(
            10,
            PlAction::Permit,
            ip("10.0.0.0"),
            8,
            None,
            Some(33)
        )
        .is_err());
        assert!(PrefixEntry::new(
            10,
            PlAction::Permit,
            ip("10.0.0.0"),
            8,
            None,
            Some(7)
        )
        .is_err());
        // Prefix is masked to the entry length on construction.
        let masked =
            PrefixEntry::new(10, PlAction::Permit, ip("10.1.2.3"), 8, None, None).unwrap();
        assert_eq!(masked.prefix, ip("10.0.0.0"));
    }

    #[test]
    fn prefix_list_first_match_and_implicit_deny() {
        let mut list = PrefixList::new("FILTER");
        list.add_entry(
            PrefixEntry::new(20, PlAction::Deny, ip("10.1.0.0"), 16, None, None).unwrap(),
        );
        list.add_entry(
            PrefixEntry::new(10, PlAction::Permit, ip("10.0.0.0"), 8, Some(16), Some(24))
                .unwrap(),
        );
        // Entries evaluate in seq order (10 before 20), not insertion order.
        assert!(list.evaluate(ip("10.1.0.0"), 16), "seq 10 permits first");
        assert!(list.evaluate(ip("10.2.0.0"), 24));
        assert!(!list.evaluate(ip("10.2.0.0"), 25), "past le 24: implicit deny");
        assert!(!list.evaluate(ip("192.168.0.0"), 16), "no match: implicit deny");
        // Replacing seq 10 with a deny flips the result.
        list.add_entry(
            PrefixEntry::new(10, PlAction::Deny, ip("10.0.0.0"), 8, Some(16), Some(24)).unwrap(),
        );
        assert!(!list.evaluate(ip("10.1.0.0"), 16));
        assert!(list.remove_entry(10));
        assert!(!list.remove_entry(99));
        assert!(!list.evaluate(ip("10.2.0.0"), 24), "seq 10 gone, seq 20 does not cover");
    }

    #[test]
    fn prefix6_entry_and_list() {
        let mut list = Prefix6List::new("V6");
        list.add_entry(
            Prefix6Entry::new(10, PlAction::Permit, ip6("2001:db8::"), 32, Some(48), Some(64))
                .unwrap(),
        );
        assert!(list.evaluate(ip6("2001:db8:1::"), 48));
        assert!(list.evaluate(ip6("2001:db8:1:2::"), 64));
        assert!(!list.evaluate(ip6("2001:db8::"), 32), "shorter than ge 48");
        assert!(!list.evaluate(ip6("2001:db8::"), 65), "longer than le 64");
        assert!(!list.evaluate(ip6("2001:db9::"), 48), "outside the prefix");
        assert!(!list.evaluate(ip6("2001:db9:ffff::"), 48), "outside /32");
        // Validation: ge < len rejected, le > 128 rejected.
        assert!(Prefix6Entry::new(10, PlAction::Permit, ip6("2001:db8::"), 32, Some(31), None)
            .is_err());
        assert!(Prefix6Entry::new(
            10,
            PlAction::Permit,
            ip6("2001:db8::"),
            32,
            None,
            Some(129)
        )
        .is_err());
    }

    #[test]
    fn parse_prefix_helpers() {
        assert_eq!(parse_prefix("10.0.0.0/8"), Some((ip("10.0.0.0"), 8)));
        assert_eq!(parse_prefix("10.0.0.1/32"), Some((ip("10.0.0.1"), 32)));
        assert_eq!(parse_prefix("10.0.0.0/33"), None);
        assert_eq!(parse_prefix("10.0.0.0"), None);
        assert_eq!(parse_prefix("999.0.0.0/8"), None);
        assert_eq!(
            parse_prefix6("2001:db8::/32"),
            Some((ip6("2001:db8::"), 32))
        );
        assert_eq!(parse_prefix6("2001:db8::/129"), None);
        assert_eq!(parse_prefix6("2001:db8::"), None);
    }

    #[test]
    fn as_path_regex_subset() {
        // _ anchors on AS boundaries; .* spans ASNs.
        assert!(regex_match("^65001_", "65001 65002"));
        assert!(!regex_match("^65001_", "65002 65001"));
        assert!(regex_match("_65002_", "65001 65002 65003"));
        assert!(!regex_match("_65002_", "65001 650020 65003"));
        assert!(regex_match("65001.*65003", "65001 65002 65003"));
        assert!(!regex_match("65001.*65003", "65001 65002"));
        assert!(regex_match(".*", "65001 65002"));
        assert!(regex_match("65001$", "65002 65001"));
        assert!(!regex_match("65001$", "65001 65002"));
        assert!(regex_match("^$", ""));
        assert!(!regex_match("^$", "65001"));
        // . matches one character (here the space between ASNs).
        assert!(regex_match("65001.65002", "65001 65002"));
        assert!(!regex_match("65001.65002", "6500165002"));
        // Unsupported operators are rejected, never silently matched.
        assert!(!regex_match("65001+", "65001"));
        assert!(!regex_match("[65001]", "65001"));
        assert!(validate_regex("^65001_.*$").is_ok());
        assert!(validate_regex("65001+").is_err());
        assert!(validate_regex("65001*").is_err());
    }

    #[test]
    fn as_path_list_first_match() {
        let mut list = AsPathList::new("100");
        list.add_entry(AsPathEntry::new(10, PlAction::Permit, "^65001_").unwrap());
        list.add_entry(AsPathEntry::new(20, PlAction::Deny, ".*").unwrap());
        assert!(list.evaluate(&[65001, 65002]));
        assert!(!list.evaluate(&[65002, 65001]), "falls to seq 20 deny-all");
        assert!(!list.evaluate(&[]), "empty path: no match, implicit deny");
        // Bad pattern rejected at construction.
        assert!(AsPathEntry::new(30, PlAction::Permit, "65001+").is_err());
    }

    #[test]
    fn community_parse_and_standard_list() {
        assert_eq!(
            Community::parse("65001:100"),
            Some(Community::Std(65001, 100))
        );
        assert_eq!(Community::parse("no-export"), Some(Community::NoExport));
        assert_eq!(Community::parse("local-AS"), Some(Community::LocalAs));
        assert_eq!(Community::parse("internet"), Some(Community::Internet));
        assert_eq!(Community::parse("65001"), None);
        assert_eq!(Community::parse("70000:1"), None);
        assert_eq!(Community::parse("65001:70000"), None);
        assert_eq!(Community::Std(65001, 100).to_string(), "65001:100");
        assert_eq!(Community::NoAdvertise.to_string(), "no-advertise");

        let mut list = CommunityList::new("100", false);
        list.add_entry(CommunityEntry::standard(
            10,
            PlAction::Permit,
            Community::Std(65001, 100),
        ))
        .unwrap();
        list.add_entry(CommunityEntry::standard(
            20,
            PlAction::Deny,
            Community::NoExport,
        ))
        .unwrap();
        list.add_entry(CommunityEntry::standard(
            30,
            PlAction::Permit,
            Community::Internet,
        ))
        .unwrap();
        assert!(list.evaluate(&[Community::Std(65001, 100)]));
        assert!(!list.evaluate(&[Community::NoExport]), "seq 20 denies");
        assert!(list.evaluate(&[Community::Std(65002, 9)]), "internet matches any route");
        assert!(list.evaluate(&[]), "internet matches even a route with no communities");
        // Expanded entries are rejected by a standard list.
        assert!(CommunityEntry::expanded(40, PlAction::Permit, "65001:.*").is_ok());
        assert!(list
            .add_entry(CommunityEntry::expanded(40, PlAction::Permit, "65001:.*").unwrap())
            .is_err());
    }

    #[test]
    fn community_expanded_list_regex() {
        let mut list = CommunityList::new("EXP", true);
        list.add_entry(CommunityEntry::expanded(10, PlAction::Permit, "^65001:.*").unwrap())
            .unwrap();
        list.add_entry(CommunityEntry::expanded(20, PlAction::Deny, ".*").unwrap())
            .unwrap();
        assert!(list.evaluate(&[Community::Std(65001, 200)]));
        assert!(!list.evaluate(&[Community::Std(65002, 200)]));
        // A standard entry is rejected by an expanded list.
        assert!(list
            .add_entry(CommunityEntry::standard(
                30,
                PlAction::Permit,
                Community::Std(1, 1)
            ))
            .is_err());
    }

    #[test]
    fn prefix_list_state_missing_list_matches_nothing() {
        let st = PrefixListState::new();
        assert!(!st.evaluate_prefix("NOPE", ip("10.0.0.0"), 8));
        assert!(!st.evaluate_prefix6("NOPE", ip6("2001:db8::"), 32));
        assert!(!st.evaluate_as_path("NOPE", &[65001]));
        assert!(!st.evaluate_community("NOPE", &[Community::Std(1, 1)]));

        let mut st = PrefixListState::new();
        let mut pl = PrefixList::new("PL");
        pl.add_entry(PrefixEntry::new(10, PlAction::Permit, ip("10.0.0.0"), 8, None, None).unwrap());
        st.add_prefix_list(pl);
        assert!(st.evaluate_prefix("PL", ip("10.0.0.0"), 8));
        assert!(!st.evaluate_prefix("PL", ip("11.0.0.0"), 8));
        assert!(st.remove_list("PL"));
        assert!(!st.remove_list("PL"));
        assert!(!st.evaluate_prefix("PL", ip("10.0.0.0"), 8));
    }

    #[test]
    fn prefix_list_save_and_show_lines_round_trip() {
        let mut st = PrefixListState::new();
        let mut pl = PrefixList::new("PL");
        pl.add_entry(
            PrefixEntry::new(10, PlAction::Permit, ip("10.0.0.0"), 8, Some(16), Some(24))
                .unwrap(),
        );
        st.add_prefix_list(pl);
        let mut al = AsPathList::new("10");
        al.add_entry(AsPathEntry::new(10, PlAction::Permit, "^65001_").unwrap());
        st.add_as_path_list(al);
        let saved = st.save_lines();
        assert!(saved
            .iter()
            .any(|l| l == "ip prefix-list PL seq 10 permit 10.0.0.0/8 ge 16 le 24"));
        assert!(saved
            .iter()
            .any(|l| l == "ip as-path access-list 10 permit ^65001_"));
        let shown = st.show_lines();
        assert!(shown.iter().any(|l| l == "ip prefix-list PL:"));
        assert!(shown.iter().any(|l| l.contains("permit 10.0.0.0/8 ge 16 le 24")));
        assert!(shown.iter().any(|l| l == "AS path access list 10:"));
    }
}
