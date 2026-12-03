//! Route maps — ordered permit/deny sequences with match/set clauses.
//!
//! References:
//! - Cisco IOS XE: `route-map <name> {permit|deny} <seq>`;
//!   `match ip address {<acl>|prefix-list <name>}`,
//!   `match ip next-hop {<acl>|prefix-list <name>}`,
//!   `match tag <list>`, `match metric <value>`,
//!   `match route-type {internal | external | level-1 | level-2 |
//!   local | type-1 | type-2}`, `match as-path <list>`,
//!   `match community <list> [exact-match]`; `set metric [+/-]<n>`,
//!   `set metric-type {type-1 | type-2}`, `set tag <n>`,
//!   `set local-preference <n>`, `set weight <n>`,
//!   `set as-path prepend <asn>…`, `set community <list> [additive]`,
//!   `set ip next-hop <ip>`, `set ip default next-hop <ip>`,
//!   `set ip next-hop verify-availability <ip> <seq> track <n>`,
//!   `set vrf <name>`, `set interface <name>`, `continue [<seq>]`.
//!   Implicit deny at the end of every route map.
//! - Arista EOS: `route-map <NAME> {permit|deny} <seq>` with the
//!   same match/set vocabulary (`match ip address prefix-list`,
//!   `match as-path`, `match community`, `set metric`, `set
//!   local-preference`, `set community`, `set ip next-hop`, …).
//!   `continue` is a Cisco clause: the evaluation engine honours it
//!   on both flavours, but EOS CLI acceptance of `continue` is
//!   UNVERIFIED — the CLI integration must confirm it against the
//!   EOS documentation before accepting it on the EOS flavour.
//!
//! Evaluation rules (both vendors, identical here):
//! - Clauses are evaluated in ascending `seq` order. Within one
//!   clause every `match` must hold (AND); multiple values inside
//!   one match (e.g. `match tag 10 20`) are OR.
//! - A clause with no `match` matches every route.
//! - A matching `deny` clause denies the route immediately.
//! - A matching `permit` clause applies its `set` actions. If it
//!   has no `continue`, the route is permitted with those sets.
//!   With `continue`, evaluation jumps to the target sequence (the
//!   next clause, or the first clause with `seq >= <n>`) and keeps
//!   going: the permit decision is deferred, and if no later clause
//!   matches, the implicit deny at the end applies. A later
//!   matching `deny` denies; a later matching `permit` permits
//!   with the accumulated sets.
//! - A route map that does not exist denies every route (a
//!   redistribution or PBR reference to a missing map never
//!   permits anything).
//!
//! Contract note (plan §5): `RouteUpdate` (`phase2_common.rs`)
//! carries no AS-path, community, local-preference or weight, so
//! those live in [`RouteAttrs`], which travels next to the update
//! through `apply` and out again in [`RouteMapAction::Permit`].
//! Likewise the ACL/prefix-list/community lists are owned by other
//! modules, so `apply` takes a [`RouteMapEnv`] holding a borrow of
//! the [`PrefixListState`] and an ACL predicate supplied by the
//! caller (the coordinator bridges it to `AclState::check`; the
//! predicate receives the address to test — the route prefix for
//! `match ip address`, the next hop for `match ip next-hop` — and
//! PBR callers close over the packet instead, see `pbr.rs`).
//!
//! REAL only: every decision is computed from the configured
//! clauses and lists; nothing is canned.

use std::collections::HashMap;

use crate::features::BOTH;
use crate::flavour::Flavour;
use crate::phase2_common::RouteUpdate;
use crate::prefixlist::{Community, PrefixListState};
use crate::{format_ip, parse_ip};

/// Flavours this module serves: both (the engine is flavour-neutral;
/// only the CLI spelling differs).
pub fn flavours() -> &'static [Flavour] {
    BOTH
}

/// BGP / policy attributes that do not fit in [`RouteUpdate`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteAttrs {
    /// AS path, leftmost ASN first (empty = no AS path known).
    pub as_path: Vec<u32>,
    /// Attached BGP communities.
    pub communities: Vec<Community>,
    /// BGP local preference (higher wins inside the AS).
    pub local_pref: Option<u32>,
    /// Cisco BGP weight (higher wins; local to this router).
    pub weight: Option<u32>,
    /// OSPF metric type set by the route map (`1` or `2`).
    pub metric_type: Option<u8>,
    /// VRF selected by `set vrf` (PBR only).
    pub vrf: Option<String>,
    /// Outgoing interface selected by `set interface` (PBR only).
    pub out_interface: Option<String>,
    /// `set ip default next-hop` (PBR only: used when the RIB has
    /// no route for the packet).
    pub default_next_hop: Option<u32>,
    /// Track object a `set ip next-hop verify-availability` next
    /// hop depends on (PBR only).
    pub next_hop_track: Option<String>,
}

/// The route-type values `match route-type` can test, mapped from
/// the route's protocol code (see [`RouteType::matches_code`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteType {
    /// Intra-area / intra-domain route (`O`, `O IA`, `i`, `D`, `R`).
    Internal,
    /// Any external route (`O E1`, `O E2`, `B`).
    External,
    /// OSPF external type 1 (`O E1`).
    ExternalType1,
    /// OSPF external type 2 (`O E2`).
    ExternalType2,
    /// Locally originated route (`C`, `S`, `L`).
    Local,
    /// IS-IS level 1. `RouteUpdate` carries no IS-IS level, so this
    /// never matches here — IS-IS level matching is done by
    /// `isis.rs` at integration, never faked from the protocol code.
    Level1,
    /// IS-IS level 2 (same caveat as [`RouteType::Level1`]).
    Level2,
}

impl RouteType {
    /// True when the protocol code `code` (the `protocol` field of
    /// [`RouteUpdate`]: `C`, `S`, `O`, `O IA`, `O E1`, `O E2`,
    /// `B`, `i`, `D`, `R`, `L`) is of this route type.
    pub fn matches_code(self, code: &str) -> bool {
        match self {
            RouteType::Internal => {
                matches!(code, "O" | "O IA" | "i" | "D" | "R")
            }
            RouteType::External => {
                matches!(code, "O E1" | "O E2" | "B")
            }
            RouteType::ExternalType1 => code == "O E1",
            RouteType::ExternalType2 => code == "O E2",
            RouteType::Local => matches!(code, "C" | "S" | "L"),
            // No level information in RouteUpdate: never match.
            RouteType::Level1 | RouteType::Level2 => false,
        }
    }

    /// CLI keyword.
    pub fn keyword(self) -> &'static str {
        match self {
            RouteType::Internal => "internal",
            RouteType::External => "external",
            RouteType::ExternalType1 => "type-1",
            RouteType::ExternalType2 => "type-2",
            RouteType::Local => "local",
            RouteType::Level1 => "level-1",
            RouteType::Level2 => "level-2",
        }
    }
}

/// One `match` statement inside a route-map clause. All matches in a
/// clause must hold (AND).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteMapMatch {
    /// `match ip address <acl>`: the ACL predicate (see
    /// [`RouteMapEnv`]) is tested against the route prefix.
    Acl(String),
    /// `match ip address prefix-list <name>`.
    PrefixList(String),
    /// `match ipv6 address prefix-list <name>` (IPv6 routes; a v4
    /// route never matches).
    PrefixList6(String),
    /// `match ip next-hop <acl>`: the ACL predicate is tested
    /// against the route's next hop (no next hop = no match).
    NextHopAcl(String),
    /// `match ip next-hop prefix-list <name>`.
    NextHopPrefixList(String),
    /// `match tag <values>`: the route's tag is one of the values
    /// (OR within the list; no tag = no match).
    Tag(Vec<u32>),
    /// `match metric <value>`: exact metric equality.
    Metric(u32),
    /// `match route-type <type>`.
    RouteType(RouteType),
    /// `match as-path <list>`: the route's AS path against the
    /// named AS-path access list.
    AsPath(String),
    /// `match community <list>`: any of the route's communities is
    /// in the named community list.
    Community(String),
    /// `match community <list> exact-match`: the route's community
    /// set must equal the list's set exactly (every community in
    /// the list is present and the route carries no others).
    CommunityExact(String),
}

/// One `set` action inside a route-map clause.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteMapSet {
    /// `set metric <n>`: replace the metric.
    Metric(u32),
    /// `set metric [+/-]<n>`: adjust the metric by a signed delta
    /// (saturating at 0).
    MetricAdd(i32),
    /// `set metric-type {type-1|type-2}` (OSPF external type).
    MetricType(u8),
    /// `set tag <n>`.
    Tag(u32),
    /// `set local-preference <n>`.
    LocalPref(u32),
    /// `set weight <n>`.
    Weight(u32),
    /// `set as-path prepend <asn>…`: each ASN is prepended once,
    /// in the order given.
    AsPathPrepend(Vec<u32>),
    /// `set community <list>`: replace the route's communities.
    Community(Vec<Community>),
    /// `set community <list> additive`: add to the route's
    /// communities (duplicates removed).
    CommunityAdd(Vec<Community>),
    /// `set ip next-hop <ip>`.
    NextHop(u32),
    /// `set ip default next-hop <ip>` (PBR only).
    DefaultNextHop(u32),
    /// `set ip next-hop verify-availability <ip> <seq> track
    /// <name>`: the next hop is used only while the named track
    /// object is up (PBR only; the track name is recorded in
    /// [`RouteAttrs::next_hop_track`]).
    NextHopTracked(u32, String),
    /// `set vrf <name>` (PBR only).
    Vrf(String),
    /// `set interface <name>` (PBR only).
    OutInterface(String),
}

/// Where `continue` jumps to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContinueTarget {
    /// Bare `continue`: the next clause in sequence order.
    Next,
    /// `continue <seq>`: the first clause with `seq >= <n>`.
    Seq(u32),
}

/// One clause (`route-map <name> {permit|deny} <seq>`).
#[derive(Clone, Debug)]
pub struct RouteMapClause {
    /// Sequence number; evaluation order is ascending `seq`.
    pub seq: u32,
    /// Permit or deny.
    pub permit: bool,
    /// Match statements (all must hold; empty = matches all).
    pub matches: Vec<RouteMapMatch>,
    /// Set actions, applied in order on a permit match.
    pub sets: Vec<RouteMapSet>,
    /// `continue` target, if any (permit clauses only).
    pub continue_to: Option<ContinueTarget>,
}

impl RouteMapClause {
    /// Create a clause with no matches and no sets.
    pub fn new(seq: u32, permit: bool) -> Self {
        RouteMapClause {
            seq,
            permit,
            matches: Vec::new(),
            sets: Vec::new(),
            continue_to: None,
        }
    }

    /// True when every match in this clause holds for the route.
    /// A clause with no matches matches every route.
    pub fn matches(&self, route: &RouteUpdate, attrs: &RouteAttrs, env: &RouteMapEnv) -> bool {
        self.matches.iter().all(|m| match m {
            RouteMapMatch::Acl(name) => env
                .acl_match
                .map(|f| f(name, route.prefix))
                .unwrap_or(false),
            RouteMapMatch::PrefixList(name) => {
                env.lists.evaluate_prefix(name, route.prefix, route.len)
            }
            RouteMapMatch::PrefixList6(_) => false, // v4 route: never matches
            RouteMapMatch::NextHopAcl(name) => match route.next_hop {
                Some(nh) => env.acl_match.map(|f| f(name, nh)).unwrap_or(false),
                None => false,
            },
            RouteMapMatch::NextHopPrefixList(name) => match route.next_hop {
                Some(nh) => env.lists.evaluate_prefix(name, nh, 32),
                None => false,
            },
            RouteMapMatch::Tag(tags) => match route.tag {
                Some(t) => tags.contains(&t),
                None => false,
            },
            RouteMapMatch::Metric(v) => route.metric == *v,
            RouteMapMatch::RouteType(t) => t.matches_code(route.protocol),
            RouteMapMatch::AsPath(name) => env.lists.evaluate_as_path(name, &attrs.as_path),
            RouteMapMatch::Community(name) => {
                env.lists.evaluate_community(name, &attrs.communities)
            }
            RouteMapMatch::CommunityExact(name) => {
                community_exact_match(env.lists, name, &attrs.communities)
            }
        })
    }

    /// Apply this clause's set actions to copies of the route and
    /// its attributes, returning the modified pair.
    pub fn apply_sets(&self, route: &RouteUpdate, attrs: &RouteAttrs) -> (RouteUpdate, RouteAttrs) {
        let mut route = route.clone();
        let mut attrs = attrs.clone();
        for s in &self.sets {
            match s {
                RouteMapSet::Metric(v) => route.metric = *v,
                RouteMapSet::MetricAdd(d) => {
                    let base = route.metric as i64;
                    route.metric = (base + i64::from(*d)).max(0) as u32;
                }
                RouteMapSet::MetricType(t) => attrs.metric_type = Some(*t),
                RouteMapSet::Tag(t) => route.tag = Some(*t),
                RouteMapSet::LocalPref(v) => attrs.local_pref = Some(*v),
                RouteMapSet::Weight(v) => attrs.weight = Some(*v),
                RouteMapSet::AsPathPrepend(asns) => {
                    let mut path = asns.clone();
                    path.extend_from_slice(&attrs.as_path);
                    attrs.as_path = path;
                }
                RouteMapSet::Community(list) => attrs.communities = list.clone(),
                RouteMapSet::CommunityAdd(list) => {
                    for c in list {
                        if !attrs.communities.contains(c) {
                            attrs.communities.push(c.clone());
                        }
                    }
                }
                RouteMapSet::NextHop(nh) => route.next_hop = Some(*nh),
                RouteMapSet::DefaultNextHop(nh) => attrs.default_next_hop = Some(*nh),
                RouteMapSet::NextHopTracked(nh, track) => {
                    route.next_hop = Some(*nh);
                    attrs.next_hop_track = Some(track.clone());
                }
                RouteMapSet::Vrf(v) => attrs.vrf = Some(v.clone()),
                RouteMapSet::OutInterface(i) => attrs.out_interface = Some(i.clone()),
            }
        }
        (route, attrs)
    }
}

/// Exact-match community test: the route's community set must equal
/// the named list's set. The list's own entries are the communities
/// it permits (a list with no permitted communities matches only a
/// route with no communities). A missing list matches nothing.
fn community_exact_match(
    lists: &PrefixListState,
    name: &str,
    communities: &[Community],
) -> bool {
    let Some(list) = lists.community_lists.get(name) else {
        return false;
    };
    if list.expanded {
        return false; // exact-match is defined over standard lists only
    }
    let mut wanted: Vec<Community> = Vec::new();
    for e in &list.entries {
        if let crate::prefixlist::CommunityMatch::Exact(c) = &e.value {
            if e.action.allows() && !wanted.contains(c) {
                wanted.push(c.clone());
            }
        }
    }
    // Every community the route carries must be wanted, and every
    // wanted community must be present (order-insensitive).
    wanted.len() == communities.len()
        && communities.iter().all(|c| wanted.contains(c))
}

/// The ACL predicate a route-map evaluation resolves `match ip
/// address` / `match ip next-hop` against: `f(list_name, address)
/// -> bool`. The address is the route prefix for `match ip
/// address` and the next hop for `match ip next-hop`; PBR callers
/// close over the packet instead of the address.
pub type AclMatchFn<'a> = &'a dyn Fn(&str, u32) -> bool;

/// The environment a route-map evaluation resolves its references
/// against. The caller owns the lists and the ACL bridge; the
/// route map itself only stores names.
pub struct RouteMapEnv<'a> {
    /// Prefix / AS-path / community lists.
    pub lists: &'a PrefixListState,
    /// ACL predicate (see [`AclMatchFn`]). `None` means no ACL can match.
    /// (PBR callers close over the packet instead of the address.)
    pub acl_match: Option<AclMatchFn<'a>>,
}

impl<'a> RouteMapEnv<'a> {
    /// Build an environment over `lists` with no ACL predicate.
    pub fn new(lists: &'a PrefixListState) -> Self {
        RouteMapEnv {
            lists,
            acl_match: None,
        }
    }
}

/// One route map: an ordered set of clauses under one name.
#[derive(Clone, Debug)]
pub struct RouteMap {
    /// Map name.
    pub name: String,
    /// Clauses in ascending `seq` order.
    pub clauses: Vec<RouteMapClause>,
}

impl RouteMap {
    /// Create an empty route map.
    pub fn new(name: &str) -> Self {
        RouteMap {
            name: name.to_string(),
            clauses: Vec::new(),
        }
    }

    /// Insert a clause, keeping ascending `seq` order; a clause with
    /// an existing `seq` replaces it.
    pub fn add_clause(&mut self, clause: RouteMapClause) {
        if let Some(pos) = self.clauses.iter().position(|c| c.seq == clause.seq) {
            self.clauses[pos] = clause;
        } else {
            self.clauses.push(clause);
            self.clauses.sort_by_key(|c| c.seq);
        }
    }

    /// Remove the clause with sequence `seq`. Returns true if removed.
    pub fn remove_clause(&mut self, seq: u32) -> bool {
        let before = self.clauses.len();
        self.clauses.retain(|c| c.seq != seq);
        before != self.clauses.len()
    }
}

/// The result of applying a route map to a route.
//
// The size difference between the variants is by design: `Deny`
// carries nothing, while `Permit` carries the modified route plus
// its attributes. Boxing the payload would add indirection to
// every redistribution/PBR decision for no benefit.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteMapAction {
    /// The route is permitted, with the route map's `set` actions
    /// applied (modified update + modified attributes).
    Permit(RouteUpdate, RouteAttrs),
    /// The route is denied (by a matching `deny` clause, by the
    /// implicit deny, or because the map does not exist).
    Deny,
}

/// All route maps on the router.
#[derive(Debug, Default)]
pub struct RouteMapState {
    /// Maps keyed by name.
    pub maps: HashMap<String, RouteMap>,
}

impl RouteMapState {
    /// Create empty route-map state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add (or replace) a route map.
    pub fn add_map(&mut self, map: RouteMap) {
        self.maps.insert(map.name.clone(), map);
    }

    /// Remove a route map by name. Returns true if removed.
    pub fn remove_map(&mut self, name: &str) -> bool {
        self.maps.remove(name).is_some()
    }

    /// Look up a route map by name.
    pub fn get(&self, name: &str) -> Option<&RouteMap> {
        self.maps.get(name)
    }

    /// Apply route map `name` to `route` (with `attrs`).
    ///
    /// Clauses are evaluated in ascending `seq` order. The first
    /// matching `deny` denies; the first matching `permit` without
    /// `continue` permits with its sets applied; a matching
    /// `permit` with `continue` defers the decision and jumps to
    /// the target clause. Falling off the end — including after a
    /// `continue` chain that matches nothing further — is the
    /// implicit deny. A missing map denies.
    pub fn apply(
        &self,
        name: &str,
        route: &RouteUpdate,
        attrs: &RouteAttrs,
        env: &RouteMapEnv,
    ) -> RouteMapAction {
        let Some(map) = self.maps.get(name) else {
            return RouteMapAction::Deny; // missing map: deny
        };
        // The route/attributes as carried through the evaluation.
        // A `continue` chain evaluates later clauses against the
        // route as modified by the earlier matching permit clauses.
        let mut cur_route = route.clone();
        let mut cur_attrs = attrs.clone();
        let mut idx = 0usize;
        while idx < map.clauses.len() {
            let clause = &map.clauses[idx];
            if !clause.matches(&cur_route, &cur_attrs, env) {
                idx += 1;
                continue;
            }
            if !clause.permit {
                return RouteMapAction::Deny;
            }
            let (new_route, new_attrs) = clause.apply_sets(&cur_route, &cur_attrs);
            cur_route = new_route;
            cur_attrs = new_attrs;
            match clause.continue_to {
                None => return RouteMapAction::Permit(cur_route, cur_attrs),
                Some(target) => {
                    // Find the jump target: the first clause after
                    // this one whose seq satisfies the target. A
                    // `continue <n>` with n <= this clause's seq is
                    // not a valid forward jump (Cisco rejects it at
                    // config time): the chain ends here.
                    let next_idx = match target {
                        ContinueTarget::Next => idx + 1,
                        ContinueTarget::Seq(n) => {
                            if n <= clause.seq {
                                map.clauses.len()
                            } else {
                                map.clauses
                                    .iter()
                                    .skip(idx + 1)
                                    .position(|c| c.seq >= n)
                                    .map(|p| p + idx + 1)
                                    .unwrap_or(map.clauses.len())
                            }
                        }
                    };
                    idx = next_idx;
                }
            }
        }
        // Fell off the end: the implicit deny. (A `continue` chain
        // that matched nothing further does NOT keep the earlier
        // permit — the deferred decision is denied.)
        RouteMapAction::Deny
    }

    /// `show route-map [NAME]` lines, computed from the configured
    /// clauses only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut names: Vec<&str> = self.maps.keys().map(String::as_str).collect();
        names.sort_unstable();
        for name in names {
            let map = &self.maps[name];
            for clause in &map.clauses {
                let action = if clause.permit { "permit" } else { "deny" };
                lines.push(format!(
                    "route-map {}, {}, sequence {}",
                    map.name, action, clause.seq
                ));
                lines.push("  Match clauses:".to_string());
                for m in &clause.matches {
                    lines.push(format!("    {}", match_text(m)));
                }
                lines.push("  Set clauses:".to_string());
                for s in &clause.sets {
                    lines.push(format!("    {}", set_text(s)));
                }
                if let Some(t) = clause.continue_to {
                    match t {
                        ContinueTarget::Next => lines.push("  Continue".to_string()),
                        ContinueTarget::Seq(n) => {
                            lines.push(format!("  Continue to sequence {n}"))
                        }
                    }
                }
            }
        }
        lines
    }

    /// `save_lines` for `show running-config` (route-map section
    /// only). The rendering is the same on both flavours (Cisco and
    /// EOS share the `route-map <name> {permit|deny} <seq>` form).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut names: Vec<&str> = self.maps.keys().map(String::as_str).collect();
        names.sort_unstable();
        for name in names {
            let map = &self.maps[name];
            for clause in &map.clauses {
                let action = if clause.permit { "permit" } else { "deny" };
                lines.push(format!("route-map {} {} {}", map.name, action, clause.seq));
                for m in &clause.matches {
                    lines.push(format!(" match {}", match_text(m)));
                }
                for s in &clause.sets {
                    lines.push(format!(" set {}", set_text(s)));
                }
                if let Some(t) = clause.continue_to {
                    match t {
                        ContinueTarget::Next => lines.push(" continue".to_string()),
                        ContinueTarget::Seq(n) => lines.push(format!(" continue {n}")),
                    }
                }
            }
        }
        lines
    }
}

/// Render one match statement as the CLI spells it.
fn match_text(m: &RouteMapMatch) -> String {
    match m {
        RouteMapMatch::Acl(n) => format!("ip address {n}"),
        RouteMapMatch::PrefixList(n) => format!("ip address prefix-list {n}"),
        RouteMapMatch::PrefixList6(n) => format!("ipv6 address prefix-list {n}"),
        RouteMapMatch::NextHopAcl(n) => format!("ip next-hop {n}"),
        RouteMapMatch::NextHopPrefixList(n) => format!("ip next-hop prefix-list {n}"),
        RouteMapMatch::Tag(tags) => {
            let list = tags
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(" ");
            format!("tag {list}")
        }
        RouteMapMatch::Metric(v) => format!("metric {v}"),
        RouteMapMatch::RouteType(t) => format!("route-type {}", t.keyword()),
        RouteMapMatch::AsPath(n) => format!("as-path {n}"),
        RouteMapMatch::Community(n) => format!("community {n}"),
        RouteMapMatch::CommunityExact(n) => format!("community {n} exact-match"),
    }
}

/// Render one set action as the CLI spells it.
fn set_text(s: &RouteMapSet) -> String {
    match s {
        RouteMapSet::Metric(v) => format!("metric {v}"),
        RouteMapSet::MetricAdd(d) => {
            if *d >= 0 {
                format!("metric +{d}")
            } else {
                format!("metric {d}")
            }
        }
        RouteMapSet::MetricType(t) => format!("metric-type type-{t}"),
        RouteMapSet::Tag(t) => format!("tag {t}"),
        RouteMapSet::LocalPref(v) => format!("local-preference {v}"),
        RouteMapSet::Weight(v) => format!("weight {v}"),
        RouteMapSet::AsPathPrepend(asns) => {
            let list = asns
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(" ");
            format!("as-path prepend {list}")
        }
        RouteMapSet::Community(list) => {
            let values = list
                .iter()
                .map(Community::to_string)
                .collect::<Vec<_>>()
                .join(" ");
            format!("community {values}")
        }
        RouteMapSet::CommunityAdd(list) => {
            let values = list
                .iter()
                .map(Community::to_string)
                .collect::<Vec<_>>()
                .join(" ");
            format!("community {values} additive")
        }
        RouteMapSet::NextHop(nh) => format!("ip next-hop {}", format_ip(*nh)),
        RouteMapSet::DefaultNextHop(nh) => {
            format!("ip default next-hop {}", format_ip(*nh))
        }
        RouteMapSet::NextHopTracked(nh, track) => {
            format!("ip next-hop verify-availability {} track {track}", format_ip(*nh))
        }
        RouteMapSet::Vrf(v) => format!("vrf {v}"),
        RouteMapSet::OutInterface(i) => format!("interface {i}"),
    }
}

/// Parse `A.B.C.D` as an IPv4 address (helper for CLI wiring).
pub fn parse_next_hop(s: &str) -> Option<u32> {
    parse_ip(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefixlist::{
        AsPathEntry, AsPathList, CommunityEntry, CommunityList, PlAction, PrefixEntry,
        PrefixList, PrefixListState,
    };

    fn ip(s: &str) -> u32 {
        parse_ip(s).unwrap()
    }

    fn route(prefix: &str, len: u8, metric: u32, protocol: &'static str) -> RouteUpdate {
        RouteUpdate {
            prefix: ip(prefix),
            len,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: None,
            admin_distance: 110,
            metric,
            protocol,
            tag: None,
        }
    }

    fn lists_with_prefix() -> PrefixListState {
        let mut st = PrefixListState::new();
        let mut pl = PrefixList::new("PL1");
        pl.add_entry(
            PrefixEntry::new(10, PlAction::Permit, ip("10.0.0.0"), 8, Some(16), Some(24))
                .unwrap(),
        );
        st.add_prefix_list(pl);
        let mut al = AsPathList::new("AS100");
        al.add_entry(AsPathEntry::new(10, PlAction::Permit, "^65001_").unwrap());
        st.add_as_path_list(al);
        let mut cl = CommunityList::new("COM1", false);
        cl.add_entry(CommunityEntry::standard(
            10,
            PlAction::Permit,
            Community::Std(65001, 100),
        ))
        .unwrap();
        st.add_community_list(cl);
        st
    }

    fn state_with_simple_map() -> (RouteMapState, PrefixListState) {
        let lists = lists_with_prefix();
        let mut st = RouteMapState::new();
        let mut map = RouteMap::new("RM");
        let mut c10 = RouteMapClause::new(10, true);
        c10.matches.push(RouteMapMatch::PrefixList("PL1".to_string()));
        c10.sets.push(RouteMapSet::Metric(100));
        c10.sets.push(RouteMapSet::Tag(7));
        map.add_clause(c10);
        let mut c20 = RouteMapClause::new(20, false);
        c20.matches.push(RouteMapMatch::Metric(5));
        map.add_clause(c20);
        st.add_map(map);
        (st, lists)
    }

    #[test]
    fn route_map_permit_with_sets_and_implicit_deny() {
        let (st, lists) = state_with_simple_map();
        let env = RouteMapEnv::new(&lists);
        // 10.1.0.0/16 matches PL1: permitted, metric/tag set.
        let r = route("10.1.0.0", 16, 20, "O");
        match st.apply("RM", &r, &RouteAttrs::default(), &env) {
            RouteMapAction::Permit(out, attrs) => {
                assert_eq!(out.metric, 100);
                assert_eq!(out.tag, Some(7));
                assert_eq!(out.prefix, r.prefix);
                assert_eq!(attrs.local_pref, None);
            }
            RouteMapAction::Deny => panic!("expected permit"),
        }
        // 10.1.0.0/25 is outside PL1's le 24 and does not match the
        // metric-5 deny either: implicit deny.
        assert_eq!(
            st.apply("RM", &route("10.1.0.0", 25, 20, "O"), &RouteAttrs::default(), &env),
            RouteMapAction::Deny
        );
        // 192.168.0.0/16 matches nothing: implicit deny.
        assert_eq!(
            st.apply(
                "RM",
                &route("192.168.0.0", 16, 20, "O"),
                &RouteAttrs::default(),
                &env
            ),
            RouteMapAction::Deny
        );
        // Missing map denies.
        assert_eq!(
            st.apply("NOPE", &r, &RouteAttrs::default(), &env),
            RouteMapAction::Deny
        );
    }

    #[test]
    fn route_map_deny_clause_and_tag_metric_match() {
        let (st, lists) = state_with_simple_map();
        let env = RouteMapEnv::new(&lists);
        // 192.168.0.0/16 metric 5: seq 10 does not match (prefix not
        // in PL1), seq 20 deny matches on metric: denied.
        assert_eq!(
            st.apply(
                "RM",
                &route("192.168.0.0", 16, 5, "O"),
                &RouteAttrs::default(),
                &env
            ),
            RouteMapAction::Deny
        );
        // Tag match: build a map matching tag 10 or 20.
        let mut st2 = RouteMapState::new();
        let mut map = RouteMap::new("TAGS");
        let mut c = RouteMapClause::new(10, true);
        c.matches.push(RouteMapMatch::Tag(vec![10, 20]));
        c.sets.push(RouteMapSet::Metric(1));
        map.add_clause(c);
        st2.add_map(map);
        let mut tagged = route("10.0.0.0", 8, 1, "S");
        tagged.tag = Some(20);
        assert!(matches!(
            st2.apply("TAGS", &tagged, &RouteAttrs::default(), &env),
            RouteMapAction::Permit(_, _)
        ));
        tagged.tag = Some(30);
        assert_eq!(
            st2.apply("TAGS", &tagged, &RouteAttrs::default(), &env),
            RouteMapAction::Deny
        );
        tagged.tag = None;
        assert_eq!(
            st2.apply("TAGS", &tagged, &RouteAttrs::default(), &env),
            RouteMapAction::Deny
        );
    }

    #[test]
    fn route_map_continue_chain() {
        let lists = lists_with_prefix();
        let mut st = RouteMapState::new();
        let mut map = RouteMap::new("CHAIN");
        // seq 10 permits PL1 routes, sets metric 50, continues to 30.
        let mut c10 = RouteMapClause::new(10, true);
        c10.matches.push(RouteMapMatch::PrefixList("PL1".to_string()));
        c10.sets.push(RouteMapSet::Metric(50));
        c10.continue_to = Some(ContinueTarget::Seq(30));
        map.add_clause(c10);
        // seq 20 is skipped by the continue jump.
        let mut c20 = RouteMapClause::new(20, true);
        c20.sets.push(RouteMapSet::Tag(99));
        map.add_clause(c20);
        // seq 30 permits everything, adds a tag.
        let mut c30 = RouteMapClause::new(30, true);
        c30.sets.push(RouteMapSet::Tag(30));
        map.add_clause(c30);
        st.add_map(map);
        let env = RouteMapEnv::new(&lists);
        let r = route("10.1.0.0", 16, 20, "O");
        match st.apply("CHAIN", &r, &RouteAttrs::default(), &env) {
            RouteMapAction::Permit(out, _) => {
                assert_eq!(out.metric, 50, "seq 10 set survived the jump");
                assert_eq!(out.tag, Some(30), "seq 30 set applied");
                assert_ne!(out.tag, Some(99), "seq 20 was skipped by continue 30");
            }
            RouteMapAction::Deny => panic!("expected permit"),
        }
        // Bare `continue` goes to the next clause.
        let mut st2 = RouteMapState::new();
        let mut map2 = RouteMap::new("BARE");
        let mut b10 = RouteMapClause::new(10, true);
        b10.sets.push(RouteMapSet::Metric(11));
        b10.continue_to = Some(ContinueTarget::Next);
        map2.add_clause(b10);
        let mut b20 = RouteMapClause::new(20, true);
        b20.sets.push(RouteMapSet::Tag(22));
        map2.add_clause(b20);
        st2.add_map(map2);
        match st2.apply("BARE", &r, &RouteAttrs::default(), &env) {
            RouteMapAction::Permit(out, _) => {
                assert_eq!(out.metric, 11);
                assert_eq!(out.tag, Some(22));
            }
            RouteMapAction::Deny => panic!("expected permit"),
        }
    }

    #[test]
    fn route_map_continue_chain_carries_modified_route() {
        // seq 10 sets metric 50 and continues; seq 30 matches on
        // metric 50 — it must see the route *as modified by seq 10*,
        // not the original route (metric 20).
        let lists = lists_with_prefix();
        let mut st = RouteMapState::new();
        let mut map = RouteMap::new("CARRY");
        let mut c10 = RouteMapClause::new(10, true);
        c10.sets.push(RouteMapSet::Metric(50));
        c10.continue_to = Some(ContinueTarget::Next);
        map.add_clause(c10);
        let mut c20 = RouteMapClause::new(20, true);
        c20.matches.push(RouteMapMatch::Metric(50));
        c20.sets.push(RouteMapSet::Tag(77));
        map.add_clause(c20);
        st.add_map(map);
        let env = RouteMapEnv::new(&lists);
        match st.apply(
            "CARRY",
            &route("10.1.0.0", 16, 20, "O"),
            &RouteAttrs::default(),
            &env,
        ) {
            RouteMapAction::Permit(out, _) => {
                assert_eq!(out.metric, 50);
                assert_eq!(out.tag, Some(77));
            }
            RouteMapAction::Deny => {
                panic!("seq 20 should have matched the modified metric 50")
            }
        }
    }

    #[test]
    fn route_map_continue_chain_falls_to_implicit_deny() {
        let lists = lists_with_prefix();
        let mut st = RouteMapState::new();
        let mut map = RouteMap::new("DEADEND");
        // seq 10 permits PL1 routes and continues to 30…
        let mut c10 = RouteMapClause::new(10, true);
        c10.matches.push(RouteMapMatch::PrefixList("PL1".to_string()));
        c10.sets.push(RouteMapSet::Metric(50));
        c10.continue_to = Some(ContinueTarget::Seq(30));
        map.add_clause(c10);
        // …but seq 30 only matches metric 999, which this route
        // does not have. The deferred permit is lost: implicit deny.
        let mut c30 = RouteMapClause::new(30, true);
        c30.matches.push(RouteMapMatch::Metric(999));
        map.add_clause(c30);
        st.add_map(map);
        let env = RouteMapEnv::new(&lists);
        assert_eq!(
            st.apply(
                "DEADEND",
                &route("10.1.0.0", 16, 20, "O"),
                &RouteAttrs::default(),
                &env
            ),
            RouteMapAction::Deny
        );
        // A later matching deny in the chain also denies.
        let mut st2 = RouteMapState::new();
        let mut map2 = RouteMap::new("CHAIN-DENY");
        let mut d10 = RouteMapClause::new(10, true);
        d10.sets.push(RouteMapSet::Metric(50));
        d10.continue_to = Some(ContinueTarget::Next);
        map2.add_clause(d10);
        let d20 = RouteMapClause::new(20, false);
        map2.add_clause(d20);
        st2.add_map(map2);
        assert_eq!(
            st2.apply(
                "CHAIN-DENY",
                &route("10.1.0.0", 16, 20, "O"),
                &RouteAttrs::default(),
                &env
            ),
            RouteMapAction::Deny
        );
        // continue to a non-existent sequence: no later clause, deny.
        let mut st3 = RouteMapState::new();
        let mut map3 = RouteMap::new("CHAIN-GONE");
        let mut g10 = RouteMapClause::new(10, true);
        g10.sets.push(RouteMapSet::Metric(50));
        g10.continue_to = Some(ContinueTarget::Seq(99));
        map3.add_clause(g10);
        st3.add_map(map3);
        assert_eq!(
            st3.apply(
                "CHAIN-GONE",
                &route("10.1.0.0", 16, 20, "O"),
                &RouteAttrs::default(),
                &env
            ),
            RouteMapAction::Deny
        );
    }

    #[test]
    fn route_map_as_path_and_community_match() {
        let lists = lists_with_prefix();
        let mut st = RouteMapState::new();
        let mut map = RouteMap::new("BGP");
        let mut c10 = RouteMapClause::new(10, true);
        c10.matches.push(RouteMapMatch::AsPath("AS100".to_string()));
        c10.matches.push(RouteMapMatch::Community("COM1".to_string()));
        c10.sets.push(RouteMapSet::LocalPref(200));
        c10.sets.push(RouteMapSet::Weight(100));
        c10.sets
            .push(RouteMapSet::AsPathPrepend(vec![65001, 65001]));
        c10.sets
            .push(RouteMapSet::CommunityAdd(vec![Community::Std(65001, 200)]));
        map.add_clause(c10);
        st.add_map(map);
        let env = RouteMapEnv::new(&lists);
        let r = route("10.0.0.0", 8, 0, "B");
        let attrs = RouteAttrs {
            as_path: vec![65001, 65002],
            communities: vec![Community::Std(65001, 100)],
            ..Default::default()
        };
        match st.apply("BGP", &r, &attrs, &env) {
            RouteMapAction::Permit(_, out_attrs) => {
                assert_eq!(out_attrs.local_pref, Some(200));
                assert_eq!(out_attrs.weight, Some(100));
                assert_eq!(out_attrs.as_path, vec![65001, 65001, 65001, 65002]);
                assert!(out_attrs.communities.contains(&Community::Std(65001, 100)));
                assert!(out_attrs.communities.contains(&Community::Std(65001, 200)));
            }
            RouteMapAction::Deny => panic!("expected permit"),
        }
        // Wrong AS path: no match, implicit deny.
        let attrs2 = RouteAttrs {
            as_path: vec![65002, 65003],
            communities: vec![Community::Std(65001, 100)],
            ..Default::default()
        };
        assert_eq!(
            st.apply("BGP", &r, &attrs2, &env),
            RouteMapAction::Deny
        );
    }

    #[test]
    fn route_map_community_exact_match() {
        let lists = lists_with_prefix();
        let mut st = RouteMapState::new();
        let mut map = RouteMap::new("EXACT");
        let mut c = RouteMapClause::new(10, true);
        c.matches
            .push(RouteMapMatch::CommunityExact("COM1".to_string()));
        map.add_clause(c);
        st.add_map(map);
        let env = RouteMapEnv::new(&lists);
        let r = route("10.0.0.0", 8, 0, "B");
        // COM1 permits only 65001:100: exact match needs exactly that set.
        let mut attrs = RouteAttrs {
            communities: vec![Community::Std(65001, 100)],
            ..Default::default()
        };
        assert!(matches!(
            st.apply("EXACT", &r, &attrs, &env),
            RouteMapAction::Permit(_, _)
        ));
        attrs.communities = vec![Community::Std(65001, 100), Community::Std(65001, 200)];
        assert_eq!(
            st.apply("EXACT", &r, &attrs, &env),
            RouteMapAction::Deny
        );
        attrs.communities = vec![];
        assert_eq!(
            st.apply("EXACT", &r, &attrs, &env),
            RouteMapAction::Deny
        );
        // Missing list matches nothing.
        let mut st2 = RouteMapState::new();
        let mut map2 = RouteMap::new("EXACT2");
        let mut c2 = RouteMapClause::new(10, true);
        c2.matches
            .push(RouteMapMatch::CommunityExact("NOPE".to_string()));
        map2.add_clause(c2);
        st2.add_map(map2);
        let attrs3 = RouteAttrs {
            communities: vec![Community::Std(65001, 100)],
            ..Default::default()
        };
        assert_eq!(
            st2.apply("EXACT2", &r, &attrs3, &env),
            RouteMapAction::Deny
        );
    }

    #[test]
    fn route_map_acl_and_next_hop_matches() {
        let lists = lists_with_prefix();
        let mut st = RouteMapState::new();
        let mut map = RouteMap::new("NH");
        let mut c = RouteMapClause::new(10, true);
        c.matches.push(RouteMapMatch::Acl("ACL1".to_string()));
        c.matches
            .push(RouteMapMatch::NextHopPrefixList("PL1".to_string()));
        c.sets.push(RouteMapSet::NextHop(ip("192.0.2.1")));
        map.add_clause(c);
        st.add_map(map);
        // ACL predicate: permits 10.0.0.0/8 only.
        let acl = |name: &str, addr: u32| -> bool {
            name == "ACL1" && (addr & 0xff00_0000) == 0x0a00_0000
        };
        let env = RouteMapEnv {
            lists: &lists,
            acl_match: Some(&acl),
        };
        let mut r = route("10.1.0.0", 16, 20, "O");
        r.next_hop = Some(ip("10.9.0.1")); // inside PL1 (10/8, /16–/24? no: /32 vs le 24)
        // next-hop /32 is longer than PL1's le 24, so no match.
        assert_eq!(
            st.apply("NH", &r, &RouteAttrs::default(), &env),
            RouteMapAction::Deny
        );
        // Widen PL1 to allow /32s for the next-hop check.
        let mut lists2 = lists_with_prefix();
        let mut pl = PrefixList::new("PL1");
        pl.add_entry(
            PrefixEntry::new(10, PlAction::Permit, ip("10.0.0.0"), 8, Some(8), Some(32)).unwrap(),
        );
        lists2.add_prefix_list(pl);
        let env2 = RouteMapEnv {
            lists: &lists2,
            acl_match: Some(&acl),
        };
        match st.apply("NH", &r, &RouteAttrs::default(), &env2) {
            RouteMapAction::Permit(out, _) => assert_eq!(out.next_hop, Some(ip("192.0.2.1"))),
            RouteMapAction::Deny => panic!("expected permit"),
        }
        // No ACL predicate at all: ACL match can never hold.
        let env3 = RouteMapEnv::new(&lists2);
        assert_eq!(
            st.apply("NH", &r, &RouteAttrs::default(), &env3),
            RouteMapAction::Deny
        );
    }

    #[test]
    fn route_map_route_type_and_metric_type_sets() {
        let lists = lists_with_prefix();
        let env = RouteMapEnv::new(&lists);
        let mut st = RouteMapState::new();
        let mut map = RouteMap::new("TYPES");
        let mut c = RouteMapClause::new(10, true);
        c.matches
            .push(RouteMapMatch::RouteType(RouteType::ExternalType2));
        c.sets.push(RouteMapSet::MetricType(2));
        c.sets.push(RouteMapSet::MetricAdd(-5));
        map.add_clause(c);
        st.add_map(map);
        let r = route("10.0.0.0", 8, 20, "O E2");
        match st.apply("TYPES", &r, &RouteAttrs::default(), &env) {
            RouteMapAction::Permit(out, attrs) => {
                assert_eq!(attrs.metric_type, Some(2));
                assert_eq!(out.metric, 15);
            }
            RouteMapAction::Deny => panic!("expected permit"),
        }
        // O E1 is not type-2.
        assert_eq!(
            st.apply("TYPES", &route("10.0.0.0", 8, 20, "O E1"), &RouteAttrs::default(), &env),
            RouteMapAction::Deny
        );
        // MetricAdd saturates at zero.
        let mut st2 = RouteMapState::new();
        let mut map2 = RouteMap::new("SAT");
        let mut c2 = RouteMapClause::new(10, true);
        c2.sets.push(RouteMapSet::MetricAdd(-100));
        map2.add_clause(c2);
        st2.add_map(map2);
        match st2.apply("SAT", &route("10.0.0.0", 8, 3, "O"), &RouteAttrs::default(), &env) {
            RouteMapAction::Permit(out, _) => assert_eq!(out.metric, 0),
            RouteMapAction::Deny => panic!("expected permit"),
        }
        // RouteType mapping sanity.
        assert!(RouteType::Internal.matches_code("O"));
        assert!(RouteType::Internal.matches_code("O IA"));
        assert!(RouteType::Local.matches_code("C"));
        assert!(RouteType::Local.matches_code("S"));
        assert!(RouteType::External.matches_code("B"));
        assert!(!RouteType::Level1.matches_code("i"), "no level info in RouteUpdate");
        assert!(!RouteType::Level2.matches_code("i"));
    }

    #[test]
    fn route_map_save_and_show_lines() {
        let (st, _) = state_with_simple_map();
        let saved = st.save_lines();
        assert!(saved.iter().any(|l| l == "route-map RM permit 10"));
        assert!(saved
            .iter()
            .any(|l| l == " match ip address prefix-list PL1"));
        assert!(saved.iter().any(|l| l == " set metric 100"));
        assert!(saved.iter().any(|l| l == " set tag 7"));
        assert!(saved.iter().any(|l| l == "route-map RM deny 20"));
        let shown = st.show_lines();
        assert!(shown
            .iter()
            .any(|l| l == "route-map RM, permit, sequence 10"));
        assert!(shown.iter().any(|l| l.contains("Match clauses:")));
    }

    #[test]
    fn route_map_clause_replace_and_remove() {
        let mut map = RouteMap::new("M");
        map.add_clause(RouteMapClause::new(10, true));
        map.add_clause(RouteMapClause::new(20, false));
        assert_eq!(map.clauses.len(), 2);
        // Same seq replaces.
        let mut repl = RouteMapClause::new(10, false);
        repl.sets.push(RouteMapSet::Tag(1));
        map.add_clause(repl);
        assert_eq!(map.clauses.len(), 2);
        assert!(!map.clauses[0].permit);
        assert!(map.remove_clause(20));
        assert!(!map.remove_clause(20));
        assert_eq!(map.clauses.len(), 1);
    }
}
