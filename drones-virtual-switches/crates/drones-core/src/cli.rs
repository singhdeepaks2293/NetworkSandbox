//! CLI session: modes, prompts, abbreviation matching, `?` help, pipes.
//!
//! The matcher implements the vendor abbreviation rules from the research
//! files: a token is accepted iff it is a unique prefix (or exact match) of
//! a keyword at that position; ambiguous abbreviations and unknown tokens
//! produce the flavour's exact error strings.

use std::sync::{Arc, Mutex};

use crate::commands::{command_table, CmdDef};
use crate::flavour::Flavour;
use crate::state::RouterState;

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Mode {
    UserExec,
    PrivExec,
    Global,
    Iface(String),
    Subif(String),
    RouterOspf(u32),
    RouterBgp(u32),
    RouterBgpAf(u32),
    RouterBgpVrf(u32, String),
    Acl(String),
    StdAcl(String),
    ExtAcl(String),
    Vrf(String),
    VrfAf(String),
    Line(String),
    MgmtSsh,
    Role(String),
    NatPool(String),
}

impl Mode {
    pub fn is_config(&self) -> bool {
        !matches!(self, Mode::UserExec | Mode::PrivExec)
    }

    /// Parent mode for `exit`.
    pub fn parent(&self) -> Mode {
        match self {
            Mode::UserExec => Mode::UserExec,
            Mode::PrivExec => Mode::UserExec,
            Mode::Global => Mode::PrivExec,
            Mode::Iface(_) | Mode::Subif(_) => Mode::Global,
            Mode::RouterOspf(_) | Mode::RouterBgp(_) => Mode::Global,
            Mode::RouterBgpAf(asn) => Mode::RouterBgp(*asn),
            Mode::RouterBgpVrf(asn, _) => Mode::RouterBgp(*asn),
            Mode::Acl(_) | Mode::StdAcl(_) | Mode::ExtAcl(_) => Mode::Global,
            Mode::Vrf(_) => Mode::Global,
            Mode::VrfAf(name) => Mode::Vrf(name.clone()),
            Mode::Line(_) => Mode::Global,
            Mode::MgmtSsh => Mode::Global,
            Mode::Role(_) => Mode::Global,
            Mode::NatPool(_) => Mode::Global,
        }
    }

    /// Short mode key used by the command table's mode masks.
    pub fn kind(&self) -> ModeKind {
        match self {
            Mode::UserExec => ModeKind::UserExec,
            Mode::PrivExec => ModeKind::PrivExec,
            Mode::Global => ModeKind::Global,
            Mode::Iface(_) | Mode::Subif(_) => ModeKind::Iface,
            Mode::RouterOspf(_) => ModeKind::RouterOspf,
            Mode::RouterBgp(_) => ModeKind::RouterBgp,
            Mode::RouterBgpAf(_) => ModeKind::RouterBgpAf,
            Mode::RouterBgpVrf(_, _) => ModeKind::RouterBgpVrf,
            Mode::Acl(_) | Mode::StdAcl(_) | Mode::ExtAcl(_) => ModeKind::Acl,
            Mode::Vrf(_) => ModeKind::Vrf,
            Mode::VrfAf(_) => ModeKind::VrfAf,
            Mode::Line(_) => ModeKind::Line,
            Mode::MgmtSsh => ModeKind::MgmtSsh,
            Mode::Role(_) => ModeKind::Role,
            Mode::NatPool(_) => ModeKind::NatPool,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ModeKind {
    UserExec,
    PrivExec,
    Global,
    Iface,
    RouterOspf,
    RouterBgp,
    RouterBgpAf,
    RouterBgpVrf,
    Acl,
    Vrf,
    VrfAf,
    Line,
    MgmtSsh,
    Role,
    NatPool,
}

/// Bitmask of modes a command is available in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ModeMask(pub u16);

impl ModeMask {
    pub const USER_EXEC: ModeMask = ModeMask(1 << 0);
    pub const PRIV_EXEC: ModeMask = ModeMask(1 << 1);
    pub const GLOBAL: ModeMask = ModeMask(1 << 2);
    pub const IFACE: ModeMask = ModeMask(1 << 3);
    pub const ROUTER_OSPF: ModeMask = ModeMask(1 << 4);
    pub const ROUTER_BGP: ModeMask = ModeMask(1 << 5);
    pub const ACL: ModeMask = ModeMask(1 << 6);
    pub const VRF: ModeMask = ModeMask(1 << 7);
    pub const LINE: ModeMask = ModeMask(1 << 8);
    pub const MGMT_SSH: ModeMask = ModeMask(1 << 9);
    pub const ROLE: ModeMask = ModeMask(1 << 10);
    pub const NAT_POOL: ModeMask = ModeMask(1 << 11);
    pub const ROUTER_BGP_AF: ModeMask = ModeMask(1 << 12);
    pub const ROUTER_BGP_VRF: ModeMask = ModeMask(1 << 13);
    pub const VRF_AF: ModeMask = ModeMask(1 << 14);
    pub const EXEC: ModeMask = ModeMask((1 << 0) | (1 << 1));
    pub const ALL_CONFIG: ModeMask = ModeMask(
        (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6) | (1 << 7) | (1 << 8) | (1 << 9)
            | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14),
    );

    pub fn contains(&self, kind: ModeKind) -> bool {
        let bit = match kind {
            ModeKind::UserExec => 1 << 0,
            ModeKind::PrivExec => 1 << 1,
            ModeKind::Global => 1 << 2,
            ModeKind::Iface => 1 << 3,
            ModeKind::RouterOspf => 1 << 4,
            ModeKind::RouterBgp => 1 << 5,
            ModeKind::Acl => 1 << 6,
            ModeKind::Vrf => 1 << 7,
            ModeKind::Line => 1 << 8,
            ModeKind::MgmtSsh => 1 << 9,
            ModeKind::Role => 1 << 10,
            ModeKind::NatPool => 1 << 11,
            ModeKind::RouterBgpAf => 1 << 12,
            ModeKind::RouterBgpVrf => 1 << 13,
            ModeKind::VrfAf => 1 << 14,
        };
        self.0 & bit != 0
    }
}

impl std::ops::BitOr for ModeMask {
    type Output = ModeMask;
    fn bitor(self, rhs: ModeMask) -> ModeMask {
        ModeMask(self.0 | rhs.0)
    }
}

/// Arguments handed to a command handler.
pub struct CmdArgs {
    /// Tokens after the matched command pattern (arguments).
    pub args: Vec<String>,
    /// `no <command>` form.
    pub negated: bool,
    /// The full input line as typed (for error rendering).
    pub raw: String,
}

pub struct CliSession {
    pub state: Arc<Mutex<RouterState>>,
    pub flavour: Flavour,
    pub mode: Mode,
    pub privilege: u8, // 1 = user EXEC, 15 = privileged EXEC
    pub history: Vec<String>,
    pub term_length: usize, // 0 = no paging
    pub term_width: usize,  // 0 = vendor default (80 columns)
    pub closed: bool,
    pub username: String,
    /// `enable` was typed while an enable secret is set; the next line is
    /// the password (never echoed, never recorded in history).
    pub awaiting_enable: bool,
}

impl CliSession {
    pub fn new(state: Arc<Mutex<RouterState>>, flavour: Flavour, username: &str) -> CliSession {
        CliSession {
            state,
            flavour,
            mode: Mode::UserExec,
            privilege: 1,
            history: Vec::new(),
            term_length: 24,
            term_width: 80,
            closed: false,
            username: username.to_string(),
            awaiting_enable: false,
        }
    }

    pub fn hostname(&self) -> String {
        self.state.lock().unwrap().config.hostname.clone()
    }

    pub fn prompt(&self) -> String {
        let hostname = self.hostname();
        self.flavour.prompt(&hostname, &self.mode)
    }

    pub fn banner(&self) -> String {
        let mut out = String::new();
        match self.flavour {
            Flavour::Eos => {
                out.push_str(&format!("Drones {}\n", self.flavour.model()));
                out.push_str(&format!(
                    "Drones {} 1.0.0 (lab build)\n",
                    self.flavour.display()
                ));
            }
            Flavour::Iosxe => {
                out.push_str(&format!(
                    "Drones {} Software, Version 1.0.0\n",
                    self.flavour.display()
                ));
                out.push_str(&format!(
                    "Drones IOS Software [Drones], {} Software (DRN9300-DRONES-M), Version 1.0.0\n",
                    self.flavour.model()
                ));
            }
        }
        out.push_str("Drones virtual router — lab use only. No real device.\n");
        out
    }

    /// Handle one input line. Returns output text (without the prompt).
    /// `do` and `no` prefixes, `?` help, pipes and mode transitions are
    /// handled here; everything else goes through the command table.
    pub fn handle_line(&mut self, line: &str) -> String {
        let raw = line.trim_end_matches(['\r', '\n']).to_string();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        // Enable-password prompt: the line is a password, not a command.
        if self.awaiting_enable {
            self.awaiting_enable = false;
            let ok = {
                let g = self.state.lock().unwrap();
                let stored = g
                    .config
                    .enable_secret
                    .clone()
                    .or_else(|| g.config.enable_password.clone());
                match stored {
                    Some(h) => crate::model::verify_secret(&h, trimmed),
                    None => true,
                }
            };
            if ok {
                self.privilege = 15;
                self.mode = Mode::PrivExec;
                return String::new();
            }
            // Failure text is Drones wording, not a vendor-documented string.
            return "% Access denied\n".to_string();
        }
        self.history.push(trimmed.to_string());
        if self.history.len() > 100 {
            self.history.remove(0);
        }

        // `?` help (never executes).
        if trimmed.ends_with('?') {
            return self.handle_help(trimmed);
        }

        // Split off a pipe filter: `cmd | include foo`.
        let (cmd_part, pipe) = split_pipe(trimmed);

        let mut tokens: Vec<String> = cmd_part
            .split_whitespace()
            .map(|t| t.to_string())
            .collect();
        if tokens.is_empty() {
            return String::new();
        }

        // `do <exec-cmd>` from any config mode.
        let mut exec_mode = false;
        if self.mode.is_config() && tokens[0].eq_ignore_ascii_case("do") {
            tokens.remove(0);
            exec_mode = true;
            if tokens.is_empty() {
                return self.flavour.err_incomplete();
            }
        }
        // `no <cmd>` in config modes.
        let mut negated = false;
        if self.mode.is_config() && tokens[0].eq_ignore_ascii_case("no") {
            tokens.remove(0);
            negated = true;
            if tokens.is_empty() {
                return self.flavour.err_incomplete();
            }
        }

        let table = command_table(self.flavour);
        let mode_for_match = if exec_mode {
            Mode::PrivExec
        } else {
            self.mode.clone()
        };
        let result = match_command(&table, &mode_for_match, self.privilege, &tokens);
        let mut out = match result {
            Match::Exec(def, args) => {
                let cargs = CmdArgs {
                    args,
                    negated,
                    raw: raw.clone(),
                };
                (def.handler)(self, &cargs)
            }
            Match::Ambiguous => self.flavour.err_ambiguous(cmd_part),
            Match::Invalid { pos } => {
                let col = token_start_col(&tokens, pos);
                self.flavour.err_invalid(cmd_part, col)
            }
            Match::Incomplete => self.flavour.err_incomplete(),
            Match::NotSupported { pos } => {
                let col = token_start_col(&tokens, pos);
                self.flavour.err_not_supported(cmd_part, col)
            }
        };
        if let Some(p) = pipe {
            out = apply_pipe(&out, &p);
        }
        out
    }

    /// `?` help handling. `line` ends with '?'.
    fn handle_help(&mut self, line: &str) -> String {
        let body = &line[..line.len() - 1]; // strip '?'
        let table = command_table(self.flavour);
        // Space before '?' => next-keyword help; attached '?' => completion.
        let (prefix_tokens, partial) = if body.ends_with(' ') || body.is_empty() {
            let toks: Vec<String> = body
                .split_whitespace()
                .map(|t| t.to_string())
                .collect();
            (toks, None)
        } else {
            let mut toks: Vec<String> = body
                .split_whitespace()
                .map(|t| t.to_string())
                .collect();
            let partial = toks.pop();
            (toks, partial)
        };
        let mut lines: Vec<(String, String)> = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        let mut full_match = false;
        for def in &table {
            if !def.modes.contains(self.mode.kind()) {
                continue;
            }
            if self.privilege < def.min_priv {
                continue;
            }
            // The def must match all prefix tokens.
            if !prefix_matches_def(def, &prefix_tokens) {
                continue;
            }
            if prefix_tokens.len() == def.tokens.len() {
                full_match = true;
                continue;
            }
            if prefix_tokens.len() > def.tokens.len() {
                continue;
            }
            let next = def.tokens[prefix_tokens.len()];
            if let Some(part) = &partial {
                if !next.to_ascii_lowercase().starts_with(&part.to_ascii_lowercase()) {
                    continue;
                }
                // For attached '?', also require the partial to be a prefix
                // of the keyword (placeholders never complete).
                if next.starts_with('<') {
                    continue;
                }
            }
            if next.starts_with('<') {
                let label = next.to_string();
                if !seen.contains(&label) {
                    seen.push(label.clone());
                    lines.push((label, def.help.to_string()));
                }
            } else if !seen.contains(&next.to_string()) {
                seen.push(next.to_string());
                lines.push((next.to_string(), def.help.to_string()));
            }
        }
        lines.sort_by(|a, b| a.0.cmp(&b.0));
        let mut out = String::new();
        if full_match {
            out.push_str("  <cr>\n");
        }
        for (tok, help) in lines {
            out.push_str(&format!("  {:<28}{}\n", tok, help));
        }
        out.trim_end_matches('\n').to_string()
    }
}

/// Does `def` match all of `prefix` (keyword prefix rules, placeholders
/// match anything)? A trailing "<...>" consumes any number of tokens.
/// Whether a placeholder pattern token accepts a user token. This keeps
/// same-length defs distinguishable (e.g. `ip route <prefix> <ip> <int>`
/// vs `ip route <ip> <ip> <ip>`): `<int>` only matches digits, `<ip>` only
/// a dotted quad, `<prefix>` an IP or CIDR.
fn placeholder_matches(pat: &str, tok: &str) -> bool {
    match pat {
        "<int>" => !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()),
        "<ip>" => tok.parse::<std::net::Ipv4Addr>().is_ok(),
        "<prefix>" => crate::net::parse_prefix(tok).is_some(),
        // Names (interfaces, VRFs, ACLs, hostnames) are never dotted quads;
        // rejecting them keeps `ip route <prefix> <ip>` distinct from
        // `ip route <prefix> <name>` (interface next-hop).
        "<name>" => !tok.is_empty() && tok.parse::<std::net::Ipv4Addr>().is_err(),
        _ => !tok.is_empty(), // <word>, <...> and friends
    }
}

fn prefix_matches_def(def: &CmdDef, prefix: &[String]) -> bool {
    let has_rest = def.tokens.last() == Some(&"<...>");
    let eff_len = if has_rest {
        def.tokens.len() - 1
    } else {
        def.tokens.len()
    };
    if !has_rest && prefix.len() > def.tokens.len() {
        return false;
    }
    let n = prefix.len().min(eff_len);
    for (i, tok) in prefix.iter().enumerate().take(n) {
        let pat = def.tokens[i];
        if pat.starts_with('<') {
            if !placeholder_matches(pat, tok) {
                return false;
            }
            continue;
        }
        if !(pat.eq_ignore_ascii_case(tok)
            || pat.to_ascii_lowercase().starts_with(&tok.to_ascii_lowercase()))
        {
            return false;
        }
    }
    true
}

pub enum Match<'a> {
    Exec(&'a CmdDef, Vec<String>),
    Ambiguous,
    Invalid { pos: usize },
    Incomplete,
    NotSupported { pos: usize },
}

/// Match input tokens against the command table.
pub fn match_command<'a>(
    table: &'a [CmdDef],
    mode: &Mode,
    privilege: u8,
    tokens: &[String],
) -> Match<'a> {
    let kind = mode.kind();
    // Candidates available in this mode at this privilege level.
    let cands: Vec<&CmdDef> = table
        .iter()
        .filter(|d| d.modes.contains(kind) && privilege >= d.min_priv)
        .collect();

    // 1. Full matches.
    let mut full: Vec<(&CmdDef, Vec<String>)> = Vec::new();
    for def in &cands {
        // A trailing "<...>" pattern token consumes the rest of the line.
        let has_rest = def.tokens.last() == Some(&"<...>");
        if has_rest {
            if tokens.len() < def.tokens.len() - 1 {
                continue;
            }
        } else if def.tokens.len() != tokens.len() {
            continue;
        }
        let mut args = Vec::new();
        let mut ok = true;
        for (i, tok) in tokens.iter().enumerate() {
            if i >= def.tokens.len() {
                break;
            }
            let pat = def.tokens[i];
            if pat == "<...>" {
                args.push(tokens[i..].join(" "));
                break;
            }
            if pat.starts_with('<') {
                if placeholder_matches(pat, tok) {
                    args.push(tok.clone());
                } else {
                    ok = false;
                    break;
                }
            } else if pat.eq_ignore_ascii_case(tok)
                || pat.to_ascii_lowercase().starts_with(&tok.to_ascii_lowercase())
            {
                // keyword: exact or unique-prefix handled below via
                // ambiguity check; record as matched here.
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            full.push((def, args));
        }
    }
    if !full.is_empty() {
        // Disambiguate by literal-keyword score: a def whose keywords all
        // matched literally beats one that matched via a placeholder or
        // abbreviation (e.g. `aaa new-model` beats `aaa <...>`,
        // `show interfaces status` beats `show interfaces <name>`). A tie
        // between distinct defs is genuinely ambiguous (`con` ->
        // connect/configure, `show con` -> configuration/controllers)
        // and must not silently pick one.
        let score = |def: &&CmdDef| {
            def.tokens
                .iter()
                .zip(tokens.iter())
                .filter(|(p, t)| !p.starts_with('<') && p.eq_ignore_ascii_case(t))
                .count()
        };
        let max = full.iter().map(|(def, _)| score(def)).max().unwrap_or(0);
        let mut best: Vec<(&CmdDef, Vec<String>)> = full
            .iter()
            .filter(|(def, _)| score(def) == max)
            .cloned()
            .collect();
        best.dedup_by(|a, b| std::ptr::eq(a.0, b.0));
        if best.len() != 1 {
            return Match::Ambiguous;
        }
        let (def, args) = best.into_iter().next().unwrap();
        // A full match that is also a NOT IMPLEMENTED stub reports it.
        if def.not_implemented {
            return Match::NotSupported { pos: 0 };
        }
        return Match::Exec(def, args);
    }

    // 2. Ambiguity: at the first position where the token is a proper
    // prefix of 2+ distinct keywords among defs matching so far.
    for pos in 0..tokens.len() {
        let mut keywords: Vec<&str> = Vec::new();
        let mut any_placeholder = false;
        for def in &cands {
            // A trailing "<...>" matches any token at/after its position.
            if def.tokens.last() == Some(&"<...>") && pos >= def.tokens.len() - 1 {
                if prefix_matches_def(def, &tokens[..def.tokens.len() - 1]) {
                    any_placeholder = true;
                }
                continue;
            }
            if def.tokens.len() <= pos {
                continue;
            }
            if !prefix_matches_def(def, &tokens[..pos]) {
                continue;
            }
            let pat = def.tokens[pos];
            if pat.starts_with('<') {
                any_placeholder = true;
                continue;
            }
            if pat.eq_ignore_ascii_case(&tokens[pos]) {
                // Exact match wins at this position: not ambiguous.
                keywords.clear();
                keywords.push(pat);
                break;
            }
            if pat
                .to_ascii_lowercase()
                .starts_with(&tokens[pos].to_ascii_lowercase())
                && !keywords.contains(&pat)
            {
                keywords.push(pat);
            }
        }
        if keywords.len() > 1 {
            return Match::Ambiguous;
        }
        if keywords.len() == 1 && any_placeholder {
            // One keyword prefix-match + a placeholder: keyword wins.
            continue;
        }
        if keywords.is_empty() && !any_placeholder {
            // Nothing matches at this position.
            return Match::Invalid { pos };
        }
        if keywords.is_empty() && any_placeholder {
            continue;
        }
    }

    // 3. Prefix matches (incomplete) vs invalid.
    let mut any_prefix = false;
    let mut furthest = 0usize;
    for def in &cands {
        if def.tokens.len() <= tokens.len() {
            continue;
        }
        if prefix_matches_def(def, tokens) {
            any_prefix = true;
            furthest = furthest.max(tokens.len());
        } else {
            // How far does this def match?
            let mut n = 0;
            for (i, tok) in tokens.iter().enumerate() {
                if i >= def.tokens.len() {
                    break;
                }
                let pat = def.tokens[i];
                if pat.starts_with('<') {
                    if placeholder_matches(pat, tok) {
                        n = i + 1;
                    } else {
                        break;
                    }
                } else if pat.eq_ignore_ascii_case(tok)
                    || pat.to_ascii_lowercase().starts_with(&tok.to_ascii_lowercase())
                {
                    n = i + 1;
                } else {
                    break;
                }
            }
            furthest = furthest.max(n);
        }
    }
    if any_prefix {
        return Match::Incomplete;
    }
    // Invalid at the furthest matched position (first failing token).
    let _ = furthest;
    // Find the first position where no candidate matches.
    for pos in 0..tokens.len() {
        let mut ok = false;
        for def in &cands {
            if def.tokens.last() == Some(&"<...>") && pos >= def.tokens.len() - 1 {
                if prefix_matches_def(def, &tokens[..def.tokens.len() - 1]) {
                    ok = true;
                    break;
                }
                continue;
            }
            if def.tokens.len() <= pos {
                continue;
            }
            if !prefix_matches_def(def, &tokens[..pos]) {
                continue;
            }
            let pat = def.tokens[pos];
            if pat.starts_with('<')
                || pat.eq_ignore_ascii_case(&tokens[pos])
                || pat
                    .to_ascii_lowercase()
                    .starts_with(&tokens[pos].to_ascii_lowercase())
            {
                ok = true;
                break;
            }
        }
        if !ok {
            return Match::Invalid { pos };
        }
    }
    Match::Incomplete
}

/// Byte offset of the start of token `pos` within the joined token string.
pub fn token_start_col(tokens: &[String], pos: usize) -> usize {
    let mut col = 0;
    for (i, t) in tokens.iter().enumerate() {
        if i == pos {
            return col;
        }
        col += t.len() + 1;
    }
    col
}

pub struct PipeFilter {
    pub kind: PipeKind,
    pub pattern: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PipeKind {
    Include,
    Exclude,
    Begin,
    Section,
}

/// Split "cmd | include foo" into (cmd, filter).
pub fn split_pipe(line: &str) -> (&str, Option<PipeFilter>) {
    let Some(idx) = line.find('|') else {
        return (line, None);
    };
    let (cmd, rest) = line.split_at(idx);
    let rest = rest[1..].trim();
    let mut parts = rest.splitn(2, |c: char| c.is_whitespace());
    let kind = match parts.next().unwrap_or("").to_ascii_lowercase().as_str() {
        "include" => Some(PipeKind::Include),
        "exclude" => Some(PipeKind::Exclude),
        "begin" => Some(PipeKind::Begin),
        "section" => Some(PipeKind::Section),
        _ => None,
    };
    let pattern = parts.next().unwrap_or("").trim().to_string();
    match kind {
        Some(k) => (
            cmd.trim_end(),
            Some(PipeFilter {
                kind: k,
                pattern,
            }),
        ),
        None => (line, None),
    }
}

pub fn apply_pipe(output: &str, pipe: &PipeFilter) -> String {
    let lines: Vec<&str> = output.lines().collect();
    let out: Vec<&str> = match pipe.kind {
        PipeKind::Include => lines
            .into_iter()
            .filter(|l| l.contains(&pipe.pattern))
            .collect(),
        PipeKind::Exclude => lines
            .into_iter()
            .filter(|l| !l.contains(&pipe.pattern))
            .collect(),
        PipeKind::Begin => {
            let start = lines.iter().position(|l| l.contains(&pipe.pattern));
            match start {
                Some(i) => lines[i..].to_vec(),
                None => Vec::new(),
            }
        }
        PipeKind::Section => {
            let start = lines.iter().position(|l| l.contains(&pipe.pattern));
            match start {
                Some(i) => {
                    let end = lines
                        .iter()
                        .enumerate()
                        .skip(i + 1)
                        .find(|(_, l)| **l == "!" || l.starts_with("end"))
                        .map_or(lines.len(), |(j, _)| j);
                    lines[i..end].to_vec()
                }
                None => Vec::new(),
            }
        }
    };
    let mut s = out.join("\n");
    if !s.is_empty() {
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::command_table;
    use crate::flavour::Flavour;

    fn table() -> Vec<CmdDef> {
        command_table(Flavour::Iosxe)
    }

    #[test]
    fn abbreviation_matching() {
        let t = table();
        // `sh ip int br` -> show ip interface brief
        let toks: Vec<String> = ["sh", "ip", "int", "br"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        match match_command(&t, &Mode::PrivExec, 15, &toks) {
            Match::Exec(def, _) => assert!(def.tokens.contains(&"brief")),
            other => panic!("expected exec, got {:?}", std::mem::discriminant(&other)),
        }
        // `show con` -> ambiguous (configuration vs controllers)
        let toks: Vec<String> = ["show", "con"].iter().map(|s| s.to_string()).collect();
        assert!(matches!(
            match_command(&t, &Mode::PrivExec, 15, &toks),
            Match::Ambiguous
        ));
        // `show ip routex` -> invalid at token 2
        let toks: Vec<String> = ["show", "ip", "routex"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        match match_command(&t, &Mode::PrivExec, 15, &toks) {
            Match::Invalid { pos } => assert_eq!(pos, 2),
            other => panic!("expected invalid, got {:?}", std::mem::discriminant(&other)),
        }
        // `show ip route 10.0.0.0` -> incomplete
        let toks: Vec<String> = ["show", "ip", "route", "10.0.0.0"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(matches!(
            match_command(&t, &Mode::PrivExec, 15, &toks),
            Match::Incomplete
        ));
    }

    #[test]
    fn eos_ambiguity_con() {
        let t = command_table(Flavour::Eos);
        let toks: Vec<String> = ["con"].iter().map(|s| s.to_string()).collect();
        assert!(matches!(
            match_command(&t, &Mode::PrivExec, 15, &toks),
            Match::Ambiguous
        ));
    }
}
