//! FortiOS-style CLI session engine for the Drones firewall (DRN-FGT).
//!
//! Interaction model: FortiOS frame machine — `config <table>` /
//! `edit <key>` / `set <field> <values>` / `next` / `end` / `abort`,
//! plus `show`, `get`, `execute`, `diagnose`, `exit`. Edits are made
//! against a draft (copy-on-first-write); the draft is validated and
//! committed at `next`/`end`, discarded on `abort` or on a validation
//! failure (same semantics as the NetworkSandbox firewall reference).
//! Every successful commit persists the startup-config (FortiOS writes
//! changes to flash on `end`/`next` — there is no separate save command;
//! Netmiko's `save_config()` raises NotImplementedError for this reason).
//!
//! Abbreviation: smallest unambiguous prefix, per word (`g sy stat`).
//! `?` lists the commands available at the current level (Drones-produced
//! listing, labelled as such — the exact byte format is UNVERIFIED).
//! Pipes: `| grep [-i] [-f] <pattern>` only (FortiOS has no
//! include/exclude/begin/section pipes; do not invent them).

use std::str::FromStr;
use std::sync::{Arc, Mutex};

use crate::model::*;

// ---------------------------------------------------------------------------
// Tokenizer
// ---------------------------------------------------------------------------

/// Split a line into words; double quotes group words, `\"` escapes.
pub fn tokenize(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut has_cur = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                has_cur = true;
            }
            '\\' if in_quotes => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if has_cur || !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                    has_cur = false;
                }
            }
            c => {
                cur.push(c);
                has_cur = true;
            }
        }
    }
    if has_cur || !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Split a raw line on `|` pipes (outside quotes). Returns (command words,
/// optional grep spec).
fn split_pipe(line: &str) -> (Vec<String>, Option<Grep>) {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for c in line.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                cur.push(c);
            }
            '|' if !in_quotes => {
                parts.push(std::mem::take(&mut cur));
            }
            c => cur.push(c),
        }
    }
    parts.push(cur);
    let cmd = tokenize(&parts[0]);
    if parts.len() == 1 {
        return (cmd, None);
    }
    // Only `grep` is supported after a pipe.
    let gwords = tokenize(&parts[1]);
    if gwords.is_empty() || !"grep".starts_with(gwords[0].as_str()) {
        return (cmd, Some(Grep::Unsupported(parts[1].trim().to_string())));
    }
    let mut case_insensitive = false;
    let mut context = false;
    let mut pattern: Vec<String> = Vec::new();
    for w in &gwords[1..] {
        match w.as_str() {
            "-i" => case_insensitive = true,
            "-f" => context = true,
            _ => pattern.push(w.clone()),
        }
    }
    // `grep` with no pattern is a parse error at the pipe.
    if pattern.is_empty() {
        return (cmd, Some(Grep::Unsupported(parts[1].trim().to_string())));
    }
    // Abbreviation: `grep` itself may be abbreviated (`gr`, `gre`) — the
    // starts_with check above already allows that.
    (
        cmd,
        Some(Grep::Filter {
            pattern: pattern.join(" "),
            case_insensitive,
            context,
        }),
    )
}

#[derive(Debug)]
enum Grep {
    Filter {
        pattern: String,
        case_insensitive: bool,
        context: bool,
    },
    Unsupported(String),
}

fn apply_grep(out: &str, grep: &Grep) -> String {
    match grep {
        Grep::Unsupported(what) => {
            format!(
                "command parse error before '{}'\nCommand fail. Return code -61\n",
                what
            )
        }
        Grep::Filter {
            pattern,
            case_insensitive,
            context,
        } => {
            let lines: Vec<&str> = out.lines().collect();
            let matches = |l: &str| {
                if *case_insensitive {
                    l.to_ascii_lowercase()
                        .contains(&pattern.to_ascii_lowercase())
                } else {
                    l.contains(pattern.as_str())
                }
            };
            let mut keep = vec![false; lines.len()];
            for (i, l) in lines.iter().enumerate() {
                if matches(l) {
                    keep[i] = true;
                    if *context {
                        if i > 0 {
                            keep[i - 1] = true;
                        }
                        if i + 1 < lines.len() {
                            keep[i + 1] = true;
                        }
                    }
                }
            }
            let mut res = String::new();
            for (i, l) in lines.iter().enumerate() {
                if keep[i] {
                    res.push_str(l);
                    res.push('\n');
                }
            }
            res
        }
    }
}

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Frame {
    Table {
        path: &'static str,
    },
    Edit {
        path: &'static str,
        key: String,
    },
    SubTable {
        path: &'static str,
        key: String,
        sub: &'static str,
    },
    SubEdit {
        path: &'static str,
        key: String,
        sub: &'static str,
        subkey: String,
    },
}

/// A draft entry being edited (entry + the table it belongs to).
#[derive(Clone, Debug)]
struct Draft {
    path: &'static str,
    entry: Entry,
}

pub struct FgtSession {
    pub state: Arc<Mutex<FgtState>>,
    pub username: String,
    frames: Vec<Frame>,
    /// Draft for the current Table (singleton) or Edit frame.
    draft: Option<Draft>,
    /// Draft for the current SubEdit frame.
    sub_draft: Option<Entry>,
    pub closed: bool,
}

const ROOT_COMMANDS: &[&str] = &[
    "config", "diagnose", "execute", "exit", "get", "show", "tree",
];
const TABLE_COMMANDS: &[&str] = &["delete", "edit", "end", "abort", "show", "get"];
const EDIT_COMMANDS: &[&str] = &[
    "set", "unset", "next", "end", "abort", "show", "get", "config",
];
const SUBTABLE_COMMANDS: &[&str] = &["edit", "delete", "end", "abort", "show"];

/// Resolve one word against candidates by smallest unambiguous prefix.
fn resolve_word<'a>(word: &str, candidates: &[&'a str]) -> Result<&'a str, String> {
    if let Some(hit) = candidates.iter().find(|c| **c == word) {
        return Ok(hit);
    }
    let mut hits: Vec<&str> = candidates
        .iter()
        .copied()
        .filter(|c| c.starts_with(word))
        .collect();
    hits.sort_unstable();
    hits.dedup();
    match hits.len() {
        1 => Ok(hits[0]),
        0 => Err(parse_error(word)),
        _ => Err(format!(
            "command parse error before '{}'\nCommand fail. Return code -61",
            word
        )),
    }
}

/// Resolve a `config`/`get`/`show` path (e.g. `system interface`,
/// `firewall service custom`) with per-segment abbreviation. Returns the
/// canonical table path.
fn resolve_table_path(words: &[String]) -> Result<&'static str, String> {
    if words.is_empty() {
        return Err(parse_error(""));
    }
    let specs = table_specs();
    let firsts: Vec<&str> = specs
        .iter()
        .map(|s| s.path.split(' ').next().unwrap())
        .collect();
    let first = resolve_word(&words[0], &firsts)?;
    let mut candidates: Vec<&TableSpec> = specs
        .iter()
        .filter(|s| s.path.split(' ').next().unwrap() == first)
        .collect();
    for (idx, w) in words.iter().enumerate().skip(1) {
        let segs: Vec<&str> = candidates
            .iter()
            .filter_map(|s| s.path.split(' ').nth(idx))
            .collect();
        if segs.is_empty() {
            return Err(parse_error(w));
        }
        let seg = resolve_word(w, &segs)?;
        candidates.retain(|s| s.path.split(' ').nth(idx) == Some(seg));
        if candidates.is_empty() {
            return Err(parse_error(w));
        }
    }
    let exact: Vec<&&TableSpec> = candidates
        .iter()
        .filter(|s| s.path.split(' ').count() == words.len())
        .collect();
    match exact.len() {
        1 => Ok(exact[0].path),
        _ => Err(parse_error(words.last().map(|s| s.as_str()).unwrap_or(""))),
    }
}

/// Look up a table spec by canonical path.
fn spec_for(path: &str) -> TableSpec {
    table_specs().into_iter().find(|s| s.path == path).unwrap()
}

fn fail_msg(msg: &str) -> String {
    format!("Command fail. {}", msg)
}

impl FgtSession {
    pub fn new(state: Arc<Mutex<FgtState>>, username: &str) -> Self {
        FgtSession {
            state,
            username: username.to_string(),
            frames: Vec::new(),
            draft: None,
            sub_draft: None,
            closed: false,
        }
    }

    /// Ctrl-Z: drop all frames and drafts, back to root.
    pub fn reset_to_root(&mut self) {
        self.discard_all();
    }

    pub fn banner(&self) -> String {
        "Welcome!".to_string()
    }

    pub fn prompt(&self) -> String {
        let hostname = self.state.lock().unwrap().hostname();
        match self.frames.last() {
            None => format!("{} #", hostname),
            Some(Frame::Table { path }) => {
                let spec = table_specs().into_iter().find(|s| s.path == *path).unwrap();
                format!("{} ({}) #", hostname, spec.short)
            }
            Some(Frame::Edit { key, .. }) => format!("{} ({}) #", hostname, key),
            Some(Frame::SubTable { sub, .. }) => format!("{} ({}) #", hostname, sub),
            Some(Frame::SubEdit { subkey, .. }) => format!("{} ({}) #", hostname, subkey),
        }
    }

    /// Persist the current state to `<data-dir>/startup-config`
    /// (FortiOS writes changes to flash on commit).
    fn persist(&self) {
        let st = self.state.lock().unwrap();
        let text = st.render_full(true);
        let path = st.data_dir.join("startup-config");
        let _ = std::fs::write(path, text);
    }

    // -- frame helpers -----------------------------------------------------

    fn current_table(&self) -> Option<&'static str> {
        match self.frames.last() {
            Some(Frame::Table { path }) => Some(*path),
            Some(Frame::Edit { path, .. }) => Some(*path),
            Some(Frame::SubTable { path, .. }) => Some(*path),
            Some(Frame::SubEdit { path, .. }) => Some(*path),
            None => None,
        }
    }

    /// Commit the current draft (edit or singleton table) into state.
    /// On validation failure the draft is discarded and the error returned.
    fn commit_draft(&mut self) -> Result<(), String> {
        if let Some(draft) = self.draft.take() {
            let st = self.state.lock().unwrap();
            st.validate_entry(draft.path, &draft.entry)?;
            drop(st);
            let mut st = self.state.lock().unwrap();
            st.table_mut(draft.path).upsert(draft.entry);
            drop(st);
            self.persist();
        }
        Ok(())
    }

    /// Commit the current sub-table draft.
    fn commit_sub_draft(&mut self) -> Result<(), String> {
        if let Some(entry) = self.sub_draft.take() {
            let (path, key, sub) = match self.frames.last() {
                Some(Frame::SubEdit { path, key, sub, .. }) => (*path, key.clone(), *sub),
                _ => return Ok(()),
            };
            // Sub-table validation: `match` needs server-name + group-name;
            // `secondaryip` needs ip.
            match sub {
                "match" => {
                    if entry.get("server-name").is_none() || entry.get("group-name").is_none() {
                        return Err(value_error("server-name"));
                    }
                }
                "secondaryip" if entry.get("ip").is_none() => {
                    return Err(value_error("ip"));
                }
                _ => {}
            }
            let mut st = self.state.lock().unwrap();
            st.sub_tables.insert(
                (path.to_string(), key, sub.to_string(), entry.key.clone()),
                entry,
            );
            drop(st);
            self.persist();
        }
        Ok(())
    }

    fn discard_all(&mut self) {
        self.draft = None;
        self.sub_draft = None;
        self.frames.clear();
    }

    // -- main entry point ---------------------------------------------------

    pub fn handle_line(&mut self, line: &str) -> String {
        let line = line.trim();
        if line.is_empty() {
            return String::new();
        }
        if line == "?" {
            return self.help();
        }
        let (words, grep) = split_pipe(line);
        if words.is_empty() {
            return String::new();
        }
        // Pipes (`| grep`) apply to get/show/diagnose output only.
        // `execute | grep` is UNVERIFIED: honest error, and the command
        // itself is not run through the pipe path.
        let piped = grep.is_some();
        if piped {
            let first = words[0].as_str();
            let verb = resolve_word(first, &all_verbs()).unwrap_or("");
            if verb == "execute" {
                return not_implemented("pipe on execute output");
            }
            if verb != "get" && verb != "show" && verb != "diagnose" {
                return parse_error("|");
            }
        }
        let out = self.dispatch(&words);
        match grep {
            Some(g) => apply_grep(&out, &g),
            None => out,
        }
    }

    fn dispatch(&mut self, words: &[String]) -> String {
        // `?` after a partial word lists completions (Drones: same help).
        if words.last().map(|w| w == "?").unwrap_or(false) {
            return self.help();
        }
        let verb = match resolve_word(&words[0], &all_verbs()) {
            Ok(v) => v,
            Err(e) => return e,
        };
        match verb {
            "config" => self.cmd_config(&words[1..]),
            "edit" => self.cmd_edit(&words[1..]),
            "set" => self.cmd_set(&words[1..]),
            "unset" => self.cmd_unset(&words[1..]),
            "delete" => self.cmd_delete(&words[1..]),
            "next" => self.cmd_next(),
            "end" => self.cmd_end(),
            "abort" => {
                self.discard_all();
                String::new()
            }
            "show" => self.cmd_show(&words[1..]),
            "get" => self.cmd_get(&words[1..]),
            "execute" => self.cmd_execute(&words[1..]),
            "diagnose" => self.cmd_diagnose(&words[1..]),
            "exit" => {
                self.closed = true;
                String::new()
            }
            "tree" => not_implemented("tree command"),
            _ => parse_error(&words[0]),
        }
    }

    fn help(&self) -> String {
        match self.frames.last() {
            None => ROOT_COMMANDS.join("\n") + "\n",
            Some(Frame::Table { path }) => {
                let spec = table_specs().into_iter().find(|s| s.path == *path).unwrap();
                let mut cmds: Vec<String> = TABLE_COMMANDS.iter().map(|c| c.to_string()).collect();
                if spec.singleton {
                    cmds.push("set <field> <value>".to_string());
                    cmds.push("unset <field>".to_string());
                }
                cmds.join("\n") + "\n"
            }
            Some(Frame::Edit { path, .. }) => {
                let spec = table_specs().into_iter().find(|s| s.path == *path).unwrap();
                let mut cmds: Vec<String> = EDIT_COMMANDS.iter().map(|c| c.to_string()).collect();
                for f in spec.fields {
                    cmds.push(format!("set {}", f.name));
                }
                for sub in spec.sub_tables {
                    cmds.push(format!("config {}", sub.name));
                }
                cmds.join("\n") + "\n"
            }
            Some(Frame::SubTable { .. }) => SUBTABLE_COMMANDS.join("\n") + "\n",
            Some(Frame::SubEdit {
                path, key: _, sub, ..
            }) => {
                let spec = table_specs().into_iter().find(|s| s.path == *path).unwrap();
                let sub_spec = spec.sub_tables.iter().find(|t| t.name == *sub).unwrap();
                let mut cmds: Vec<String> =
                    vec!["next".into(), "end".into(), "abort".into(), "show".into()];
                for f in sub_spec.fields {
                    cmds.push(format!("set {}", f.name));
                }
                cmds.join("\n") + "\n"
            }
        }
    }

    // -- config / edit / set / unset / delete / next / end -----------------

    fn cmd_config(&mut self, args: &[String]) -> String {
        if args.is_empty() {
            return parse_error("config");
        }
        // `config global` exists only when VDOMs are enabled (Phase 1 is
        // single-VDOM): parse error, same as a real box without vdoms.
        if args[0] == "global" {
            return parse_error("global");
        }
        // Sub-table config inside an edit frame.
        if let Some(Frame::Edit { path, key }) = self.frames.last().cloned() {
            let spec = table_specs().into_iter().find(|s| s.path == path).unwrap();
            let names: Vec<&str> = spec.sub_tables.iter().map(|t| t.name).collect();
            if names.is_empty() {
                return parse_error(&args[0]);
            }
            match resolve_word(&args[0], &names) {
                Ok(sub) => {
                    self.frames.push(Frame::SubTable { path, key, sub });
                    return String::new();
                }
                Err(e) => return e,
            }
        }
        if !self.frames.is_empty() {
            // `config` while already in a table/edit frame is not valid
            // (except the sub-table case above).
            return parse_error(&args[0]);
        }
        match resolve_table_path(args) {
            Ok(path) => {
                let spec = spec_for(path);
                if spec.singleton {
                    // Singleton tables get a draft immediately.
                    let entry = self
                        .state
                        .lock()
                        .unwrap()
                        .table(path)
                        .entries
                        .first()
                        .cloned()
                        .unwrap_or_else(|| Entry::new(path.split(' ').next_back().unwrap()));
                    self.draft = Some(Draft { path, entry });
                }
                self.frames.push(Frame::Table { path });
                String::new()
            }
            Err(e) => e,
        }
    }

    fn cmd_edit(&mut self, args: &[String]) -> String {
        if args.len() != 1 {
            return parse_error(args.first().map(|s| s.as_str()).unwrap_or("edit"));
        }
        match self.frames.last().cloned() {
            Some(Frame::Table { path }) => {
                let spec = table_specs().into_iter().find(|s| s.path == path).unwrap();
                if spec.singleton {
                    return parse_error(&args[0]);
                }
                let key = args[0].clone();
                if spec.numeric_key {
                    let id: u32 = match key.parse() {
                        Ok(v) if v <= 4294967294 => v,
                        _ => return value_error(&key),
                    };
                    let key = if id == 0 {
                        self.state.lock().unwrap().next_policy_id().to_string()
                    } else {
                        id.to_string()
                    };
                    let entry = self
                        .state
                        .lock()
                        .unwrap()
                        .table(path)
                        .get(&key)
                        .cloned()
                        .unwrap_or_else(|| Entry::new(&key));
                    self.draft = Some(Draft { path, entry });
                    self.frames.push(Frame::Edit { path, key });
                    return String::new();
                }
                // Interfaces are platform-created: editing a nonexistent
                // one is a datasource error.
                if path == "system interface"
                    && self.state.lock().unwrap().table(path).get(&key).is_none()
                {
                    return datasource_error();
                }
                let entry = self
                    .state
                    .lock()
                    .unwrap()
                    .table(path)
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| Entry::new(&key));
                // TACACS+ table holds at most 10 servers.
                if path == "user tacacs+"
                    && self.state.lock().unwrap().table(path).get(&key).is_none()
                    && self.state.lock().unwrap().table(path).entries.len() >= 10
                {
                    return fail_msg("Table user tacacs+ allows at most 10 entries.");
                }
                self.draft = Some(Draft { path, entry });
                self.frames.push(Frame::Edit { path, key });
                String::new()
            }
            Some(Frame::SubTable { path, key, sub }) => {
                let subkey = args[0].clone();
                let entry = self
                    .state
                    .lock()
                    .unwrap()
                    .sub_tables
                    .get(&(
                        path.to_string(),
                        key.clone(),
                        sub.to_string(),
                        subkey.clone(),
                    ))
                    .cloned()
                    .unwrap_or_else(|| Entry::new(&subkey));
                self.sub_draft = Some(entry);
                self.frames.push(Frame::SubEdit {
                    path,
                    key,
                    sub,
                    subkey,
                });
                String::new()
            }
            _ => parse_error("edit"),
        }
    }

    fn cmd_set(&mut self, args: &[String]) -> String {
        if args.len() < 2 {
            return parse_error(args.first().map(|s| s.as_str()).unwrap_or("set"));
        }
        let field = args[0].clone();
        let values: Vec<String> = args[1..].to_vec();
        // Sub-edit frame.
        if let Some(Frame::SubEdit { path, sub, .. }) = self.frames.last() {
            let spec = table_specs().into_iter().find(|s| s.path == *path).unwrap();
            let sub_spec = match spec.sub_tables.iter().find(|t| t.name == *sub) {
                Some(t) => t,
                None => return parse_error(&field),
            };
            let fspec = match sub_spec.fields.iter().find(|f| f.name == field) {
                Some(f) => f,
                None => return parse_error(&field),
            };
            let values = match validate_field(fspec, &values) {
                Ok(v) => v,
                Err(e) => return e,
            };
            if let Some(d) = self.sub_draft.as_mut() {
                d.set(&field, values);
                return String::new();
            }
            return parse_error("set");
        }
        // Edit / singleton-table frame.
        let path = match self.current_table() {
            Some(p) => p,
            None => return parse_error("set"),
        };
        let spec = table_specs().into_iter().find(|s| s.path == path).unwrap();
        // Unknown field in a known table: FortiOS 7.4 has no `set mode` /
        // `set baudrate` on system console (7.0 fields) — parse error.
        let fspec = match spec.field(&field) {
            Some(f) => f.clone(),
            None => return parse_error(&field),
        };
        // D3: `set status enable|disable` is accepted as an alias for
        // up|down on interfaces (sources conflict).
        let mut values = values;
        if path == "system interface" && field == "status" && values.len() == 1 {
            if values[0] == "enable" {
                values[0] = "up".to_string();
            } else if values[0] == "disable" {
                values[0] = "down".to_string();
            }
        }
        let values = match validate_field(&fspec, &values) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let draft = match self.draft.as_mut() {
            Some(d) if d.path == path => d,
            _ => return parse_error("set"),
        };
        // Secret fields: `ENC <hash>` stores verbatim (startup-config
        // reload); a clear value is hashed with a fresh salt.
        if matches!(fspec.kind, FieldKind::Secret) {
            if values.len() == 2 && values[0] == "ENC" {
                draft.entry.set(&field, vec![values[1].clone()]);
            } else {
                let salt = format!("{:x}", self.state.lock().unwrap().uptime_secs());
                let hash = drones_core::model::hash_secret(&salt, &values[0]);
                draft.entry.set(&field, vec![hash]);
            }
        } else {
            draft.entry.set(&field, values);
        }
        String::new()
    }

    fn cmd_unset(&mut self, args: &[String]) -> String {
        if args.len() != 1 {
            return parse_error(args.first().map(|s| s.as_str()).unwrap_or("unset"));
        }
        if self.sub_draft.is_some() {
            if let Some(d) = self.sub_draft.as_mut() {
                d.unset(&args[0]);
                return String::new();
            }
        }
        match self.draft.as_mut() {
            Some(d) => {
                d.entry.unset(&args[0]);
                String::new()
            }
            None => parse_error("unset"),
        }
    }

    fn cmd_delete(&mut self, args: &[String]) -> String {
        if args.len() != 1 {
            return parse_error(args.first().map(|s| s.as_str()).unwrap_or("delete"));
        }
        let key = args[0].clone();
        match self.frames.last().cloned() {
            Some(Frame::Table { path }) => {
                let st = self.state.lock().unwrap();
                let entry = match st.table(path).get(&key) {
                    Some(e) => e.clone(),
                    None => return datasource_error(),
                };
                if entry.builtin {
                    return fail_msg(&format!("Built-in entry '{}' cannot be deleted.", key));
                }
                if path == "system interface" {
                    return fail_msg(&format!(
                        "Interface '{}' cannot be deleted (interfaces are created by the platform).",
                        key
                    ));
                }
                if let Some(referrer) = st.delete_references(path, &key) {
                    return format!(
                        "entry is referenced by {}\nCommand fail. Return code -3",
                        referrer
                    );
                }
                drop(st);
                let mut st = self.state.lock().unwrap();
                st.table_mut(path).remove(&key);
                drop(st);
                self.persist();
                String::new()
            }
            Some(Frame::SubTable {
                path,
                key: parent,
                sub,
            }) => {
                let mut st = self.state.lock().unwrap();
                if st
                    .sub_tables
                    .remove(&(path.to_string(), parent, sub.to_string(), key.clone()))
                    .is_none()
                {
                    return datasource_error();
                }
                drop(st);
                self.persist();
                String::new()
            }
            _ => parse_error("delete"),
        }
    }

    fn cmd_next(&mut self) -> String {
        match self.frames.last().cloned() {
            Some(Frame::SubEdit { .. }) => {
                if let Err(e) = self.commit_sub_draft() {
                    self.sub_draft = None;
                    self.frames.pop();
                    return e;
                }
                self.frames.pop();
                String::new()
            }
            Some(Frame::Edit { .. }) => {
                if let Err(e) = self.commit_draft() {
                    self.draft = None;
                    self.frames.pop();
                    return e;
                }
                self.frames.pop();
                String::new()
            }
            _ => fail_msg("'next' closes an entry opened with 'edit'"),
        }
    }

    fn cmd_end(&mut self) -> String {
        if self.frames.is_empty() {
            return parse_error("end");
        }
        // Commit sub-edit first, then the parent edit, then any singleton
        // table draft — innermost first, like the reference.
        if matches!(self.frames.last(), Some(Frame::SubEdit { .. })) {
            if let Err(e) = self.commit_sub_draft() {
                self.discard_all();
                return e;
            }
            self.frames.pop();
        }
        if matches!(self.frames.last(), Some(Frame::Edit { .. })) {
            if let Err(e) = self.commit_draft() {
                self.discard_all();
                return e;
            }
            self.frames.pop();
        }
        if matches!(self.frames.last(), Some(Frame::Table { .. })) {
            // Singleton table draft (console/global) commits here; keyed
            // tables have no draft at this level.
            if self.draft.is_some() {
                if let Err(e) = self.commit_draft() {
                    self.discard_all();
                    return e;
                }
            }
            self.frames.pop();
        }
        // Any remaining frames (shouldn't happen) are dropped.
        self.frames.clear();
        self.draft = None;
        self.sub_draft = None;
        String::new()
    }

    // -- show / get ----------------------------------------------------------

    fn cmd_show(&mut self, args: &[String]) -> String {
        let (full, rest) =
            if !args.is_empty() && resolve_word(&args[0], &["full-configuration"]).is_ok() {
                (true, &args[1..])
            } else {
                (false, args)
            };
        // D4: `show system version` is a Drones convenience (no FortiGate
        // evidence it exists), mirroring `get system version`.
        if rest.len() == 2 {
            let first = resolve_word(&rest[0], &["system"]);
            let second = resolve_word(&rest[1], &["version"]);
            if let (Ok("system"), Ok("version")) = (first, second) {
                return format!("Version: {}\n", VERSION_LINE);
            }
        }
        // In an edit frame, bare `show` renders the entry being edited.
        if rest.is_empty() {
            return match self.frames.last().cloned() {
                Some(Frame::Edit { path, .. }) => {
                    let spec = table_specs().into_iter().find(|s| s.path == path).unwrap();
                    match &self.draft {
                        Some(d) => {
                            let mut out = format!("config {}\n", path);
                            out.push_str(&FgtState::render_entry(&spec, &d.entry, full, ""));
                            out.push_str("    next\nend\n");
                            out
                        }
                        None => String::new(),
                    }
                }
                Some(Frame::Table { path }) => {
                    let spec = table_specs().into_iter().find(|s| s.path == path).unwrap();
                    let st = self.state.lock().unwrap();
                    st.render_table(&spec, full)
                }
                Some(Frame::SubEdit { .. }) => match &self.sub_draft {
                    Some(e) => {
                        let mut out = format!("edit \"{}\"\n", e.key);
                        for (f, v) in &e.fields {
                            out.push_str(&format!("    set {} {}\n", f, v.join(" ")));
                        }
                        out.push_str("next\n");
                        out
                    }
                    None => String::new(),
                },
                Some(Frame::SubTable { .. }) | None => {
                    let st = self.state.lock().unwrap();
                    st.render_full(full)
                }
            };
        }
        // `show <path> [key]`
        let (path_words, key) = split_path_key(rest);
        match resolve_table_path(&path_words) {
            Ok(path) => {
                let spec = spec_for(path);
                let st = self.state.lock().unwrap();
                match key {
                    Some(k) => match st.table(spec.path).get(&k) {
                        Some(entry) => {
                            let mut out = format!("config {}\n", spec.path);
                            out.push_str(&FgtState::render_entry(&spec, entry, full, ""));
                            out.push_str("    next\nend\n");
                            out
                        }
                        None => datasource_error(),
                    },
                    None => st.render_table(&spec, full),
                }
            }
            Err(e) => e,
        }
    }

    fn cmd_get(&mut self, args: &[String]) -> String {
        if args.is_empty() {
            return parse_error("get");
        }
        // Special renderings (first two words resolved with abbreviation,
        // so `g sy stat` works like `get system status`).
        let w0 = resolve_word(&args[0], &["system", "user", "firewall"]).ok();
        let w1 = if args.len() >= 2 {
            resolve_word(
                &args[1],
                &[
                    "status",
                    "console",
                    "version",
                    "interface",
                    "global",
                    "admin",
                    "accprofile",
                ],
            )
            .ok()
        } else {
            None
        };
        if w0 == Some("system") && args.len() >= 2 {
            if w1 == Some("status") && args.len() == 2 {
                return self.state.lock().unwrap().get_system_status();
            }
            if w1 == Some("console") && args.len() == 2 {
                return self.state.lock().unwrap().get_system_console();
            }
            if w1 == Some("version") && args.len() == 2 {
                // D4: Drones convenience (no FortiGate evidence it exists).
                return format!("Version: {}\n", VERSION_LINE);
            }
            if w1 == Some("interface") {
                if args.len() == 2 {
                    return self.state.lock().unwrap().get_system_interface();
                }
                if args.len() == 3 && args[2] == "physical" {
                    // D8: format UNVERIFIED.
                    return not_implemented("get system interface physical");
                }
                // Otherwise (`get system interface <name>`) fall through
                // to generic table rendering below.
            }
        }
        let (path_words, key) = split_path_key(args);
        match resolve_table_path(&path_words) {
            Ok(path) => {
                let spec = spec_for(path);
                let st = self.state.lock().unwrap();
                let mut out = String::new();
                let entries: Vec<&Entry> = match &key {
                    Some(k) => match st.table(spec.path).get(k) {
                        Some(e) => vec![e],
                        None => return datasource_error(),
                    },
                    None => st.table(spec.path).entries.iter().collect(),
                };
                for e in entries {
                    out.push_str(&format!("== [ {} ]\n", e.key));
                    for f in spec.fields {
                        if let Some(v) = e.get(f.name) {
                            if matches!(f.kind, FieldKind::Secret) {
                                out.push_str(&format!("{}: ENC {}\n", f.name, v.join(" ")));
                            } else {
                                out.push_str(&format!("{}: {}\n", f.name, v.join(" ")));
                            }
                        }
                    }
                }
                out
            }
            Err(e) => e,
        }
    }

    // -- execute / diagnose ----------------------------------------------------

    fn cmd_execute(&mut self, args: &[String]) -> String {
        if args.is_empty() {
            return parse_error("execute");
        }
        let verb = match resolve_word(
            &args[0],
            &[
                "backup",
                "reboot",
                "shutdown",
                "factoryreset",
                "ping",
                "traceroute",
                "restore",
            ],
        ) {
            Ok(v) => v,
            Err(e) => return e,
        };
        match verb {
            "backup" => self.cmd_backup(&args[1..]),
            "restore" => not_implemented("execute restore config (no transfer client in Phase 1)"),
            "reboot" | "shutdown" => {
                // D9: honest refusal, no destructive action on a lab device.
                format!(
                    "Command fail. {} is not available on this lab device.",
                    verb
                )
            }
            "factoryreset" => {
                "Command fail. factoryreset is not available on this lab device.".to_string()
            }
            "ping" | "traceroute" => {
                not_implemented(&format!("execute {} (no egress path in Phase 1)", verb))
            }
            _ => parse_error(&args[0]),
        }
    }

    fn cmd_backup(&mut self, args: &[String]) -> String {
        if args.is_empty() || args[0] != "config" {
            return parse_error(args.first().map(|s| s.as_str()).unwrap_or("backup"));
        }
        if args.len() < 2 {
            return parse_error("config");
        }
        match args[1].as_str() {
            // D5: `flash` is the real local save; the exact vendor syntax
            // is UNVERIFIED — Drones form: `execute backup config flash
            // <filename>`.
            "flash" => {
                if args.len() != 3 {
                    return parse_error(args.get(2).map(|s| s.as_str()).unwrap_or("flash"));
                }
                let filename = &args[2];
                if filename.contains('/') || filename.contains('\\') {
                    return value_error(filename);
                }
                let text = self.state.lock().unwrap().render_full(true);
                let dir = self.state.lock().unwrap().data_dir.join("backup");
                let _ = std::fs::create_dir_all(&dir);
                match std::fs::write(dir.join(filename), text) {
                    Ok(()) => format!("Configuration saved to flash:{}.", filename),
                    Err(e) => fail_msg(&format!("cannot write backup: {}", e)),
                }
            }
            "tftp" | "ftp" | "sftp" => not_implemented(&format!(
                "execute backup config {} (no transfer client in Phase 1)",
                args[1]
            )),
            "management-station" => not_implemented(
                "execute backup config management-station (no FortiManager in Phase 1)",
            ),
            "usb" | "usb-mode" => not_implemented(&format!(
                "execute backup config {} (no USB on a lab device)",
                args[1]
            )),
            other => parse_error(other),
        }
    }

    fn cmd_diagnose(&mut self, args: &[String]) -> String {
        if args.len() < 2 {
            return parse_error(args.first().map(|s| s.as_str()).unwrap_or("diagnose"));
        }
        match (args[0].as_str(), args[1].as_str()) {
            ("sys", "session") => {
                if args.len() >= 3 && args[2] == "list" {
                    let st = self.state.lock().unwrap();
                    let mut out = String::from("proto  src  dst  policy_id  app  snat\n");
                    for s in &st.sessions {
                        out.push_str(&format!(
                            "{}  {}:{}  {}:{}  {}  -  -\n",
                            s.proto, s.src, s.sport, s.dst, s.dport, s.policy_id
                        ));
                    }
                    out.push_str(&format!("total session: {}\n", st.sessions.len()));
                    out
                } else {
                    parse_error(args.get(2).map(|s| s.as_str()).unwrap_or("session"))
                }
            }
            ("firewall", "iprope") => {
                if args.len() >= 3 && args[2] == "lookup" {
                    self.cmd_iprope(&args[3..])
                } else {
                    parse_error(args.get(2).map(|s| s.as_str()).unwrap_or("iprope"))
                }
            }
            ("firewall", "auth") => {
                if args.len() >= 3 && args[2] == "list" {
                    "ip  user  source  expires\ntotal: 0\n".to_string()
                } else {
                    parse_error(args.get(2).map(|s| s.as_str()).unwrap_or("auth"))
                }
            }
            _ => fail_msg(
                "supported: diagnose sys session list | diagnose firewall auth list | diagnose firewall iprope lookup ...",
            ),
        }
    }

    fn cmd_iprope(&mut self, args: &[String]) -> String {
        if args.len() < 6 {
            return fail_msg(
                "usage: diagnose firewall iprope lookup <src> <sport> <dst> <dport> <proto> <srcintf> [application]",
            );
        }
        let src = match std::net::Ipv4Addr::from_str(&args[0]) {
            Ok(v) => v,
            Err(_) => return value_error(&args[0]),
        };
        let sport: u16 = match args[1].parse() {
            Ok(v) => v,
            Err(_) => return value_error(&args[1]),
        };
        let dst = match std::net::Ipv4Addr::from_str(&args[2]) {
            Ok(v) => v,
            Err(_) => return value_error(&args[2]),
        };
        let dport: u16 = match args[3].parse() {
            Ok(v) => v,
            Err(_) => return value_error(&args[3]),
        };
        let proto = match proto_number(&args[4]) {
            Some(v) => v,
            None => return value_error(&args[4]),
        };
        let srcintf = &args[5];
        let st = self.state.lock().unwrap();
        if !st.interface_exists(srcintf) {
            return datasource_error();
        }
        match iprope_lookup(&st, src, dst, proto, dport, srcintf) {
            Some(hit) => format!(
                "<src [{}-{}] dst [{}-{}] proto {} dev {} -> {}>\nmatches policy id: {}{} action: {}\n",
                src,
                sport,
                dst,
                dport,
                proto,
                srcintf,
                hit.dstintf,
                hit.policy_id,
                hit.policy_name
                    .as_ref()
                    .map(|n| format!(" ({})", n))
                    .unwrap_or_default(),
                hit.action
            ),
            None => "matches policy id: 0 (implicit deny)\n".to_string(),
        }
    }
}

fn all_verbs() -> Vec<&'static str> {
    vec![
        "config", "edit", "set", "unset", "delete", "next", "end", "abort", "show", "get",
        "execute", "diagnose", "exit", "tree",
    ]
}

/// Split `show`/`get` args into (path words, optional key). The key is the
/// last word when it does not belong to a table path.
fn split_path_key(args: &[String]) -> (Vec<String>, Option<String>) {
    // Try progressively shorter prefixes as table paths; the remainder
    // (at most one word) is the key.
    for take in (1..=args.len()).rev() {
        let prefix = &args[..take];
        if resolve_table_path(prefix).is_ok() {
            let key = if args.len() > take {
                Some(args[take..].join(" "))
            } else {
                None
            };
            return (prefix.to_vec(), key);
        }
    }
    (args.to_vec(), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn session() -> FgtSession {
        let st = FgtState::new(PathBuf::from("/tmp/fgt-test-cli"));
        FgtSession::new(Arc::new(Mutex::new(st)), "admin")
    }

    fn run(sess: &mut FgtSession, lines: &[&str]) -> String {
        let mut out = String::new();
        for l in lines {
            out.push_str(&sess.handle_line(l));
        }
        out
    }

    #[test]
    fn tokenize_quotes() {
        assert_eq!(
            tokenize("set comments \"hello world\""),
            vec!["set", "comments", "hello world"]
        );
        assert_eq!(tokenize("edit \"my policy\""), vec!["edit", "my policy"]);
    }

    #[test]
    fn netmiko_session_prep_lines() {
        let mut s = session();
        let out = run(
            &mut s,
            &[
                "get system status | grep Virtual",
                "get system status | grep Version",
                "get system console",
            ],
        );
        assert!(
            out.contains("Virtual domain configuration: disable"),
            "{}",
            out
        );
        assert!(out.contains("Version: DRN-FGT v7.4.1"), "{}", out);
        assert!(out.contains("output : standard"), "{}", out);
    }

    #[test]
    fn grep_pipe_filters() {
        let mut s = session();
        let out = s.handle_line("get system status | grep Version");
        assert!(out.contains("Version:"), "{}", out);
        assert!(!out.contains("Hostname:"), "{}", out);
        let out2 = s.handle_line("get system status | grep -i version");
        assert!(out2.contains("Version:"), "{}", out2);
    }

    #[test]
    fn terminal_length_does_not_exist() {
        let mut s = session();
        let out = s.handle_line("terminal length 0");
        assert!(
            out.contains("command parse error before 'terminal'"),
            "{}",
            out
        );
        assert!(out.contains("Return code -61"), "{}", out);
        let out2 = s.handle_line("terminal width 511");
        assert!(out2.contains("command parse error"), "{}", out2);
        let out3 = s.handle_line("show terminal");
        assert!(out3.contains("command parse error"), "{}", out3);
    }

    #[test]
    fn config_global_rejected_single_vdom() {
        let mut s = session();
        let out = s.handle_line("config global");
        assert!(
            out.contains("command parse error before 'global'"),
            "{}",
            out
        );
    }

    #[test]
    fn console_output_mode_roundtrip() {
        let mut s = session();
        run(&mut s, &["config system console", "set output more", "end"]);
        assert_eq!(s.state.lock().unwrap().console_output(), "more");
        let out = s.handle_line("get system console");
        assert!(out.contains("output : more"), "{}", out);
        // And back to standard (Netmiko disable_paging path).
        run(
            &mut s,
            &["config system console", "set output standard", "end"],
        );
        assert_eq!(s.state.lock().unwrap().console_output(), "standard");
    }

    #[test]
    fn console_rejects_70_fields() {
        let mut s = session();
        let out = run(
            &mut s,
            &["config system console", "set baudrate 9600", "end"],
        );
        assert!(
            out.contains("command parse error before 'baudrate'"),
            "{}",
            out
        );
    }

    #[test]
    fn interface_status_alias() {
        let mut s = session();
        run(
            &mut s,
            &[
                "config system interface",
                "edit port3",
                "set status disable",
                "next",
                "end",
            ],
        );
        let st = s.state.lock().unwrap();
        assert_eq!(
            st.table("system interface")
                .get("port3")
                .unwrap()
                .get1("status"),
            Some("down")
        );
    }

    #[test]
    fn interface_edit_nonexistent_rejected() {
        let mut s = session();
        let out = run(&mut s, &["config system interface", "edit port99", "end"]);
        assert!(out.contains("entry not found in datasource"), "{}", out);
    }

    #[test]
    fn policy_create_show_and_iprope() {
        let mut s = session();
        let out = run(
            &mut s,
            &[
                "config firewall address",
                "edit web-net",
                "set subnet 10.0.1.0 255.255.255.0",
                "next",
                "end",
                "config firewall policy",
                "edit 1",
                "set name web",
                "set srcintf port1",
                "set dstintf port2",
                "set srcaddr all",
                "set dstaddr web-net",
                "set service HTTP",
                "set action accept",
                "next",
                "end",
            ],
        );
        assert!(!out.contains("Command fail"), "{}", out);
        let show = s.handle_line("show firewall policy 1");
        assert!(show.contains("edit \"1\""), "{}", show);
        assert!(show.contains("set srcaddr all"), "{}", show);
        let diag =
            s.handle_line("diagnose firewall iprope lookup 10.0.0.5 1234 10.0.1.10 80 tcp port1");
        assert!(
            diag.contains("matches policy id: 1 (web) action: accept"),
            "{}",
            diag
        );
        let deny =
            s.handle_line("diagnose firewall iprope lookup 10.0.0.5 1234 10.0.1.10 22 tcp port1");
        assert!(deny.contains("policy id: 0 (implicit deny)"), "{}", deny);
    }

    #[test]
    fn policy_bad_reference_rejected_at_next() {
        let mut s = session();
        let out = run(
            &mut s,
            &[
                "config firewall policy",
                "edit 1",
                "set srcintf port1",
                "set dstintf port2",
                "set srcaddr all",
                "set dstaddr no-such-addr",
                "set service HTTP",
                "next",
            ],
        );
        assert!(out.contains("entry not found in datasource"), "{}", out);
        assert!(out.contains("Return code -3"), "{}", out);
        // Entry left uncommitted.
        assert!(s
            .state
            .lock()
            .unwrap()
            .table("firewall policy")
            .get("1")
            .is_none());
    }

    #[test]
    fn policy_edit_zero_takes_next_free_id() {
        let mut s = session();
        run(
            &mut s,
            &[
                "config firewall policy",
                "edit 0",
                "set srcintf port1",
                "set dstintf port2",
                "set srcaddr all",
                "set dstaddr all",
                "set service ALL",
                "next",
                "end",
            ],
        );
        assert!(s
            .state
            .lock()
            .unwrap()
            .table("firewall policy")
            .get("1")
            .is_some());
    }

    #[test]
    fn aaa_crud_and_secret_never_in_clear() {
        let mut s = session();
        let out = run(
            &mut s,
            &[
                "config user radius",
                "edit corp-radius",
                "set server 10.0.0.10",
                "set secret s3cret!",
                "set auth-type chap",
                "next",
                "end",
                "config system admin",
                "edit bob",
                "set password hunter2",
                "set accprofile prof_admin",
                "next",
                "end",
            ],
        );
        assert!(!out.contains("Command fail"), "{}", out);
        let show = s.handle_line("show user radius corp-radius");
        assert!(show.contains("set secret ENC sha256$"), "{}", show);
        assert!(!show.contains("s3cret!"), "{}", show);
        let show2 = s.handle_line("show system admin bob");
        assert!(show2.contains("set password ENC sha256$"), "{}", show2);
        assert!(!show2.contains("hunter2"), "{}", show2);
        // The stored hash verifies.
        let st = s.state.lock().unwrap();
        let hash = st
            .table("user radius")
            .get("corp-radius")
            .unwrap()
            .get1("secret")
            .unwrap()
            .to_string();
        assert!(drones_core::model::verify_secret(&hash, "s3cret!"));
    }

    #[test]
    fn accprofile_bad_reference_rejected() {
        let mut s = session();
        let out = run(
            &mut s,
            &[
                "config system admin",
                "edit eve",
                "set accprofile no-such-profile",
                "next",
            ],
        );
        assert!(out.contains("entry not found in datasource"), "{}", out);
    }

    #[test]
    fn group_requires_member() {
        let mut s = session();
        let out = run(
            &mut s,
            &[
                "config user group",
                "edit g1",
                "set group-type firewall",
                "next",
            ],
        );
        assert!(out.contains("value parse error before 'member'"), "{}", out);
    }

    #[test]
    fn abbreviation_works() {
        let mut s = session();
        let out = s.handle_line("g sy stat | grep Version");
        assert!(out.contains("Version: DRN-FGT v7.4.1"), "{}", out);
        let out2 = s.handle_line("sh sys int");
        assert!(out2.contains("config system interface"), "{}", out2);
    }

    #[test]
    fn show_full_configuration_renders_defaults() {
        let mut s = session();
        let out = s.handle_line("show full-configuration system console");
        assert!(out.contains("set output standard"), "{}", out);
        assert!(out.contains("set login enable"), "{}", out);
    }

    #[test]
    fn delete_referenced_address_rejected() {
        let mut s = session();
        let out = run(&mut s, &["config firewall address", "delete all", "end"]);
        assert!(out.contains("Built-in entry"), "{}", out);
    }

    #[test]
    fn execute_backup_flash_writes_file() {
        let dir = PathBuf::from("/tmp/fgt-test-backup");
        let _ = std::fs::remove_dir_all(&dir);
        let st = FgtState::new(dir.clone());
        let mut s = FgtSession::new(Arc::new(Mutex::new(st)), "admin");
        let out = s.handle_line("execute backup config flash fgt.conf");
        assert!(
            out.contains("Configuration saved to flash:fgt.conf."),
            "{}",
            out
        );
        assert!(dir.join("backup").join("fgt.conf").exists());
        let text = std::fs::read_to_string(dir.join("backup").join("fgt.conf")).unwrap();
        assert!(text.contains("config system interface"));
        // Remote destinations: honest NI, never a fake OK.
        let out2 = s.handle_line("execute backup config tftp fgt.conf 10.0.0.9");
        assert!(out2.contains("Not implemented"), "{}", out2);
        assert!(!out2.contains("OK."), "{}", out2);
    }

    #[test]
    fn execute_reboot_refused() {
        let mut s = session();
        let out = s.handle_line("execute reboot");
        assert!(out.contains("not available on this lab device"), "{}", out);
        assert!(!s.closed);
    }

    #[test]
    fn diagnose_session_list_empty_honest() {
        let mut s = session();
        let out = s.handle_line("diagnose sys session list");
        assert!(out.contains("total session: 0"), "{}", out);
    }

    #[test]
    fn prompt_forms() {
        let mut s = session();
        assert_eq!(s.prompt(), "DRN-FGT #");
        run(&mut s, &["config system interface"]);
        assert_eq!(s.prompt(), "DRN-FGT (interface) #");
        run(&mut s, &["edit port1"]);
        assert_eq!(s.prompt(), "DRN-FGT (port1) #");
    }

    #[test]
    fn exit_closes_session() {
        let mut s = session();
        s.handle_line("exit");
        assert!(s.closed);
    }

    #[test]
    fn full_config_roundtrip() {
        let mut s = session();
        run(
            &mut s,
            &[
                "config firewall address",
                "edit lan-net",
                "set subnet 10.0.1.0 255.255.255.0",
                "set comment \"LAN network\"",
                "next",
                "end",
                "config user radius",
                "edit r1",
                "set server 10.0.0.10",
                "set secret pw",
                "next",
                "end",
            ],
        );
        let text = s.state.lock().unwrap().render_full(true);
        // Re-parse into a fresh state.
        let st2 = FgtState::new(PathBuf::from("/tmp/fgt-test-rt"));
        let mut s2 = FgtSession::new(Arc::new(Mutex::new(st2)), "admin");
        for line in text.lines() {
            let _ = s2.handle_line(line);
        }
        let st2 = s2.state.lock().unwrap();
        assert!(st2.table("firewall address").get("lan-net").is_some());
        assert!(st2.table("user radius").get("r1").is_some());
        let hash = st2
            .table("user radius")
            .get("r1")
            .unwrap()
            .get1("secret")
            .unwrap()
            .to_string();
        assert!(drones_core::model::verify_secret(&hash, "pw"));
    }
}
