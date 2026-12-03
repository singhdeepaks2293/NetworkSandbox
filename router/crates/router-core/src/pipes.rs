//! Output pipes / filters, both flavours.
//!
//! References:
//! - Cisco IOS-XE: `show ... | include <pattern>`,
//!   `| exclude <pattern>`, `| begin <pattern>`,
//!   `| section <pattern>`, `| count`.
//! - Arista EOS: the same filters, plus `| json` (renders the
//!   structured form of a show command as JSON).
//!
//! Pure functions over output lines: the input is a slice of
//! already-rendered output lines and the output is the filtered
//! lines. Matching is a case-sensitive substring match, as on
//! both vendors' CLIs. `section` returns the matching line plus
//! the indented lines that follow it (the Cisco `section` form
//! shows a section header and its body), stopping at the next
//! non-indented, non-empty line. `count` returns a single line
//! with the line count. `json` renders a row set
//! (`Vec<Vec<(key, value)>>`) as JSON text with proper escaping.

/// `| include <pattern>`: keep only lines containing the pattern.
pub fn filter_include(lines: &[String], pattern: &str) -> Vec<String> {
    lines
        .iter()
        .filter(|l| l.contains(pattern))
        .cloned()
        .collect()
}

/// `| exclude <pattern>`: drop lines containing the pattern.
pub fn filter_exclude(lines: &[String], pattern: &str) -> Vec<String> {
    lines
        .iter()
        .filter(|l| !l.contains(pattern))
        .cloned()
        .collect()
}

/// `| begin <pattern>`: drop everything before the first line
/// containing the pattern (that line is kept).
pub fn filter_begin(lines: &[String], pattern: &str) -> Vec<String> {
    match lines.iter().position(|l| l.contains(pattern)) {
        Some(pos) => lines[pos..].to_vec(),
        None => Vec::new(),
    }
}

/// `| section <pattern>`: for each line containing the pattern,
/// keep it plus the indented lines that follow it (its body),
/// stopping at the next non-indented, non-empty line.
pub fn filter_section(lines: &[String], pattern: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if lines[i].contains(pattern) {
            out.push(lines[i].clone());
            i += 1;
            while i < lines.len() {
                let l = &lines[i];
                if l.is_empty() {
                    i += 1;
                    continue;
                }
                if l.starts_with(' ') || l.starts_with('\t') {
                    out.push(l.clone());
                    i += 1;
                } else {
                    break;
                }
            }
        } else {
            i += 1;
        }
    }
    out
}

/// `| count`: return the number of lines as a single line
/// (`"<n> lines"`), matching the vendors' count output form.
pub fn filter_count(lines: &[String]) -> Vec<String> {
    vec![format!("{} lines", lines.len())]
}

/// `| count <pattern>`: count lines containing the pattern.
pub fn filter_count_matching(lines: &[String], pattern: &str) -> Vec<String> {
    let n = lines.iter().filter(|l| l.contains(pattern)).count();
    vec![format!("{n} lines")]
}

/// Escape a string for JSON output.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// EOS `| json`: render a row set as JSON text. Each row is a list
/// of (key, value) pairs rendered as one JSON object; the rows
/// render as a JSON array. Values are always strings (the vendors'
/// JSON output renders numbers as strings in the CLI form).
pub fn to_json(rows: &[Vec<(String, String)>]) -> String {
    let mut out = String::from("[\n");
    for (i, row) in rows.iter().enumerate() {
        out.push_str("  {");
        for (j, (k, v)) in row.iter().enumerate() {
            if j > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("\"{}\": \"{}\"", json_escape(k), json_escape(v)));
        }
        out.push('}');
        if i + 1 < rows.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push(']');
    out
}

/// Apply a pipe specification to output lines, as the CLI does:
/// `include <pattern>`, `exclude <pattern>`, `begin <pattern>`,
/// `section <pattern>`, `count [pattern]`, `json` (JSON needs a
/// row set — see [`to_json`]; applied to plain lines it renders
/// each line as a `{"line": ...}` object). Returns an exact error
/// for an unknown pipe or a missing pattern.
pub fn apply_pipe(lines: &[String], spec: &str) -> Result<Vec<String>, String> {
    let spec = spec.trim();
    let (verb, rest) = match spec.split_once(|c: char| c.is_whitespace()) {
        Some((v, r)) => (v, r.trim()),
        None => (spec, ""),
    };
    match verb.to_ascii_lowercase().as_str() {
        "include" => {
            if rest.is_empty() {
                return Err("include requires a pattern".to_string());
            }
            Ok(filter_include(lines, rest))
        }
        "exclude" => {
            if rest.is_empty() {
                return Err("exclude requires a pattern".to_string());
            }
            Ok(filter_exclude(lines, rest))
        }
        "begin" => {
            if rest.is_empty() {
                return Err("begin requires a pattern".to_string());
            }
            Ok(filter_begin(lines, rest))
        }
        "section" => {
            if rest.is_empty() {
                return Err("section requires a pattern".to_string());
            }
            Ok(filter_section(lines, rest))
        }
        "count" => {
            if rest.is_empty() {
                Ok(filter_count(lines))
            } else {
                Ok(filter_count_matching(lines, rest))
            }
        }
        "json" => {
            let rows: Vec<Vec<(String, String)>> = lines
                .iter()
                .map(|l| vec![("line".to_string(), l.clone())])
                .collect();
            Ok(vec![to_json(&rows)])
        }
        _ => Err(format!("Unknown output filter '{verb}'")),
    }
}

/// Pipe state: remembers the last filter applied (for `show`
/// reporting). The pure functions above are the real work; this
/// struct is the module-contract state holder.
#[derive(Debug, Default)]
pub struct PipeState {
    /// Last pipe specification applied, if any.
    pub last_filter: Option<String>,
    /// Line count produced by the last filter.
    pub last_count: usize,
}

impl PipeState {
    /// Create empty pipe state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours this feature exists on (both; `json` is EOS-only
    /// in the vendors' CLIs — the coordinator gates `| json` on
    /// EOS, the function itself is flavour-neutral).
    pub fn flavours() -> &'static [crate::flavour::Flavour] {
        &[
            crate::flavour::Flavour::Eos,
            crate::flavour::Flavour::Iosxe,
        ]
    }

    /// Apply a pipe spec (see [`apply_pipe`]) and remember it.
    pub fn apply(&mut self, lines: &[String], spec: &str) -> Result<Vec<String>, String> {
        let out = apply_pipe(lines, spec)?;
        self.last_filter = Some(spec.to_string());
        self.last_count = out.len();
        Ok(out)
    }

    /// `show` lines for the last filter applied.
    pub fn show_lines(&self) -> Vec<String> {
        match &self.last_filter {
            Some(f) => vec![
                format!("Last output filter: | {f}"),
                format!("Lines produced: {}", self.last_count),
            ],
            None => vec!["No output filter applied yet".to_string()],
        }
    }

    /// Output filters are exec-time, not config: nothing saved.
    pub fn save_lines(&self) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<String> {
        vec![
            "interface Ethernet1".to_string(),
            "   ip address 10.0.0.1/24".to_string(),
            "   no shutdown".to_string(),
            "interface Ethernet2".to_string(),
            "   ip address 10.0.1.1/24".to_string(),
            "   shutdown".to_string(),
            "interface Port-Channel1".to_string(),
            "   ip address 10.0.2.1/24".to_string(),
        ]
    }

    #[test]
    fn pipe_include() {
        let out = filter_include(&sample(), "ip address");
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|l| l.contains("ip address")));
        assert!(filter_include(&sample(), "zzz").is_empty());
        // Case-sensitive, like the vendors.
        assert!(filter_include(&sample(), "IP ADDRESS").is_empty());
    }

    #[test]
    fn pipe_exclude() {
        let out = filter_exclude(&sample(), "shutdown");
        assert_eq!(out.len(), 6);
        assert!(!out.iter().any(|l| l.contains("shutdown")));
        assert_eq!(filter_exclude(&sample(), "zzz").len(), 8);
    }

    #[test]
    fn pipe_begin() {
        let out = filter_begin(&sample(), "Ethernet2");
        assert_eq!(out.len(), 5);
        assert_eq!(out[0], "interface Ethernet2");
        assert!(filter_begin(&sample(), "zzz").is_empty());
        // Begin at the first match.
        let out = filter_begin(&sample(), "ip address");
        assert_eq!(out[0], "   ip address 10.0.0.1/24");
    }

    #[test]
    fn pipe_section() {
        let out = filter_section(&sample(), "Ethernet1");
        assert_eq!(
            out,
            vec![
                "interface Ethernet1".to_string(),
                "   ip address 10.0.0.1/24".to_string(),
                "   no shutdown".to_string(),
            ]
        );
        // Two sections concatenate in order.
        let out = filter_section(&sample(), "interface");
        assert_eq!(out.len(), 8);
        assert!(filter_section(&sample(), "zzz").is_empty());
    }

    #[test]
    fn pipe_count() {
        assert_eq!(filter_count(&sample()), vec!["8 lines".to_string()]);
        assert_eq!(filter_count(&[]), vec!["0 lines".to_string()]);
        assert_eq!(
            filter_count_matching(&sample(), "shutdown"),
            vec!["2 lines".to_string()]
        );
    }

    #[test]
    fn pipe_json_renders_rows() {
        let rows = vec![
            vec![
                ("interface".to_string(), "Ethernet1".to_string()),
                ("address".to_string(), "10.0.0.1/24".to_string()),
            ],
            vec![("interface".to_string(), "Ethernet2".to_string())],
        ];
        let json = to_json(&rows);
        assert!(json.starts_with("[\n"), "{json}");
        assert!(json.contains("\"interface\": \"Ethernet1\""), "{json}");
        assert!(json.contains("\"address\": \"10.0.0.1/24\""), "{json}");
        assert!(json.ends_with(']'));
        assert_eq!(to_json(&[]), "[\n]");
        // Escaping.
        let rows = vec![vec![("note".to_string(), "say \"hi\"\nbye\\".to_string())]];
        let json = to_json(&rows);
        assert!(json.contains("say \\\"hi\\\"\\nbye\\\\"), "{json}");
        assert_eq!(json_escape("a\tb"), "a\\tb");
    }

    #[test]
    fn pipe_apply_dispatch_and_errors() {
        let lines = sample();
        assert_eq!(apply_pipe(&lines, "include shutdown").unwrap().len(), 2);
        assert_eq!(apply_pipe(&lines, "count").unwrap(), vec!["8 lines".to_string()]);
        assert_eq!(
            apply_pipe(&lines, "count shutdown").unwrap(),
            vec!["2 lines".to_string()]
        );
        let json = apply_pipe(&lines, "json").unwrap();
        assert_eq!(json.len(), 1);
        assert!(json[0].contains("\"line\": \"interface Ethernet1\""), "{}", json[0]);
        assert!(apply_pipe(&lines, "include").is_err());
        assert!(apply_pipe(&lines, "bogus x").is_err());
        assert!(apply_pipe(&lines, "BEGIN Ethernet2").unwrap()[0].contains("Ethernet2"));
    }

    #[test]
    fn pipe_state_remembers_last_filter() {
        let mut st = PipeState::new();
        assert!(st.show_lines().join("\n").contains("No output filter"));
        assert!(st.save_lines().is_empty());
        let out = st.apply(&sample(), "include ip address").unwrap();
        assert_eq!(out.len(), 3);
        assert_eq!(st.last_count, 3);
        assert!(st.show_lines().join("\n").contains("include ip address"));
        assert!(st.apply(&sample(), "bogus").is_err());
        assert_eq!(st.last_filter.as_deref(), Some("include ip address"));
    }
}
