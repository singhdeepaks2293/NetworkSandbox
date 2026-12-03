//! Interface ranges, both flavours.
//!
//! References:
//! - Cisco IOS-XE: `interface range GigabitEthernet0/0-3`,
//!   comma lists (`interface range Gi0/0, Gi0/2`), mixed forms
//!   (`interface range Gi0/0-1, Gi0/3`), and subinterface ranges.
//! - Arista EOS: `interface Ethernet1-5` (range on the trailing
//!   number) plus comma lists.
//!
//! UNVERIFIED (Phase 2 plan §3f): the EOS range grammar was
//! UNVERIFIED in the v1 research — the common `Eth1-5` + comma
//! forms are implemented here and the grammar is flagged here, not
//! presented as vendor-verified. The Cisco grammar above is the
//! documented form.
//!
//! Pure functions: [`parse_range`] expands a range expression into
//! the canonical interface names it denotes, validated against the
//! interfaces that actually exist, or returns an exact error.
//! Abbreviations (`Gi`, `Eth`, `Te`, …) are normalised to the
//! canonical long form before comparison, and the returned names
//! are the canonical names from `existing_interfaces`, so the
//! coordinator can apply config to them directly. Nothing is
//! invented: a name that does not exist is an error, never a
//! silently created interface.

use crate::flavour::Flavour;

/// Maximum number of interfaces one range expression may expand to
/// (guards against `Ethernet1-99999` typos).
pub const MAX_RANGE_EXPANSION: u32 = 128;

/// Normalise an interface name to its canonical long form:
/// `Gi0/0` -> `GigabitEthernet0/0`, `Eth1` -> `Ethernet1`,
/// `Te0/0` -> `TenGigabitEthernet0/0`. Unknown prefixes are
/// returned unchanged (the existence check then rejects them).
pub fn normalize_name(name: &str) -> String {
    let name = name.trim();
    let digit = name
        .find(|c: char| c.is_ascii_digit())
        .unwrap_or(name.len());
    let (prefix, rest) = name.split_at(digit);
    let long = match prefix {
        "Gi" | "GigabitEthernet" => "GigabitEthernet",
        "Fa" | "FastEthernet" => "FastEthernet",
        "Te" | "TenGigabitEthernet" => "TenGigabitEthernet",
        "Hu" | "HundredGigabitEthernet" => "HundredGigabitEthernet",
        "Et" | "Eth" | "Ethernet" => "Ethernet",
        "Po" | "Port-Channel" | "Port-channel" => "Port-Channel",
        "Vl" | "Vlan" => "Vlan",
        "Lo" | "Loopback" => "Loopback",
        "Se" | "Serial" => "Serial",
        _ => prefix,
    };
    format!("{long}{rest}")
}

/// Expand one comma segment (no top-level comma) into canonical
/// interface names. `existing` holds canonical names; every
/// expanded name must be present in it.
fn expand_segment(segment: &str, existing: &[String]) -> Result<Vec<String>, String> {
    let segment = segment.trim();
    if segment.is_empty() {
        return Err("Empty element in interface range".to_string());
    }
    // Split off the range operator on the LAST numeric component:
    // `Gi0/0-3` -> left `Gi0/0`, right `3`; `Ethernet1-5` -> left
    // `Ethernet1`, right `5`. A full right-hand name
    // (`Gi0/0-Gi0/3`) is also accepted.
    let (left, right) = match segment.rfind('-') {
        Some(pos) if pos > 0 => (&segment[..pos], Some(&segment[pos + 1..])),
        _ => (segment, None),
    };
    let left = left.trim();
    let Some(right) = right else {
        let name = normalize_name(left);
        if !existing.iter().any(|e| normalize_name(e) == name) {
            return Err(format!("Interface {left} does not exist"));
        }
        let canonical = existing
            .iter()
            .find(|e| normalize_name(e) == name)
            .cloned()
            .unwrap_or(name);
        return Ok(vec![canonical]);
    };
    let right = right.trim();
    if right.is_empty() {
        return Err(format!("Interface range '{segment}' has no end"));
    }
    // Parse the left end: prefix + path components, last is the start.
    let (left_prefix, left_rest) = split_prefix(left);
    let mut comps: Vec<&str> = left_rest.split('/').collect();
    let Some(start_s) = comps.pop() else {
        return Err(format!("Interface range '{segment}' is malformed"));
    };
    let start: u32 = start_s
        .parse()
        .map_err(|_| format!("Interface range '{segment}' has a non-numeric start"))?;
    // The right end is either a bare number or a full interface name.
    let end: u32 = if right.chars().all(|c| c.is_ascii_digit()) {
        right
            .parse()
            .map_err(|_| format!("Interface range '{segment}' has a non-numeric end"))?
    } else {
        let (right_prefix, right_rest) = split_prefix(right);
        if normalize_name(&format!("{right_prefix}{right_rest}"))
            != normalize_name(&format!("{left_prefix}{left_rest}"))
            && right_prefix != left_prefix
        {
            // Full-name end: require the same prefix and path head.
            return Err(format!(
                "Interface range '{segment}': range ends must share the same interface type"
            ));
        }
        let end_comps: Vec<&str> = right_rest.split('/').collect();
        let end_s = end_comps.last().copied().unwrap_or("");
        // Path heads (all but the last component) must agree.
        let left_head = &left_rest[..left_rest.len() - start_s.len()];
        let right_head = &right_rest[..right_rest.len() - end_s.len()];
        if left_head != right_head {
            return Err(format!(
                "Interface range '{segment}': range ends must share the same slot/port path"
            ));
        }
        end_s
            .parse()
            .map_err(|_| format!("Interface range '{segment}' has a non-numeric end"))?
    };
    if end < start {
        return Err(format!(
            "Interface range '{segment}': end {end} is below start {start}"
        ));
    }
    let count = end - start + 1;
    if count > MAX_RANGE_EXPANSION {
        return Err(format!(
            "Interface range '{segment}' expands to {count} interfaces (limit {MAX_RANGE_EXPANSION})"
        ));
    }
    let head = &left_rest[..left_rest.len() - start_s.len()];
    let mut out = Vec::new();
    for n in start..=end {
        let typed = format!("{left_prefix}{head}{n}");
        let name = normalize_name(&typed);
        let Some(canonical) = existing.iter().find(|e| normalize_name(e) == name) else {
            return Err(format!("Interface {typed} does not exist"));
        };
        out.push(canonical.clone());
    }
    Ok(out)
}

/// Split an interface name into its alpha prefix and numeric rest
/// (`Gi0/0` -> (`Gi`, `0/0`); `Ethernet1` -> (`Ethernet`, `1`)).
fn split_prefix(name: &str) -> (&str, &str) {
    let digit = name
        .find(|c: char| c.is_ascii_digit())
        .unwrap_or(name.len());
    name.split_at(digit)
}

/// Expand an interface-range expression into the canonical
/// interface names it denotes.
///
/// - Cisco: `Gi0/0-3`, `GigabitEthernet0/0, GigabitEthernet0/2`,
///   `Gi0/0-1, Gi0/3`.
/// - EOS: `Ethernet1-5`, `Eth1, Eth3-5`.
///   (EOS grammar UNVERIFIED — see module docs.)
///
/// `existing_interfaces` is the list of interfaces that actually
/// exist (canonical names). Returns `Err` with an exact message
/// when the expression is malformed, inverted, too large, or names
/// an interface that does not exist. Duplicates are removed,
/// first-seen order kept.
pub fn parse_range(
    _flavour: Flavour,
    text: &str,
    existing_interfaces: &[String],
) -> Result<Vec<String>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Empty interface range".to_string());
    }
    let mut out: Vec<String> = Vec::new();
    for segment in text.split(',') {
        for name in expand_segment(segment, existing_interfaces)? {
            if !out.contains(&name) {
                out.push(name);
            }
        }
    }
    if out.is_empty() {
        return Err(format!("Interface range '{text}' matched no interfaces"));
    }
    Ok(out)
}

/// Range state: remembers the last successful expansion so
/// `show` can report it. The pure [`parse_range`] function is the
/// real work; this struct is the module-contract state holder.
#[derive(Debug, Default)]
pub struct RangeState {
    /// Last successfully expanded interface list.
    pub last_expanded: Vec<String>,
    /// The range expression that produced it.
    pub last_expression: Option<String>,
}

impl RangeState {
    /// Create empty range state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours this feature exists on (both).
    pub fn flavours() -> &'static [Flavour] {
        &[Flavour::Eos, Flavour::Iosxe]
    }

    /// Expand a range expression (see [`parse_range`]) and
    /// remember the result.
    pub fn expand(
        &mut self,
        flavour: Flavour,
        text: &str,
        existing_interfaces: &[String],
    ) -> Result<Vec<String>, String> {
        let expanded = parse_range(flavour, text, existing_interfaces)?;
        self.last_expanded = expanded.clone();
        self.last_expression = Some(text.to_string());
        Ok(expanded)
    }

    /// `show` lines for the last expansion (honest: empty when
    /// no range has been expanded yet).
    pub fn show_lines(&self) -> Vec<String> {
        match &self.last_expression {
            Some(expr) => vec![
                format!("Last interface range: {expr}"),
                format!("Expanded to: {}", self.last_expanded.join(", ")),
            ],
            None => vec!["No interface range expanded yet".to_string()],
        }
    }

    /// Interface ranges are exec-time expressions, not config:
    /// nothing is saved to the running-config.
    pub fn save_lines(&self) -> Vec<String> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eos_existing() -> Vec<String> {
        (1..=8).map(|n| format!("Ethernet{n}")).collect()
    }

    fn iosxe_existing() -> Vec<String> {
        (0..=3)
            .map(|n| format!("GigabitEthernet0/{n}"))
            .collect()
    }

    #[test]
    fn cisco_hyphen_range() {
        let existing = iosxe_existing();
        let out = parse_range(Flavour::Iosxe, "Gi0/0-3", &existing).unwrap();
        assert_eq!(
            out,
            vec![
                "GigabitEthernet0/0",
                "GigabitEthernet0/1",
                "GigabitEthernet0/2",
                "GigabitEthernet0/3",
            ]
        );
    }

    #[test]
    fn cisco_comma_and_mixed_ranges() {
        let existing = iosxe_existing();
        assert_eq!(
            parse_range(Flavour::Iosxe, "Gi0/0, Gi0/2", &existing).unwrap(),
            vec!["GigabitEthernet0/0", "GigabitEthernet0/2"]
        );
        assert_eq!(
            parse_range(Flavour::Iosxe, "Gi0/0-1, Gi0/3", &existing).unwrap(),
            vec![
                "GigabitEthernet0/0",
                "GigabitEthernet0/1",
                "GigabitEthernet0/3",
            ]
        );
        // Full-name end form.
        assert_eq!(
            parse_range(Flavour::Iosxe, "Gi0/0-Gi0/2", &existing).unwrap(),
            vec![
                "GigabitEthernet0/0",
                "GigabitEthernet0/1",
                "GigabitEthernet0/2",
            ]
        );
    }

    #[test]
    fn eos_hyphen_and_comma_ranges() {
        let existing = eos_existing();
        assert_eq!(
            parse_range(Flavour::Eos, "Ethernet1-5", &existing).unwrap(),
            vec![
                "Ethernet1",
                "Ethernet2",
                "Ethernet3",
                "Ethernet4",
                "Ethernet5",
            ]
        );
        assert_eq!(
            parse_range(Flavour::Eos, "Eth1, Eth3-4", &existing).unwrap(),
            vec!["Ethernet1", "Ethernet3", "Ethernet4"]
        );
    }

    #[test]
    fn range_dedupes_and_keeps_order() {
        let existing = eos_existing();
        assert_eq!(
            parse_range(Flavour::Eos, "Eth2, Eth1-2", &existing).unwrap(),
            vec!["Ethernet2", "Ethernet1"]
        );
    }

    #[test]
    fn range_errors() {
        let existing = eos_existing();
        assert!(parse_range(Flavour::Eos, "", &existing).is_err());
        assert!(parse_range(Flavour::Eos, "   ", &existing).is_err());
        // Inverted range.
        let err = parse_range(Flavour::Eos, "Eth5-1", &existing).unwrap_err();
        assert!(err.contains("below start"), "{err}");
        // Non-existent interface.
        let err = parse_range(Flavour::Eos, "Eth9", &existing).unwrap_err();
        assert!(err.contains("does not exist"), "{err}");
        // Range reaching a non-existent interface.
        let err = parse_range(Flavour::Eos, "Eth7-9", &existing).unwrap_err();
        assert!(err.contains("does not exist"), "{err}");
        // Missing end.
        assert!(parse_range(Flavour::Eos, "Eth1-", &existing).is_err());
        // Non-numeric end.
        assert!(parse_range(Flavour::Eos, "Eth1-x", &existing).is_err());
        // Empty element.
        assert!(parse_range(Flavour::Eos, "Eth1,,Eth2", &existing).is_err());
        // Mismatched range ends.
        assert!(
            parse_range(Flavour::Iosxe, "Gi0/0-Gi0/2", &iosxe_existing()).is_ok()
        );
        let err = parse_range(Flavour::Iosxe, "Gi0/0-Gi1/2", &iosxe_existing()).unwrap_err();
        assert!(err.contains("same slot/port path"), "{err}");
    }

    #[test]
    fn range_too_large_is_rejected() {
        let existing: Vec<String> = (1..=200).map(|n| format!("Ethernet{n}")).collect();
        let err = parse_range(Flavour::Eos, "Eth1-150", &existing).unwrap_err();
        assert!(err.contains("limit 128"), "{err}");
    }

    #[test]
    fn normalize_name_forms() {
        assert_eq!(normalize_name("Gi0/0"), "GigabitEthernet0/0");
        assert_eq!(normalize_name("Eth1"), "Ethernet1");
        assert_eq!(normalize_name("Te0/1"), "TenGigabitEthernet0/1");
        assert_eq!(normalize_name("Ethernet1"), "Ethernet1");
        assert_eq!(normalize_name("Lo0"), "Loopback0");
    }

    #[test]
    fn range_state_remembers_last_expansion() {
        let mut st = RangeState::new();
        assert!(st.show_lines().join("\n").contains("No interface range"));
        assert!(st.save_lines().is_empty());
        let out = st.expand(Flavour::Eos, "Eth1-2", &eos_existing()).unwrap();
        assert_eq!(out, vec!["Ethernet1", "Ethernet2"]);
        assert!(st.show_lines().join("\n").contains("Eth1-2"));
        assert!(st.expand(Flavour::Eos, "Eth99", &eos_existing()).is_err());
        // A failed expansion does not clobber the last good one.
        assert_eq!(st.last_expanded, vec!["Ethernet1", "Ethernet2"]);
    }
}
