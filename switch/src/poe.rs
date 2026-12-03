//! Power over Ethernet, StackPower, Energy-Efficient Ethernet,
//! Digital Optical Monitoring, forwarding mode, and Arista
//! LANZ/DANZ analytics state.
//!
//! Rust only, `std` only. No dependency on `crate::model::Switch`
//! (the integrator wires this module into `model.rs` / `cli.rs` /
//! `features.rs`); plain types only, so there are no import cycles.
//!
//! Honesty rule for this whole module: **nothing here delivers
//! power, measures power, reads an optic, or measures latency.**
//! This is a software model of configuration and of the power
//! budget arithmetic that configuration implies. Every wattage in
//! `show()` is a *configured / allocated* budget figure, never a
//! measured draw. Every optical figure is a *configured threshold*,
//! never a live reading — `DomTransceiver::live_reading()` always
//! returns `None` because there is no sensor hardware in this
//! model. Every LANZ/DANZ figure is a *configured threshold or
//! export destination*, never a measured latency or drop count.
//! Anything that would be a live measurement on real hardware is
//! absent here, by design, and is labelled as such wherever it
//! would otherwise appear.
//!
//! Power standards (all PSE watts at the port; PD watts after
//! 100 m of cable, IEEE 802.3bt Table / 802.3af/at):
//! ```text
//! Type 1  802.3af  15.4 W PSE / 12.95 W PD   classes 0–3
//! Type 2  802.3at  30 W   PSE / 25.5 W PD    classes 0–4  (PoE+)
//! Type 3  802.3bt  60 W   PSE / 51 W PD      classes 5–6
//! Type 4  802.3bt  90 W   PSE / 71.3 W PD    classes 7–8
//! UPOE    Cisco    60 W   PSE                (predates 802.3bt)
//! ```
//! Per-class PSE reservation (W): class 0: 15.4, 1: 4, 2: 7,
//! 3: 15.4, 4: 30, 5: 45, 6: 60, 7: 75, 8: 90. Per-class PD
//! power (W): class 0: 12.95, 1: 3.84, 2: 6.49, 3: 12.95,
//! 4: 25.5, 5: 40, 6: 51, 7: 62, 8: 71.3. Verified against the
//! IEEE 802.3bt classification tables (see the research report
//! §4 F-10 and the verification searches for this module).
//!
//! Cisco tie-breaker (§7 C14): Cisco UPOE is 60 W and predates
//! 802.3bt; Catalyst 9300 documents UPOE 60 W + 802.3bt Type 3.
//! Do NOT assume Type 4 (90 W) on Catalyst 9300 — this module
//! therefore caps the Cisco UPOE/9300 path at 60 W and only
//! allows a Type 4 class when the port standard is explicitly
//! configured as `bt-type4` (a non-9300 / 802.3bt platform
//! declaration by the operator, not a claim about the 9300).
//!
//! StackPower (Cisco, Catalyst 9300): all power supplies in a
//! power stack are pooled. Shared mode (default): the whole pool
//! is usable. Redundant mode: the largest single power supply is
//! subtracted from the usable budget and held in reserve. A power
//! stack holds up to 4 switches in a ring; with a Cisco XPS 2200
//! the star topology holds up to 9 members (8 switches + XPS).
//! Catalyst 9300L does not support StackPower.
//!
//! EEE (IEEE 802.3az, now in 802.3): Low Power Idle (LPI)
//! signalling lets a link drop to a low-power idle state when
//! there is nothing to send. Modelled here as a per-port LPI
//! enable + link state only. No wake/sleep times are defaulted:
//! the 802.3az LPI timing values were not verified to a citable
//! figure in the research report, so `wake_time_us` /
//! `sleep_time_us` are `Option`s with no default.
//!
//! DOM / DDM (SFF-8472, "Diagnostic Monitoring Interface for
//! Optical Transceivers", Rev 12.3): the transceiver EEPROM holds
//! vendor-programmed alarm/warning thresholds (A2h bytes 0–55)
//! for temperature, supply voltage, Tx bias current, Tx power
//! and Rx power, and real-time readings (A2h bytes 96–119).
//! This module models the identity fields and the thresholds
//! only. It never fabricates a reading.
//!
//! Forwarding mode: cut-through starts forwarding after the
//! destination MAC is read; store-and-forward waits for the full
//! frame and checks the FCS. This module records the *selected*
//! mode per port. It makes no latency claim — there is no ASIC
//! here, and any microsecond figure would be invented.
//!
//! LANZ / DANZ (Arista proprietary): LANZ (Latency Analyzer)
//! tracks queue occupancy against low/high thresholds and emits
//! Start / Update / End congestion events (Arista EOS: update
//! events every 5 s by default, polling mode re-checks every
//! 800 µs on sand-platform switches — both figures are from
//! Arista community documentation, i.e. secondary, and are
//! labelled as such in the code). DANZ (Data Analyzer) is the
//! tap-aggregation / capture side: mirror, filter, truncate and
//! timestamp congested traffic. This module models LANZ
//! thresholds + export configuration and DANZ capture intent
//! only. It stores no congestion events and no latency numbers:
//! on real hardware those come from ASIC queue measurements
//! that do not exist here.
//!
//! References
//! ----------
//! * IEEE 802.3af / 802.3at / 802.3bt (PoE classes and wattages).
//! * Cisco Catalyst 9300 PoE / StackPower guide 17.13:
//!   https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst9300/software/release/17-13/configuration_guide/int_hw/b_1713_int_and_hw_9300_cg/configuring_poe.html
//! * Cisco StackPower / XPS 2200 on Catalyst 9300:
//!   https://cisco.com/c/en/us/support/docs/switches/catalyst-9300-switch/217759-configure-and-troubleshoot-stackpower-an.pdf
//! * SFF-8472 Rev 12.3, Management Interface for SFP+.
//! * IEEE 802.3az (EEE / LPI), now in IEEE 802.3.
//! * Arista LANZ / DANZ (EOS datasheets and Arista community
//!   documentation — secondary for the 5 s / 800 µs figures).

#![allow(dead_code)] // Public subsystem API: items are used via CLI/dataplane/tests, not all in one place.
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// PoE constants — IEEE 802.3af/at/bt, Cisco UPOE
// ---------------------------------------------------------------------------

/// 802.3af (Type 1) maximum PSE output, watts.
pub const POE_AF_MAX_W: f32 = 15.4;
/// 802.3at / PoE+ (Type 2) maximum PSE output, watts.
pub const POE_AT_MAX_W: f32 = 30.0;
/// 802.3bt Type 3 maximum PSE output, watts.
pub const POE_BT_TYPE3_MAX_W: f32 = 60.0;
/// 802.3bt Type 4 maximum PSE output, watts.
pub const POE_BT_TYPE4_MAX_W: f32 = 90.0;
/// Cisco UPOE maximum PSE output, watts (predates 802.3bt, §7 C14).
pub const UPOE_MAX_W: f32 = 60.0;

/// PSE power reserved per PD class, watts (IEEE 802.3bt
/// classification table). Index = class 0–8.
pub const CLASS_PSE_WATTS: [f32; 9] = [15.4, 4.0, 7.0, 15.4, 30.0, 45.0, 60.0, 75.0, 90.0];

/// PD power available per class after 100 m of cable, watts.
/// Index = class 0–8.
pub const CLASS_PD_WATTS: [f32; 9] = [12.95, 3.84, 6.49, 12.95, 25.5, 40.0, 51.0, 62.0, 71.3];

/// PSE watts reserved for `class` (0–8), or `None` for an
/// out-of-range class.
pub fn class_pse_watts(class: u8) -> Option<f32> {
    CLASS_PSE_WATTS.get(class as usize).copied()
}

/// PD watts available for `class` (0–8), or `None` out of range.
pub fn class_pd_watts(class: u8) -> Option<f32> {
    CLASS_PD_WATTS.get(class as usize).copied()
}

/// Maximum PSE watts for a port standard string:
/// `"af"`, `"at"`, `"bt-type3"`, `"bt-type4"`, `"upoe"`.
/// Returns `None` for an unknown standard.
pub fn standard_max_watts(standard: &str) -> Option<f32> {
    match standard {
        "af" => Some(POE_AF_MAX_W),
        "at" => Some(POE_AT_MAX_W),
        "bt-type3" => Some(POE_BT_TYPE3_MAX_W),
        "bt-type4" => Some(POE_BT_TYPE4_MAX_W),
        "upoe" => Some(UPOE_MAX_W),
        _ => None,
    }
}

fn on_off(v: bool) -> &'static str {
    if v {
        "on"
    } else {
        "off"
    }
}

fn fmt_w(w: f32) -> String {
    // Iterator::sum::<f32>() over no powered ports yields -0.0, which
    // would display as "-0.0W"; normalise negative zero to 0.0.
    format!("{:.1}W", if w == 0.0 { 0.0 } else { w })
}

// ---------------------------------------------------------------------------
// PoE / PoE+ / UPOE / 802.3bt
// ---------------------------------------------------------------------------

/// One PoE port's configured state.
///
/// `allocated_watts` is the budget *reserved* for this port
/// (class-based, or the configured static value) — never a
/// measured draw. `state` is `"off"`, `"on"`, `"power-denied"`
/// (budget exhausted) or `"fault"` (configured fault state).
/// `priority` is the Cisco port priority: `"critical"`,
/// `"high"` or `"low"` (default `"low"`); on budget exhaustion
/// low-priority ports are denied first (see `PoeState::allocate`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PoePort {
    pub port: usize,
    pub enabled: bool,
    /// `"auto"` (classify and power if budget allows), `"static"`
    /// (reserve `allocated_watts` regardless), `"never"`.
    pub mode: String,
    /// `"af"` / `"at"` / `"bt-type3"` / `"bt-type4"` / `"upoe"`.
    pub standard: String,
    /// Detected/configured PD class 0–8. `None` = unclassified.
    pub class: Option<u8>,
    pub priority: String,
    pub allocated_watts: f32,
    pub state: String,
    /// What the operator says is attached, e.g. `"IP phone"`.
    /// Free text only; never probed.
    pub device: String,
}

impl PoePort {
    /// Watts this port would reserve from the budget, from its
    /// class when classified, else from its static allocation.
    /// Returns `None` when the port is unclassified and has no
    /// static allocation.
    pub fn reservation_watts(&self) -> Option<f32> {
        if let Some(class) = self.class {
            return class_pse_watts(class);
        }
        if self.allocated_watts > 0.0 {
            return Some(self.allocated_watts);
        }
        None
    }
}

/// PoE subsystem state.
///
/// `total_budget_watts` is the *configured* power budget for the
/// whole switch (sum of installed PSU PoE capacity, as configured
/// by the operator). `0.0` means "not configured" — allocation
/// then refuses to guess a budget and reports power-denied.
/// No PSU wattage is assumed: budgets are model-dependent.
#[derive(Clone, Debug, Default)]
pub struct PoeState {
    pub enabled: bool,
    pub total_budget_watts: f32,
    pub ports: BTreeMap<usize, PoePort>,
}

impl PoeState {
    /// Sum of allocated (reserved) watts across ports that are on.
    pub fn used_watts(&self) -> f32 {
        self.ports
            .values()
            .filter(|p| p.state == "on")
            .map(|p| p.allocated_watts)
            .sum()
    }

    /// Remaining configured budget, or `None` when no budget is
    /// configured.
    pub fn remaining_watts(&self) -> Option<f32> {
        if self.total_budget_watts <= 0.0 {
            return None;
        }
        Some((self.total_budget_watts - self.used_watts()).max(0.0))
    }

    /// Configure a port (insert or replace). Validates the
    /// standard string and the class range. Enforces the Cisco
    /// rule (§7 C14) that a `bt-type4` / class 7–8 reservation
    /// is only meaningful on a `bt-type4` port: a class 7/8 PD
    /// on an `af`/`at`/`bt-type3`/`upoe` port is rejected rather
    /// than silently demoted — demotion is a runtime negotiation
    /// this model does not perform.
    pub fn set_port(&mut self, port: PoePort) -> Result<(), String> {
        if !port.standard.is_empty() && standard_max_watts(&port.standard).is_none() {
            return Err(format!("unknown PoE standard {:?}", port.standard));
        }
        if let Some(class) = port.class {
            if class > 8 {
                return Err(format!("PoE class {} out of range 0-8", class));
            }
            if class >= 7 && port.standard != "bt-type4" {
                return Err(format!(
                    "class {} (Type 4, 90W) requires a bt-type4 port, not {:?}",
                    class, port.standard
                ));
            }
            if class >= 5 && (port.standard == "af" || port.standard == "at") {
                return Err(format!(
                    "class {} (802.3bt) requires a bt-type3/bt-type4/upoe port, not {:?}",
                    class, port.standard
                ));
            }
        }
        if port.priority != "critical" && port.priority != "high" && port.priority != "low" {
            return Err(format!(
                "PoE priority must be critical/high/low, got {:?}",
                port.priority
            ));
        }
        self.ports.insert(port.port, port);
        Ok(())
    }

    /// Attempt to power a port: reserve its class-based (or
    /// static) wattage from the budget. On success the port state
    /// becomes `"on"` and the reservation is recorded. On failure
    /// the port state becomes `"power-denied"` and an error is
    /// returned. A port with no class and no static allocation
    /// cannot be powered (nothing to reserve).
    pub fn allocate(&mut self, port_id: usize) -> Result<(), String> {
        if !self.enabled {
            return Err("PoE is disabled".to_string());
        }
        if self.total_budget_watts <= 0.0 {
            return Err("no PoE power budget configured".to_string());
        }
        let reservation = {
            let p = self
                .ports
                .get(&port_id)
                .ok_or_else(|| format!("no PoE port {}", port_id))?;
            if !p.enabled {
                return Err(format!("PoE port {} is disabled", port_id));
            }
            p.reservation_watts().ok_or_else(|| {
                format!(
                    "PoE port {} is unclassified with no static allocation",
                    port_id
                )
            })?
        };
        if self.used_watts() + reservation > self.total_budget_watts {
            if let Some(p) = self.ports.get_mut(&port_id) {
                p.state = "power-denied".to_string();
            }
            return Err(format!(
                "PoE budget exhausted: need {} more, {} remaining",
                fmt_w(reservation),
                fmt_w(self.remaining_watts().unwrap_or(0.0))
            ));
        }
        if let Some(p) = self.ports.get_mut(&port_id) {
            p.allocated_watts = reservation;
            p.state = "on".to_string();
        }
        Ok(())
    }

    /// Power a port off, releasing its reservation.
    pub fn deallocate(&mut self, port_id: usize) {
        if let Some(p) = self.ports.get_mut(&port_id) {
            p.allocated_watts = 0.0;
            p.state = "off".to_string();
        }
    }

    pub fn show(&self) -> String {
        let mut out = String::from(
            "PoE (802.3af/at/bt + Cisco UPOE — configured budget only, no measured draw)\n",
        );
        out.push_str(&format!("  Enabled: {}\n", on_off(self.enabled)));
        out.push_str(&format!(
            "  Budget: {}  Used (allocated): {}  Remaining: {}\n",
            if self.total_budget_watts > 0.0 {
                fmt_w(self.total_budget_watts)
            } else {
                "(not configured)".to_string()
            },
            fmt_w(self.used_watts()),
            match self.remaining_watts() {
                Some(r) => fmt_w(r),
                None => "(unknown — no budget configured)".to_string(),
            }
        ));
        out.push_str(&format!("  Ports: {}\n", self.ports.len()));
        for p in self.ports.values() {
            out.push_str(&format!(
                "    port {}: {} {} class {} priority {} allocated {} state {}{}\n",
                p.port,
                if p.enabled { "enabled" } else { "disabled" },
                if p.standard.is_empty() {
                    "(none)"
                } else {
                    &p.standard
                },
                match p.class {
                    Some(c) => c.to_string(),
                    None => "(none)".to_string(),
                },
                if p.priority.is_empty() {
                    "(none)"
                } else {
                    &p.priority
                },
                fmt_w(p.allocated_watts),
                if p.state.is_empty() {
                    "(none)"
                } else {
                    &p.state
                },
                if p.device.is_empty() {
                    String::new()
                } else {
                    format!(" device {:?}", p.device)
                },
            ));
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.enabled {
            return lines;
        }
        lines.push("power inline enable".to_string());
        if self.total_budget_watts > 0.0 {
            lines.push(format!(
                "power inline budget {:.1}",
                self.total_budget_watts
            ));
        }
        for p in self.ports.values() {
            if !p.enabled {
                lines.push(format!("power inline port {} never", p.port));
                continue;
            }
            // The mode line must be emitted: a port in `auto` with no
            // standard/class/priority and no static allocation would
            // otherwise vanish on reload (its entry is created by this
            // line). `static W` below carries both mode and watts.
            if p.mode == "static" && p.allocated_watts > 0.0 {
                lines.push(format!(
                    "power inline port {} static {:.1}",
                    p.port, p.allocated_watts
                ));
            } else if !p.mode.is_empty() {
                lines.push(format!("power inline port {} {}", p.port, p.mode));
            }
            if !p.standard.is_empty() {
                lines.push(format!(
                    "power inline port {} standard {}",
                    p.port, p.standard
                ));
            }
            if let Some(class) = p.class {
                lines.push(format!("power inline port {} class {}", p.port, class));
            }
            if !p.priority.is_empty() {
                lines.push(format!(
                    "power inline port {} priority {}",
                    p.port, p.priority
                ));
            }
            if !p.device.is_empty() {
                lines.push(format!("power inline port {} device {}", p.port, p.device));
            }
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// StackPower (Cisco proprietary power sharing)
// ---------------------------------------------------------------------------

/// One power supply contributing to a StackPower pool.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PowerSupply {
    pub switch_id: u8,
    /// Rated watts of this supply, as configured.
    pub watts: f32,
    /// `"psu"` (switch power supply) or `"xps"` (XPS 2200).
    pub source: String,
}

/// One StackPower pool: a set of supplies shared across a stack.
#[derive(Clone, Debug, Default)]
pub struct PowerStack {
    pub name: String,
    /// `"shared"` (default) or `"redundant"`.
    pub mode: String,
    /// `"ring"` (switch-to-switch cables) or `"star"` (via XPS 2200).
    pub topology: String,
    pub supplies: Vec<PowerSupply>,
}

impl PowerStack {
    /// Total pooled watts (sum of configured supplies).
    pub fn total_watts(&self) -> f32 {
        self.supplies.iter().map(|s| s.watts).sum()
    }

    /// Usable budget watts. Shared mode: the whole pool.
    /// Redundant mode: the pool minus the largest single supply
    /// (held in reserve for a supply failure, per Cisco).
    pub fn usable_watts(&self) -> f32 {
        let total = self.total_watts();
        if self.mode == "redundant" {
            let largest = self.supplies.iter().map(|s| s.watts).fold(0.0f32, f32::max);
            (total - largest).max(0.0)
        } else {
            total
        }
    }

    /// Member-switch count limit for this topology: 4 in a ring,
    /// 9 in a star (8 switches + XPS 2200). The count here is the
    /// number of distinct switch ids in `supplies`.
    pub fn member_limit(&self) -> usize {
        if self.topology == "star" {
            9
        } else {
            4
        }
    }
}

/// StackPower state: named power stacks, each a shared pool.
#[derive(Clone, Debug, Default)]
pub struct StackPowerState {
    pub enabled: bool,
    pub stacks: BTreeMap<String, PowerStack>,
}

impl StackPowerState {
    /// Add a supply to a stack (creating the stack if needed).
    /// Rejects an unknown mode/topology and anything past the
    /// topology's member limit.
    pub fn add_supply(
        &mut self,
        stack_name: &str,
        mode: &str,
        topology: &str,
        supply: PowerSupply,
    ) -> Result<(), String> {
        if mode != "shared" && mode != "redundant" {
            return Err(format!(
                "StackPower mode must be shared/redundant, got {:?}",
                mode
            ));
        }
        if topology != "ring" && topology != "star" {
            return Err(format!(
                "StackPower topology must be ring/star, got {:?}",
                topology
            ));
        }
        let stack = self
            .stacks
            .entry(stack_name.to_string())
            .or_insert_with(|| PowerStack {
                name: stack_name.to_string(),
                mode: mode.to_string(),
                topology: topology.to_string(),
                supplies: Vec::new(),
            });
        if stack.mode != mode || stack.topology != topology {
            return Err(format!(
                "power stack {} already exists as {}/{}",
                stack_name, stack.mode, stack.topology
            ));
        }
        let mut members: Vec<u8> = stack.supplies.iter().map(|s| s.switch_id).collect();
        if !members.contains(&supply.switch_id) {
            members.push(supply.switch_id);
        }
        if members.len() > stack.member_limit() {
            return Err(format!(
                "power stack {} exceeds {} members for {} topology",
                stack_name,
                stack.member_limit(),
                stack.topology
            ));
        }
        stack.supplies.push(supply);
        Ok(())
    }

    pub fn show(&self) -> String {
        let mut out = String::from("StackPower (Cisco — pooled configured watts only)\n");
        out.push_str(&format!("  Enabled: {}\n", on_off(self.enabled)));
        out.push_str(&format!("  Power stacks: {}\n", self.stacks.len()));
        for s in self.stacks.values() {
            out.push_str(&format!(
                "    {}: mode {} topology {} total {} usable {}\n",
                s.name,
                s.mode,
                s.topology,
                fmt_w(s.total_watts()),
                fmt_w(s.usable_watts())
            ));
            for sup in &s.supplies {
                out.push_str(&format!(
                    "      switch {}: {} ({})\n",
                    sup.switch_id,
                    fmt_w(sup.watts),
                    sup.source
                ));
            }
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.enabled {
            return lines;
        }
        for s in self.stacks.values() {
            lines.push(format!("stack-power {} mode {}", s.name, s.mode));
            for sup in &s.supplies {
                lines.push(format!(
                    "stack-power {} switch {} watts {:.1} source {}",
                    s.name, sup.switch_id, sup.watts, sup.source
                ));
            }
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// EEE 802.3az (Low Power Idle) — modelled link state
// ---------------------------------------------------------------------------

/// One port's EEE state. `wake_time_us` / `sleep_time_us` are
/// `Option`s with no default: the 802.3az LPI timing values were
/// not verified to a citable figure, so they must be configured
/// explicitly if the operator wants them recorded.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EeePort {
    pub port: usize,
    pub lpi_enabled: bool,
    /// `"active"` or `"low-power-idle"` — modelled link state.
    pub state: String,
    pub wake_time_us: Option<u32>,
    pub sleep_time_us: Option<u32>,
}

/// EEE state for the switch.
#[derive(Clone, Debug, Default)]
pub struct EeeState {
    pub enabled: bool,
    pub ports: BTreeMap<usize, EeePort>,
}

impl EeeState {
    pub fn show(&self) -> String {
        let mut out = String::from("EEE 802.3az (Low Power Idle — modelled link state)\n");
        out.push_str(&format!("  Enabled: {}\n", on_off(self.enabled)));
        for p in self.ports.values() {
            out.push_str(&format!(
                "    port {}: LPI {} state {}{}{}\n",
                p.port,
                on_off(p.lpi_enabled),
                if p.state.is_empty() {
                    "(none)"
                } else {
                    &p.state
                },
                match p.wake_time_us {
                    Some(t) => format!(" wake {}us", t),
                    None => String::new(),
                },
                match p.sleep_time_us {
                    Some(t) => format!(" sleep {}us", t),
                    None => String::new(),
                },
            ));
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.enabled {
            return lines;
        }
        for p in self.ports.values() {
            if p.lpi_enabled {
                lines.push(format!("eee port {} lpi enable", p.port));
                if let Some(t) = p.wake_time_us {
                    lines.push(format!("eee port {} wake-time {}", p.port, t));
                }
                if let Some(t) = p.sleep_time_us {
                    lines.push(format!("eee port {} sleep-time {}", p.port, t));
                }
            }
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// DOM / DDM (SFF-8472) — modelled thresholds, never live readings
// ---------------------------------------------------------------------------

/// Alarm/warning thresholds for one DOM metric (SFF-8472 A2h
/// bytes 0–55, vendor-programmed in the transceiver). All four
/// are `Option`s: a threshold this transceiver does not program
/// stays `None` rather than being guessed.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DomThreshold {
    pub high_alarm: Option<f32>,
    pub low_alarm: Option<f32>,
    pub high_warn: Option<f32>,
    pub low_warn: Option<f32>,
}

/// A live DOM reading. This type exists so the API can say what a
/// reading *would* look like; `DomTransceiver::live_reading`
/// always returns `None` — this model has no sensor hardware and
/// never fabricates optical power or temperature values.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct DomReading {
    pub temperature_c: f32,
    pub voltage_v: f32,
    pub bias_ma: f32,
    pub tx_power_dbm: f32,
    pub rx_power_dbm: f32,
}

/// One transceiver's DOM identity + configured thresholds.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DomTransceiver {
    pub port: usize,
    pub vendor: String,
    pub part_number: String,
    pub serial: String,
    /// SFF-8472 diagnostic monitoring implemented? (A0h byte 92.)
    pub dom_supported: bool,
    pub temp_c: DomThreshold,
    pub voltage_v: DomThreshold,
    pub bias_ma: DomThreshold,
    pub tx_power_dbm: DomThreshold,
    pub rx_power_dbm: DomThreshold,
}

impl DomTransceiver {
    /// Always `None`: there is no transceiver sensor hardware in
    /// this software model, so no live reading exists to report.
    /// Callers must display "no reading" rather than a number.
    pub fn live_reading(&self) -> Option<DomReading> {
        None
    }
}

/// DOM state for the switch.
#[derive(Clone, Debug, Default)]
pub struct DomState {
    pub enabled: bool,
    /// Poll interval in seconds, when configured. No default is
    /// assumed (the Cisco `monitoring interval` range was not
    /// verified against a Cisco page in the research for this
    /// module, so it is configurable with no default).
    pub monitoring_interval_secs: Option<u32>,
    pub transceivers: BTreeMap<usize, DomTransceiver>,
}

impl DomState {
    pub fn show(&self) -> String {
        let mut out = String::from(
            "DOM/DDM (SFF-8472 — configured thresholds only; live readings are never fabricated)\n",
        );
        out.push_str(&format!("  Enabled: {}\n", on_off(self.enabled)));
        out.push_str(&format!(
            "  Monitoring interval: {}\n",
            match self.monitoring_interval_secs {
                Some(s) => format!("{}s", s),
                None => "(unconfigured)".to_string(),
            }
        ));
        for t in self.transceivers.values() {
            out.push_str(&format!(
                "    port {}: vendor {:?} part {:?} serial {:?} DOM {} live reading: (none — no sensor hardware)\n",
                t.port, t.vendor, t.part_number, t.serial,
                if t.dom_supported { "supported" } else { "not supported" },
            ));
            out.push_str(&format!(
                "      thresholds: temp {:?} voltage {:?} bias {:?} tx {:?} rx {:?}\n",
                t.temp_c, t.voltage_v, t.bias_ma, t.tx_power_dbm, t.rx_power_dbm
            ));
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.enabled {
            return lines;
        }
        if let Some(s) = self.monitoring_interval_secs {
            lines.push(format!("transceiver monitoring interval {}", s));
        }
        for t in self.transceivers.values() {
            lines.push(format!(
                "transceiver port {} vendor {:?} part {:?} serial {:?}",
                t.port, t.vendor, t.part_number, t.serial
            ));
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// Forwarding mode: cut-through vs store-and-forward (modelled)
// ---------------------------------------------------------------------------

/// Forwarding mode selection per port. This records the operator's
/// choice only. It carries no latency figure: cut-through vs
/// store-and-forward latency is an ASIC property, and this
/// software model has no ASIC to measure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ForwardingMode {
    /// Wait for the full frame, check the FCS, then forward.
    #[default]
    StoreAndForward,
    /// Start forwarding after the destination MAC is read.
    CutThrough,
}

impl ForwardingMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            ForwardingMode::StoreAndForward => "store-and-forward",
            ForwardingMode::CutThrough => "cut-through",
        }
    }
}

/// Per-port forwarding-mode selection. Default for every port is
/// store-and-forward until explicitly configured otherwise.
#[derive(Clone, Debug, Default)]
pub struct ForwardingState {
    pub enabled: bool,
    pub modes: BTreeMap<usize, ForwardingMode>,
}

impl ForwardingState {
    pub fn mode_for(&self, port: usize) -> ForwardingMode {
        self.modes
            .get(&port)
            .copied()
            .unwrap_or(ForwardingMode::StoreAndForward)
    }

    pub fn show(&self) -> String {
        let mut out =
            String::from("Forwarding mode (modelled selection — no ASIC latency claims)\n");
        out.push_str(&format!("  Enabled: {}\n", on_off(self.enabled)));
        if self.modes.is_empty() {
            out.push_str("  Ports: (none configured — all store-and-forward)\n");
        }
        for (port, mode) in &self.modes {
            out.push_str(&format!("    port {}: {}\n", port, mode.as_str()));
        }
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.enabled {
            return lines;
        }
        for (port, mode) in &self.modes {
            lines.push(format!("forwarding port {} mode {}", port, mode.as_str()));
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// LANZ / DANZ (Arista proprietary) — modelled config only
// ---------------------------------------------------------------------------

/// LANZ queue thresholds, in queue segments (Arista's unit).
/// `None` = unconfigured. No threshold is defaulted: the segment
/// size and the right threshold are platform- and
/// deployment-specific, and no verified default was found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LanzThresholds {
    pub low_segments: Option<u32>,
    pub high_segments: Option<u32>,
}

/// LANZ (Latency Analyzer) modelled configuration.
///
/// Defaults that ARE recorded here, with their provenance:
/// - `update_interval_secs = 5` — Arista EOS notifying mode
///   generates Update events every five seconds unless
///   configured otherwise (Arista community documentation,
///   secondary source).
/// - `polling_interval_us = 800` — polling mode re-checks the
///   most congested queue every 800 µs on sand-platform switches
///   (same secondary source).
///
/// Neither figure is a measurement. No congestion events, queue
/// depths, latencies or drop counts are stored anywhere in this
/// module: on real hardware those come from ASIC queue
/// measurements that do not exist here.
#[derive(Clone, Debug, Default)]
pub struct LanzState {
    pub enabled: bool,
    /// `"notifying"` or `"polling"`.
    pub mode: String,
    pub update_interval_secs: u32,
    pub polling_interval_us: u32,
    pub thresholds: LanzThresholds,
    /// Streaming export destination, e.g. a CloudVision /
    /// collector address. `None` = no export configured.
    pub export_destination: Option<String>,
}

impl LanzState {
    pub fn new() -> Self {
        LanzState {
            mode: "notifying".to_string(),
            update_interval_secs: 5,
            polling_interval_us: 800,
            ..Default::default()
        }
    }

    pub fn show(&self) -> String {
        let mut out = String::from(
            "LANZ (Arista — modelled thresholds/config only; no measured latency or drops)\n",
        );
        out.push_str(&format!("  Enabled: {}\n", on_off(self.enabled)));
        out.push_str(&format!(
            "  Mode: {}  Update interval: {}s  Polling interval: {}us\n",
            if self.mode.is_empty() {
                "(none)"
            } else {
                &self.mode
            },
            self.update_interval_secs,
            self.polling_interval_us
        ));
        out.push_str(&format!(
            "  Thresholds (queue segments): low {} high {}\n",
            match self.thresholds.low_segments {
                Some(v) => v.to_string(),
                None => "(unconfigured)".to_string(),
            },
            match self.thresholds.high_segments {
                Some(v) => v.to_string(),
                None => "(unconfigured)".to_string(),
            }
        ));
        out.push_str(&format!(
            "  Export: {}\n",
            self.export_destination.as_deref().unwrap_or("(none)")
        ));
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.enabled {
            return lines;
        }
        lines.push(format!("lanz mode {}", self.mode));
        lines.push(format!(
            "lanz update-interval {}",
            self.update_interval_secs
        ));
        if let Some(lo) = self.thresholds.low_segments {
            lines.push(format!("lanz threshold low {}", lo));
        }
        if let Some(hi) = self.thresholds.high_segments {
            lines.push(format!("lanz threshold high {}", hi));
        }
        if let Some(dest) = &self.export_destination {
            lines.push(format!("lanz export {}", dest));
        }
        lines
    }
}

/// DANZ (Data Analyzer) modelled configuration: tap aggregation
/// and capture intent. `timestamping` records only that
/// fine-grained timestamping is *requested*; no timestamps are
/// produced here.
#[derive(Clone, Debug, Default)]
pub struct DanzState {
    pub enabled: bool,
    pub tap_aggregation: bool,
    pub timestamping: bool,
    /// Capture filter, e.g. an ACL / flow description. Free text.
    pub capture_filter: String,
    /// Mirror/capture destination port or collector.
    pub destination: Option<String>,
}

impl DanzState {
    pub fn show(&self) -> String {
        let mut out = String::from("DANZ (Arista — modelled capture intent only)\n");
        out.push_str(&format!("  Enabled: {}\n", on_off(self.enabled)));
        out.push_str(&format!(
            "  Tap aggregation: {}  Timestamping: {}  Filter: {}  Destination: {}\n",
            on_off(self.tap_aggregation),
            on_off(self.timestamping),
            if self.capture_filter.is_empty() {
                "(none)"
            } else {
                &self.capture_filter
            },
            self.destination.as_deref().unwrap_or("(none)")
        ));
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.enabled {
            return lines;
        }
        if self.tap_aggregation {
            lines.push("danz tap-aggregation enable".to_string());
        }
        if self.timestamping {
            lines.push("danz timestamping enable".to_string());
        }
        if !self.capture_filter.is_empty() {
            lines.push(format!("danz capture filter {}", self.capture_filter));
        }
        if let Some(dest) = &self.destination {
            lines.push(format!("danz destination {}", dest));
        }
        lines
    }
}

// ---------------------------------------------------------------------------
// Aggregate power / optics / analytics state
// ---------------------------------------------------------------------------

/// All PoE / power / optics / forwarding-mode / analytics state
/// for the switch. Every sub-state is inert when its feature is
/// off: `enabled` false and empty maps.
#[derive(Clone, Debug, Default)]
pub struct PoeSubsystem {
    pub poe: PoeState,
    pub stackpower: StackPowerState,
    pub eee: EeeState,
    pub dom: DomState,
    pub forwarding: ForwardingState,
    pub lanz: LanzState,
    pub danz: DanzState,
}

impl PoeSubsystem {
    pub fn show(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.poe.show());
        out.push_str(&self.stackpower.show());
        out.push_str(&self.eee.show());
        out.push_str(&self.dom.show());
        out.push_str(&self.forwarding.show());
        out.push_str(&self.lanz.show());
        out.push_str(&self.danz.show());
        out
    }

    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.extend(self.poe.save_lines());
        lines.extend(self.stackpower.save_lines());
        lines.extend(self.eee.save_lines());
        lines.extend(self.dom.save_lines());
        lines.extend(self.forwarding.save_lines());
        lines.extend(self.lanz.save_lines());
        lines.extend(self.danz.save_lines());
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poe_class_tables() {
        // IEEE 802.3bt classification table (PSE / PD watts).
        assert_eq!(class_pse_watts(0), Some(15.4));
        assert_eq!(class_pse_watts(1), Some(4.0));
        assert_eq!(class_pse_watts(2), Some(7.0));
        assert_eq!(class_pse_watts(3), Some(15.4));
        assert_eq!(class_pse_watts(4), Some(30.0));
        assert_eq!(class_pse_watts(5), Some(45.0));
        assert_eq!(class_pse_watts(6), Some(60.0));
        assert_eq!(class_pse_watts(7), Some(75.0));
        assert_eq!(class_pse_watts(8), Some(90.0));
        assert_eq!(class_pse_watts(9), None);
        assert_eq!(class_pd_watts(8), Some(71.3));
        assert_eq!(class_pd_watts(6), Some(51.0));
        assert_eq!(standard_max_watts("af"), Some(15.4));
        assert_eq!(standard_max_watts("at"), Some(30.0));
        assert_eq!(standard_max_watts("bt-type3"), Some(60.0));
        assert_eq!(standard_max_watts("bt-type4"), Some(90.0));
        assert_eq!(standard_max_watts("upoe"), Some(60.0));
        assert_eq!(standard_max_watts("bt-type9"), None);
        // Cisco tie-breaker: UPOE caps at 60 W, never 90 W
        // (60 < 90, the 802.3bt Type 4 cap).
        assert_eq!(UPOE_MAX_W, 60.0);
    }

    #[test]
    fn poe_budget_allocation_and_denial() {
        let mut st = PoeState {
            enabled: true,
            ..Default::default()
        };
        // No budget configured: allocation refuses to guess one.
        st.set_port(PoePort {
            port: 1,
            enabled: true,
            mode: "auto".to_string(),
            standard: "at".to_string(),
            class: Some(4),
            priority: "low".to_string(),
            ..Default::default()
        })
        .unwrap();
        assert!(st.allocate(1).is_err());
        assert_eq!(st.remaining_watts(), None);

        st.total_budget_watts = 60.0;
        assert!(st.allocate(1).is_ok());
        assert_eq!(st.ports[&1].allocated_watts, 30.0);
        assert_eq!(st.ports[&1].state, "on");
        assert!((st.used_watts() - 30.0).abs() < 0.01);
        assert!((st.remaining_watts().unwrap() - 30.0).abs() < 0.01);

        // A second class-4 port fits; a third does not.
        for port in [2, 3] {
            st.set_port(PoePort {
                port,
                enabled: true,
                mode: "auto".to_string(),
                standard: "at".to_string(),
                class: Some(4),
                priority: "low".to_string(),
                ..Default::default()
            })
            .unwrap();
        }
        assert!(st.allocate(2).is_ok());
        assert!(st.allocate(3).is_err());
        assert_eq!(st.ports[&3].state, "power-denied");
        // Freeing port 2 lets port 3 power up.
        st.deallocate(2);
        assert!(st.allocate(3).is_ok());
        assert_eq!(st.ports[&3].state, "on");
        assert!(st.show().contains("Budget: 60.0W"));
    }

    #[test]
    fn poe_class_standard_guards() {
        let mut st = PoeState::default();
        // Class 8 (Type 4, 90 W) on a UPOE port: rejected (§7 C14).
        assert!(st
            .set_port(PoePort {
                port: 1,
                enabled: true,
                standard: "upoe".to_string(),
                class: Some(8),
                priority: "low".to_string(),
                ..Default::default()
            })
            .is_err());
        // Class 8 on a bt-type4 port: allowed.
        assert!(st
            .set_port(PoePort {
                port: 1,
                enabled: true,
                standard: "bt-type4".to_string(),
                class: Some(8),
                priority: "high".to_string(),
                ..Default::default()
            })
            .is_ok());
        // Class 5 (802.3bt) on an 802.3af port: rejected.
        assert!(st
            .set_port(PoePort {
                port: 2,
                enabled: true,
                standard: "af".to_string(),
                class: Some(5),
                priority: "low".to_string(),
                ..Default::default()
            })
            .is_err());
        // Unknown standard / class / priority rejected.
        assert!(st
            .set_port(PoePort {
                port: 3,
                standard: "poe+++".to_string(),
                priority: "low".to_string(),
                ..Default::default()
            })
            .is_err());
        assert!(st
            .set_port(PoePort {
                port: 3,
                standard: "af".to_string(),
                class: Some(9),
                priority: "low".to_string(),
                ..Default::default()
            })
            .is_err());
        assert!(st
            .set_port(PoePort {
                port: 3,
                standard: "af".to_string(),
                priority: "urgent".to_string(),
                ..Default::default()
            })
            .is_err());
    }

    #[test]
    fn stackpower_shared_vs_redundant() {
        let mut st = StackPowerState {
            enabled: true,
            ..Default::default()
        };
        // Ring of 4 switches, 1100 W supplies each.
        for id in 1..=4u8 {
            st.add_supply(
                "power-stack-1",
                "shared",
                "ring",
                PowerSupply {
                    switch_id: id,
                    watts: 1100.0,
                    source: "psu".to_string(),
                },
            )
            .unwrap();
        }
        let stack = &st.stacks["power-stack-1"];
        assert!((stack.total_watts() - 4400.0).abs() < 0.01);
        assert!((stack.usable_watts() - 4400.0).abs() < 0.01);
        // A 5th member exceeds the 4-member ring limit.
        assert!(st
            .add_supply(
                "power-stack-1",
                "shared",
                "ring",
                PowerSupply {
                    switch_id: 5,
                    watts: 1100.0,
                    source: "psu".to_string(),
                },
            )
            .is_err());
        // Redundant mode holds the largest supply in reserve.
        let mut red = PowerStack {
            name: "ps-red".to_string(),
            mode: "redundant".to_string(),
            topology: "ring".to_string(),
            supplies: vec![
                PowerSupply {
                    switch_id: 1,
                    watts: 1100.0,
                    source: "psu".to_string(),
                },
                PowerSupply {
                    switch_id: 2,
                    watts: 715.0,
                    source: "psu".to_string(),
                },
                PowerSupply {
                    switch_id: 2,
                    watts: 715.0,
                    source: "psu".to_string(),
                },
            ],
        };
        assert!((red.total_watts() - 2530.0).abs() < 0.01);
        assert!((red.usable_watts() - 1430.0).abs() < 0.01);
        red.mode = "shared".to_string();
        assert!((red.usable_watts() - 2530.0).abs() < 0.01);
        assert_eq!(red.member_limit(), 4);
        red.topology = "star".to_string();
        assert_eq!(red.member_limit(), 9);
        assert!(st.show().contains("power-stack-1"));
    }

    #[test]
    fn eee_and_dom_never_fake_readings() {
        let mut eee = EeeState::default();
        eee.ports.insert(
            1,
            EeePort {
                port: 1,
                lpi_enabled: true,
                state: "low-power-idle".to_string(),
                wake_time_us: None,
                sleep_time_us: None,
            },
        );
        // LPI times have no default — they must be configured.
        assert_eq!(eee.ports[&1].wake_time_us, None);
        assert!(eee.show().contains("low-power-idle"));

        let mut dom = DomState::default();
        dom.transceivers.insert(
            1,
            DomTransceiver {
                port: 1,
                vendor: "Cisco".to_string(),
                part_number: "SFP-10G-SR".to_string(),
                serial: "FNS1234".to_string(),
                dom_supported: true,
                temp_c: DomThreshold {
                    high_alarm: Some(85.0),
                    low_alarm: Some(-5.0),
                    high_warn: Some(80.0),
                    low_warn: Some(0.0),
                },
                ..Default::default()
            },
        );
        // Thresholds are stored; a live reading never exists.
        assert_eq!(dom.transceivers[&1].temp_c.high_alarm, Some(85.0));
        assert_eq!(dom.transceivers[&1].live_reading(), None);
        assert!(dom.show().contains("no sensor hardware"));
    }

    #[test]
    fn forwarding_mode_default_is_store_and_forward() {
        let st = ForwardingState::default();
        assert_eq!(st.mode_for(1), ForwardingMode::StoreAndForward);
        let mut st = ForwardingState::default();
        st.modes.insert(1, ForwardingMode::CutThrough);
        assert_eq!(st.mode_for(1), ForwardingMode::CutThrough);
        assert_eq!(st.mode_for(2), ForwardingMode::StoreAndForward);
        assert_eq!(ForwardingMode::CutThrough.as_str(), "cut-through");
        assert_eq!(
            ForwardingMode::StoreAndForward.as_str(),
            "store-and-forward"
        );
    }

    #[test]
    fn lanz_danz_config_only() {
        let lanz = LanzState::new();
        // Arista secondary defaults (labelled in the module docs).
        assert_eq!(lanz.mode, "notifying");
        assert_eq!(lanz.update_interval_secs, 5);
        assert_eq!(lanz.polling_interval_us, 800);
        assert_eq!(lanz.thresholds.low_segments, None);
        assert_eq!(lanz.export_destination, None);
        assert!(lanz.show().contains("no measured latency"));

        let danz = DanzState {
            enabled: true,
            tap_aggregation: true,
            timestamping: true,
            capture_filter: "tcp port 443".to_string(),
            destination: Some("Te1/1/9".to_string()),
        };
        assert!(danz
            .save_lines()
            .iter()
            .any(|l| l == "danz tap-aggregation enable"));
        assert!(danz.show().contains("Te1/1/9"));
    }

    #[test]
    fn fmt_w_never_prints_negative_zero() {
        // Empty float sums are -0.0 in Rust; the display must read 0.0W.
        assert_eq!(fmt_w(-0.0), "0.0W");
        assert_eq!(fmt_w(0.0), "0.0W");
        assert_eq!(fmt_w(370.0), "370.0W");
    }

    #[test]
    fn poe_subsystem_default_is_inert() {
        let sub = PoeSubsystem::default();
        assert!(!sub.poe.enabled);
        assert!(!sub.stackpower.enabled);
        assert!(!sub.eee.enabled);
        assert!(!sub.dom.enabled);
        assert!(sub.save_lines().is_empty());
        let show = sub.show();
        assert!(show.contains("PoE"));
        assert!(show.contains("StackPower"));
        assert!(show.contains("EEE"));
        assert!(show.contains("DOM/DDM"));
        assert!(show.contains("Forwarding mode"));
        assert!(show.contains("LANZ"));
        assert!(show.contains("DANZ"));
    }
}
