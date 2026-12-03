//! Clock / timezone, both flavours.
//!
//! References:
//! - Cisco IOS-XE: `clock set <hh:mm:ss> <day> <month> <year>`,
//!   `clock timezone <name> <offset-hours> [minutes]`,
//!   `show clock`.
//! - Arista EOS: `clock set <hh:mm:ss> <day> <month> <year>`,
//!   `clock timezone <name>`, `show clock`.
//!
//! The device clock is VIRTUAL: `base: Instant` (monotonic) plus
//! an epoch offset. `clock set` moves the offset; the host clock
//! is never touched (`settimeofday` is never called). Timezone is
//! a display offset in minutes from UTC plus a name — the stored
//! time is always UTC internally, and `show clock` renders the
//! local time. Date arithmetic is done with the civil-from-days
//! algorithm (Howard Hinnant's algorithm, public domain), so no
//! date crate is needed.

use std::time::Instant;

/// Month names for `show clock` output.
pub const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
/// Weekday names for `show clock` output (0 = Sunday).
pub const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// Days from civil date (Howard Hinnant's algorithm).
/// Returns days since 1970-01-01. `None` on an invalid date.
pub fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || day == 0 || day > 31 {
        return None;
    }
    let days_in_month = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let mut dim = days_in_month[(month - 1) as usize];
    if month == 2 && leap {
        dim = 29;
    }
    if day > dim {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

/// Civil date from days since 1970-01-01 (Hinnant's algorithm).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// One broken-down clock reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockParts {
    /// Year (e.g. 2026).
    pub year: i64,
    /// Month 1–12.
    pub month: u32,
    /// Day of month 1–31.
    pub day: u32,
    /// Hour 0–23 (local time, timezone applied).
    pub hour: u32,
    /// Minute 0–59.
    pub minute: u32,
    /// Second 0–59.
    pub second: u32,
    /// Weekday 0 = Sunday.
    pub weekday: u32,
}

/// One civil date + time, as given to `clock set`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockDateTime {
    /// Year (e.g. 2026).
    pub year: i64,
    /// Month 1–12.
    pub month: u32,
    /// Day of month 1–31.
    pub day: u32,
    /// Hour 0–23.
    pub hour: u32,
    /// Minute 0–59.
    pub minute: u32,
    /// Second 0–59.
    pub second: u32,
}

impl ClockDateTime {
    /// Build a date-time value.
    pub fn new(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Self {
        ClockDateTime {
            year,
            month,
            day,
            hour,
            minute,
            second,
        }
    }
}
pub fn parse_month(s: &str) -> Option<u32> {
    let lower = s.to_ascii_lowercase();
    for (i, m) in MONTHS.iter().enumerate() {
        if m.to_ascii_lowercase() == lower {
            return Some(i as u32 + 1);
        }
    }
    s.parse::<u32>().ok().filter(|m| (1..=12).contains(m))
}

/// The virtual device clock: monotonic base + epoch offset.
#[derive(Debug, Clone)]
pub struct DeviceClock {
    /// Monotonic instant the epoch offset was anchored at.
    pub base: Instant,
    /// Unix epoch seconds at `base` (UTC).
    pub epoch_at_base: u64,
    /// Timezone offset from UTC, in minutes (east positive).
    pub tz_offset_minutes: i32,
    /// Timezone name shown by `show clock` (e.g. `IST`, `UTC`).
    pub tz_name: String,
}

impl Default for DeviceClock {
    /// The device clock starts at 1970-01-01 00:00:00 UTC until
    /// `clock set` is used — never the host clock.
    fn default() -> Self {
        DeviceClock {
            base: Instant::now(),
            epoch_at_base: 0,
            tz_offset_minutes: 0,
            tz_name: "UTC".to_string(),
        }
    }
}

impl DeviceClock {
    /// Create a device clock anchored at an epoch time.
    pub fn new(now: Instant, epoch_secs: u64) -> Self {
        DeviceClock {
            base: now,
            epoch_at_base: epoch_secs,
            tz_offset_minutes: 0,
            tz_name: "UTC".to_string(),
        }
    }

    /// Create a device clock at its default (epoch 0, UTC).
    pub fn new_default() -> Self {
        Self::default()
    }

    /// Flavours this feature exists on (both).
    pub fn flavours() -> &'static [crate::flavour::Flavour] {
        &[
            crate::flavour::Flavour::Eos,
            crate::flavour::Flavour::Iosxe,
        ]
    }

    /// Current device time as Unix epoch seconds (UTC).
    pub fn now_epoch_secs(&self, now: Instant) -> u64 {
        self.epoch_at_base + now.saturating_duration_since(self.base).as_secs()
    }

    /// Current device time broken down, with the timezone applied.
    pub fn now_parts(&self, now: Instant) -> ClockParts {
        let epoch = self.now_epoch_secs(now) as i64 + i64::from(self.tz_offset_minutes) * 60;
        let days = epoch.div_euclid(86400);
        let secs = epoch.rem_euclid(86400);
        let (year, month, day) = civil_from_days(days);
        // 1970-01-01 was a Thursday (weekday 4).
        let weekday = (days + 4).rem_euclid(7) as u32;
        ClockParts {
            year,
            month,
            day,
            hour: (secs / 3600) as u32,
            minute: ((secs % 3600) / 60) as u32,
            second: (secs % 60) as u32,
            weekday,
        }
    }

    /// `clock set`: set the device time to the given UTC civil
    /// time. The time-of-day may be given with a timezone name in
    /// the CLI; this method takes UTC values (the coordinator
    /// converts using the configured timezone).
    pub fn set_utc(&mut self, now: Instant, dt: ClockDateTime) -> Result<(), String> {
        if dt.hour > 23 || dt.minute > 59 || dt.second > 60 {
            return Err(format!(
                "Invalid time {:02}:{:02}:{:02}",
                dt.hour, dt.minute, dt.second
            ));
        }
        let days = days_from_civil(dt.year, dt.month, dt.day)
            .ok_or_else(|| format!("Invalid date {}-{:02}-{:02}", dt.year, dt.month, dt.day))?;
        let epoch = days * 86400
            + i64::from(dt.hour) * 3600
            + i64::from(dt.minute) * 60
            + i64::from(dt.second);
        if epoch < 0 {
            return Err("Clock cannot be set before 1970-01-01".to_string());
        }
        self.base = now;
        self.epoch_at_base = epoch as u64;
        Ok(())
    }

    /// `clock set` with a month name, as typed on the CLI
    /// (`clock set 11:26:37 2 Dec 2026`). `time` is `HH:MM:SS`.
    pub fn set_from_cli(
        &mut self,
        now: Instant,
        time: &str,
        day: u32,
        month: &str,
        year: i64,
    ) -> Result<(), String> {
        let parts: Vec<&str> = time.split(':').collect();
        if parts.len() != 3 {
            return Err(format!("Invalid time '{time}' (expected HH:MM:SS)"));
        }
        let (hour, minute, second) = (
            parts[0].parse::<u32>(),
            parts[1].parse::<u32>(),
            parts[2].parse::<u32>(),
        );
        let (Ok(hour), Ok(minute), Ok(second)) = (hour, minute, second) else {
            return Err(format!("Invalid time '{time}' (expected HH:MM:SS)"));
        };
        let month = parse_month(month).ok_or_else(|| format!("Invalid month '{month}'"))?;
        self.set_utc(now, ClockDateTime::new(year, month, day, hour, minute, second))
    }

    /// `clock timezone <name> <offset-hours> [offset-minutes]`.
    /// The offset is the whole timezone offset from UTC.
    pub fn set_timezone(&mut self, name: &str, offset_hours: i32, offset_minutes: i32) {
        self.tz_name = name.to_string();
        self.tz_offset_minutes = offset_hours * 60 + offset_minutes;
    }

    /// `show clock` line, e.g.
    /// `16:56:37.000 IST Wed Dec  2 2026`.
    pub fn show_clock_line(&self, now: Instant) -> String {
        let p = self.now_parts(now);
        format!(
            "{:02}:{:02}:{:02}.000 {} {} {} {:2} {}",
            p.hour,
            p.minute,
            p.second,
            self.tz_name,
            WEEKDAYS[p.weekday as usize],
            MONTHS[(p.month - 1) as usize],
            p.day,
            p.year
        )
    }

    /// `show clock` lines (one line: the current time).
    pub fn show_lines(&self, now: Instant) -> Vec<String> {
        vec![self.show_clock_line(now)]
    }

    /// `show running-config` lines. `clock set` is NOT saved
    /// (the time is state, not config, on real devices); only the
    /// timezone is config.
    pub fn save_lines(&self) -> Vec<String> {
        if self.tz_offset_minutes == 0 && self.tz_name == "UTC" {
            return Vec::new();
        }
        let sign = if self.tz_offset_minutes < 0 { "-" } else { "" };
        let abs = self.tz_offset_minutes.abs();
        vec![format!(
            "clock timezone {} {}{} {}",
            self.tz_name,
            sign,
            abs / 60,
            abs % 60
        )]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn clock_set_and_show_known_date() {
        let t0 = Instant::now();
        let mut clock = DeviceClock::new_default();
        // 2026-12-02 11:26:37 UTC — a Wednesday.
        clock
            .set_utc(t0, ClockDateTime::new(2026, 12, 2, 11, 26, 37))
            .unwrap();
        let p = clock.now_parts(t0);
        assert_eq!((p.year, p.month, p.day), (2026, 12, 2));
        assert_eq!((p.hour, p.minute, p.second), (11, 26, 37));
        assert_eq!(WEEKDAYS[p.weekday as usize], "Wed");
        assert_eq!(clock.show_clock_line(t0), "11:26:37.000 UTC Wed Dec  2 2026");
        // The clock advances with the monotonic base.
        let p2 = clock.now_parts(t0 + Duration::from_secs(3600 + 23));
        assert_eq!((p2.hour, p2.minute, p2.second), (12, 27, 0));
        // Crossing midnight rolls the date.
        let p3 = clock.now_parts(t0 + Duration::from_secs(12 * 3600 + 34 * 60));
        assert_eq!((p3.year, p3.month, p3.day), (2026, 12, 3));
        assert_eq!((p3.hour, p3.minute), (0, 0));
    }

    #[test]
    fn clock_timezone_arithmetic() {
        let t0 = Instant::now();
        let mut clock = DeviceClock::new_default();
        clock.set_utc(t0, ClockDateTime::new(2026, 12, 2, 11, 26, 37)).unwrap();
        clock.set_timezone("IST", 5, 30);
        let p = clock.now_parts(t0);
        assert_eq!((p.hour, p.minute, p.second), (16, 56, 37));
        assert_eq!((p.year, p.month, p.day), (2026, 12, 2));
        assert!(clock.show_clock_line(t0).contains("IST"));
        assert!(clock.save_lines().join("\n").contains("clock timezone IST 5 30"));
        // Negative offset crossing back a day.
        clock.set_timezone("PST", -8, 0);
        let p = clock.now_parts(t0);
        assert_eq!((p.hour, p.minute), (3, 26));
        assert_eq!((p.year, p.month, p.day), (2026, 12, 2));
        // UTC default saves nothing.
        let mut utc = DeviceClock::new_default();
        utc.set_utc(t0, ClockDateTime::new(2026, 1, 1, 0, 0, 0)).unwrap();
        assert!(utc.save_lines().is_empty());
    }

    #[test]
    fn clock_set_from_cli_and_validation() {
        let t0 = Instant::now();
        let mut clock = DeviceClock::new_default();
        clock.set_from_cli(t0, "11:26:37", 2, "Dec", 2026).unwrap();
        assert_eq!(clock.now_parts(t0).day, 2);
        clock.set_from_cli(t0, "00:00:00", 1, "1", 2026).unwrap();
        assert_eq!(clock.now_parts(t0).month, 1);
        assert!(clock.set_from_cli(t0, "25:00:00", 1, "Jan", 2026).is_err());
        assert!(clock.set_from_cli(t0, "00:00:00", 30, "Feb", 2026).is_err());
        assert!(clock.set_from_cli(t0, "00:00:00", 1, "Foo", 2026).is_err());
        assert!(clock.set_utc(t0, ClockDateTime::new(2026, 2, 29, 0, 0, 0)).is_err(), "2026 is not a leap year");
        assert!(clock.set_utc(t0, ClockDateTime::new(2024, 2, 29, 0, 0, 0)).is_ok(), "2024 is a leap year");
        assert_eq!(parse_month("dec"), Some(12));
        assert_eq!(parse_month("13"), None);
    }

    #[test]
    fn civil_roundtrip() {
        for (y, m, d) in [
            (1970, 1, 1),
            (2000, 2, 29),
            (2026, 12, 2),
            (1999, 12, 31),
            (2038, 1, 19),
        ] {
            let days = days_from_civil(y, m, d).unwrap();
            assert_eq!(civil_from_days(days), (y, m, d));
        }
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        // 1970-01-01 was a Thursday.
        let clock = DeviceClock::new(Instant::now(), 0);
        assert_eq!(clock.now_parts(clock.base).weekday, 4);
    }
}
