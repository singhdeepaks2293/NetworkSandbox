//! Banners / MOTD / login / exec-timeout / terminal, both flavours.
//!
//! References:
//! - Cisco IOS-XE: `banner motd <delim> ... <delim>`,
//!   `banner login`, `banner exec`, `exec-timeout <min> <sec>`,
//!   `terminal length <n>`, `terminal monitor` / `no terminal monitor`,
//!   `show banner motd`, `show terminal`.
//! - Arista EOS: `banner motd`, `banner login`, `exec-timeout`,
//!   `terminal length`, `terminal monitor`, `show banner motd`,
//!   `show terminal`.
//!
//! Pure config/state: the banner store holds the banner texts
//! with their delimiting characters; the coordinator renders the
//! MOTD at login and enforces `exec-timeout`. Terminal settings
//! (`length`, `monitor`) are session settings held here for
//! `show terminal`. Nothing is faked: `show banner motd` prints
//! exactly the stored text, and with no banner configured it
//! says so.

/// Which banner is being configured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BannerKind {
    /// Message of the day (shown before login).
    Motd,
    /// Login banner (shown at the login prompt).
    Login,
    /// Exec banner (shown when entering privileged exec).
    Exec,
}

impl BannerKind {
    /// Parse the CLI banner word.
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "motd" => Some(BannerKind::Motd),
            "login" => Some(BannerKind::Login),
            "exec" => Some(BannerKind::Exec),
            _ => None,
        }
    }

    /// CLI spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            BannerKind::Motd => "motd",
            BannerKind::Login => "login",
            BannerKind::Exec => "exec",
        }
    }
}

/// One stored banner: text plus the delimiting character that
/// terminates it on the CLI (Cisco/EOS `banner motd ^C ... ^C`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Banner {
    /// Delimiting character (any non-alphanumeric, non-space char).
    pub delimiter: char,
    /// Banner text (never contains the delimiter).
    pub text: String,
}

impl Banner {
    /// Create a banner, validating the delimiter and the text.
    /// The delimiter must be a single non-alphanumeric, non-space
    /// character; the text must not contain it (it terminates the
    /// banner on input). Returns an exact error on bad input.
    pub fn new(delimiter: char, text: &str) -> Result<Self, String> {
        if delimiter.is_alphanumeric() || delimiter.is_whitespace() {
            return Err(format!(
                "Invalid banner delimiter '{delimiter}' (must be a non-alphanumeric, non-space character)"
            ));
        }
        if text.contains(delimiter) {
            return Err(format!(
                "Banner text contains the delimiter '{delimiter}'"
            ));
        }
        Ok(Banner {
            delimiter,
            text: text.to_string(),
        })
    }
}

/// Banner + terminal state for one router.
#[derive(Debug, Clone)]
pub struct BannerState {
    /// Message of the day.
    pub motd: Option<Banner>,
    /// Login banner.
    pub login: Option<Banner>,
    /// Exec banner.
    pub exec: Option<Banner>,
    /// `exec-timeout <minutes> <seconds>` (line config).
    /// `None` = never times out (Cisco default is 10 minutes on
    /// console lines; the daemon default here is "not configured",
    /// and the coordinator applies its own default — this state
    /// only records what was explicitly configured).
    pub exec_timeout: Option<(u32, u32)>,
    /// `terminal length`: lines per page (0 = no pause, Cisco
    /// default 24). Valid range 0–512.
    pub terminal_length: u32,
    /// `terminal width`: columns (0 = default 80). Valid range 0–512.
    pub terminal_width: u32,
    /// `terminal monitor`: syslog lines go to this terminal.
    pub terminal_monitor: bool,
}

impl Default for BannerState {
    fn default() -> Self {
        BannerState {
            motd: None,
            login: None,
            exec: None,
            exec_timeout: None,
            terminal_length: 24,
            terminal_width: 80,
            terminal_monitor: false,
        }
    }
}

impl BannerState {
    /// Create empty banner state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Flavours this feature exists on (both).
    pub fn flavours() -> &'static [crate::flavour::Flavour] {
        &[
            crate::flavour::Flavour::Eos,
            crate::flavour::Flavour::Iosxe,
        ]
    }

    /// Set a banner (validates delimiter + text).
    pub fn set_banner(
        &mut self,
        kind: BannerKind,
        delimiter: char,
        text: &str,
    ) -> Result<(), String> {
        let banner = Banner::new(delimiter, text)?;
        match kind {
            BannerKind::Motd => self.motd = Some(banner),
            BannerKind::Login => self.login = Some(banner),
            BannerKind::Exec => self.exec = Some(banner),
        }
        Ok(())
    }

    /// Clear a banner (`no banner motd` etc.). Returns true when
    /// one was set.
    pub fn clear_banner(&mut self, kind: BannerKind) -> bool {
        let slot = match kind {
            BannerKind::Motd => &mut self.motd,
            BannerKind::Login => &mut self.login,
            BannerKind::Exec => &mut self.exec,
        };
        let had = slot.is_some();
        *slot = None;
        had
    }

    /// Get a banner.
    pub fn get_banner(&self, kind: BannerKind) -> Option<&Banner> {
        match kind {
            BannerKind::Motd => self.motd.as_ref(),
            BannerKind::Login => self.login.as_ref(),
            BannerKind::Exec => self.exec.as_ref(),
        }
    }

    /// Set `exec-timeout <minutes> <seconds>`.
    /// Cisco range: minutes 0–35791, seconds 0–59.
    pub fn set_exec_timeout(&mut self, minutes: u32, seconds: u32) -> Result<(), String> {
        if minutes > 35791 {
            return Err(format!(
                "Invalid exec-timeout minutes {minutes} (valid range 0-35791)"
            ));
        }
        if seconds > 59 {
            return Err(format!(
                "Invalid exec-timeout seconds {seconds} (valid range 0-59)"
            ));
        }
        self.exec_timeout = Some((minutes, seconds));
        Ok(())
    }

    /// Clear the exec-timeout (`no exec-timeout`).
    pub fn clear_exec_timeout(&mut self) {
        self.exec_timeout = None;
    }

    /// Set `terminal length <n>` (0–512; 0 = no pause).
    pub fn set_terminal_length(&mut self, n: u32) -> Result<(), String> {
        if n > 512 {
            return Err(format!("Invalid terminal length {n} (valid range 0-512)"));
        }
        self.terminal_length = n;
        Ok(())
    }

    /// Set `terminal width <n>` (0–512; 0 = default).
    pub fn set_terminal_width(&mut self, n: u32) -> Result<(), String> {
        if n > 512 {
            return Err(format!("Invalid terminal width {n} (valid range 0-512)"));
        }
        self.terminal_width = n;
        Ok(())
    }

    /// `show banner motd|login|exec` lines for one banner.
    pub fn show_banner_lines(&self, kind: BannerKind) -> Vec<String> {
        match self.get_banner(kind) {
            Some(b) => vec![b.text.clone()],
            None => vec![format!("No banner {} configured", kind.as_str())],
        }
    }

    /// `show terminal` lines, from real session settings.
    pub fn show_terminal_lines(&self) -> Vec<String> {
        vec![
            format!("Length: {} lines", self.terminal_length),
            format!("Width: {} columns", self.terminal_width),
            format!(
                "Terminal monitor: {}",
                if self.terminal_monitor { "on" } else { "off" }
            ),
            match self.exec_timeout {
                Some((m, s)) => format!("Exec timeout: {m} minutes {s} seconds"),
                None => "Exec timeout: not configured".to_string(),
            },
        ]
    }

    /// Combined `show` lines: all banners + terminal settings.
    pub fn show_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for kind in [BannerKind::Motd, BannerKind::Login, BannerKind::Exec] {
            lines.push(format!("Banner {}:", kind.as_str()));
            lines.extend(self.show_banner_lines(kind));
        }
        lines.extend(self.show_terminal_lines());
        lines
    }

    /// `show running-config` lines for banners + exec-timeout.
    /// Terminal `length`/`monitor` are per-session, not config.
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for kind in [BannerKind::Motd, BannerKind::Login, BannerKind::Exec] {
            if let Some(b) = self.get_banner(kind) {
                lines.push(format!("banner {} {}", kind.as_str(), b.delimiter));
                lines.push(b.text.clone());
                lines.push(b.delimiter.to_string());
            }
        }
        if let Some((m, s)) = self.exec_timeout {
            lines.push(format!("exec-timeout {m} {s}"));
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_set_get_clear_and_show() {
        let mut st = BannerState::new();
        assert!(st.show_banner_lines(BannerKind::Motd).join("\n").contains("No banner motd"));
        st.set_banner(BannerKind::Motd, '^', "Authorized users only.\nWelcome.")
            .unwrap();
        assert_eq!(
            st.get_banner(BannerKind::Motd).unwrap().text,
            "Authorized users only.\nWelcome."
        );
        assert_eq!(
            st.show_banner_lines(BannerKind::Motd),
            vec!["Authorized users only.\nWelcome.".to_string()]
        );
        let save = st.save_lines().join("\n");
        assert!(save.contains("banner motd ^"), "{save}");
        assert!(save.contains("Authorized users only."), "{save}");
        assert!(st.clear_banner(BannerKind::Motd));
        assert!(!st.clear_banner(BannerKind::Motd));
        assert!(st.get_banner(BannerKind::Motd).is_none());
    }

    #[test]
    fn banner_validation() {
        let mut st = BannerState::new();
        assert!(st.set_banner(BannerKind::Motd, 'A', "x").is_err());
        assert!(st.set_banner(BannerKind::Motd, ' ', "x").is_err());
        assert!(st.set_banner(BannerKind::Motd, '^', "has ^ inside").is_err());
        assert!(st.set_banner(BannerKind::Login, '#', "login banner").is_ok());
        assert_eq!(BannerKind::parse("motd"), Some(BannerKind::Motd));
        assert_eq!(BannerKind::parse("LOGIN"), Some(BannerKind::Login));
        assert_eq!(BannerKind::parse("banner"), None);
    }

    #[test]
    fn exec_timeout_and_terminal_settings() {
        let mut st = BannerState::new();
        assert_eq!(st.terminal_length, 24);
        assert!(!st.terminal_monitor);
        st.set_exec_timeout(10, 0).unwrap();
        assert_eq!(st.exec_timeout, Some((10, 0)));
        assert!(st.set_exec_timeout(35792, 0).is_err());
        assert!(st.set_exec_timeout(5, 60).is_err());
        st.set_terminal_length(0).unwrap();
        assert_eq!(st.terminal_length, 0);
        assert!(st.set_terminal_length(513).is_err());
        st.set_terminal_width(120).unwrap();
        assert!(st.set_terminal_width(513).is_err());
        st.terminal_monitor = true;
        let text = st.show_terminal_lines().join("\n");
        assert!(text.contains("Length: 0 lines"), "{text}");
        assert!(text.contains("Terminal monitor: on"), "{text}");
        assert!(text.contains("Exec timeout: 10 minutes 0 seconds"), "{text}");
        assert!(st.save_lines().join("\n").contains("exec-timeout 10 0"));
        st.clear_exec_timeout();
        assert!(st.exec_timeout.is_none());
    }

    #[test]
    fn banner_show_all_kinds() {
        let mut st = BannerState::new();
        st.set_banner(BannerKind::Exec, '%', "exec banner").unwrap();
        let text = st.show_lines().join("\n");
        assert!(text.contains("Banner motd:"), "{text}");
        assert!(text.contains("No banner motd configured"), "{text}");
        assert!(text.contains("exec banner"), "{text}");
    }
}
