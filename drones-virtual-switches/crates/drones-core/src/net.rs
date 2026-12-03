//! IPv4 helpers (std-only). No external IP crate is used.

use std::net::Ipv4Addr;

/// Parse a dotted-quad address. Returns None on failure.
pub fn parse_ipv4(s: &str) -> Option<Ipv4Addr> {
    s.parse::<Ipv4Addr>().ok()
}

/// Parse "A.B.C.D/len" or "A.B.C.D" (host, /32).
pub fn parse_prefix(s: &str) -> Option<(Ipv4Addr, u8)> {
    if let Some((ip, len)) = s.split_once('/') {
        let len: u8 = len.parse().ok()?;
        if len > 32 {
            return None;
        }
        Some((parse_ipv4(ip)?, len))
    } else {
        Some((parse_ipv4(s)?, 32))
    }
}

/// Parse "A.B.C.D <netmask>" into (network, prefix-len).
pub fn parse_prefix_mask(ip: &str, mask: &str) -> Option<(Ipv4Addr, u8)> {
    let addr = parse_ipv4(ip)?;
    let m = parse_ipv4(mask)?;
    let bits = u32::from(m);
    // A valid netmask is a run of 1s followed by 0s.
    let len = bits.count_ones();
    let expect = if len == 0 { 0u32 } else { (!0u32) << (32 - len) };
    if bits != expect {
        return None;
    }
    Some((addr, len as u8))
}

/// IOS wildcard mask "0.0.0.255" -> prefix length (inverse of netmask).
/// Returns None if the wildcard is not a contiguous inverse mask.
pub fn wildcard_to_prefix(wildcard: &str) -> Option<u8> {
    let w = parse_ipv4(wildcard)?;
    let bits = u32::from(w);
    let mask = !bits;
    let len = mask.count_ones();
    let expect = if len == 0 { 0u32 } else { (!0u32) << (32 - len) };
    if mask != expect {
        return None;
    }
    Some(len as u8)
}

/// Prefix length -> netmask string, e.g. 24 -> "255.255.255.0".
pub fn prefix_to_mask(len: u8) -> String {
    let bits: u32 = if len == 0 { 0 } else { (!0u32) << (32 - len) };
    Ipv4Addr::from(bits).to_string()
}

/// Network address of addr/len.
pub fn network_of(addr: Ipv4Addr, len: u8) -> Ipv4Addr {
    let bits: u32 = if len == 0 { 0 } else { (!0u32) << (32 - len) };
    Ipv4Addr::from(u32::from(addr) & bits)
}

/// Broadcast address of addr/len.
pub fn broadcast_of(addr: Ipv4Addr, len: u8) -> Ipv4Addr {
    let bits: u32 = if len == 0 { 0 } else { (!0u32) << (32 - len) };
    Ipv4Addr::from(u32::from(addr) | !bits)
}

/// True if `ip` lies in network `net/len`.
pub fn in_prefix(ip: Ipv4Addr, net: Ipv4Addr, len: u8) -> bool {
    network_of(ip, len) == network_of(net, len)
}

/// True if prefix (net1/len1) is contained in (net2/len2).
pub fn prefix_contains(net1: Ipv4Addr, len1: u8, net2: Ipv4Addr, len2: u8) -> bool {
    len2 <= len1 && network_of(net1, len2) == network_of(net2, len2)
}

/// Render "A.B.C.D/len".
pub fn fmt_prefix(addr: Ipv4Addr, len: u8) -> String {
    format!("{}/{}", addr, len)
}

/// Render "A.B.C.D mask".
pub fn fmt_prefix_mask(addr: Ipv4Addr, len: u8) -> String {
    format!("{} {}", addr, prefix_to_mask(len))
}

/// Parse a duration-ish "HH:MM:SS" countdown from seconds.
pub fn fmt_hms(total_secs: u64) -> String {
    let h = total_secs / 3600;
    let m = (total_secs % 3600) / 60;
    let s = total_secs % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}

/// Parse an IOS-style uptime-ish duration into "N weeks, N days, N hours and N minutes"
/// (zero units omitted, EOS style).
pub fn fmt_uptime_eos(secs: u64) -> String {
    let weeks = secs / (7 * 86400);
    let days = (secs % (7 * 86400)) / 86400;
    let hours = (secs % 86400) / 3600;
    let mins = (secs % 3600) / 60;
    let mut parts: Vec<String> = Vec::new();
    if weeks > 0 {
        parts.push(format!("{} week{}", weeks, if weeks == 1 { "" } else { "s" }));
    }
    if days > 0 {
        parts.push(format!("{} day{}", days, if days == 1 { "" } else { "s" }));
    }
    if hours > 0 {
        parts.push(format!("{} hour{}", hours, if hours == 1 { "" } else { "s" }));
    }
    if mins > 0 || parts.is_empty() {
        parts.push(format!("{} minute{}", mins, if mins == 1 { "" } else { "s" }));
    }
    if parts.len() > 1 {
        let last = parts.pop().unwrap();
        format!("{} and {}", parts.join(", "), last)
    } else {
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix_roundtrip() {
        assert_eq!(parse_prefix("10.0.0.0/24"), Some((Ipv4Addr::new(10, 0, 0, 0), 24)));
        assert_eq!(parse_prefix_mask("10.0.0.1", "255.255.255.0"), Some((Ipv4Addr::new(10, 0, 0, 1), 24)));
        assert_eq!(wildcard_to_prefix("0.0.0.255"), Some(24));
        assert_eq!(wildcard_to_prefix("0.0.255.255"), Some(16));
        assert_eq!(prefix_to_mask(24), "255.255.255.0");
        assert!(in_prefix(Ipv4Addr::new(10, 0, 0, 5), Ipv4Addr::new(10, 0, 0, 0), 24));
        assert!(!in_prefix(Ipv4Addr::new(10, 0, 1, 5), Ipv4Addr::new(10, 0, 0, 0), 24));
        assert_eq!(network_of(Ipv4Addr::new(10, 0, 0, 5), 24), Ipv4Addr::new(10, 0, 0, 0));
        assert_eq!(fmt_hms(3661), "01:01:01");
        assert_eq!(fmt_uptime_eos(90061), "1 day, 1 hour and 1 minute");
    }
}
