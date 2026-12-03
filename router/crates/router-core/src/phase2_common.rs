//! Shared types for Phase 2 modules (DESIGN.md §13, Phase 2 plan §5).
//!
//! Phase 2 modules are written as self-contained state machines with NO
//! dependency on `crate::model::Router` (its Phase 2 fields do not exist
//! until integration). They communicate RIB changes and UDP output to the
//! coordinator through these plain types:
//!
//! - [`RouteUpdate`] / [`Route6Update`]: a route a protocol wants
//!   installed in the RIB. The module's `route_updates()` drains them;
//!   integration applies them via `Rib::install` / `V6Rib::install`
//!   (longest-prefix + lowest-AD + lowest-metric wins, as in Phase 1).
//! - [`RouteWithdraw`] / [`Route6Withdraw`]: a route to remove.
//! - [`UdpOut`]: one UDP datagram a module wants sent (RADIUS, NTP,
//!   DNS, TFTP, NetFlow, sFlow, DHCPv6 replies, …). Integration binds
//!   the sockets (same pattern as `snmp.rs`) and sends them.
//!
//! Frame I/O uses the existing `crate::OutFrame { port, frame }` from
//! `lib.rs` — modules return `Vec<OutFrame>` from `tick` / `on_packet`
//! and the dataplane integration sends them.

use std::net::SocketAddr;

/// One IPv4 route to install in the RIB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteUpdate {
    /// Network address, host-order `u32`.
    pub prefix: u32,
    /// Prefix length.
    pub len: u8,
    /// VRF name (`"default"` for the global table).
    pub vrf: String,
    /// Next hop, `None` = directly connected.
    pub next_hop: Option<u32>,
    /// Egress interface index (1-based), if known.
    pub out_if: Option<usize>,
    /// Administrative distance (Cisco AD table: OSPF 110, IS-IS 115,
    /// RIP 120, eBGP 20 / EOS 200, iBGP 200, EIGRP 90/170/5).
    pub admin_distance: u8,
    /// Protocol metric (OSPF cost, RIP hop count, EIGRP composite, …).
    pub metric: u32,
    /// Protocol code for `show ip route` (`"O"`, `"i"`, `"R"`, `"D"`,
    /// `"B"`, `"S"`, …).
    pub protocol: &'static str,
    /// Optional route tag.
    pub tag: Option<u32>,
}

/// One IPv6 route to install in the IPv6 RIB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route6Update {
    /// Network address, host-order `u128`.
    pub prefix: u128,
    /// Prefix length.
    pub len: u8,
    /// VRF name.
    pub vrf: String,
    /// Next hop, `None` = directly connected.
    pub next_hop: Option<u128>,
    /// Egress interface index (1-based), if known.
    pub out_if: Option<usize>,
    /// Administrative distance.
    pub admin_distance: u8,
    /// Protocol metric.
    pub metric: u32,
    /// Protocol code (`"O"`, `"R"`, `"B"`, …).
    pub protocol: &'static str,
    /// Optional route tag.
    pub tag: Option<u32>,
}

/// One IPv4 route to withdraw from the RIB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteWithdraw {
    /// Network address, host-order `u32`.
    pub prefix: u32,
    /// Prefix length.
    pub len: u8,
    /// VRF name.
    pub vrf: String,
    /// Protocol that installed it (only that protocol's route is removed).
    pub protocol: &'static str,
}

/// One IPv6 route to withdraw from the IPv6 RIB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route6Withdraw {
    /// Network address, host-order `u128`.
    pub prefix: u128,
    /// Prefix length.
    pub len: u8,
    /// VRF name.
    pub vrf: String,
    /// Protocol that installed it.
    pub protocol: &'static str,
}

impl RouteWithdraw {
    /// Build a withdraw matching a [`RouteUpdate`] exactly.
    pub fn of(update: &RouteUpdate) -> Self {
        RouteWithdraw {
            prefix: update.prefix,
            len: update.len,
            vrf: update.vrf.clone(),
            protocol: update.protocol,
        }
    }
}

impl Route6Withdraw {
    /// Build a withdraw matching a [`Route6Update`] exactly.
    pub fn of(update: &Route6Update) -> Self {
        Route6Withdraw {
            prefix: update.prefix,
            len: update.len,
            vrf: update.vrf.clone(),
            protocol: update.protocol,
        }
    }
}

/// One UDP datagram a module wants sent, with its destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpOut {
    /// Destination socket address (IP + port).
    pub dst: SocketAddr,
    /// Complete UDP payload bytes.
    pub payload: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn withdraw_matches_update() {
        let u = RouteUpdate {
            prefix: 0x0a00_0000,
            len: 8,
            vrf: "default".to_string(),
            next_hop: Some(0x0a00_0001),
            out_if: Some(1),
            admin_distance: 110,
            metric: 11,
            protocol: "O",
            tag: None,
        };
        let w = RouteWithdraw::of(&u);
        assert_eq!(w.prefix, 0x0a00_0000);
        assert_eq!(w.len, 8);
        assert_eq!(w.vrf, "default");
        assert_eq!(w.protocol, "O");
    }

    #[test]
    fn withdraw6_matches_update6() {
        let u = Route6Update {
            prefix: 0x20010db8000000000000000000000000,
            len: 32,
            vrf: "default".to_string(),
            next_hop: None,
            out_if: Some(1),
            admin_distance: 110,
            metric: 1,
            protocol: "O",
            tag: Some(7),
        };
        let w = Route6Withdraw::of(&u);
        assert_eq!(w.len, 32);
        assert_eq!(w.prefix, 0x20010db8000000000000000000000000);
        assert_eq!(w.protocol, "O");
    }
}
