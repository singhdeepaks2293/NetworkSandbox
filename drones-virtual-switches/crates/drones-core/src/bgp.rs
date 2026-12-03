//! BGP neighbour FSM (RFC 4271 states, simulated open exchange — see
//! `docs/architecture.md`: no TCP/179 or BGP messages on the wire in v1;
//! peer presence comes from the shared neighbour registry, EMULATED).

use std::net::Ipv4Addr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BgpState {
    Idle,
    Connect,
    OpenSent,
    OpenConfirm,
    Established,
}

impl BgpState {
    pub fn as_str(&self) -> &'static str {
        match self {
            BgpState::Idle => "Idle",
            BgpState::Connect => "Connect",
            BgpState::OpenSent => "OpenSent",
            BgpState::OpenConfirm => "OpenConfirm",
            BgpState::Established => "Established",
        }
    }

    /// EOS `show ip bgp summary` renders Established as `Estab`.
    pub fn as_eos_str(&self) -> &'static str {
        match self {
            BgpState::Established => "Estab",
            other => other.as_str(),
        }
    }

    pub fn next(&self) -> Option<BgpState> {
        match self {
            BgpState::Idle => Some(BgpState::Connect),
            BgpState::Connect => Some(BgpState::OpenSent),
            BgpState::OpenSent => Some(BgpState::OpenConfirm),
            BgpState::OpenConfirm => Some(BgpState::Established),
            BgpState::Established => None,
        }
    }
}

/// Runtime state for one configured BGP neighbour.
#[derive(Clone, Debug)]
pub struct BgpNbrState {
    pub addr: Ipv4Addr,
    pub remote_as: u32,
    pub state: BgpState,
    pub ticks_in_state: u32,
    pub up_secs: Option<u64>,
    pub msg_rcvd: u64,
    pub msg_sent: u64,
    pub pfx_rcd: u64,
    /// Ticks since the last keepalive was counted (Established only).
    pub keepalive_ticks: u32,
}

impl BgpNbrState {
    pub fn new(addr: Ipv4Addr, remote_as: u32) -> BgpNbrState {
        BgpNbrState {
            addr,
            remote_as,
            state: BgpState::Idle,
            ticks_in_state: 0,
            up_secs: None,
            msg_rcvd: 0,
            msg_sent: 0,
            pfx_rcd: 0,
            keepalive_ticks: 0,
        }
    }

    /// Advance one tick. `peer_present` says a matching peer was seen in
    /// the neighbour registry this tick; `timer_scale` accelerates timers.
    /// `peer_prefixes` is the number of prefixes the peer advertises
    /// (counted as PfxRcd once Established). Returns true on state change.
    pub fn tick(
        &mut self,
        peer_present: bool,
        peer_prefixes: u64,
        keepalive: u16,
        timer_scale: f64,
    ) -> bool {
        if !peer_present {
            if self.state != BgpState::Idle {
                self.state = BgpState::Idle;
                self.ticks_in_state = 0;
                self.up_secs = None;
                self.msg_rcvd = 0;
                self.msg_sent = 0;
                self.pfx_rcd = 0;
                return true;
            }
            return false;
        }
        self.ticks_in_state += 1;
        // Two ticks per FSM step (scaled, minimum 1).
        let need = ((2.0 * timer_scale).ceil() as u32).max(1);
        if self.ticks_in_state >= need {
            if let Some(next) = self.state.next() {
                self.state = next;
                self.ticks_in_state = 0;
                match next {
                    BgpState::OpenSent => {
                        self.msg_sent += 1;
                    }
                    BgpState::OpenConfirm => {
                        self.msg_rcvd += 1;
                    }
                    BgpState::Established => {
                        self.up_secs = Some(0);
                        self.pfx_rcd = peer_prefixes;
                    }
                    _ => {}
                }
                return true;
            }
        }
        if self.state == BgpState::Established {
            if let Some(u) = self.up_secs.as_mut() {
                *u += 1;
            }
            self.keepalive_ticks += 1;
            let ka_ticks = ((keepalive as f64) * timer_scale).ceil() as u32;
            if self.keepalive_ticks >= ka_ticks.max(1) {
                self.keepalive_ticks = 0;
                self.msg_rcvd += 1;
                self.msg_sent += 1;
            }
            self.pfx_rcd = peer_prefixes;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fsm_reaches_established() {
        let mut n = BgpNbrState::new("10.0.0.2".parse().unwrap(), 65002);
        for _ in 0..20 {
            n.tick(true, 3, 60, 0.1);
            if n.state == BgpState::Established {
                break;
            }
        }
        assert_eq!(n.state, BgpState::Established);
        assert_eq!(n.pfx_rcd, 3);
        assert!(n.msg_rcvd > 0 && n.msg_sent > 0);
    }

    #[test]
    fn peer_loss_returns_to_idle() {
        let mut n = BgpNbrState::new("10.0.0.2".parse().unwrap(), 65002);
        for _ in 0..20 {
            n.tick(true, 3, 60, 0.1);
        }
        assert_eq!(n.state, BgpState::Established);
        assert!(n.tick(false, 0, 60, 0.1));
        assert_eq!(n.state, BgpState::Idle);
        assert_eq!(n.pfx_rcd, 0);
    }
}
