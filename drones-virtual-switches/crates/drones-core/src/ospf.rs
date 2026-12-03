//! OSPFv2 neighbour state machine (RFC 2328 states, simulated hello
//! exchange — see `docs/architecture.md`: no OSPF frames on the wire in v1;
//! peer presence comes from the shared neighbour registry, EMULATED).

use std::net::Ipv4Addr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OspfState {
    Down,
    Init,
    TwoWay,
    ExStart,
    Exchange,
    Loading,
    Full,
}

impl OspfState {
    pub fn as_str(&self) -> &'static str {
        match self {
            OspfState::Down => "DOWN",
            OspfState::Init => "INIT",
            OspfState::TwoWay => "2-WAY",
            OspfState::ExStart => "EXSTART",
            OspfState::Exchange => "EXCHANGE",
            OspfState::Loading => "LOADING",
            OspfState::Full => "FULL",
        }
    }

    /// Next state in the adjacency progression (None = terminal).
    pub fn next(&self) -> Option<OspfState> {
        match self {
            OspfState::Down => Some(OspfState::Init),
            OspfState::Init => Some(OspfState::TwoWay),
            OspfState::TwoWay => Some(OspfState::ExStart),
            OspfState::ExStart => Some(OspfState::Exchange),
            OspfState::Exchange => Some(OspfState::Loading),
            OspfState::Loading => Some(OspfState::Full),
            OspfState::Full => None,
        }
    }
}

/// One OSPF neighbour on one interface.
#[derive(Clone, Debug)]
pub struct OspfNbr {
    pub id: Ipv4Addr,       // neighbour router ID
    pub pri: u8,            // neighbour priority
    pub state: OspfState,
    /// Seconds until the dead timer fires (counts down when no hello).
    pub dead_secs: u32,
    pub addr: Ipv4Addr,     // neighbour interface address
    pub iface: String,      // local interface
    pub process_id: u32,
    pub area: String,
    pub state_changes: u32,
    /// Ticks spent in the current state (tick = 1 real second).
    pub ticks_in_state: u32,
    /// Seconds since adjacency reached FULL (None until FULL).
    pub up_secs: Option<u64>,
    pub is_dr: bool,
    pub is_bdr: bool,
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    /// Our router ID (for DR/BDR display).
    pub local_id: Ipv4Addr,
    /// Our interface address (for detail output).
    pub local_addr: Ipv4Addr,
}

impl OspfNbr {
    // Nine parameters: the neighbour record is one flat constructor; a
    // builder would churn every call site for no behaviour change.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: Ipv4Addr,
        pri: u8,
        addr: Ipv4Addr,
        iface: &str,
        process_id: u32,
        area: &str,
        dead: u32,
        local_id: Ipv4Addr,
        local_addr: Ipv4Addr,
    ) -> OspfNbr {
        OspfNbr {
            id,
            pri,
            state: OspfState::Down,
            dead_secs: dead,
            addr,
            iface: iface.to_string(),
            process_id,
            area: area.to_string(),
            state_changes: 0,
            ticks_in_state: 0,
            up_secs: None,
            is_dr: false,
            is_bdr: false,
            dr: addr,
            bdr: local_addr,
            local_id,
            local_addr,
        }
    }

    /// State string as rendered in `show ip ospf neighbor`, including the
    /// DR/BDR/DROTHER suffix when FULL, or `/-` on point-to-point.
    pub fn display_state(&self, network_type: &str) -> String {
        if self.state == OspfState::Full {
            if network_type == "point-to-point" {
                return "FULL/ -".to_string();
            }
            if self.is_dr {
                return "FULL/DR".to_string();
            }
            if self.is_bdr {
                return "FULL/BDR".to_string();
            }
            return "FULL/DROTHER".to_string();
        }
        self.state.as_str().to_string()
    }

    /// Advance one tick. `peer_present` says a matching hello was seen this
    /// tick; `hello_interval` is the configured hello interval (seconds);
    /// `dead_interval` the dead interval; `timer_scale` accelerates timers
    /// for lab/test use (1.0 = real time). Returns true if the state changed.
    pub fn tick(
        &mut self,
        peer_present: bool,
        hello_interval: u32,
        dead_interval: u32,
        timer_scale: f64,
    ) -> bool {
        if peer_present {
            self.dead_secs = dead_interval;
        } else if self.dead_secs > 0 {
            self.dead_secs -= 1;
        }
        if !peer_present && self.dead_secs == 0 && self.state != OspfState::Down {
            self.set_state(OspfState::Down);
            self.up_secs = None;
            return true;
        }
        if !peer_present {
            return false;
        }
        self.ticks_in_state += 1;
        // Ticks required before leaving the current state. Hello-paced for
        // the early states, 1 tick for the database-exchange states.
        let need: u32 = match self.state {
            OspfState::Down | OspfState::Init => {
                ((hello_interval as f64) * timer_scale).ceil() as u32
            }
            _ => 1,
        };
        if self.ticks_in_state >= need.max(1) {
            if let Some(next) = self.state.next() {
                self.set_state(next);
                if next == OspfState::Full {
                    self.up_secs = Some(0);
                }
                return true;
            }
        }
        if self.state == OspfState::Full {
            if let Some(u) = self.up_secs.as_mut() {
                *u += 1;
            }
        }
        false
    }

    fn set_state(&mut self, s: OspfState) {
        self.state = s;
        self.state_changes += 1;
        self.ticks_in_state = 0;
    }

    /// DR/BDR election for a broadcast network: highest priority wins,
    /// ties broken by highest router ID. `candidates` are (router-id, pri)
    /// pairs including ourselves.
    pub fn elect_dr_bdr(&mut self, candidates: &[(Ipv4Addr, u8)], my_id: Ipv4Addr) {
        let mut sorted: Vec<(Ipv4Addr, u8)> = candidates.to_vec();
        sorted.sort_by_key(|c| std::cmp::Reverse((c.1, c.0)));
        let dr = sorted.first().map(|c| c.0).unwrap_or(my_id);
        let bdr = sorted.get(1).map(|c| c.0).unwrap_or(my_id);
        // Map router IDs back to interface addresses for display: the
        // neighbour's address is known; our own address is local_addr.
        self.dr = if dr == my_id { self.local_addr } else { self.addr };
        self.bdr = if bdr == my_id { self.local_addr } else { self.addr };
        self.is_dr = dr == self.id;
        self.is_bdr = bdr == self.id;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nbr() -> OspfNbr {
        OspfNbr::new(
            "2.2.2.2".parse().unwrap(),
            1,
            "10.1.1.2".parse().unwrap(),
            "Ethernet1",
            1,
            "0",
            40,
            "1.1.1.1".parse().unwrap(),
            "10.1.1.1".parse().unwrap(),
        )
    }

    #[test]
    fn progresses_to_full_with_peer() {
        let mut n = nbr();
        // hello 10, scale 0.1 -> 1 tick per early state.
        for _ in 0..30 {
            n.tick(true, 10, 40, 0.1);
            if n.state == OspfState::Full {
                break;
            }
        }
        assert_eq!(n.state, OspfState::Full);
        assert!(n.state_changes >= 6);
    }

    #[test]
    fn dead_timer_drops_to_down() {
        let mut n = nbr();
        for _ in 0..30 {
            n.tick(true, 10, 40, 0.1);
        }
        assert_eq!(n.state, OspfState::Full);
        // Peer disappears; dead 40 ticks.
        let mut changed = false;
        for _ in 0..45 {
            if n.tick(false, 10, 40, 0.1) {
                changed = true;
            }
        }
        assert!(changed);
        assert_eq!(n.state, OspfState::Down);
    }

    #[test]
    fn dr_election_highest_priority_then_rid() {
        let mut n = nbr();
        let me: Ipv4Addr = "1.1.1.1".parse().unwrap();
        let peer: Ipv4Addr = "2.2.2.2".parse().unwrap();
        n.elect_dr_bdr(&[(me, 1), (peer, 1)], me);
        // Tie on priority -> highest RID (peer) is DR; the neighbour is DR.
        // `is_dr`/`is_bdr` describe the *neighbour's* role (what
        // `show ip ospf neighbor` renders as FULL/DR, FULL/BDR).
        assert!(n.is_dr);
        assert!(!n.is_bdr);
        n.elect_dr_bdr(&[(me, 10), (peer, 1)], me);
        // We have pri 10 -> we are DR, the neighbour is BDR.
        assert!(n.is_bdr);
        assert!(!n.is_dr);
    }
}
