//! Queuing — LLQ / CBWFQ / WFQ (Cisco) and EOS traffic-class
//! queues + WRR (REAL scheduling disciplines; both flavours).
//!
//! References:
//! - Cisco IOS XE: LLQ (`priority` + implicit policer in a
//!   `policy-map` class), CBWFQ (`bandwidth [percent |
//!   remaining percent | <kbps>]`), WFQ (`fair-queue`), `show
//!   policy-map interface` queue counters.
//! - Arista EOS: traffic classes 0-7 mapped to VOQs (TC6-7→VOQ3,
//!   TC4-5→VOQ2, TC2-3→VOQ1, TC0-1→VOQ0) served by WRR with weights
//!   2:3:6 (verified values from the v2 inventory); VOQ3 (the
//!   highest traffic classes) is served with strict priority above
//!   the WRR set.
//! - RFC 2309 (RED / queue management, background), WFQ as
//!   described in Demers/Keshav/Shenker and Cisco's fair-queue
//!   documentation (per-flow round-robin).
//!
//! Scheduling (all real, over real queued packets):
//! - LLQ classes are served first, in strict priority order
//!   (lowest `priority_level` first); a priority class carries an
//!   implicit policer — packets above the policed rate are DROPPED
//!   at dequeue, never forwarded over-rate.
//! - All other classes share the link by smooth weighted round
//!   robin (the nginx SWRR algorithm, deterministic): each class's
//!   weight is its WRR weight, its CBWFQ bandwidth share, or 1 for
//!   WFQ classes. Over time each class receives link share
//!   proportional to its weight — the EOS VOQ weights 2:3:6 give
//!   VOQ0:VOQ1:VOQ2 = 2:3:6.
//! - A WFQ class internally serves its flows round-robin
//!   (one packet per flow per turn, in flow-arrival order).
//!
//! DRAIN CONTRACT (same as `shape.rs`): this module owns the queues
//! but does NOT run a thread. The coordinator MUST call
//! [`QueueState::dequeue`] repeatedly (from the same 10 ms shaper
//! thread that drains `shape.rs`) and hand the returned packets to
//! the real dataplane. Packets are NEVER forwarded except through
//! `dequeue`. This module holds no reference to
//! [`crate::model::Router`].

use std::collections::{HashMap, VecDeque};
use std::time::Instant;

use crate::flavour::Flavour;

/// Flavours this module applies to (both).
pub fn flavours() -> &'static [Flavour] {
    crate::features::BOTH
}

/// Default per-class queue depth limit (packets).
pub const DEFAULT_MAX_QUEUE_PACKETS: usize = 64;

/// One packet held in a class queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedPacket {
    /// Full Ethernet frame, as it will be transmitted.
    pub frame: Vec<u8>,
    /// Billable packet length in bytes: the IP packet length
    /// (L3 billing — see `enqueue`), NOT `frame.len()`.
    pub len: usize,
    /// Egress interface (1-based) the frame leaves on.
    pub out_if: usize,
    /// Class the packet belongs to.
    pub class: String,
    /// Flow key (hash of src/dst/proto/ports, supplied by the
    /// coordinator) — WFQ round-robins over flows within a class.
    pub flow_key: u64,
    /// DSCP at enqueue time.
    pub dscp: u8,
    /// Instant the packet entered the queue.
    pub enqueued: Instant,
}

/// Result of an enqueue attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueEnqueueResult {
    /// Packet queued.
    Enqueued,
    /// Class queue full: packet dropped.
    DroppedQueueFull,
    /// No such class configured: packet dropped.
    DroppedUnknownClass,
    /// Queuing disabled: packet not queued.
    DroppedDisabled,
}

/// Bandwidth specification for a CBWFQ class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bandwidth {
    /// `bandwidth percent <n>` — percent of the interface rate.
    Percent(u8),
    /// `bandwidth remaining percent <n>` — percent of the
    /// bandwidth remaining after priority + other reservations.
    RemainingPercent(u8),
    /// `bandwidth <kbps>` — absolute kilobits per second.
    Kbps(u32),
}

impl Bandwidth {
    /// Weight used by the weighted round-robin scheduler. Percent
    /// and remaining-percent map 1:1; kbps maps to kbps/1000
    /// (minimum 1) so a 10 Mbps class weighs 10 against a
    /// 10-percent class.
    pub fn weight(&self) -> i64 {
        match self {
            Bandwidth::Percent(p) => (*p).max(1) as i64,
            Bandwidth::RemainingPercent(p) => (*p).max(1) as i64,
            Bandwidth::Kbps(k) => (*k / 1000).max(1) as i64,
        }
    }
}

/// Queueing discipline for one class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueMode {
    /// CBWFQ class with a bandwidth share.
    Cbwfq(Bandwidth),
    /// LLQ strict-priority class. `priority_level`: lower wins
    /// first (Cisco `priority level 1` is the highest). The
    /// implicit policer rate (`police_bps`, 0 = no policer) drops
    /// packets above the rate at dequeue.
    Llq {
        priority_level: u8,
        police_bps: u64,
    },
    /// WFQ class: per-flow round-robin inside the class.
    Wfq,
    /// EOS WRR class with an explicit weight.
    Wrr {
        weight: u32,
    },
}

impl QueueMode {
    /// Scheduler weight for the smooth weighted round robin.
    /// LLQ classes are not weighted (they are served strictly
    /// first); this returns 0 for them.
    pub fn weight(&self) -> i64 {
        match self {
            QueueMode::Cbwfq(b) => b.weight(),
            QueueMode::Llq { .. } => 0,
            QueueMode::Wfq => 1,
            QueueMode::Wrr { weight } => (*weight).max(1) as i64,
        }
    }

    /// Priority level for LLQ classes (`None` for other modes).
    pub fn priority_level(&self) -> Option<u8> {
        match self {
            QueueMode::Llq {
                priority_level, ..
            } => Some(*priority_level),
            _ => None,
        }
    }
}

/// Per-class counters (real packets only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QueueCounters {
    /// Packets enqueued.
    pub enqueued_packets: u64,
    /// Bytes enqueued.
    pub enqueued_bytes: u64,
    /// Packets released by `dequeue`.
    pub dequeued_packets: u64,
    /// Bytes released by `dequeue`.
    pub dequeued_bytes: u64,
    /// Packets dropped (queue full, or LLQ policer over-rate).
    pub dropped_packets: u64,
    /// Bytes dropped.
    pub dropped_bytes: u64,
}

/// One class queue.
#[derive(Debug)]
pub struct ClassQueue {
    /// Class name.
    pub name: String,
    /// Queueing discipline.
    pub mode: QueueMode,
    /// Maximum queued packets.
    pub max_queue_packets: usize,
    /// FIFO queue (used for CBWFQ / LLQ / WRR classes).
    pub queue: VecDeque<QueuedPacket>,
    /// Per-flow sub-queues (WFQ classes only), keyed by flow key.
    pub flows: HashMap<u64, VecDeque<QueuedPacket>>,
    /// Flow arrival order for WFQ round-robin.
    pub flow_order: Vec<u64>,
    /// Next WFQ flow index in `flow_order`.
    pub flow_rr: usize,
    /// SWRR current weight (weighted classes only).
    pub current_weight: i64,
    /// LLQ implicit-policer token bucket (bytes, fractional).
    pub police_tokens: f64,
    /// LLQ implicit-policer bucket capacity (bytes).
    pub police_burst: u64,
    /// Last LLQ policer refill instant.
    pub police_last: Instant,
    /// Real counters.
    pub counters: QueueCounters,
}

impl ClassQueue {
    /// Create a class queue. LLQ classes get a policer bucket sized
    /// to one second of the policed rate (burst = rate/8 bytes);
    /// the bucket starts FULL, same convention as `qos.rs`.
    pub fn new(name: &str, mode: QueueMode, now: Instant) -> Self {
        let (tokens, burst) = match mode {
            QueueMode::Llq { police_bps, .. } if police_bps > 0 => {
                let b = police_bps / 8;
                (b as f64, b)
            }
            _ => (0.0, 0),
        };
        ClassQueue {
            name: name.to_string(),
            mode,
            max_queue_packets: DEFAULT_MAX_QUEUE_PACKETS,
            queue: VecDeque::new(),
            flows: HashMap::new(),
            flow_order: Vec::new(),
            flow_rr: 0,
            current_weight: 0,
            police_tokens: tokens,
            police_burst: burst,
            police_last: now,
            counters: QueueCounters::default(),
        }
    }

    /// Total packets currently queued in this class (all flows).
    pub fn depth(&self) -> usize {
        self.queue.len() + self.flows.values().map(VecDeque::len).sum::<usize>()
    }

    /// Refill the LLQ implicit policer for elapsed time.
    fn police_refill(&mut self, now: Instant) {
        let police_bps = match self.mode {
            QueueMode::Llq { police_bps, .. } => police_bps,
            _ => return,
        };
        if police_bps == 0 {
            return;
        }
        let elapsed = now.saturating_duration_since(self.police_last);
        if elapsed.is_zero() {
            return;
        }
        let added = elapsed.as_secs_f64() * (police_bps as f64 / 8.0);
        self.police_tokens = (self.police_tokens + added).min(self.police_burst as f64);
        self.police_last = now;
    }

    /// Dequeue one packet from this class, applying the LLQ
    /// implicit policer (over-rate head packets are dropped and the
    /// next packet is tried). Returns `None` when the class is
    /// empty (or every packet was policed away).
    fn dequeue_one(&mut self, now: Instant) -> Option<QueuedPacket> {
        self.police_refill(now);
        let policed = match self.mode {
            QueueMode::Llq { police_bps, .. } => police_bps > 0,
            _ => false,
        };
        loop {
            let pkt = if self.mode == QueueMode::Wfq {
                self.dequeue_wfq_flow()
            } else {
                self.queue.pop_front()
            };
            let pkt = pkt?;
            if policed {
                if self.police_tokens >= pkt.len as f64 {
                    self.police_tokens -= pkt.len as f64;
                    self.counters.dequeued_packets += 1;
                    self.counters.dequeued_bytes += pkt.len as u64;
                    return Some(pkt);
                }
                // Over the implicit policer: drop and try the next packet.
                self.counters.dropped_packets += 1;
                self.counters.dropped_bytes += pkt.len as u64;
                continue;
            }
            self.counters.dequeued_packets += 1;
            self.counters.dequeued_bytes += pkt.len as u64;
            return Some(pkt);
        }
    }

    /// Dequeue one packet from the next non-empty WFQ flow
    /// (round-robin over `flow_order`).
    fn dequeue_wfq_flow(&mut self) -> Option<QueuedPacket> {
        if self.flow_order.is_empty() {
            return None;
        }
        for _ in 0..self.flow_order.len() {
            let key = self.flow_order[self.flow_rr % self.flow_order.len()];
            self.flow_rr = (self.flow_rr + 1) % self.flow_order.len();
            let empty = self.flows.get(&key).is_none_or(VecDeque::is_empty);
            if empty {
                continue;
            }
            let pkt = self.flows.get_mut(&key).and_then(VecDeque::pop_front);
            // An emptied flow keeps its slot (arrival order is
            // stable); it is simply skipped on later turns.
            return pkt;
        }
        None
    }
}

/// Map an EOS traffic class (0-7) to its VOQ (verified mapping
/// from the v2 inventory: TC6-7→VOQ3, TC4-5→VOQ2, TC2-3→VOQ1,
/// TC0-1→VOQ0).
pub fn voq_for_traffic_class(tc: u8) -> u8 {
    match tc {
        6 | 7 => 3,
        4 | 5 => 2,
        2 | 3 => 1,
        _ => 0,
    }
}

/// WRR weight for an EOS VOQ (verified 2:3:6). VOQ3 (traffic
/// classes 6-7) is served with strict priority above the WRR set,
/// so it has no WRR weight — this returns `None` for it.
pub fn voq_wrr_weight(voq: u8) -> Option<u32> {
    match voq {
        0 => Some(2),
        1 => Some(3),
        2 => Some(6),
        _ => None,
    }
}

/// WRR weight for a traffic class, via its VOQ. Returns `None` for
/// TC6-7 (strict priority, no WRR weight).
pub fn wrr_weight_for_traffic_class(tc: u8) -> Option<u32> {
    voq_wrr_weight(voq_for_traffic_class(tc))
}

/// Queuing state for one router: one queue per class.
#[derive(Debug, Default)]
pub struct QueueState {
    /// Whether queuing is enabled (off by default).
    pub enabled: bool,
    /// Class queues by name.
    pub classes: HashMap<String, ClassQueue>,
}

impl QueueState {
    /// Create empty, disabled queuing state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable queuing.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable queuing. Config and queued packets are retained;
    /// [`QueueState::enqueue`] refuses new packets while disabled
    /// and [`QueueState::dequeue`] returns `None`.
    pub fn disable(&mut self) {
        self.enabled = false;
    }

    /// Whether queuing is enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Add (or replace) a class queue.
    pub fn add_class(&mut self, name: &str, mode: QueueMode, now: Instant) {
        self.classes
            .insert(name.to_string(), ClassQueue::new(name, mode, now));
    }

    /// Remove a class queue. Returns true if one was present.
    pub fn remove_class(&mut self, name: &str) -> bool {
        self.classes.remove(name).is_some()
    }

    /// Set the queue-depth limit (packets) for a class. Returns
    /// false when the class does not exist.
    pub fn set_max_queue(&mut self, class: &str, max_packets: usize) -> bool {
        match self.classes.get_mut(class) {
            Some(c) => {
                c.max_queue_packets = max_packets;
                true
            }
            None => false,
        }
    }

    /// Enqueue one real packet into class `class` under flow key
    /// `flow_key` (WFQ round-robins over flows; other disciplines
    /// ignore the key). Drops on queue overflow — never silently
    /// forwards.
    /// Enqueue a real frame. `billable_len` is the length charged
    /// to the class counters (the IP packet length — L3 billing,
    /// see `shape.rs`). `frame` is the full Ethernet frame,
    /// transmitted as-is.
    // Eight parameters is the module's enqueue contract (see the
    // `shape.rs` note); a params struct would churn every caller.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &mut self,
        class: &str,
        flow_key: u64,
        frame: Vec<u8>,
        billable_len: usize,
        out_if: usize,
        dscp: u8,
        now: Instant,
    ) -> QueueEnqueueResult {
        if !self.enabled {
            return QueueEnqueueResult::DroppedDisabled;
        }
        let Some(c) = self.classes.get_mut(class) else {
            return QueueEnqueueResult::DroppedUnknownClass;
        };
        let len = billable_len;
        if c.depth() >= c.max_queue_packets {
            c.counters.dropped_packets += 1;
            c.counters.dropped_bytes += len as u64;
            return QueueEnqueueResult::DroppedQueueFull;
        }
        let pkt = QueuedPacket {
            frame,
            len,
            out_if,
            class: class.to_string(),
            flow_key,
            dscp,
            enqueued: now,
        };
        if c.mode == QueueMode::Wfq {
            if !c.flows.contains_key(&flow_key) {
                c.flow_order.push(flow_key);
            }
            c.flows
                .entry(flow_key)
                .or_insert_with(VecDeque::new)
                .push_back(pkt);
        } else {
            c.queue.push_back(pkt);
        }
        c.counters.enqueued_packets += 1;
        c.counters.enqueued_bytes += len as u64;
        QueueEnqueueResult::Enqueued
    }

    /// Dequeue one packet, applying the scheduling discipline:
    /// LLQ strict priority first (lowest priority level first),
    /// then smooth weighted round robin over the remaining
    /// non-empty classes. Returns `None` when every queue is
    /// empty (or every LLQ packet was policed away and no other
    /// class has packets). The coordinator must call this
    /// repeatedly (10 ms drain cadence, see module docs).
    pub fn dequeue(&mut self, now: Instant) -> Option<QueuedPacket> {
        if !self.enabled {
            return None;
        }
        // 1. LLQ strict priority, lowest level first.
        let mut llq: Vec<(u8, String)> = self
            .classes
            .values()
            .filter_map(|c| c.mode.priority_level().map(|lvl| (lvl, c.name.clone())))
            .collect();
        llq.sort_unstable();
        for (_, name) in llq {
            let c = self.classes.get_mut(&name)?;
            if c.depth() == 0 {
                continue;
            }
            if let Some(pkt) = c.dequeue_one(now) {
                return Some(pkt);
            }
            // Class drained only by policer drops; try the next LLQ class.
        }
        // 2. Smooth weighted round robin over the rest.
        let mut names: Vec<String> = self
            .classes
            .values()
            .filter(|c| c.mode.priority_level().is_none() && c.depth() > 0)
            .map(|c| c.name.clone())
            .collect();
        if names.is_empty() {
            return None;
        }
        names.sort_unstable();
        let total: i64 = names
            .iter()
            .map(|n| self.classes[n].mode.weight())
            .sum();
        let mut best: Option<String> = None;
        let mut best_w = i64::MIN;
        for n in &names {
            let c = self.classes.get_mut(n).expect("class listed above");
            c.current_weight += c.mode.weight();
            if c.current_weight > best_w {
                best_w = c.current_weight;
                best = Some(n.clone());
            }
        }
        let best = best?;
        let c = self.classes.get_mut(&best).expect("class selected above");
        c.current_weight -= total;
        c.dequeue_one(now)
    }

    /// Total queued packets across all classes.
    pub fn total_depth(&self) -> usize {
        self.classes.values().map(ClassQueue::depth).sum()
    }

    /// Counters for one class. Returns zero counters when the
    /// class does not exist.
    pub fn counters_for(&self, class: &str) -> QueueCounters {
        self.classes
            .get(class)
            .map(|c| c.counters)
            .unwrap_or_default()
    }

    /// `show policy-map interface` (queuing section) lines, from
    /// real state and real counters only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut names: Vec<&String> = self.classes.keys().collect();
        names.sort_unstable();
        let mut lines = Vec::new();
        for n in names {
            let c = &self.classes[n];
            let mode = match c.mode {
                QueueMode::Cbwfq(Bandwidth::Percent(p)) => {
                    format!("CBWFQ bandwidth percent {p}")
                }
                QueueMode::Cbwfq(Bandwidth::RemainingPercent(p)) => {
                    format!("CBWFQ bandwidth remaining percent {p}")
                }
                QueueMode::Cbwfq(Bandwidth::Kbps(k)) => {
                    format!("CBWFQ bandwidth {k} kbps")
                }
                QueueMode::Llq {
                    priority_level,
                    police_bps,
                } => format!("LLQ priority level {priority_level} police {police_bps} bps"),
                QueueMode::Wfq => "WFQ".to_string(),
                QueueMode::Wrr { weight } => format!("WRR weight {weight}"),
            };
            lines.push(format!(
                "Class {} ({}): queue {}/{} packets",
                n,
                mode,
                c.depth(),
                c.max_queue_packets
            ));
            lines.push(format!(
                "  enqueued {} packets, {} bytes; dequeued {} packets, {} bytes; dropped {} packets, {} bytes",
                c.counters.enqueued_packets,
                c.counters.enqueued_bytes,
                c.counters.dequeued_packets,
                c.counters.dequeued_bytes,
                c.counters.dropped_packets,
                c.counters.dropped_bytes
            ));
        }
        if lines.is_empty() {
            lines.push("No class queues configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (queuing section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut names: Vec<&String> = self.classes.keys().collect();
        names.sort_unstable();
        names
            .iter()
            .map(|n| {
                let c = &self.classes[*n];
                let mode = match c.mode {
                    QueueMode::Cbwfq(Bandwidth::Percent(p)) => {
                        format!("bandwidth percent {p}")
                    }
                    QueueMode::Cbwfq(Bandwidth::RemainingPercent(p)) => {
                        format!("bandwidth remaining percent {p}")
                    }
                    QueueMode::Cbwfq(Bandwidth::Kbps(k)) => {
                        format!("bandwidth {k}")
                    }
                    QueueMode::Llq {
                        priority_level,
                        police_bps,
                    } => format!("priority level {priority_level} police {police_bps}"),
                    QueueMode::Wfq => "fair-queue".to_string(),
                    QueueMode::Wrr { weight } => format!("wrr weight {weight}"),
                };
                format!("! class-queue {n}: {mode}")
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn drain_all(s: &mut QueueState, now: Instant) -> Vec<QueuedPacket> {
        let mut out = Vec::new();
        while let Some(p) = s.dequeue(now) {
            out.push(p);
        }
        out
    }

    #[test]
    fn llq_strict_priority_ordering() {
        let t0 = Instant::now();
        let mut s = QueueState::new();
        s.enable();
        s.add_class("VOICE", QueueMode::Llq { priority_level: 1, police_bps: 0 }, t0);
        s.add_class("VIDEO", QueueMode::Llq { priority_level: 2, police_bps: 0 }, t0);
        s.add_class("DATA", QueueMode::Cbwfq(Bandwidth::Percent(50)), t0);
        // Enqueue DATA first, then VIDEO, then VOICE: dequeue must
        // still serve VOICE, then VIDEO, then DATA (strict priority).
        s.enqueue("DATA", 1, vec![0u8; 100], 100, 1, 0, t0);
        s.enqueue("VIDEO", 2, vec![0u8; 100], 100, 1, 0, t0);
        s.enqueue("VOICE", 3, vec![0u8; 100], 100, 1, 0, t0);
        s.enqueue("DATA", 1, vec![0u8; 100], 100, 1, 0, t0);
        let out = drain_all(&mut s, t0);
        assert_eq!(out.len(), 4);
        assert_eq!(out[0].class, "VOICE");
        assert_eq!(out[1].class, "VIDEO");
        assert_eq!(out[2].class, "DATA");
        assert_eq!(out[3].class, "DATA");
    }

    #[test]
    fn llq_implicit_policer_drops_over_rate_packets() {
        let t0 = Instant::now();
        let mut s = QueueState::new();
        s.enable();
        // Police 8000 bps, burst = 1000 B (one second of rate).
        s.add_class("VOICE", QueueMode::Llq { priority_level: 1, police_bps: 8000 }, t0);
        s.enqueue("VOICE", 1, vec![0u8; 600], 600, 1, 0, t0);
        s.enqueue("VOICE", 1, vec![0u8; 400], 400, 1, 0, t0);
        s.enqueue("VOICE", 1, vec![0u8; 100], 100, 1, 0, t0);
        // First two fit the 1000 B bucket; the third is policed away.
        let out = drain_all(&mut s, t0);
        assert_eq!(out.len(), 2);
        assert_eq!(s.counters_for("VOICE").dropped_packets, 1);
        assert_eq!(s.counters_for("VOICE").dropped_bytes, 100);
        // After 1 s the bucket refills: a new packet passes.
        s.enqueue("VOICE", 1, vec![0u8; 100], 100, 1, 0, t0 + Duration::from_secs(1));
        let out = drain_all(&mut s, t0 + Duration::from_secs(1));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn wfq_fairness_over_two_flows() {
        let t0 = Instant::now();
        let mut s = QueueState::new();
        s.enable();
        s.add_class("FAIR", QueueMode::Wfq, t0);
        // Flow A enqueues 4 packets, flow B enqueues 4: WFQ must
        // interleave them one-for-one, not drain A then B.
        for _ in 0..4 {
            s.enqueue("FAIR", 0xA, vec![0u8; 100], 100, 1, 0, t0);
        }
        for _ in 0..4 {
            s.enqueue("FAIR", 0xB, vec![0u8; 100], 100, 1, 0, t0);
        }
        let out = drain_all(&mut s, t0);
        assert_eq!(out.len(), 8);
        let keys: Vec<u64> = out.iter().map(|p| p.flow_key).collect();
        assert_eq!(keys, vec![0xA, 0xB, 0xA, 0xB, 0xA, 0xB, 0xA, 0xB]);
    }

    #[test]
    fn wfq_single_flow_drains_in_order() {
        let t0 = Instant::now();
        let mut s = QueueState::new();
        s.enable();
        s.add_class("FAIR", QueueMode::Wfq, t0);
        for i in 0..3u64 {
            s.enqueue("FAIR", 7, vec![0u8; 100 + i as usize], 100 + i as usize, 1, 0, t0);
        }
        let out = drain_all(&mut s, t0);
        assert_eq!(out.iter().map(|p| p.len).collect::<Vec<_>>(), vec![100, 101, 102]);
    }

    #[test]
    fn wrr_2_3_6_distribution() {
        let t0 = Instant::now();
        let mut s = QueueState::new();
        s.enable();
        // EOS VOQ weights 2:3:6.
        s.add_class("VOQ0", QueueMode::Wrr { weight: 2 }, t0);
        s.add_class("VOQ1", QueueMode::Wrr { weight: 3 }, t0);
        s.add_class("VOQ2", QueueMode::Wrr { weight: 6 }, t0);
        // The test enqueues 110 packets per class, above the default
        // 64-packet queue limit, so raise the limit first.
        assert!(s.set_max_queue("VOQ0", 200));
        assert!(s.set_max_queue("VOQ1", 200));
        assert!(s.set_max_queue("VOQ2", 200));
        for _ in 0..110 {
            s.enqueue("VOQ0", 1, vec![0u8; 100], 100, 1, 0, t0);
            s.enqueue("VOQ1", 1, vec![0u8; 100], 100, 1, 0, t0);
            s.enqueue("VOQ2", 1, vec![0u8; 100], 100, 1, 0, t0);
        }
        // 110 dequeues: smooth WRR must hand out exactly 20/30/60.
        let mut counts = [0u32; 3];
        for _ in 0..110 {
            match s.dequeue(t0).map(|p| p.class).as_deref() {
                Some("VOQ0") => counts[0] += 1,
                Some("VOQ1") => counts[1] += 1,
                Some("VOQ2") => counts[2] += 1,
                other => panic!("unexpected dequeue: {other:?}"),
            }
        }
        assert_eq!(counts, [20, 30, 60]);
    }

    #[test]
    fn cbwfq_bandwidth_share_is_proportional() {
        let t0 = Instant::now();
        let mut s = QueueState::new();
        s.enable();
        s.add_class("LOW", QueueMode::Cbwfq(Bandwidth::Percent(25)), t0);
        s.add_class("HIGH", QueueMode::Cbwfq(Bandwidth::Percent(75)), t0);
        // The test enqueues 100 packets per class, above the default
        // 64-packet queue limit, so raise the limit first.
        assert!(s.set_max_queue("LOW", 200));
        assert!(s.set_max_queue("HIGH", 200));
        for _ in 0..100 {
            s.enqueue("LOW", 1, vec![0u8; 100], 100, 1, 0, t0);
            s.enqueue("HIGH", 1, vec![0u8; 100], 100, 1, 0, t0);
        }
        let mut counts = [0u32; 2];
        for _ in 0..100 {
            match s.dequeue(t0).map(|p| p.class).as_deref() {
                Some("LOW") => counts[0] += 1,
                Some("HIGH") => counts[1] += 1,
                other => panic!("unexpected dequeue: {other:?}"),
            }
        }
        assert_eq!(counts, [25, 75]);
    }

    #[test]
    fn voq_mapping_and_weights_verified() {
        assert_eq!(voq_for_traffic_class(0), 0);
        assert_eq!(voq_for_traffic_class(1), 0);
        assert_eq!(voq_for_traffic_class(2), 1);
        assert_eq!(voq_for_traffic_class(3), 1);
        assert_eq!(voq_for_traffic_class(4), 2);
        assert_eq!(voq_for_traffic_class(5), 2);
        assert_eq!(voq_for_traffic_class(6), 3);
        assert_eq!(voq_for_traffic_class(7), 3);
        assert_eq!(voq_wrr_weight(0), Some(2));
        assert_eq!(voq_wrr_weight(1), Some(3));
        assert_eq!(voq_wrr_weight(2), Some(6));
        assert_eq!(voq_wrr_weight(3), None);
        assert_eq!(wrr_weight_for_traffic_class(0), Some(2));
        assert_eq!(wrr_weight_for_traffic_class(7), None);
    }

    #[test]
    fn enqueue_overflow_and_unknown_class_drop() {
        let t0 = Instant::now();
        let mut s = QueueState::new();
        s.enable();
        s.add_class("DATA", QueueMode::Cbwfq(Bandwidth::Percent(50)), t0);
        assert!(s.set_max_queue("DATA", 1));
        assert_eq!(s.enqueue("DATA", 1, vec![0u8; 100], 100, 1, 0, t0), QueueEnqueueResult::Enqueued);
        assert_eq!(
            s.enqueue("DATA", 1, vec![0u8; 100], 100, 1, 0, t0),
            QueueEnqueueResult::DroppedQueueFull
        );
        assert_eq!(
            s.enqueue("NOPE", 1, vec![0u8; 100], 100, 1, 0, t0),
            QueueEnqueueResult::DroppedUnknownClass
        );
        assert_eq!(s.counters_for("DATA").dropped_packets, 1);
        s.disable();
        assert_eq!(
            s.enqueue("DATA", 1, vec![0u8; 100], 100, 1, 0, t0),
            QueueEnqueueResult::DroppedDisabled
        );
        assert!(s.dequeue(t0).is_none());
    }

    #[test]
    fn bandwidth_weights() {
        assert_eq!(Bandwidth::Percent(25).weight(), 25);
        assert_eq!(Bandwidth::RemainingPercent(10).weight(), 10);
        assert_eq!(Bandwidth::Kbps(10_000).weight(), 10);
        assert_eq!(Bandwidth::Kbps(500).weight(), 1);
        assert_eq!(Bandwidth::Percent(0).weight(), 1);
    }

    #[test]
    fn save_and_show_lines() {
        let t0 = Instant::now();
        let mut s = QueueState::new();
        s.enable();
        s.add_class("VOICE", QueueMode::Llq { priority_level: 1, police_bps: 8000 }, t0);
        s.enqueue("VOICE", 1, vec![0u8; 100], 100, 1, 46, t0);
        let save = s.save_lines();
        assert!(save.iter().any(|l| l.contains("class-queue VOICE: priority level 1")));
        let show = s.show_lines();
        assert!(show.iter().any(|l| l.contains("Class VOICE (LLQ priority level 1")));
        assert!(show.iter().any(|l| l.contains("enqueued 1 packets")));
        assert!(s.remove_class("VOICE"));
        assert!(!s.remove_class("VOICE"));
    }

    #[test]
    fn flavours_are_both() {
        assert_eq!(flavours().len(), 2);
    }
}
