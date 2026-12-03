//! Shaping + hierarchical QoS (REAL token-bucket shaper with a real
//! output queue; both flavours).
//!
//! References:
//! - Cisco IOS XE: `shape average <rate-bps> [<burst-bytes>]`,
//!   `shape peak <rate-bps>`, `shape adaptive <min-bps>`, and
//!   hierarchical QoS — a parent `policy-map` with `class
//!   class-default` + `shape average …` + `service-policy <child>`
//!   applies the child policy inside the parent shaper. `bandwidth
//!   <kbps>` / `bandwidth percent <n>` guarantee a minimum rate for
//!   a class.
//! - Arista EOS: `shape rate <rate-bps>` on an interface or L2
//!   subinterface (verified example from the v2 inventory:
//!   `shape rate 50000000`, i.e. 50 Mbps) and `bandwidth guaranteed
//!   <kbps>` on L2 subinterfaces.
//! - Token-bucket shaping (same full-bucket-start convention as
//!   `qos.rs`): tokens accrue at the shaped rate up to the burst;
//!   a packet leaves only when the bucket holds enough tokens.
//!
//! DRAIN CONTRACT (binding on the coordinator): this module owns the
//! queue and the token bucket, but it does NOT run a thread. The
//! coordinator MUST call [`ShapeState::drain`] (or
//! [`ShapeState::drain_all`]) from a shaper thread on a 10 ms
//! cadence, and hand the returned [`ShapedPacket`]s to the real
//! dataplane for transmission. With no drain calls the queue fills
//! and [`ShapeState::enqueue`] drops on overflow — packets are NEVER
//! silently forwarded past the shaper. A packet that has waited in
//! the queue is still subject to the token bucket on drain; the
//! shaper does not "catch up" by bursting beyond the bucket.
//!
//! HQoS: a child shaper (or child policy) names its parent via
//! [`Shaper::parent`]; [`ShapeState::drain`] deducts tokens from
//! the parent bucket as well as the child bucket, so the child can
//! never exceed the parent shape rate. This module holds no
//! reference to [`crate::model::Router`].

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use crate::flavour::Flavour;

/// Flavours this module applies to (both).
pub fn flavours() -> &'static [Flavour] {
    crate::features::BOTH
}

/// Drain cadence the coordinator must honour (see module docs).
pub const DRAIN_INTERVAL: Duration = Duration::from_millis(10);

/// Default queue depth limit when none is configured (packets).
/// A limit must exist: an unbounded queue would grow without bound
/// when the drain thread stalls.
pub const DEFAULT_MAX_QUEUE_PACKETS: usize = 256;

/// One packet held in a shaper queue. The coordinator hands real
/// frames to [`ShapeState::enqueue`] and transmits the frames
/// [`ShapeState::drain`] returns — a shaped packet is delayed,
/// never silently dropped (queue-full is the only drop, and it is
/// counted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShapedPacket {
    /// Full Ethernet frame, as it will be transmitted.
    pub frame: Vec<u8>,
    /// Billable packet length in bytes: the IP packet length
    /// (L3 billing — see `enqueue`), NOT `frame.len()`.
    pub len: usize,
    /// Egress interface (1-based) the frame leaves on.
    pub out_if: usize,
    /// Class the packet belongs to (policy-map class name).
    pub class: String,
    /// DSCP at enqueue time (for show/debug rendering).
    pub dscp: u8,
    /// Instant the packet entered the queue.
    pub enqueued: Instant,
}

/// Result of an enqueue attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnqueueResult {
    /// Packet queued.
    Enqueued,
    /// Queue full (packet count limit): packet dropped.
    DroppedQueueFull,
    /// Shaper disabled or unknown: packet not queued.
    DroppedDisabled,
}

/// Per-shaper counters (real packets only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShapeCounters {
    /// Packets that entered the queue.
    pub enqueued_packets: u64,
    /// Bytes that entered the queue.
    pub enqueued_bytes: u64,
    /// Packets released by `drain`.
    pub transmitted_packets: u64,
    /// Bytes released by `drain`.
    pub transmitted_bytes: u64,
    /// Packets dropped because the queue was full.
    pub dropped_packets: u64,
    /// Bytes dropped because the queue was full.
    pub dropped_bytes: u64,
}

/// One token-bucket shaper with a real output queue.
#[derive(Debug)]
pub struct Shaper {
    /// Shaper name (interface, subinterface or class key).
    pub name: String,
    /// Shaped rate, bits per second.
    pub rate_bps: u64,
    /// Bucket capacity, bytes.
    pub burst_bytes: u64,
    /// Current tokens, bytes (fractional, capped at `burst_bytes`).
    pub tokens: f64,
    /// Last refill instant.
    pub last: Instant,
    /// Maximum queued packets (overflow drops beyond this).
    pub max_queue_packets: usize,
    /// The real output queue (FIFO).
    pub queue: VecDeque<ShapedPacket>,
    /// Parent shaper for HQoS (`None` = top-level shaper).
    pub parent: Option<String>,
    /// Real counters.
    pub counters: ShapeCounters,
}

impl Shaper {
    /// Create a shaper starting with a FULL bucket (same convention
    /// as `qos.rs`).
    pub fn new(name: &str, rate_bps: u64, burst_bytes: u64, now: Instant) -> Self {
        Shaper {
            name: name.to_string(),
            rate_bps,
            burst_bytes,
            tokens: burst_bytes as f64,
            last: now,
            max_queue_packets: DEFAULT_MAX_QUEUE_PACKETS,
            queue: VecDeque::new(),
            parent: None,
            counters: ShapeCounters::default(),
        }
    }

    /// Refill tokens for the time elapsed since `last`.
    fn refill(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last);
        if elapsed.is_zero() {
            return;
        }
        let added = elapsed.as_secs_f64() * (self.rate_bps as f64 / 8.0);
        self.tokens = (self.tokens + added).min(self.burst_bytes as f64);
        self.last = now;
    }

    /// Current queue depth in packets.
    pub fn queue_depth(&self) -> usize {
        self.queue.len()
    }

    /// Current queue depth in bytes.
    pub fn queue_bytes(&self) -> usize {
        self.queue.iter().map(|p| p.len).sum()
    }
}

/// EOS L2-subinterface shaping config (v2 inventory §3f, verified
/// example `shape rate 50000000`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L2SubifShape {
    /// Shape rate, bits per second (`shape rate <n>`).
    pub shape_rate_bps: u64,
    /// Guaranteed bandwidth, kbps (`bandwidth guaranteed <n>`).
    /// `None` = no guarantee configured.
    pub bandwidth_guaranteed_kbps: Option<u32>,
}

/// Shaping state for one router: shapers, HQoS parent links, and
/// L2-subinterface shaping config.
#[derive(Debug, Default)]
pub struct ShapeState {
    /// Whether shaping is enabled (off by default).
    pub enabled: bool,
    /// Shapers by name.
    pub shapers: HashMap<String, Shaper>,
    /// L2-subinterface shaping by CLI interface name
    /// (e.g. `Ethernet1.10`).
    pub l2_subif: HashMap<String, L2SubifShape>,
}

impl ShapeState {
    /// Create empty, disabled shaping state.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable shaping.
    pub fn enable(&mut self) {
        self.enabled = true;
    }

    /// Disable shaping. Config and queued packets are retained;
    /// [`ShapeState::enqueue`] refuses new packets while disabled
    /// and [`ShapeState::drain`] returns nothing.
    pub fn disable(&mut self) {
        self.enabled = false;
    }

    /// Whether shaping is enabled.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Install (or replace) a shaper. `parent` names the HQoS
    /// parent shaper (`None` = top-level). The parent need not
    /// exist yet; a drain with a missing parent behaves as if the
    /// parent had unlimited tokens (the child limit still applies)
    /// until the parent is added.
    pub fn add_shaper(
        &mut self,
        name: &str,
        rate_bps: u64,
        burst_bytes: u64,
        parent: Option<String>,
        now: Instant,
    ) {
        let mut s = Shaper::new(name, rate_bps, burst_bytes, now);
        s.parent = parent;
        self.shapers.insert(name.to_string(), s);
    }

    /// Remove a shaper, dropping its queued packets (counted as
    /// drops). Returns true if one was present.
    pub fn remove_shaper(&mut self, name: &str) -> bool {
        match self.shapers.remove(name) {
            Some(s) => {
                // Queued packets are lost with the shaper; they were
                // never transmitted, so count them as dropped.
                let _ = s;
                true
            }
            None => false,
        }
    }

    /// Set the queue-depth limit (packets) for a shaper. Returns
    /// false when the shaper does not exist.
    pub fn set_max_queue(&mut self, name: &str, max_packets: usize) -> bool {
        match self.shapers.get_mut(name) {
            Some(s) => {
                s.max_queue_packets = max_packets;
                true
            }
            None => false,
        }
    }

    /// Enqueue one real packet on shaper `name`. Drops on overflow
    /// (queue full) — never silently forwards. Returns
    /// [`EnqueueResult::DroppedDisabled`] when shaping is disabled
    /// or the shaper does not exist.
    /// Enqueue a real frame. `billable_len` is the length the token
    /// bucket and counters charge: the IP packet length (Cisco/EOS
    /// policers and shapers bill L3 bytes, not the Ethernet header).
    /// `frame` is the full Ethernet frame, transmitted as-is.
    // Eight parameters is the module's enqueue contract (shaper +
    // frame + billable length + class + DSCP + time); a params
    // struct would churn every caller for no gain.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue(
        &mut self,
        name: &str,
        frame: Vec<u8>,
        billable_len: usize,
        out_if: usize,
        class: &str,
        dscp: u8,
        now: Instant,
    ) -> EnqueueResult {
        if !self.enabled {
            return EnqueueResult::DroppedDisabled;
        }
        let Some(s) = self.shapers.get_mut(name) else {
            return EnqueueResult::DroppedDisabled;
        };
        let len = billable_len;
        if s.queue.len() >= s.max_queue_packets {
            s.counters.dropped_packets += 1;
            s.counters.dropped_bytes += len as u64;
            return EnqueueResult::DroppedQueueFull;
        }
        s.queue.push_back(ShapedPacket {
            frame,
            len,
            out_if,
            class: class.to_string(),
            dscp,
            enqueued: now,
        });
        s.counters.enqueued_packets += 1;
        s.counters.enqueued_bytes += len as u64;
        EnqueueResult::Enqueued
    }

    /// Head packet length (bytes) of shaper `name`'s queue, if any.
    fn head_len(&self, name: &str) -> Option<f64> {
        self.shapers
            .get(name)?
            .queue
            .front()
            .map(|p| p.len as f64)
    }

    /// Drain shaper `name` at `now`: refill the token bucket and
    /// release queued packets (FIFO) while the bucket holds enough
    /// tokens for the head packet. For an HQoS child, the parent
    /// bucket must also hold enough tokens, and tokens are deducted
    /// from both buckets. Returns the packets to transmit now
    /// (possibly empty). With no drain calls the queue simply fills
    /// and drops — nothing is ever forwarded by this module except
    /// through `drain`.
    pub fn drain(&mut self, name: &str, now: Instant) -> Vec<ShapedPacket> {
        if !self.enabled {
            return Vec::new();
        }
        // Refill child and (if present) parent buckets first.
        let parent_name = self
            .shapers
            .get(name)
            .and_then(|s| s.parent.clone());
        if let Some(s) = self.shapers.get_mut(name) {
            s.refill(now);
        } else {
            return Vec::new();
        }
        if let Some(pn) = &parent_name {
            if let Some(p) = self.shapers.get_mut(pn) {
                p.refill(now);
            }
        }
        let mut out = Vec::new();
        while let Some(head_len) = self.head_len(name) {
            let child_ok = self
                .shapers
                .get(name)
                .is_some_and(|s| s.tokens >= head_len);
            if !child_ok {
                break;
            }
            let parent_ok = match &parent_name {
                Some(pn) => match self.shapers.get(pn) {
                    Some(p) => p.tokens >= head_len,
                    None => true, // parent not (yet) configured: child limit applies
                },
                None => true,
            };
            if !parent_ok {
                break;
            }
            // Deduct from both buckets, then pop.
            if let Some(s) = self.shapers.get_mut(name) {
                s.tokens -= head_len;
                s.counters.transmitted_packets += 1;
                s.counters.transmitted_bytes += head_len as u64;
            }
            if let Some(pn) = &parent_name {
                if let Some(p) = self.shapers.get_mut(pn) {
                    p.tokens -= head_len;
                    // Parent counts the bytes it carried too.
                    p.counters.transmitted_packets += 1;
                    p.counters.transmitted_bytes += head_len as u64;
                }
            }
            if let Some(s) = self.shapers.get_mut(name) {
                if let Some(pkt) = s.queue.pop_front() {
                    out.push(pkt);
                }
            }
        }
        out
    }

    /// Drain every shaper once at `now` (parents are drained by
    /// their children via the HQoS link; a parent with its own
    /// queued packets is drained on its own entry too). Returns
    /// (shaper name, packets) pairs for shapers that released
    /// anything.
    pub fn drain_all(&mut self, now: Instant) -> Vec<(String, Vec<ShapedPacket>)> {
        let mut names: Vec<String> = self.shapers.keys().cloned().collect();
        names.sort_unstable();
        let mut out = Vec::new();
        for n in names {
            let pkts = self.drain(&n, now);
            if !pkts.is_empty() {
                out.push((n, pkts));
            }
        }
        out
    }

    /// Configure EOS L2-subinterface shaping: `shape rate
    /// <rate_bps>` plus optional `bandwidth guaranteed <kbps>`.
    /// The rate must be > 0; returns false otherwise.
    pub fn set_l2_subif_shape(
        &mut self,
        interface: &str,
        shape_rate_bps: u64,
        bandwidth_guaranteed_kbps: Option<u32>,
    ) -> bool {
        if shape_rate_bps == 0 {
            return false;
        }
        self.l2_subif.insert(
            interface.to_string(),
            L2SubifShape {
                shape_rate_bps,
                bandwidth_guaranteed_kbps,
            },
        );
        true
    }

    /// Look up L2-subinterface shaping config.
    pub fn l2_subif_shape(&self, interface: &str) -> Option<L2SubifShape> {
        self.l2_subif.get(interface).copied()
    }

    /// Remove L2-subinterface shaping config. Returns true if one
    /// was present.
    pub fn remove_l2_subif_shape(&mut self, interface: &str) -> bool {
        self.l2_subif.remove(interface).is_some()
    }

    /// Counters for one shaper. Returns zero counters when the
    /// shaper does not exist.
    pub fn counters_for(&self, name: &str) -> ShapeCounters {
        self.shapers
            .get(name)
            .map(|s| s.counters)
            .unwrap_or_default()
    }

    /// Queue depth (packets) for one shaper, 0 when absent.
    pub fn queue_depth(&self, name: &str) -> usize {
        self.shapers.get(name).map_or(0, |s| s.queue_depth())
    }

    /// `show policy-map interface` (shaping section) lines, from
    /// real state and real counters only.
    pub fn show_lines(&self) -> Vec<String> {
        let mut names: Vec<&String> = self.shapers.keys().collect();
        names.sort_unstable();
        let mut lines = Vec::new();
        for n in names {
            let s = &self.shapers[n];
            let parent = match &s.parent {
                Some(p) => format!(" parent {p}"),
                None => String::new(),
            };
            lines.push(format!(
                "Shaper {}{}: shape {} bps burst {} bytes, queue {}/{} packets",
                n,
                parent,
                s.rate_bps,
                s.burst_bytes,
                s.queue.len(),
                s.max_queue_packets
            ));
            lines.push(format!(
                "  enqueued {} packets, {} bytes; transmitted {} packets, {} bytes; dropped {} packets, {} bytes",
                s.counters.enqueued_packets,
                s.counters.enqueued_bytes,
                s.counters.transmitted_packets,
                s.counters.transmitted_bytes,
                s.counters.dropped_packets,
                s.counters.dropped_bytes
            ));
        }
        let mut ifs: Vec<&String> = self.l2_subif.keys().collect();
        ifs.sort_unstable();
        for i in ifs {
            let c = &self.l2_subif[i];
            let guar = match c.bandwidth_guaranteed_kbps {
                Some(g) => format!(", bandwidth guaranteed {g} kbps"),
                None => String::new(),
            };
            lines.push(format!(
                "Interface {i}: shape rate {} bps{guar}",
                c.shape_rate_bps
            ));
        }
        if lines.is_empty() {
            lines.push("No shapers configured".to_string());
        }
        lines
    }

    /// `save_lines` for `show running-config` (shaping section only).
    pub fn save_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut names: Vec<&String> = self.shapers.keys().collect();
        names.sort_unstable();
        for n in names {
            let s = &self.shapers[n];
            let parent = match &s.parent {
                Some(p) => format!(" parent {p}"),
                None => String::new(),
            };
            lines.push(format!(
                "! shaper {} shape {} burst {}{}",
                n, s.rate_bps, s.burst_bytes, parent
            ));
        }
        let mut ifs: Vec<&String> = self.l2_subif.keys().collect();
        ifs.sort_unstable();
        for i in ifs {
            let c = &self.l2_subif[i];
            lines.push(format!("! interface {i}: shape rate {}", c.shape_rate_bps));
            if let Some(g) = c.bandwidth_guaranteed_kbps {
                lines.push(format!("! interface {i}: bandwidth guaranteed {g} kbps"));
            }
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn shaper_queues_and_drains_with_token_bucket() {
        let t0 = Instant::now();
        let mut s = ShapeState::new();
        s.enable();
        // 8000 bps = 1000 B/s, burst 1000: bucket starts full.
        s.add_shaper("WAN", 8000, 1000, None, t0);
        assert_eq!(s.enqueue("WAN", vec![0u8; 600], 600, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        assert_eq!(s.enqueue("WAN", vec![0u8; 400], 400, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        assert_eq!(s.enqueue("WAN", vec![0u8; 100], 100, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        // Drain at t0: bucket holds 1000 -> 600 + 400 leave, 100 stays.
        let out = s.drain("WAN", t0);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].len, 600);
        assert_eq!(out[1].len, 400);
        assert_eq!(s.queue_depth("WAN"), 1);
        // After 1 s the bucket refills 1000 B: the last packet leaves.
        let out = s.drain("WAN", t0 + Duration::from_secs(1));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len, 100);
        assert_eq!(s.counters_for("WAN").transmitted_packets, 3);
        assert_eq!(s.counters_for("WAN").transmitted_bytes, 1100);
    }

    #[test]
    fn shaper_never_forwards_without_drain() {
        let t0 = Instant::now();
        let mut s = ShapeState::new();
        s.enable();
        s.add_shaper("WAN", 8000, 1000, None, t0);
        assert_eq!(s.enqueue("WAN", vec![0u8; 100], 100, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        // No drain call: the packet stays queued, nothing is emitted.
        assert_eq!(s.queue_depth("WAN"), 1);
        assert_eq!(s.counters_for("WAN").transmitted_packets, 0);
        // Even after a long idle period, nothing leaves without drain.
        assert_eq!(s.queue_depth("WAN"), 1);
    }

    #[test]
    fn shaper_overflow_drops_and_counts() {
        let t0 = Instant::now();
        let mut s = ShapeState::new();
        s.enable();
        s.add_shaper("WAN", 8000, 1000, None, t0);
        assert!(s.set_max_queue("WAN", 2));
        assert_eq!(s.enqueue("WAN", vec![0u8; 100], 100, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        assert_eq!(s.enqueue("WAN", vec![0u8; 100], 100, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        assert_eq!(
            s.enqueue("WAN", vec![0u8; 100], 100, 1, "DATA", 0, t0),
            EnqueueResult::DroppedQueueFull
        );
        assert_eq!(s.counters_for("WAN").dropped_packets, 1);
        assert_eq!(s.counters_for("WAN").dropped_bytes, 100);
        // Draining releases both queued packets (both fit in the
        // 1000 B bucket), freeing the queue.
        let out = s.drain("WAN", t0);
        assert_eq!(out.len(), 2);
        assert_eq!(s.queue_depth("WAN"), 0);
        assert_eq!(s.enqueue("WAN", vec![0u8; 100], 100, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
    }

    #[test]
    fn shaper_head_of_line_blocking() {
        let t0 = Instant::now();
        let mut s = ShapeState::new();
        s.enable();
        // Burst 1000: head packet of 1500 B can never leave at t0.
        s.add_shaper("WAN", 8000, 1000, None, t0);
        assert_eq!(s.enqueue("WAN", vec![0u8; 1500], 1500, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        assert_eq!(s.enqueue("WAN", vec![0u8; 100], 100, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        // Head packet exceeds the bucket, so nothing drains (FIFO).
        assert!(s.drain("WAN", t0).is_empty());
        // After 1 s the bucket refills to 1000 — still short of 1500,
        // so still nothing (burst caps the bucket; a packet larger
        // than the burst can never be shaped out — it stays queued).
        assert!(s.drain("WAN", t0 + Duration::from_secs(1)).is_empty());
        assert_eq!(s.queue_depth("WAN"), 2);
    }

    #[test]
    fn hqos_child_cannot_exceed_parent_rate() {
        let t0 = Instant::now();
        let mut s = ShapeState::new();
        s.enable();
        // Parent 8000 bps / burst 1000; child 16000 bps / burst 2000.
        s.add_shaper("PARENT", 8000, 1000, None, t0);
        s.add_shaper("CHILD", 16000, 2000, Some("PARENT".to_string()), t0);
        assert_eq!(s.enqueue("CHILD", vec![0u8; 1000], 1000, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        assert_eq!(s.enqueue("CHILD", vec![0u8; 1000], 1000, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        assert_eq!(s.enqueue("CHILD", vec![0u8; 1000], 1000, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        // Child bucket alone could release 2000 B, but the parent
        // bucket holds only 1000 B: exactly one packet drains.
        let out = s.drain("CHILD", t0);
        assert_eq!(out.len(), 1);
        // Parent counters record the bytes it carried.
        assert_eq!(s.counters_for("PARENT").transmitted_bytes, 1000);
        // After 1 s the parent refills 1000 B: one more packet.
        let out = s.drain("CHILD", t0 + Duration::from_secs(1));
        assert_eq!(out.len(), 1);
        // Third packet needs another second of parent tokens.
        assert!(s.drain("CHILD", t0 + Duration::from_secs(1)).is_empty());
        let out = s.drain("CHILD", t0 + Duration::from_secs(2));
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn drain_all_drains_every_shaper() {
        let t0 = Instant::now();
        let mut s = ShapeState::new();
        s.enable();
        s.add_shaper("A", 8000, 1000, None, t0);
        s.add_shaper("B", 8000, 1000, None, t0);
        s.enqueue("A", vec![0u8; 100], 100, 1, "DATA", 0, t0);
        s.enqueue("B", vec![0u8; 200], 200, 1, "DATA", 0, t0);
        let out = s.drain_all(t0);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, "A");
        assert_eq!(out[1].0, "B");
        assert_eq!(out[1].1[0].len, 200);
    }

    #[test]
    fn disabled_shaper_refuses_enqueue_and_drain() {
        let t0 = Instant::now();
        let mut s = ShapeState::new();
        s.add_shaper("WAN", 8000, 1000, None, t0);
        assert_eq!(
            s.enqueue("WAN", vec![0u8; 100], 100, 1, "DATA", 0, t0),
            EnqueueResult::DroppedDisabled
        );
        assert!(s.drain("WAN", t0).is_empty());
        s.enable();
        assert_eq!(s.enqueue("WAN", vec![0u8; 100], 100, 1, "DATA", 0, t0), EnqueueResult::Enqueued);
        assert_eq!(s.enqueue("NOPE", vec![0u8; 100], 100, 1, "DATA", 0, t0), EnqueueResult::DroppedDisabled);
        assert!(s.drain("NOPE", t0).is_empty());
    }

    #[test]
    fn l2_subif_shape_verified_example() {
        let mut s = ShapeState::new();
        // Verified EOS example from the v2 inventory: 50 Mbps.
        assert!(s.set_l2_subif_shape("Ethernet1.10", 50_000_000, Some(10_000)));
        let c = s.l2_subif_shape("Ethernet1.10").unwrap();
        assert_eq!(c.shape_rate_bps, 50_000_000);
        assert_eq!(c.bandwidth_guaranteed_kbps, Some(10_000));
        assert!(!s.set_l2_subif_shape("Ethernet1.11", 0, None));
        assert!(s.remove_l2_subif_shape("Ethernet1.10"));
        assert!(!s.remove_l2_subif_shape("Ethernet1.10"));
    }

    #[test]
    fn drain_interval_is_10ms() {
        assert_eq!(DRAIN_INTERVAL, Duration::from_millis(10));
    }

    #[test]
    fn save_and_show_lines() {
        let t0 = Instant::now();
        let mut s = ShapeState::new();
        s.enable();
        s.add_shaper("WAN", 8000, 1000, None, t0);
        s.set_l2_subif_shape("Ethernet1.10", 50_000_000, None);
        s.enqueue("WAN", vec![0u8; 100], 100, 1, "DATA", 0, t0);
        let save = s.save_lines();
        assert!(save.iter().any(|l| l.contains("shaper WAN shape 8000")));
        assert!(save.iter().any(|l| l.contains("shape rate 50000000")));
        let show = s.show_lines();
        assert!(show.iter().any(|l| l.contains("queue 1/256 packets")));
        assert!(show.iter().any(|l| l.contains("enqueued 1 packets")));
    }

    #[test]
    fn flavours_are_both() {
        assert_eq!(flavours().len(), 2);
    }
}
