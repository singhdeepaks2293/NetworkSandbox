//! Security Association Database (SAD) — RFC 4301 §4.4.1 / §4.4.2.
//!
//! What is REAL here:
//! - One [`Sa`] per direction, keyed by SPI for inbound lookups
//!   (RFC 4301 §4.4.1: the inbound SAD is indexed by SPI, plus
//!   destination address and protocol) and by peer address for
//!   outbound lookups (the outbound SA for a peer is chosen by the
//!   SPD's `Protect` action — see `spd.rs`).
//! - Per-SA state: sequence numbers (outbound next-seq, inbound
//!   anti-replay window — the window itself lives in [`crate::esp`],
//!   which mutates it), byte/packet counters, and soft/hard
//!   lifetimes in seconds and in bytes (RFC 4301 §4.4.2: an SA's
//!   lifetime is a time interval and/or a byte count).
//! - Lifetime expiry is exposed, never enforced by a hidden timer:
//!   [`Sad::expired`] reports which SAs are past their lifetime
//!   and [`Sad::reap`] removes them; the daemon's 1 s tick calls
//!   one of these (see `ipsec_dp.rs` for the exact call site).
//!   The SAD never spawns threads or timers of its own.
//! - [`Sa::from_child_sa`] converts W2's negotiated [`ChildSa`]
//!   (re-exported here; it carries `mode` and `lifetime_secs` /
//!   `lifetime_bytes`, which the conversion maps onto the `Sa`)
//!   into the two directional SAs (inbound: `spi_in`/`key_in`;
//!   outbound: `spi_out`/`key_out`). `Sa::from_child_sa` is the
//!   single conversion point and maps the IDs (ENCR 12 = AES-CBC,
//!   20 = AES-GCM-16; INTEG 0 = AEAD, 12 = HMAC-SHA-256-128).
//!   NOTE: W2 negotiates ONLY
//!   HMAC-SHA-256-**128** (its default ESP proposal is
//!   AES-CBC-256 + HMAC-SHA-256-128) — the 96-bit truncation is
//!   never produced by IKE here; see `crate::esp::IntegAlg`.
//!
//! NOT IMPLEMENTED (labelled, never faked):
//! - Manual-keyed SAs have no IKE rekey: when an SA expires or
//!   its sequence number wraps, traffic using it is dropped until
//!   IKE (W2) installs a replacement. There is no silent fallback
//!   to cleartext.
//! - Overlapping SAs for the same peer (rekey overlap): the
//!   outbound map holds ONE active outbound SA per peer; installing
//!   a new one replaces the old outbound entry (the old inbound
//!   SA stays until it expires, so in-flight packets still
//!   decrypt). Simultaneous old+new outbound SAs are not kept.

use std::collections::HashMap;
use std::time::Instant;

use crate::esp::{EncrAlg, EspMode, IntegAlg};
use crate::ike_sa::ChildSaMode;

/// A negotiated IKEv2 child SA — W2's type, re-exported here so
/// SAD/SPD callers name one type (`crate::ike_sa::ChildSa`,
/// RFC 7296 §2.17). It carries `mode` (`ChildSaMode`), `lifetime_secs`
/// / `lifetime_bytes` and `tsi`/`tsr` (`crate::ike::TrafficSelector`);
/// `Sa::from_child_sa` maps mode and lifetimes onto the `Sa`.
pub use crate::ike_sa::ChildSa;

/// Lifetime / sequence state of one SA.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SaState {
    /// Usable for encrypt (outbound) / decrypt (inbound).
    Active,
    /// Past its lifetime; kept in the SAD only until reaped.
    Expired,
}

/// Why an SA expired (RFC 4301 §4.4.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExpiryReason {
    /// `lifetime_secs` elapsed since creation.
    Time,
    /// `lifetime_bytes` of protected traffic carried.
    Bytes,
    /// Outbound sequence number wrapped (RFC 4303 §3.3.3).
    SequenceRollover,
}

/// One expired SA, for the daemon to act on (log it, ask IKE to
/// rekey, remove it from the SAD — the SAD itself takes no action
/// beyond reporting).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SaEvent {
    /// SPI of the expired SA.
    pub spi: u32,
    /// Peer address of the expired SA.
    pub peer: u32,
    /// Why it expired.
    pub reason: ExpiryReason,
}

/// One security association (RFC 4301 §4.4.1): all the state ESP
/// needs for one direction of one peer. Keys are held as owned
/// `Vec<u8>` so the SAD owns the keying material outright (no
/// borrowing from IKE state that may be dropped).
#[derive(Clone, Debug)]
pub struct Sa {
    /// Security Parameters Index (RFC 4303 §2).
    pub spi: u32,
    /// Local (source) address of the protected traffic.
    pub src: u32,
    /// Peer (destination) address of the protected traffic.
    pub dst: u32,
    /// Tunnel or transport mode (RFC 4303 §3.1).
    pub mode: EspMode,
    /// Encryption transform (RFC 3602 / RFC 4106).
    pub encr: EncrAlg,
    /// Encryption keying material: exactly `encr.key_len()` octets
    /// for CBC, `encr.keymat_len()` (key + 4-octet salt) for GCM
    /// (RFC 4106 §8.1).
    pub encr_key: Vec<u8>,
    /// Integrity transform (RFC 4868); `None` for AEAD (RFC 4106).
    pub integ: IntegAlg,
    /// HMAC key (empty for AEAD transforms).
    pub integ_key: Vec<u8>,
    /// GCM ICV length in octets (8, 12 or 16, RFC 4106 §6);
    /// default 16. Ignored for CBC.
    pub gcm_icv_len: usize,
    /// Next outbound sequence number (starts at 1, RFC 4303 §2.2).
    /// `0` means the sequence space wrapped and the SA must be
    /// rekeyed (see [`crate::esp::EspError::SequenceRollover`]).
    pub next_seq: u32,
    /// Highest inbound sequence number seen (RFC 4303 §3.4.3).
    pub highest_seq: u32,
    /// 64-bit anti-replay bitmap (RFC 4303 §3.4.3): bit 0 is
    /// `highest_seq`, bit `n` is `highest_seq - n`.
    pub replay_window: u64,
    /// Protected octets encrypted under this SA.
    pub bytes_encrypted: u64,
    /// Protected octets decrypted under this SA.
    pub bytes_decrypted: u64,
    /// Packets encrypted under this SA.
    pub packets_encrypted: u64,
    /// Packets decrypted under this SA.
    pub packets_decrypted: u64,
    /// When the SA was installed.
    pub created_at: Instant,
    /// Hard lifetime in seconds from `created_at` (`None` = no
    /// time limit). Checked by [`Sa::is_expired`].
    pub lifetime_secs: Option<u64>,
    /// Hard lifetime in protected octets (`None` = no byte limit).
    /// Counts encrypted + decrypted octets (RFC 4301 §4.4.2).
    pub lifetime_bytes: Option<u64>,
    /// Next Header for transport mode (e.g. 6 = TCP); unused in
    /// tunnel mode, where it is derived from the inner packet.
    pub transport_next_header: u8,
    /// Current state.
    pub state: SaState,
}

impl Sa {
    /// A new SA with default (empty-key) crypto: callers must set
    /// the keys with [`Sa::with_keys`] (which validates lengths)
    /// or fill the fields directly. Sequence numbers start at 1
    /// (RFC 4303 §2.2: sequence number 0 is never sent).
    pub fn new(spi: u32, src: u32, dst: u32, mode: EspMode) -> Self {
        Sa {
            spi,
            src,
            dst,
            mode,
            encr: EncrAlg::AesCbc128,
            encr_key: Vec::new(),
            integ: IntegAlg::HmacSha256_128,
            integ_key: Vec::new(),
            gcm_icv_len: 16,
            next_seq: 1,
            highest_seq: 0,
            replay_window: 0,
            bytes_encrypted: 0,
            bytes_decrypted: 0,
            packets_encrypted: 0,
            packets_decrypted: 0,
            created_at: Instant::now(),
            lifetime_secs: None,
            lifetime_bytes: None,
            transport_next_header: 0,
            state: SaState::Active,
        }
    }

    /// Set the encryption + integrity keys, validating lengths:
    /// CBC keys must be exactly `encr.key_len()` octets, GCM
    /// KEYMAT exactly `encr.keymat_len()` (key + salt, RFC 4106
    /// §8.1); CBC requires a non-`None` integrity algorithm and a
    /// non-empty HMAC key, GCM requires `IntegAlg::None`
    /// (RFC 4106 §6). Returns `Err` (and leaves the SA unchanged)
    /// on any mismatch.
    pub fn with_keys(
        mut self,
        encr: EncrAlg,
        encr_key: Vec<u8>,
        integ: IntegAlg,
        integ_key: Vec<u8>,
    ) -> Result<Self, &'static str> {
        if encr.is_aead() {
            if encr_key.len() != encr.keymat_len() {
                return Err("GCM KEYMAT must be key length + 4-octet salt (RFC 4106 §8.1)");
            }
            if integ != IntegAlg::None {
                return Err("GCM is AEAD: no separate integrity algorithm (RFC 4106 §6)");
            }
        } else {
            if encr_key.len() != encr.key_len() {
                return Err("CBC key must be exactly 16 or 32 octets");
            }
            if integ == IntegAlg::None {
                return Err("CBC without an integrity algorithm is not allowed");
            }
            if integ_key.is_empty() {
                return Err("CBC requires a non-empty HMAC key");
            }
        }
        self.encr = encr;
        self.encr_key = encr_key;
        self.integ = integ;
        self.integ_key = integ_key;
        Ok(self)
    }

    /// Validate the current algorithm/key combination (same rules
    /// as [`Sa::with_keys`]); used by `crate::esp` before use.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.spi == 0 {
            return Err("SPI 0 is reserved");
        }
        if self.encr.is_aead() {
            if self.encr_key.len() != self.encr.keymat_len() {
                return Err("GCM KEYMAT must be key length + 4-octet salt (RFC 4106 §8.1)");
            }
            if self.integ != IntegAlg::None {
                return Err("GCM is AEAD: no separate integrity algorithm (RFC 4106 §6)");
            }
            if !(self.gcm_icv_len == 8 || self.gcm_icv_len == 12 || self.gcm_icv_len == 16) {
                return Err("GCM ICV must be 8, 12 or 16 octets (RFC 4106 §6)");
            }
        } else {
            if self.encr_key.len() != self.encr.key_len() {
                return Err("CBC key must be exactly 16 or 32 octets");
            }
            if self.integ == IntegAlg::None || self.integ_key.is_empty() {
                return Err("CBC requires an integrity algorithm and HMAC key");
            }
        }
        Ok(())
    }

    /// `true` when this SA is past any configured lifetime, or its
    /// outbound sequence number wrapped (RFC 4303 §3.3.3).
    /// Returns the reason; `None` means still usable.
    pub fn is_expired(&self, now: Instant) -> Option<ExpiryReason> {
        if self.state == SaState::Expired {
            return Some(ExpiryReason::Time);
        }
        if let Some(secs) = self.lifetime_secs {
            if now.duration_since(self.created_at).as_secs() >= secs {
                return Some(ExpiryReason::Time);
            }
        }
        if let Some(bytes) = self.lifetime_bytes {
            if self.bytes_encrypted + self.bytes_decrypted >= bytes {
                return Some(ExpiryReason::Bytes);
            }
        }
        if self.next_seq == 0 && self.packets_encrypted > 0 {
            return Some(ExpiryReason::SequenceRollover);
        }
        None
    }

    /// Build one directional SA from a negotiated child SA
    /// (W2's `ChildSa`, re-exported by this module — see the
    /// struct docs). `inbound == true` builds the SA this router
    /// decrypts with (`spi_in` / `key_in` / `salt_in`); `false`
    /// builds the SA it encrypts with (`spi_out` / `key_out` /
    /// `salt_out`). `local` is this router's address, `peer` the
    /// peer's. Transform IDs map as: ENCR 12 = AES-CBC, 20 =
    /// AES-GCM-16 (key length picks 128 vs 256); INTEG 0 = AEAD
    /// (`None`), 12 = HMAC-SHA-256-128. For GCM the KEYMAT is
    /// `key || salt` (RFC 4106 §8.1). Mode and lifetimes come
    /// from the `ChildSa` (`mode`, `lifetime_secs`,
    /// `lifetime_bytes`); transport mode is a local policy, not
    /// negotiated.
    pub fn from_child_sa(
        child: &ChildSa,
        local: u32,
        peer: u32,
        inbound: bool,
    ) -> Result<Sa, &'static str> {
        let (spi, encr_key, integ_key, salt) = if inbound {
            (
                child.spi_in,
                child.key_in.clone(),
                child.integ_key_in.clone(),
                child.salt_in.clone(),
            )
        } else {
            (
                child.spi_out,
                child.key_out.clone(),
                child.integ_key_out.clone(),
                child.salt_out.clone(),
            )
        };
        let encr = match (child.encr_alg, encr_key.len()) {
            (12, 16) => EncrAlg::AesCbc128,
            (12, 32) => EncrAlg::AesCbc256,
            (20, 16) => EncrAlg::AesGcm128,
            (20, 32) => EncrAlg::AesGcm256,
            _ => return Err("ChildSa: unsupported ENCR transform id or key length (want 12/20 with 16/32-octet key)"),
        };
        let integ = match child.integ_alg {
            0 => IntegAlg::None,
            12 => IntegAlg::HmacSha256_128,
            _ => return Err("ChildSa: unsupported INTEG transform id (want 0 for AEAD, 12 for HMAC-SHA-256-128)"),
        };
        // GCM KEYMAT is key || salt (RFC 4106 §8.1); CBC keys
        // are used as-is (a non-empty salt with CBC is an error,
        // not something to silently fold into the key).
        let mut keymat = encr_key;
        if encr.is_aead() {
            if salt.len() != crate::esp::GCM_SALT_LEN {
                return Err("ChildSa: GCM SA needs a 4-octet salt (RFC 4106 §8.1)");
            }
            keymat.extend_from_slice(&salt);
        } else if !salt.is_empty() {
            return Err("ChildSa: salt supplied for a non-GCM transform");
        }
        let mut sa = Sa::new(
            spi,
            local,
            peer,
            match child.mode {
                ChildSaMode::Transport => EspMode::Transport,
                ChildSaMode::Tunnel => EspMode::Tunnel,
            },
        );
        sa = sa.with_keys(encr, keymat, integ, integ_key)?;
        sa.lifetime_secs = child.lifetime_secs;
        sa.lifetime_bytes = child.lifetime_bytes;
        Ok(sa)
    }
}

/// A traffic selector (RFC 4301 §4.4.2): the address/protocol/port
/// range a child SA protects. The SPD consults these when deciding
/// whether an installed SA covers a packet. (Distinct from
/// `crate::ike::TrafficSelector`, the wire TS type carried on
/// `ChildSa::tsi`/`tsr`.)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TrafficSelector {
    /// First address in the range (host order).
    pub addr_start: u32,
    /// Last address in the range (host order).
    pub addr_end: u32,
    /// IP protocol (`None` = any).
    pub proto: Option<u8>,
    /// First source port (`None` = any).
    pub port_start: Option<u16>,
    /// Last source port (`None` = any).
    pub port_end: Option<u16>,
}

impl TrafficSelector {
    /// A selector matching a single host address, any protocol/port.
    pub fn host(addr: u32) -> Self {
        TrafficSelector {
            addr_start: addr,
            addr_end: addr,
            proto: None,
            port_start: None,
            port_end: None,
        }
    }

    /// A selector matching a whole prefix, any protocol/port.
    pub fn prefix(addr: u32, len: u8) -> Self {
        let mask = if len == 0 {
            0
        } else if len >= 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - len)
        };
        TrafficSelector {
            addr_start: addr & mask,
            addr_end: addr | !mask,
            proto: None,
            port_start: None,
            port_end: None,
        }
    }

    /// `true` when `addr`/`proto`/`port` fall inside this selector.
    /// The port here is the source port for `tsi` and the
    /// destination port for `tsr` (the caller picks the right one).
    pub fn contains(&self, addr: u32, proto: u8, port: u16) -> bool {
        if addr < self.addr_start || addr > self.addr_end {
            return false;
        }
        if let Some(p) = self.proto {
            if p != proto {
                return false;
            }
        }
        if let (Some(lo), Some(hi)) = (self.port_start, self.port_end) {
            if port < lo || port > hi {
                return false;
            }
        }
        true
    }
}

/// The Security Association Database (RFC 4301 §4.4.1): inbound
/// SAs indexed by SPI, outbound SAs indexed by peer address.
#[derive(Debug, Default)]
pub struct Sad {
    /// Inbound SAs by SPI (RFC 4301 §4.4.1).
    inbound: HashMap<u32, Sa>,
    /// Outbound SAs by peer (destination) address. One active
    /// outbound SA per peer; installing a new one replaces the old.
    outbound: HashMap<u32, Sa>,
}

impl Sad {
    /// An empty SAD.
    pub fn new() -> Self {
        Sad {
            inbound: HashMap::new(),
            outbound: HashMap::new(),
        }
    }

    /// Number of SAs held (inbound + outbound).
    pub fn len(&self) -> usize {
        self.inbound.len() + self.outbound.len()
    }

    /// `true` when no SA is installed in either direction.
    pub fn is_empty(&self) -> bool {
        self.inbound.is_empty() && self.outbound.is_empty()
    }

    /// Install an inbound SA (decrypt side), indexed by its SPI.
    /// Replaces any inbound SA with the same SPI.
    pub fn add_inbound(&mut self, sa: Sa) {
        self.inbound.insert(sa.spi, sa);
    }

    /// Install an outbound SA (encrypt side), indexed by the peer
    /// (destination) address. Replaces any outbound SA for that
    /// peer (rekey: the old inbound SA is untouched).
    pub fn add_outbound(&mut self, sa: Sa) {
        self.outbound.insert(sa.dst, sa);
    }

    /// Look up the inbound SA for `spi` (RFC 4301 §4.4.1: the
    /// inbound SAD is indexed by SPI).
    pub fn lookup_by_spi(&self, spi: u32) -> Option<&Sa> {
        self.inbound.get(&spi)
    }

    /// Mutable inbound lookup by SPI (decrypt mutates the replay
    /// window and counters).
    pub fn lookup_by_spi_mut(&mut self, spi: u32) -> Option<&mut Sa> {
        self.inbound.get_mut(&spi)
    }

    /// Look up the outbound SA for peer `dst`.
    pub fn lookup_outbound(&self, dst: u32) -> Option<&Sa> {
        self.outbound.get(&dst)
    }

    /// Mutable outbound lookup by peer (encrypt mutates the
    /// sequence number and counters).
    pub fn lookup_outbound_mut(&mut self, dst: u32) -> Option<&mut Sa> {
        self.outbound.get_mut(&dst)
    }

    /// Remove the inbound SA with `spi`, returning it when present.
    /// The outbound SA for the same peer is NOT removed (the two
    /// directions have independent lifetimes).
    pub fn remove(&mut self, spi: u32) -> Option<Sa> {
        self.inbound.remove(&spi)
    }

    /// Remove the outbound SA for peer `dst`, returning it.
    pub fn remove_outbound(&mut self, dst: u32) -> Option<Sa> {
        self.outbound.remove(&dst)
    }

    /// All SAs (both directions) past their lifetime at `now`,
    /// without removing them. The daemon logs these and asks IKE
    /// to rekey; see [`Sad::reap`].
    pub fn expired(&self, now: Instant) -> Vec<SaEvent> {
        let mut out = Vec::new();
        for sa in self.inbound.values().chain(self.outbound.values()) {
            if let Some(reason) = sa.is_expired(now) {
                out.push(SaEvent {
                    spi: sa.spi,
                    peer: sa.dst,
                    reason,
                });
            }
        }
        out
    }

    /// Remove every expired SA and return the removal events.
    /// The daemon's 1 s tick calls this (see `ipsec_dp.rs` for the
    /// exact call site); expired SAs are dropped, never used.
    pub fn reap(&mut self, now: Instant) -> Vec<SaEvent> {
        let mut events = Vec::new();
        let mut dead_in: Vec<u32> = Vec::new();
        for (spi, sa) in &self.inbound {
            if let Some(reason) = sa.is_expired(now) {
                events.push(SaEvent {
                    spi: *spi,
                    peer: sa.dst,
                    reason,
                });
                dead_in.push(*spi);
            }
        }
        for spi in dead_in {
            self.inbound.remove(&spi);
        }
        let mut dead_out: Vec<u32> = Vec::new();
        for (dst, sa) in &self.outbound {
            if let Some(reason) = sa.is_expired(now) {
                events.push(SaEvent {
                    spi: sa.spi,
                    peer: *dst,
                    reason,
                });
                dead_out.push(*dst);
            }
        }
        for dst in dead_out {
            self.outbound.remove(&dst);
        }
        events
    }

    /// Iterate all inbound SAs (for `show crypto ipsec sa`).
    pub fn inbound_iter(&self) -> impl Iterator<Item = &Sa> {
        self.inbound.values()
    }

    /// Iterate all outbound SAs.
    pub fn outbound_iter(&self) -> impl Iterator<Item = &Sa> {
        self.outbound.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Build an IKE wire traffic selector for a single IPv4 range
    /// (the `ChildSa` tsi/tsr type is `crate::ike::TrafficSelector`).
    fn ike_ts(start: u32, end: u32) -> crate::ike::TrafficSelector {
        crate::ike::TrafficSelector {
            ts_type: crate::ike::TS_IPV4_ADDR_RANGE,
            protocol: 0,
            start_port: 0,
            end_port: 65535,
            start_addr: start.to_be_bytes().to_vec(),
            end_addr: end.to_be_bytes().to_vec(),
        }
    }

    fn test_sa(spi: u32, dst: u32) -> Sa {
        Sa::new(spi, 0x0a000001, dst, EspMode::Tunnel)
            .with_keys(
                EncrAlg::AesCbc128,
                vec![0x11u8; 16],
                IntegAlg::HmacSha256_128,
                vec![0x22u8; 16],
            )
            .unwrap()
    }

    #[test]
    fn add_lookup_remove_by_spi() {
        let mut sad = Sad::new();
        assert!(sad.is_empty());
        sad.add_inbound(test_sa(0x1001, 0x0a000002));
        sad.add_inbound(test_sa(0x1002, 0x0a000003));
        assert_eq!(sad.len(), 2);
        assert_eq!(sad.lookup_by_spi(0x1001).unwrap().dst, 0x0a000002);
        assert!(sad.lookup_by_spi(0x9999).is_none());
        // Replacing the same SPI replaces the SA.
        sad.add_inbound(test_sa(0x1001, 0x0a000009));
        assert_eq!(sad.lookup_by_spi(0x1001).unwrap().dst, 0x0a000009);
        assert_eq!(sad.len(), 2);
        let removed = sad.remove(0x1001).unwrap();
        assert_eq!(removed.dst, 0x0a000009);
        assert!(sad.remove(0x1001).is_none());
        assert_eq!(sad.len(), 1);
    }

    #[test]
    fn outbound_lookup_by_peer() {
        let mut sad = Sad::new();
        sad.add_outbound(test_sa(0x2001, 0x0a000002));
        sad.add_outbound(test_sa(0x2002, 0x0a000003));
        assert_eq!(sad.lookup_outbound(0x0a000002).unwrap().spi, 0x2001);
        assert!(sad.lookup_outbound(0x0a000099).is_none());
        // A rekey replaces the outbound SA for the peer.
        sad.add_outbound(test_sa(0x2003, 0x0a000002));
        assert_eq!(sad.lookup_outbound(0x0a000002).unwrap().spi, 0x2003);
        assert_eq!(sad.len(), 2);
        assert!(sad.remove_outbound(0x0a000003).is_some());
    }

    #[test]
    fn expiry_by_time_and_reap() {
        let mut sad = Sad::new();
        let mut sa = test_sa(0x3001, 0x0a000002);
        sa.lifetime_secs = Some(60);
        sa.created_at = Instant::now() - Duration::from_secs(61);
        sad.add_inbound(sa);
        let mut fresh = test_sa(0x3002, 0x0a000002);
        fresh.lifetime_secs = Some(3600);
        sad.add_inbound(fresh);
        let now = Instant::now();
        let expired = sad.expired(now);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].spi, 0x3001);
        assert_eq!(expired[0].reason, ExpiryReason::Time);
        // expired() does not remove; reap() does.
        assert_eq!(sad.len(), 2);
        let reaped = sad.reap(now);
        assert_eq!(reaped.len(), 1);
        assert_eq!(sad.len(), 1);
        assert!(sad.lookup_by_spi(0x3001).is_none());
        assert!(sad.lookup_by_spi(0x3002).is_some());
    }

    #[test]
    fn expiry_by_bytes() {
        let mut sa = test_sa(0x4001, 0x0a000002);
        sa.lifetime_bytes = Some(1000);
        sa.bytes_encrypted = 600;
        sa.bytes_decrypted = 399;
        assert!(sa.is_expired(Instant::now()).is_none());
        sa.bytes_decrypted = 400;
        assert_eq!(
            sa.is_expired(Instant::now()),
            Some(ExpiryReason::Bytes)
        );
    }

    #[test]
    fn expiry_by_sequence_rollover() {
        let mut sa = test_sa(0x5001, 0x0a000002);
        sa.next_seq = 0;
        sa.packets_encrypted = 3;
        assert_eq!(
            sa.is_expired(Instant::now()),
            Some(ExpiryReason::SequenceRollover)
        );
        // A fresh SA (never sent, next_seq still 1) is not expired.
        assert!(test_sa(0x5002, 0x0a000002)
            .is_expired(Instant::now())
            .is_none());
    }

    #[test]
    fn child_sa_converts_both_directions() {
        // Mirrors W2's delivered ChildSa: u16 transform IDs,
        // separate GCM salt fields (empty here — CBC), integrity
        // keys as plain Vec, tsi/tsr as vectors.
        let child = ChildSa {
            spi_in: 0x1111,
            spi_out: 0x2222,
            protocol: 3,
            encr_alg: 12, // AES-CBC
            integ_alg: 12, // HMAC-SHA-256-128 (the only one IKE negotiates)
            key_in: vec![0xabu8; 32],
            key_out: vec![0xcdu8; 32],
            integ_key_in: vec![0x01u8; 32],
            integ_key_out: vec![0x02u8; 32],
            salt_in: Vec::new(),
            salt_out: Vec::new(),
            tsi: vec![ike_ts(0x0a000000, 0x0a0000ff)],
            tsr: vec![ike_ts(0x0a010000, 0x0a0100ff)],
            mode: ChildSaMode::Tunnel,
            lifetime_secs: Some(3600),
            lifetime_bytes: None,
            rekeyed: false,
        };
        let inbound = Sa::from_child_sa(&child, 0x0a000001, 0x0a010001, true).unwrap();
        assert_eq!(inbound.spi, 0x1111);
        assert_eq!(inbound.encr, EncrAlg::AesCbc256);
        assert_eq!(inbound.integ, IntegAlg::HmacSha256_128);
        assert_eq!(inbound.encr_key, vec![0xabu8; 32]);
        assert_eq!(inbound.integ_key, vec![0x01u8; 32]);
        // Mode/lifetime come from the ChildSa now.
        assert_eq!(inbound.mode, EspMode::Tunnel);
        assert_eq!(inbound.lifetime_secs, Some(3600));
        let outbound = Sa::from_child_sa(&child, 0x0a000001, 0x0a010001, false).unwrap();
        assert_eq!(outbound.spi, 0x2222);
        assert_eq!(outbound.encr_key, vec![0xcdu8; 32]);
        assert_eq!(outbound.integ_key, vec![0x02u8; 32]);
        // Unknown transform IDs are rejected, never guessed.
        let mut bad = child.clone();
        bad.encr_alg = 99;
        assert!(Sa::from_child_sa(&bad, 0x0a000001, 0x0a010001, true).is_err());
        let mut bad2 = child.clone();
        bad2.integ_alg = 5;
        assert!(Sa::from_child_sa(&bad2, 0x0a000001, 0x0a010001, true).is_err());
    }

    #[test]
    fn child_sa_gcm_conversion_uses_keymat() {
        // GCM: key (16) + separate 4-octet salt -> 20-octet
        // KEYMAT (RFC 4106 §8.1).
        let child = ChildSa {
            spi_in: 0x3333,
            spi_out: 0x4444,
            protocol: 3,
            encr_alg: 20, // AES-GCM-16
            integ_alg: 0,  // AEAD
            key_in: vec![0x10u8; 16],
            key_out: vec![0x20u8; 16],
            integ_key_in: Vec::new(),
            integ_key_out: Vec::new(),
            salt_in: vec![0xaa, 0xbb, 0xcc, 0xdd],
            salt_out: vec![0x11, 0x22, 0x33, 0x44],
            tsi: vec![ike_ts(0x0a000001, 0x0a000001)],
            tsr: vec![ike_ts(0x0a010001, 0x0a010001)],
            mode: ChildSaMode::Transport,
            lifetime_secs: None,
            lifetime_bytes: None,
            rekeyed: false,
        };
        let inbound = Sa::from_child_sa(&child, 0x0a000001, 0x0a010001, true).unwrap();
        assert_eq!(inbound.encr, EncrAlg::AesGcm128);
        assert_eq!(inbound.integ, IntegAlg::None);
        assert_eq!(inbound.encr_key.len(), 20); // key + salt (RFC 4106 §8.1)
        assert_eq!(&inbound.encr_key[16..], &[0xaa, 0xbb, 0xcc, 0xdd]);
        let outbound = Sa::from_child_sa(&child, 0x0a000001, 0x0a010001, false).unwrap();
        assert_eq!(&outbound.encr_key[16..], &[0x11, 0x22, 0x33, 0x44]);
        // GCM without a salt is rejected.
        let mut bad = child.clone();
        bad.salt_in = Vec::new();
        assert!(Sa::from_child_sa(&bad, 0x0a000001, 0x0a010001, true).is_err());
        // Salt with CBC is rejected, not silently folded in.
        let mut bad2 = child.clone();
        bad2.encr_alg = 12;
        bad2.integ_alg = 12;
        bad2.integ_key_in = vec![0x01u8; 16];
        assert!(Sa::from_child_sa(&bad2, 0x0a000001, 0x0a010001, true).is_err());
    }

    #[test]
    fn traffic_selector_contains() {
        let sel = TrafficSelector::prefix(0x0a010000, 24);
        assert!(sel.contains(0x0a010005, 6, 80));
        assert!(!sel.contains(0x0a020005, 6, 80));
        let mut proto_sel = TrafficSelector::host(0x0a000001);
        proto_sel.proto = Some(17);
        assert!(proto_sel.contains(0x0a000001, 17, 500));
        assert!(!proto_sel.contains(0x0a000001, 6, 500));
        let mut port_sel = TrafficSelector::host(0x0a000001);
        port_sel.port_start = Some(1000);
        port_sel.port_end = Some(2000);
        assert!(port_sel.contains(0x0a000001, 6, 1500));
        assert!(!port_sel.contains(0x0a000001, 6, 999));
    }

    #[test]
    fn with_keys_rejects_bad_lengths() {
        // 15-octet CBC key.
        assert!(Sa::new(1, 0, 0, EspMode::Tunnel)
            .with_keys(
                EncrAlg::AesCbc128,
                vec![0u8; 15],
                IntegAlg::HmacSha256_96,
                vec![0u8; 16]
            )
            .is_err());
        // GCM KEYMAT without the salt.
        assert!(Sa::new(1, 0, 0, EspMode::Tunnel)
            .with_keys(EncrAlg::AesGcm128, vec![0u8; 16], IntegAlg::None, vec![])
            .is_err());
        // CBC without integrity.
        assert!(Sa::new(1, 0, 0, EspMode::Tunnel)
            .with_keys(EncrAlg::AesCbc128, vec![0u8; 16], IntegAlg::None, vec![])
            .is_err());
        // SPI 0.
        let mut sa = test_sa(0, 0x0a000002);
        sa.spi = 0;
        assert!(sa.validate().is_err());
    }
}
