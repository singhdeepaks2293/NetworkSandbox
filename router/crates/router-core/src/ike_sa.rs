//! IKE SA state machine (RFC 7296): IKE_SA_INIT, IKE_AUTH,
//! CREATE_CHILD_SA, INFORMATIONAL (DPD / DELETE), IKE and CHILD SA
//! rekeying, NAT detection (§2.23), retransmission timers (§2.4)
//! and IKE fragmentation (RFC 7383).
//!
//! Transport-agnostic: the state machine consumes raw IKE
//! datagrams and produces [`UdpOut`] datagrams (the same pattern
//! as the router's other UDP paths, [`crate::phase2_common::UdpOut`]
//! — fields `dst` / `payload`, not `addr` / `data`). No sockets,
//! no threads, no I/O here; the caller moves the datagrams.
//!
//! References:
//! - RFC 7296: §2.2 message IDs and windows, §2.4 retransmission,
//!   §2.6 cookies (not implemented — see below), §2.7 SA
//!   negotiation, §2.10 nonces, §2.13 keying material for the IKE
//!   SA, §2.14 generating keying material for the IKE SA, §2.15
//!   authentication, §2.17 generating keying material for CHILD
//!   SAs, §2.18 rekeying, §2.19-§2.20 DPD / liveness, §2.23 NAT
//!   traversal, §2.25 deletion, §3.14 encrypted payloads.
//! - RFC 7383: §2.5.3 SKF payloads, §3 fragmentation.
//! - RFC 5282: AES-GCM in IKEv2 (salt handling in SK_e).
//! - RFC 4868: HMAC-SHA-256-128 integrity (16-byte ICV).
//! - RFC 3706: DPD (empty INFORMATIONAL exchange).
//! - RFC 7427: generic Digital Signature auth (method 14) and the
//!   SIGNATURE_HASH_ALGORITHMS notify (type 16431).
//!
//! INTEROP CORRECTIONS (from the 2026-12-03 strongSwan research):
//! - AUTH method 14 (RFC 7427) is the interoperable RSA-SHA256
//!   path; legacy method 1 is kept as a fallback. The research
//!   report cites the SIGNATURE_HASH_ALGORITHMS notify as type
//!   16430 — that is WRONG (16430 is IKEV2_FRAGMENTATION_SUPPORTED,
//!   RFC 7383). RFC 7427 §4/§7 assigns 16431; this code uses
//!   16431, verified against the RFC text.
//! - IKE integrity is HMAC-SHA-256-128: a 16-byte (128-bit)
//!   truncated ICV (RFC 4868). The 96-bit form is NOT used
//!   anywhere in the IKE path; it is an ESP-only compat knob
//!   (W4) and must never leak into SK integrity. `PskSigner`
//!   tests assert the 16-byte ICV explicitly.
//! - Fragmentation (RFC 7383): this module always *reassembles*
//!   peer fragments (strongSwan fragments IKE_AUTH even when we
//!   do not fragment). Fragmenting our own messages is a config
//!   flag (`fragmentation`): enable it for strongSwan/VyOS peers
//!   (strongSwan defaults to `fragmentation = yes`); DISABLE it
//!   when the peer is Cisco IOS-XE — a tested strongSwan↔Cisco
//!   case needed both fragmentation and MOBIKE disabled on the
//!   strongSwan side before the tunnel would establish from the
//!   strongSwan side.
//! - MOBIKE is NOT implemented and NOT offered (no
//!   MOBIKE_SUPPORTED notify is ever sent). A peer that requires
//!   MOBIKE will not negotiate it with us; the SA stays on the
//!   port it started on (500, or 4500 after NAT detection).
//! - Rekey SKEYSEED order (RFC 7296 §2.18) is Ni | Nr | g^ir
//!   (g^ir LAST) — not the initial-exchange order. A KDF test
//!   pins this against an independent Python computation.
//! - RFC 7296 has NO test-vector appendix; KDF assertions use
//!   the NIST SP 800-135 IKEv2 KDF vector (CAVP ikev2.rsp,
//!   COUNT=0, SHA-256), cross-checked against Python's `hmac`
//!   before being frozen into the tests.
//!
//! W1 interfaces USED (verified against the delivered tree,
//! 2026-12-03 — these are the real APIs, not the brief's
//! assumptions; the assumption text was replaced when W1 landed):
//! - `crate::dh::DhGroup` with `group14()` / `group15()` /
//!   `group16()`; `generate_private(&self) -> Result<BigUint, &'static str>`,
//!   `public_key_bytes(&self, private: &BigUint) -> Result<Vec<u8>, &'static str>`,
//!   `shared_secret(&self, private: &BigUint, peer_public_bytes: &[u8]) -> Result<Vec<u8>, &'static str>`
//!   (validates 1 < y < p-1, RFC 7296 §2.13).
//! - `crate::prf::prf(key: &[u8], data: &[u8]) -> [u8; 32]` and
//!   `crate::prf::prf_plus(key: &[u8], seed: &[u8], len: usize) -> Vec<u8>`
//!   (RFC 7296 §2.13).
//! - `crate::sha::hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32]`
//!   (there is NO `crate::hmac` module).
//! - `crate::gcm::encrypt(key: &[u8], iv: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, [u8; 16]), &'static str>`
//!   and `crate::gcm::decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8], aad: &[u8], tag: &[u8; 16]) -> Result<Vec<u8>, &'static str>`
//!   (16-octet ICV default; `encrypt_tag`/`decrypt_tag` for 8/12).
//! - ECP groups 19/20 run through the same state machine via
//!   [`KePrivate`]: the codec knows their sizes and the group is
//!   carried in the KE payload like any MODP group (RFC 4753 §3).
//!
//! HONEST LIMITS (by design, not bugs):
//! - Cookies (RFC 7296 §2.6): the responder does not demand a
//!   cookie under load; a COOKIE notify from a peer is ignored
//!   (the exchange fails closed on the next attempt instead of
//!   looping). DoS protection is out of scope for this module.
//! - Error notifies: when no proposal can be chosen the responder
//!   returns an error to the caller instead of sending a
//!   NO_PROPOSAL_CHOSEN notify (except INVALID_KE_PAYLOAD, which
//!   IS sent so the initiator can retry with the suggested
//!   group, RFC 7296 §3.4). Sending error notifies is future work
//!   for the integrator's error path.
//! - Message IDs (RFC 7296 §2.2): each side's request counter
//!   counts only the requests IT initiates (both start at 0);
//!   responses carry the request's ID; both counters reset to 0
//!   after an IKE rekey.
//! - Certificate authentication: the state machine calls the
//!   [`Verifier`] / [`Signer`] traits. The real X.509/RSA side is
//!   W3's; tests use a clearly-labelled test-only stub verifier
//!   that is NOT the production path.
//! - Traffic selector narrowing: the responder accepts the
//!   initiator's proposed selectors verbatim when they are within
//!   its configured ranges; it does not narrow ranges.
//! - One outstanding request at a time per IKE SA (window size 1,
//!   RFC 7296 §2.3). A second `create_child_sa()` while one is in
//!   flight is rejected until the first completes or times out.
//! - CHILD SA mode/lifetime: `ChildSa.mode` / `lifetime_secs` /
//!   `lifetime_bytes` are carried from `IkeSaConfig` onto every
//!   negotiated CHILD SA (including rekeyed ones) for the ESP/SAD
//!   layer to use. They are NOT negotiated in IKEv2 and NOT
//!   enforced here: there is no lifetime rekey timer in this
//!   state machine, and a mode mismatch between peers is a
//!   configuration error, not an IKE failure. `Sad::expired`
//!   enforces the lifetimes once the SA is installed.
//! - NAT detection (§2.23) has two sharp edges, both pinned by
//!   tests: (a) `check_nat` recomputes the peer's hashes with the
//!   SPIs in the MESSAGE carrying the notifies — for a SA_INIT
//!   request SPIr is still zero, while the responder has already
//!   assigned its own SPIr by check time; (b) the responder's
//!   destination hash covers the address the request arrived
//!   from, as observed before any NAT port switch (hashing
//!   `self.peer` after `apply_nat` would cover port 4500).
//! - The responder cannot tell a CHILD SA rekey from a fresh
//!   CREATE_CHILD_SA when the request arrives; it marks the
//!   replacement `rekeyed` when the DELETE of the old SA arrives
//!   (most recently installed SA with the same selectors).

use crate::aes::{cbc_decrypt, cbc_encrypt};
use crate::bignum::BigUint;
use crate::dh::DhGroup;
use crate::ec::EcGroup;
use crate::gcm::{decrypt, encrypt};
use crate::sha::hmac_sha256;
use crate::ike::*;
use crate::phase2_common::UdpOut;
use crate::prf::{prf, prf_plus};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Result type used across this module (plain error strings, as in
/// the rest of `router-core`).
pub type IkeSaResult<T> = Result<T, &'static str>;

/// CHILD SA key material from [`IkeSa::derive_child_keys`]:
/// (encryption key initiator, integrity key initiator, salt
/// initiator, encryption key responder, integrity key
/// responder, salt responder). For non-AEAD transforms the
/// salts are empty.
pub type ChildKeyMaterial = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// Initial retransmission timeout (RFC 7296 §2.4 suggests the
/// sender chooses; 2 s is the common default).
pub const RETRANSMIT_INITIAL: Duration = Duration::from_secs(2);
/// Maximum retransmission timeout (RFC 7296 §2.4).
pub const RETRANSMIT_MAX: Duration = Duration::from_secs(30);
/// Maximum retransmission attempts before the SA is abandoned
/// (RFC 7296 §2.4 leaves the count to the implementation).
pub const RETRANSMIT_MAX_ATTEMPTS: u32 = 5;
/// Default maximum IKE fragment size (RFC 7383 §3 recommends
/// staying below the path MTU; 1200 bytes is safe for Ethernet).
pub const DEFAULT_MAX_FRAG_BYTES: usize = 1200;
/// Nonce length in bytes (RFC 7296 §2.10: 16-256 bytes).
pub const NONCE_LEN: usize = 32;

// ---------------------------------------------------------------------------
// Small PRNG (no rand crate in this workspace)
// ---------------------------------------------------------------------------

/// Process-wide counter mixed into the PRNG seed so two SAs
/// started in the same nanosecond still differ.
static RNG_COUNTER: AtomicU64 = AtomicU64::new(0);

/// One xorshift64* step (pure function, testable).
fn xorshift64star(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    x.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

/// Fill `out` with pseudo-random bytes. Seeded from the wall
/// clock, the process id and a counter. This is NOT a CSPRNG and
/// is NOT used for DH private keys (W1's `generate_private`
/// owns that); it is used for SPIs, nonces, IVs and message
/// padding randomness, where a local simulator's unpredictability
/// bar is met. A production deployment should replace this with
/// the platform CSPRNG.
pub fn rng_bytes(out: &mut [u8]) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e3779b97f4a7c15);
    let seed = now
        ^ ((std::process::id() as u64) << 32)
        ^ RNG_COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9e3779b97f4a7c15);
    let mut state = if seed == 0 { 0x2545_F491_4F6C_DD1D } else { seed };
    for chunk in out.chunks_mut(8) {
        let v = xorshift64star(&mut state).to_be_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
}

/// A fresh random 8-byte SPI (never zero).
pub fn random_spi() -> [u8; 8] {
    loop {
        let mut spi = [0u8; 8];
        rng_bytes(&mut spi);
        if spi != [0u8; 8] {
            return spi;
        }
    }
}

/// A fresh random 4-byte CHILD SA SPI (never zero).
pub fn random_spi32() -> [u8; 4] {
    loop {
        let mut spi = [0u8; 4];
        rng_bytes(&mut spi);
        if spi != [0u8; 4] {
            return spi;
        }
    }
}

// ---------------------------------------------------------------------------
// Authentication traits (PSK is implemented here; RSA/cert is W3's)
// ---------------------------------------------------------------------------

/// Produces AUTH payload data for this side (RFC 7296 §2.15).
/// The state machine hands over the exact SignedOctets; the
/// implementor only signs them.
pub trait Signer: Send {
    /// PSK AUTH: `prf(prf(psk, "Key Pad for IKEv2"), octets)`
    /// (RFC 7296 §2.15). Implemented by [`PskSigner`].
    fn sign_psk(&self, psk: &[u8], signed_octets: &[u8]) -> Vec<u8>;
    /// Legacy RSA AUTH, method 1 (RFC 7296 §3.8): PKCS#1 v1.5
    /// RSA signature over `signed_octets`, hash fixed by the
    /// method (SHA-1 as originally defined). W3 implements this
    /// against real keys. Kept as a fallback for peers that do
    /// not speak RFC 7427 (notably older Cisco `rsa-sig`).
    fn sign_cert(&self, signed_octets: &[u8]) -> IkeSaResult<Vec<u8>>;
    /// Generic Digital Signature AUTH, method 14 (RFC 7427 §3):
    /// signature over `signed_octets` using the negotiated hash
    /// algorithm `hash_alg` (one of [`HASH_SHA256`] etc., taken
    /// from the peer's SIGNATURE_HASH_ALGORITHMS notify — the
    /// signer MUST pick a hash the peer sent, RFC 7427 §4).
    /// Returns the COMPLETE method-14 Authentication Data:
    /// 1-octet ASN.1 length + AlgorithmIdentifier DER object +
    /// signature value (RFC 7427 §3, Fig. 2). W3 implements this
    /// against real RSA/ECDSA keys; the AlgorithmIdentifier
    /// blobs live in [`crate::ike`] (`ALG_ID_SHA256_RSA` etc.).
    /// This is the interoperable RSA-SHA256 path.
    fn sign_digital_signature(
        &self,
        hash_alg: u16,
        signed_octets: &[u8],
    ) -> IkeSaResult<Vec<u8>>;
}

/// Verifies a peer's AUTH payload data (RFC 7296 §2.15).
pub trait Verifier: Send {
    /// Verify a PSK AUTH value against the SignedOctets.
    fn verify_psk(&self, psk: &[u8], signed_octets: &[u8], auth_data: &[u8]) -> bool;
    /// Verify a legacy certificate AUTH value (method 1,
    /// RFC 7296 §3.8). `cert_data` is the peer's CERT payload
    /// body; `auth_data` is the AUTH payload data. W3
    /// implements this against real X.509/RSA verification.
    fn verify_cert_auth(
        &self,
        cert_data: &[u8],
        signed_octets: &[u8],
        auth_data: &[u8],
    ) -> IkeSaResult<bool>;
    /// Verify a generic Digital Signature AUTH value (method 14,
    /// RFC 7427 §3). The hash + signature algorithm are read
    /// from the AlgorithmIdentifier prefix inside `auth_data`
    /// itself (RFC 7427 §3: the OID identifies both), so no hash
    /// parameter is needed — the verifier parses it (W3's job)
    /// and checks the signature against the peer's certificate
    /// (`cert_data`, the peer's CERT payload body). This is the
    /// interoperable RSA-SHA256 path.
    fn verify_digital_signature(
        &self,
        cert_data: &[u8],
        signed_octets: &[u8],
        auth_data: &[u8],
    ) -> IkeSaResult<bool>;
}

/// PSK signer/verifier (RFC 7296 §2.15): AUTH =
/// `prf(prf(SharedSecret, "Key Pad for IKEv2"), SignedOctets)`.
#[derive(Clone, Debug, Default)]
pub struct PskSigner;

impl Signer for PskSigner {
    fn sign_psk(&self, psk: &[u8], signed_octets: &[u8]) -> Vec<u8> {
        let pad = prf(psk, b"Key Pad for IKEv2");
        prf(&pad, signed_octets).to_vec()
    }

    fn sign_cert(&self, _signed_octets: &[u8]) -> IkeSaResult<Vec<u8>> {
        Err("PSK signer cannot produce certificate signatures (W3's RSA side owns this)")
    }

    fn sign_digital_signature(
        &self,
        _hash_alg: u16,
        _signed_octets: &[u8],
    ) -> IkeSaResult<Vec<u8>> {
        Err("PSK signer cannot produce method-14 signatures (W3's RSA side owns this)")
    }
}

impl Verifier for PskSigner {
    fn verify_psk(&self, psk: &[u8], signed_octets: &[u8], auth_data: &[u8]) -> bool {
        let expected = self.sign_psk(psk, signed_octets);
        expected.len() == auth_data.len()
            && expected
                .iter()
                .zip(auth_data.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
    }

    fn verify_cert_auth(
        &self,
        _cert_data: &[u8],
        _signed_octets: &[u8],
        _auth_data: &[u8],
    ) -> IkeSaResult<bool> {
        Err("PSK verifier cannot verify certificate AUTH (W3's RSA side owns this)")
    }

    fn verify_digital_signature(
        &self,
        _cert_data: &[u8],
        _signed_octets: &[u8],
        _auth_data: &[u8],
    ) -> IkeSaResult<bool> {
        Err("PSK verifier cannot verify method-14 AUTH (W3's RSA side owns this)")
    }
}

// ---------------------------------------------------------------------------
// Configuration and negotiated state
// ---------------------------------------------------------------------------

/// State of one IKE SA (RFC 7296 §2.2, §2.18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IkeSaState {
    /// No exchange started yet.
    Init,
    /// IKE_SA_INIT request sent, awaiting the response.
    SaInitSent,
    /// IKE_SA_INIT response received (initiator) or sent
    /// (responder); IKE_AUTH not yet complete.
    SaInitDone,
    /// IKE_AUTH request sent, awaiting the response.
    AuthSent,
    /// IKE SA established; CHILD SAs may exist.
    Established,
    /// An IKE rekey (CREATE_CHILD_SA, protocol IKE) is in flight.
    Rekeying,
    /// A DELETE for this IKE SA was sent; awaiting the response.
    Deleting,
    /// SA is gone (deleted, failed, or retransmission gave up).
    Deleted,
}

/// The transforms negotiated for the IKE SA (RFC 7296 §2.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NegotiatedTransforms {
    /// ENCR transform ID (AES-CBC = 12, AES-GCM-16 = 20).
    pub encr: u16,
    /// Encryption key length in bytes.
    pub encr_key_len: usize,
    /// PRF transform ID (always HMAC-SHA-256 = 5 here).
    pub prf: u16,
    /// INTEG transform ID (0 for AEAD, 12 for HMAC-SHA-256-128).
    pub integ: u16,
    /// DH group number (14/15/16).
    pub dh_group: u16,
}

/// The seven keys derived for an IKE SA (RFC 7296 §2.14):
/// SK_d (derivation), SK_ai / SK_ar (integrity), SK_ei / SK_er
/// (encryption), SK_pi / SK_pr (AUTH computation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IkeKeys {
    /// Key derivation key for CHILD SAs (RFC 7296 §2.17).
    pub sk_d: Vec<u8>,
    /// Integrity key, initiator -> responder.
    pub sk_ai: Vec<u8>,
    /// Integrity key, responder -> initiator.
    pub sk_ar: Vec<u8>,
    /// Encryption key, initiator -> responder. For AES-GCM the
    /// first 4 bytes are the salt (RFC 5282 §2).
    pub sk_ei: Vec<u8>,
    /// Encryption key, responder -> initiator (salt-prefixed
    /// for AES-GCM, as above).
    pub sk_er: Vec<u8>,
    /// AUTH key, initiator (RFC 7296 §2.15).
    pub sk_pi: Vec<u8>,
    /// AUTH key, responder (RFC 7296 §2.15).
    pub sk_pr: Vec<u8>,
}

/// One negotiated CHILD SA, ready for the ESP layer to consume
/// (the integrator wires this to `esp.rs`). `spi_in` is the SPI
/// this side expects on inbound ESP packets; `spi_out` is the SPI
/// this side puts on outbound ESP packets.
/// ESP mode for a CHILD SA (RFC 4303 §3.1): tunnel (the whole
/// inner IP packet is encrypted and carried in a new outer
/// header) or transport (only the transport payload is
/// protected). This is LOCAL policy, not negotiated in IKEv2 —
/// there is no mode payload in the exchange — so both sides must
/// be configured the same way; a mismatch is a configuration
/// error the operator sees as black-holed traffic, not an IKE
/// failure. It mirrors W4's `crate::esp::EspMode` field-for-field
/// (`Tunnel`/`Transport`) so `Sa::from_child_sa` can map it
/// 1:1; it is defined here rather than imported because `esp`
/// is not a dependency of this module. Default is tunnel (the
/// site-to-site default).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ChildSaMode {
    /// Transport mode (RFC 4303 §3.1.1).
    Transport,
    /// Tunnel mode (RFC 4303 §3.1.2.1). The default.
    #[default]
    Tunnel,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildSa {
    /// SPI expected on inbound ESP packets (peer's outbound SPI).
    pub spi_in: u32,
    /// SPI used on outbound ESP packets (our SPI).
    pub spi_out: u32,
    /// Protocol: always ESP (3) for this router.
    pub protocol: u8,
    /// ENCR transform ID (AES-CBC = 12, AES-GCM-16 = 20).
    pub encr_alg: u16,
    /// INTEG transform ID (0 for AEAD, 12 for HMAC-SHA-256-128).
    pub integ_alg: u16,
    /// Inbound encryption key (for AES-GCM, without the salt;
    /// the salt is in `salt_in`).
    pub key_in: Vec<u8>,
    /// Outbound encryption key (salt in `salt_out` for GCM).
    pub key_out: Vec<u8>,
    /// Inbound integrity key (empty for AEAD).
    pub integ_key_in: Vec<u8>,
    /// Outbound integrity key (empty for AEAD).
    pub integ_key_out: Vec<u8>,
    /// GCM salt for inbound packets (empty for CBC).
    pub salt_in: Vec<u8>,
    /// GCM salt for outbound packets (empty for CBC).
    pub salt_out: Vec<u8>,
    /// Initiator traffic selectors (narrowed by the responder).
    pub tsi: Vec<TrafficSelector>,
    /// Responder traffic selectors (narrowed by the responder).
    pub tsr: Vec<TrafficSelector>,
    /// ESP mode for this CHILD SA (local policy, not negotiated).
    pub mode: ChildSaMode,
    /// Hard lifetime in seconds from installation (`None` = no
    /// time limit). Carried, not enforced, by this state machine
    /// — the SAD enforces it (`Sad::expired`, RFC 4301 §4.4.2).
    pub lifetime_secs: Option<u64>,
    /// Hard lifetime in protected octets (`None` = no byte limit).
    /// Carried, not enforced, by this state machine (see above).
    pub lifetime_bytes: Option<u64>,
    /// True when this CHILD SA was created by rekeying another.
    pub rekeyed: bool,
}

/// Static configuration for one IKE SA.
#[derive(Clone, Debug)]
pub struct IkeSaConfig {
    /// True for the initiator side, false for the responder.
    pub is_initiator: bool,
    /// This side's local socket address (source of NAT-D hashes,
    /// RFC 7296 §2.23).
    pub local_addr: SocketAddr,
    /// This side's identity (IDi for the initiator, IDr for the
    /// responder).
    pub local_id: IdPayload,
    /// Expected peer identity, if known (checked on IKE_AUTH).
    pub peer_id: Option<IdPayload>,
    /// Pre-shared key for PSK authentication (RFC 7296 §2.15).
    pub psk: Option<Vec<u8>>,
    /// AUTH method to use: `AUTH_SHARED_KEY_MIC` (2) or
    /// `AUTH_RSA_SIG` (1) / `AUTH_DIGITAL_SIGNATURE` (14).
    pub auth_method: u8,
    /// IKE SA proposals this side offers (initiator) or accepts
    /// (responder), in preference order.
    pub ike_proposals: Vec<Proposal>,
    /// CHILD SA (ESP) proposals, in preference order.
    pub child_proposals: Vec<Proposal>,
    /// DH group to offer (14/15/16; 19/20 only if W1 delivers ECP).
    pub dh_group: u16,
    /// Traffic selectors this side proposes as initiator (TSi).
    pub local_ts: Vec<TrafficSelector>,
    /// Traffic selectors this side proposes as responder (TSr).
    pub peer_ts: Vec<TrafficSelector>,
    /// ESP mode for CHILD SAs created under this IKE SA (local
    /// policy, not negotiated — see [`ChildSaMode`]). Default
    /// tunnel.
    pub child_mode: ChildSaMode,
    /// Hard lifetime in seconds for CHILD SAs created under this
    /// IKE SA (`None` = no time limit). Carried on the `ChildSa`;
    /// enforced by the SAD, not by this state machine.
    pub child_lifetime_secs: Option<u64>,
    /// Hard lifetime in protected octets for CHILD SAs created
    /// under this IKE SA (`None` = no byte limit). Same carrying
    /// rule as `child_lifetime_secs`.
    pub child_lifetime_bytes: Option<u64>,
    /// Send/accept NAT detection notifies (RFC 7296 §2.23).
    pub nat_detect: bool,
    /// Offer/accept IKE fragmentation (RFC 7383).
    pub fragmentation: bool,
    /// Maximum IKE fragment size in bytes (RFC 7383 §3).
    pub max_frag_bytes: usize,
    /// This side's certificate bytes for certificate auth
    /// (RFC 7296 §3.6). Only used when `auth_method` is not PSK.
    pub local_cert: Option<Vec<u8>>,
    /// Signature hash algorithms this side advertises in the
    /// SIGNATURE_HASH_ALGORITHMS notify (RFC 7427 §4), in
    /// preference order. Only used when `auth_method` is
    /// certificate-based. Default to `[HASH_SHA256]`; strongSwan
    /// advertises sha256/sha384/sha512.
    pub sig_hash_algs: Vec<u16>,
}

impl IkeSaConfig {
    /// Default proposals: AES-CBC-256 + HMAC-SHA-256 PRF +
    /// HMAC-SHA-256-128 INTEG + DH group 14 for IKE; AES-CBC-256
    /// + HMAC-SHA-256-128 for ESP (RFC 7296 §3.3.2, RFC 4868).
    pub fn default_ike_proposal() -> Proposal {
        Proposal {
            num: 1,
            protocol_id: PROTO_IKE,
            spi: vec![],
            transforms: vec![
                Transform {
                    ty: TRANSFORM_ENCR,
                    id: ENCR_AES_CBC,
                    attributes: vec![TransformAttr::key_length(256)],
                },
                Transform {
                    ty: TRANSFORM_PRF,
                    id: PRF_HMAC_SHA256,
                    attributes: vec![],
                },
                Transform {
                    ty: TRANSFORM_INTEG,
                    id: INTEG_HMAC_SHA256_128,
                    attributes: vec![],
                },
                Transform {
                    ty: TRANSFORM_DH,
                    id: DH_GROUP_14,
                    attributes: vec![],
                },
            ],
        }
    }

    /// Default ESP proposal: AES-CBC-256 + HMAC-SHA-256-128, no ESN.
    pub fn default_esp_proposal() -> Proposal {
        Proposal {
            num: 1,
            protocol_id: PROTO_ESP,
            spi: vec![],
            transforms: vec![
                Transform {
                    ty: TRANSFORM_ENCR,
                    id: ENCR_AES_CBC,
                    attributes: vec![TransformAttr::key_length(256)],
                },
                Transform {
                    ty: TRANSFORM_INTEG,
                    id: INTEG_HMAC_SHA256_128,
                    attributes: vec![],
                },
                Transform {
                    ty: TRANSFORM_ESN,
                    id: 0,
                    attributes: vec![],
                },
            ],
        }
    }
}

/// One outstanding request awaiting its response (RFC 7296 §2.4).
#[derive(Clone, Debug)]
struct PendingRequest {
    /// Message ID of the request.
    msg_id: u32,
    /// Full datagram bytes (with NAT-T marker if applicable) to resend.
    datagram: Vec<u8>,
    /// When the next retransmission is due.
    deadline: Instant,
    /// Current back-off interval.
    interval: Duration,
    /// Retransmissions sent so far.
    attempts: u32,
}

// ---------------------------------------------------------------------------
// The IKE SA itself
// ---------------------------------------------------------------------------

/// One IKE security association: the state machine
/// (RFC 7296 §2). Transport-agnostic — see the module docs.
pub struct IkeSa {
    /// Static configuration.
    pub config: IkeSaConfig,
    /// Current state.
    state: IkeSaState,
    /// Our SPI (initiator SPI if we initiated, responder SPI if we
    /// responded). Stored as the raw 8 bytes.
    spi_i: [u8; 8],
    /// Peer's SPI (responder SPI if we initiated).
    spi_r: [u8; 8],
    /// Peer's socket address (port flips to 4500 on NAT, §2.23).
    peer: SocketAddr,
    /// Next message ID to use for a request we send (§2.2).
    next_msg_id_out: u32,
    /// Next message ID we expect from the peer (§2.2).
    next_msg_id_in: u32,
    /// Our nonce (Ni if initiator, Nr if responder).
    my_nonce: Vec<u8>,
    /// Peer's nonce (Nr if initiator, Ni if responder).
    peer_nonce: Vec<u8>,
    /// Peer's CERT payload body, if one arrived (RFC 7296 §3.6).
    /// Needed to verify certificate AUTH (W3's verifier).
    peer_cert: Option<Vec<u8>>,
    /// Our DH/ECP private value ([`KePrivate`]).
    dh_private: KePrivate,
    /// Peer's KE data (public DH value).
    peer_ke: Vec<u8>,
    /// Negotiated transforms (once SA_INIT completes).
    negotiated: Option<NegotiatedTransforms>,
    /// Derived IKE keys (once SA_INIT completes).
    keys: Option<IkeKeys>,
    /// Raw bytes of the first IKE_SA_INIT request (for AUTH
    /// SignedOctets, RFC 7296 §2.15).
    first_init_request: Vec<u8>,
    /// The IKE_SA_INIT request bytes this initiator sent, stored
    /// by [`IkeSa::initiate`] (same as `first_init_request` once
    /// the response arrives, minus any NAT-T marker).
    sent_init_request: Vec<u8>,
    /// Raw bytes of the first IKE_SA_INIT response (for AUTH
    /// SignedOctets, RFC 7296 §2.15).
    first_init_response: Vec<u8>,
    /// Negotiated CHILD SAs (the initial one plus CREATE_CHILD_SA).
    child_sas: Vec<ChildSa>,
    /// Outstanding request awaiting a response, if any (§2.4).
    pending: Option<PendingRequest>,
    /// Last response sent, for duplicate-request replay (RFC 7296
    /// §2.1, §2.2): (message ID, ALL datagram bytes). A fragmented
    /// response is several datagrams; replaying only the first would
    /// strand the peer, so every datagram is kept.
    last_response: Option<(u32, Vec<Vec<u8>>)>,
    /// NAT detected in the path (RFC 7296 §2.23).
    nat_detected: bool,
    /// Peer supports IKE fragmentation (RFC 7383).
    peer_frag_supported: bool,
    /// Inbound fragment reassembly (RFC 7383).
    reassembler: FragmentReassembler,
    /// DPD exchange in flight (message ID of the DPD request).
    dpd_in_flight: Option<u32>,
    /// SPIs of CHILD SAs whose DELETE is owed after a rekey.
    pending_child_deletes: Vec<u32>,
    /// Rekey in flight: new IKE SPIs + keys, applied on success.
    rekey_pending: Option<RekeyPending>,
    /// SPI we proposed for a CHILD SA whose response is awaited.
    pending_child_spi: Option<[u8; 4]>,
    /// CHILD SA rekey in flight: (old spi_out, new proposal).
    child_rekey_pending: Option<(u32, Proposal)>,
    /// DH/ECP private value + nonce for a CHILD SA exchange whose
    /// response is awaited (PFS KE).
    pending_child_dh: Option<(KePrivate, Vec<u8>)>,
    /// Signature hash algorithms the peer advertised in its
    /// SIGNATURE_HASH_ALGORITHMS notify (RFC 7427 §4).
    peer_sig_hash_algs: Vec<u16>,
    /// True once an INVALID_KE_PAYLOAD retry has been spent
    /// (one retry per SA, RFC 7296 §3.4).
    ke_retry_done: bool,
    /// Produces this side's AUTH values (RFC 7296 §2.15).
    /// Defaults to [`PskSigner`]; the integrator replaces it
    /// with W3's real signer for certificate auth via
    /// [`IkeSa::set_signer`].
    signer: Box<dyn Signer>,
    /// Verifies the peer's AUTH values (RFC 7296 §2.15).
    /// Defaults to [`PskSigner`]; the integrator replaces it
    /// with W3's real verifier for certificate auth via
    /// [`IkeSa::set_verifier`].
    verifier: Box<dyn Verifier>,
}

/// State held while an IKE rekey exchange is in flight
/// (RFC 7296 §2.18).
struct RekeyPending {
    /// New initiator SPI for the rekeyed IKE SA.
    new_spi_i: [u8; 8],
    /// New DH/ECP private value for the rekey.
    dh_private: KePrivate,
    /// New nonce.
    nonce: Vec<u8>,
    /// Negotiated transforms for the new SA.
    negotiated: NegotiatedTransforms,
}

impl IkeSa {
    /// Create the initiator side of a new IKE SA. Nothing is sent
    /// until [`IkeSa::initiate`] is called.
    pub fn new_initiator(config: IkeSaConfig, peer: SocketAddr) -> Self {
        Self::new(config, peer, random_spi(), [0u8; 8])
    }

    /// Create the responder side of a new IKE SA. Nothing happens
    /// until the first IKE_SA_INIT request arrives via
    /// [`IkeSa::handle`].
    pub fn new_responder(config: IkeSaConfig, peer: SocketAddr) -> Self {
        Self::new(config, peer, [0u8; 8], [0u8; 8])
    }

    /// Shared constructor.
    fn new(config: IkeSaConfig, peer: SocketAddr, spi_i: [u8; 8], spi_r: [u8; 8]) -> Self {
        IkeSa {
            config,
            state: IkeSaState::Init,
            spi_i,
            spi_r,
            peer,
            next_msg_id_out: 0,
            next_msg_id_in: 0,
            my_nonce: Vec::new(),
            peer_nonce: Vec::new(),
            peer_cert: None,
            dh_private: KePrivate::default(),
            peer_ke: Vec::new(),
            negotiated: None,
            keys: None,
            first_init_request: Vec::new(),
            sent_init_request: Vec::new(),
            first_init_response: Vec::new(),
            child_sas: Vec::new(),
            pending: None,
            last_response: None,
            nat_detected: false,
            peer_frag_supported: false,
            reassembler: FragmentReassembler::new(),
            dpd_in_flight: None,
            pending_child_deletes: Vec::new(),
            rekey_pending: None,
            pending_child_spi: None,
            child_rekey_pending: None,
            pending_child_dh: None,
            peer_sig_hash_algs: Vec::new(),
            ke_retry_done: false,
            signer: Box::new(PskSigner),
            verifier: Box::new(PskSigner),
        }
    }

    /// Replace the AUTH signer (certificate auth: W3's real
    /// RSA/ECDSA signer). The default is [`PskSigner`].
    pub fn set_signer(&mut self, signer: Box<dyn Signer>) {
        self.signer = signer;
    }

    /// Replace the AUTH verifier (certificate auth: W3's real
    /// X.509/RSA verifier). The default is [`PskSigner`].
    pub fn set_verifier(&mut self, verifier: Box<dyn Verifier>) {
        self.verifier = verifier;
    }

    /// Current state.
    pub fn state(&self) -> IkeSaState {
        self.state
    }

    /// Peer's current socket address (port 4500 after NAT, §2.23).
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// True when NAT was detected in the path (RFC 7296 §2.23).
    pub fn nat_detected(&self) -> bool {
        self.nat_detected
    }

    /// Hash algorithms the peer advertised in its
    /// SIGNATURE_HASH_ALGORITHMS notify (RFC 7427 §4), if any.
    pub fn peer_sig_hash_algs(&self) -> &[u16] {
        &self.peer_sig_hash_algs
    }

    /// Negotiated transforms, once SA_INIT completes.
    pub fn negotiated(&self) -> Option<&NegotiatedTransforms> {
        self.negotiated.as_ref()
    }

    /// Derived IKE keys, once SA_INIT completes.
    pub fn keys(&self) -> Option<&IkeKeys> {
        self.keys.as_ref()
    }

    /// Negotiated CHILD SAs.
    pub fn child_sas(&self) -> &[ChildSa] {
        &self.child_sas
    }

    /// Our SPI (initiator SPI for an initiated SA).
    pub fn spi_i(&self) -> [u8; 8] {
        self.spi_i
    }

    /// Peer's SPI (responder SPI for an initiated SA).
    pub fn spi_r(&self) -> [u8; 8] {
        self.spi_r
    }

    // ------------------------------------------------------------------
    // Key derivation (RFC 7296 §2.13, §2.14, §2.17)
    // ------------------------------------------------------------------

    /// Derive the IKE keys from the shared secret and nonces
    /// (RFC 7296 §2.14): SKEYSEED = prf(Ni | Nr, g^ir), then
    /// prf+(SKEYSEED, Ni | Nr | SPIi | SPIr) yields SK_d | SK_ai |
    /// SK_ar | SK_ei | SK_er | SK_pi | SK_pr. For AES-GCM the SK_e
    /// values are 4 bytes longer (the salt, RFC 5282 §2).
    pub fn derive_ike_keys(
        negotiated: &NegotiatedTransforms,
        ni: &[u8],
        nr: &[u8],
        spi_i: &[u8; 8],
        spi_r: &[u8; 8],
        shared_secret: &[u8],
    ) -> IkeSaResult<IkeKeys> {
        let prf_len = prf_output_len_bytes(negotiated.prf)
            .ok_or("key derivation: unsupported PRF (only HMAC-SHA-256)")?;
        let encr_len = negotiated.encr_key_len;
        let integ_len = integ_key_len_bytes(negotiated.integ)
            .ok_or("key derivation: unsupported INTEG transform")?;
        // AES-GCM SK_e carries a 4-byte salt in front of the key.
        let encr_total = if encr_is_aead(negotiated.encr) {
            encr_len + 4
        } else {
            encr_len
        };
        let total = prf_len * 3 + encr_total * 2 + prf_len * 2;
        let mut seed_key = Vec::with_capacity(ni.len() + nr.len());
        seed_key.extend_from_slice(ni);
        seed_key.extend_from_slice(nr);
        let skeyseed = prf(&seed_key, shared_secret);
        let mut seed_data = Vec::with_capacity(ni.len() + nr.len() + 16);
        seed_data.extend_from_slice(ni);
        seed_data.extend_from_slice(nr);
        seed_data.extend_from_slice(spi_i);
        seed_data.extend_from_slice(spi_r);
        let material = prf_plus(&skeyseed, &seed_data, total);
        let mut off = 0;
        let take = |material: &[u8], off: &mut usize, n: usize| {
            let s = material[*off..*off + n].to_vec();
            *off += n;
            s
        };
        Ok(IkeKeys {
            sk_d: take(&material, &mut off, prf_len),
            sk_ai: take(&material, &mut off, integ_len),
            sk_ar: take(&material, &mut off, integ_len),
            sk_ei: take(&material, &mut off, encr_total),
            sk_er: take(&material, &mut off, encr_total),
            sk_pi: take(&material, &mut off, prf_len),
            sk_pr: take(&material, &mut off, prf_len),
        })
    }

    /// Derive CHILD SA keying material (RFC 7296 §2.17):
    /// KEYMAT = prf+(SK_d, [g^ir |] Ni | Nr). Split into
    /// encryption / integrity keys for both directions; for
    /// AES-GCM the encryption keys carry a 4-byte salt each.
    /// Returns (encr_key_i, integ_key_i, salt_i, encr_key_r,
    /// integ_key_r, salt_r). For non-AEAD transforms the salts
    /// are empty.
    pub fn derive_child_keys(
        sk_d: &[u8],
        child_encr: u16,
        child_encr_key_len: usize,
        child_integ: u16,
        ni: &[u8],
        nr: &[u8],
        g_ir: Option<&[u8]>,
    ) -> IkeSaResult<ChildKeyMaterial> {
        let integ_len = integ_key_len_bytes(child_integ)
            .ok_or("child key derivation: unsupported INTEG transform")?;
        let encr_total = if encr_is_aead(child_encr) {
            child_encr_key_len + 4
        } else {
            child_encr_key_len
        };
        let total = encr_total * 2 + integ_len * 2;
        let mut seed = Vec::with_capacity(
            g_ir.map(|g| g.len()).unwrap_or(0) + ni.len() + nr.len(),
        );
        if let Some(g) = g_ir {
            seed.extend_from_slice(g);
        }
        seed.extend_from_slice(ni);
        seed.extend_from_slice(nr);
        let keymat = prf_plus(sk_d, &seed, total);
        let mut off = 0;
        let take = |keymat: &[u8], off: &mut usize, n: usize| {
            let s = keymat[*off..*off + n].to_vec();
            *off += n;
            s
        };
        // Order per RFC 7296 §2.17: SK_ei, SK_ai, SK_er, SK_ar.
        // (For AEAD, SK_ai / SK_ar are zero-length.)
        let encr_i = take(&keymat, &mut off, encr_total);
        let integ_i = take(&keymat, &mut off, integ_len);
        let encr_r = take(&keymat, &mut off, encr_total);
        let integ_r = take(&keymat, &mut off, integ_len);
        let (key_i, salt_i) = split_gcm_salt(child_encr, encr_i);
        let (key_r, salt_r) = split_gcm_salt(child_encr, encr_r);
        Ok((key_i, integ_i, salt_i, key_r, integ_r, salt_r))
    }

    // ------------------------------------------------------------------
    // SK payload encryption / decryption (RFC 7296 §3.14)
    // ------------------------------------------------------------------

    /// Encryption key / integrity key / salt for traffic in one
    /// direction. `outbound` selects SK_ei/SK_ai (initiator) or
    /// SK_er/SK_ar (responder) from this side's point of view:
    /// the initiator encrypts with SK_ei, the responder with SK_er.
    fn direction_keys(&self, outbound: bool) -> IkeSaResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let keys = self.keys.as_ref().ok_or("SK: no IKE keys yet")?;
        let neg = self
            .negotiated
            .as_ref()
            .ok_or("SK: no negotiated transforms yet")?;
        let (sk_e, sk_a) = if self.config.is_initiator == outbound {
            (&keys.sk_ei, &keys.sk_ai)
        } else {
            (&keys.sk_er, &keys.sk_ar)
        };
        let (key, salt) = split_gcm_salt(neg.encr, sk_e.clone());
        Ok((key, sk_a.clone(), salt))
    }

    /// Encrypt inner payloads into an SK payload (RFC 7296 §3.14).
    /// `header` is the IKE header for the outer message (length is
    /// recomputed here). Returns the full SK payload (header
    /// included) ready to append to the message.
    fn encrypt_sk(
        &self,
        header: &IkeHeader,
        inner: &[Payload],
    ) -> IkeSaResult<Payload> {
        let neg = self
            .negotiated
            .as_ref()
            .ok_or("SK encrypt: no negotiated transforms yet")?;
        let inner_bytes = encode_payloads(inner)?;
        let iv_len = encr_iv_len_bytes(neg.encr).ok_or("SK encrypt: bad ENCR")?;
        let mut iv = vec![0u8; iv_len];
        rng_bytes(&mut iv);
        let (key, sk_a, salt) = self.direction_keys(true)?;
        // The integrity/AAD header MUST be the header as it
        // appears on the wire (RFC 7296 §3.14.2): Next Payload =
        // SK (46) and Length = the total message length. The
        // caller passes a logical header with Next = NONE and
        // Length = 0; normalise it here, before either branch
        // encodes it — otherwise the MAC/AAD covers different
        // bytes than the receiver recomputes and every SK
        // decrypt fails its integrity check.
        let mut hdr = header.clone();
        hdr.next_payload = PAYLOAD_SK;
        // The SK generic payload header (4 bytes: Next = first
        // inner payload, Critical = 0, Length) is part of the
        // integrity-protected data (RFC 7296 §3.14: the checksum
        // covers "the entire message starting with the Fixed IKE
        // header through the Pad Length"; for AEAD the same 4
        // bytes are the tail of the AAD, RFC 5282 §3).
        let first_inner = inner
            .first()
            .map(|p| p.payload_type())
            .unwrap_or(PAYLOAD_NONE);
        let (ciphertext, icv) = if encr_is_aead(neg.encr) {
            let icv_len = encr_icv_len_bytes(neg.encr).ok_or("SK encrypt: bad GCM ICV")?;
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&salt);
            nonce[4..].copy_from_slice(&iv);
            let sk_len = PAYLOAD_HEADER_LEN + iv_len + inner_bytes.len() + icv_len;
            hdr.length = (IKE_HEADER_LEN + sk_len) as u32;
            let sk_hdr = encode_payload_header(first_inner, false, sk_len)?;
            let mut aad = hdr.encode().to_vec();
            aad.extend_from_slice(&sk_hdr);
            let (ct, tag) = encrypt(&key, &nonce, &inner_bytes, &aad)?;
            (ct, tag[..icv_len].to_vec())
        } else {
            let icv_len = integ_icv_len_bytes(neg.integ).ok_or("SK encrypt: bad INTEG")?;
            let iv_arr: [u8; 16] = iv
                .clone()
                .try_into()
                .map_err(|_| "SK encrypt: IV must be 16 bytes for CBC")?;
            let ct = cbc_encrypt(&key, &iv_arr, &inner_bytes)
                .map_err(|_| "SK encrypt: AES-CBC failed")?;
            let sk_len = PAYLOAD_HEADER_LEN + iv_len + ct.len() + icv_len;
            hdr.length = (IKE_HEADER_LEN + sk_len) as u32;
            let sk_hdr = encode_payload_header(first_inner, false, sk_len)?;
            let mut mac_input =
                Vec::with_capacity(IKE_HEADER_LEN + PAYLOAD_HEADER_LEN + iv_len + ct.len());
            mac_input.extend_from_slice(&hdr.encode());
            mac_input.extend_from_slice(&sk_hdr);
            mac_input.extend_from_slice(&iv);
            mac_input.extend_from_slice(&ct);
            let mac = hmac_sha256(&sk_a, &mac_input);
            (ct, mac[..icv_len].to_vec())
        };
        let mut sk = SkPayload::build(&iv, &ciphertext, &icv);
        // The SK generic header's Next field names the first inner
        // payload (RFC 7296 §3.14); the codec reads it back on decode.
        sk.first_inner = inner.first().map(|p| p.payload_type()).unwrap_or(PAYLOAD_NONE);
        Ok(Payload::Sk(sk))
    }

    /// Decrypt an SK payload and decode its inner payload chain
    /// (RFC 7296 §3.14). The ICV is verified before decryption;
    /// any failure is an error, never a panic.
    fn decrypt_sk(&self, header: &IkeHeader, sk: &SkPayload) -> IkeSaResult<Vec<Payload>> {
        let neg = self
            .negotiated
            .as_ref()
            .ok_or("SK decrypt: no negotiated transforms yet")?;
        let iv_len = encr_iv_len_bytes(neg.encr).ok_or("SK decrypt: bad ENCR")?;
        let (key, sk_a, salt) = self.direction_keys(false)?;
        // Rebuild the SK generic payload header exactly as it
        // arrived on the wire (RFC 7296 §3.14): it is part of
        // the integrity-protected data (CBC MAC input) and of
        // the AEAD AAD (RFC 5282 §3).
        let sk_len = PAYLOAD_HEADER_LEN + sk.data.len();
        let sk_hdr = encode_payload_header(sk.first_inner, false, sk_len)?;
        if encr_is_aead(neg.encr) {
            let icv_len = encr_icv_len_bytes(neg.encr).ok_or("SK decrypt: bad GCM ICV")?;
            let (iv, ct, tag) = sk.split(iv_len, icv_len)?;
            if tag.len() != 16 {
                return Err("SK decrypt: GCM tag must be 16 bytes for decryption");
            }
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&salt);
            nonce[4..].copy_from_slice(iv);
            let mut tag16 = [0u8; 16];
            tag16.copy_from_slice(tag);
            let mut aad = header.encode().to_vec();
            aad.extend_from_slice(&sk_hdr);
            let plain = decrypt(&key, &nonce, ct, &aad, &tag16)?;
            decode_payloads(sk.first_inner, &plain)
        } else {
            let icv_len = integ_icv_len_bytes(neg.integ).ok_or("SK decrypt: bad INTEG")?;
            let (iv, ct, icv) = sk.split(iv_len, icv_len)?;
            let mut mac_input =
                Vec::with_capacity(IKE_HEADER_LEN + PAYLOAD_HEADER_LEN + iv_len + ct.len());
            mac_input.extend_from_slice(&header.encode());
            mac_input.extend_from_slice(&sk_hdr);
            mac_input.extend_from_slice(iv);
            mac_input.extend_from_slice(ct);
            let mac = hmac_sha256(&sk_a, &mac_input);
            if mac[..icv_len] != *icv {
                return Err("SK decrypt: integrity check failed");
            }
            let iv_arr: [u8; 16] = iv
                .to_vec()
                .try_into()
                .map_err(|_| "SK decrypt: IV must be 16 bytes for CBC")?;
            let plain = cbc_decrypt(&key, &iv_arr, ct)
                .map_err(|_| "SK decrypt: AES-CBC failed (bad padding?)")?;
            decode_payloads(sk.first_inner, &plain)
        }
    }

    // ------------------------------------------------------------------
    // AUTH computation (RFC 7296 §2.15)
    // ------------------------------------------------------------------

    /// Build the SignedOctets for this side's AUTH payload
    /// (RFC 7296 §2.15) — used by [`compute_auth`]:
    /// initiator: RealMessage1 (SA_INIT request) | Nr |
    /// prf(SK_pi, IDi'); responder: RealMessage2 (SA_INIT
    /// response) | Ni | prf(SK_pr, IDr'). "It is critical to the
    /// security of the exchange that each side sign the other
    /// side's nonce" (§2.15) — so the nonce here is always the
    /// PEER's nonce, and the first message is the one THIS side's
    /// AUTH belongs to (request for IDi, response for IDr).
    fn signed_octets(&self, id_body: &[u8]) -> IkeSaResult<Vec<u8>> {
        let keys = self.keys.as_ref().ok_or("AUTH: no IKE keys yet")?;
        let (first_msg, peer_nonce, sk_p) = if self.config.is_initiator {
            (
                &self.first_init_request,
                &self.peer_nonce,
                &keys.sk_pi,
            )
        } else {
            (
                &self.first_init_response,
                &self.peer_nonce,
                &keys.sk_pr,
            )
        };
        let id_mac = prf(sk_p, id_body);
        let mut out = Vec::with_capacity(first_msg.len() + peer_nonce.len() + id_mac.len());
        out.extend_from_slice(first_msg);
        out.extend_from_slice(peer_nonce);
        out.extend_from_slice(&id_mac);
        Ok(out)
    }

    /// Build the SignedOctets the PEER used for ITS AUTH payload
    /// (RFC 7296 §2.15) — used by [`verify_auth`]. This is NOT
    /// the same as [`signed_octets`]: the peer signed the OTHER
    /// first message, with OUR nonce and the OTHER SK_p key:
    /// initiator verifying the responder: RealMessage2 | Ni (our
    /// nonce) | prf(SK_pr, IDr'); responder verifying the
    /// initiator: RealMessage1 | Nr (our nonce) | prf(SK_pi, IDi').
    /// (An earlier version of this file verified with
    /// `signed_octets` — i.e. each side checked the peer's AUTH
    /// against its OWN octets — so every AUTH verification
    /// failed; the two directions must not be conflated.)
    fn peer_signed_octets(&self, id_body: &[u8]) -> IkeSaResult<Vec<u8>> {
        let keys = self.keys.as_ref().ok_or("AUTH: no IKE keys yet")?;
        let (first_msg, my_nonce, sk_p) = if self.config.is_initiator {
            (
                &self.first_init_response,
                &self.my_nonce,
                &keys.sk_pr,
            )
        } else {
            (
                &self.first_init_request,
                &self.my_nonce,
                &keys.sk_pi,
            )
        };
        let id_mac = prf(sk_p, id_body);
        let mut out = Vec::with_capacity(first_msg.len() + my_nonce.len() + id_mac.len());
        out.extend_from_slice(first_msg);
        out.extend_from_slice(my_nonce);
        out.extend_from_slice(&id_mac);
        Ok(out)
    }

    /// Compute this side's AUTH payload data for the given ID
    /// payload, using the configured [`Signer`] (RFC 7296 §2.15).
    /// Method 14 (RFC 7427) picks the hash from the peer's
    /// SIGNATURE_HASH_ALGORITHMS notify; method 1 is the legacy
    /// RSA fallback.
    fn compute_auth(&self, id: &IdPayload) -> IkeSaResult<AuthPayload> {
        let id_body = id.encode();
        let octets = self.signed_octets(&id_body)?;
        let data = match self.config.auth_method {
            AUTH_SHARED_KEY_MIC => {
                let psk = self.config.psk.as_ref().ok_or("AUTH: PSK method but no PSK configured")?;
                self.signer.sign_psk(psk, &octets)
            }
            AUTH_DIGITAL_SIGNATURE => {
                // RFC 7427 §3/§4: method 14 requires the notify
                // exchange, and the signer MUST use a hash the
                // peer sent.
                let hash = self
                    .negotiated_sig_hash()
                    .ok_or("AUTH method 14: no common signature hash algorithm with the peer")?;
                self.signer.sign_digital_signature(hash, &octets)?
            }
            AUTH_RSA_SIG | AUTH_ECDSA_SHA256_P256 => {
                self.signer.sign_cert(&octets)?
            }
            _ => return Err("AUTH: unsupported auth method"),
        };
        Ok(AuthPayload {
            method: self.config.auth_method,
            data,
        })
    }

    /// Verify a peer's AUTH payload against its ID payload
    /// (RFC 7296 §2.15). Method 14 verification parses the
    /// AlgorithmIdentifier from the AUTH data itself
    /// (RFC 7427 §3); method 1 is the legacy RSA fallback.
    fn verify_auth(&self, id: &IdPayload, auth: &AuthPayload) -> IkeSaResult<bool> {
        let id_body = id.encode();
        // Verify against the PEER's signed octets (§2.15), not
        // our own — see `peer_signed_octets`.
        let octets = self.peer_signed_octets(&id_body)?;
        match auth.method {
            AUTH_SHARED_KEY_MIC => {
                let psk = self.config.psk.as_ref().ok_or("AUTH: PSK method but no PSK configured")?;
                Ok(self.verifier.verify_psk(psk, &octets, &auth.data))
            }
            AUTH_DIGITAL_SIGNATURE => {
                let cert = self
                    .peer_cert
                    .as_ref()
                    .ok_or("AUTH: cert method but no CERT payload received")?;
                self.verifier
                    .verify_digital_signature(cert, &octets, &auth.data)
            }
            AUTH_RSA_SIG | AUTH_ECDSA_SHA256_P256 => {
                let cert = self
                    .peer_cert
                    .as_ref()
                    .ok_or("AUTH: cert method but no CERT payload received")?;
                self.verifier.verify_cert_auth(cert, &octets, &auth.data)
            }
            _ => Err("AUTH: unsupported auth method from peer"),
        }
    }

    /// True when this SA is configured for certificate-based
    /// authentication (any method other than PSK).
    fn cert_auth_configured(&self) -> bool {
        self.config.auth_method != AUTH_SHARED_KEY_MIC
    }

    /// The SIGNATURE_HASH_ALGORITHMS notify for an IKE_SA_INIT
    /// message (RFC 7427 §4): protocol 0, empty SPI, notify type
    /// 16431, data = our supported hash algorithms. Empty when
    /// certificate auth is not configured.
    fn sig_hash_notify(&self) -> Option<Payload> {
        if !self.cert_auth_configured() {
            return None;
        }
        Some(Payload::Notify(NotifyPayload {
            protocol_id: 0,
            spi: vec![],
            msg_type: NOTIFY_SIGNATURE_HASH_ALGORITHMS,
            data: encode_sig_hash_algs(&self.config.sig_hash_algs),
        }))
    }

    /// Record the peer's SIGNATURE_HASH_ALGORITHMS notify, if it
    /// sent one in this message (RFC 7427 §4).
    fn parse_peer_sig_hash_algs(&mut self, msg: &IkeMessage) {
        for p in msg.find_all(PAYLOAD_NOTIFY) {
            if let Payload::Notify(n) = p {
                if n.msg_type == NOTIFY_SIGNATURE_HASH_ALGORITHMS {
                    if let Ok(algs) = decode_sig_hash_algs(&n.data) {
                        self.peer_sig_hash_algs = algs;
                    }
                }
            }
        }
    }

    /// The signature hash to use for our method-14 signature
    /// (RFC 7427 §4): our most-preferred hash (SHA-256 first,
    /// then SHA-384, SHA-512, SHA-1) that the peer advertised.
    /// `None` when the peer sent no notify or nothing overlaps —
    /// method 14 MUST NOT be used then (RFC 7427 §3).
    fn negotiated_sig_hash(&self) -> Option<u16> {
        [HASH_SHA256, HASH_SHA384, HASH_SHA512, HASH_SHA1]
            .iter()
            .copied()
            .find(|pref| {
                self.config.sig_hash_algs.contains(pref)
                    && self.peer_sig_hash_algs.contains(pref)
            })
    }

    // ------------------------------------------------------------------
    // NAT detection (RFC 7296 §2.23)
    // ------------------------------------------------------------------

    /// Build the two NAT detection notifies for an SA_INIT message
    /// (RFC 7296 §2.23): source hash over our own address/port,
    /// destination hash over the peer's address/port as we know it.
    /// NAT detection notifies for an SA_INIT message
    /// (RFC 7296 §2.23). `dst` is the peer address as observed or
    /// known BEFORE any NAT port switch: the initiator passes its
    /// configured peer, the responder passes the source the
    /// request arrived from. Hashing `self.peer` here would be
    /// wrong on the responder: `apply_nat` runs before the
    /// response is built and switches `self.peer` to port 4500,
    /// while the initiator expects the hash over port 500.
    fn nat_notifies(&self, dst: SocketAddr) -> Vec<Payload> {
        if !self.config.nat_detect {
            return Vec::new();
        }
        let src_hash = nat_detection_hash(
            &self.spi_i,
            &self.spi_r,
            &ip_bytes(&self.config.local_addr.ip()),
            self.config.local_addr.port(),
        );
        let dst_hash = nat_detection_hash(
            &self.spi_i,
            &self.spi_r,
            &ip_bytes(&dst.ip()),
            dst.port(),
        );
        vec![
            Payload::Notify(NotifyPayload {
                protocol_id: 0,
                spi: vec![],
                msg_type: NOTIFY_NAT_DETECTION_SOURCE_IP,
                data: src_hash.to_vec(),
            }),
            Payload::Notify(NotifyPayload {
                protocol_id: 0,
                spi: vec![],
                msg_type: NOTIFY_NAT_DETECTION_DESTINATION_IP,
                data: dst_hash.to_vec(),
            }),
        ]
    }

    /// Check a peer's NAT detection notifies against the addresses
    /// we observe (RFC 7296 §2.23). `src` is the address the
    /// datagram actually arrived from. Returns true when a NAT is
    /// detected in either direction.
    fn check_nat(&self, msg: &IkeMessage, src: SocketAddr) -> bool {
        if !self.config.nat_detect {
            return false;
        }
        let mut detected = false;
        for p in msg.find_all(PAYLOAD_NOTIFY) {
            if let Payload::Notify(n) = p {
                match n.msg_type {
                    NOTIFY_NAT_DETECTION_SOURCE_IP => {
                        // The peer's source hash must match the
                        // address/port we saw it come from. The hash
                        // uses the SPIs in the MESSAGE carrying the
                        // notify (§2.23): for a SA_INIT request SPIr
                        // is still zero — the responder has already
                        // assigned its own SPIr by check time, so
                        // using self.spi_r here fails every check.
                        let expect = nat_detection_hash(
                            &msg.header.spi_i,
                            &msg.header.spi_r,
                            &ip_bytes(&src.ip()),
                            src.port(),
                        );
                        if n.data.as_slice() != expect.as_slice() {
                            detected = true;
                        }
                    }
                    NOTIFY_NAT_DETECTION_DESTINATION_IP => {
                        // The peer's destination hash must match
                        // our own address/port (same message-SPIs
                        // rule as above).
                        let expect = nat_detection_hash(
                            &msg.header.spi_i,
                            &msg.header.spi_r,
                            &ip_bytes(&self.config.local_addr.ip()),
                            self.config.local_addr.port(),
                        );
                        if n.data.as_slice() != expect.as_slice() {
                            detected = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        detected
    }

    /// Apply NAT detection: switch the peer port to 4500 and mark
    /// the SA (RFC 7296 §2.23). Subsequent datagrams carry the
    /// non-ESP marker.
    fn apply_nat(&mut self) {
        if !self.nat_detected {
            self.nat_detected = true;
            self.peer.set_port(IKE_NAT_T_PORT);
        }
    }
}

/// Split an SK_e value into (key, salt) (RFC 5282 §2).
fn split_gcm_salt(encr: u16, sk_e: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    if encr_is_aead(encr) && sk_e.len() > 4 {
        (sk_e[4..].to_vec(), sk_e[..4].to_vec())
    } else {
        (sk_e, Vec::new())
    }
}

/// The first inner payload type of an SK payload is carried in
/// the SK payload's own generic header (RFC 7296 §3.14) and stored
/// on [`SkPayload::first_inner`] by the codec; there is no need to
/// derive it from the outer header here.
/// IP address bytes for NAT-D hashing (RFC 7296 §2.23).
fn ip_bytes(ip: &IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

impl IkeSa {
    // ------------------------------------------------------------------
    // Datagram plumbing
    // ------------------------------------------------------------------

    /// Wrap IKE message bytes into the datagram to send: prepend
    /// the 4-byte non-ESP marker when NAT-T is active (RFC 7296
    /// §2.23: all IKE messages on UDP 4500 start with four zero
    /// bytes so the receiver can tell them from ESP).
    fn wrap_datagram(&self, msg: &[u8]) -> Vec<u8> {
        if self.nat_detected {
            let mut out = Vec::with_capacity(4 + msg.len());
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.extend_from_slice(msg);
            out
        } else {
            msg.to_vec()
        }
    }

    /// Strip the non-ESP marker from an inbound datagram, if
    /// present (RFC 7296 §2.23). Returns the IKE message bytes.
    /// A datagram that starts with four zero bytes but is shorter
    /// than a header afterwards is rejected.
    fn unwrap_datagram(data: &[u8]) -> IkeSaResult<&[u8]> {
        if data.len() >= 4 && data[..4] == [0, 0, 0, 0] {
            if data.len() < 4 + IKE_HEADER_LEN {
                return Err("datagram: non-ESP marker but truncated IKE message");
            }
            Ok(&data[4..])
        } else {
            Ok(data)
        }
    }

    /// Send an unencrypted message (IKE_SA_INIT only — RFC 7383
    /// fragmentation applies to encrypted messages alone, so no
    /// fragmentation here). When `reliable` is true the message is
    /// registered for retransmission (§2.4).
    fn send_message(
        &mut self,
        msg: &IkeMessage,
        reliable: bool,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        let bytes = msg.encode()?;
        let datagram = self.wrap_datagram(&bytes);
        if reliable {
            self.arm_retransmit(msg.header.message_id, datagram.clone(), now);
        }
        Ok(vec![UdpOut {
            dst: self.peer,
            payload: datagram,
        }])
    }

    /// Send an encrypted (SK) message: inner payloads are
    /// encrypted, then the whole message is fragmented per
    /// RFC 7383 when needed. `reliable` registers the message
    /// for retransmission (§2.4). The message ID in `header`
    /// is the ID of the exchange this message belongs to.
    fn send_encrypted(
        &mut self,
        header: &IkeHeader,
        inner: &[Payload],
        reliable: bool,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        let sk = self.encrypt_sk(header, inner)?;
        let mut hdr = header.clone();
        hdr.next_payload = PAYLOAD_SK;
        let msg = IkeMessage {
            header: hdr,
            payloads: vec![sk],
        };
        let bytes = msg.encode()?;
        if self.peer_frag_supported
            && self.config.fragmentation
            && bytes.len() > self.config.max_frag_bytes
        {
            return self.fragment_encrypted(header, &bytes, reliable, now);
        }
        let datagram = self.wrap_datagram(&bytes);
        if reliable {
            self.arm_retransmit(header.message_id, datagram.clone(), now);
        }
        Ok(vec![UdpOut {
            dst: self.peer,
            payload: datagram,
        }])
    }

    /// Fragment an already-encrypted message per RFC 7383 §2.5:
    /// split the message bytes, wrap each slice in an SKF payload,
    /// encrypt each SKF payload as its own SK message (same
    /// message ID, same SPIs), and return the datagrams.
    fn fragment_encrypted(
        &mut self,
        header: &IkeHeader,
        bytes: &[u8],
        reliable: bool,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        let frags = fragment_message(bytes, self.config.max_frag_bytes);
        let mut out = Vec::with_capacity(frags.len());
        for frag in frags {
            let mut frag_hdr = header.clone();
            frag_hdr.next_payload = PAYLOAD_SK;
            let sk = self.encrypt_sk(&frag_hdr, &[Payload::Skf(frag)])?;
            let msg = IkeMessage {
                header: frag_hdr,
                payloads: vec![sk],
            };
            out.push(UdpOut {
                dst: self.peer,
                payload: self.wrap_datagram(&msg.encode()?),
            });
        }
        if reliable {
            // Retransmission covers the whole message, not the
            // fragments individually (RFC 7296 §2.4): the
            // unfragmented datagram is resent, and the peer
            // accepts it as a normal message.
            self.arm_retransmit(header.message_id, self.wrap_datagram(bytes), now);
        }
        Ok(out)
    }

    /// Register a sent request for retransmission (RFC 7296 §2.4).
    fn arm_retransmit(&mut self, msg_id: u32, datagram: Vec<u8>, now: Instant) {
        self.pending = Some(PendingRequest {
            msg_id,
            datagram,
            deadline: now + RETRANSMIT_INITIAL,
            interval: RETRANSMIT_INITIAL,
            attempts: 0,
        });
    }

    /// Clear the retransmission state (a response arrived).
    fn disarm_retransmit(&mut self, msg_id: u32) {
        if let Some(p) = &self.pending {
            if p.msg_id == msg_id {
                self.pending = None;
            }
        }
    }

    /// Check a response's message ID against the outstanding
    /// request (RFC 7296 §2.2: responses carry the request's
    /// message ID). Errors when no request with that ID is
    /// outstanding.
    fn check_response_id(&self, msg_id: u32) -> IkeSaResult<()> {
        match &self.pending {
            Some(p) if p.msg_id == msg_id => Ok(()),
            _ => Err("response: unexpected message ID (no matching request)"),
        }
    }

    /// When the next retransmission is due, if any (§2.4).
    pub fn next_retransmit(&self) -> Option<Instant> {
        self.pending.as_ref().map(|p| p.deadline)
    }

    /// Retransmission timer fired (RFC 7296 §2.4): resend the
    /// outstanding request with exponential back-off (2s, 4s, 8s,
    /// 16s, 30s). After [`RETRANSMIT_MAX_ATTEMPTS`] attempts the SA
    /// is abandoned (state Deleted) and no datagram is returned.
    pub fn on_timeout(&mut self, now: Instant) -> Vec<UdpOut> {
        let Some(p) = self.pending.clone() else {
            return Vec::new();
        };
        if now < p.deadline {
            return Vec::new();
        }
        if p.attempts >= RETRANSMIT_MAX_ATTEMPTS {
            self.pending = None;
            self.state = IkeSaState::Deleted;
            return Vec::new();
        }
        let next_interval = (p.interval * 2).min(RETRANSMIT_MAX);
        self.pending = Some(PendingRequest {
            msg_id: p.msg_id,
            datagram: p.datagram.clone(),
            deadline: now + next_interval,
            interval: next_interval,
            attempts: p.attempts + 1,
        });
        vec![UdpOut {
            dst: self.peer,
            payload: p.datagram,
        }]
    }

    /// Build the common IKE header for a message we send.
    fn header(&self, exchange: u8, flags: u8, message_id: u32) -> IkeHeader {
        IkeHeader {
            spi_i: self.spi_i,
            spi_r: self.spi_r,
            next_payload: PAYLOAD_NONE,
            version: IKE_VERSION,
            exchange,
            flags,
            message_id,
            length: 0,
        }
    }

    /// Flags for a request we send (Initiator bit if we initiated).
    fn request_flags(&self) -> u8 {
        if self.config.is_initiator {
            FLAG_INITIATOR
        } else {
            0
        }
    }

    /// Flags for a response we send (Response bit + Initiator bit
    /// of the original requester, RFC 7296 §3.1).
    fn response_flags(&self, request: &IkeHeader) -> u8 {
        let mut flags = FLAG_RESPONSE;
        if request.is_initiator() {
            flags |= FLAG_INITIATOR;
        }
        flags
    }
}

impl IkeSa {
    // ------------------------------------------------------------------
    // IKE_SA_INIT (RFC 7296 §2.1, §2.2)
    // ------------------------------------------------------------------

    /// Start the IKE SA as initiator: send the IKE_SA_INIT request
    /// (message ID 0) with SA, KE, Ni, NAT-D notifies and, when
    /// configured, the fragmentation-supported notify
    /// (RFC 7296 §2.1, §2.23; RFC 7383 §2.5.2). Returns the
    /// datagram(s) to transmit.
    pub fn initiate(&mut self, now: Instant) -> IkeSaResult<Vec<UdpOut>> {
        if !self.config.is_initiator {
            return Err("initiate: this SA is the responder side");
        }
        if self.state != IkeSaState::Init {
            return Err("initiate: SA already started");
        }
        if !ke_group_supported(self.config.dh_group) {
            return Err("initiate: DH group not supported (only MODP 14/15/16 and ECP 19/20)");
        }
        self.dh_private = ke_generate(self.config.dh_group)?;
        let ke_data = ke_public(&self.dh_private)?;
        let mut nonce = vec![0u8; NONCE_LEN];
        rng_bytes(&mut nonce);
        self.my_nonce = nonce.clone();
        let mut payloads = vec![
            Payload::Sa(SaPayload {
                proposals: self.config.ike_proposals.clone(),
            }),
            Payload::Ke(KePayload {
                group: self.config.dh_group,
                data: ke_data,
            }),
            Payload::Nonce(NoncePayload { data: nonce }),
        ];
        payloads.extend(self.nat_notifies(self.peer));
        if self.config.fragmentation {
            payloads.push(Payload::Notify(NotifyPayload {
                protocol_id: 0,
                spi: vec![],
                msg_type: NOTIFY_IKEV2_FRAGMENTATION_SUPPORTED,
                data: vec![],
            }));
        }
        // RFC 7427 §4: advertise our signature hash algorithms
        // when certificate auth is configured.
        if let Some(n) = self.sig_hash_notify() {
            payloads.push(n);
        }
        let msg = IkeMessage {
            header: self.header(EXCHANGE_IKE_SA_INIT, self.request_flags(), 0),
            payloads,
        };
        self.sent_init_request = msg.encode()?;
        self.next_msg_id_out = 1;
        self.state = IkeSaState::SaInitSent;
        self.send_message(&msg, true, now)
    }

    /// Handle an inbound datagram from `src` (the address the
    /// datagram actually arrived from — used for NAT detection,
    /// RFC 7296 §2.23). Dispatches on exchange type and state,
    /// verifies message IDs (§2.2), reassembles RFC 7383
    /// fragments, and returns the datagram(s) to transmit in
    /// reply (empty when the datagram needs no reply).
    pub fn handle(&mut self, data: &[u8], src: SocketAddr, now: Instant) -> IkeSaResult<Vec<UdpOut>> {
        let data = Self::unwrap_datagram(data)?;
        let msg = IkeMessage::decode(data)?;
        self.peer = src;
        match msg.header.exchange {
            EXCHANGE_IKE_SA_INIT => self.handle_sa_init(msg, src, now),
            EXCHANGE_IKE_AUTH => self.handle_auth(msg, src, now),
            EXCHANGE_CREATE_CHILD_SA => self.handle_create_child_sa(msg, src, now),
            EXCHANGE_INFORMATIONAL => self.handle_informational(msg, src, now),
            _ => Err("handle: unsupported exchange type"),
        }
    }

    /// Responder-side entry point: process one inbound datagram
    /// and return the reply datagram(s). Identical to [`handle`];
    /// kept as the name the brief asks for.
    pub fn respond_to(
        &mut self,
        data: &[u8],
        src: SocketAddr,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        self.handle(data, src, now)
    }

    /// Handle an IKE_SA_INIT message (RFC 7296 §2.1, §2.2).
    /// Initiator: process the response, derive keys, and send the
    /// IKE_AUTH request. Responder: process the request and send
    /// the response.
    fn handle_sa_init(
        &mut self,
        msg: IkeMessage,
        src: SocketAddr,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        if msg.header.is_response() {
            self.handle_sa_init_response(msg, src, now)
        } else {
            self.handle_sa_init_request(msg, src, now)
        }
    }

    /// Responder: process an IKE_SA_INIT request (RFC 7296 §2.1).
    /// Picks the first acceptable proposal, generates our KE and
    /// nonce, derives the IKE keys, runs NAT detection, and sends
    /// the response.
    fn handle_sa_init_request(
        &mut self,
        msg: IkeMessage,
        src: SocketAddr,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        if self.config.is_initiator {
            return Err("SA_INIT request received on the initiator side");
        }
        if self.state != IkeSaState::Init {
            // Duplicate of the first request: replay the cached
            // response (RFC 7296 §2.2).
            if let Some((id, datagrams)) = &self.last_response {
                if *id == msg.header.message_id {
                    // Retransmit the WHOLE response: a fragmented
                    // response is several datagrams (RFC 7296 §2.1).
                    return Ok(datagrams
                        .iter()
                        .map(|d| UdpOut {
                            dst: self.peer,
                            payload: d.clone(),
                        })
                        .collect());
                }
            }
            return Err("SA_INIT request received in the wrong state");
        }
        if msg.header.message_id != 0 {
            return Err("SA_INIT request: message ID must be 0");
        }
        if msg.header.spi_r != [0u8; 8] {
            return Err("SA_INIT request: responder SPI must be zero");
        }
        self.spi_i = msg.header.spi_i;
        self.spi_r = random_spi();
        self.parse_peer_sig_hash_algs(&msg);
        let sa = match msg.find(PAYLOAD_SA) {
            Some(Payload::Sa(s)) => s.clone(),
            _ => return Err("SA_INIT request: no SA payload"),
        };
        let chosen = match select_proposal(&sa.proposals, &self.config.ike_proposals) {
            Some(c) => c,
            None => {
                // No full match: if the ONLY mismatch is the DH
                // group, answer INVALID_KE_PAYLOAD with our
                // preferred group so the initiator can retry
                // (RFC 7296 §3.4, §3.3.6). Otherwise there is no
                // proposal to choose (a NO_PROPOSAL_CHOSEN notify
                // is not sent — see the module docs' honest limits).
                if let Some(group) = dh_only_mismatch(&sa.proposals, &self.config.ike_proposals)
                {
                    let resp = IkeMessage {
                        header: self.header(
                            EXCHANGE_IKE_SA_INIT,
                            self.response_flags(&msg.header),
                            msg.header.message_id,
                        ),
                        payloads: vec![Payload::Notify(NotifyPayload {
                            protocol_id: 0,
                            spi: vec![],
                            msg_type: NOTIFY_INVALID_KE_PAYLOAD,
                            data: group.to_be_bytes().to_vec(),
                        })],
                    };
                    let out = self.send_message(&resp, false, now)?;
                    self.last_response =
                        Some((msg.header.message_id, out.iter().map(|d| d.payload.clone()).collect()));
                    return Ok(out);
                }
                return Err("SA_INIT request: no proposal chosen");
            }
        };
        let negotiated = negotiated_from_proposal(&chosen)?;
        if !ke_group_supported(negotiated.dh_group) {
            return Err("SA_INIT request: DH group not supported (only MODP 14/15/16 and ECP 19/20)");
        }
        let ke = match msg.find(PAYLOAD_KE) {
            Some(Payload::Ke(k)) => k.clone(),
            _ => return Err("SA_INIT request: no KE payload"),
        };
        if ke.group != negotiated.dh_group {
            return Err("SA_INIT request: KE group does not match the chosen proposal");
        }
        let nonce = match msg.find(PAYLOAD_NONCE) {
            Some(Payload::Nonce(n)) => n.data.clone(),
            _ => return Err("SA_INIT request: no Ni payload"),
        };
        self.peer_nonce = nonce;
        self.peer_ke = ke.data.clone();
        self.dh_private = ke_generate(negotiated.dh_group)?;
        let ke_data = ke_public(&self.dh_private)?;
        let shared = ke_shared(&self.dh_private, &self.peer_ke)
            .map_err(|_| "SA_INIT request: DH shared secret failed")?;
        let mut my_nonce = vec![0u8; NONCE_LEN];
        rng_bytes(&mut my_nonce);
        self.my_nonce = my_nonce.clone();
        let keys = Self::derive_ike_keys(
            &negotiated,
            &self.peer_nonce,
            &self.my_nonce,
            &self.spi_i,
            &self.spi_r,
            &shared,
        )?;
        self.negotiated = Some(negotiated.clone());
        self.keys = Some(keys);
        // NAT detection (§2.23): the peer's hashes are checked
        // against the addresses we observe.
        if self.check_nat(&msg, src) {
            self.apply_nat();
        }
        self.peer_frag_supported = msg
            .find_all(PAYLOAD_NOTIFY)
            .iter()
            .any(|p| matches!(p, Payload::Notify(n) if n.msg_type == NOTIFY_IKEV2_FRAGMENTATION_SUPPORTED));
        let mut payloads = vec![
            Payload::Sa(SaPayload {
                proposals: vec![chosen],
            }),
            Payload::Ke(KePayload {
                group: negotiated.dh_group,
                data: ke_data,
            }),
            Payload::Nonce(NoncePayload {
                data: self.my_nonce.clone(),
            }),
        ];
        payloads.extend(self.nat_notifies(src));
        if self.config.fragmentation {
            payloads.push(Payload::Notify(NotifyPayload {
                protocol_id: 0,
                spi: vec![],
                msg_type: NOTIFY_IKEV2_FRAGMENTATION_SUPPORTED,
                data: vec![],
            }));
        }
        // RFC 7427 §4: advertise our signature hash algorithms
        // when certificate auth is configured.
        if let Some(n) = self.sig_hash_notify() {
            payloads.push(n);
        }
        let resp = IkeMessage {
            header: self.header(
                EXCHANGE_IKE_SA_INIT,
                self.response_flags(&msg.header),
                msg.header.message_id,
            ),
            payloads,
        };
        self.first_init_request = msg.encode()?;
        self.first_init_response = resp.encode()?;
        // The responder's OWN request counter stays at 0: per
        // RFC 7296 §2.2 each side's request counter counts only
        // the requests IT initiates (the responder has initiated
        // none yet). next_msg_id_in advances to 1: the initiator's
        // next request (IKE_AUTH) will be message ID 1.
        self.next_msg_id_in = 1;
        self.state = IkeSaState::SaInitDone;
        let out = self.send_message(&resp, false, now)?;
        self.last_response = Some((msg.header.message_id, out.iter().map(|d| d.payload.clone()).collect()));
        Ok(out)
    }

    /// Initiator: process an IKE_SA_INIT response (RFC 7296 §2.1).
    /// Derives the IKE keys, runs NAT detection, and sends the
    /// IKE_AUTH request (with the initial CHILD SA).
    fn handle_sa_init_response(
        &mut self,
        msg: IkeMessage,
        src: SocketAddr,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        if !self.config.is_initiator {
            return Err("SA_INIT response received on the responder side");
        }
        if self.state != IkeSaState::SaInitSent {
            return Err("SA_INIT response received in the wrong state");
        }
        if msg.header.message_id != 0 {
            return Err("SA_INIT response: wrong message ID");
        }
        if msg.header.spi_i != self.spi_i || msg.header.spi_r == [0u8; 8] {
            return Err("SA_INIT response: SPI mismatch");
        }
        self.spi_r = msg.header.spi_r;
        self.disarm_retransmit(0);
        // INVALID_KE_PAYLOAD (RFC 7296 §3.4): the responder could
        // not accept our KE group and tells us its preferred one.
        // Retry once with that group (same SPIi, fresh KE/nonce).
        if let Some(Payload::Notify(n)) = msg.find(PAYLOAD_NOTIFY) {
            if n.msg_type == NOTIFY_INVALID_KE_PAYLOAD && n.data.len() == 2 {
                let group = u16::from_be_bytes([n.data[0], n.data[1]]);
                if !self.ke_retry_done && ke_group_supported(group) && group != self.config.dh_group
                {
                    self.ke_retry_done = true;
                    self.config.dh_group = group;
                    // The retry must re-offer the suggested group
                    // in the SA payload too, not just in the KE
                    // payload: otherwise the responder sees DH 14
                    // in the SA again and answers INVALID_KE_PAYLOAD
                    // a second time (and the retry is spent).
                    for proposal in self.config.ike_proposals.iter_mut() {
                        for t in proposal.transforms.iter_mut() {
                            if t.ty == TRANSFORM_DH {
                                t.id = group;
                            }
                        }
                    }
                    self.state = IkeSaState::Init;
                    // The retry is a fresh SA_INIT: the responder
                    // SPI is unknown again. (spi_r was just adopted
                    // from the error response above; leaving it set
                    // makes the retry carry a nonzero SPIr, which
                    // the responder rejects.)
                    self.spi_r = [0u8; 8];
                    return self.initiate(now);
                }
                return Err("SA_INIT response: INVALID_KE_PAYLOAD (group not supported)");
            }
        }
        self.parse_peer_sig_hash_algs(&msg);
        let sa = match msg.find(PAYLOAD_SA) {
            Some(Payload::Sa(s)) => s.clone(),
            _ => return Err("SA_INIT response: no SA payload"),
        };
        if sa.proposals.len() != 1 {
            return Err("SA_INIT response: expected exactly one chosen proposal");
        }
        let negotiated = negotiated_from_proposal(&sa.proposals[0])?;
        if !ke_group_supported(negotiated.dh_group) {
            return Err("SA_INIT response: DH group not supported (only MODP 14/15/16 and ECP 19/20)");
        }
        let ke = match msg.find(PAYLOAD_KE) {
            Some(Payload::Ke(k)) => k.clone(),
            _ => return Err("SA_INIT response: no KE payload"),
        };
        if ke.group != negotiated.dh_group {
            return Err("SA_INIT response: KE group does not match the chosen proposal");
        }
        let nonce = match msg.find(PAYLOAD_NONCE) {
            Some(Payload::Nonce(n)) => n.data.clone(),
            _ => return Err("SA_INIT response: no Nr payload"),
        };
        self.peer_nonce = nonce;
        self.peer_ke = ke.data.clone();
        let shared = ke_shared(&self.dh_private, &self.peer_ke)
            .map_err(|_| "SA_INIT response: DH shared secret failed")?;
        let keys = Self::derive_ike_keys(
            &negotiated,
            &self.my_nonce,
            &self.peer_nonce,
            &self.spi_i,
            &self.spi_r,
            &shared,
        )?;
        self.negotiated = Some(negotiated);
        self.keys = Some(keys);
        if self.check_nat(&msg, src) {
            self.apply_nat();
        }
        self.peer_frag_supported = msg
            .find_all(PAYLOAD_NOTIFY)
            .iter()
            .any(|p| matches!(p, Payload::Notify(n) if n.msg_type == NOTIFY_IKEV2_FRAGMENTATION_SUPPORTED));
        // The first request bytes are needed for AUTH (§2.15):
        // they are the request we sent, stored by `initiate`.
        // next_msg_id_in stays 0: per RFC 7296 §2.2 the responder's
        // own request counter counts only requests IT initiates,
        // so its first request (e.g. a DPD) will be message ID 0.
        self.first_init_request = self.sent_init_request.clone();
        self.first_init_response = msg.encode()?;
        self.state = IkeSaState::SaInitDone;
        self.send_auth_request(now)
    }

    // ------------------------------------------------------------------
    // IKE_AUTH (RFC 7296 §2.2, §2.15, §2.17)
    // ------------------------------------------------------------------

    /// Initiator: build and send the IKE_AUTH request (message ID
    /// 1): IDi, [CERT, CERTREQ,] AUTH, SA + TSi + TSr for the
    /// initial CHILD SA. All inside one SK payload (RFC 7296
    /// §2.2, §2.15, §2.17; RFC 7427 §3 for method 14). The
    /// CERTREQ asks the responder for its certificate (without
    /// it, a peer with `send_cert = ifasked` — strongSwan's
    /// default — never sends its CERT).
    fn send_auth_request(&mut self, now: Instant) -> IkeSaResult<Vec<UdpOut>> {
        let local_id = self.config.local_id.clone();
        let auth = self.compute_auth(&local_id)?;
        let my_spi = random_spi32();
        let mut inner = vec![Payload::Idi(local_id)];
        if self.cert_auth_configured() {
            inner.push(Payload::Cert(CertPayload {
                encoding: CERT_X509_SIG,
                data: self.config.local_cert.clone().unwrap_or_default(),
            }));
            inner.push(Payload::CertReq(CertReqPayload {
                encoding: CERT_X509_SIG,
                data: vec![],
            }));
        }
        inner.push(Payload::Auth(auth));
        inner.push(Payload::Sa(SaPayload {
            proposals: vec![proposal_with_spi(
                &self.config.child_proposals[0],
                my_spi.to_vec(),
            )?],
        }));
        inner.push(Payload::Tsi(TsPayload {
            selectors: self.config.local_ts.clone(),
        }));
        inner.push(Payload::Tsr(TsPayload {
            selectors: self.config.peer_ts.clone(),
        }));
        let msg_id = self.next_msg_id_out;
        self.next_msg_id_out += 1;
        let header = self.header(EXCHANGE_IKE_AUTH, self.request_flags(), msg_id);
        self.pending_child_spi = Some(my_spi);
        self.state = IkeSaState::AuthSent;
        self.send_encrypted(&header, &inner, true, now)
    }

    /// Handle an IKE_AUTH message (RFC 7296 §2.2, §2.15).
    fn handle_auth(
        &mut self,
        msg: IkeMessage,
        _src: SocketAddr,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        if msg.header.is_response() {
            self.handle_auth_response(msg, now)
        } else {
            self.handle_auth_request(msg, now)
        }
    }

    /// Responder: process an IKE_AUTH request (RFC 7296 §2.15).
    /// Decrypts the SK payload, verifies AUTH, creates the initial
    /// CHILD SA, and sends the encrypted response (IDr, AUTH, SA,
    /// TSi, TSr).
    fn handle_auth_request(
        &mut self,
        msg: IkeMessage,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        if self.config.is_initiator {
            return Err("IKE_AUTH request received on the initiator side");
        }
        if self.state != IkeSaState::SaInitDone {
            if let Some((id, datagrams)) = &self.last_response {
                if *id == msg.header.message_id {
                    // Retransmit the WHOLE response: a fragmented
                    // response is several datagrams (RFC 7296 §2.1).
                    return Ok(datagrams
                        .iter()
                        .map(|d| UdpOut {
                            dst: self.peer,
                            payload: d.clone(),
                        })
                        .collect());
                }
            }
            return Err("IKE_AUTH request received in the wrong state");
        }
        if msg.header.message_id != self.next_msg_id_in {
            return Err("IKE_AUTH request: wrong message ID");
        }
        let sk = match msg.find(PAYLOAD_SK) {
            Some(Payload::Sk(s)) => s.clone(),
            _ => return Err("IKE_AUTH request: no SK payload"),
        };
        let inner = self.decrypt_sk(&msg.header, &sk)?;
        if let Some(out) = self.maybe_reassemble(&inner, msg.header.message_id, self.peer, now)? {
            return Ok(out);
        }
        let id = match inner.iter().find(|p| matches!(p, Payload::Idi(_))) {
            Some(Payload::Idi(i)) => i.clone(),
            _ => return Err("IKE_AUTH request: no IDi payload"),
        };
        if let Some(expected) = &self.config.peer_id {
            if expected.id_type != id.id_type || expected.data != id.data {
                return Err("IKE_AUTH request: peer identity mismatch");
            }
        }
        if let Some(Payload::Cert(c)) = inner.iter().find(|p| matches!(p, Payload::Cert(_))) {
            self.peer_cert = Some(c.data.clone());
        }
        let auth = match inner.iter().find(|p| matches!(p, Payload::Auth(_))) {
            Some(Payload::Auth(a)) => a.clone(),
            _ => return Err("IKE_AUTH request: no AUTH payload"),
        };
        if !self.verify_auth(&id, &auth)? {
            return Err("IKE_AUTH request: AUTH verification failed");
        }
        let sa = match inner.iter().find(|p| matches!(p, Payload::Sa(_))) {
            Some(Payload::Sa(s)) => s.clone(),
            _ => return Err("IKE_AUTH request: no SA payload for the CHILD SA"),
        };
        let chosen = select_proposal(&sa.proposals, &self.config.child_proposals)
            .ok_or("IKE_AUTH request: no CHILD SA proposal chosen")?;
        let tsi = match inner.iter().find(|p| matches!(p, Payload::Tsi(_))) {
            Some(Payload::Tsi(t)) => t.selectors.clone(),
            _ => return Err("IKE_AUTH request: no TSi payload"),
        };
        let tsr = match inner.iter().find(|p| matches!(p, Payload::Tsr(_))) {
            Some(Payload::Tsr(t)) => t.selectors.clone(),
            _ => return Err("IKE_AUTH request: no TSr payload"),
        };
        // The initiator's proposal SPI is its outbound SPI.
        let peer_spi = chosen.spi.clone();
        if peer_spi.len() != 4 {
            return Err("IKE_AUTH request: CHILD SA SPI must be 4 bytes");
        }
        let my_spi = random_spi32();
        let child = self.build_child_sa(
            &chosen,
            u32::from_be_bytes(peer_spi.try_into().unwrap()),
            u32::from_be_bytes(my_spi),
            &tsi,
            &tsr,
            &self.peer_nonce,
            &self.my_nonce,
            None,
            false,
        )?;
        self.child_sas.push(child);
        let local_id = self.config.local_id.clone();
        let resp_auth = self.compute_auth(&local_id)?;
        let mut resp_inner = vec![Payload::Idr(local_id)];
        if self.cert_auth_configured() {
            resp_inner.push(Payload::Cert(CertPayload {
                encoding: CERT_X509_SIG,
                data: self.config.local_cert.clone().unwrap_or_default(),
            }));
            resp_inner.push(Payload::CertReq(CertReqPayload {
                encoding: CERT_X509_SIG,
                data: vec![],
            }));
        }
        resp_inner.push(Payload::Auth(resp_auth));
        resp_inner.push(Payload::Sa(SaPayload {
            proposals: vec![proposal_with_spi(&chosen, my_spi.to_vec())?],
        }));
        resp_inner.push(Payload::Tsi(TsPayload {
            selectors: tsi,
        }));
        resp_inner.push(Payload::Tsr(TsPayload {
            selectors: tsr,
        }));
        self.next_msg_id_in += 1;
        let header = self.header(
            EXCHANGE_IKE_AUTH,
            self.response_flags(&msg.header),
            msg.header.message_id,
        );
        self.state = IkeSaState::Established;
        let out = self.send_encrypted(&header, &resp_inner, false, now)?;
        self.last_response = Some((msg.header.message_id, out.iter().map(|d| d.payload.clone()).collect()));
        // Any CHILD SA DELETE owed from a rekey rides along next.
        Ok(out)
    }

    /// Initiator: process an IKE_AUTH response (RFC 7296 §2.15).
    /// Verifies the responder's AUTH and creates the initial
    /// CHILD SA.
    fn handle_auth_response(&mut self, msg: IkeMessage, now: Instant) -> IkeSaResult<Vec<UdpOut>> {
        if !self.config.is_initiator {
            return Err("IKE_AUTH response received on the responder side");
        }
        // A response that matches no outstanding request is a late
        // duplicate of an already-answered exchange (e.g. a
        // retransmitted response fragment after reassembly
        // completed): ignore it, don't error. Checked BEFORE the
        // state check, because a late duplicate arrives when the
        // state has already moved on (RFC 7296 §2.1 — the
        // responder retransmits only on a retransmitted request,
        // and the initiator drops responses it no longer waits
        // for). Responses carry the request's message ID (§2.2):
        // it is matched against the outstanding request, NOT
        // against next_msg_id_in (that counter is for requests
        // the peer initiates).
        if self.check_response_id(msg.header.message_id).is_err() {
            return Ok(Vec::new());
        }
        if self.state != IkeSaState::AuthSent {
            return Err("IKE_AUTH response received in the wrong state");
        }
        let sk = match msg.find(PAYLOAD_SK) {
            Some(Payload::Sk(s)) => s.clone(),
            _ => return Err("IKE_AUTH response: no SK payload"),
        };
        let inner = self.decrypt_sk(&msg.header, &sk)?;
        if let Some(out) = self.maybe_reassemble(&inner, msg.header.message_id, self.peer, now)? {
            return Ok(out);
        }
        // Disarm only once the (possibly reassembled) response is
        // complete: disarming on the first fragment clears the
        // pending request, and the next fragment then fails
        // check_response_id (RFC 7383 §2.5.3).
        self.disarm_retransmit(msg.header.message_id);
        let id = match inner.iter().find(|p| matches!(p, Payload::Idr(_))) {
            Some(Payload::Idr(i)) => i.clone(),
            _ => return Err("IKE_AUTH response: no IDr payload"),
        };
        if let Some(expected) = &self.config.peer_id {
            if expected.id_type != id.id_type || expected.data != id.data {
                return Err("IKE_AUTH response: peer identity mismatch");
            }
        }
        if let Some(Payload::Cert(c)) = inner.iter().find(|p| matches!(p, Payload::Cert(_))) {
            self.peer_cert = Some(c.data.clone());
        }
        let auth = match inner.iter().find(|p| matches!(p, Payload::Auth(_))) {
            Some(Payload::Auth(a)) => a.clone(),
            _ => return Err("IKE_AUTH response: no AUTH payload"),
        };
        if !self.verify_auth(&id, &auth)? {
            return Err("IKE_AUTH response: AUTH verification failed");
        }
        let sa = match inner.iter().find(|p| matches!(p, Payload::Sa(_))) {
            Some(Payload::Sa(s)) => s.clone(),
            _ => return Err("IKE_AUTH response: no SA payload for the CHILD SA"),
        };
        if sa.proposals.len() != 1 {
            return Err("IKE_AUTH response: expected one chosen CHILD SA proposal");
        }
        let chosen = sa.proposals[0].clone();
        let tsi = match inner.iter().find(|p| matches!(p, Payload::Tsi(_))) {
            Some(Payload::Tsi(t)) => t.selectors.clone(),
            _ => return Err("IKE_AUTH response: no TSi payload"),
        };
        let tsr = match inner.iter().find(|p| matches!(p, Payload::Tsr(_))) {
            Some(Payload::Tsr(t)) => t.selectors.clone(),
            _ => return Err("IKE_AUTH response: no TSr payload"),
        };
        let peer_spi = chosen.spi.clone();
        if peer_spi.len() != 4 {
            return Err("IKE_AUTH response: CHILD SA SPI must be 4 bytes");
        }
        let my_spi = self
            .pending_child_spi
            .take()
            .ok_or("IKE_AUTH response: no pending CHILD SA SPI")?;
        let child = self.build_child_sa(
            &chosen,
            u32::from_be_bytes(peer_spi.try_into().unwrap()),
            u32::from_be_bytes(my_spi),
            &tsi,
            &tsr,
            &self.my_nonce,
            &self.peer_nonce,
            None,
            false,
        )?;
        self.child_sas.push(child);
        self.state = IkeSaState::Established;
        Ok(Vec::new())
    }
}

/// Our key-exchange private value: MODP (a `BigUint`, groups
/// 14/15/16) or ECP (a fixed-width scalar, groups 19/20 — P-256 /
/// P-384, RFC 5114). The group number rides along so the public
/// value and the shared secret can always be recomputed for the
/// right group; a private value is never used with another group.
#[derive(Clone, Debug)]
enum KePrivate {
    Modp { group: u16, value: BigUint },
    Ecp { group: u16, scalar: Vec<u8> },
}

impl Default for KePrivate {
    fn default() -> Self {
        KePrivate::Modp {
            group: DH_GROUP_14,
            value: BigUint::zero(),
        }
    }
}

/// True when the DH/ECP group is one the state machine can
/// actually run (MODP 14/15/16 or ECP 19/20).
fn ke_group_supported(group: u16) -> bool {
    dh_group_is_modp(group) || matches!(group, DH_GROUP_19 | DH_GROUP_20)
}

/// Generate a KE private value for `group` (MODP 14/15/16 or
/// ECP 19/20). Anything else is an error, never a fallback to
/// another group.
fn ke_generate(group: u16) -> IkeSaResult<KePrivate> {
    match group {
        DH_GROUP_14 | DH_GROUP_15 | DH_GROUP_16 => Ok(KePrivate::Modp {
            group,
            value: dh_group(group)?.generate_private()?,
        }),
        DH_GROUP_19 | DH_GROUP_20 => {
            let ec = EcGroup::by_id(group).ok_or("KE: unknown ECP group")?;
            Ok(KePrivate::Ecp {
                group,
                scalar: ec.generate_private()?,
            })
        }
        _ => Err("KE: DH group not supported (only MODP 14/15/16 and ECP 19/20)"),
    }
}

/// Our public KE bytes for a private value. MODP: `g^x`
/// (fixed-width, RFC 7296 §3.4). ECP: `x || y`, fixed-width,
/// no 0x04 prefix (RFC 4753 §3).
fn ke_public(priv_key: &KePrivate) -> IkeSaResult<Vec<u8>> {
    match priv_key {
        KePrivate::Modp { group, value } => {
            dh_group(*group)?.public_key_bytes(value)
        }
        KePrivate::Ecp { group, scalar } => {
            let ec = EcGroup::by_id(*group).ok_or("KE: unknown ECP group")?;
            let (x, y) = ec.public_key(scalar)?;
            let mut out = x;
            out.extend_from_slice(&y);
            Ok(out)
        }
    }
}

/// Shared secret from our private value and the peer's KE bytes.
/// MODP: `y^x mod p` (validates 1 < y < p-1). ECP: the
/// x-coordinate of `d * Q_peer`, fixed-width (RFC 4753 §3.2);
/// the peer point is validated on-curve first, and a
/// wrong-length KE payload is an error, never a truncation.
fn ke_shared(priv_key: &KePrivate, peer_ke: &[u8]) -> IkeSaResult<Vec<u8>> {
    match priv_key {
        KePrivate::Modp { group, value } => {
            dh_group(*group)?.shared_secret(value, peer_ke)
        }
        KePrivate::Ecp { group, scalar } => {
            let ec = EcGroup::by_id(*group).ok_or("KE: unknown ECP group")?;
            let n = ec.field_bytes();
            if peer_ke.len() != 2 * n {
                return Err("KE: ECP peer public value has the wrong length");
            }
            ec.shared_secret(scalar, &peer_ke[..n], &peer_ke[n..])
        }
    }
}

/// Return the W1 [`DhGroup`] for a MODP group number (14/15/16).
/// ECP groups are handled by [`ke_generate`]/[`ke_shared`]
/// instead — this stays MODP-only on purpose.
fn dh_group(id: u16) -> IkeSaResult<DhGroup> {
    match id {
        DH_GROUP_14 => Ok(DhGroup::group14()),
        DH_GROUP_15 => Ok(DhGroup::group15()),
        DH_GROUP_16 => Ok(DhGroup::group16()),
        _ => Err("DH group not supported (only MODP 14/15/16)"),
    }
}

/// Turn a chosen IKE proposal into [`NegotiatedTransforms`]
/// (RFC 7296 §2.7). Rejects unsupported PRF/INTEG, unsupported DH
/// groups, AES-GCM-8/12 (only GCM-16 is supported: the GCM tag path
/// verifies a full 16-byte tag), and missing transforms.
fn negotiated_from_proposal(p: &Proposal) -> IkeSaResult<NegotiatedTransforms> {
    let encr = p
        .transform(TRANSFORM_ENCR)
        .ok_or("proposal: no ENCR transform")?;
    let prf_t = p
        .transform(TRANSFORM_PRF)
        .ok_or("proposal: no PRF transform")?;
    // RFC 7296 §3.3.2: AEAD ciphers (AES-GCM) carry NO integrity
    // transform, so the INTEG transform is optional here; its
    // absence means INTEG_NONE. A non-AEAD cipher without an
    // INTEG transform is still rejected below.
    let integ_id = p
        .transform(TRANSFORM_INTEG)
        .map(|t| t.id)
        .unwrap_or(INTEG_NONE);
    let dh = p
        .transform(TRANSFORM_DH)
        .ok_or("proposal: no DH transform")?;
    if prf_t.id != PRF_HMAC_SHA256 {
        return Err("proposal: unsupported PRF (only HMAC-SHA-256)");
    }
    if !matches!(integ_id, INTEG_NONE | INTEG_HMAC_SHA256_128) {
        return Err("proposal: unsupported INTEG (only HMAC-SHA-256-128 or none for AEAD)");
    }
    if encr_is_aead(encr.id) {
        if encr.id != ENCR_AES_GCM_16 {
            return Err("proposal: only AES-GCM-16 is supported (GCM-8/12 have truncated tags)");
        }
        if integ_id != INTEG_NONE {
            return Err("proposal: AEAD cipher must not negotiate an INTEG transform");
        }
    } else if integ_id == INTEG_NONE {
        return Err("proposal: non-AEAD cipher needs an INTEG transform");
    }
    // RFC 7296 §3.3.5: the Key Length attribute is MANDATORY for
    // ENCR_AES_CBC (and for AES-GCM). A proposal without it is
    // rejected, not defaulted.
    if encr.key_length_bits().is_none() {
        return Err("proposal: ENCR transform needs a Key Length attribute (RFC 7296 §3.3.5)");
    }
    if !ke_group_supported(dh.id) {
        return Err("proposal: DH group not supported (only MODP 14/15/16 and ECP 19/20)");
    }
    let encr_key_len = encr_key_len_bytes(encr.id, encr.key_length_bits())
        .ok_or("proposal: unsupported ENCR key length")?;
    Ok(NegotiatedTransforms {
        encr: encr.id,
        encr_key_len,
        prf: prf_t.id,
        integ: integ_id,
        dh_group: dh.id,
    })
}

/// Clone a proposal with a new SPI (RFC 7296 §3.3).
fn proposal_with_spi(p: &Proposal, spi: Vec<u8>) -> IkeSaResult<Proposal> {
    if spi.len() > u8::MAX as usize {
        return Err("proposal: SPI too long");
    }
    let mut out = p.clone();
    out.spi = spi;
    Ok(out)
}

/// When proposal selection fails, check whether the ONLY
/// mismatch is the DH group (RFC 7296 §3.4): some offered
/// proposal matches a local one on every non-DH transform.
/// Returns our preferred DH group for an INVALID_KE_PAYLOAD
/// reply, or `None` when the mismatch is wider than DH.
fn dh_only_mismatch(offered: &[Proposal], local: &[Proposal]) -> Option<u16> {
    for offer in offered {
        for cand in local {
            if offer.protocol_id != cand.protocol_id {
                continue;
            }
            let mut non_dh_ok = true;
            let mut dh_ok = false;
            for ot in &offer.transforms {
                if ot.ty == TRANSFORM_DH {
                    if cand
                        .transforms
                        .iter()
                        .any(|lt| lt.ty == TRANSFORM_DH && lt.id == ot.id)
                    {
                        dh_ok = true;
                    }
                    continue;
                }
                let found = cand.transforms.iter().any(|lt| {
                    lt.ty == ot.ty
                        && lt.id == ot.id
                        && (ot.ty != TRANSFORM_ENCR
                            || (ot.key_length_bits().is_some()
                                && lt.key_length_bits() == ot.key_length_bits()))
                });
                if !found {
                    non_dh_ok = false;
                    break;
                }
            }
            if non_dh_ok && !dh_ok {
                if let Some(dh) = cand.transform(TRANSFORM_DH) {
                    return Some(dh.id);
                }
            }
        }
    }
    None
}

impl IkeSa {
    // ------------------------------------------------------------------
    // CHILD SA construction (RFC 7296 §2.17)
    // ------------------------------------------------------------------

    /// Build a [`ChildSa`] from a chosen ESP proposal, the two
    /// SPIs and the two nonces (RFC 7296 §2.17). `spi_in` is the
    /// SPI the peer uses outbound (our inbound SPI); `spi_out`
    /// is the SPI we use outbound. `g_ir` is the DH shared secret
    /// when a KE payload was exchanged (PFS rekey), else `None`.
    #[allow(clippy::too_many_arguments)]
    fn build_child_sa(
        &self,
        chosen: &Proposal,
        spi_in: u32,
        spi_out: u32,
        tsi: &[TrafficSelector],
        tsr: &[TrafficSelector],
        ni: &[u8],
        nr: &[u8],
        g_ir: Option<&[u8]>,
        rekeyed: bool,
    ) -> IkeSaResult<ChildSa> {
        let keys = self.keys.as_ref().ok_or("CHILD SA: no IKE keys yet")?;
        let encr = chosen
            .transform(TRANSFORM_ENCR)
            .ok_or("CHILD SA proposal: no ENCR transform")?;
        let integ = chosen
            .transform(TRANSFORM_INTEG)
            .map(|t| t.id)
            .unwrap_or(INTEG_NONE);
        if encr_is_aead(encr.id) && encr.id != ENCR_AES_GCM_16 {
            return Err("CHILD SA: only AES-GCM-16 is supported");
        }
        let encr_key_len = encr_key_len_bytes(encr.id, encr.key_length_bits())
            .ok_or("CHILD SA proposal: unsupported ENCR key length")?;
        let (key_i, integ_i, salt_i, key_r, integ_r, salt_r) = Self::derive_child_keys(
            &keys.sk_d,
            encr.id,
            encr_key_len,
            integ,
            ni,
            nr,
            g_ir,
        )?;
        // KEYMAT order is initiator-first (§2.17): this side's
        // inbound keys are the peer's outbound keys.
        let (key_in, integ_key_in, salt_in, key_out, integ_key_out, salt_out) =
            if self.config.is_initiator {
                (key_r, integ_r, salt_r, key_i, integ_i, salt_i)
            } else {
                (key_i, integ_i, salt_i, key_r, integ_r, salt_r)
            };
        Ok(ChildSa {
            spi_in,
            spi_out,
            protocol: PROTO_ESP,
            encr_alg: encr.id,
            integ_alg: integ,
            key_in,
            key_out,
            integ_key_in,
            integ_key_out,
            salt_in,
            salt_out,
            tsi: tsi.to_vec(),
            tsr: tsr.to_vec(),
            mode: self.config.child_mode,
            lifetime_secs: self.config.child_lifetime_secs,
            lifetime_bytes: self.config.child_lifetime_bytes,
            rekeyed,
        })
    }

    /// Check decrypted inner payloads for RFC 7383 fragments
    /// (RFC 7383 §2.5.3). When the inner chain holds SKF payloads,
    /// feed them to the reassembler; a completed message is
    /// re-handled recursively, an incomplete one needs no reply.
    /// Returns `Some(out)` when the message was a fragment (and
    /// must not be processed further), `None` otherwise.
    fn maybe_reassemble(
        &mut self,
        inner: &[Payload],
        msg_id: u32,
        src: SocketAddr,
        now: Instant,
    ) -> IkeSaResult<Option<Vec<UdpOut>>> {
        let frags: Vec<&SkfPayload> = inner
            .iter()
            .filter_map(|p| match p {
                Payload::Skf(f) => Some(f),
                _ => None,
            })
            .collect();
        if frags.is_empty() {
            return Ok(None);
        }
        let mut complete = None;
        for f in frags {
            complete = self.reassembler.feed(f, msg_id)?;
        }
        match complete {
            Some(msg_bytes) => {
                let out = self.handle(&msg_bytes, src, now)?;
                Ok(Some(out))
            }
            None => Ok(Some(Vec::new())),
        }
    }

    // ------------------------------------------------------------------
    // CREATE_CHILD_SA (RFC 7296 §2.18, §2.17)
    // ------------------------------------------------------------------

    /// Create a new CHILD SA (initiator side): send a
    /// CREATE_CHILD_SA request with SA (ESP, our SPI), Ni, KE
    /// (PFS) and TSi/TSr (RFC 7296 §2.18). One outstanding
    /// request at a time (window size 1, §2.3).
    pub fn create_child_sa(&mut self, now: Instant) -> IkeSaResult<Vec<UdpOut>> {
        if self.state != IkeSaState::Established {
            return Err("create_child_sa: IKE SA not established");
        }
        if self.pending.is_some() {
            return Err("create_child_sa: another request is in flight");
        }
        let my_spi = random_spi32();
        let mut nonce = vec![0u8; NONCE_LEN];
        rng_bytes(&mut nonce);
        let dh_private = ke_generate(self.config.dh_group)?;
        let ke_data = ke_public(&dh_private)?;
        let inner = vec![
            Payload::Sa(SaPayload {
                proposals: vec![proposal_with_spi(
                    &self.config.child_proposals[0],
                    my_spi.to_vec(),
                )?],
            }),
            Payload::Nonce(NoncePayload {
                data: nonce.clone(),
            }),
            Payload::Ke(KePayload {
                group: self.config.dh_group,
                data: ke_data,
            }),
            Payload::Tsi(TsPayload {
                selectors: self.config.local_ts.clone(),
            }),
            Payload::Tsr(TsPayload {
                selectors: self.config.peer_ts.clone(),
            }),
        ];
        let msg_id = self.next_msg_id_out;
        self.next_msg_id_out += 1;
        let header = self.header(EXCHANGE_CREATE_CHILD_SA, self.request_flags(), msg_id);
        self.pending_child_spi = Some(my_spi);
        self.pending_child_dh = Some((dh_private, nonce));
        self.send_encrypted(&header, &inner, true, now)
    }

    /// Rekey this IKE SA (RFC 7296 §2.18): send a CREATE_CHILD_SA
    /// request with an IKE protocol SA, a fresh nonce and a fresh
    /// KE. On success the new keys/SPIs replace the old ones and
    /// a DELETE for the old IKE SA is sent.
    pub fn rekey_ike(&mut self, now: Instant) -> IkeSaResult<Vec<UdpOut>> {
        if self.state != IkeSaState::Established {
            return Err("rekey_ike: IKE SA not established");
        }
        if self.pending.is_some() || self.rekey_pending.is_some() {
            return Err("rekey_ike: another request is in flight");
        }
        let new_spi_i = random_spi();
        let mut nonce = vec![0u8; NONCE_LEN];
        rng_bytes(&mut nonce);
        let dh_private = ke_generate(self.config.dh_group)?;
        let ke_data = ke_public(&dh_private)?;
        let proposal = Proposal {
            num: 1,
            protocol_id: PROTO_IKE,
            spi: new_spi_i.to_vec(),
            transforms: self.config.ike_proposals[0].transforms.clone(),
        };
        let inner = vec![
            Payload::Sa(SaPayload {
                proposals: vec![proposal],
            }),
            Payload::Nonce(NoncePayload {
                data: nonce.clone(),
            }),
            Payload::Ke(KePayload {
                group: self.config.dh_group,
                data: ke_data,
            }),
        ];
        let msg_id = self.next_msg_id_out;
        self.next_msg_id_out += 1;
        let header = self.header(EXCHANGE_CREATE_CHILD_SA, self.request_flags(), msg_id);
        let negotiated = negotiated_from_proposal(&self.config.ike_proposals[0])?;
        self.rekey_pending = Some(RekeyPending {
            new_spi_i,
            dh_private,
            nonce,
            negotiated,
        });
        self.state = IkeSaState::Rekeying;
        self.send_encrypted(&header, &inner, true, now)
    }

    /// Rekey a CHILD SA by its outbound SPI (RFC 7296 §2.18):
    /// a CREATE_CHILD_SA request with a fresh ESP SA (new SPI),
    /// Ni, KE (PFS) and the same selectors. On success the new
    /// CHILD SA replaces the old one and a DELETE for the old SPI
    /// is sent.
    pub fn rekey_child(&mut self, spi_out: u32, now: Instant) -> IkeSaResult<Vec<UdpOut>> {
        if self.state != IkeSaState::Established {
            return Err("rekey_child: IKE SA not established");
        }
        if self.pending.is_some() || self.child_rekey_pending.is_some() {
            return Err("rekey_child: another request is in flight");
        }
        let old = self
            .child_sas
            .iter()
            .find(|c| c.spi_out == spi_out)
            .ok_or("rekey_child: no CHILD SA with that outbound SPI")?;
        let proposal = Proposal {
            num: 1,
            protocol_id: PROTO_ESP,
            spi: random_spi32().to_vec(),
            transforms: self.config.child_proposals[0].transforms.clone(),
        };
        let mut nonce = vec![0u8; NONCE_LEN];
        rng_bytes(&mut nonce);
        let dh_private = ke_generate(self.config.dh_group)?;
        let ke_data = ke_public(&dh_private)?;
        let inner = vec![
            Payload::Sa(SaPayload {
                proposals: vec![proposal.clone()],
            }),
            Payload::Nonce(NoncePayload {
                data: nonce.clone(),
            }),
            Payload::Ke(KePayload {
                group: self.config.dh_group,
                data: ke_data,
            }),
            Payload::Tsi(TsPayload {
                selectors: old.tsi.clone(),
            }),
            Payload::Tsr(TsPayload {
                selectors: old.tsr.clone(),
            }),
        ];
        let msg_id = self.next_msg_id_out;
        self.next_msg_id_out += 1;
        let header = self.header(EXCHANGE_CREATE_CHILD_SA, self.request_flags(), msg_id);
        self.pending_child_spi = Some(proposal.spi.clone().try_into().unwrap());
        self.pending_child_dh = Some((dh_private, nonce));
        self.child_rekey_pending = Some((spi_out, proposal));
        self.send_encrypted(&header, &inner, true, now)
    }

    /// Handle a CREATE_CHILD_SA message (RFC 7296 §2.18).
    fn handle_create_child_sa(
        &mut self,
        msg: IkeMessage,
        src: SocketAddr,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        if msg.header.is_response() {
            self.handle_create_child_sa_response(msg, now)
        } else {
            self.handle_create_child_sa_request(msg, src, now)
        }
    }

    /// Responder: process a CREATE_CHILD_SA request (RFC 7296
    /// §2.18). Handles both a new CHILD SA (ESP protocol) and an
    /// IKE SA rekey (IKE protocol). Returns the encrypted response.
    fn handle_create_child_sa_request(
        &mut self,
        msg: IkeMessage,
        src: SocketAddr,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        if self.config.is_initiator {
            return Err("CREATE_CHILD_SA request received on the initiator side");
        }
        if self.state != IkeSaState::Established && self.state != IkeSaState::Rekeying {
            return Err("CREATE_CHILD_SA request received in the wrong state");
        }
        if msg.header.message_id != self.next_msg_id_in {
            return Err("CREATE_CHILD_SA request: wrong message ID");
        }
        let sk = match msg.find(PAYLOAD_SK) {
            Some(Payload::Sk(s)) => s.clone(),
            _ => return Err("CREATE_CHILD_SA request: no SK payload"),
        };
        let inner = self.decrypt_sk(&msg.header, &sk)?;
        if let Some(out) = self.maybe_reassemble(&inner, msg.header.message_id, src, now)? {
            return Ok(out);
        }
        let sa = match inner.iter().find(|p| matches!(p, Payload::Sa(_))) {
            Some(Payload::Sa(s)) => s.clone(),
            _ => return Err("CREATE_CHILD_SA request: no SA payload"),
        };
        if sa.proposals.is_empty() {
            return Err("CREATE_CHILD_SA request: empty SA payload");
        }
        let proto = sa.proposals[0].protocol_id;
        let out = if proto == PROTO_IKE {
            self.handle_ike_rekey_request(msg.clone(), &inner, &sa, now)?
        } else if proto == PROTO_ESP {
            let out = self.handle_child_sa_request(msg.clone(), &inner, &sa, now)?;
            self.next_msg_id_in += 1;
            out
        } else {
            return Err("CREATE_CHILD_SA request: unknown SA protocol");
        };
        Ok(out)
    }

    /// Responder: CREATE_CHILD_SA for a new CHILD SA (ESP).
    fn handle_child_sa_request(
        &mut self,
        msg: IkeMessage,
        inner: &[Payload],
        sa: &SaPayload,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        let chosen = select_proposal(&sa.proposals, &self.config.child_proposals)
            .ok_or("CREATE_CHILD_SA request: no CHILD SA proposal chosen")?;
        let peer_nonce = match inner.iter().find(|p| matches!(p, Payload::Nonce(_))) {
            Some(Payload::Nonce(n)) => n.data.clone(),
            _ => return Err("CREATE_CHILD_SA request: no Ni payload"),
        };
        let (g_ir, my_nonce) = match inner.iter().find(|p| matches!(p, Payload::Ke(_))) {
            Some(Payload::Ke(k)) => {
                if k.group != self.config.dh_group {
                    return Err("CREATE_CHILD_SA request: KE group mismatch");
                }
                let dh_private = ke_generate(k.group)?;
                // (Our KE data for the response is built later
                // from pending_child_dh; no public key needed here.)
                let shared = ke_shared(&dh_private, &k.data)
                    .map_err(|_| "CREATE_CHILD_SA request: DH failed")?;
                let mut nonce = vec![0u8; NONCE_LEN];
                rng_bytes(&mut nonce);
                self.pending_child_dh = Some((dh_private, nonce.clone()));
                (Some(shared), nonce)
            }
            // `_` (not `None`): find() returns Option<&Payload>
            // and the predicate does not narrow the type, so a
            // Some(non-KE) must be covered too — it cannot occur.
            _ => {
                let mut nonce = vec![0u8; NONCE_LEN];
                rng_bytes(&mut nonce);
                (None, nonce)
            }
        };
        let tsi = match inner.iter().find(|p| matches!(p, Payload::Tsi(_))) {
            Some(Payload::Tsi(t)) => t.selectors.clone(),
            _ => return Err("CREATE_CHILD_SA request: no TSi payload"),
        };
        let tsr = match inner.iter().find(|p| matches!(p, Payload::Tsr(_))) {
            Some(Payload::Tsr(t)) => t.selectors.clone(),
            _ => return Err("CREATE_CHILD_SA request: no TSr payload"),
        };
        let peer_spi = chosen.spi.clone();
        if peer_spi.len() != 4 {
            return Err("CREATE_CHILD_SA request: CHILD SA SPI must be 4 bytes");
        }
        let my_spi = random_spi32();
        let child = self.build_child_sa(
            &chosen,
            u32::from_be_bytes(peer_spi.try_into().unwrap()),
            u32::from_be_bytes(my_spi),
            &tsi,
            &tsr,
            &peer_nonce,
            &my_nonce,
            g_ir.as_deref(),
            false,
        )?;
        self.child_sas.push(child);
        let mut resp_inner = vec![
            Payload::Sa(SaPayload {
                proposals: vec![proposal_with_spi(&chosen, my_spi.to_vec())?],
            }),
            Payload::Nonce(NoncePayload {
                data: my_nonce,
            }),
        ];
        if let Some((_, _)) = &self.pending_child_dh {
            // A KE payload was exchanged: echo our public value.
            let (priv_key, _) = self.pending_child_dh.take().unwrap();
            resp_inner.push(Payload::Ke(KePayload {
                group: self.config.dh_group,
                data: ke_public(&priv_key)?,
            }));
        }
        resp_inner.push(Payload::Tsi(TsPayload {
            selectors: tsi,
        }));
        resp_inner.push(Payload::Tsr(TsPayload {
            selectors: tsr,
        }));
        let header = self.header(
            EXCHANGE_CREATE_CHILD_SA,
            self.response_flags(&msg.header),
            msg.header.message_id,
        );
        let out = self.send_encrypted(&header, &resp_inner, false, now)?;
        self.last_response = Some((msg.header.message_id, out.iter().map(|d| d.payload.clone()).collect()));
        Ok(out)
    }

    /// Responder: CREATE_CHILD_SA that rekeys the IKE SA
    /// (RFC 7296 §2.18). Derives the new SKEYSEED from the old
    /// SK_d, the new DH secret and the new nonces, and applies
    /// the new keys/SPIs immediately (the old SA is deleted when
    /// the initiator confirms with a DELETE).
    fn handle_ike_rekey_request(
        &mut self,
        msg: IkeMessage,
        inner: &[Payload],
        sa: &SaPayload,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        let chosen = select_proposal(&sa.proposals, &self.config.ike_proposals)
            .ok_or("IKE rekey: no proposal chosen")?;
        let negotiated = negotiated_from_proposal(&chosen)?;
        let peer_nonce = match inner.iter().find(|p| matches!(p, Payload::Nonce(_))) {
            Some(Payload::Nonce(n)) => n.data.clone(),
            _ => return Err("IKE rekey: no Ni payload"),
        };
        let peer_ke = match inner.iter().find(|p| matches!(p, Payload::Ke(_))) {
            Some(Payload::Ke(k)) => {
                if k.group != negotiated.dh_group {
                    return Err("IKE rekey: KE group mismatch");
                }
                k.data.clone()
            }
            _ => return Err("IKE rekey: KE payload required (no reuse without DH here)"),
        };
        let new_spi_i = chosen.spi.clone();
        if new_spi_i.len() != 8 {
            return Err("IKE rekey: new SPIi must be 8 bytes");
        }
        let mut new_spi_i_arr = [0u8; 8];
        new_spi_i_arr.copy_from_slice(&new_spi_i);
        let new_spi_r = random_spi();
        let dh_private = ke_generate(negotiated.dh_group)?;
        let ke_data = ke_public(&dh_private)?;
        let shared = ke_shared(&dh_private, &peer_ke)
            .map_err(|_| "IKE rekey: DH failed")?;
        let mut my_nonce = vec![0u8; NONCE_LEN];
        rng_bytes(&mut my_nonce);
        // SKEYSEED = prf(old SK_d, Ni | Nr | g^ir) (§2.18):
        // g^ir goes LAST, unlike the initial exchange.
        let old_sk_d = self
            .keys
            .as_ref()
            .ok_or("IKE rekey: no IKE keys yet")?
            .sk_d
            .clone();
        let mut seed = Vec::with_capacity(peer_nonce.len() + my_nonce.len() + shared.len());
        seed.extend_from_slice(&peer_nonce);
        seed.extend_from_slice(&my_nonce);
        seed.extend_from_slice(&shared);
        let new_skeyseed = prf(&old_sk_d, &seed);
        // New SK_* = prf+(new SKEYSEED, Ni | Nr | SPIi | SPIr).
        let keys = Self::derive_ike_keys_from_skeyseed(
            &negotiated,
            &peer_nonce,
            &my_nonce,
            &new_spi_i_arr,
            &new_spi_r,
            &new_skeyseed,
        )?;
        // The CREATE_CHILD_SA response is protected by the OLD
        // SA's keys (§2.18: the new keys take effect only after
        // the exchange), so it is built and sent BEFORE the swap.
        // The new responder SPI rides in the response SA proposal,
        // not in the header (the header still carries the old SPIs).
        let resp_inner = vec![
            Payload::Sa(SaPayload {
                proposals: vec![proposal_with_spi(&chosen, new_spi_r.to_vec())?],
            }),
            Payload::Nonce(NoncePayload {
                data: my_nonce.clone(),
            }),
            Payload::Ke(KePayload {
                group: self.config.dh_group,
                data: ke_data,
            }),
        ];
        let header = self.header(
            EXCHANGE_CREATE_CHILD_SA,
            self.response_flags(&msg.header),
            msg.header.message_id,
        );
        let out = self.send_encrypted(&header, &resp_inner, false, now)?;
        self.last_response = Some((msg.header.message_id, out.iter().map(|d| d.payload.clone()).collect()));
        // Swap to the new SA now (the old SA is deleted when the
        // initiator confirms with a DELETE).
        self.spi_i = new_spi_i_arr;
        self.spi_r = new_spi_r;
        self.negotiated = Some(negotiated);
        self.keys = Some(keys);
        self.my_nonce = my_nonce;
        self.peer_nonce = peer_nonce;
        // RFC 7296 §2.2: message IDs reset to zero in the new IKE
        // SA after rekeying, on both sides.
        self.next_msg_id_out = 0;
        self.next_msg_id_in = 0;
        Ok(out)
    }

    /// Derive IKE keys from an already-computed SKEYSEED
    /// (RFC 7296 §2.14, §2.18): prf+(SKEYSEED, Ni | Nr | SPIi |
    /// SPIr) yields SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi |
    /// SK_pr.
    fn derive_ike_keys_from_skeyseed(
        negotiated: &NegotiatedTransforms,
        ni: &[u8],
        nr: &[u8],
        spi_i: &[u8; 8],
        spi_r: &[u8; 8],
        skeyseed: &[u8],
    ) -> IkeSaResult<IkeKeys> {
        let prf_len = prf_output_len_bytes(negotiated.prf)
            .ok_or("key derivation: unsupported PRF (only HMAC-SHA-256)")?;
        let encr_len = negotiated.encr_key_len;
        let integ_len = integ_key_len_bytes(negotiated.integ)
            .ok_or("key derivation: unsupported INTEG transform")?;
        let encr_total = if encr_is_aead(negotiated.encr) {
            encr_len + 4
        } else {
            encr_len
        };
        let total = prf_len * 3 + encr_total * 2 + prf_len * 2;
        let mut seed_data = Vec::with_capacity(ni.len() + nr.len() + 16);
        seed_data.extend_from_slice(ni);
        seed_data.extend_from_slice(nr);
        seed_data.extend_from_slice(spi_i);
        seed_data.extend_from_slice(spi_r);
        let material = prf_plus(skeyseed, &seed_data, total);
        let mut off = 0;
        let take = |material: &[u8], off: &mut usize, n: usize| {
            let s = material[*off..*off + n].to_vec();
            *off += n;
            s
        };
        Ok(IkeKeys {
            sk_d: take(&material, &mut off, prf_len),
            sk_ai: take(&material, &mut off, integ_len),
            sk_ar: take(&material, &mut off, integ_len),
            sk_ei: take(&material, &mut off, encr_total),
            sk_er: take(&material, &mut off, encr_total),
            sk_pi: take(&material, &mut off, prf_len),
            sk_pr: take(&material, &mut off, prf_len),
        })
    }

    /// Initiator: process a CREATE_CHILD_SA response (RFC 7296
    /// §2.18). Completes a new CHILD SA, an IKE rekey, or a CHILD
    /// SA rekey, and sends any DELETE owed for the old SA.
    fn handle_create_child_sa_response(
        &mut self,
        msg: IkeMessage,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        if !self.config.is_initiator {
            return Err("CREATE_CHILD_SA response received on the responder side");
        }
        // Late duplicate of an already-answered exchange: ignore
        // (see handle_auth_response; RFC 7296 §2.1/§2.2).
        if self.check_response_id(msg.header.message_id).is_err() {
            return Ok(Vec::new());
        }
        if self.state != IkeSaState::Established && self.state != IkeSaState::Rekeying {
            return Err("CREATE_CHILD_SA response received in the wrong state");
        }
        let sk = match msg.find(PAYLOAD_SK) {
            Some(Payload::Sk(s)) => s.clone(),
            _ => return Err("CREATE_CHILD_SA response: no SK payload"),
        };
        let inner = self.decrypt_sk(&msg.header, &sk)?;
        if let Some(out) = self.maybe_reassemble(&inner, msg.header.message_id, self.peer, now)? {
            return Ok(out);
        }
        // Disarm only once the (possibly reassembled) response is
        // complete (see handle_auth_response).
        self.disarm_retransmit(msg.header.message_id);
        let sa = match inner.iter().find(|p| matches!(p, Payload::Sa(_))) {
            Some(Payload::Sa(s)) => s.clone(),
            _ => return Err("CREATE_CHILD_SA response: no SA payload"),
        };
        if sa.proposals.is_empty() {
            return Err("CREATE_CHILD_SA response: empty SA payload");
        }
        let out = if sa.proposals[0].protocol_id == PROTO_IKE {
            self.finish_ike_rekey(&inner, &sa, now)?
        } else {
            self.finish_child_sa(&msg, &inner, &sa, now)?
        };
        Ok(out)
    }

    /// Initiator: finish a new CHILD SA or a CHILD SA rekey from
    /// the CREATE_CHILD_SA response (RFC 7296 §2.17, §2.18).
    fn finish_child_sa(
        &mut self,
        _msg: &IkeMessage,
        inner: &[Payload],
        sa: &SaPayload,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        let chosen = sa.proposals[0].clone();
        let peer_nonce = match inner.iter().find(|p| matches!(p, Payload::Nonce(_))) {
            Some(Payload::Nonce(n)) => n.data.clone(),
            _ => return Err("CREATE_CHILD_SA response: no Nr payload"),
        };
        let (my_nonce, g_ir) = match &self.pending_child_dh {
            Some((priv_key, nonce)) => {
                let g = match inner.iter().find(|p| matches!(p, Payload::Ke(_))) {
                    Some(Payload::Ke(k)) => Some(
                        ke_shared(priv_key, &k.data)
                            .map_err(|_| "CREATE_CHILD_SA response: DH failed")?,
                    ),
                    _ => None,
                };
                (nonce.clone(), g)
            }
            None => return Err("CREATE_CHILD_SA response: no pending CHILD SA exchange"),
        };
        self.pending_child_dh = None;
        let tsi = match inner.iter().find(|p| matches!(p, Payload::Tsi(_))) {
            Some(Payload::Tsi(t)) => t.selectors.clone(),
            _ => return Err("CREATE_CHILD_SA response: no TSi payload"),
        };
        let tsr = match inner.iter().find(|p| matches!(p, Payload::Tsr(_))) {
            Some(Payload::Tsr(t)) => t.selectors.clone(),
            _ => return Err("CREATE_CHILD_SA response: no TSr payload"),
        };
        let peer_spi = chosen.spi.clone();
        if peer_spi.len() != 4 {
            return Err("CREATE_CHILD_SA response: CHILD SA SPI must be 4 bytes");
        }
        let my_spi = self
            .pending_child_spi
            .take()
            .ok_or("CREATE_CHILD_SA response: no pending CHILD SA SPI")?;
        let child = self.build_child_sa(
            &chosen,
            u32::from_be_bytes(peer_spi.try_into().unwrap()),
            u32::from_be_bytes(my_spi),
            &tsi,
            &tsr,
            &my_nonce,
            &peer_nonce,
            g_ir.as_deref(),
            self.child_rekey_pending.is_some(),
        )?;
        if let Some((old_spi_out, _)) = self.child_rekey_pending.take() {
            self.child_sas.retain(|c| c.spi_out != old_spi_out);
            self.pending_child_deletes.push(old_spi_out);
        }
        self.child_sas.push(child);
        // Send the DELETE for the rekeyed CHILD SA, if any.
        if !self.pending_child_deletes.is_empty() {
            let spis: Vec<Vec<u8>> = self
                .pending_child_deletes
                .drain(..)
                .map(|s| s.to_be_bytes().to_vec())
                .collect();
            let msg_id = self.next_msg_id_out;
            self.next_msg_id_out += 1;
            let header = self.header(EXCHANGE_INFORMATIONAL, self.request_flags(), msg_id);
            return self.send_encrypted(
                &header,
                &[Payload::Delete(DeletePayload {
                    protocol_id: PROTO_ESP,
                    spis,
                })],
                true,
                now,
            );
        }
        Ok(Vec::new())
    }

    /// Initiator: finish an IKE rekey from the CREATE_CHILD_SA
    /// response (RFC 7296 §2.18). Derives the new keys from the
    /// old SK_d and swaps the SPIs.
    fn finish_ike_rekey(
        &mut self,
        inner: &[Payload],
        sa: &SaPayload,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        let pending = self
            .rekey_pending
            .take()
            .ok_or("IKE rekey response: no rekey in flight")?;
        let chosen = sa.proposals[0].clone();
        let peer_nonce = match inner.iter().find(|p| matches!(p, Payload::Nonce(_))) {
            Some(Payload::Nonce(n)) => n.data.clone(),
            _ => return Err("IKE rekey response: no Nr payload"),
        };
        let peer_ke = match inner.iter().find(|p| matches!(p, Payload::Ke(_))) {
            Some(Payload::Ke(k)) => k.data.clone(),
            _ => return Err("IKE rekey response: no KE payload"),
        };
        let shared = ke_shared(&pending.dh_private, &peer_ke)
            .map_err(|_| "IKE rekey response: DH failed")?;
        // The new responder SPI rides in the response SA proposal
        // (§2.18), not in the header (the header still carries
        // the old SPIs — the exchange is protected by the old SA).
        let new_spi_r_bytes = chosen.spi.clone();
        if new_spi_r_bytes.len() != 8 {
            return Err("IKE rekey response: new SPIr must be 8 bytes");
        }
        let mut new_spi_r = [0u8; 8];
        new_spi_r.copy_from_slice(&new_spi_r_bytes);
        let old_sk_d = self
            .keys
            .as_ref()
            .ok_or("IKE rekey response: no IKE keys yet")?
            .sk_d
            .clone();
        let old_spi_i = self.spi_i;
        // SKEYSEED = prf(old SK_d, Ni | Nr | g^ir) (§2.18):
        // g^ir goes LAST, unlike the initial exchange.
        let mut seed = Vec::with_capacity(pending.nonce.len() + peer_nonce.len() + shared.len());
        seed.extend_from_slice(&pending.nonce);
        seed.extend_from_slice(&peer_nonce);
        seed.extend_from_slice(&shared);
        let new_skeyseed = prf(&old_sk_d, &seed);
        let keys = Self::derive_ike_keys_from_skeyseed(
            &pending.negotiated,
            &pending.nonce,
            &peer_nonce,
            &pending.new_spi_i,
            &new_spi_r,
            &new_skeyseed,
        )?;
        self.spi_i = pending.new_spi_i;
        self.spi_r = new_spi_r;
        self.negotiated = Some(pending.negotiated);
        self.keys = Some(keys);
        self.my_nonce = pending.nonce;
        self.peer_nonce = peer_nonce;
        self.state = IkeSaState::Established;
        // RFC 7296 §2.2: message IDs reset to zero in the new IKE
        // SA after rekeying, on both sides — so the DELETE below
        // is message ID 0 on the new SA.
        self.next_msg_id_out = 0;
        self.next_msg_id_in = 0;
        // Delete the old IKE SA (RFC 7296 §2.18, §2.25).
        let msg_id = self.next_msg_id_out;
        self.next_msg_id_out += 1;
        let header = self.header(EXCHANGE_INFORMATIONAL, self.request_flags(), msg_id);
        self.send_encrypted(
            &header,
            &[Payload::Delete(DeletePayload {
                protocol_id: PROTO_IKE,
                spis: vec![old_spi_i.to_vec()],
            })],
            true,
            now,
        )
    }
}

impl IkeSa {
    // ------------------------------------------------------------------
    // INFORMATIONAL: DPD and DELETE (RFC 7296 §2.19, §2.20, §2.25)
    // ------------------------------------------------------------------

    /// Send a Dead Peer Detection probe (RFC 3706, RFC 7296
    /// §2.4): an empty INFORMATIONAL request. The peer answers
    /// with an empty INFORMATIONAL response. Note strongSwan
    /// does not send DPD unless configured (`dpd_delay = 0s`
    /// by default), so this is normally used by our side only.
    pub fn dpd(&mut self, now: Instant) -> IkeSaResult<Vec<UdpOut>> {
        if self.state != IkeSaState::Established {
            return Err("dpd: IKE SA not established");
        }
        if self.pending.is_some() {
            return Err("dpd: another request is in flight");
        }
        let msg_id = self.next_msg_id_out;
        self.next_msg_id_out += 1;
        let header = self.header(EXCHANGE_INFORMATIONAL, self.request_flags(), msg_id);
        self.dpd_in_flight = Some(msg_id);
        self.send_encrypted(&header, &[], true, now)
    }

    /// Delete this IKE SA (RFC 7296 §2.25): send an
    /// INFORMATIONAL request with a Delete payload for the IKE
    /// SA (protocol IKE, SPI = the initiator SPI, 8 bytes) and
    /// move to Deleting; the response completes the deletion.
    pub fn delete(&mut self, now: Instant) -> IkeSaResult<Vec<UdpOut>> {
        if self.state != IkeSaState::Established {
            return Err("delete: IKE SA not established");
        }
        if self.pending.is_some() {
            return Err("delete: another request is in flight");
        }
        let msg_id = self.next_msg_id_out;
        self.next_msg_id_out += 1;
        let header = self.header(EXCHANGE_INFORMATIONAL, self.request_flags(), msg_id);
        self.state = IkeSaState::Deleting;
        self.send_encrypted(
            &header,
            &[Payload::Delete(DeletePayload {
                protocol_id: PROTO_IKE,
                spis: vec![self.spi_i.to_vec()],
            })],
            true,
            now,
        )
    }

    /// Handle an INFORMATIONAL message (RFC 7296 §2.21).
    fn handle_informational(
        &mut self,
        msg: IkeMessage,
        src: SocketAddr,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        if msg.header.is_response() {
            self.handle_informational_response(msg, now)
        } else {
            self.handle_informational_request(msg, src, now)
        }
    }

    /// Responder: process an INFORMATIONAL request (RFC 7296
    /// §2.21, §2.25). An empty request is a DPD probe (RFC 3706)
    /// and gets an empty response; a Delete payload deletes the
    /// named CHILD SA or, for protocol IKE with our SPIi, this
    /// IKE SA. Always answers with an INFORMATIONAL response.
    fn handle_informational_request(
        &mut self,
        msg: IkeMessage,
        src: SocketAddr,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        if self.state == IkeSaState::Init || self.state == IkeSaState::Deleted {
            return Err("INFORMATIONAL request received in the wrong state");
        }
        if msg.header.message_id != self.next_msg_id_in {
            if let Some(out) = self.replay_if_duplicate(msg.header.message_id) {
                return Ok(out);
            }
            return Err("INFORMATIONAL request: wrong message ID");
        }
        let inner: Vec<Payload> = match msg.find(PAYLOAD_SK) {
            Some(Payload::Sk(s)) => {
                let inner = self.decrypt_sk(&msg.header, s)?;
                if let Some(out) = self.maybe_reassemble(&inner, msg.header.message_id, src, now)? {
                    return Ok(out);
                }
                inner
            }
            // find() returns Option<&Payload> and does not
            // narrow the type, so Some(non-SK) needs its own arm
            // (it cannot occur: find() matched on PAYLOAD_SK).
            Some(_) => return Err("INFORMATIONAL request: SK payload has wrong type"),
            // INFORMATIONAL exchanges inside an IKE SA MUST be
            // encrypted (RFC 7296 §2.21); an unencrypted one is
            // rejected once keys exist.
            None => {
                if self.keys.is_some() {
                    return Err("INFORMATIONAL request: unencrypted (SK payload required)");
                }
                Vec::new()
            }
        };
        for p in &inner {
            if let Payload::Delete(d) = p {
                self.apply_delete(d);
            }
        }
        self.next_msg_id_in += 1;
        let header = self.header(
            EXCHANGE_INFORMATIONAL,
            self.response_flags(&msg.header),
            msg.header.message_id,
        );
        let out = self.send_encrypted(&header, &[], false, now)?;
        self.last_response = Some((msg.header.message_id, out.iter().map(|d| d.payload.clone()).collect()));
        Ok(out)
    }

    /// Apply a Delete payload received from the peer
    /// (RFC 7296 §2.25): remove the named CHILD SAs; a DELETE
    /// for this IKE SA (protocol IKE, our SPIi) deletes the SA.
    /// A DELETE naming an unknown SPI is ignored (the peer may
    /// be deleting an SA we already dropped).
    fn apply_delete(&mut self, d: &DeletePayload) {
        match d.protocol_id {
            PROTO_ESP => {
                for spi_bytes in &d.spis {
                    if spi_bytes.len() != 4 {
                        continue;
                    }
                    let spi = u32::from_be_bytes([
                        spi_bytes[0],
                        spi_bytes[1],
                        spi_bytes[2],
                        spi_bytes[3],
                    ]);
                    // The responder cannot tell a rekey from a new
                    // CHILD SA when the CREATE_CHILD_SA request
                    // arrives (same shape, same selectors); it
                    // learns it here, from the DELETE of the old
                    // SA: the most recently installed remaining
                    // CHILD SA with the deleted one's selectors is
                    // its replacement.
                    let gone: Vec<(Vec<TrafficSelector>, Vec<TrafficSelector>)> = self
                        .child_sas
                        .iter()
                        .filter(|c| c.spi_in == spi || c.spi_out == spi)
                        .map(|c| (c.tsi.clone(), c.tsr.clone()))
                        .collect();
                    self.child_sas.retain(|c| c.spi_in != spi && c.spi_out != spi);
                    for (tsi, tsr) in gone {
                        if let Some(c) = self
                            .child_sas
                            .iter_mut()
                            .rev()
                            .find(|c| c.tsi == tsi && c.tsr == tsr)
                        {
                            c.rekeyed = true;
                        }
                    }
                }
            }
            PROTO_IKE => {
                for spi_bytes in &d.spis {
                    if spi_bytes.len() == 8 && spi_bytes.as_slice() == self.spi_i {
                        self.state = IkeSaState::Deleted;
                        self.child_sas.clear();
                    }
                }
            }
            _ => {}
        }
    }

    /// Initiator: process an INFORMATIONAL response (RFC 7296
    /// §2.21). Completes a DPD probe or an IKE SA deletion.
    fn handle_informational_response(
        &mut self,
        msg: IkeMessage,
        now: Instant,
    ) -> IkeSaResult<Vec<UdpOut>> {
        // Responses carry the request's message ID (§2.2). A
        // response matching no outstanding request is a late
        // duplicate: ignore it (see handle_auth_response).
        if self.check_response_id(msg.header.message_id).is_err() {
            return Ok(Vec::new());
        }
        // The response may itself be fragmented (RFC 7383).
        if let Some(Payload::Sk(s)) = msg.find(PAYLOAD_SK) {
            let inner = self.decrypt_sk(&msg.header, s)?;
            if let Some(out) = self.maybe_reassemble(&inner, msg.header.message_id, self.peer, now)? {
                return Ok(out);
            }
        }
        self.disarm_retransmit(msg.header.message_id);
        if self.dpd_in_flight == Some(msg.header.message_id) {
            self.dpd_in_flight = None;
        }
        if self.state == IkeSaState::Deleting {
            self.state = IkeSaState::Deleted;
            self.child_sas.clear();
        }
        Ok(Vec::new())
    }

    /// Resend the cached response for a retransmitted request
    /// (RFC 7296 §2.2, §2.3), if the message ID matches.
    fn replay_if_duplicate(&self, msg_id: u32) -> Option<Vec<UdpOut>> {
        self.last_response.as_ref().and_then(|(id, datagrams)| {
            if *id == msg_id {
                Some(
                    datagrams
                        .iter()
                        .map(|d| UdpOut {
                            dst: self.peer,
                            payload: d.clone(),
                        })
                        .collect(),
                )
            } else {
                None
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn addr(ip: [u8; 4], port: u16) -> SocketAddr {
        SocketAddr::from((ip, port))
    }

    fn psk_config(
        initiator: bool,
        local_ip: [u8; 4],
        auth_method: u8,
    ) -> IkeSaConfig {
        IkeSaConfig {
            is_initiator: initiator,
            local_addr: addr(local_ip, IKE_PORT),
            local_id: IdPayload {
                id_type: ID_IPV4_ADDR,
                data: local_ip.to_vec(),
            },
            peer_id: None,
            psk: Some(b"test-psk-do-not-use-in-production".to_vec()),
            auth_method,
            ike_proposals: vec![IkeSaConfig::default_ike_proposal()],
            child_proposals: vec![IkeSaConfig::default_esp_proposal()],
            dh_group: DH_GROUP_14,
            local_ts: vec![TrafficSelector::ipv4_any()],
            peer_ts: vec![TrafficSelector::ipv4_any()],
            child_mode: ChildSaMode::Tunnel,
            child_lifetime_secs: None,
            child_lifetime_bytes: None,
            nat_detect: true,
            fragmentation: false,
            max_frag_bytes: DEFAULT_MAX_FRAG_BYTES,
            local_cert: None,
            sig_hash_algs: vec![HASH_SHA256, HASH_SHA384, HASH_SHA512],
        }
    }

    /// `psk_config` with a chosen DH/ECP group: the IKE proposal
    /// offers only that group and `dh_group` matches it.
    fn psk_config_group(
        initiator: bool,
        local_ip: [u8; 4],
        auth_method: u8,
        group: u16,
    ) -> IkeSaConfig {
        let mut cfg = psk_config(initiator, local_ip, auth_method);
        cfg.dh_group = group;
        for t in cfg.ike_proposals[0].transforms.iter_mut() {
            if t.ty == TRANSFORM_DH {
                t.id = group;
            }
        }
        cfg
    }

    /// Deliver every datagram in `out` to `to`, as if sent from
    /// `from`. Returns the replies.
    fn deliver(
        out: Vec<UdpOut>,
        to: &mut IkeSa,
        from: SocketAddr,
        now: Instant,
    ) -> Vec<UdpOut> {
        let mut replies = Vec::new();
        for d in out {
            let r = to.handle(&d.payload, from, now).expect("handle failed");
            replies.extend(r);
        }
        replies
    }

    /// Drive one full PSK establishment (IKE_SA_INIT + IKE_AUTH)
    /// between `a` (initiator) and `b` (responder).
    fn establish(a: &mut IkeSa, b: &mut IkeSa, now: Instant) {
        let a_addr = a.config.local_addr;
        let b_addr = b.config.local_addr;
        let m1 = a.initiate(now).unwrap();
        let m2 = deliver(m1, b, a_addr, now);
        assert_eq!(m2.len(), 1, "SA_INIT response should be one datagram");
        let m3 = deliver(m2, a, b_addr, now);
        assert_eq!(m3.len(), 1, "IKE_AUTH request should be one datagram");
        let m4 = deliver(m3, b, a_addr, now);
        assert_eq!(m4.len(), 1, "IKE_AUTH response should be one datagram");
        let m5 = deliver(m4, a, b_addr, now);
        assert!(m5.is_empty(), "IKE_AUTH response needs no reply");
        assert_eq!(a.state(), IkeSaState::Established);
        assert_eq!(b.state(), IkeSaState::Established);
    }

    // ------------------------------------------------------------------
    // TEST-ONLY certificate signer/verifier.
    //
    // THIS IS A TEST STUB, NOT REAL CRYPTO: it "signs" with a
    // PRF under a fixed test key instead of RSA, and it does NOT
    // verify any certificate chain. Its only purpose is to prove
    // the state machine drives the method-14 (and legacy method-1)
    // paths end to end: the notify exchange, the hash selection,
    // the AlgorithmIdentifier framing (RFC 7427 §3), and the
    // AUTH verify round-trip. The real signer/verifier come from
    // W3 (X.509/RSA). NEVER ship this stub as the production path.
    // ------------------------------------------------------------------

    struct TestCertSigner {
        used_hashes: Arc<Mutex<Vec<u16>>>,
    }

    impl Signer for TestCertSigner {
        fn sign_psk(&self, psk: &[u8], signed_octets: &[u8]) -> Vec<u8> {
            PskSigner.sign_psk(psk, signed_octets)
        }

        fn sign_cert(&self, signed_octets: &[u8]) -> IkeSaResult<Vec<u8>> {
            Ok(prf(b"test-legacy-cert-key", signed_octets).to_vec())
        }

        fn sign_digital_signature(
            &self,
            hash_alg: u16,
            signed_octets: &[u8],
        ) -> IkeSaResult<Vec<u8>> {
            self.used_hashes.lock().unwrap().push(hash_alg);
            let alg_id = rsa_alg_id_for_hash(hash_alg)
                .ok_or("test stub: unsupported signature hash")?;
            let mut input = Vec::with_capacity(2 + signed_octets.len());
            input.extend_from_slice(&hash_alg.to_be_bytes());
            input.extend_from_slice(signed_octets);
            let sig = prf(b"test-cert-key", &input);
            encode_digital_signature_auth(alg_id, &sig)
        }
    }

    struct TestCertVerifier;

    impl Verifier for TestCertVerifier {
        fn verify_psk(&self, psk: &[u8], signed_octets: &[u8], auth_data: &[u8]) -> bool {
            PskSigner.verify_psk(psk, signed_octets, auth_data)
        }

        fn verify_cert_auth(
            &self,
            _cert_data: &[u8],
            signed_octets: &[u8],
            auth_data: &[u8],
        ) -> IkeSaResult<bool> {
            Ok(auth_data == prf(b"test-legacy-cert-key", signed_octets).as_slice())
        }

        fn verify_digital_signature(
            &self,
            _cert_data: &[u8],
            signed_octets: &[u8],
            auth_data: &[u8],
        ) -> IkeSaResult<bool> {
            let (alg_id, sig) = decode_digital_signature_auth(auth_data)?;
            let hash = hash_for_rsa_alg_id(alg_id)
                .ok_or("test stub: unknown AlgorithmIdentifier")?;
            let mut input = Vec::with_capacity(2 + signed_octets.len());
            input.extend_from_slice(&hash.to_be_bytes());
            input.extend_from_slice(signed_octets);
            let expect = prf(b"test-cert-key", &input);
            Ok(expect.as_slice() == sig)
        }
    }

    // ------------------------------------------------------------------
    // KDF vectors (NIST SP 800-135 IKEv2 KDF, CAVP ikev2.rsp COUNT=0)
    // ------------------------------------------------------------------

    #[test]
    fn kdf_nist_sp800_135_vector() {
        // NIST CAVP SP 800-135 IKEv2 KDF, ikev2.rsp COUNT=0,
        // [SHA-256] [g^ir length = 1024] [DKM length = 1056].
        // Cross-checked against Python's `hmac` module before
        // freezing (SKEYSEED and the full 132-byte DKM match).
        // RFC 7296 has no test-vector appendix; this is the
        // byte-exact KDF vector the interop research cites (§3.5).
        let ni = hex_decode("ed80dc79912c32a9");
        let nr = hex_decode("35fb6d1a3feac078");
        let g_ir = hex_decode(
            "42968e5d0ccc3cfc5a3e4bc1bba370cea1fae0d54c49ccba34b2bee804beeb2e9e8c57a4e01bd45102cf2433aacc6cfe\
             c06792f363e5170e6aa6650274e906648e449d27a8f00b5b44261982c9835c748a751ec5138eaacc5e025661339538a6\
             1bf418e454699e19c32db8d9ce5dd86b220f1e89afc5872e68be36cb1a0c8866",
        );
        let spi_i = hex_decode("47c1858efc932ea4");
        let spi_r = hex_decode("606fd05609624002");
        let skeyseed = prf(&concat(&ni, &nr), &g_ir);
        assert_eq!(
            hex(&skeyseed),
            "37fde90b81d63692620f67367b62092e3efdc6a03509137d731004767ff35010"
        );
        let dkm = prf_plus(&skeyseed, &concat4(&ni, &nr, &spi_i, &spi_r), 132);
        assert_eq!(
            hex(&dkm),
            "63d018a08f7a29daa7d1f92cb63f45fa39bbaf5e5f1a78139613bb891e3e6bf9\
             d0448f7c74e05b4c1a25c0b61e62c875e852f287e192d4ae536112db5197216400bd5e123470efc15f53161865fe8b19a1416518a157d651ecd2caddab6a9eae\
             6a27a55af088218d5156edaa9789f934d9836ed43edffda553822202ff9f7d4860ca72e0"
        );
        // The first 32 bytes of the DKM are SK_d (T1).
        assert_eq!(
            hex(&dkm[..32]),
            "63d018a08f7a29daa7d1f92cb63f45fa39bbaf5e5f1a78139613bb891e3e6bf9"
        );
    }

    #[test]
    fn rekey_skeyseed_order_matches_rfc7296_section_2_18() {
        // RFC 7296 §2.18: new SKEYSEED = prf(SK_d, Ni | Nr |
        // g^ir) — g^ir LAST (unlike the initial exchange). The
        // expected value was computed with Python's `hmac`
        // independently; the wrong order (g^ir first) gives
        // 16e43bf9... — this test pins the RFC order.
        let sk_d = hex_decode("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
        let ni = hex_decode("aabbccddeeff0011");
        let nr = hex_decode("1122334455667788");
        let g_ir = hex_decode("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef");
        let seed = prf(&sk_d, &concat3(&ni, &nr, &g_ir));
        assert_eq!(
            hex(&seed),
            "47ebdf29292858e5bc217694f3dd0015aa6db6175f067a1e0fe7be96a78a57ed"
        );
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
        [a, b].concat()
    }

    fn concat3(a: &[u8], b: &[u8], c: &[u8]) -> Vec<u8> {
        [a, b, c].concat()
    }

    fn concat4(a: &[u8], b: &[u8], c: &[u8], d: &[u8]) -> Vec<u8> {
        [a, b, c, d].concat()
    }

    // ------------------------------------------------------------------
    // PSK end-to-end (AES-CBC + HMAC-SHA-256-128)
    // ------------------------------------------------------------------

    #[test]
    fn psk_end_to_end_cbc_keys_agree() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 1], IKE_PORT));
        establish(&mut a, &mut b, now);

        let ka = a.keys().unwrap();
        let kb = b.keys().unwrap();
        assert_eq!(ka, kb, "both sides must derive identical IKE keys");
        // AES-CBC-256: 32-byte encryption keys; HMAC-SHA-256-128:
        // 32-byte integrity keys; PRF-HMAC-SHA-256: 32-byte SK_d/pi/pr.
        assert_eq!(ka.sk_d.len(), 32);
        assert_eq!(ka.sk_ei.len(), 32);
        assert_eq!(ka.sk_ai.len(), 32);
        assert_eq!(ka.sk_pi.len(), 32);
        assert_eq!(a.negotiated().unwrap().encr, ENCR_AES_CBC);
        assert_eq!(a.negotiated().unwrap().integ, INTEG_HMAC_SHA256_128);

        // No NAT in this path: neither side may float to 4500.
        // (An earlier version of check_nat hashed with self.spi_r
        // instead of the message's SPIs and detected NAT on every
        // exchange — this pins the negative case.)
        assert!(!a.nat_detected());
        assert!(!b.nat_detected());
        assert_eq!(a.peer_addr().port(), IKE_PORT);
        assert_eq!(b.peer_addr().port(), IKE_PORT);

        // One initial CHILD SA each; the SPIs/keys are crossed:
        // A's outbound is B's inbound and vice versa.
        assert_eq!(a.child_sas().len(), 1);
        assert_eq!(b.child_sas().len(), 1);
        let ca = &a.child_sas()[0];
        let cb = &b.child_sas()[0];
        assert_eq!(ca.spi_out, cb.spi_in);
        assert_eq!(ca.spi_in, cb.spi_out);
        assert_eq!(ca.key_out, cb.key_in);
        assert_eq!(ca.key_in, cb.key_out);
        assert_eq!(ca.integ_key_out, cb.integ_key_in);
        assert_eq!(ca.encr_alg, ENCR_AES_CBC);
        assert_eq!(ca.key_out.len(), 32);
        assert_eq!(ca.integ_key_out.len(), 32);
        assert!(ca.salt_out.is_empty(), "CBC has no salt");
    }

    #[test]
    fn child_sa_carries_mode_and_lifetime() {
        let now = Instant::now();
        let mut cfg_a = psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC);
        let mut cfg_b = psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC);
        cfg_a.child_mode = ChildSaMode::Transport;
        cfg_b.child_mode = ChildSaMode::Transport;
        cfg_a.child_lifetime_secs = Some(3600);
        cfg_b.child_lifetime_secs = Some(3600);
        cfg_a.child_lifetime_bytes = Some(1 << 30);
        cfg_b.child_lifetime_bytes = Some(1 << 30);
        let mut a = IkeSa::new_initiator(cfg_a, addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(cfg_b, addr([10, 0, 0, 1], IKE_PORT));
        establish(&mut a, &mut b, now);
        for c in a.child_sas().iter().chain(b.child_sas().iter()) {
            assert_eq!(c.mode, ChildSaMode::Transport);
            assert_eq!(c.lifetime_secs, Some(3600));
            assert_eq!(c.lifetime_bytes, Some(1 << 30));
        }
        // A rekeyed CHILD SA inherits the same mode/lifetime.
        let old_spi = a.child_sas()[0].spi_out;
        let req = a.rekey_child(old_spi, now).unwrap();
        let resp = deliver(req, &mut b, a.config.local_addr, now);
        let del = deliver(resp, &mut a, b.config.local_addr, now);
        let del_ack = deliver(del, &mut b, a.config.local_addr, now);
        let _ = deliver(del_ack, &mut a, b.config.local_addr, now);
        assert_eq!(a.child_sas().len(), 1);
        assert_eq!(b.child_sas().len(), 1);
        for c in a.child_sas().iter().chain(b.child_sas().iter()) {
            assert_eq!(c.mode, ChildSaMode::Transport);
            assert_eq!(c.lifetime_secs, Some(3600));
        }
        // Exactly one CHILD SA per side is the rekeyed replacement
        // (the initial one keeps rekeyed=false).
        assert_eq!(a.child_sas().iter().filter(|c| c.rekeyed).count(), 1);
        assert_eq!(b.child_sas().iter().filter(|c| c.rekeyed).count(), 1);
        // Defaults: tunnel mode, no lifetime.
        assert_eq!(ChildSaMode::default(), ChildSaMode::Tunnel);
        let def = psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC);
        assert_eq!(def.child_mode, ChildSaMode::Tunnel);
        assert_eq!(def.child_lifetime_secs, None);
        assert_eq!(def.child_lifetime_bytes, None);
    }

    #[test]
    fn psk_end_to_end_gcm_keys_agree() {
        let now = Instant::now();
        let mut cfg_a = psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC);
        let mut cfg_b = psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC);
        let gcm_ike = Proposal {
            num: 1,
            protocol_id: PROTO_IKE,
            spi: vec![],
            transforms: vec![
                Transform {
                    ty: TRANSFORM_ENCR,
                    id: ENCR_AES_GCM_16,
                    attributes: vec![TransformAttr::key_length(128)],
                },
                Transform {
                    ty: TRANSFORM_PRF,
                    id: PRF_HMAC_SHA256,
                    attributes: vec![],
                },
                Transform {
                    ty: TRANSFORM_INTEG,
                    id: INTEG_NONE,
                    attributes: vec![],
                },
                Transform {
                    ty: TRANSFORM_DH,
                    id: DH_GROUP_14,
                    attributes: vec![],
                },
            ],
        };
        let gcm_esp = Proposal {
            num: 1,
            protocol_id: PROTO_ESP,
            spi: vec![],
            transforms: vec![
                Transform {
                    ty: TRANSFORM_ENCR,
                    id: ENCR_AES_GCM_16,
                    attributes: vec![TransformAttr::key_length(256)],
                },
                Transform {
                    ty: TRANSFORM_INTEG,
                    id: INTEG_NONE,
                    attributes: vec![],
                },
                Transform {
                    ty: TRANSFORM_ESN,
                    id: 0,
                    attributes: vec![],
                },
            ],
        };
        cfg_a.ike_proposals = vec![gcm_ike.clone()];
        cfg_a.child_proposals = vec![gcm_esp.clone()];
        cfg_b.ike_proposals = vec![gcm_ike];
        cfg_b.child_proposals = vec![gcm_esp];
        let mut a = IkeSa::new_initiator(cfg_a, addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(cfg_b, addr([10, 0, 0, 1], IKE_PORT));
        establish(&mut a, &mut b, now);
        assert_eq!(a.keys().unwrap(), b.keys().unwrap());
        // GCM SK_e is key + 4-byte salt (RFC 5282 §2).
        assert_eq!(a.keys().unwrap().sk_ei.len(), 16 + 4);
        assert!(a.keys().unwrap().sk_ai.is_empty(), "GCM has no SK_a");
        let ca = &a.child_sas()[0];
        let cb = &b.child_sas()[0];
        assert_eq!(ca.key_out, cb.key_in);
        assert_eq!(ca.salt_out.len(), 4);
        assert_eq!(ca.salt_out, cb.salt_in);
        assert_eq!(ca.key_out.len(), 32);
        assert!(ca.integ_key_out.is_empty());
    }

    #[test]
    fn ike_integrity_is_128_bit_not_96() {
        // RFC 4868: HMAC-SHA-256-128 means a 16-byte (128-bit)
        // ICV. The 96-bit form belongs to SHA-1 (HMAC-SHA1-96)
        // and must never appear in the IKE integrity path.
        assert_eq!(integ_icv_len_bytes(INTEG_HMAC_SHA256_128), Some(16));
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 1], IKE_PORT));
        let m1 = a.initiate(now).unwrap();
        let m2 = deliver(m1, &mut b, a.config.local_addr, now);
        // The IKE_AUTH request's SK payload must carry a 16-byte
        // ICV (IV 16 + ciphertext + ICV 16).
        let m3 = deliver(m2, &mut a, b.config.local_addr, now);
        let raw = &m3[0].payload;
        let msg = IkeMessage::decode(raw).unwrap();
        let sk = match msg.find(PAYLOAD_SK) {
            Some(Payload::Sk(s)) => s,
            _ => panic!("expected SK payload"),
        };
        let (iv, ct, icv) = sk.split(16, 16).unwrap();
        assert_eq!(iv.len(), 16);
        assert_eq!(icv.len(), 16, "ICV must be 128-bit (16 bytes)");
        assert!(!ct.is_empty());
        assert_eq!(sk.data.len(), 16 + ct.len() + 16);
        // Tamper with one ciphertext byte: the responder must
        // reject the message on integrity grounds.
        let mut tampered = raw.clone();
        let flip_at = IKE_HEADER_LEN + PAYLOAD_HEADER_LEN + 16 + 5;
        tampered[flip_at] ^= 0x01;
        assert!(b.handle(&tampered, a.config.local_addr, now).is_err());
    }

    // ------------------------------------------------------------------
    // Method 14 (RFC 7427) certificate auth end-to-end (test stub)
    // ------------------------------------------------------------------

    fn cert_config(
        initiator: bool,
        local_ip: [u8; 4],
        auth_method: u8,
        sig_hash_algs: Vec<u16>,
    ) -> IkeSaConfig {
        let mut cfg = psk_config(initiator, local_ip, auth_method);
        cfg.psk = None;
        cfg.local_cert = Some(vec![0x30, 0x82, 0x01, 0x00, 0xaa, 0xbb, 0xcc]);
        cfg.sig_hash_algs = sig_hash_algs;
        cfg
    }

    #[test]
    fn method14_cert_auth_end_to_end() {
        let now = Instant::now();
        let used = Arc::new(Mutex::new(Vec::new()));
        let mut a = IkeSa::new_initiator(
            cert_config(true, [10, 0, 0, 1], AUTH_DIGITAL_SIGNATURE, vec![HASH_SHA256, HASH_SHA384]),
            addr([10, 0, 0, 2], IKE_PORT),
        );
        let mut b = IkeSa::new_responder(
            cert_config(false, [10, 0, 0, 2], AUTH_DIGITAL_SIGNATURE, vec![HASH_SHA256, HASH_SHA384, HASH_SHA512]),
            addr([10, 0, 0, 1], IKE_PORT),
        );
        a.set_signer(Box::new(TestCertSigner {
            used_hashes: used.clone(),
        }));
        a.set_verifier(Box::new(TestCertVerifier));
        b.set_signer(Box::new(TestCertSigner {
            used_hashes: used.clone(),
        }));
        b.set_verifier(Box::new(TestCertVerifier));
        establish(&mut a, &mut b, now);
        assert_eq!(a.keys().unwrap(), b.keys().unwrap());
        assert_eq!(a.child_sas().len(), 1);
        // Both sides picked SHA-256 (our most-preferred hash the
        // peer advertised, RFC 7427 §4).
        assert_eq!(*used.lock().unwrap(), vec![HASH_SHA256, HASH_SHA256]);
        // The notify exchange happened (16431, not 16430).
        assert_eq!(a.peer_sig_hash_algs(), vec![HASH_SHA256, HASH_SHA384, HASH_SHA512]);
        assert_eq!(b.peer_sig_hash_algs(), vec![HASH_SHA256, HASH_SHA384]);
    }

    #[test]
    fn method14_picks_peer_hash_when_sha256_absent() {
        let now = Instant::now();
        let used = Arc::new(Mutex::new(Vec::new()));
        let mut a = IkeSa::new_initiator(
            cert_config(true, [10, 0, 0, 1], AUTH_DIGITAL_SIGNATURE, vec![HASH_SHA256, HASH_SHA384]),
            addr([10, 0, 0, 2], IKE_PORT),
        );
        // Responder advertises only SHA-384: the initiator must
        // sign with SHA-384 (RFC 7427 §4: pick a hash the peer sent).
        let mut b = IkeSa::new_responder(
            cert_config(false, [10, 0, 0, 2], AUTH_DIGITAL_SIGNATURE, vec![HASH_SHA384]),
            addr([10, 0, 0, 1], IKE_PORT),
        );
        a.set_signer(Box::new(TestCertSigner {
            used_hashes: used.clone(),
        }));
        a.set_verifier(Box::new(TestCertVerifier));
        b.set_signer(Box::new(TestCertSigner {
            used_hashes: used.clone(),
        }));
        b.set_verifier(Box::new(TestCertVerifier));
        establish(&mut a, &mut b, now);
        // Initiator signed with SHA-384 (the only hash the
        // responder advertised); responder signed with SHA-384
        // too — its config offers only SHA-384, so that is the
        // hash it picks from the initiator's advertised list.
        assert_eq!(*used.lock().unwrap(), vec![HASH_SHA384, HASH_SHA384]);
    }

    #[test]
    fn method14_fails_without_notify_exchange() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(
            cert_config(true, [10, 0, 0, 1], AUTH_DIGITAL_SIGNATURE, vec![HASH_SHA256]),
            addr([10, 0, 0, 2], IKE_PORT),
        );
        // Responder advertises no hashes at all: method 14 MUST
        // NOT be used (RFC 7427 §3), so AUTH fails.
        let mut b = IkeSa::new_responder(
            cert_config(false, [10, 0, 0, 2], AUTH_DIGITAL_SIGNATURE, vec![]),
            addr([10, 0, 0, 1], IKE_PORT),
        );
        a.set_signer(Box::new(TestCertSigner {
            used_hashes: Arc::new(Mutex::new(Vec::new())),
        }));
        a.set_verifier(Box::new(TestCertVerifier));
        b.set_signer(Box::new(TestCertSigner {
            used_hashes: Arc::new(Mutex::new(Vec::new())),
        }));
        b.set_verifier(Box::new(TestCertVerifier));
        let m1 = a.initiate(now).unwrap();
        let m2 = deliver(m1, &mut b, a.config.local_addr, now);
        let err = a.handle(&m2[0].payload, b.config.local_addr, now);
        assert!(err.is_err(), "method 14 without a negotiated hash must fail");
    }

    #[test]
    fn legacy_method1_cert_auth_end_to_end() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(
            cert_config(true, [10, 0, 0, 1], AUTH_RSA_SIG, vec![HASH_SHA256]),
            addr([10, 0, 0, 2], IKE_PORT),
        );
        let mut b = IkeSa::new_responder(
            cert_config(false, [10, 0, 0, 2], AUTH_RSA_SIG, vec![HASH_SHA256]),
            addr([10, 0, 0, 1], IKE_PORT),
        );
        a.set_signer(Box::new(TestCertSigner {
            used_hashes: Arc::new(Mutex::new(Vec::new())),
        }));
        a.set_verifier(Box::new(TestCertVerifier));
        b.set_signer(Box::new(TestCertSigner {
            used_hashes: Arc::new(Mutex::new(Vec::new())),
        }));
        b.set_verifier(Box::new(TestCertVerifier));
        establish(&mut a, &mut b, now);
        assert_eq!(a.keys().unwrap(), b.keys().unwrap());
    }

    #[test]
    fn wrong_psk_fails_auth() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut cfg_b = psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC);
        cfg_b.psk = Some(b"a-different-psk".to_vec());
        let mut b = IkeSa::new_responder(cfg_b, addr([10, 0, 0, 1], IKE_PORT));
        let m1 = a.initiate(now).unwrap();
        let m2 = deliver(m1, &mut b, a.config.local_addr, now);
        let m3 = deliver(m2, &mut a, b.config.local_addr, now);
        let err = b.handle(&m3[0].payload, a.config.local_addr, now);
        assert!(err.is_err(), "wrong PSK must fail AUTH verification");
        assert_eq!(b.state(), IkeSaState::SaInitDone);
        assert!(b.child_sas().is_empty(), "no CHILD SA on failed AUTH");
    }

    // ------------------------------------------------------------------
    // DPD, rekey, CREATE_CHILD_SA, NAT, retransmission, KE retry
    // ------------------------------------------------------------------

    #[test]
    fn dpd_exchange() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 1], IKE_PORT));
        establish(&mut a, &mut b, now);
        // Responder-initiated DPD: the responder's first request
        // is message ID 0 (RFC 7296 §2.2 — each side's request
        // counter counts only its own requests).
        let probe = b.dpd(now).unwrap();
        assert_eq!(probe.len(), 1);
        let resp = deliver(probe, &mut a, b.config.local_addr, now);
        assert_eq!(resp.len(), 1, "DPD probe gets an empty response");
        let ack = deliver(resp, &mut b, a.config.local_addr, now);
        assert!(ack.is_empty());
        assert_eq!(a.state(), IkeSaState::Established);
        assert_eq!(b.state(), IkeSaState::Established);
        assert!(b.next_retransmit().is_none(), "DPD response clears the timer");
    }

    #[test]
    fn create_child_sa_and_rekey_child() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 1], IKE_PORT));
        establish(&mut a, &mut b, now);
        // A second CHILD SA via CREATE_CHILD_SA (with PFS KE).
        let req = a.create_child_sa(now).unwrap();
        let resp = deliver(req, &mut b, a.config.local_addr, now);
        assert_eq!(resp.len(), 1);
        let done = deliver(resp, &mut a, b.config.local_addr, now);
        assert!(done.is_empty());
        assert_eq!(a.child_sas().len(), 2);
        assert_eq!(b.child_sas().len(), 2);
        let second_a = &a.child_sas()[1];
        let second_b = &b.child_sas()[1];
        assert_eq!(second_a.key_out, second_b.key_in);
        assert_eq!(second_a.spi_out, second_b.spi_in);

        // Rekey that CHILD SA: new keys, old SPI deleted.
        let old_spi = second_a.spi_out;
        let old_key = second_a.key_out.clone();
        let req = a.rekey_child(old_spi, now).unwrap();
        let resp = deliver(req, &mut b, a.config.local_addr, now);
        let del = deliver(resp, &mut a, b.config.local_addr, now);
        assert_eq!(del.len(), 1, "rekey sends a DELETE for the old CHILD SA");
        let del_ack = deliver(del, &mut b, a.config.local_addr, now);
        assert_eq!(del_ack.len(), 1);
        let _ = deliver(del_ack, &mut a, b.config.local_addr, now);
        assert_eq!(a.child_sas().len(), 2);
        assert_eq!(b.child_sas().len(), 2);
        let new_a = a.child_sas().iter().find(|c| c.rekeyed).unwrap();
        assert_ne!(new_a.key_out, old_key, "rekey must produce fresh keys");
        assert!(new_a.rekeyed);
        assert!(a.child_sas().iter().all(|c| c.spi_out != old_spi));
        assert!(b.child_sas().iter().all(|c| c.spi_out != old_spi));
    }

    #[test]
    fn ike_rekey_rotates_keys_and_resets_message_ids() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 1], IKE_PORT));
        establish(&mut a, &mut b, now);
        let old_sk_d = a.keys().unwrap().sk_d.clone();
        let old_spi_i = a.spi_i();
        let old_spi_r = a.spi_r();
        let req = a.rekey_ike(now).unwrap();
        assert_eq!(a.state(), IkeSaState::Rekeying);
        let resp = deliver(req, &mut b, a.config.local_addr, now);
        assert_eq!(resp.len(), 1);
        // The rekey response carries the new SPIr in the SA
        // proposal; the header still carries the old SPIs (§2.18).
        let resp_msg = IkeMessage::decode(&resp[0].payload).unwrap();
        assert_eq!(resp_msg.header.spi_i, old_spi_i);
        assert_eq!(resp_msg.header.spi_r, old_spi_r);
        let del = deliver(resp, &mut a, b.config.local_addr, now);
        assert_eq!(a.state(), IkeSaState::Established);
        assert_eq!(b.state(), IkeSaState::Established);
        assert_ne!(a.keys().unwrap().sk_d, old_sk_d, "rekey must rotate SK_d");
        assert_eq!(a.keys().unwrap(), b.keys().unwrap());
        assert_ne!(a.spi_i(), old_spi_i);
        assert_ne!(a.spi_r(), old_spi_r);
        assert_eq!(a.spi_i(), b.spi_i());
        assert_eq!(a.spi_r(), b.spi_r());
        // The DELETE for the old IKE SA rides on the new SA with
        // message ID 0 (§2.2: IDs reset to zero after rekeying).
        assert_eq!(del.len(), 1);
        let del_msg = IkeMessage::decode(&del[0].payload).unwrap();
        assert_eq!(del_msg.header.message_id, 0);
        let del_ack = deliver(del, &mut b, a.config.local_addr, now);
        assert_eq!(del_ack.len(), 1);
        let _ = deliver(del_ack, &mut a, b.config.local_addr, now);
        // A DPD after the rekey still works (message IDs flow on
        // the new SA).
        let probe = a.dpd(now).unwrap();
        let resp = deliver(probe, &mut b, a.config.local_addr, now);
        assert_eq!(resp.len(), 1);
        let _ = deliver(resp, &mut a, b.config.local_addr, now);
    }

    #[test]
    fn nat_detection_floats_to_4500() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 1], IKE_PORT));
        // The responder sees the initiator's packets from a NAT
        // address, not from 10.0.0.1:500.
        let nat_src = addr([203, 0, 113, 5], 40000);
        let m1 = a.initiate(now).unwrap();
        assert_eq!(m1[0].dst.port(), IKE_PORT);
        let m2 = deliver(m1, &mut b, nat_src, now);
        assert!(b.nat_detected(), "responder must detect the NAT");
        assert_eq!(b.peer_addr().port(), IKE_NAT_T_PORT);
        let m3 = deliver(m2, &mut a, b.config.local_addr, now);
        assert!(a.nat_detected(), "initiator must detect the NAT");
        assert_eq!(a.peer_addr().port(), IKE_NAT_T_PORT);
        // The IKE_AUTH request goes to UDP 4500 with the non-ESP
        // marker (RFC 7296 §2.23).
        assert_eq!(m3[0].dst.port(), IKE_NAT_T_PORT);
        assert_eq!(&m3[0].payload[..4], &[0, 0, 0, 0]);
        let m4 = deliver(m3, &mut b, nat_src, now);
        let m5 = deliver(m4, &mut a, b.config.local_addr, now);
        assert!(m5.is_empty());
        assert_eq!(a.state(), IkeSaState::Established);
        assert_eq!(b.state(), IkeSaState::Established);
    }

    #[test]
    fn retransmit_then_give_up() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let m1 = a.initiate(now).unwrap();
        // No response arrives. The first retransmission is due at
        // +2s and resends the identical datagram (§2.4).
        assert_eq!(a.next_retransmit(), Some(now + RETRANSMIT_INITIAL));
        assert!(a.on_timeout(now + Duration::from_secs(1)).is_empty());
        let r1 = a.on_timeout(now + RETRANSMIT_INITIAL);
        assert_eq!(r1.len(), 1);
        assert_eq!(r1[0].payload, m1[0].payload);
        // Exponential back-off: 4s, 8s, 16s, 30s, 30s, then give
        // up. (attempts starts at 0; the 6th timeout gives up.)
        let mut resends = 1; // r1 above
        while let Some(deadline) = a.next_retransmit() {
            let r = a.on_timeout(deadline);
            if !r.is_empty() {
                resends += 1;
            }
        }
        assert_eq!(resends, 5, "five retransmissions before giving up");
        assert_eq!(a.state(), IkeSaState::Deleted);
        assert!(a.next_retransmit().is_none());
    }

    #[test]
    fn invalid_ke_payload_retry() {
        let now = Instant::now();
        // Initiator offers only DH group 14; responder only
        // accepts group 15. The responder answers
        // INVALID_KE_PAYLOAD(15) and the initiator retries (§3.4).
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut cfg_b = psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC);
        let mut ike15 = IkeSaConfig::default_ike_proposal();
        ike15.transforms[3].id = DH_GROUP_15;
        cfg_b.ike_proposals = vec![ike15];
        cfg_b.dh_group = DH_GROUP_15;
        let mut b = IkeSa::new_responder(cfg_b, addr([10, 0, 0, 1], IKE_PORT));
        let m1 = a.initiate(now).unwrap();
        let m2 = deliver(m1, &mut b, a.config.local_addr, now);
        assert_eq!(m2.len(), 1);
        let m2_msg = IkeMessage::decode(&m2[0].payload).unwrap();
        assert_eq!(m2_msg.header.exchange, EXCHANGE_IKE_SA_INIT);
        assert!(m2_msg.header.is_response());
        match m2_msg.find(PAYLOAD_NOTIFY) {
            Some(Payload::Notify(n)) => {
                assert_eq!(n.msg_type, NOTIFY_INVALID_KE_PAYLOAD);
                assert_eq!(n.data, DH_GROUP_15.to_be_bytes());
            }
            _ => panic!("expected INVALID_KE_PAYLOAD notify"),
        }
        // The retry (group 15) completes the exchange.
        let m3 = deliver(m2, &mut a, b.config.local_addr, now);
        let m4 = deliver(m3, &mut b, a.config.local_addr, now);
        let m5 = deliver(m4, &mut a, b.config.local_addr, now);
        let m6 = deliver(m5, &mut b, a.config.local_addr, now);
        let m7 = deliver(m6, &mut a, b.config.local_addr, now);
        assert!(m7.is_empty());
        assert_eq!(a.state(), IkeSaState::Established);
        assert_eq!(b.state(), IkeSaState::Established);
        assert_eq!(a.negotiated().unwrap().dh_group, DH_GROUP_15);
    }

    #[test]
    fn delete_exchange() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 1], IKE_PORT));
        establish(&mut a, &mut b, now);
        let req = a.delete(now).unwrap();
        assert_eq!(a.state(), IkeSaState::Deleting);
        let resp = deliver(req, &mut b, a.config.local_addr, now);
        assert_eq!(b.state(), IkeSaState::Deleted);
        assert!(b.child_sas().is_empty());
        let _ = deliver(resp, &mut a, b.config.local_addr, now);
        assert_eq!(a.state(), IkeSaState::Deleted);
    }

    // ------------------------------------------------------------------
    // IKE fragmentation (RFC 7383) and robustness
    // ------------------------------------------------------------------

    /// Shuttle datagrams between two SAs until the queue drains
    /// (or the step cap is hit). `queue` starts as datagrams from
    /// `a` to `b`; the direction alternates each round.
    fn shuttle(a: &mut IkeSa, b: &mut IkeSa, mut queue: Vec<UdpOut>, now: Instant) {
        let mut to_b = true;
        let mut steps = 0;
        while !queue.is_empty() && steps < 200 {
            steps += 1;
            let mut next = Vec::new();
            for d in queue {
                if to_b {
                    next.extend(b.handle(&d.payload, a.config.local_addr, now).expect("handle failed"));
                } else {
                    next.extend(a.handle(&d.payload, b.config.local_addr, now).expect("handle failed"));
                }
            }
            queue = next;
            to_b = !to_b;
        }
        assert!(queue.is_empty(), "shuttle did not converge in {steps} rounds");
    }

    #[test]
    fn fragmentation_end_to_end_large_cert() {
        let now = Instant::now();
        let mut cfg_a = cert_config(true, [10, 0, 0, 1], AUTH_DIGITAL_SIGNATURE, vec![HASH_SHA256]);
        let mut cfg_b = cert_config(false, [10, 0, 0, 2], AUTH_DIGITAL_SIGNATURE, vec![HASH_SHA256]);
        // 2000-byte CERTs force both IKE_AUTH messages far over
        // the 256-byte fragment cap (RFC 7383).
        cfg_a.local_cert = Some(vec![0x30; 2000]);
        cfg_b.local_cert = Some(vec![0x31; 2000]);
        cfg_a.fragmentation = true;
        cfg_b.fragmentation = true;
        cfg_a.max_frag_bytes = 256;
        cfg_b.max_frag_bytes = 256;
        let mut a = IkeSa::new_initiator(cfg_a, addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(cfg_b, addr([10, 0, 0, 1], IKE_PORT));
        a.set_signer(Box::new(TestCertSigner {
            used_hashes: Arc::new(Mutex::new(Vec::new())),
        }));
        a.set_verifier(Box::new(TestCertVerifier));
        b.set_signer(Box::new(TestCertSigner {
            used_hashes: Arc::new(Mutex::new(Vec::new())),
        }));
        b.set_verifier(Box::new(TestCertVerifier));
        let m1 = a.initiate(now).unwrap();
        let m2 = deliver(m1, &mut b, a.config.local_addr, now);
        assert_eq!(m2.len(), 1, "SA_INIT is small; no fragments there");
        let m3 = deliver(m2, &mut a, b.config.local_addr, now);
        assert!(m3.len() > 1, "IKE_AUTH request must fragment at 256 bytes");
        // Each fragment datagram is one 256-byte chunk of the
        // encrypted message re-encrypted inside an SK payload:
        // 28 (header) + 4 (SK header) + 16 (IV) + <=272 (padded
        // SKF) + 16 (ICV) = <= 336 bytes.
        assert!(
            m3.iter().all(|d| d.payload.len() <= 400),
            "no fragment may exceed the cap plus one SK envelope"
        );
        shuttle(&mut a, &mut b, m3, now);
        assert_eq!(a.state(), IkeSaState::Established);
        assert_eq!(b.state(), IkeSaState::Established);
        assert_eq!(a.keys().unwrap(), b.keys().unwrap());
        assert_eq!(a.child_sas().len(), 1);
        assert_eq!(b.child_sas().len(), 1);
    }

    #[test]
    fn fragmentation_out_of_order_and_duplicate() {
        let now = Instant::now();
        let mut cfg_a = psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC);
        let mut cfg_b = psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC);
        cfg_a.fragmentation = true;
        cfg_b.fragmentation = true;
        cfg_a.max_frag_bytes = 64;
        cfg_b.max_frag_bytes = 64;
        // A big CERT is not needed: the AUTH request (~250 bytes
        // with the SA/TS payloads) already exceeds 64 bytes.
        cfg_a.local_cert = Some(vec![0x30; 300]);
        cfg_b.local_cert = Some(vec![0x31; 300]);
        let mut a = IkeSa::new_initiator(cfg_a, addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(cfg_b, addr([10, 0, 0, 1], IKE_PORT));
        let m1 = a.initiate(now).unwrap();
        let m2 = deliver(m1, &mut b, a.config.local_addr, now);
        let mut frags = deliver(m2, &mut a, b.config.local_addr, now);
        assert!(frags.len() > 2, "AUTH request must split into several fragments");
        // Deliver out of order, with the first fragment duplicated:
        // the reassembler must still complete (RFC 7383 §2.5.2).
        let dup = frags[0].clone();
        frags.reverse();
        frags.push(dup);
        let mut out = Vec::new();
        for d in frags {
            out.extend(b.handle(&d.payload, a.config.local_addr, now).expect("fragment handle failed"));
        }
        assert!(!out.is_empty(), "completion must produce the AUTH response");
        // `out` travels from b back to a: shuttle with the roles
        // swapped so the first round delivers to a.
        shuttle(&mut b, &mut a, out, now);
        assert_eq!(a.state(), IkeSaState::Established);
        assert_eq!(b.state(), IkeSaState::Established);
    }

    #[test]
    fn duplicate_sa_init_request_replays_cached_response() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 1], IKE_PORT));
        let m1 = a.initiate(now).unwrap();
        let m2 = deliver(m1.clone(), &mut b, a.config.local_addr, now);
        // The initiator's retransmission of SA_INIT (same message
        // ID 0) must get the cached response, not a fresh SA.
        let replay = b.handle(&m1[0].payload, a.config.local_addr, now).unwrap();
        assert_eq!(replay.len(), 1);
        assert_eq!(replay[0].payload, m2[0].payload);
        let m3 = deliver(m2, &mut a, b.config.local_addr, now);
        let m4 = deliver(m3, &mut b, a.config.local_addr, now);
        let m5 = deliver(m4, &mut a, b.config.local_addr, now);
        assert!(m5.is_empty());
        assert_eq!(a.state(), IkeSaState::Established);
    }

    #[test]
    fn malformed_messages_are_rejected() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 1], IKE_PORT));
        assert!(b.handle(&[], a.config.local_addr, now).is_err());
        assert!(b.handle(&[0u8; 10], a.config.local_addr, now).is_err());
        let m1 = a.initiate(now).unwrap();
        // Truncated SA_INIT.
        assert!(b.handle(&m1[0].payload[..20], a.config.local_addr, now).is_err());
        // Lying length in the header.
        let mut lying = m1[0].payload.clone();
        lying[24..28].copy_from_slice(&9999u32.to_be_bytes());
        assert!(b.handle(&lying, a.config.local_addr, now).is_err());
        // Unknown exchange type (valid header otherwise).
        let mut bad_ex = m1[0].payload.clone();
        bad_ex[18] = 99;
        assert!(b.handle(&bad_ex, a.config.local_addr, now).is_err());
        // A response with a message ID that matches no
        // outstanding request must be rejected (§2.2).
        let m2 = deliver(m1, &mut b, a.config.local_addr, now);
        let mut wrong_id = m2[0].payload.clone();
        wrong_id[20..24].copy_from_slice(&7u32.to_be_bytes());
        assert!(a.handle(&wrong_id, b.config.local_addr, now).is_err());
        // The real response completes SA_INIT normally — and
        // the initiator immediately sends IKE_AUTH, so the state
        // is AuthSent (not SaInitSent) after delivery.
        let _ = deliver(m2, &mut a, b.config.local_addr, now);
        assert_eq!(a.state(), IkeSaState::AuthSent);
    }

    #[test]
    fn unencrypted_informational_rejected_once_sa_exists() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC), addr([10, 0, 0, 1], IKE_PORT));
        establish(&mut a, &mut b, now);
        // A plaintext INFORMATIONAL (no SK payload) after the SA
        // exists must be rejected (RFC 7296 §2.21). Message ID 2
        // is the next expected request ID here (the IKE_AUTH
        // request was ID 1), so the rejection is the missing SK
        // payload, not a message-ID mismatch.
        let plain = IkeMessage {
            header: IkeHeader {
                spi_i: b.spi_i(),
                spi_r: b.spi_r(),
                next_payload: PAYLOAD_NONE,
                version: IKE_VERSION,
                exchange: EXCHANGE_INFORMATIONAL,
                flags: 0,
                message_id: 2,
                length: 0,
            },
            payloads: vec![],
        };
        let bytes = plain.encode().unwrap();
        assert!(b.handle(&bytes, a.config.local_addr, now).is_err());
    }

    #[test]
    fn ke_private_round_trip_modp_and_ecp() {
        // MODP 14 and ECP 19/20: two generated values agree on
        // the shared secret; a group nobody supports is refused.
        for group in [DH_GROUP_14, DH_GROUP_19, DH_GROUP_20] {
            let priv_a = ke_generate(group).unwrap();
            let priv_b = ke_generate(group).unwrap();
            let pub_a = ke_public(&priv_a).unwrap();
            let pub_b = ke_public(&priv_b).unwrap();
            let shared_ab = ke_shared(&priv_a, &pub_b).unwrap();
            let shared_ba = ke_shared(&priv_b, &pub_a).unwrap();
            assert_eq!(shared_ab, shared_ba, "group {group} must agree");
            assert!(!shared_ab.iter().all(|b| *b == 0));
            // Public-value lengths are the RFC sizes, and the
            // shared secret is the same width for MODP (the raw
            // `g^ir` value, fixed-width) and one coordinate wide
            // for ECP (the x-coordinate, RFC 4753 §3.2).
            let (pub_len, secret_len) = match group {
                DH_GROUP_14 => (256, 256),
                DH_GROUP_19 => (64, 32),
                DH_GROUP_20 => (96, 48),
                _ => unreachable!(),
            };
            assert_eq!(pub_a.len(), pub_len, "group {group} KE length");
            assert_eq!(shared_ab.len(), secret_len, "group {group} secret length");
        }
        assert!(ke_generate(5).is_err());
        assert!(ke_generate(21).is_err());
        assert!(!ke_group_supported(5));
        assert!(ke_group_supported(14));
        assert!(ke_group_supported(19));
        assert!(ke_group_supported(20));
        // ECP with a truncated peer value is refused, never
        // truncated into a point.
        let priv_a = ke_generate(DH_GROUP_19).unwrap();
        assert!(ke_shared(&priv_a, &[0u8; 10]).is_err());
        assert!(ke_shared(&priv_a, &[0u8; 64]).is_err(), "all-zero point is not on the curve");
    }

    #[test]
    fn ecp_group19_handshake_establishes_psk() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config_group(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC, DH_GROUP_19), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config_group(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC, DH_GROUP_19), addr([10, 0, 0, 1], IKE_PORT));
        establish(&mut a, &mut b, now);
        assert_eq!(a.negotiated().unwrap().dh_group, DH_GROUP_19);
        assert_eq!(b.negotiated().unwrap().dh_group, DH_GROUP_19);
        assert_eq!(a.keys().unwrap(), b.keys().unwrap());
        assert_eq!(a.child_sas().len(), 1);
        assert_eq!(b.child_sas().len(), 1);
        // The CHILD SA keys agree in both directions.
        assert_eq!(a.child_sas()[0].key_out, b.child_sas()[0].key_in);
        assert_eq!(a.child_sas()[0].key_in, b.child_sas()[0].key_out);
    }

    #[test]
    fn ecp_group20_handshake_and_child_rekey() {
        let now = Instant::now();
        let mut a = IkeSa::new_initiator(psk_config_group(true, [10, 0, 0, 1], AUTH_SHARED_KEY_MIC, DH_GROUP_20), addr([10, 0, 0, 2], IKE_PORT));
        let mut b = IkeSa::new_responder(psk_config_group(false, [10, 0, 0, 2], AUTH_SHARED_KEY_MIC, DH_GROUP_20), addr([10, 0, 0, 1], IKE_PORT));
        establish(&mut a, &mut b, now);
        assert_eq!(a.negotiated().unwrap().dh_group, DH_GROUP_20);
        assert_eq!(a.keys().unwrap(), b.keys().unwrap());
        // A second CHILD SA via CREATE_CHILD_SA with PFS KE
        // (group 20 on both sides).
        let req = a.create_child_sa(now).unwrap();
        let resp = deliver(req, &mut b, a.config.local_addr, now);
        assert_eq!(resp.len(), 1);
        let done = deliver(resp, &mut a, b.config.local_addr, now);
        assert!(done.is_empty());
        assert_eq!(a.child_sas().len(), 2);
        assert_eq!(b.child_sas().len(), 2);
        assert_eq!(a.child_sas()[1].key_out, b.child_sas()[1].key_in);
        // Rekey it: fresh keys, old SPI gone.
        let old_spi = a.child_sas()[1].spi_out;
        let old_key = a.child_sas()[1].key_out.clone();
        let req = a.rekey_child(old_spi, now).unwrap();
        let resp = deliver(req, &mut b, a.config.local_addr, now);
        let del = deliver(resp, &mut a, b.config.local_addr, now);
        assert_eq!(del.len(), 1, "rekey sends a DELETE for the old CHILD SA");
        let del_ack = deliver(del, &mut b, a.config.local_addr, now);
        assert_eq!(del_ack.len(), 1);
        let _ = deliver(del_ack, &mut a, b.config.local_addr, now);
        assert_eq!(a.child_sas().len(), 2);
        assert_eq!(b.child_sas().len(), 2);
        let new_a = a.child_sas().iter().find(|c| c.rekeyed).unwrap();
        assert_ne!(new_a.key_out, old_key, "rekey must produce fresh keys");
        assert!(a.child_sas().iter().all(|c| c.spi_out != old_spi));
        // IKE rekey also works over ECP.
        let old_sk_d = a.keys().unwrap().sk_d.clone();
        let req = a.rekey_ike(now).unwrap();
        let resp = deliver(req, &mut b, a.config.local_addr, now);
        let del = deliver(resp, &mut a, b.config.local_addr, now);
        assert_eq!(a.state(), IkeSaState::Established);
        assert_ne!(a.keys().unwrap().sk_d, old_sk_d, "IKE rekey must rotate SK_d");
        assert_eq!(a.keys().unwrap(), b.keys().unwrap());
        let _ = del;
    }
}
