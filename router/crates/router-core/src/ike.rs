//! IKEv2 (RFC 7296) message codec: header, generic payload header,
//! and encoders/decoders for every payload type the router negotiates.
//! Pure Rust, no crates; errors are `&'static str`, never panics on
//! malformed input (strict length checks everywhere).
//!
//! References:
//! - RFC 7296 (IKEv2): §3.1 IKE header, §3.2 generic payload header
//!   and payload-type registry, §3.3 SA / proposals / transforms,
//!   §3.4 KE, §3.5 ID, §3.6 CERT, §3.7 CERTREQ, §3.8 AUTH, §3.9
//!   Nonce, §3.10 Notify, §3.11 Delete, §3.12 Vendor ID, §3.13
//!   Traffic Selectors, §3.14 Encrypted (SK), §3.15 Configuration
//!   (CP), §3.16 EAP, §2.23 NAT detection, §2.5 critical payloads.
//! - RFC 7383 (IKEv2 fragmentation): §2.5.3 SKF payload.
//! - RFC 5282 (AES-GCM in IKEv2): transform IDs 18/19/20.
//! - RFC 4868 (HMAC-SHA-256-128 etc.): INTEG transform IDs.
//!
//! W1 interfaces used by the companion state machine (verified
//! against the delivered tree, 2026-12-03): `crate::bignum::BigUint`,
//! `crate::dh::DhGroup` (`generate_private() -> Result<BigUint>`,
//! `public_key_bytes()`, `shared_secret()`), `crate::prf::{prf, prf_plus}`,
//! `crate::sha::hmac_sha256` (there is NO `crate::hmac` module),
//! `crate::gcm::{encrypt, decrypt}`. This file itself only needs
//! [`crate::sha::sha1`] (NAT-D hashes, §2.23).
//!
//! NOTE: RFC 7296 publishes no full-message hex test vectors, so
//! codec tests are encode->decode round-trips for every payload,
//! structural checks, and malformed-input rejection. Crypto
//! known-answer vectors live in the modules that own the crypto
//! (`aes`, `sha`, W1's `prf`/`dh`/`gcm`).

use crate::sha::sha1;

/// Result type used across this module: plain error strings, matching
/// the rest of `router-core` (e.g. `aes`, `sha`).
pub type IkeResult<T> = Result<T, &'static str>;

// ---------------------------------------------------------------------------
// Payload types (RFC 7296 §3.2)
// ---------------------------------------------------------------------------

/// No next payload (end of the payload chain).
pub const PAYLOAD_NONE: u8 = 0;
/// Security Association (RFC 7296 §3.3).
pub const PAYLOAD_SA: u8 = 33;
/// Key Exchange (RFC 7296 §3.4).
pub const PAYLOAD_KE: u8 = 34;
/// Identification - Initiator (RFC 7296 §3.5).
pub const PAYLOAD_IDI: u8 = 35;
/// Identification - Responder (RFC 7296 §3.5).
pub const PAYLOAD_IDR: u8 = 36;
/// Certificate (RFC 7296 §3.6).
pub const PAYLOAD_CERT: u8 = 37;
/// Certificate Request (RFC 7296 §3.7).
pub const PAYLOAD_CERTREQ: u8 = 38;
/// Authentication (RFC 7296 §3.8).
pub const PAYLOAD_AUTH: u8 = 39;
/// Nonce — one type for both Ni and Nr; role is contextual
/// (RFC 7296 §3.9).
pub const PAYLOAD_NONCE: u8 = 40;
/// Notify (RFC 7296 §3.10).
pub const PAYLOAD_NOTIFY: u8 = 41;
/// Delete (RFC 7296 §3.11).
pub const PAYLOAD_DELETE: u8 = 42;
/// Vendor ID (RFC 7296 §3.12).
pub const PAYLOAD_VID: u8 = 43;
/// Traffic Selector - Initiator (RFC 7296 §3.13).
pub const PAYLOAD_TSI: u8 = 44;
/// Traffic Selector - Responder (RFC 7296 §3.13).
pub const PAYLOAD_TSR: u8 = 45;
/// Encrypted and Authenticated (RFC 7296 §3.14).
pub const PAYLOAD_SK: u8 = 46;
/// Configuration (RFC 7296 §3.15).
pub const PAYLOAD_CP: u8 = 47;
/// Extensible Authentication (RFC 7296 §3.16).
pub const PAYLOAD_EAP: u8 = 48;
/// Encrypted Fragment (RFC 7383 §2.5.3).
pub const PAYLOAD_SKF: u8 = 49;

// ---------------------------------------------------------------------------
// Exchange types (RFC 7296 §3.2) and header flags (§3.1)
// ---------------------------------------------------------------------------

/// IKE_SA_INIT exchange (RFC 7296 §3.2).
pub const EXCHANGE_IKE_SA_INIT: u8 = 34;
/// IKE_AUTH exchange (RFC 7296 §3.2).
pub const EXCHANGE_IKE_AUTH: u8 = 35;
/// CREATE_CHILD_SA exchange (RFC 7296 §3.2).
pub const EXCHANGE_CREATE_CHILD_SA: u8 = 36;
/// INFORMATIONAL exchange (RFC 7296 §3.2).
pub const EXCHANGE_INFORMATIONAL: u8 = 37;
/// IKE_SESSION_RESUME exchange (RFC 7296 §3.2).
pub const EXCHANGE_IKE_SESSION_RESUME: u8 = 38;

/// IKE header length in bytes (RFC 7296 §3.1).
pub const IKE_HEADER_LEN: usize = 28;
/// Generic payload header length in bytes (RFC 7296 §3.2).
pub const PAYLOAD_HEADER_LEN: usize = 4;
/// IKE version byte: major 2, minor 0 (RFC 7296 §3.1).
pub const IKE_VERSION: u8 = 0x20;
/// IKE UDP port (RFC 7296 §2.1).
pub const IKE_PORT: u16 = 500;
/// IKE NAT-T UDP port (RFC 7296 §2.23).
pub const IKE_NAT_T_PORT: u16 = 4500;

/// Header flag: this message is a response (RFC 7296 §3.1).
pub const FLAG_RESPONSE: u8 = 0x20;
/// Header flag: sender can use a higher major version (RFC 7296 §3.1).
pub const FLAG_VERSION: u8 = 0x10;
/// Header flag: sender is the original initiator (RFC 7296 §3.1).
pub const FLAG_INITIATOR: u8 = 0x08;
/// Generic payload header flag: critical payload (RFC 7296 §3.2).
pub const FLAG_CRITICAL: u8 = 0x80;

// ---------------------------------------------------------------------------
// Transform types (RFC 7296 §3.3) and transform IDs
// ---------------------------------------------------------------------------

/// Transform type: Encryption Algorithm (RFC 7296 §3.3).
pub const TRANSFORM_ENCR: u8 = 1;
/// Transform type: Pseudorandom Function (RFC 7296 §3.3).
pub const TRANSFORM_PRF: u8 = 2;
/// Transform type: Integrity Algorithm (RFC 7296 §3.3).
pub const TRANSFORM_INTEG: u8 = 3;
/// Transform type: Diffie-Hellman Group (RFC 7296 §3.3).
pub const TRANSFORM_DH: u8 = 4;
/// Transform type: Extended Sequence Numbers (RFC 7296 §3.3).
pub const TRANSFORM_ESN: u8 = 5;

/// ENCR: AES-CBC, 128-bit key (RFC 7296 §3.3.2).
pub const ENCR_AES_CBC_128: u16 = 12;
/// ENCR: AES-CBC, 256-bit key is the same transform ID with a
/// Key Length attribute of 256 (RFC 7296 §3.3.2 / §3.3.5).
pub const ENCR_AES_CBC: u16 = 12;
/// ENCR: AES-GCM with an 8-octet ICV (RFC 5282 §3).
pub const ENCR_AES_GCM_8: u16 = 18;
/// ENCR: AES-GCM with a 12-octet ICV (RFC 5282 §3).
pub const ENCR_AES_GCM_12: u16 = 19;
/// ENCR: AES-GCM with a 16-octet ICV (RFC 5282 §3).
pub const ENCR_AES_GCM_16: u16 = 20;
/// ENCR: no encryption (RFC 7296 §3.3.2). Never negotiated here.
pub const ENCR_NULL: u16 = 11;

/// PRF: HMAC-SHA-256 (RFC 7296 §3.3.2). The only PRF this router
/// negotiates; anything else is rejected honestly.
pub const PRF_HMAC_SHA256: u16 = 5;
/// PRF: HMAC-SHA-1 (RFC 7296 §3.3.2). Recognised, never offered.
pub const PRF_HMAC_SHA1: u16 = 2;

/// INTEG: none — valid only with AEAD ciphers (RFC 7296 §3.3.2).
pub const INTEG_NONE: u16 = 0;
/// INTEG: HMAC-SHA-256-128, 16-octet ICV (RFC 4868 §3).
pub const INTEG_HMAC_SHA256_128: u16 = 12;
/// INTEG: HMAC-SHA-384-192, 24-octet ICV (RFC 4868 §3).
pub const INTEG_HMAC_SHA384_192: u16 = 13;
/// INTEG: HMAC-SHA-512-256, 32-octet ICV (RFC 4868 §3).
pub const INTEG_HMAC_SHA512_256: u16 = 14;

/// DH: 2048-bit MODP (RFC 3526 §3, RFC 7296 §3.3.2).
pub const DH_GROUP_14: u16 = 14;
/// DH: 3072-bit MODP (RFC 3526 §4).
pub const DH_GROUP_15: u16 = 15;
/// DH: 4096-bit MODP (RFC 3526 §5).
pub const DH_GROUP_16: u16 = 16;
/// DH: 256-bit ECP (RFC 5903 §3.1). Only if W1 delivers it.
pub const DH_GROUP_19: u16 = 19;
/// DH: 384-bit ECP (RFC 5903 §3.2). Only if W1 delivers it.
pub const DH_GROUP_20: u16 = 20;

/// Transform attribute type: Key Length in bits (RFC 7296 §3.3.5).
pub const ATTR_KEY_LENGTH: u16 = 14;

// ---------------------------------------------------------------------------
// Notify message types (RFC 7296 §3.10)
// ---------------------------------------------------------------------------

/// Notify: unsupported critical payload (RFC 7296 §3.10).
pub const NOTIFY_UNSUPPORTED_CRITICAL_PAYLOAD: u16 = 1;
/// Notify: invalid IKE SPI (RFC 7296 §3.10).
pub const NOTIFY_INVALID_IKE_SPI: u16 = 4;
/// Notify: invalid major version (RFC 7296 §3.10).
pub const NOTIFY_INVALID_MAJOR_VERSION: u16 = 5;
/// Notify: invalid syntax (RFC 7296 §3.10).
pub const NOTIFY_INVALID_SYNTAX: u16 = 7;
/// Notify: invalid message ID (RFC 7296 §3.10).
pub const NOTIFY_INVALID_MESSAGE_ID: u16 = 9;
/// Notify: no proposal chosen (RFC 7296 §3.10).
pub const NOTIFY_NO_PROPOSAL_CHOSEN: u16 = 14;
/// Notify: invalid KE payload (RFC 7296 §3.10).
pub const NOTIFY_INVALID_KE_PAYLOAD: u16 = 17;
/// Notify: authentication failed (RFC 7296 §3.10).
pub const NOTIFY_AUTHENTICATION_FAILED: u16 = 24;
/// Notify: TS unacceptable (RFC 7296 §3.10).
pub const NOTIFY_TS_UNACCEPTABLE: u16 = 38;
/// Notify: CHILD_SA not found (RFC 7296 §3.10).
pub const NOTIFY_CHILD_SA_NOT_FOUND: u16 = 44;
/// Notify: NAT detection, source IP (RFC 7296 §2.23 / §3.10).
pub const NOTIFY_NAT_DETECTION_SOURCE_IP: u16 = 16388;
/// Notify: NAT detection, destination IP (RFC 7296 §2.23 / §3.10).
pub const NOTIFY_NAT_DETECTION_DESTINATION_IP: u16 = 16389;
/// Notify: cookie (RFC 7296 §2.6 / §3.10).
pub const NOTIFY_COOKIE: u16 = 16390;
/// Notify: IKEv2 fragmentation supported (RFC 7383 §2.5.2).
pub const NOTIFY_IKEV2_FRAGMENTATION_SUPPORTED: u16 = 16430;
/// Notify: rekey SA (RFC 7296 §3.10).
pub const NOTIFY_REKEY_SA: u16 = 16393;
/// Notify: signature hash algorithms (RFC 7427 §4). NOTE: the
/// interop research report cites this as 16430 — that is wrong:
/// 16430 is IKEV2_FRAGMENTATION_SUPPORTED (RFC 7383). RFC 7427
/// §4 and §7 assign SIGNATURE_HASH_ALGORITHMS = 16431, verified
/// against the RFC text itself.
pub const NOTIFY_SIGNATURE_HASH_ALGORITHMS: u16 = 16431;

// ---------------------------------------------------------------------------
// Signature hash algorithms (RFC 7427 §7) and AlgorithmIdentifiers
// (RFC 7427 Appendix A)
// ---------------------------------------------------------------------------

/// Signature hash algorithm: SHA-1 (RFC 7427 §7).
pub const HASH_SHA1: u16 = 1;
/// Signature hash algorithm: SHA-256 (RFC 7427 §7).
pub const HASH_SHA256: u16 = 2;
/// Signature hash algorithm: SHA-384 (RFC 7427 §7).
pub const HASH_SHA384: u16 = 3;
/// Signature hash algorithm: SHA-512 (RFC 7427 §7).
pub const HASH_SHA512: u16 = 4;

/// DER AlgorithmIdentifier for sha1WithRSAEncryption
/// (OID 1.2.840.113549.1.1.5, RFC 7427 App. A.1.1).
pub const ALG_ID_SHA1_RSA: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00,
];
/// DER AlgorithmIdentifier for sha256WithRSAEncryption
/// (OID 1.2.840.113549.1.1.11, RFC 7427 App. A.1.2).
pub const ALG_ID_SHA256_RSA: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
];
/// DER AlgorithmIdentifier for sha384WithRSAEncryption
/// (OID 1.2.840.113549.1.1.12, RFC 7427 App. A.1.3).
pub const ALG_ID_SHA384_RSA: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c, 0x05, 0x00,
];
/// DER AlgorithmIdentifier for sha512WithRSAEncryption
/// (OID 1.2.840.113549.1.1.13, RFC 7427 App. A.1.4).
pub const ALG_ID_SHA512_RSA: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d, 0x05, 0x00,
];

/// AlgorithmIdentifier for an RSA signature with the given hash
/// (RFC 7427 App. A.1). Returns `None` for unknown hashes.
/// (ECDSA/PSS identifiers live with W3's signer; RSA is the only
/// key type this state machine negotiates.)
pub fn rsa_alg_id_for_hash(hash_alg: u16) -> Option<&'static [u8]> {
    match hash_alg {
        HASH_SHA1 => Some(ALG_ID_SHA1_RSA),
        HASH_SHA256 => Some(ALG_ID_SHA256_RSA),
        HASH_SHA384 => Some(ALG_ID_SHA384_RSA),
        HASH_SHA512 => Some(ALG_ID_SHA512_RSA),
        _ => None,
    }
}

/// Hash algorithm for an RSA AlgorithmIdentifier blob
/// (RFC 7427 App. A.1). Returns `None` for unknown identifiers.
pub fn hash_for_rsa_alg_id(alg_id: &[u8]) -> Option<u16> {
    match alg_id {
        ALG_ID_SHA1_RSA => Some(HASH_SHA1),
        ALG_ID_SHA256_RSA => Some(HASH_SHA256),
        ALG_ID_SHA384_RSA => Some(HASH_SHA384),
        ALG_ID_SHA512_RSA => Some(HASH_SHA512),
        _ => None,
    }
}

/// Encode the Notification Data of a SIGNATURE_HASH_ALGORITHMS
/// notify (RFC 7427 §4): a list of 16-bit hash identifiers, no
/// padding between them.
pub fn encode_sig_hash_algs(algs: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(algs.len() * 2);
    for a in algs {
        out.extend_from_slice(&a.to_be_bytes());
    }
    out
}

/// Decode the Notification Data of a SIGNATURE_HASH_ALGORITHMS
/// notify (RFC 7427 §4). Rejects odd-length data.
pub fn decode_sig_hash_algs(data: &[u8]) -> IkeResult<Vec<u16>> {
    if !data.len().is_multiple_of(2) {
        return Err("SIGNATURE_HASH_ALGORITHMS: odd-length data");
    }
    let mut out = Vec::with_capacity(data.len() / 2);
    for chunk in data.as_chunks::<2>().0 {
        out.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    Ok(out)
}

/// Encode method-14 (RFC 7427 §3) Authentication Data: a 1-octet
/// ASN.1 length, the AlgorithmIdentifier object, then the raw
/// signature value.
pub fn encode_digital_signature_auth(alg_id: &[u8], signature: &[u8]) -> IkeResult<Vec<u8>> {
    if alg_id.len() > u8::MAX as usize {
        return Err("digital signature AUTH: AlgorithmIdentifier too long");
    }
    let mut out = Vec::with_capacity(1 + alg_id.len() + signature.len());
    out.push(alg_id.len() as u8);
    out.extend_from_slice(alg_id);
    out.extend_from_slice(signature);
    Ok(out)
}

/// Decode method-14 (RFC 7427 §3) Authentication Data into
/// (AlgorithmIdentifier, signature value).
pub fn decode_digital_signature_auth(data: &[u8]) -> IkeResult<(&[u8], &[u8])> {
    if data.is_empty() {
        return Err("digital signature AUTH: empty");
    }
    let len = data[0] as usize;
    if data.len() < 1 + len || len == 0 {
        return Err("digital signature AUTH: AlgorithmIdentifier truncated");
    }
    Ok((&data[1..1 + len], &data[1 + len..]))
}

// ---------------------------------------------------------------------------
// AUTH methods, ID types, TS types, CERT encodings, CP types
// (RFC 7296 §3.8, §3.5, §3.13, §3.6, §3.15)
// ---------------------------------------------------------------------------

/// AUTH method: RSA digital signature (RFC 7296 §3.8).
pub const AUTH_RSA_SIG: u8 = 1;
/// AUTH method: shared-key message integrity code, i.e. PSK
/// (RFC 7296 §3.8).
pub const AUTH_SHARED_KEY_MIC: u8 = 2;
/// AUTH method: ECDSA with SHA-256 on P-256 (RFC 7296 §3.8).
pub const AUTH_ECDSA_SHA256_P256: u8 = 9;
/// AUTH method: digital signature, generic (RFC 7296 §3.8).
pub const AUTH_DIGITAL_SIGNATURE: u8 = 14;

/// ID type: IPv4 address (RFC 7296 §3.5).
pub const ID_IPV4_ADDR: u8 = 1;
/// ID type: fully qualified domain name (RFC 7296 §3.5).
pub const ID_FQDN: u8 = 2;
/// ID type: RFC 822 email address (RFC 7296 §3.5).
pub const ID_RFC822_ADDR: u8 = 3;
/// ID type: IPv6 address (RFC 7296 §3.5).
pub const ID_IPV6_ADDR: u8 = 5;
/// ID type: DER-encoded ASN.1 distinguished name (RFC 7296 §3.5).
pub const ID_DER_ASN1_DN: u8 = 9;
/// ID type: key ID, opaque bytes (RFC 7296 §3.5).
pub const ID_KEY_ID: u8 = 11;

/// TS type: IPv4 address range (RFC 7296 §3.13).
pub const TS_IPV4_ADDR_RANGE: u8 = 7;
/// TS type: IPv6 address range (RFC 7296 §3.13).
pub const TS_IPV6_ADDR_RANGE: u8 = 8;

/// CERT encoding: X.509 certificate, signature form (RFC 7296 §3.6).
pub const CERT_X509_SIG: u8 = 4;
/// CERT encoding: hash and URL of an X.509 certificate (RFC 7296 §3.6).
pub const CERT_HASH_AND_URL_X509: u8 = 12;

/// CP type: configuration request (RFC 7296 §3.15).
pub const CP_CFG_REQUEST: u8 = 1;
/// CP type: configuration reply (RFC 7296 §3.15).
pub const CP_CFG_REPLY: u8 = 2;
/// CP type: configuration set (RFC 7296 §3.15).
pub const CP_CFG_SET: u8 = 3;
/// CP type: configuration acknowledgement (RFC 7296 §3.15).
pub const CP_CFG_ACK: u8 = 4;

/// CP attribute: internal IPv4 address (RFC 7296 §3.15.1).
pub const CP_ATTR_INTERNAL_IP4_ADDRESS: u16 = 1;
/// CP attribute: internal IPv6 address (RFC 7296 §3.15.1).
pub const CP_ATTR_INTERNAL_IP6_ADDRESS: u16 = 5;
/// CP attribute: internal IPv4 DNS (RFC 7296 §3.15.1).
pub const CP_ATTR_INTERNAL_IP4_DNS: u16 = 3;

/// Protocol IDs (RFC 7296 §3.3): IKE = 1, ESP = 3.
pub const PROTO_IKE: u8 = 1;
/// Protocol ID for ESP (RFC 7296 §3.3).
pub const PROTO_ESP: u8 = 3;

// ---------------------------------------------------------------------------
// IKE header (RFC 7296 §3.1)
// ---------------------------------------------------------------------------

/// The 28-byte IKE header (RFC 7296 §3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IkeHeader {
    /// Initiator SPI (8 bytes; zero in the first IKE_SA_INIT request
    /// only when the responder has not yet assigned one — in practice
    /// the initiator always picks a random non-zero SPIi).
    pub spi_i: [u8; 8],
    /// Responder SPI (8 bytes; zero until the responder assigns it).
    pub spi_r: [u8; 8],
    /// Type of the first payload that follows the header.
    pub next_payload: u8,
    /// IKE version byte (0x20 = IKEv2.0).
    pub version: u8,
    /// Exchange type (34 IKE_SA_INIT, 35 IKE_AUTH, ...).
    pub exchange: u8,
    /// Flags: Response (0x20), Version (0x10), Initiator (0x08).
    pub flags: u8,
    /// Message ID; each side keeps its own counter (RFC 7296 §2.2).
    pub message_id: u32,
    /// Total message length in bytes, header included.
    pub length: u32,
}

impl IkeHeader {
    /// Encode the header into exactly 28 bytes (RFC 7296 §3.1).
    pub fn encode(&self) -> [u8; IKE_HEADER_LEN] {
        let mut out = [0u8; IKE_HEADER_LEN];
        out[0..8].copy_from_slice(&self.spi_i);
        out[8..16].copy_from_slice(&self.spi_r);
        out[16] = self.next_payload;
        out[17] = self.version;
        out[18] = self.exchange;
        out[19] = self.flags;
        out[20..24].copy_from_slice(&self.message_id.to_be_bytes());
        out[24..28].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    /// Decode a header from the first 28 bytes of `data`
    /// (RFC 7296 §3.1). Rejects truncated input and a non-IKEv2
    /// major version.
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.len() < IKE_HEADER_LEN {
            return Err("IKE header: truncated (need 28 bytes)");
        }
        let version = data[17];
        if version >> 4 != 2 {
            return Err("IKE header: unsupported major version (not IKEv2)");
        }
        let mut spi_i = [0u8; 8];
        let mut spi_r = [0u8; 8];
        spi_i.copy_from_slice(&data[0..8]);
        spi_r.copy_from_slice(&data[8..16]);
        Ok(IkeHeader {
            spi_i,
            spi_r,
            next_payload: data[16],
            version,
            exchange: data[18],
            flags: data[19],
            message_id: u32::from_be_bytes([data[20], data[21], data[22], data[23]]),
            length: u32::from_be_bytes([data[24], data[25], data[26], data[27]]),
        })
    }

    /// True when the Response flag is set (RFC 7296 §3.1).
    pub fn is_response(&self) -> bool {
        self.flags & FLAG_RESPONSE != 0
    }

    /// True when the Initiator flag is set (RFC 7296 §3.1).
    pub fn is_initiator(&self) -> bool {
        self.flags & FLAG_INITIATOR != 0
    }
}

// ---------------------------------------------------------------------------
// Generic payload header helpers (RFC 7296 §3.2)
// ---------------------------------------------------------------------------

/// Encode a generic payload header (RFC 7296 §3.2): next payload,
/// flags (critical bit 0x80), payload length including the header.
pub fn encode_payload_header(next: u8, critical: bool, total_len: usize) -> IkeResult<[u8; 4]> {
    if total_len > u16::MAX as usize || total_len < PAYLOAD_HEADER_LEN {
        return Err("payload header: length out of range");
    }
    Ok([
        next,
        if critical { FLAG_CRITICAL } else { 0 },
        (total_len >> 8) as u8,
        total_len as u8,
    ])
}

/// Decode a generic payload header (RFC 7296 §3.2). Returns
/// `(next_payload, critical, payload_len)`. Rejects a length
/// smaller than the 4-byte header itself.
pub fn decode_payload_header(data: &[u8]) -> IkeResult<(u8, bool, usize)> {
    if data.len() < PAYLOAD_HEADER_LEN {
        return Err("payload header: truncated (need 4 bytes)");
    }
    let len = u16::from_be_bytes([data[2], data[3]]) as usize;
    if len < PAYLOAD_HEADER_LEN {
        return Err("payload header: length smaller than header");
    }
    Ok((data[0], data[1] & FLAG_CRITICAL != 0, len))
}

/// True when `payload_type` is a type this codec understands
/// (RFC 7296 §3.2). Unknown types are skipped unless critical
/// (§2.5), in which case decoding fails.
pub fn is_known_payload(payload_type: u8) -> bool {
    matches!(
        payload_type,
        PAYLOAD_NONE
            | PAYLOAD_SA
            | PAYLOAD_KE
            | PAYLOAD_IDI
            | PAYLOAD_IDR
            | PAYLOAD_CERT
            | PAYLOAD_CERTREQ
            | PAYLOAD_AUTH
            | PAYLOAD_NONCE
            | PAYLOAD_NOTIFY
            | PAYLOAD_DELETE
            | PAYLOAD_VID
            | PAYLOAD_TSI
            | PAYLOAD_TSR
            | PAYLOAD_SK
            | PAYLOAD_CP
            | PAYLOAD_EAP
            | PAYLOAD_SKF
    )
}

// ---------------------------------------------------------------------------
// SA payload: proposals and transforms (RFC 7296 §3.3)
// ---------------------------------------------------------------------------

/// One transform attribute (RFC 7296 §3.3.5). Bit 15 of the type
/// selects Type/Value (TV, 2-byte inline value) versus Type/Length/
/// Value (TLV, variable value).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransformAttr {
    /// Type/Value form: value fits in 2 bytes (e.g. Key Length).
    Tv { ty: u16, value: u16 },
    /// Type/Length/Value form: arbitrary-length value.
    Tlv { ty: u16, value: Vec<u8> },
}

impl TransformAttr {
    /// Key Length attribute in TV form (RFC 7296 §3.3.5): key
    /// length in bits, e.g. 128 or 256 for AES-CBC.
    pub fn key_length(bits: u16) -> Self {
        TransformAttr::Tv {
            ty: ATTR_KEY_LENGTH,
            value: bits,
        }
    }

    /// Encode one attribute (RFC 7296 §3.3.5).
    pub fn encode(&self) -> Vec<u8> {
        match self {
            TransformAttr::Tv { ty, value } => {
                let mut out = Vec::with_capacity(4);
                out.extend_from_slice(&(ty | 0x8000).to_be_bytes());
                out.extend_from_slice(&value.to_be_bytes());
                out
            }
            TransformAttr::Tlv { ty, value } => {
                let mut out = Vec::with_capacity(4 + value.len());
                out.extend_from_slice(&ty.to_be_bytes());
                out.extend_from_slice(&(value.len() as u16).to_be_bytes());
                out.extend_from_slice(value);
                out
            }
        }
    }

    /// Decode one attribute starting at `data[0]` (RFC 7296 §3.3.5).
    /// Returns the attribute and the bytes consumed.
    pub fn decode(data: &[u8]) -> IkeResult<(Self, usize)> {
        if data.len() < 4 {
            return Err("transform attribute: truncated");
        }
        let raw_ty = u16::from_be_bytes([data[0], data[1]]);
        if raw_ty & 0x8000 != 0 {
            Ok((
                TransformAttr::Tv {
                    ty: raw_ty & 0x7fff,
                    value: u16::from_be_bytes([data[2], data[3]]),
                },
                4,
            ))
        } else {
            let len = u16::from_be_bytes([data[2], data[3]]) as usize;
            if data.len() < 4 + len {
                return Err("transform attribute: TLV value truncated");
            }
            Ok((
                TransformAttr::Tlv {
                    ty: raw_ty,
                    value: data[4..4 + len].to_vec(),
                },
                4 + len,
            ))
        }
    }
}

/// One transform inside a proposal (RFC 7296 §3.3): type
/// (ENCR/PRF/INTEG/DH/ESN), transform ID, and attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transform {
    /// Transform type (1 ENCR, 2 PRF, 3 INTEG, 4 DH, 5 ESN).
    pub ty: u8,
    /// Transform ID (e.g. ENCR_AES_CBC = 12, PRF_HMAC_SHA256 = 5).
    pub id: u16,
    /// Attributes, e.g. Key Length for AES-CBC.
    pub attributes: Vec<TransformAttr>,
}

impl Transform {
    /// Encode one transform (RFC 7296 §3.3). `more` marks whether
    /// another transform follows in the same proposal.
    pub fn encode(&self, more: bool) -> Vec<u8> {
        let mut attrs = Vec::new();
        for a in &self.attributes {
            attrs.extend_from_slice(&a.encode());
        }
        let len = 8 + attrs.len();
        let mut out = Vec::with_capacity(len);
        out.push(if more { 1 } else { 0 });
        out.push(0); // reserved
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.push(self.ty);
        out.push(0); // reserved
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&attrs);
        out
    }

    /// Decode one transform starting at `data[0]` (RFC 7296 §3.3).
    /// Returns the transform, whether more follow, and bytes used.
    pub fn decode(data: &[u8]) -> IkeResult<(Self, bool, usize)> {
        if data.len() < 8 {
            return Err("transform: truncated (need 8 bytes)");
        }
        let more = match data[0] {
            0 => false,
            1 => true,
            _ => return Err("transform: bad last/more byte (must be 0 or 1)"),
        };
        let len = u16::from_be_bytes([data[2], data[3]]) as usize;
        if len < 8 || len > data.len() {
            return Err("transform: length out of range");
        }
        let ty = data[4];
        let id = u16::from_be_bytes([data[6], data[7]]);
        let mut attributes = Vec::new();
        let mut off = 8;
        while off < len {
            let (attr, used) = TransformAttr::decode(&data[off..len])?;
            attributes.push(attr);
            off += used;
        }
        if off != len {
            return Err("transform: attributes overrun transform length");
        }
        Ok((Transform { ty, id, attributes }, more, len))
    }

    /// Key Length attribute in bits, if present (RFC 7296 §3.3.5).
    pub fn key_length_bits(&self) -> Option<u16> {
        self.attributes.iter().find_map(|a| match a {
            TransformAttr::Tv {
                ty,
                value,
            } if *ty == ATTR_KEY_LENGTH => Some(*value),
            _ => None,
        })
    }
}

/// One proposal inside an SA payload (RFC 7296 §3.3): a protocol
/// (IKE = 1, ESP = 3), an optional SPI, and its transforms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// Proposal number (1..n; proposals are tried in order).
    pub num: u8,
    /// Protocol ID: 1 = IKE, 3 = ESP (RFC 7296 §3.3).
    pub protocol_id: u8,
    /// SPI for this proposal (empty for IKE proposals).
    pub spi: Vec<u8>,
    /// Transforms (one ENCR, one PRF, one INTEG, one DH for IKE).
    pub transforms: Vec<Transform>,
}

impl Proposal {
    /// Encode one proposal (RFC 7296 §3.3). `more` marks whether
    /// another proposal follows in the same SA payload.
    pub fn encode(&self, more: bool) -> IkeResult<Vec<u8>> {
        if self.spi.len() > u8::MAX as usize {
            return Err("proposal: SPI too long");
        }
        let mut body = Vec::new();
        for (i, t) in self.transforms.iter().enumerate() {
            body.extend_from_slice(&t.encode(i + 1 < self.transforms.len()));
        }
        let len = 8 + self.spi.len() + body.len();
        let mut out = Vec::with_capacity(len);
        out.push(if more { 1 } else { 0 });
        out.push(0); // reserved
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.push(self.num);
        out.push(self.protocol_id);
        out.push(self.spi.len() as u8);
        out.push(self.transforms.len() as u8);
        out.extend_from_slice(&self.spi);
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Decode one proposal starting at `data[0]` (RFC 7296 §3.3).
    /// Returns the proposal, whether more follow, and bytes used.
    pub fn decode(data: &[u8]) -> IkeResult<(Self, bool, usize)> {
        if data.len() < 8 {
            return Err("proposal: truncated (need 8 bytes)");
        }
        let more = match data[0] {
            0 => false,
            1 => true,
            _ => return Err("proposal: bad last/more byte (must be 0 or 1)"),
        };
        let len = u16::from_be_bytes([data[2], data[3]]) as usize;
        if len < 8 || len > data.len() {
            return Err("proposal: length out of range");
        }
        let num = data[4];
        let protocol_id = data[5];
        let spi_size = data[6] as usize;
        let num_transforms = data[7] as usize;
        if len < 8 + spi_size {
            return Err("proposal: SPI truncated");
        }
        let spi = data[8..8 + spi_size].to_vec();
        let mut transforms = Vec::with_capacity(num_transforms);
        let mut off = 8 + spi_size;
        let mut last_more = false;
        for _ in 0..num_transforms {
            if off >= len {
                return Err("proposal: transforms truncated");
            }
            let (t, m, used) = Transform::decode(&data[off..len])?;
            transforms.push(t);
            last_more = m;
            off += used;
        }
        if last_more && num_transforms > 0 {
            return Err("proposal: last transform claims more follow");
        }
        if off != len {
            return Err("proposal: trailing bytes inside proposal length");
        }
        Ok((
            Proposal {
                num,
                protocol_id,
                spi,
                transforms,
            },
            more,
            len,
        ))
    }

    /// Find the transform of `ty` in this proposal, if any.
    pub fn transform(&self, ty: u8) -> Option<&Transform> {
        self.transforms.iter().find(|t| t.ty == ty)
    }
}

/// The SA payload body (RFC 7296 §3.3): an ordered list of proposals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SaPayload {
    /// Proposals in preference order.
    pub proposals: Vec<Proposal>,
}

impl SaPayload {
    /// Encode the SA payload body (RFC 7296 §3.3).
    pub fn encode(&self) -> IkeResult<Vec<u8>> {
        let mut out = Vec::new();
        for (i, p) in self.proposals.iter().enumerate() {
            out.extend_from_slice(&p.encode(i + 1 < self.proposals.len())?);
        }
        Ok(out)
    }

    /// Decode the SA payload body (RFC 7296 §3.3).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        let mut proposals = Vec::new();
        let mut off = 0;
        while off < data.len() {
            let (p, more, used) = Proposal::decode(&data[off..])?;
            proposals.push(p);
            off += used;
            if !more {
                break;
            }
        }
        if off != data.len() {
            return Err("SA payload: trailing bytes after last proposal");
        }
        if proposals.is_empty() {
            return Err("SA payload: no proposals");
        }
        Ok(SaPayload { proposals })
    }
}

// ---------------------------------------------------------------------------
// Transform capability tables (RFC 7296 §3.3.2, RFC 5282, RFC 4868)
// ---------------------------------------------------------------------------

/// Key length in bytes for an ENCR transform ID + optional Key
/// Length attribute (RFC 7296 §3.3.2). AES-CBC without a Key Length
/// attribute defaults to 128 bits; AES-GCM key length comes from
/// the attribute (128 or 256 bits).
pub fn encr_key_len_bytes(transform_id: u16, key_length_bits: Option<u16>) -> Option<usize> {
    match transform_id {
        ENCR_AES_CBC => match key_length_bits {
            None | Some(128) => Some(16),
            Some(192) => Some(24),
            Some(256) => Some(32),
            _ => None,
        },
        ENCR_AES_GCM_8 | ENCR_AES_GCM_12 | ENCR_AES_GCM_16 => match key_length_bits {
            Some(128) => Some(16),
            Some(192) => Some(24),
            Some(256) => Some(32),
            _ => None,
        },
        _ => None,
    }
}

/// IV length in bytes for an ENCR transform (RFC 7296 §3.14,
/// RFC 5282 §3): 16 for AES-CBC, 8 for AES-GCM (the other 4 bytes
/// of the 12-byte GCM nonce are the salt, derived from KEYMAT).
pub fn encr_iv_len_bytes(transform_id: u16) -> Option<usize> {
    match transform_id {
        ENCR_AES_CBC => Some(16),
        ENCR_AES_GCM_8 | ENCR_AES_GCM_12 | ENCR_AES_GCM_16 => Some(8),
        _ => None,
    }
}

/// ICV length in bytes for an ENCR transform (RFC 5282 §3):
/// 8/12/16 for AES-GCM-8/12/16; CBC has no built-in ICV (the
/// INTEG transform supplies it).
pub fn encr_icv_len_bytes(transform_id: u16) -> Option<usize> {
    match transform_id {
        ENCR_AES_GCM_8 => Some(8),
        ENCR_AES_GCM_12 => Some(12),
        ENCR_AES_GCM_16 => Some(16),
        ENCR_AES_CBC => Some(0),
        _ => None,
    }
}

/// True when the ENCR transform is an AEAD cipher (RFC 5282):
/// no separate INTEG transform is negotiated.
pub fn encr_is_aead(transform_id: u16) -> bool {
    matches!(
        transform_id,
        ENCR_AES_GCM_8 | ENCR_AES_GCM_12 | ENCR_AES_GCM_16
    )
}

/// Key length in bytes for an INTEG transform (RFC 4868 §3).
/// INTEG_NONE has no key (AEAD only).
pub fn integ_key_len_bytes(transform_id: u16) -> Option<usize> {
    match transform_id {
        INTEG_NONE => Some(0),
        INTEG_HMAC_SHA256_128 => Some(32),
        INTEG_HMAC_SHA384_192 => Some(48),
        INTEG_HMAC_SHA512_256 => Some(64),
        _ => None,
    }
}

/// ICV length in bytes for an INTEG transform (RFC 4868 §3).
pub fn integ_icv_len_bytes(transform_id: u16) -> Option<usize> {
    match transform_id {
        INTEG_NONE => Some(0),
        INTEG_HMAC_SHA256_128 => Some(16),
        INTEG_HMAC_SHA384_192 => Some(24),
        INTEG_HMAC_SHA512_256 => Some(32),
        _ => None,
    }
}

/// PRF output length in bytes (RFC 7296 §3.3.2). Only
/// HMAC-SHA-256 is supported here; anything else is `None`.
pub fn prf_output_len_bytes(transform_id: u16) -> Option<usize> {
    match transform_id {
        PRF_HMAC_SHA256 => Some(32),
        _ => None,
    }
}

/// DH group KE-data sizes in bytes for the groups this router
/// can use. MODP: the modulus length (256/384/512). ECP: twice
/// the field-element length — the KE data is `x || y`
/// (RFC 4753 §3), so 64 bytes for group 19 (P-256) and 96 for
/// group 20 (P-384).
pub fn dh_group_size_bytes(group: u16) -> Option<usize> {
    match group {
        DH_GROUP_14 => Some(256),
        DH_GROUP_15 => Some(384),
        DH_GROUP_16 => Some(512),
        DH_GROUP_19 => Some(64),
        DH_GROUP_20 => Some(96),
        _ => None,
    }
}

/// True when the DH group is a MODP group W1 is expected to deliver
/// (14/15/16). ECP groups 19/20 are accepted by the codec but the
/// state machine rejects them unless W1 provides ECP.
pub fn dh_group_is_modp(group: u16) -> bool {
    matches!(group, DH_GROUP_14 | DH_GROUP_15 | DH_GROUP_16)
}

// ---------------------------------------------------------------------------
// KE, Nonce, ID, CERT, CERTREQ, AUTH payloads
// (RFC 7296 §3.4, §3.9, §3.5, §3.6, §3.7, §3.8)
// ---------------------------------------------------------------------------

/// Key Exchange payload body (RFC 7296 §3.4): DH group number,
/// 2 reserved bytes, then the KE data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KePayload {
    /// Diffie-Hellman group number (14/15/16, or 19/20 if ECP).
    pub group: u16,
    /// Public DH value.
    pub data: Vec<u8>,
}

impl KePayload {
    /// Encode the KE payload body (RFC 7296 §3.4).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.extend_from_slice(&self.group.to_be_bytes());
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode the KE payload body (RFC 7296 §3.4). The KE data
    /// length MUST equal the group size (RFC 7296 §3.4;
    /// strongSwan enforces this): 256/384/512 bytes for MODP
    /// 14/15/16, 64/96 for ECP 19/20 (`x || y`, RFC 4753 §3).
    /// Unknown groups are accepted unchecked (their length is
    /// unknown).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.len() < 4 {
            return Err("KE payload: truncated (need 4 bytes)");
        }
        let group = u16::from_be_bytes([data[0], data[1]]);
        if let Some(expect) = dh_group_size_bytes(group) {
            if data.len() - 4 != expect {
                return Err("KE payload: data length does not match the DH group size");
            }
        }
        Ok(KePayload {
            group,
            data: data[4..].to_vec(),
        })
    }
}

/// Nonce payload body (RFC 7296 §3.9): opaque random bytes.
/// One payload type (40) serves both Ni and Nr.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoncePayload {
    /// Random nonce bytes (16-256 bytes per RFC 7296 §2.10).
    pub data: Vec<u8>,
}

impl NoncePayload {
    /// Encode the Nonce payload body (RFC 7296 §3.9).
    pub fn encode(&self) -> Vec<u8> {
        self.data.clone()
    }

    /// Decode the Nonce payload body (RFC 7296 §3.9).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.is_empty() {
            return Err("Nonce payload: empty");
        }
        Ok(NoncePayload {
            data: data.to_vec(),
        })
    }
}

/// Identification payload body (RFC 7296 §3.5): ID type, 3
/// reserved bytes, then the identification data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdPayload {
    /// ID type (1 IPv4, 2 FQDN, 5 IPv6, 11 Key ID, ...).
    pub id_type: u8,
    /// Identification data (address bytes, name, ...).
    pub data: Vec<u8>,
}

impl IdPayload {
    /// Encode the ID payload body (RFC 7296 §3.5).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.push(self.id_type);
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode the ID payload body (RFC 7296 §3.5).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.len() < 4 {
            return Err("ID payload: truncated (need 4 bytes)");
        }
        Ok(IdPayload {
            id_type: data[0],
            data: data[4..].to_vec(),
        })
    }
}

/// Certificate payload body (RFC 7296 §3.6): encoding byte then
/// the certificate data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertPayload {
    /// Certificate encoding (4 = X.509 cert signature, ...).
    pub encoding: u8,
    /// Certificate data.
    pub data: Vec<u8>,
}

impl CertPayload {
    /// Encode the CERT payload body (RFC 7296 §3.6).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.data.len());
        out.push(self.encoding);
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode the CERT payload body (RFC 7296 §3.6).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.is_empty() {
            return Err("CERT payload: truncated (need encoding byte)");
        }
        Ok(CertPayload {
            encoding: data[0],
            data: data[1..].to_vec(),
        })
    }
}

/// Certificate Request payload body (RFC 7296 §3.7): encoding
/// byte then the certification authority data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertReqPayload {
    /// Certificate encoding requested.
    pub encoding: u8,
    /// Certification authority data.
    pub data: Vec<u8>,
}

impl CertReqPayload {
    /// Encode the CERTREQ payload body (RFC 7296 §3.7).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.data.len());
        out.push(self.encoding);
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode the CERTREQ payload body (RFC 7296 §3.7).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.is_empty() {
            return Err("CERTREQ payload: truncated (need encoding byte)");
        }
        Ok(CertReqPayload {
            encoding: data[0],
            data: data[1..].to_vec(),
        })
    }
}

/// Authentication payload body (RFC 7296 §3.8): auth method, 3
/// reserved bytes, then the authentication data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthPayload {
    /// AUTH method (1 RSA sig, 2 shared-key MIC / PSK, ...).
    pub method: u8,
    /// Authentication data (MAC or signature).
    pub data: Vec<u8>,
}

impl AuthPayload {
    /// Encode the AUTH payload body (RFC 7296 §3.8).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.push(self.method);
        out.extend_from_slice(&[0, 0, 0]);
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode the AUTH payload body (RFC 7296 §3.8).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.len() < 4 {
            return Err("AUTH payload: truncated (need 4 bytes)");
        }
        Ok(AuthPayload {
            method: data[0],
            data: data[4..].to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------
// Notify, Delete, Vendor ID payloads (RFC 7296 §3.10, §3.11, §3.12)
// ---------------------------------------------------------------------------

/// Notify payload body (RFC 7296 §3.10): protocol ID, SPI size,
/// notify message type, optional SPI, notification data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotifyPayload {
    /// Protocol ID (0 for IKE-level notifies, 1 IKE, 3 ESP).
    pub protocol_id: u8,
    /// SPI the notify refers to (empty for IKE-level notifies).
    pub spi: Vec<u8>,
    /// Notify message type (e.g. 16388 NAT_DETECTION_SOURCE_IP).
    pub msg_type: u16,
    /// Notification data.
    pub data: Vec<u8>,
}

impl NotifyPayload {
    /// Encode the Notify payload body (RFC 7296 §3.10).
    pub fn encode(&self) -> IkeResult<Vec<u8>> {
        if self.spi.len() > u8::MAX as usize {
            return Err("Notify payload: SPI too long");
        }
        let mut out = Vec::with_capacity(4 + self.spi.len() + self.data.len());
        out.push(self.protocol_id);
        out.push(self.spi.len() as u8);
        out.extend_from_slice(&self.msg_type.to_be_bytes());
        out.extend_from_slice(&self.spi);
        out.extend_from_slice(&self.data);
        Ok(out)
    }

    /// Decode the Notify payload body (RFC 7296 §3.10).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.len() < 4 {
            return Err("Notify payload: truncated (need 4 bytes)");
        }
        let spi_size = data[1] as usize;
        if data.len() < 4 + spi_size {
            return Err("Notify payload: SPI truncated");
        }
        Ok(NotifyPayload {
            protocol_id: data[0],
            spi: data[4..4 + spi_size].to_vec(),
            msg_type: u16::from_be_bytes([data[2], data[3]]),
            data: data[4 + spi_size..].to_vec(),
        })
    }
}

/// Delete payload body (RFC 7296 §3.11): protocol ID, SPI size,
/// number of SPIs, then the SPI list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeletePayload {
    /// Protocol ID of the SAs being deleted (1 IKE, 3 ESP).
    pub protocol_id: u8,
    /// SPIs to delete (all the same size).
    pub spis: Vec<Vec<u8>>,
}

impl DeletePayload {
    /// Encode the Delete payload body (RFC 7296 §3.11).
    pub fn encode(&self) -> IkeResult<Vec<u8>> {
        if self.spis.is_empty() {
            return Err("Delete payload: no SPIs");
        }
        let spi_size = self.spis[0].len();
        if spi_size == 0 || spi_size > u8::MAX as usize {
            return Err("Delete payload: bad SPI size");
        }
        if self.spis.iter().any(|s| s.len() != spi_size) {
            return Err("Delete payload: SPIs must all be the same size");
        }
        if self.spis.len() > u16::MAX as usize {
            return Err("Delete payload: too many SPIs");
        }
        let mut out = Vec::with_capacity(4 + spi_size * self.spis.len());
        out.push(self.protocol_id);
        out.push(spi_size as u8);
        out.extend_from_slice(&(self.spis.len() as u16).to_be_bytes());
        for s in &self.spis {
            out.extend_from_slice(s);
        }
        Ok(out)
    }

    /// Decode the Delete payload body (RFC 7296 §3.11).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.len() < 4 {
            return Err("Delete payload: truncated (need 4 bytes)");
        }
        let spi_size = data[1] as usize;
        let num = u16::from_be_bytes([data[2], data[3]]) as usize;
        if spi_size == 0 {
            return Err("Delete payload: zero SPI size");
        }
        if data.len() < 4 + spi_size * num {
            return Err("Delete payload: SPI list truncated");
        }
        let mut spis = Vec::with_capacity(num);
        for i in 0..num {
            let off = 4 + i * spi_size;
            spis.push(data[off..off + spi_size].to_vec());
        }
        Ok(DeletePayload {
            protocol_id: data[0],
            spis,
        })
    }
}

/// Vendor ID payload body (RFC 7296 §3.12): opaque vendor data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VidPayload {
    /// Vendor ID bytes.
    pub data: Vec<u8>,
}

impl VidPayload {
    /// Encode the VID payload body (RFC 7296 §3.12).
    pub fn encode(&self) -> Vec<u8> {
        self.data.clone()
    }

    /// Decode the VID payload body (RFC 7296 §3.12).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        Ok(VidPayload {
            data: data.to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------
// Traffic Selectors (RFC 7296 §3.13)
// ---------------------------------------------------------------------------

/// One traffic selector (RFC 7296 §3.13): type, IP protocol, port
/// range, address range. IPv4 ranges use 4-byte addresses, IPv6
/// ranges 16-byte addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrafficSelector {
    /// TS type: 7 = IPv4 range, 8 = IPv6 range.
    pub ts_type: u8,
    /// IP protocol ID (0 = any, 6 = TCP, 17 = UDP).
    pub protocol: u8,
    /// Start port (0 = any).
    pub start_port: u16,
    /// End port (65535 = any).
    pub end_port: u16,
    /// Start address (4 bytes IPv4, 16 bytes IPv6).
    pub start_addr: Vec<u8>,
    /// End address (4 bytes IPv4, 16 bytes IPv6).
    pub end_addr: Vec<u8>,
}

impl TrafficSelector {
    /// Address length in bytes for this TS type (RFC 7296 §3.13).
    pub fn addr_len(&self) -> Option<usize> {
        match self.ts_type {
            TS_IPV4_ADDR_RANGE => Some(4),
            TS_IPV6_ADDR_RANGE => Some(16),
            _ => None,
        }
    }

    /// Encode one traffic selector (RFC 7296 §3.13).
    pub fn encode(&self) -> IkeResult<Vec<u8>> {
        let addr_len = self
            .addr_len()
            .ok_or("traffic selector: unsupported TS type")?;
        if self.start_addr.len() != addr_len || self.end_addr.len() != addr_len {
            return Err("traffic selector: address length mismatch");
        }
        let len = 8 + 2 * addr_len;
        let mut out = Vec::with_capacity(len);
        out.push(self.ts_type);
        out.push(self.protocol);
        out.extend_from_slice(&(len as u16).to_be_bytes());
        out.extend_from_slice(&self.start_port.to_be_bytes());
        out.extend_from_slice(&self.end_port.to_be_bytes());
        out.extend_from_slice(&self.start_addr);
        out.extend_from_slice(&self.end_addr);
        Ok(out)
    }

    /// Decode one traffic selector starting at `data[0]`
    /// (RFC 7296 §3.13). Returns the selector and bytes used.
    pub fn decode(data: &[u8]) -> IkeResult<(Self, usize)> {
        if data.len() < 8 {
            return Err("traffic selector: truncated (need 8 bytes)");
        }
        let ts_type = data[0];
        let addr_len = match ts_type {
            TS_IPV4_ADDR_RANGE => 4,
            TS_IPV6_ADDR_RANGE => 16,
            _ => return Err("traffic selector: unsupported TS type"),
        };
        let len = u16::from_be_bytes([data[2], data[3]]) as usize;
        if len != 8 + 2 * addr_len {
            return Err("traffic selector: bad selector length");
        }
        if data.len() < len {
            return Err("traffic selector: truncated");
        }
        Ok((
            TrafficSelector {
                ts_type,
                protocol: data[1],
                start_port: u16::from_be_bytes([data[4], data[5]]),
                end_port: u16::from_be_bytes([data[6], data[7]]),
                start_addr: data[8..8 + addr_len].to_vec(),
                end_addr: data[8 + addr_len..8 + 2 * addr_len].to_vec(),
            },
            len,
        ))
    }

    /// IPv4 "any" selector: 0.0.0.0-255.255.255.255, any protocol,
    /// any port (RFC 7296 §3.13).
    pub fn ipv4_any() -> Self {
        TrafficSelector {
            ts_type: TS_IPV4_ADDR_RANGE,
            protocol: 0,
            start_port: 0,
            end_port: 65535,
            start_addr: vec![0, 0, 0, 0],
            end_addr: vec![255, 255, 255, 255],
        }
    }

    /// IPv4 host-to-host selector for `addr` (RFC 7296 §3.13).
    pub fn ipv4_host(addr: [u8; 4], protocol: u8, start_port: u16, end_port: u16) -> Self {
        TrafficSelector {
            ts_type: TS_IPV4_ADDR_RANGE,
            protocol,
            start_port,
            end_port,
            start_addr: addr.to_vec(),
            end_addr: addr.to_vec(),
        }
    }

    /// IPv4 subnet selector: `network/prefix_len` (RFC 7296 §3.13).
    pub fn ipv4_subnet(network: [u8; 4], prefix_len: u8) -> Self {
        let mask: u32 = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        let net = u32::from_be_bytes(network) & mask;
        let bcast = net | !mask;
        TrafficSelector {
            ts_type: TS_IPV4_ADDR_RANGE,
            protocol: 0,
            start_port: 0,
            end_port: 65535,
            start_addr: net.to_be_bytes().to_vec(),
            end_addr: bcast.to_be_bytes().to_vec(),
        }
    }
}

/// A TSi or TSr payload body (RFC 7296 §3.13): number of
/// selectors, 3 reserved bytes, then the selectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsPayload {
    /// Traffic selectors in this payload.
    pub selectors: Vec<TrafficSelector>,
}

impl TsPayload {
    /// Encode the TS payload body (RFC 7296 §3.13).
    pub fn encode(&self) -> IkeResult<Vec<u8>> {
        if self.selectors.is_empty() || self.selectors.len() > u8::MAX as usize {
            return Err("TS payload: need 1..=255 selectors");
        }
        let mut out = Vec::with_capacity(4);
        out.push(self.selectors.len() as u8);
        out.extend_from_slice(&[0, 0, 0]);
        for s in &self.selectors {
            out.extend_from_slice(&s.encode()?);
        }
        Ok(out)
    }

    /// Decode the TS payload body (RFC 7296 §3.13).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.len() < 4 {
            return Err("TS payload: truncated (need 4 bytes)");
        }
        let num = data[0] as usize;
        if num == 0 {
            return Err("TS payload: zero selectors");
        }
        let mut selectors = Vec::with_capacity(num);
        let mut off = 4;
        for _ in 0..num {
            let (s, used) = TrafficSelector::decode(&data[off..])?;
            selectors.push(s);
            off += used;
        }
        if off != data.len() {
            return Err("TS payload: trailing bytes after last selector");
        }
        Ok(TsPayload { selectors })
    }
}

// ---------------------------------------------------------------------------
// SK, CP, EAP, SKF payloads
// (RFC 7296 §3.14, §3.15, §3.16; RFC 7383 §2.5.3)
// ---------------------------------------------------------------------------

/// Encrypted payload body (RFC 7296 §3.14): IV + encrypted data +
/// ICV. The split points depend on the negotiated ENCR/INTEG
/// transforms, so the codec keeps the body opaque and
/// [`SkPayload::split`] does the split with known lengths.
/// `first_inner` is the type of the first payload inside the
/// encrypted data: it rides in the SK generic header's Next
/// Payload field (§3.14) and is filled in by [`IkeMessage::decode`]
/// / [`IkeSa::encrypt_sk`](crate::ike_sa::IkeSa); it is 0 when the
/// payload was built without that context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkPayload {
    /// Raw body bytes: IV || ciphertext || ICV.
    pub data: Vec<u8>,
    /// Type of the first inner payload (from the SK header).
    pub first_inner: u8,
}

impl SkPayload {
    /// Encode the SK payload body (RFC 7296 §3.14).
    pub fn encode(&self) -> Vec<u8> {
        self.data.clone()
    }

    /// Decode the SK payload body (RFC 7296 §3.14).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.is_empty() {
            return Err("SK payload: empty");
        }
        Ok(SkPayload {
            data: data.to_vec(),
            first_inner: PAYLOAD_NONE,
        })
    }

    /// Split the body into (IV, ciphertext, ICV) given the IV and
    /// ICV lengths of the negotiated transforms (RFC 7296 §3.14).
    pub fn split(&self, iv_len: usize, icv_len: usize) -> IkeResult<(&[u8], &[u8], &[u8])> {
        if self.data.len() < iv_len + icv_len {
            return Err("SK payload: too short for IV + ICV");
        }
        let iv = &self.data[..iv_len];
        let icv = &self.data[self.data.len() - icv_len..];
        let ct = &self.data[iv_len..self.data.len() - icv_len];
        Ok((iv, ct, icv))
    }

    /// Build an SK body from its parts (RFC 7296 §3.14).
    /// `first_inner` starts at 0; the encrypt path sets it to the
    /// first inner payload type.
    pub fn build(iv: &[u8], ciphertext: &[u8], icv: &[u8]) -> Self {
        let mut data = Vec::with_capacity(iv.len() + ciphertext.len() + icv.len());
        data.extend_from_slice(iv);
        data.extend_from_slice(ciphertext);
        data.extend_from_slice(icv);
        SkPayload {
            data,
            first_inner: PAYLOAD_NONE,
        }
    }
}

/// One Configuration attribute (RFC 7296 §3.15): the top bit of
/// the type is the Reserved/R bit (0 = request, 1 = response
/// value present); the low 15 bits are the attribute type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpAttr {
    /// Attribute type (low 15 bits; the R bit is stored separately).
    pub ty: u16,
    /// True when this attribute carries a value (R bit set).
    pub has_value: bool,
    /// Attribute value bytes.
    pub value: Vec<u8>,
}

impl CpAttr {
    /// Encode one CP attribute (RFC 7296 §3.15).
    pub fn encode(&self) -> IkeResult<Vec<u8>> {
        if self.value.len() > u16::MAX as usize {
            return Err("CP attribute: value too long");
        }
        let mut out = Vec::with_capacity(4 + self.value.len());
        let ty = self.ty | if self.has_value { 0x8000 } else { 0 };
        out.extend_from_slice(&ty.to_be_bytes());
        out.extend_from_slice(&(self.value.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.value);
        Ok(out)
    }

    /// Decode one CP attribute starting at `data[0]`
    /// (RFC 7296 §3.15). Returns the attribute and bytes used.
    pub fn decode(data: &[u8]) -> IkeResult<(Self, usize)> {
        if data.len() < 4 {
            return Err("CP attribute: truncated (need 4 bytes)");
        }
        let raw = u16::from_be_bytes([data[0], data[1]]);
        let len = u16::from_be_bytes([data[2], data[3]]) as usize;
        if data.len() < 4 + len {
            return Err("CP attribute: value truncated");
        }
        Ok((
            CpAttr {
                ty: raw & 0x7fff,
                has_value: raw & 0x8000 != 0,
                value: data[4..4 + len].to_vec(),
            },
            4 + len,
        ))
    }
}

/// Configuration payload body (RFC 7296 §3.15): CFG type, 3
/// reserved bytes, then attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpPayload {
    /// CFG type: 1 REQUEST, 2 REPLY, 3 SET, 4 ACK.
    pub cfg_type: u8,
    /// Configuration attributes.
    pub attributes: Vec<CpAttr>,
}

impl CpPayload {
    /// Encode the CP payload body (RFC 7296 §3.15).
    pub fn encode(&self) -> IkeResult<Vec<u8>> {
        let mut out = Vec::with_capacity(4);
        out.push(self.cfg_type);
        out.extend_from_slice(&[0, 0, 0]);
        for a in &self.attributes {
            out.extend_from_slice(&a.encode()?);
        }
        Ok(out)
    }

    /// Decode the CP payload body (RFC 7296 §3.15).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.len() < 4 {
            return Err("CP payload: truncated (need 4 bytes)");
        }
        let mut attributes = Vec::new();
        let mut off = 4;
        while off < data.len() {
            let (a, used) = CpAttr::decode(&data[off..])?;
            attributes.push(a);
            off += used;
        }
        if off != data.len() {
            return Err("CP payload: trailing bytes");
        }
        Ok(CpPayload {
            cfg_type: data[0],
            attributes,
        })
    }
}

/// EAP payload body (RFC 7296 §3.16): opaque EAP packet bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EapPayload {
    /// EAP packet bytes.
    pub data: Vec<u8>,
}

impl EapPayload {
    /// Encode the EAP payload body (RFC 7296 §3.16).
    pub fn encode(&self) -> Vec<u8> {
        self.data.clone()
    }

    /// Decode the EAP payload body (RFC 7296 §3.16).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.is_empty() {
            return Err("EAP payload: empty");
        }
        Ok(EapPayload {
            data: data.to_vec(),
        })
    }
}

/// Encrypted fragment payload body (RFC 7383 §2.5.3): fragment
/// number (2 bytes), total fragments (2 bytes), fragment data.
/// SKF payloads always ride inside an SK payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkfPayload {
    /// Fragment number, 1-based (RFC 7383 §2.5.3).
    pub frag_num: u16,
    /// Total number of fragments (RFC 7383 §2.5.3).
    pub total: u16,
    /// Fragment data (a slice of the original IKE message).
    pub data: Vec<u8>,
}

impl SkfPayload {
    /// Encode the SKF payload body (RFC 7383 §2.5.3).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.data.len());
        out.extend_from_slice(&self.frag_num.to_be_bytes());
        out.extend_from_slice(&self.total.to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode the SKF payload body (RFC 7383 §2.5.3).
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        if data.len() < 4 {
            return Err("SKF payload: truncated (need 4 bytes)");
        }
        Ok(SkfPayload {
            frag_num: u16::from_be_bytes([data[0], data[1]]),
            total: u16::from_be_bytes([data[2], data[3]]),
            data: data[4..].to_vec(),
        })
    }
}

// ---------------------------------------------------------------------------
// Payload enum + whole-message codec (RFC 7296 §3.1, §3.2)
// ---------------------------------------------------------------------------

/// Any IKE payload (RFC 7296 §3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Payload {
    /// Security Association (RFC 7296 §3.3).
    Sa(SaPayload),
    /// Key Exchange (RFC 7296 §3.4).
    Ke(KePayload),
    /// Identification - Initiator (RFC 7296 §3.5).
    Idi(IdPayload),
    /// Identification - Responder (RFC 7296 §3.5).
    Idr(IdPayload),
    /// Certificate (RFC 7296 §3.6).
    Cert(CertPayload),
    /// Certificate Request (RFC 7296 §3.7).
    CertReq(CertReqPayload),
    /// Authentication (RFC 7296 §3.8).
    Auth(AuthPayload),
    /// Nonce, Ni or Nr by context (RFC 7296 §3.9).
    Nonce(NoncePayload),
    /// Notify (RFC 7296 §3.10).
    Notify(NotifyPayload),
    /// Delete (RFC 7296 §3.11).
    Delete(DeletePayload),
    /// Vendor ID (RFC 7296 §3.12).
    Vid(VidPayload),
    /// Traffic Selector - Initiator (RFC 7296 §3.13).
    Tsi(TsPayload),
    /// Traffic Selector - Responder (RFC 7296 §3.13).
    Tsr(TsPayload),
    /// Encrypted and Authenticated (RFC 7296 §3.14).
    Sk(SkPayload),
    /// Configuration (RFC 7296 §3.15).
    Cp(CpPayload),
    /// Extensible Authentication (RFC 7296 §3.16).
    Eap(EapPayload),
    /// Encrypted Fragment (RFC 7383 §2.5.3).
    Skf(SkfPayload),
}

impl Payload {
    /// The payload type number (RFC 7296 §3.2).
    pub fn payload_type(&self) -> u8 {
        match self {
            Payload::Sa(_) => PAYLOAD_SA,
            Payload::Ke(_) => PAYLOAD_KE,
            Payload::Idi(_) => PAYLOAD_IDI,
            Payload::Idr(_) => PAYLOAD_IDR,
            Payload::Cert(_) => PAYLOAD_CERT,
            Payload::CertReq(_) => PAYLOAD_CERTREQ,
            Payload::Auth(_) => PAYLOAD_AUTH,
            Payload::Nonce(_) => PAYLOAD_NONCE,
            Payload::Notify(_) => PAYLOAD_NOTIFY,
            Payload::Delete(_) => PAYLOAD_DELETE,
            Payload::Vid(_) => PAYLOAD_VID,
            Payload::Tsi(_) => PAYLOAD_TSI,
            Payload::Tsr(_) => PAYLOAD_TSR,
            Payload::Sk(_) => PAYLOAD_SK,
            Payload::Cp(_) => PAYLOAD_CP,
            Payload::Eap(_) => PAYLOAD_EAP,
            Payload::Skf(_) => PAYLOAD_SKF,
        }
    }

    /// Encode the payload body (without the generic header).
    pub fn encode_body(&self) -> IkeResult<Vec<u8>> {
        match self {
            Payload::Sa(s) => s.encode(),
            Payload::Ke(k) => Ok(k.encode()),
            Payload::Idi(i) | Payload::Idr(i) => Ok(i.encode()),
            Payload::Cert(c) => Ok(c.encode()),
            Payload::CertReq(c) => Ok(c.encode()),
            Payload::Auth(a) => Ok(a.encode()),
            Payload::Nonce(n) => Ok(n.encode()),
            Payload::Notify(n) => n.encode(),
            Payload::Delete(d) => d.encode(),
            Payload::Vid(v) => Ok(v.encode()),
            Payload::Tsi(t) | Payload::Tsr(t) => t.encode(),
            Payload::Sk(s) => Ok(s.encode()),
            Payload::Cp(c) => c.encode(),
            Payload::Eap(e) => Ok(e.encode()),
            Payload::Skf(f) => Ok(f.encode()),
        }
    }

    /// Decode a payload body of the given type (RFC 7296 §3.2).
    pub fn decode_body(payload_type: u8, body: &[u8]) -> IkeResult<Self> {
        match payload_type {
            PAYLOAD_SA => Ok(Payload::Sa(SaPayload::decode(body)?)),
            PAYLOAD_KE => Ok(Payload::Ke(KePayload::decode(body)?)),
            PAYLOAD_IDI => Ok(Payload::Idi(IdPayload::decode(body)?)),
            PAYLOAD_IDR => Ok(Payload::Idr(IdPayload::decode(body)?)),
            PAYLOAD_CERT => Ok(Payload::Cert(CertPayload::decode(body)?)),
            PAYLOAD_CERTREQ => Ok(Payload::CertReq(CertReqPayload::decode(body)?)),
            PAYLOAD_AUTH => Ok(Payload::Auth(AuthPayload::decode(body)?)),
            PAYLOAD_NONCE => Ok(Payload::Nonce(NoncePayload::decode(body)?)),
            PAYLOAD_NOTIFY => Ok(Payload::Notify(NotifyPayload::decode(body)?)),
            PAYLOAD_DELETE => Ok(Payload::Delete(DeletePayload::decode(body)?)),
            PAYLOAD_VID => Ok(Payload::Vid(VidPayload::decode(body)?)),
            PAYLOAD_TSI => Ok(Payload::Tsi(TsPayload::decode(body)?)),
            PAYLOAD_TSR => Ok(Payload::Tsr(TsPayload::decode(body)?)),
            PAYLOAD_SK => Ok(Payload::Sk(SkPayload::decode(body)?)),
            PAYLOAD_CP => Ok(Payload::Cp(CpPayload::decode(body)?)),
            PAYLOAD_EAP => Ok(Payload::Eap(EapPayload::decode(body)?)),
            PAYLOAD_SKF => Ok(Payload::Skf(SkfPayload::decode(body)?)),
            _ => Err("payload: unknown payload type"),
        }
    }
}

/// One complete IKE message: header + payload chain
/// (RFC 7296 §3.1, §3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IkeMessage {
    /// Message header (length is recomputed on encode).
    pub header: IkeHeader,
    /// Payloads in wire order.
    pub payloads: Vec<Payload>,
}

impl IkeMessage {
    /// Encode the whole message (RFC 7296 §3.1, §3.2). The header
    /// length and the first-payload type are recomputed; the
    /// caller-supplied `message_id`, SPIs, exchange and flags are
    /// kept as given.
    pub fn encode(&self) -> IkeResult<Vec<u8>> {
        let mut bodies: Vec<Vec<u8>> = Vec::with_capacity(self.payloads.len());
        let mut total = IKE_HEADER_LEN;
        for p in &self.payloads {
            let body = p.encode_body()?;
            total += PAYLOAD_HEADER_LEN + body.len();
            bodies.push(body);
        }
        if total > u32::MAX as usize {
            return Err("IKE message: too long");
        }
        let mut header = self.header.clone();
        header.length = total as u32;
        header.next_payload = self
            .payloads
            .first()
            .map(|p| p.payload_type())
            .unwrap_or(PAYLOAD_NONE);
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&header.encode());
        for (i, p) in self.payloads.iter().enumerate() {
            // The SK header's Next field names the first inner
            // payload (RFC 7296 §3.14), not the next outer payload.
            let next = match p {
                Payload::Sk(sk) => sk.first_inner,
                _ => self
                    .payloads
                    .get(i + 1)
                    .map(|q| q.payload_type())
                    .unwrap_or(PAYLOAD_NONE),
            };
            let body = &bodies[i];
            out.extend_from_slice(&encode_payload_header(
                next,
                false,
                PAYLOAD_HEADER_LEN + body.len(),
            )?);
            out.extend_from_slice(body);
        }
        Ok(out)
    }

    /// Decode a whole message (RFC 7296 §3.1, §3.2). Strict checks:
    /// header length must match the datagram length, every payload
    /// length must fit inside the message, the chain must end with
    /// Next Payload 0, and an unknown payload with the critical bit
    /// set is an error (§2.5); unknown non-critical payloads are
    /// skipped.
    pub fn decode(data: &[u8]) -> IkeResult<Self> {
        let header = IkeHeader::decode(data)?;
        let len = header.length as usize;
        if len < IKE_HEADER_LEN {
            return Err("IKE message: header length smaller than header");
        }
        if len > data.len() {
            return Err("IKE message: truncated (header length exceeds datagram)");
        }
        if len < data.len() {
            return Err("IKE message: trailing bytes after declared length");
        }
        let mut payloads = Vec::new();
        let mut next = header.next_payload;
        let mut off = IKE_HEADER_LEN;
        while next != PAYLOAD_NONE {
            if off + PAYLOAD_HEADER_LEN > len {
                return Err("IKE message: payload header truncated");
            }
            let (chain_next, critical, plen) = decode_payload_header(&data[off..off + 4])?;
            if plen < PAYLOAD_HEADER_LEN || off + plen > len {
                return Err("IKE message: payload length out of range");
            }
            let body = &data[off + PAYLOAD_HEADER_LEN..off + plen];
            if is_known_payload(next) {
                payloads.push(Payload::decode_body(next, body)?);
            } else if critical {
                return Err("IKE message: unknown critical payload");
            }
            // Unknown non-critical payloads are skipped (RFC 7296 §2.5).
            // An SK payload is always last: its header's Next field
            // names the first *inner* payload (§3.14), so the outer
            // chain ends here. Record that type on the SK payload.
            if next == PAYLOAD_SK {
                if let Some(Payload::Sk(sk)) = payloads.last_mut() {
                    sk.first_inner = chain_next;
                }
                off += plen;
                break;
            }
            next = chain_next;
            off += plen;
        }
        if off != len {
            return Err("IKE message: payload chain does not end at message length");
        }
        Ok(IkeMessage { header, payloads })
    }

    /// Find the first payload of the given type, if present.
    pub fn find(&self, payload_type: u8) -> Option<&Payload> {
        self.payloads
            .iter()
            .find(|p| p.payload_type() == payload_type)
    }

    /// All payloads of the given type, in order.
    pub fn find_all(&self, payload_type: u8) -> Vec<&Payload> {
        self.payloads
            .iter()
            .filter(|p| p.payload_type() == payload_type)
            .collect()
    }
}

/// Decode a bare payload chain (no IKE header), as found inside a
/// decrypted SK payload (RFC 7296 §3.14). `first` is the type of
/// the first payload; the chain ends with Next Payload 0. The
/// same strict checks as [`IkeMessage::decode`] apply.
pub fn decode_payloads(first: u8, data: &[u8]) -> IkeResult<Vec<Payload>> {
    let mut payloads = Vec::new();
    let mut next = first;
    let mut off = 0;
    while next != PAYLOAD_NONE {
        if off + PAYLOAD_HEADER_LEN > data.len() {
            return Err("payload chain: payload header truncated");
        }
        let (chain_next, critical, plen) = decode_payload_header(&data[off..off + 4])?;
        if plen < PAYLOAD_HEADER_LEN || off + plen > data.len() {
            return Err("payload chain: payload length out of range");
        }
        let body = &data[off + PAYLOAD_HEADER_LEN..off + plen];
        if is_known_payload(next) {
            payloads.push(Payload::decode_body(next, body)?);
        } else if critical {
            return Err("payload chain: unknown critical payload");
        }
        next = chain_next;
        off += plen;
    }
    if off != data.len() {
        return Err("payload chain: trailing bytes after last payload");
    }
    Ok(payloads)
}

/// Encode a bare payload chain (no IKE header), as placed inside
/// an SK payload (RFC 7296 §3.14).
pub fn encode_payloads(payloads: &[Payload]) -> IkeResult<Vec<u8>> {
    let mut out = Vec::new();
    for (i, p) in payloads.iter().enumerate() {
        let next = payloads
            .get(i + 1)
            .map(|q| q.payload_type())
            .unwrap_or(PAYLOAD_NONE);
        let body = p.encode_body()?;
        out.extend_from_slice(&encode_payload_header(
            next,
            false,
            PAYLOAD_HEADER_LEN + body.len(),
        )?);
        out.extend_from_slice(&body);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// NAT detection (RFC 7296 §2.23)
// ---------------------------------------------------------------------------

/// NAT_DETECTION_SOURCE_IP / NAT_DETECTION_DESTINATION_IP hash
/// (RFC 7296 §2.23): SHA-1 over `SPIi | SPIr | IP | port`, where
/// the port is the UDP source/destination port in network byte
/// order and the IP is the 4- or 16-byte address. The sender
/// computes it over its own address/port; the receiver recomputes
/// it over the address/port it saw the packet come from. A
/// mismatch means a NAT is in the path.
pub fn nat_detection_hash(
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
    ip: &[u8],
    port: u16,
) -> [u8; 20] {
    let mut buf = Vec::with_capacity(16 + ip.len() + 2);
    buf.extend_from_slice(spi_i);
    buf.extend_from_slice(spi_r);
    buf.extend_from_slice(ip);
    buf.extend_from_slice(&port.to_be_bytes());
    sha1(&buf)
}

// ---------------------------------------------------------------------------
// IKEv2 fragmentation helpers (RFC 7383)
// ---------------------------------------------------------------------------

/// Split an already-encoded IKE message into fragments of at most
/// `max_frag_bytes` each (RFC 7383 §2.5.3). Fragment numbers are
/// 1-based; every fragment except the last is exactly
/// `max_frag_bytes` long. Returns an empty vec when the message
/// already fits (no fragmentation needed).
pub fn fragment_message(msg: &[u8], max_frag_bytes: usize) -> Vec<SkfPayload> {
    if max_frag_bytes == 0 || msg.len() <= max_frag_bytes {
        return Vec::new();
    }
    let total = msg.len().div_ceil(max_frag_bytes) as u16;
    let mut out = Vec::with_capacity(total as usize);
    for (i, chunk) in msg.chunks(max_frag_bytes).enumerate() {
        out.push(SkfPayload {
            frag_num: (i + 1) as u16,
            total,
            data: chunk.to_vec(),
        });
    }
    out
}

/// Reassembler for RFC 7383 fragments: collects SKF payloads until
/// all `total` fragments arrived, then returns the original message.
/// Out-of-order and duplicate fragments are tolerated; a fragment
/// whose `total` disagrees with the running total, or whose number
/// is out of range, is rejected. Fragments are keyed by the IKE
/// Message ID they belong to (RFC 7383 §2.5.3): a fragment for a
/// different ID resets any partial state first, so a fragment
/// retransmitted after its exchange completed cannot leave a stale
/// part that corrupts the next fragmented exchange.
#[derive(Clone, Debug, Default)]
pub struct FragmentReassembler {
    /// Expected total fragment count, once the first fragment lands.
    total: Option<u16>,
    /// Received fragments, indexed by fragment number - 1.
    parts: Vec<Option<Vec<u8>>>,
    /// How many distinct fragments have arrived.
    received: usize,
    /// Message ID of the message being reassembled, if any.
    msg_id: Option<u32>,
}

impl FragmentReassembler {
    /// Create an empty reassembler.
    pub fn new() -> Self {
        Self::default()
    }

    /// Feed one fragment of IKE message `msg_id`. Returns
    /// `Ok(Some(message))` when the message is complete,
    /// `Ok(None)` while more fragments are still missing, `Err`
    /// on an inconsistent fragment.
    pub fn feed(&mut self, frag: &SkfPayload, msg_id: u32) -> IkeResult<Option<Vec<u8>>> {
        if frag.total == 0 || frag.frag_num == 0 || frag.frag_num > frag.total {
            return Err("SKF: fragment number out of range");
        }
        if self.msg_id != Some(msg_id) {
            // New message — or a retransmitted fragment after the
            // previous reassembly finished: drop any partial state.
            self.total = None;
            self.parts.clear();
            self.received = 0;
            self.msg_id = Some(msg_id);
        }
        match self.total {
            None => {
                self.total = Some(frag.total);
                self.parts = vec![None; frag.total as usize];
            }
            Some(t) if t != frag.total => {
                return Err("SKF: total fragment count changed mid-message");
            }
            _ => {}
        }
        let idx = (frag.frag_num - 1) as usize;
        if self.parts[idx].is_none() {
            self.parts[idx] = Some(frag.data.clone());
            self.received += 1;
        }
        if self.received == self.total.unwrap() as usize {
            let mut msg = Vec::new();
            for part in self.parts.iter().flatten() {
                msg.extend_from_slice(part);
            }
            self.total = None;
            self.parts.clear();
            self.received = 0;
            self.msg_id = None;
            Ok(Some(msg))
        } else {
            Ok(None)
        }
    }

    /// True when at least one fragment is buffered.
    pub fn is_active(&self) -> bool {
        self.total.is_some()
    }
}

// ---------------------------------------------------------------------------
// Proposal negotiation helper (RFC 7296 §2.7)
// ---------------------------------------------------------------------------

/// Pick the first offered proposal that the local side can satisfy:
/// same protocol, and for every transform type the offer requires,
/// a local transform of the same type with a matching ID (and, for
/// ENCR, a matching key length when the offer states one). Returns
/// the offered proposal restricted to the matched transforms, or
/// `None` when nothing matches (caller sends NO_PROPOSAL_CHOSEN).
pub fn select_proposal(offered: &[Proposal], local: &[Proposal]) -> Option<Proposal> {
    for offer in offered {
        for cand in local {
            if offer.protocol_id != cand.protocol_id {
                continue;
            }
            let mut matched: Vec<Transform> = Vec::new();
            let mut ok = true;
            for ot in &offer.transforms {
                // Match on type + ID. For ENCR, the Key Length
                // attribute is MANDATORY (RFC 7296 §3.3.5): an
                // offer that omits it does not match, and a stated
                // length must equal the local one. The chosen
                // transform is the local one (its attributes are
                // what gets negotiated).
                let found = cand.transforms.iter().find(|lt| {
                    lt.ty == ot.ty
                        && lt.id == ot.id
                        && (ot.ty != TRANSFORM_ENCR
                            || (ot.key_length_bits().is_some()
                                && lt.key_length_bits() == ot.key_length_bits()))
                });
                match found {
                    Some(lt) => matched.push(lt.clone()),
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && !matched.is_empty() {
                let mut chosen = offer.clone();
                chosen.transforms = matched;
                return Some(chosen);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn sample_proposal() -> Proposal {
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

    fn sample_message() -> IkeMessage {
        IkeMessage {
            header: IkeHeader {
                spi_i: [1, 2, 3, 4, 5, 6, 7, 8],
                spi_r: [0; 8],
                next_payload: PAYLOAD_SA,
                version: IKE_VERSION,
                exchange: EXCHANGE_IKE_SA_INIT,
                flags: FLAG_INITIATOR,
                message_id: 0,
                length: 0,
            },
            payloads: vec![
                Payload::Sa(SaPayload {
                    proposals: vec![sample_proposal()],
                }),
                Payload::Ke(KePayload {
                    group: DH_GROUP_14,
                    data: vec![0xaa; 256],
                }),
                Payload::Nonce(NoncePayload {
                    data: vec![0x55; 32],
                }),
                Payload::Notify(NotifyPayload {
                    protocol_id: 0,
                    spi: vec![],
                    msg_type: NOTIFY_NAT_DETECTION_SOURCE_IP,
                    data: vec![0x11; 20],
                }),
                Payload::Vid(VidPayload {
                    data: b"DRN-9300".to_vec(),
                }),
            ],
        }
    }

    #[test]
    fn header_round_trip() {
        let h = IkeHeader {
            spi_i: [1, 2, 3, 4, 5, 6, 7, 8],
            spi_r: [9, 10, 11, 12, 13, 14, 15, 16],
            next_payload: PAYLOAD_SA,
            version: IKE_VERSION,
            exchange: EXCHANGE_IKE_AUTH,
            flags: FLAG_INITIATOR | FLAG_RESPONSE,
            message_id: 7,
            length: 1234,
        };
        let enc = h.encode();
        assert_eq!(enc.len(), 28);
        let dec = IkeHeader::decode(&enc).unwrap();
        assert_eq!(dec, h);
        assert!(dec.is_response());
        assert!(dec.is_initiator());
    }

    #[test]
    fn header_rejects_short_and_bad_version() {
        assert!(IkeHeader::decode(&[0u8; 27]).is_err());
        let mut bad = [0u8; 28];
        bad[17] = 0x10; // IKEv1
        assert!(IkeHeader::decode(&bad).is_err());
        let mut bad2 = [0u8; 28];
        bad2[17] = 0x30; // IKEv3 does not exist
        assert!(IkeHeader::decode(&bad2).is_err());
    }

    #[test]
    fn sa_proposal_transform_round_trip() {
        let sa = SaPayload {
            proposals: vec![
                sample_proposal(),
                Proposal {
                    num: 2,
                    protocol_id: PROTO_ESP,
                    spi: vec![0xde, 0xad, 0xbe, 0xef],
                    transforms: vec![
                        Transform {
                            ty: TRANSFORM_ENCR,
                            id: ENCR_AES_GCM_16,
                            attributes: vec![TransformAttr::key_length(128)],
                        },
                        Transform {
                            ty: TRANSFORM_ESN,
                            id: 0,
                            attributes: vec![],
                        },
                    ],
                },
            ],
        };
        let enc = sa.encode().unwrap();
        let dec = SaPayload::decode(&enc).unwrap();
        assert_eq!(dec, sa);
    }

    #[test]
    fn proposal_wire_layout_matches_rfc7296_section_3_3() {
        // RFC 7296 §3.3 proposal header: Last(1) | Reserved(1) |
        // Length(2) | Proposal Num(1) | Protocol ID(1) | SPI Size(1)
        // | Num Transforms(1). A previous version of this codec
        // wrote [Last, Num, Protocol, SPI Size, Num Transforms]
        // (no Reserved, no Length) and its own decoder read the
        // same wrong layout — round-trips passed each other but
        // the bytes were not RFC 7296. Pin the wire bytes.
        let p = sample_proposal();
        let enc = p.encode(false).unwrap();
        assert_eq!(enc[0], 0, "last proposal: Last = 0");
        assert_eq!(enc[1], 0, "reserved byte must be 0");
        assert_eq!(u16::from_be_bytes([enc[2], enc[3]]) as usize, enc.len());
        assert_eq!(enc[4], 1, "proposal number");
        assert_eq!(enc[5], PROTO_IKE);
        assert_eq!(enc[6], 0, "IKE proposals carry no SPI");
        assert_eq!(enc[7], 4, "four transforms");
        // Transform header (§3.3): Last(1) | Reserved(1) |
        // Length(2) | Type(1) | Reserved(1) | ID(2).
        let t0 = &enc[8..];
        assert_eq!(t0[0], 1, "first transform: more follow");
        assert_eq!(t0[1], 0);
        assert_eq!(t0[4], TRANSFORM_ENCR);
        assert_eq!(u16::from_be_bytes([t0[6], t0[7]]), ENCR_AES_CBC);
    }

    #[test]
    fn transform_attr_tv_and_tlv_round_trip() {
        let tv = TransformAttr::key_length(256);
        let (d, used) = TransformAttr::decode(&tv.encode()).unwrap();
        assert_eq!(d, tv);
        assert_eq!(used, 4);
        let tlv = TransformAttr::Tlv {
            ty: 99,
            value: vec![1, 2, 3, 4, 5],
        };
        let (d2, used2) = TransformAttr::decode(&tlv.encode()).unwrap();
        assert_eq!(d2, tlv);
        assert_eq!(used2, 9);
        // Truncated TLV value is rejected.
        let mut bad = tlv.encode();
        bad.truncate(6);
        assert!(TransformAttr::decode(&bad).is_err());
    }

    #[test]
    fn ke_nonce_id_cert_auth_round_trips() {
        let ke = KePayload {
            group: DH_GROUP_15,
            data: (0..384u16).map(|i| (i % 251) as u8).collect(),
        };
        assert_eq!(KePayload::decode(&ke.encode()).unwrap(), ke);
        assert!(KePayload::decode(&[0, 0]).is_err());

        let n = NoncePayload {
            data: vec![7; 16],
        };
        assert_eq!(NoncePayload::decode(&n.encode()).unwrap(), n);
        assert!(NoncePayload::decode(&[]).is_err());

        let id = IdPayload {
            id_type: ID_FQDN,
            data: b"router.example".to_vec(),
        };
        assert_eq!(IdPayload::decode(&id.encode()).unwrap(), id);
        assert!(IdPayload::decode(&[1, 0]).is_err());

        let cert = CertPayload {
            encoding: CERT_X509_SIG,
            data: vec![0x30, 0x82, 0x01, 0x00, 0xaa, 0xbb],
        };
        assert_eq!(CertPayload::decode(&cert.encode()).unwrap(), cert);
        assert!(CertPayload::decode(&[]).is_err());

        let req = CertReqPayload {
            encoding: CERT_X509_SIG,
            data: vec![0xde, 0xad],
        };
        assert_eq!(CertReqPayload::decode(&req.encode()).unwrap(), req);

        let auth = AuthPayload {
            method: AUTH_SHARED_KEY_MIC,
            data: vec![0x99; 32],
        };
        assert_eq!(AuthPayload::decode(&auth.encode()).unwrap(), auth);
        assert!(AuthPayload::decode(&[2, 0, 0]).is_err());
    }

    #[test]
    fn notify_delete_vid_round_trips() {
        let n = NotifyPayload {
            protocol_id: PROTO_ESP,
            spi: vec![1, 2, 3, 4],
            msg_type: NOTIFY_REKEY_SA,
            data: vec![5, 6, 7],
        };
        assert_eq!(NotifyPayload::decode(&n.encode().unwrap()).unwrap(), n);
        assert!(NotifyPayload::decode(&[3, 4, 0]).is_err());

        let d = DeletePayload {
            protocol_id: PROTO_ESP,
            spis: vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]],
        };
        assert_eq!(DeletePayload::decode(&d.encode().unwrap()).unwrap(), d);
        assert!(DeletePayload::decode(&[3, 4, 0, 1]).is_err()); // truncated SPI list
        let bad = DeletePayload {
            protocol_id: PROTO_ESP,
            spis: vec![vec![1, 2], vec![1, 2, 3]],
        };
        assert!(bad.encode().is_err()); // mixed SPI sizes

        let v = VidPayload {
            data: vec![1, 2, 3],
        };
        assert_eq!(VidPayload::decode(&v.encode()).unwrap(), v);
    }

    #[test]
    fn ts_round_trips_and_subnet() {
        let ts = TsPayload {
            selectors: vec![
                TrafficSelector::ipv4_any(),
                TrafficSelector::ipv4_subnet([10, 0, 0, 0], 8),
                TrafficSelector::ipv4_host([192, 168, 1, 1], 6, 80, 80),
                TrafficSelector {
                    ts_type: TS_IPV6_ADDR_RANGE,
                    protocol: 17,
                    start_port: 500,
                    end_port: 500,
                    start_addr: vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    end_addr: vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                },
            ],
        };
        let enc = ts.encode().unwrap();
        let dec = TsPayload::decode(&enc).unwrap();
        assert_eq!(dec, ts);
        let subnet = TrafficSelector::ipv4_subnet([10, 1, 2, 3], 24);
        assert_eq!(subnet.start_addr, vec![10, 1, 2, 0]);
        assert_eq!(subnet.end_addr, vec![10, 1, 2, 255]);
        assert!(TsPayload::decode(&[0, 0, 0, 0]).is_err()); // zero selectors
        assert!(TsPayload::decode(&[1, 0, 0, 0, 99]).is_err()); // bad TS type
    }

    #[test]
    fn sk_cp_eap_skf_round_trips() {
        let sk = SkPayload::build(&[1u8; 16], &[2u8; 48], &[3u8; 16]);
        let dec = SkPayload::decode(&sk.encode()).unwrap();
        assert_eq!(dec, sk);
        let (iv, ct, icv) = dec.split(16, 16).unwrap();
        assert_eq!(iv, &[1u8; 16]);
        assert_eq!(ct, &[2u8; 48]);
        assert_eq!(icv, &[3u8; 16]);
        assert!(dec.split(16, 200).is_err());
        assert!(SkPayload::decode(&[]).is_err());

        let cp = CpPayload {
            cfg_type: CP_CFG_REQUEST,
            attributes: vec![
                CpAttr {
                    ty: CP_ATTR_INTERNAL_IP4_ADDRESS,
                    has_value: false,
                    value: vec![],
                },
                CpAttr {
                    ty: CP_ATTR_INTERNAL_IP4_DNS,
                    has_value: true,
                    value: vec![8, 8, 8, 8],
                },
            ],
        };
        assert_eq!(CpPayload::decode(&cp.encode().unwrap()).unwrap(), cp);
        assert!(CpPayload::decode(&[1, 0]).is_err());

        let eap = EapPayload {
            data: vec![2, 1, 0, 5, 4],
        };
        assert_eq!(EapPayload::decode(&eap.encode()).unwrap(), eap);

        let skf = SkfPayload {
            frag_num: 2,
            total: 3,
            data: vec![9; 100],
        };
        assert_eq!(SkfPayload::decode(&skf.encode()).unwrap(), skf);
        assert!(SkfPayload::decode(&[0, 1]).is_err());
    }

    #[test]
    fn whole_message_round_trip() {
        let mut msg = sample_message();
        let enc = msg.encode().unwrap();
        assert_eq!(enc.len(), u32::from_be_bytes([enc[24], enc[25], enc[26], enc[27]]) as usize);
        // Header length was recomputed by encode(): normalise the
        // expected message before comparing (it was built with 0).
        msg.header.length = enc.len() as u32;
        let dec = IkeMessage::decode(&enc).unwrap();
        assert_eq!(dec, msg);
        assert_eq!(dec.header.length as usize, enc.len());
        assert_eq!(dec.header.next_payload, PAYLOAD_SA);
    }

    #[test]
    fn message_rejects_malformed_input() {
        let msg = sample_message();
        let enc = msg.encode().unwrap();

        // Truncated datagram.
        assert!(IkeMessage::decode(&enc[..enc.len() - 1]).is_err());
        // Header length lies about the datagram length.
        let mut bad_len = enc.clone();
        bad_len[27] = bad_len[27].wrapping_add(10);
        assert!(IkeMessage::decode(&bad_len).is_err());
        // Trailing bytes after the declared length.
        let mut trailing = enc.clone();
        trailing.push(0);
        assert!(IkeMessage::decode(&trailing).is_err());
        // Payload length overruns the message.
        let mut bad_plen = enc.clone();
        bad_plen[IKE_HEADER_LEN + 2] = 0xff;
        bad_plen[IKE_HEADER_LEN + 3] = 0xff;
        assert!(IkeMessage::decode(&bad_plen).is_err());
        // Payload length smaller than the header.
        let mut tiny = enc.clone();
        tiny[IKE_HEADER_LEN + 2] = 0;
        tiny[IKE_HEADER_LEN + 3] = 2;
        assert!(IkeMessage::decode(&tiny).is_err());
        // Empty input.
        assert!(IkeMessage::decode(&[]).is_err());
    }

    #[test]
    fn unknown_critical_payload_rejected_noncritical_skipped() {
        // Build a message with an unknown non-critical payload (type
        // 200) between SA and KE, and one with it marked critical.
        let mut plain = sample_message();
        plain.payloads.insert(
            1,
            Payload::Vid(VidPayload {
                data: vec![1, 2, 3],
            }),
        );
        let enc = plain.encode().unwrap();
        // A payload's type is the previous header's Next field, so
        // the VID payload is made "unknown" by rewriting the SA
        // payload's Next byte (offset 28) to 200; its critical bit
        // lives in the VID header's own flags byte.
        let sa_len = u16::from_be_bytes([enc[IKE_HEADER_LEN + 2], enc[IKE_HEADER_LEN + 3]]) as usize;
        let vid_hdr = IKE_HEADER_LEN + sa_len;
        assert_eq!(enc[vid_hdr], PAYLOAD_KE); // VID's Next is KE
        let mut unknown = enc.clone();
        unknown[IKE_HEADER_LEN] = 200;
        // The chain still decodes: the unknown payload is skipped.
        let dec = IkeMessage::decode(&unknown).unwrap();
        assert_eq!(dec.payloads.len(), plain.payloads.len() - 1);
        // The message also carries a REAL trailing VID ("DRN-9300"):
        // exactly one VID must survive, and it must be that one —
        // the skipped payload's bytes [1, 2, 3] must be gone.
        let vids = dec.find_all(PAYLOAD_VID);
        assert_eq!(vids.len(), 1, "only the real VID survives the skip");
        if let Payload::Vid(v) = vids[0] {
            assert_eq!(v.data, b"DRN-9300");
        } else {
            panic!("expected a VID payload");
        }
        // Same payload with the critical bit set in the VID
        // header's flags byte.
        let mut critical = enc.clone();
        critical[IKE_HEADER_LEN] = 200;
        critical[vid_hdr + 1] = FLAG_CRITICAL;
        assert!(IkeMessage::decode(&critical).is_err());
    }

    #[test]
    fn nat_detection_hash_matches_python_sha1() {
        // Cross-checked with python hashlib.sha1 (see test comment):
        // SHA1(SPIi | SPIr | 10.0.0.1 | port 500).
        let h = nat_detection_hash(
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
            &[10, 0, 0, 1],
            500,
        );
        assert_eq!(
            hex(&h),
            "a44b6462d5a1361bfbe845cb7ec1e337d558f0da"
        );
        let h4500 = nat_detection_hash(
            &[1, 2, 3, 4, 5, 6, 7, 8],
            &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
            &[10, 0, 0, 1],
            4500,
        );
        assert_eq!(
            hex(&h4500),
            "a40cad538de888b170995d456236be67e727058b"
        );
        // Port changes the hash, so a NAT that rewrites the port is
        // detected (RFC 7296 §2.23).
        assert_ne!(h, h4500);
    }

    #[test]
    fn fragmentation_round_trip_and_reassembly() {
        let msg = sample_message().encode().unwrap();
        assert!(fragment_message(&msg, msg.len()).is_empty());
        assert!(fragment_message(&msg, 0).is_empty());
        let frags = fragment_message(&msg, 64);
        assert!(frags.len() > 1);
        assert_eq!(frags[0].frag_num, 1);
        assert_eq!(frags[0].total as usize, frags.len());
        // Out-of-order delivery + a duplicate still reassembles.
        let mut re = FragmentReassembler::new();
        let mut order: Vec<usize> = (0..frags.len()).collect();
        order.reverse();
        let mut done = None;
        for i in order {
            done = re.feed(&frags[i], 1).unwrap();
            if i != 0 {
                assert!(done.is_none());
            }
        }
        assert_eq!(done.unwrap(), msg);
        // Duplicate of fragment 1 after completion starts a new
        // message cleanly.
        assert!(!re.is_active());
        let mut re2 = FragmentReassembler::new();
        re2.feed(&frags[0], 1).unwrap();
        assert!(re2.is_active());
        // Inconsistent total is rejected.
        let mut bad = frags[1].clone();
        bad.total += 1;
        assert!(re2.feed(&bad, 1).is_err());
        // Out-of-range fragment number is rejected.
        let bad2 = SkfPayload {
            frag_num: 99,
            total: 3,
            data: vec![],
        };
        assert!(FragmentReassembler::new().feed(&bad2, 1).is_err());
    }

    #[test]
    fn select_proposal_picks_matching_and_rejects_mismatch() {
        let offered = vec![Proposal {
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
        }];
        let local = vec![sample_proposal()];
        let chosen = select_proposal(&offered, &local).unwrap();
        assert_eq!(chosen.transforms.len(), 4);
        // Key-length mismatch on ENCR is a miss.
        let mut bad_offer = offered.clone();
        bad_offer[0].transforms[0].attributes = vec![TransformAttr::key_length(128)];
        assert!(select_proposal(&bad_offer, &local).is_none());
        // Unknown DH group is a miss.
        let mut bad_dh = offered.clone();
        bad_dh[0].transforms[3].id = 99;
        assert!(select_proposal(&bad_dh, &local).is_none());
        // Empty offer list is a miss.
        assert!(select_proposal(&[], &local).is_none());
    }

    #[test]
    fn capability_tables() {
        assert_eq!(encr_key_len_bytes(ENCR_AES_CBC, None), Some(16));
        assert_eq!(encr_key_len_bytes(ENCR_AES_CBC, Some(256)), Some(32));
        assert_eq!(encr_key_len_bytes(ENCR_AES_GCM_16, Some(256)), Some(32));
        assert_eq!(encr_key_len_bytes(ENCR_AES_GCM_16, None), None);
        assert_eq!(encr_iv_len_bytes(ENCR_AES_CBC), Some(16));
        assert_eq!(encr_iv_len_bytes(ENCR_AES_GCM_16), Some(8));
        assert_eq!(encr_icv_len_bytes(ENCR_AES_GCM_16), Some(16));
        assert!(encr_is_aead(ENCR_AES_GCM_12));
        assert!(!encr_is_aead(ENCR_AES_CBC));
        assert_eq!(integ_key_len_bytes(INTEG_HMAC_SHA256_128), Some(32));
        assert_eq!(integ_icv_len_bytes(INTEG_HMAC_SHA256_128), Some(16));
        assert_eq!(prf_output_len_bytes(PRF_HMAC_SHA256), Some(32));
        assert_eq!(prf_output_len_bytes(PRF_HMAC_SHA1), None);
        assert_eq!(dh_group_size_bytes(DH_GROUP_14), Some(256));
        assert!(dh_group_is_modp(DH_GROUP_16));
        assert!(!dh_group_is_modp(DH_GROUP_19));
    }

    #[test]
    fn ke_length_must_match_group_size() {
        // RFC 7296 §3.4: KE data length MUST equal the modulus
        // length (strongSwan enforces this).
        let ok = KePayload {
            group: DH_GROUP_14,
            data: vec![0xaa; 256],
        };
        assert_eq!(KePayload::decode(&ok.encode()).unwrap(), ok);
        let short = KePayload {
            group: DH_GROUP_14,
            data: vec![0xaa; 255],
        };
        assert!(KePayload::decode(&short.encode()).is_err());
        let long = KePayload {
            group: DH_GROUP_16,
            data: vec![0xaa; 511],
        };
        assert!(KePayload::decode(&long.encode()).is_err());
        // Unknown groups are accepted unchecked (length unknown).
        let unknown = KePayload {
            group: 99,
            data: vec![0xaa; 7],
        };
        assert_eq!(KePayload::decode(&unknown.encode()).unwrap(), unknown);
        // ECP: the KE data is `x || y` (RFC 4753 §3) — 64 bytes
        // for P-256 (group 19), 96 for P-384 (group 20), not the
        // 32/48 field-element size.
        let ecp19 = KePayload {
            group: DH_GROUP_19,
            data: vec![0xaa; 64],
        };
        assert_eq!(KePayload::decode(&ecp19.encode()).unwrap(), ecp19);
        let ecp19_short = KePayload {
            group: DH_GROUP_19,
            data: vec![0xaa; 32],
        };
        assert!(KePayload::decode(&ecp19_short.encode()).is_err());
        let ecp20 = KePayload {
            group: DH_GROUP_20,
            data: vec![0xaa; 96],
        };
        assert_eq!(KePayload::decode(&ecp20.encode()).unwrap(), ecp20);
        let ecp20_short = KePayload {
            group: DH_GROUP_20,
            data: vec![0xaa; 48],
        };
        assert!(KePayload::decode(&ecp20_short.encode()).is_err());
    }

    #[test]
    fn rfc7427_sig_hash_notify_and_auth_data() {
        // RFC 7427 §4/§7: SIGNATURE_HASH_ALGORITHMS is notify
        // type 16431 (NOT 16430 — that is IKEV2_FRAGMENTATION_
        // SUPPORTED, RFC 7383); hash IDs SHA1=1, SHA2-256=2,
        // SHA2-384=3, SHA2-512=4.
        assert_eq!(NOTIFY_SIGNATURE_HASH_ALGORITHMS, 16431);
        assert_ne!(
            NOTIFY_SIGNATURE_HASH_ALGORITHMS,
            NOTIFY_IKEV2_FRAGMENTATION_SUPPORTED
        );
        assert_eq!((HASH_SHA1, HASH_SHA256, HASH_SHA384, HASH_SHA512), (1, 2, 3, 4));
        let encoded = encode_sig_hash_algs(&[HASH_SHA256, HASH_SHA384, HASH_SHA512]);
        assert_eq!(encoded, vec![0, 2, 0, 3, 0, 4]);
        assert_eq!(
            decode_sig_hash_algs(&encoded).unwrap(),
            vec![HASH_SHA256, HASH_SHA384, HASH_SHA512]
        );
        assert!(decode_sig_hash_algs(&[0, 2, 0]).is_err());

        // RFC 7427 §3, Fig. 2: method-14 AUTH data is a 1-octet
        // ASN.1 length + AlgorithmIdentifier + signature value.
        // Appendix B.1 shows the sha1WithRSAEncryption form
        // starting 0f 30 0d 06 09 2a 86 48 86 f7 0d 01 01 05 05 00.
        let sig = vec![0xde, 0xad, 0xbe, 0xef];
        let auth = encode_digital_signature_auth(ALG_ID_SHA1_RSA, &sig).unwrap();
        assert_eq!(
            auth[..16],
            [0x0f, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x05, 0x05, 0x00]
        );
        let (alg, sig2) = decode_digital_signature_auth(&auth).unwrap();
        assert_eq!(alg, ALG_ID_SHA1_RSA);
        assert_eq!(sig2, sig);
        assert_eq!(hash_for_rsa_alg_id(ALG_ID_SHA256_RSA), Some(HASH_SHA256));
        assert_eq!(rsa_alg_id_for_hash(HASH_SHA384), Some(ALG_ID_SHA384_RSA));
        assert_eq!(rsa_alg_id_for_hash(99), None);
        assert!(decode_digital_signature_auth(&[0x0f, 0x30]).is_err());
    }

    #[test]
    fn select_proposal_rejects_encr_without_key_length() {
        // RFC 7296 §3.3.5: the Key Length attribute is mandatory
        // for ENCR_AES_CBC; an offer omitting it must not match.
        let mut offer = sample_proposal();
        offer.transforms[0].attributes.clear();
        assert!(select_proposal(&[offer], &[sample_proposal()]).is_none());
    }
}
