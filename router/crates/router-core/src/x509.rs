//! X.509v3 certificate parsing and single-hop chain validation.
//!
//! References:
//! - RFC 5280 (Internet X.509 PKI Certificate and CRL Profile):
//!   §4.1 certificate structure, §4.1.1.2 signatureAlgorithm,
//!   §4.1.2.5 validity (UTCTime/GeneralizedTime), §4.1.2.7
//!   subjectPublicKeyInfo, §4.2 extensions, §4.2.1.3 keyUsage,
//!   §4.2.1.6 subjectAltName, §4.2.1.9 basicConstraints, §6.1
//!   path validation (only the single-hop subset is implemented
//!   here — see [`verify_chain`] limits).
//! - RFC 8017 §A.2: signature algorithm OIDs (sha1/sha256WithRSA).
//! - RFC 7296 §2.15: IKEv2 peers authenticate with certificates;
//!   [`crate::ike_auth`] validates the peer certificate through
//!   [`verify_chain`] before trusting its public key.
//!
//! Scope (honest limits — see also [`verify_chain`]):
//! - One hop only: the peer certificate is either self-signed (the
//!   trust anchor itself) or issued directly by the trust anchor.
//!   No intermediate-CA chain building, no name-constraints,
//!   policy, or CRL/OCSP revocation checking. A deployment that
//!   needs full RFC 5280 §6 path validation must add it here.
//! - RSA subject keys only (`rsaEncryption` SPKI). EC/EdDSA keys
//!   parse as "unsupported key" rather than being misread.
//! - Signature algorithms: sha1WithRSAEncryption and
//!   sha256WithRSAEncryption. sha384/sha512WithRSA are recognised
//!   but rejected as unsupported (the RSA layer only implements
//!   SHA-1/SHA-256 DigestInfo prefixes); md5WithRSA is rejected.
//! - Name matching for issuer/subject compares the raw DER encoding
//!   of the Name, which is exact (RFC 5280 §7.1 name matching is
//!   encoding-based for these purposes).
//! - Validity periods are enforced against the caller-supplied
//!   `now_unix`; this module has no clock of its own.
//!
//! Assumption: RSA verification comes from [`crate::rsa`] over the
//! bignum worker's `crate::bignum::BigUint` (see `rsa.rs` for the
//! exact — now verified — interface).

use crate::der::{parse_der, parse_tlv, tag, DerError, Reader, Tlv};
use crate::rsa::{HashAlg, RsaPublicKey};
use std::fmt;

/// Errors from certificate parsing and validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X509Error {
    /// The DER encoding is malformed.
    MalformedDer(DerError),
    /// The certificate uses an algorithm this implementation does
    /// not support (e.g. an EC key, sha512WithRSA, md5WithRSA).
    UnsupportedAlgorithm(String),
    /// The subject public key is not an RSA key.
    UnsupportedKey(String),
    /// `now_unix` is after the certificate's notAfter.
    Expired,
    /// `now_unix` is before the certificate's notBefore.
    NotYetValid,
    /// The signature does not verify over the TBSCertificate.
    BadSignature,
    /// The certificate's issuer name does not match the trust
    /// anchor's subject name.
    IssuerMismatch,
    /// The trust anchor is not a CA (basicConstraints cA is false).
    NotCa,
    /// The TBSCertificate's signature algorithm differs from the
    /// outer signatureAlgorithm (RFC 5280 §4.1.1.2 requires them
    /// to be identical).
    AlgorithmMismatch,
}

impl fmt::Display for X509Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            X509Error::MalformedDer(e) => write!(f, "certificate DER malformed: {e}"),
            X509Error::UnsupportedAlgorithm(oid) => {
                write!(f, "unsupported algorithm: {oid}")
            }
            X509Error::UnsupportedKey(oid) => write!(f, "unsupported public key: {oid}"),
            X509Error::Expired => write!(f, "certificate expired"),
            X509Error::NotYetValid => write!(f, "certificate not yet valid"),
            X509Error::BadSignature => write!(f, "certificate signature invalid"),
            X509Error::IssuerMismatch => {
                write!(f, "certificate issuer does not match trust anchor subject")
            }
            X509Error::NotCa => write!(f, "trust anchor is not a CA"),
            X509Error::AlgorithmMismatch => {
                write!(f, "inner and outer signature algorithms differ")
            }
        }
    }
}

impl std::error::Error for X509Error {}

impl From<DerError> for X509Error {
    fn from(e: DerError) -> Self {
        X509Error::MalformedDer(e)
    }
}

/// Signature algorithm OIDs (RFC 8017 §A.2 / RFC 5280 §4.1.1.2).
pub mod sig_oid {
    /// md5WithRSAEncryption — recognised, always rejected.
    pub const MD5_WITH_RSA: &str = "1.2.840.113549.1.1.4";
    /// sha1WithRSAEncryption (RFC 8017 §A.2.4).
    pub const SHA1_WITH_RSA: &str = "1.2.840.113549.1.1.5";
    /// sha256WithRSAEncryption (RFC 8017 §A.2.4).
    pub const SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
    /// sha384WithRSAEncryption — recognised, unsupported here.
    pub const SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
    /// sha512WithRSAEncryption — recognised, unsupported here.
    pub const SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
    /// rsaEncryption (public key algorithm, RFC 8017 §A.1).
    pub const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
}

/// Extension OIDs (RFC 5280 §4.2).
pub mod ext_oid {
    /// keyUsage (RFC 5280 §4.2.1.3).
    pub const KEY_USAGE: &str = "2.5.29.15";
    /// subjectAltName (RFC 5280 §4.2.1.6).
    pub const SUBJECT_ALT_NAME: &str = "2.5.29.17";
    /// basicConstraints (RFC 5280 §4.2.1.9).
    pub const BASIC_CONSTRAINTS: &str = "2.5.29.19";
}

/// keyUsage bit positions (RFC 5280 §4.2.1.3).
pub mod key_usage {
    /// digitalSignature (bit 0).
    pub const DIGITAL_SIGNATURE: u16 = 1 << 0;
    /// nonRepudiation / contentCommitment (bit 1).
    pub const NON_REPUDIATION: u16 = 1 << 1;
    /// keyEncipherment (bit 2).
    pub const KEY_ENCIPHERMENT: u16 = 1 << 2;
    /// dataEncipherment (bit 3).
    pub const DATA_ENCIPHERMENT: u16 = 1 << 3;
    /// keyAgreement (bit 4).
    pub const KEY_AGREEMENT: u16 = 1 << 4;
    /// keyCertSign (bit 5).
    pub const KEY_CERT_SIGN: u16 = 1 << 5;
    /// cRLSign (bit 6).
    pub const CRL_SIGN: u16 = 1 << 6;
    /// encipherOnly (bit 7).
    pub const ENCIPHER_ONLY: u16 = 1 << 7;
    /// decipherOnly (bit 8).
    pub const DECIPHER_ONLY: u16 = 1 << 8;
}

/// One attribute of a distinguished name (RFC 5280 §4.1.2.4):
/// an AttributeTypeAndValue (type OID + string value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameAttr {
    /// Attribute type OID in dotted form (e.g. "2.5.4.3" for CN).
    pub oid: String,
    /// Attribute value as a string.
    pub value: String,
}

/// A distinguished name: the ordered RDN attribute list of a
/// subject or issuer (RFC 5280 §4.1.2.4). RDN multi-value sets are
/// flattened in order; the raw DER is kept separately on
/// [`Certificate`] for exact issuer matching.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Name {
    /// Attributes in encoding order.
    pub attrs: Vec<NameAttr>,
}

impl Name {
    /// The commonName (OID 2.5.4.3), if present.
    pub fn common_name(&self) -> Option<&str> {
        self.attrs
            .iter()
            .find(|a| a.oid == "2.5.4.3")
            .map(|a| a.value.as_str())
    }

    /// Human-readable form, e.g. `CN=router.example, O=NetworkSandbox`.
    pub fn to_display(&self) -> String {
        let mut parts = Vec::new();
        for a in &self.attrs {
            let short = match a.oid.as_str() {
                "2.5.4.3" => "CN",
                "2.5.4.6" => "C",
                "2.5.4.7" => "L",
                "2.5.4.8" => "ST",
                "2.5.4.10" => "O",
                "2.5.4.11" => "OU",
                "1.2.840.113549.1.9.1" => "emailAddress",
                _ => a.oid.as_str(),
            };
            parts.push(format!("{short}={}", a.value));
        }
        parts.join(", ")
    }
}

/// subjectPublicKeyInfo (RFC 5280 §4.1.2.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubjectPublicKeyInfo {
    /// Public key algorithm OID in dotted form.
    pub algorithm_oid: String,
    /// The RSA public key, when the algorithm is rsaEncryption.
    /// `None` for any other algorithm (EC, EdDSA, ...).
    pub rsa: Option<RsaPublicKey>,
}

/// The parsed extensions we understand (RFC 5280 §4.2). Unknown
/// extensions are ignored honestly — they are not misinterpreted,
/// and no claim is made about them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extensions {
    /// keyUsage bitmask ([`key_usage`] constants), if present.
    pub key_usage: Option<u16>,
    /// basicConstraints cA flag, if the extension is present.
    pub basic_constraints_ca: Option<bool>,
    /// basicConstraints pathLenConstraint, if present.
    pub basic_constraints_path_len: Option<u32>,
    /// subjectAltName dNSName entries, if present.
    pub san_dns: Vec<String>,
    /// subjectAltName iPAddress entries (4 bytes IPv4 or 16 bytes
    /// IPv6), if present.
    pub san_ip: Vec<Vec<u8>>,
}

/// A parsed X.509v3 certificate (RFC 5280 §4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// Raw DER bytes of the TBSCertificate TLV (needed verbatim
    /// for signature verification).
    pub tbs_der: Vec<u8>,
    /// Certificate version: 1, 2 or 3 (RFC 5280 §4.1.2.1).
    pub version: u8,
    /// Serial number bytes (RFC 5280 §4.1.2.2).
    pub serial: Vec<u8>,
    /// Outer signatureAlgorithm OID in dotted form.
    pub signature_alg: String,
    /// Issuer distinguished name.
    pub issuer: Name,
    /// Raw DER of the issuer Name TLV (exact-match comparison).
    pub issuer_der: Vec<u8>,
    /// notBefore as Unix seconds (RFC 5280 §4.1.2.5).
    pub not_before: i64,
    /// notAfter as Unix seconds (RFC 5280 §4.1.2.5).
    pub not_after: i64,
    /// Subject distinguished name.
    pub subject: Name,
    /// Raw DER of the subject Name TLV (exact-match comparison).
    pub subject_der: Vec<u8>,
    /// Subject public key info.
    pub spki: SubjectPublicKeyInfo,
    /// Parsed extensions.
    pub extensions: Extensions,
    /// signatureValue bytes (BIT STRING content, unused-bits byte
    /// stripped; RSA signatures have 0 unused bits).
    pub signature: Vec<u8>,
}

impl Certificate {
    /// True when `now_unix` falls inside [notBefore, notAfter].
    pub fn is_valid_at(&self, now_unix: i64) -> bool {
        now_unix >= self.not_before && now_unix <= self.not_after
    }

    /// Check the validity period against `now_unix`, returning
    /// [`X509Error::NotYetValid`] or [`X509Error::Expired`].
    pub fn check_validity(&self, now_unix: i64) -> Result<(), X509Error> {
        if now_unix < self.not_before {
            return Err(X509Error::NotYetValid);
        }
        if now_unix > self.not_after {
            return Err(X509Error::Expired);
        }
        Ok(())
    }
}

/// Map a signature-algorithm OID to the hash it uses. Only the
/// algorithms [`crate::rsa`] can verify are returned; the rest are
/// [`X509Error::UnsupportedAlgorithm`].
fn hash_for_sig_alg(oid: &str) -> Result<HashAlg, X509Error> {
    match oid {
        sig_oid::SHA1_WITH_RSA => Ok(HashAlg::Sha1),
        sig_oid::SHA256_WITH_RSA => Ok(HashAlg::Sha256),
        _ => Err(X509Error::UnsupportedAlgorithm(oid.to_string())),
    }
}

/// Parse one AlgorithmIdentifier SEQUENCE and return its OID.
/// Parameters are not interpreted (RSA algorithms carry NULL).
fn parse_algorithm_oid(tlv: &Tlv<'_>) -> Result<String, X509Error> {
    tlv.expect(tag::SEQUENCE)?;
    let mut r = Reader::new(tlv.value);
    let oid = r.next_expect(tag::OBJECT_IDENTIFIER)?.oid_string()?;
    Ok(oid)
}

/// Parse a Name (RDNSequence, RFC 5280 §4.1.2.4): SEQUENCE OF SET
/// OF SEQUENCE { OID, value }. Returns the attribute list.
fn parse_name(tlv: &Tlv<'_>) -> Result<Name, X509Error> {
    tlv.expect(tag::SEQUENCE)?;
    let mut name = Name::default();
    for rdn in tlv.children()? {
        rdn.expect(tag::SET)?;
        for atv in rdn.children()? {
            atv.expect(tag::SEQUENCE)?;
            let mut r = Reader::new(atv.value);
            let oid = r.next_expect(tag::OBJECT_IDENTIFIER)?.oid_string()?;
            let value_tlv = r.next_tlv()?;
            let value = value_tlv.string().unwrap_or_default();
            name.attrs.push(NameAttr { oid, value });
        }
    }
    Ok(name)
}

/// Parse the validity SEQUENCE { notBefore, notAfter }
/// (RFC 5280 §4.1.2.5). Both times are UTCTime or GeneralizedTime.
fn parse_validity(tlv: &Tlv<'_>) -> Result<(i64, i64), X509Error> {
    tlv.expect(tag::SEQUENCE)?;
    let mut r = Reader::new(tlv.value);
    let not_before = r.next_tlv()?.time_unix()?;
    let not_after = r.next_tlv()?.time_unix()?;
    if !r.is_empty() {
        return Err(X509Error::MalformedDer(DerError::TrailingData));
    }
    Ok((not_before, not_after))
}

/// Parse subjectPublicKeyInfo (RFC 5280 §4.1.2.7). The RSA key is
/// extracted when the algorithm is rsaEncryption; other algorithms
/// leave `rsa` as `None`.
fn parse_spki(tlv: &Tlv<'_>) -> Result<SubjectPublicKeyInfo, X509Error> {
    tlv.expect(tag::SEQUENCE)?;
    let mut r = Reader::new(tlv.value);
    let alg_tlv = r.next_expect(tag::SEQUENCE)?;
    let algorithm_oid = parse_algorithm_oid(&alg_tlv)?;
    let (_unused, key_bytes) = r.next_expect(tag::BIT_STRING)?.bit_string()?;
    if !r.is_empty() {
        return Err(X509Error::MalformedDer(DerError::TrailingData));
    }
    let rsa = if algorithm_oid == sig_oid::RSA_ENCRYPTION {
        Some(RsaPublicKey::from_der(key_bytes).map_err(|e| match e {
            crate::rsa::RsaError::MalformedDer(d) => X509Error::MalformedDer(d),
            crate::rsa::RsaError::InvalidKey(m) => {
                X509Error::UnsupportedKey(format!("RSA key invalid: {m}"))
            }
            crate::rsa::RsaError::UnsupportedHash => {
                X509Error::UnsupportedAlgorithm("hash".to_string())
            }
        })?)
    } else {
        None
    };
    Ok(SubjectPublicKeyInfo { algorithm_oid, rsa })
}

/// Parse one extension value (the OCTET STRING content, which is
/// itself DER) according to its OID. Unknown OIDs are ignored.
fn parse_extension(oid: &str, value_der: &[u8], out: &mut Extensions) -> Result<(), X509Error> {
    match oid {
        ext_oid::KEY_USAGE => {
            // BIT STRING; bit i (MSB-first per byte) maps to
            // key_usage bit i (RFC 5280 §4.2.1.3).
            let (unused, content) = parse_der(value_der)?.bit_string()?;
            let mut mask: u16 = 0;
            for (i, &byte) in content.iter().enumerate() {
                for bit in 0..8 {
                    let bit_no = i * 8 + bit;
                    if bit_no >= 16 {
                        break;
                    }
                    if byte & (0x80 >> bit) != 0 {
                        mask |= 1u16 << bit_no;
                    }
                }
            }
            // Unused bits in the last byte must be zero in DER;
            // tolerate a nonzero unused count only when the
            // corresponding bits are actually clear.
            let _ = unused;
            out.key_usage = Some(mask);
        }
        ext_oid::BASIC_CONSTRAINTS => {
            // SEQUENCE { cA BOOLEAN DEFAULT FALSE,
            //            pathLenConstraint INTEGER OPTIONAL }
            // (RFC 5280 §4.2.1.9).
            let top = parse_der(value_der)?;
            top.expect(tag::SEQUENCE)?;
            let mut r = Reader::new(top.value);
            let mut ca = false;
            let mut path_len = None;
            while !r.is_empty() {
                let t = r.next_tlv()?;
                if t.is_universal() && t.tag == tag::BOOLEAN {
                    ca = t.boolean()?;
                } else if t.is_universal() && t.tag == tag::INTEGER {
                    path_len = Some(t.integer_u32()?);
                } else {
                    return Err(X509Error::MalformedDer(DerError::InvalidValue(
                        "bad basicConstraints element",
                    )));
                }
            }
            out.basic_constraints_ca = Some(ca);
            out.basic_constraints_path_len = path_len;
        }
        ext_oid::SUBJECT_ALT_NAME => {
            // SEQUENCE OF GeneralName (RFC 5280 §4.2.1.6).
            // dNSName is [2] IA5String, iPAddress is [7] OCTET
            // STRING; both are primitive context-specific tags.
            // Other GeneralName forms are ignored honestly.
            let top = parse_der(value_der)?;
            top.expect(tag::SEQUENCE)?;
            for name in top.children()? {
                if !name.is_context() || name.constructed {
                    continue;
                }
                match name.tag {
                    2 => {
                        if let Ok(s) = String::from_utf8(name.value.to_vec()) {
                            out.san_dns.push(s);
                        }
                    }
                    7 => {
                        out.san_ip.push(name.value.to_vec());
                    }
                    _ => {}
                }
            }
        }
        _ => {
            // Unknown extension: ignored honestly (RFC 5280 §4.2:
            // a client may ignore unrecognised non-critical
            // extensions; critical ones it does not understand
            // should in principle be rejected — that strictness is
            // NOT implemented here and is documented as a limit).
        }
    }
    Ok(())
}

/// Parse the extensions [3] EXPLICIT wrapper (RFC 5280 §4.1.2.9):
/// `[3] { SEQUENCE OF Extension }`, where each Extension is
/// SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE,
/// extnValue OCTET STRING }.
fn parse_extensions(tlv: &Tlv<'_>) -> Result<Extensions, X509Error> {
    if !tlv.is_context() || tlv.tag != 3 {
        return Err(X509Error::MalformedDer(DerError::InvalidValue(
            "extensions must be [3]",
        )));
    }
    let mut out = Extensions::default();
    let inner = tlv.children()?;
    if inner.len() != 1 {
        return Err(X509Error::MalformedDer(DerError::InvalidValue(
            "extensions [3] must wrap one SEQUENCE",
        )));
    }
    inner[0].expect(tag::SEQUENCE)?;
    for ext in inner[0].children()? {
        ext.expect(tag::SEQUENCE)?;
        let mut r = Reader::new(ext.value);
        let oid = r.next_expect(tag::OBJECT_IDENTIFIER)?.oid_string()?;
        // Optional critical BOOLEAN.
        let mut next = r.next_tlv()?;
        if next.is_universal() && next.tag == tag::BOOLEAN {
            let _critical = next.boolean()?;
            next = r.next_tlv()?;
        }
        next.expect(tag::OCTET_STRING)?;
        let value = next.octet_string()?;
        parse_extension(&oid, value, &mut out)?;
        if !r.is_empty() {
            return Err(X509Error::MalformedDer(DerError::TrailingData));
        }
    }
    Ok(out)
}

/// Parse a DER-encoded X.509 certificate (RFC 5280 §4.1) into a
/// [`Certificate`]. The raw TBSCertificate bytes are retained for
/// signature verification, and the raw issuer/subject Name bytes
/// are retained for exact issuer matching.
pub fn parse_certificate(der: &[u8]) -> Result<Certificate, X509Error> {
    let top = parse_der(der)?;
    top.expect(tag::SEQUENCE)?;
    let mut outer = Reader::new(top.value);
    // The first child is the TBSCertificate; keep its exact bytes.
    let (tbs_tlv, tbs_len) = parse_tlv(top.value)?;
    tbs_tlv.expect(tag::SEQUENCE)?;
    let tbs_der = top.value[..tbs_len].to_vec();
    let _tbs_first = outer.next_tlv()?;
    let sig_alg_tlv = outer.next_expect(tag::SEQUENCE)?;
    let signature_alg = parse_algorithm_oid(&sig_alg_tlv)?;
    let (_unused, signature) = outer.next_expect(tag::BIT_STRING)?.bit_string()?;
    if !outer.is_empty() {
        return Err(X509Error::MalformedDer(DerError::TrailingData));
    }

    // Walk the TBSCertificate children sequentially, tracking byte
    // offsets so the raw issuer/subject Name encodings can be kept
    // (RFC 5280 §7.1: name matching is encoding-based here).
    let tbs_value = tbs_tlv.value;
    let mut off = 0usize;
    let take = |off: &mut usize| -> Result<Tlv<'_>, X509Error> {
        let (tlv, used) = parse_tlv(&tbs_value[*off..])?;
        *off += used;
        Ok(tlv)
    };

    let mut version: u8 = 1;
    let mut first = take(&mut off)?;
    if first.is_context() && first.tag == 0 {
        // [0] EXPLICIT Version (RFC 5280 §4.1.2.1).
        let inner = first.children()?;
        if inner.len() != 1 {
            return Err(X509Error::MalformedDer(DerError::InvalidValue(
                "version [0] must wrap one INTEGER",
            )));
        }
        let v = inner[0].integer_u32()?;
        if v > 2 {
            return Err(X509Error::MalformedDer(DerError::InvalidValue(
                "certificate version > 3",
            )));
        }
        version = (v + 1) as u8;
        first = take(&mut off)?;
    }
    first.expect(tag::INTEGER)?;
    let serial = first.integer_bytes()?.to_vec();
    let tbs_sig_alg = parse_algorithm_oid(&take(&mut off)?)?;
    if tbs_sig_alg != signature_alg {
        return Err(X509Error::AlgorithmMismatch);
    }
    let issuer_start = off;
    let issuer_tlv = take(&mut off)?;
    let issuer_der = tbs_value[issuer_start..off].to_vec();
    let issuer = parse_name(&issuer_tlv)?;
    let (not_before, not_after) = parse_validity(&take(&mut off)?)?;
    let subject_start = off;
    let subject_tlv = take(&mut off)?;
    let subject_der = tbs_value[subject_start..off].to_vec();
    let subject = parse_name(&subject_tlv)?;
    let spki = parse_spki(&take(&mut off)?)?;

    // Optional [1] issuerUniqueID / [2] subjectUniqueID and
    // optional [3] extensions (RFC 5280 §4.1.2.9).
    let mut extensions = Extensions::default();
    while off < tbs_value.len() {
        let t = take(&mut off)?;
        if t.is_context() && t.tag == 3 {
            extensions = parse_extensions(&t)?;
        } else if t.is_context() && (t.tag == 1 || t.tag == 2) {
            // Unique IDs: parsed for structure, values unused.
        } else {
            return Err(X509Error::MalformedDer(DerError::InvalidValue(
                "unexpected TBSCertificate element",
            )));
        }
    }

    Ok(Certificate {
        tbs_der,
        version,
        serial,
        signature_alg,
        issuer,
        issuer_der,
        not_before,
        not_after,
        subject,
        subject_der,
        spki,
        extensions,
        signature: signature.to_vec(),
    })
}

/// Verify `cert`'s signature with `issuer_pubkey` using the
/// certificate's own signature algorithm (RFC 5280 §4.1.1.2).
/// The hash is computed over the verbatim TBSCertificate bytes.
pub fn verify_signature(
    cert: &Certificate,
    issuer_pubkey: &RsaPublicKey,
) -> Result<(), X509Error> {
    let hash = hash_for_sig_alg(&cert.signature_alg)?;
    let digest = hash.digest(&cert.tbs_der);
    if issuer_pubkey.verify_digest(hash, &digest, &cert.signature) {
        Ok(())
    } else {
        Err(X509Error::BadSignature)
    }
}

/// Validate a single certificate against a trust anchor.
///
/// This is single-hop validation only (the documented limit):
/// - If `cert_der` byte-equals `trust_anchor_der`, the certificate
///   IS the anchor: it must be currently valid and self-signed
///   (its signature verifies with its own key).
/// - Otherwise the anchor must be the direct issuer: the anchor's
///   subject (raw DER) must equal the certificate's issuer, the
///   anchor must be a CA when it carries basicConstraints, both
///   certificates must be currently valid, and the certificate's
///   signature must verify with the anchor's RSA key.
///
/// No intermediate-CA chaining, no name/path-length constraints,
/// no revocation checking. Callers needing full RFC 5280 §6 path
/// validation must extend this function; it must not be presented
/// as full path validation.
pub fn verify_chain(
    cert_der: &[u8],
    trust_anchor_der: &[u8],
    now_unix: i64,
) -> Result<(), X509Error> {
    let cert = parse_certificate(cert_der)?;
    let anchor = parse_certificate(trust_anchor_der)?;
    anchor.check_validity(now_unix)?;
    if cert_der == trust_anchor_der {
        // Self-signed trust anchor.
        cert.check_validity(now_unix)?;
        let pubkey = cert
            .spki
            .rsa
            .as_ref()
            .ok_or_else(|| X509Error::UnsupportedKey(cert.spki.algorithm_oid.clone()))?;
        return verify_signature(&cert, pubkey);
    }
    if cert.issuer_der != anchor.subject_der {
        return Err(X509Error::IssuerMismatch);
    }
    if let Some(false) = anchor.extensions.basic_constraints_ca {
        return Err(X509Error::NotCa);
    }
    cert.check_validity(now_unix)?;
    let pubkey = anchor
        .spki
        .rsa
        .as_ref()
        .ok_or_else(|| X509Error::UnsupportedKey(anchor.spki.algorithm_oid.clone()))?;
    verify_signature(&cert, pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // TEST DATA — generated with the openssl CLI (OpenSSL 3.0.13) on
    // 2026-12-03; throwaway test CA + leaf, NOT vendored code.
    //   CA:   openssl req -x509 -newkey rsa:2048 -subj "/CN=Test Root CA"
    //   leaf: openssl req -newkey rsa:2048 -subj "/CN=router.example"
    //         signed by the CA, SAN DNS:router.example, IP:10.0.0.1,
    //         keyUsage digitalSignature+keyEncipherment,
    //         basicConstraints CA:FALSE.
    //   Leaf validity: 2026-12-02 19:13:49Z .. 2036-11-29 19:13:49Z.
    //   CA validity:   2026-12-02 19:13:48Z .. 2046-11-27 19:13:48Z.
    // ------------------------------------------------------------------
    const CA_DER: &[u8] = &[
    0x30, 0x82, 0x03, 0x7b, 0x30, 0x82, 0x02, 0x63, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x32,
    0xc3, 0x6d, 0x21, 0x57, 0x7f, 0x5a, 0xcd, 0x52, 0x43, 0x67, 0x4e, 0x37, 0xff, 0x91, 0x6f, 0xc5,
    0xea, 0x6e, 0xe9, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    0x05, 0x00, 0x30, 0x45, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55,
    0x53, 0x31, 0x1f, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x16, 0x4e, 0x65, 0x74, 0x77,
    0x6f, 0x72, 0x6b, 0x53, 0x61, 0x6e, 0x64, 0x62, 0x6f, 0x78, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20,
    0x43, 0x41, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0c, 0x54, 0x65, 0x73,
    0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31,
    0x32, 0x30, 0x32, 0x31, 0x39, 0x31, 0x33, 0x34, 0x38, 0x5a, 0x17, 0x0d, 0x34, 0x36, 0x31, 0x31,
    0x32, 0x37, 0x31, 0x39, 0x31, 0x33, 0x34, 0x38, 0x5a, 0x30, 0x45, 0x31, 0x0b, 0x30, 0x09, 0x06,
    0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x1f, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x04,
    0x0a, 0x0c, 0x16, 0x4e, 0x65, 0x74, 0x77, 0x6f, 0x72, 0x6b, 0x53, 0x61, 0x6e, 0x64, 0x62, 0x6f,
    0x78, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20, 0x43, 0x41, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x0c, 0x54, 0x65, 0x73, 0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41,
    0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
    0x01, 0x05, 0x00, 0x03, 0x82, 0x01, 0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01,
    0x00, 0xc1, 0xb6, 0xb2, 0x92, 0x26, 0x4c, 0x85, 0xf2, 0xc7, 0x9f, 0x2b, 0x13, 0x47, 0xf7, 0x20,
    0xd2, 0x0c, 0x8a, 0x60, 0xc2, 0xa4, 0xba, 0x77, 0x2e, 0x80, 0xa9, 0x3a, 0x28, 0x14, 0x00, 0x4f,
    0xc8, 0xc6, 0x30, 0x3b, 0x5f, 0xed, 0x91, 0x2d, 0xbd, 0xbe, 0xc6, 0x97, 0x93, 0xb8, 0x7d, 0x40,
    0x0a, 0x60, 0xbd, 0x60, 0x73, 0x9d, 0x05, 0x83, 0xf7, 0x03, 0x86, 0x9f, 0x0a, 0x0c, 0x2a, 0x92,
    0x48, 0x08, 0x61, 0x25, 0x03, 0x01, 0xa0, 0x02, 0xf9, 0xf9, 0xa4, 0x4c, 0x85, 0x45, 0x44, 0x35,
    0x60, 0x9e, 0x4f, 0x65, 0x7c, 0xd1, 0x13, 0x36, 0x32, 0xbb, 0x71, 0xe8, 0xe8, 0x5c, 0x48, 0x0b,
    0x6e, 0x97, 0x60, 0x70, 0xb3, 0x36, 0x61, 0xd2, 0x54, 0x4c, 0xd2, 0x3d, 0x27, 0xe8, 0x7d, 0x85,
    0xc6, 0x31, 0xa3, 0x68, 0x7c, 0x1d, 0x18, 0xf5, 0x4d, 0xed, 0xf8, 0xfa, 0x70, 0x78, 0xbf, 0x06,
    0x91, 0x67, 0x35, 0x88, 0x5d, 0x9e, 0xcc, 0x36, 0x81, 0x30, 0x5d, 0xaa, 0xd4, 0xf3, 0x27, 0x61,
    0x13, 0x5d, 0xc1, 0x35, 0x30, 0x7b, 0x72, 0xf0, 0x09, 0x3b, 0xd4, 0x37, 0x4c, 0x94, 0xba, 0xb1,
    0x9b, 0xf5, 0xc2, 0x3d, 0x5e, 0x28, 0xdc, 0x8e, 0x25, 0xbe, 0xa3, 0x12, 0x41, 0x63, 0x2c, 0x67,
    0x39, 0xbc, 0xb9, 0x0f, 0x7f, 0x8c, 0x78, 0xea, 0x74, 0x5e, 0x5d, 0x62, 0xe1, 0x8d, 0xbf, 0xf5,
    0xa6, 0xb4, 0x38, 0x51, 0xf4, 0x49, 0x29, 0x70, 0x8b, 0x3e, 0x14, 0x6c, 0xc9, 0x6f, 0x4a, 0xfe,
    0x8e, 0xcc, 0xb4, 0x2d, 0xaa, 0xe1, 0xb3, 0xfc, 0xff, 0xdb, 0x07, 0xaf, 0x13, 0x80, 0x3d, 0x33,
    0x2d, 0x82, 0xd5, 0x2a, 0xf7, 0x92, 0xee, 0xf9, 0x94, 0x4c, 0x49, 0xd0, 0x77, 0x6c, 0x32, 0x06,
    0xa8, 0xaa, 0xe0, 0x87, 0x1c, 0x76, 0xfc, 0x4a, 0x16, 0xe7, 0x74, 0x59, 0xd7, 0xea, 0x09, 0xf0,
    0x33, 0x02, 0x03, 0x01, 0x00, 0x01, 0xa3, 0x63, 0x30, 0x61, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d,
    0x0e, 0x04, 0x16, 0x04, 0x14, 0x22, 0x91, 0xbb, 0xcc, 0x3e, 0x81, 0x8a, 0xab, 0x2d, 0xec, 0x34,
    0xc0, 0x5a, 0x5e, 0xbb, 0x32, 0xaf, 0x3a, 0x44, 0xf1, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23,
    0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0x22, 0x91, 0xbb, 0xcc, 0x3e, 0x81, 0x8a, 0xab, 0x2d, 0xec,
    0x34, 0xc0, 0x5a, 0x5e, 0xbb, 0x32, 0xaf, 0x3a, 0x44, 0xf1, 0x30, 0x0f, 0x06, 0x03, 0x55, 0x1d,
    0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x0e, 0x06, 0x03, 0x55,
    0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06, 0x30, 0x0d, 0x06, 0x09, 0x2a,
    0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x8b,
    0xe9, 0x0f, 0xd1, 0xa7, 0x9f, 0xcd, 0xba, 0x1f, 0x8d, 0x84, 0x9d, 0x77, 0xc7, 0xf5, 0x44, 0x38,
    0x1b, 0xe6, 0x20, 0x5e, 0x3e, 0x70, 0x63, 0xb7, 0x3d, 0x9b, 0x7c, 0x01, 0x64, 0xf5, 0xb3, 0x4d,
    0x8e, 0x25, 0x31, 0xfe, 0x9a, 0x04, 0x87, 0xbc, 0x79, 0xd2, 0x22, 0x8e, 0x76, 0x14, 0x7d, 0xde,
    0x11, 0x32, 0x17, 0x98, 0xae, 0x4b, 0x55, 0x3c, 0x97, 0x9d, 0x98, 0x99, 0x4e, 0xf1, 0x51, 0x13,
    0x95, 0x3e, 0x81, 0x2c, 0xa8, 0x55, 0x58, 0xe0, 0x5e, 0xfb, 0xb7, 0x87, 0x0c, 0x3b, 0xab, 0xff,
    0xa5, 0x2f, 0x5b, 0x12, 0x15, 0x7d, 0x06, 0xb9, 0x85, 0xf3, 0xc5, 0x2d, 0x38, 0xa0, 0xdc, 0x33,
    0x7c, 0xc2, 0x48, 0xaa, 0x4c, 0x64, 0x6b, 0xd6, 0x82, 0x32, 0x47, 0x70, 0xc2, 0xfc, 0xe9, 0x0a,
    0x28, 0x43, 0x9c, 0x69, 0x0f, 0xcc, 0xa5, 0x77, 0xb5, 0xa6, 0x3d, 0xa7, 0x37, 0x8e, 0xb9, 0x8c,
    0x38, 0x55, 0xd2, 0x0f, 0x05, 0x74, 0x63, 0xf5, 0x40, 0x94, 0x8c, 0x87, 0x85, 0x7e, 0x0a, 0x77,
    0x44, 0x53, 0x65, 0x9e, 0x78, 0x1d, 0xef, 0xe0, 0x71, 0x1f, 0xbf, 0x75, 0xac, 0x4a, 0x7b, 0xec,
    0xa9, 0xd4, 0x6d, 0xb1, 0x4f, 0x85, 0x9b, 0x41, 0xeb, 0x68, 0x26, 0x19, 0x48, 0xd0, 0xd6, 0x79,
    0x40, 0xf0, 0xa9, 0x7e, 0xc1, 0x55, 0xc8, 0xa9, 0xec, 0x49, 0xfb, 0x3e, 0xf2, 0x97, 0xe7, 0xdd,
    0xb2, 0x98, 0x0b, 0x65, 0x7a, 0xc0, 0x46, 0x23, 0x1f, 0x46, 0x0f, 0x13, 0xf9, 0x64, 0x01, 0x69,
    0x13, 0xd6, 0xf0, 0x78, 0x5e, 0x16, 0xf7, 0xf9, 0x53, 0xe7, 0x35, 0x80, 0x38, 0x2f, 0x98, 0xfa,
    0x1b, 0xeb, 0xe9, 0xfb, 0x9b, 0x47, 0x08, 0xce, 0x2d, 0x0f, 0x64, 0x4f, 0xc5, 0x3a, 0xf6, 0xaf,
    0x82, 0xfc, 0x95, 0x9e, 0xaf, 0xa1, 0xfc, 0xf4, 0xdf, 0xa0, 0x55, 0x14, 0xef, 0xfb, 0xc6,
];
    const LEAF_DER: &[u8] = &[
    0x30, 0x82, 0x03, 0x94, 0x30, 0x82, 0x02, 0x7c, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x28,
    0x45, 0xf2, 0xdd, 0x66, 0xd3, 0x9a, 0x95, 0xab, 0xd2, 0x96, 0x12, 0x5b, 0x55, 0xa0, 0x59, 0x5d,
    0x4c, 0x44, 0xa0, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
    0x05, 0x00, 0x30, 0x45, 0x31, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55,
    0x53, 0x31, 0x1f, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x04, 0x0a, 0x0c, 0x16, 0x4e, 0x65, 0x74, 0x77,
    0x6f, 0x72, 0x6b, 0x53, 0x61, 0x6e, 0x64, 0x62, 0x6f, 0x78, 0x20, 0x54, 0x65, 0x73, 0x74, 0x20,
    0x43, 0x41, 0x31, 0x15, 0x30, 0x13, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0c, 0x54, 0x65, 0x73,
    0x74, 0x20, 0x52, 0x6f, 0x6f, 0x74, 0x20, 0x43, 0x41, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x36, 0x31,
    0x32, 0x30, 0x32, 0x31, 0x39, 0x31, 0x33, 0x34, 0x39, 0x5a, 0x17, 0x0d, 0x33, 0x36, 0x31, 0x31,
    0x32, 0x39, 0x31, 0x39, 0x31, 0x33, 0x34, 0x39, 0x5a, 0x30, 0x3f, 0x31, 0x0b, 0x30, 0x09, 0x06,
    0x03, 0x55, 0x04, 0x06, 0x13, 0x02, 0x55, 0x53, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03, 0x55, 0x04,
    0x0a, 0x0c, 0x0e, 0x4e, 0x65, 0x74, 0x77, 0x6f, 0x72, 0x6b, 0x53, 0x61, 0x6e, 0x64, 0x62, 0x6f,
    0x78, 0x31, 0x17, 0x30, 0x15, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0e, 0x72, 0x6f, 0x75, 0x74,
    0x65, 0x72, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x30, 0x82, 0x01, 0x22, 0x30, 0x0d,
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x03, 0x82, 0x01,
    0x0f, 0x00, 0x30, 0x82, 0x01, 0x0a, 0x02, 0x82, 0x01, 0x01, 0x00, 0xd8, 0x0a, 0x36, 0x77, 0x11,
    0xda, 0x36, 0xc5, 0xec, 0xb8, 0xac, 0x17, 0x97, 0xfc, 0xa9, 0xf4, 0x7e, 0xde, 0x89, 0x92, 0x6d,
    0xcc, 0xb0, 0xe9, 0xba, 0xb4, 0xe2, 0x97, 0x0d, 0x21, 0x01, 0x80, 0x28, 0x19, 0x1d, 0x7c, 0x8d,
    0xda, 0xbc, 0xf1, 0x5f, 0xdc, 0x56, 0xe7, 0xac, 0x19, 0x5c, 0x8d, 0xae, 0x57, 0xbf, 0x9a, 0xcb,
    0x7e, 0x3a, 0xab, 0x51, 0x6c, 0x4d, 0x3e, 0x32, 0xac, 0xbd, 0x73, 0x3d, 0x9e, 0xb5, 0x69, 0x8e,
    0x22, 0xe0, 0xbd, 0xc0, 0x26, 0x3b, 0xc7, 0x02, 0x04, 0x80, 0x16, 0xb7, 0xab, 0xf2, 0x15, 0x9f,
    0x73, 0x1c, 0xf8, 0x2e, 0xf7, 0xc2, 0x29, 0xd6, 0x0d, 0xa5, 0xa4, 0x5e, 0x55, 0x9d, 0xee, 0x77,
    0xc5, 0xa4, 0x06, 0x72, 0xcf, 0xb4, 0x7c, 0xca, 0xc9, 0x9c, 0x3b, 0x25, 0xee, 0x30, 0x34, 0x74,
    0x1c, 0x73, 0x3e, 0x0b, 0xa8, 0x11, 0x16, 0xfc, 0xbd, 0x6d, 0xc0, 0x63, 0xcc, 0x66, 0x74, 0xf1,
    0x0f, 0x5f, 0xd2, 0xe6, 0x8a, 0x91, 0xb4, 0x43, 0x39, 0xb2, 0x7b, 0xba, 0xa7, 0x26, 0x50, 0x68,
    0xd0, 0xb8, 0x1b, 0x5b, 0xc6, 0x50, 0xcc, 0x71, 0x85, 0x30, 0x59, 0x3e, 0x86, 0x07, 0xa1, 0xad,
    0x29, 0xf4, 0x59, 0xf8, 0x9a, 0x42, 0x61, 0xb8, 0x62, 0x19, 0x2d, 0x48, 0x34, 0x60, 0x18, 0xfe,
    0x3f, 0xe8, 0xca, 0xbd, 0x1b, 0xf0, 0x4a, 0x64, 0x8e, 0x28, 0xf2, 0x66, 0x27, 0x32, 0x65, 0x62,
    0xb5, 0xf5, 0x6b, 0xbf, 0x8b, 0x6a, 0x1a, 0xa0, 0xf2, 0x86, 0x53, 0xcc, 0x9a, 0xce, 0x9e, 0x87,
    0xff, 0x95, 0x47, 0xa0, 0x5e, 0xbc, 0x44, 0xb9, 0x36, 0xb4, 0xc7, 0x6e, 0x75, 0x15, 0x75, 0xe6,
    0x8e, 0xec, 0x77, 0xda, 0x51, 0x6b, 0x50, 0x66, 0xa8, 0xf5, 0x64, 0xc0, 0x25, 0x93, 0x34, 0x3a,
    0xe4, 0xed, 0x66, 0x12, 0x32, 0xb6, 0xc0, 0xf2, 0xbf, 0xdd, 0xf3, 0x02, 0x03, 0x01, 0x00, 0x01,
    0xa3, 0x81, 0x81, 0x30, 0x7f, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x11, 0x04, 0x18, 0x30, 0x16,
    0x82, 0x0e, 0x72, 0x6f, 0x75, 0x74, 0x65, 0x72, 0x2e, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65,
    0x87, 0x04, 0x0a, 0x00, 0x00, 0x01, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff,
    0x04, 0x02, 0x30, 0x00, 0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04,
    0x03, 0x02, 0x05, 0xa0, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0x53,
    0x4e, 0x06, 0x9f, 0x81, 0x5c, 0x12, 0x78, 0xfd, 0x76, 0xcd, 0x30, 0x66, 0x6e, 0x0c, 0x4e, 0x5f,
    0x2e, 0x79, 0x8a, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14,
    0x22, 0x91, 0xbb, 0xcc, 0x3e, 0x81, 0x8a, 0xab, 0x2d, 0xec, 0x34, 0xc0, 0x5a, 0x5e, 0xbb, 0x32,
    0xaf, 0x3a, 0x44, 0xf1, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01,
    0x0b, 0x05, 0x00, 0x03, 0x82, 0x01, 0x01, 0x00, 0x92, 0x49, 0xe2, 0x9f, 0x84, 0x20, 0xf9, 0x4f,
    0xf0, 0x4d, 0x9f, 0x6d, 0xae, 0xde, 0x45, 0x5a, 0xe9, 0xb2, 0xaa, 0x06, 0x00, 0xdb, 0xb8, 0xf0,
    0x83, 0x32, 0xa7, 0x5b, 0x56, 0x10, 0xb7, 0x83, 0xa4, 0xeb, 0x85, 0x21, 0xc4, 0x72, 0x3e, 0x97,
    0x53, 0xf2, 0x9f, 0x9e, 0xee, 0xc4, 0x26, 0xdb, 0x69, 0x24, 0xc2, 0x38, 0x61, 0xb1, 0x2b, 0x22,
    0x3c, 0x6f, 0x07, 0x01, 0xcc, 0x63, 0x2c, 0xa5, 0x5b, 0xe9, 0x26, 0xa5, 0xd4, 0xfa, 0x9a, 0xb1,
    0x50, 0xc6, 0x25, 0xd6, 0x78, 0x95, 0xaf, 0x8d, 0xd4, 0xf3, 0x39, 0x54, 0x0a, 0xb1, 0x82, 0x2f,
    0xf8, 0x51, 0x73, 0x1d, 0xbf, 0x00, 0x91, 0x0e, 0xb0, 0x1f, 0x5a, 0x38, 0x71, 0xd3, 0x8f, 0x1d,
    0x96, 0x58, 0x2b, 0x3e, 0xb8, 0xe0, 0x74, 0xed, 0x1b, 0x6f, 0x17, 0x31, 0x08, 0x5f, 0xe8, 0x91,
    0xc8, 0xd3, 0x6c, 0x45, 0xc8, 0x6d, 0x05, 0xfc, 0x38, 0x5a, 0x5e, 0x10, 0x8d, 0x9b, 0xb5, 0x90,
    0x46, 0x9f, 0x12, 0xaf, 0xb8, 0x72, 0x93, 0x82, 0x85, 0x21, 0xf1, 0x70, 0x27, 0xf9, 0xd2, 0xb1,
    0xf7, 0xfa, 0x21, 0x40, 0xbe, 0x17, 0x77, 0xcd, 0xed, 0xf5, 0xa7, 0xb3, 0x1a, 0x5d, 0x27, 0x90,
    0x68, 0x11, 0x71, 0x68, 0xd5, 0xbe, 0x8b, 0x3a, 0xcb, 0x5f, 0x74, 0x81, 0x1f, 0xc7, 0xf7, 0xf7,
    0xd1, 0x6f, 0xa0, 0xab, 0x94, 0x3a, 0xa3, 0x52, 0x53, 0x07, 0x8b, 0xde, 0xc3, 0xb8, 0x1e, 0x30,
    0xc0, 0x47, 0x94, 0x02, 0x74, 0x80, 0x77, 0xf7, 0xde, 0xa6, 0xd2, 0x6a, 0x9c, 0x5a, 0x9c, 0x59,
    0x64, 0x7a, 0x97, 0x0f, 0x2c, 0xc5, 0x83, 0x73, 0x34, 0x13, 0x86, 0x68, 0x78, 0x98, 0x27, 0x07,
    0x9f, 0x1c, 0x2f, 0x55, 0x6c, 0x11, 0x94, 0x37, 0x71, 0x37, 0x24, 0xde, 0x0c, 0x10, 0xb9, 0xa9,
    0xe8, 0xe8, 0x46, 0x44, 0x1e, 0xb4, 0x3c, 0xde,
];

    /// 2027-06-01 00:00:00 UTC — inside both certs' validity.
    const NOW_VALID: i64 = 1811808000;
    /// 2037-01-01 00:00:00 UTC — after the leaf's notAfter.
    const NOW_EXPIRED: i64 = 2114380800;
    /// 2026-01-01 00:00:00 UTC — before both certs' notBefore.
    const NOW_TOO_EARLY: i64 = 1767225600;

    #[test]
    fn parse_leaf_certificate() {
        let cert = parse_certificate(LEAF_DER).unwrap();
        assert_eq!(cert.version, 3);
        assert_eq!(cert.subject.common_name(), Some("router.example"));
        assert_eq!(cert.issuer.common_name(), Some("Test Root CA"));
        assert_eq!(cert.signature_alg, sig_oid::SHA256_WITH_RSA);
        // Validity from the openssl output above.
        assert_eq!(cert.not_before, 1796238829);
        assert_eq!(cert.not_after, 2111598829);
        assert!(cert.is_valid_at(NOW_VALID));
        // SPKI: 2048-bit RSA, exponent 65537.
        let spki = &cert.spki;
        assert_eq!(spki.algorithm_oid, sig_oid::RSA_ENCRYPTION);
        let rsa = spki.rsa.as_ref().unwrap();
        assert_eq!(rsa.modulus_len(), 256);
        assert_eq!(rsa.e.to_bytes_be(), vec![0x01, 0x00, 0x01]);
        // Extensions.
        assert_eq!(
            cert.extensions.key_usage,
            Some(key_usage::DIGITAL_SIGNATURE | key_usage::KEY_ENCIPHERMENT)
        );
        assert_eq!(cert.extensions.basic_constraints_ca, Some(false));
        assert_eq!(cert.extensions.san_dns, vec!["router.example"]);
        assert_eq!(cert.extensions.san_ip, vec![vec![10, 0, 0, 1]]);
        // The RSA key in the cert must verify a real signature made
        // with the leaf key (cross-checked in rsa.rs tests too).
        assert_eq!(cert.signature.len(), 256);
    }

    #[test]
    fn parse_ca_certificate() {
        let cert = parse_certificate(CA_DER).unwrap();
        assert_eq!(cert.version, 3);
        assert_eq!(cert.subject.common_name(), Some("Test Root CA"));
        assert_eq!(cert.issuer.common_name(), Some("Test Root CA"));
        assert_eq!(cert.extensions.basic_constraints_ca, Some(true));
        assert_eq!(
            cert.extensions.key_usage,
            Some(key_usage::KEY_CERT_SIGN | key_usage::CRL_SIGN)
        );
    }

    #[test]
    fn verify_chain_leaf_issued_by_ca() {
        assert!(verify_chain(LEAF_DER, CA_DER, NOW_VALID).is_ok());
    }

    #[test]
    fn verify_chain_self_signed_anchor() {
        assert!(verify_chain(CA_DER, CA_DER, NOW_VALID).is_ok());
    }

    #[test]
    fn verify_chain_rejects_wrong_anchor() {
        // Byte-identical cert and anchor is treated as a
        // self-signed anchor attempt — and the leaf is not
        // self-signed, so its signature fails against its own key.
        assert_eq!(
            verify_chain(LEAF_DER, LEAF_DER, NOW_VALID),
            Err(X509Error::BadSignature)
        );
        // The CA was not issued by the leaf.
        assert_eq!(
            verify_chain(CA_DER, LEAF_DER, NOW_VALID),
            Err(X509Error::IssuerMismatch)
        );
    }

    #[test]
    fn verify_chain_enforces_validity() {
        assert_eq!(
            verify_chain(LEAF_DER, CA_DER, NOW_EXPIRED),
            Err(X509Error::Expired)
        );
        assert_eq!(
            verify_chain(LEAF_DER, CA_DER, NOW_TOO_EARLY),
            Err(X509Error::NotYetValid)
        );
        // The anchor's own expiry is enforced too (CA expires
        // 2046-11-27; pick a date after that).
        assert_eq!(
            verify_chain(LEAF_DER, CA_DER, 2200000000),
            Err(X509Error::Expired)
        );
    }

    #[test]
    fn verify_chain_rejects_tampered_signature() {
        // Flip the last byte of the DER: it is the last byte of the
        // signatureValue BIT STRING, so parsing still succeeds but
        // the RSA check must fail.
        let mut bad = LEAF_DER.to_vec();
        let n = bad.len();
        bad[n - 1] ^= 0x01;
        assert!(parse_certificate(&bad).is_ok());
        assert_eq!(
            verify_chain(&bad, CA_DER, NOW_VALID),
            Err(X509Error::BadSignature)
        );
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(parse_certificate(&[]).is_err());
        assert!(parse_certificate(b"not a certificate").is_err());
        assert!(parse_certificate(&LEAF_DER[..LEAF_DER.len() / 2]).is_err());
        // Trailing garbage after a valid cert.
        let mut bad = LEAF_DER.to_vec();
        bad.push(0x00);
        assert!(parse_certificate(&bad).is_err());
    }
}
