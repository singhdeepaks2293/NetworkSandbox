//! Minimal DER (Distinguished Encoding Rules) parser from scratch.
//!
//! X.509 certificates, RSA public keys and PKCS#8 private keys are all
//! DER-encoded ASN.1, so IKEv2 certificate authentication (RFC 7296
//! §2.15) needs a parser before any certificate can be read. This
//! module is that parser: TLV framing plus typed accessors for the
//! value types X.509 uses.
//!
//! References:
//! - ITU-T X.690 (BER/DER): tag/length/value framing, short and long
//!   form lengths, constructed vs primitive, explicit/implicit tags.
//! - RFC 5280 §4.1 (X.509 certificate structure, which types appear
//!   where) and §4.1.2.5 (UTCTime / GeneralizedTime validity).
//! - RFC 8017 §A.1 (RSA public/private key ASN.1, parsed via this
//!   module by [`crate::rsa`]).
//!
//! Design notes:
//! - Pure functions over borrowed byte slices; no allocation except
//!   where a decoded value must be owned (OID arcs, strings).
//! - Strict bounds checks everywhere. Malformed input returns
//!   [`DerError`]; this module never panics on input data (indexing
//!   is always preceded by a length check).
//! - Only single-byte tags with tag number < 31 and the high-tag-number
//!   form are supported; tag numbers are capped at 4 bytes (tag
//!   numbers above 2^28 are not valid DER in practice and are
//!   rejected rather than overflowed).
//! - Lengths use the DER definite form only: short form (0..=127)
//!   and long form with 1..=4 length bytes. Indefinite length
//!   (0x80) is BER, not DER, and is rejected.
//!
//! Assumption (documented for the integrator): the bignum worker (W1)
//! delivers `crate::bignum::BigUint`; this module does not depend on
//! it — only [`crate::rsa`] and [`crate::x509`] do.

use std::fmt;

/// Errors returned by the DER parser. All are data errors, never panics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerError {
    /// Input ended before a complete TLV could be read.
    Truncated,
    /// A tag byte (or high-tag-number form) is malformed.
    InvalidTag,
    /// A length field is malformed (indefinite form, too many length
    /// bytes, or a length that overruns the input).
    InvalidLength,
    /// The value bytes do not match the claimed tag (e.g. a BIT
    /// STRING with an out-of-range unused-bits count, an INTEGER
    /// with a leading zero that is not required, a bad OID arc).
    InvalidValue(&'static str),
    /// Bytes remain after the top-level value was parsed.
    TrailingData,
    /// The tag is well-formed but this parser does not implement it.
    Unsupported(&'static str),
}

impl fmt::Display for DerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DerError::Truncated => write!(f, "DER input truncated"),
            DerError::InvalidTag => write!(f, "DER tag malformed"),
            DerError::InvalidLength => write!(f, "DER length malformed"),
            DerError::InvalidValue(msg) => write!(f, "DER value invalid: {msg}"),
            DerError::TrailingData => write!(f, "trailing data after DER value"),
            DerError::Unsupported(msg) => write!(f, "DER feature unsupported: {msg}"),
        }
    }
}

impl std::error::Error for DerError {}

/// Universal-class tag numbers (ITU-T X.690 §8.2, Table 1).
pub mod tag {
    /// BOOLEAN (0x01).
    pub const BOOLEAN: u32 = 1;
    /// INTEGER (0x02).
    pub const INTEGER: u32 = 2;
    /// BIT STRING (0x03).
    pub const BIT_STRING: u32 = 3;
    /// OCTET STRING (0x04).
    pub const OCTET_STRING: u32 = 4;
    /// NULL (0x05).
    pub const NULL: u32 = 5;
    /// OBJECT IDENTIFIER (0x06).
    pub const OBJECT_IDENTIFIER: u32 = 6;
    /// UTF8String (0x0C).
    pub const UTF8_STRING: u32 = 12;
    /// SEQUENCE / SEQUENCE OF (0x10, constructed).
    pub const SEQUENCE: u32 = 16;
    /// SET / SET OF (0x11, constructed).
    pub const SET: u32 = 17;
    /// PrintableString (0x13).
    pub const PRINTABLE_STRING: u32 = 19;
    /// TeletexString / T61String (0x14).
    pub const TELETEX_STRING: u32 = 20;
    /// IA5String (0x16).
    pub const IA5_STRING: u32 = 22;
    /// UTCTime (0x17).
    pub const UTC_TIME: u32 = 23;
    /// GeneralizedTime (0x18).
    pub const GENERALIZED_TIME: u32 = 24;
    /// UniversalString (0x1C).
    pub const UNIVERSAL_STRING: u32 = 28;
    /// BMPString (0x1E).
    pub const BMP_STRING: u32 = 30;
}

/// One parsed TLV (tag/length/value) triple.
///
/// `value` borrows the input slice; nothing is copied. `total_len` is
/// the number of input bytes the whole TLV occupies (header + value),
/// so a caller can advance past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// ASN.1 class: 0 universal, 1 application, 2 context-specific,
    /// 3 private (ITU-T X.690 §8.1.2.2).
    pub class: u8,
    /// True when the constructed bit (0x20) is set.
    pub constructed: bool,
    /// Tag number (decoded from the high-tag-number form when needed).
    pub tag: u32,
    /// Length of the value in bytes.
    pub len: usize,
    /// The value bytes (exactly `len` bytes).
    pub value: &'a [u8],
    /// Total bytes of this TLV including its header.
    pub total_len: usize,
}

impl<'a> Tlv<'a> {
    /// True for universal-class tags (class 0).
    pub fn is_universal(&self) -> bool {
        self.class == 0
    }

    /// True for context-specific tags such as `[0]` / `[3]`
    /// (class 2), used for explicit/implicit tagging in X.509.
    pub fn is_context(&self) -> bool {
        self.class == 2
    }

    /// Check that this TLV has the expected universal tag; returns
    /// [`DerError::InvalidValue`] otherwise.
    pub fn expect(&self, tag: u32) -> Result<(), DerError> {
        if self.is_universal() && self.tag == tag {
            Ok(())
        } else {
            Err(DerError::InvalidValue("unexpected tag"))
        }
    }

    /// Parse the value of a constructed TLV as a sequence of child
    /// TLVs (ITU-T X.690 §8.1.1: the value is the concatenation of
    /// the children's encodings).
    pub fn children(&self) -> Result<Vec<Tlv<'a>>, DerError> {
        if !self.constructed {
            return Err(DerError::InvalidValue("not constructed"));
        }
        let mut out = Vec::new();
        let mut rest = self.value;
        while !rest.is_empty() {
            let (child, used) = parse_tlv(rest)?;
            out.push(child);
            rest = &rest[used..];
        }
        Ok(out)
    }

    /// Interpret the value as an INTEGER and return its big-endian
    /// magnitude bytes (ITU-T X.690 §8.3). A leading 0x00 byte that
    /// only carries the sign is stripped; a non-minimal encoding
    /// (extra leading zero, or a high bit set without a leading
    /// zero on a positive value) is rejected as non-DER.
    pub fn integer_bytes(&self) -> Result<&'a [u8], DerError> {
        self.expect(tag::INTEGER)?;
        let v = self.value;
        if v.is_empty() {
            return Err(DerError::InvalidValue("empty INTEGER"));
        }
        // DER §8.3.2: minimal-length encoding; a leading zero byte
        // is allowed only when the next byte has its high bit set.
        if v.len() > 1 && v[0] == 0 && v[1] & 0x80 == 0 {
            return Err(DerError::InvalidValue("non-minimal INTEGER"));
        }
        if v[0] == 0x00 {
            Ok(&v[1..])
        } else {
            Ok(v)
        }
    }

    /// Interpret the value as an INTEGER that fits in a `u32`
    /// (used for X.509 version numbers and small fields).
    pub fn integer_u32(&self) -> Result<u32, DerError> {
        let bytes = self.integer_bytes()?;
        if bytes.len() > 4 {
            return Err(DerError::InvalidValue("INTEGER too large for u32"));
        }
        let mut out: u32 = 0;
        for &b in bytes {
            out = (out << 8) | b as u32;
        }
        Ok(out)
    }

    /// Interpret the value as an OCTET STRING and return its bytes
    /// (ITU-T X.690 §8.7).
    pub fn octet_string(&self) -> Result<&'a [u8], DerError> {
        self.expect(tag::OCTET_STRING)?;
        Ok(self.value)
    }

    /// Interpret the value as a BIT STRING (ITU-T X.690 §8.6) and
    /// return `(unused_bits, content_bytes)`. The first value byte
    /// is the unused-bits count (0..=7); it must be zero when the
    /// content is empty.
    pub fn bit_string(&self) -> Result<(u8, &'a [u8]), DerError> {
        self.expect(tag::BIT_STRING)?;
        if self.value.is_empty() {
            return Err(DerError::InvalidValue("empty BIT STRING"));
        }
        let unused = self.value[0];
        if unused > 7 {
            return Err(DerError::InvalidValue("BIT STRING unused-bits > 7"));
        }
        if self.value.len() == 1 && unused != 0 {
            return Err(DerError::InvalidValue(
                "BIT STRING unused-bits nonzero with no content",
            ));
        }
        Ok((unused, &self.value[1..]))
    }

    /// Interpret the value as a BOOLEAN (ITU-T X.690 §8.2). DER
    /// requires the content octet to be 0x00 (FALSE) or 0xFF (TRUE).
    pub fn boolean(&self) -> Result<bool, DerError> {
        self.expect(tag::BOOLEAN)?;
        if self.value.len() != 1 {
            return Err(DerError::InvalidValue("BOOLEAN length != 1"));
        }
        match self.value[0] {
            0x00 => Ok(false),
            0xFF => Ok(true),
            _ => Err(DerError::InvalidValue("BOOLEAN value not 0x00/0xFF")),
        }
    }

    /// Interpret the value as NULL (ITU-T X.690 §8.8): the value
    /// must be empty.
    pub fn null(&self) -> Result<(), DerError> {
        self.expect(tag::NULL)?;
        if self.value.is_empty() {
            Ok(())
        } else {
            Err(DerError::InvalidValue("NULL with content"))
        }
    }

    /// Interpret the value as an OBJECT IDENTIFIER (ITU-T X.690
    /// §8.19) and return its arcs as a vector. The first byte packs
    /// arcs 0 and 1 as `40 * arc0 + arc1`; later arcs are base-128
    /// with the high bit set on all but the last byte of each arc.
    pub fn oid_arcs(&self) -> Result<Vec<u32>, DerError> {
        self.expect(tag::OBJECT_IDENTIFIER)?;
        let v = self.value;
        if v.is_empty() {
            return Err(DerError::InvalidValue("empty OBJECT IDENTIFIER"));
        }
        let mut arcs = Vec::with_capacity(v.len() + 1);
        let first = v[0] as u32;
        // Arc 0 is 0, 1 or 2; for arc 0/1 the second arc is < 40.
        if first < 40 {
            arcs.push(0);
            arcs.push(first);
        } else if first < 80 {
            arcs.push(1);
            arcs.push(first - 40);
        } else {
            arcs.push(2);
            arcs.push(first - 80);
        }
        let mut i = 1;
        while i < v.len() {
            // Base-128 arc: at most 5 bytes for a u32 (35 bits).
            let mut arc: u64 = 0;
            let start = i;
            loop {
                if i >= v.len() {
                    return Err(DerError::InvalidValue(
                        "OBJECT IDENTIFIER truncated arc",
                    ));
                }
                if i - start >= 5 {
                    return Err(DerError::InvalidValue(
                        "OBJECT IDENTIFIER arc too large",
                    ));
                }
                let b = v[i];
                i += 1;
                arc = (arc << 7) | (b & 0x7F) as u64;
                if b & 0x80 == 0 {
                    break;
                }
            }
            // DER §8.19.2: the first byte of an arc must not be 0x80
            // (that would be a non-minimal leading zero group).
            if i - start > 1 && v[start] == 0x80 {
                return Err(DerError::InvalidValue(
                    "OBJECT IDENTIFIER non-minimal arc",
                ));
            }
            if arc > u32::MAX as u64 {
                return Err(DerError::InvalidValue(
                    "OBJECT IDENTIFIER arc overflow",
                ));
            }
            arcs.push(arc as u32);
        }
        Ok(arcs)
    }

    /// Interpret the value as an OBJECT IDENTIFIER and return its
    /// dotted-decimal string (e.g. `"1.2.840.113549.1.1.11"`).
    pub fn oid_string(&self) -> Result<String, DerError> {
        let arcs = self.oid_arcs()?;
        let mut s = String::new();
        for (i, arc) in arcs.iter().enumerate() {
            if i > 0 {
                s.push('.');
            }
            s.push_str(&arc.to_string());
        }
        Ok(s)
    }

    /// Interpret the value as one of the X.509 directory string
    /// types (PrintableString, UTF8String, IA5String, TeletexString,
    /// BMPString, UniversalString) and return its bytes. Printable /
    /// IA5 / Teletex are ASCII-compatible; UTF8 is validated as UTF-8
    /// by the caller via [`Tlv::string`]. BMP/Universal are returned
    /// raw (the caller decodes them if needed).
    pub fn string_bytes(&self) -> Result<&'a [u8], DerError> {
        if !self.is_universal() {
            return Err(DerError::InvalidValue("not a string tag"));
        }
        match self.tag {
            tag::PRINTABLE_STRING
            | tag::UTF8_STRING
            | tag::IA5_STRING
            | tag::TELETEX_STRING
            | tag::BMP_STRING
            | tag::UNIVERSAL_STRING => Ok(self.value),
            _ => Err(DerError::InvalidValue("not a string tag")),
        }
    }

    /// Interpret the value as a directory string and return it as a
    /// Rust `String`. UTF8String must be valid UTF-8; the
    /// ASCII-compatible types are returned as-is (lossy only if a
    /// byte is outside ASCII, which is malformed for those types —
    /// such bytes are replaced rather than failing the whole
    /// certificate, matching how names are display-only here).
    pub fn string(&self) -> Result<String, DerError> {
        let bytes = self.string_bytes()?;
        match self.tag {
            tag::UTF8_STRING => String::from_utf8(bytes.to_vec())
                .map_err(|_| DerError::InvalidValue("invalid UTF8String")),
            tag::BMP_STRING => {
                // BMPString is UCS-2 big-endian; decode the BMP
                // subset, replacing unpaired surrogates.
                if bytes.len() % 2 != 0 {
                    return Err(DerError::InvalidValue("odd-length BMPString"));
                }
                let mut s = String::new();
                for pair in bytes.as_chunks::<2>().0 {
                    let unit = u16::from_be_bytes([pair[0], pair[1]]);
                    s.push(char::from_u32(unit as u32).unwrap_or('\u{FFFD}'));
                }
                Ok(s)
            }
            _ => Ok(String::from_utf8_lossy(bytes).into_owned()),
        }
    }

    /// Interpret the value as a UTCTime or GeneralizedTime and
    /// return Unix seconds (RFC 5280 §4.1.2.5). Accepts the forms
    /// `YYMMDDHHMMSSZ`, `YYMMDDHHMMZ` (UTCTime) and
    /// `YYYYMMDDHHMMSSZ`, `YYYYMMDDHHMMZ` (GeneralizedTime), plus
    /// numeric `±HHMM` zone offsets instead of `Z`. UTCTime years
    /// 00–49 map to 2000–2049, 50–99 to 1950–1999.
    pub fn time_unix(&self) -> Result<i64, DerError> {
        if !self.is_universal()
            || (self.tag != tag::UTC_TIME && self.tag != tag::GENERALIZED_TIME)
        {
            return Err(DerError::InvalidValue("not a time tag"));
        }
        let v = self.value;
        // Minimum: YYMMDDHHMM + zone = 11 bytes (UTCTime),
        // YYYYMMDDHHMM + zone = 13 bytes (GeneralizedTime).
        if v.len() < 11 {
            return Err(DerError::InvalidValue("time too short"));
        }
        let is_utc = self.tag == tag::UTC_TIME;
        let (year, rest) = if is_utc {
            let yy = two_digits(v, 0)? as i64;
            let year = if yy < 50 { 2000 + yy } else { 1900 + yy };
            (year, &v[2..])
        } else {
            if v.len() < 13 {
                return Err(DerError::InvalidValue("GeneralizedTime too short"));
            }
            let year = four_digits(v, 0)?;
            (year, &v[4..])
        };
        // rest: MMDDHHMM[SS](Z|+HHMM|-HHMM)
        if rest.len() < 8 {
            return Err(DerError::InvalidValue("time too short"));
        }
        let month = two_digits(rest, 0)? as i64;
        let day = two_digits(rest, 2)? as i64;
        let hour = two_digits(rest, 4)? as i64;
        let minute = two_digits(rest, 6)? as i64;
        let mut idx = 8;
        let mut second: i64 = 0;
        if idx < rest.len() && rest[idx].is_ascii_digit() {
            if idx + 1 >= rest.len() {
                return Err(DerError::InvalidValue("time truncated seconds"));
            }
            second = two_digits(rest, idx)? as i64;
            idx += 2;
        }
        // Optional fractional seconds (GeneralizedTime only, per
        // RFC 5280 the value may carry them; ignore the fraction).
        if idx < rest.len() && (rest[idx] == b'.' || rest[idx] == b',') {
            idx += 1;
            while idx < rest.len() && rest[idx].is_ascii_digit() {
                idx += 1;
            }
        }
        if idx >= rest.len() {
            return Err(DerError::InvalidValue("time missing zone"));
        }
        let mut offset_secs: i64 = 0;
        match rest[idx] {
            b'Z' => {
                idx += 1;
            }
            b'+' | b'-' => {
                let sign = if rest[idx] == b'+' { 1 } else { -1 };
                if rest.len() - idx < 5 {
                    return Err(DerError::InvalidValue("time bad zone offset"));
                }
                let oh = two_digits(rest, idx + 1)? as i64;
                let om = two_digits(rest, idx + 3)? as i64;
                if oh > 23 || om > 59 {
                    return Err(DerError::InvalidValue("time bad zone offset"));
                }
                offset_secs = sign * (oh * 3600 + om * 60);
                idx += 5;
            }
            _ => return Err(DerError::InvalidValue("time bad zone")),
        }
        if idx != rest.len() {
            return Err(DerError::InvalidValue("time trailing bytes"));
        }
        if !(1..=12).contains(&month)
            || !(1..=31).contains(&day)
            || hour > 23
            || minute > 59
            || second > 60
        {
            return Err(DerError::InvalidValue("time field out of range"));
        }
        let days = days_from_civil(year, month, day)
            .ok_or(DerError::InvalidValue("time date out of range"))?;
        Ok(days * 86400 + hour * 3600 + minute * 60 + second - offset_secs)
    }
}

/// Parse exactly one TLV at the start of `input` (ITU-T X.690 §8.1).
/// Returns the TLV and the number of input bytes it occupies.
/// A length that overruns the input is [`DerError::Truncated`]; a
/// length field that is itself malformed is [`DerError::InvalidLength`].
pub fn parse_tlv(input: &[u8]) -> Result<(Tlv<'_>, usize), DerError> {
    if input.is_empty() {
        return Err(DerError::Truncated);
    }
    let first = input[0];
    let class = first >> 6;
    let constructed = first & 0x20 != 0;
    let mut tag: u32 = (first & 0x1F) as u32;
    let mut idx = 1;
    if tag == 0x1F {
        // High-tag-number form (X.690 §8.1.2.4): base-128, at most
        // 4 bytes, first byte must not be 0x80.
        tag = 0;
        let start = idx;
        loop {
            if idx >= input.len() {
                return Err(DerError::Truncated);
            }
            if idx - start >= 4 {
                return Err(DerError::InvalidTag);
            }
            let b = input[idx];
            idx += 1;
            if idx - start == 1 && b == 0x80 {
                return Err(DerError::InvalidTag);
            }
            tag = (tag << 7) | (b & 0x7F) as u32;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    if idx >= input.len() {
        return Err(DerError::Truncated);
    }
    // Length (X.690 §8.1.3).
    let len_byte = input[idx];
    idx += 1;
    let len: usize = if len_byte & 0x80 == 0 {
        // Short form.
        len_byte as usize
    } else {
        let nbytes = (len_byte & 0x7F) as usize;
        if nbytes == 0 {
            // Indefinite form: BER only, never DER.
            return Err(DerError::InvalidLength);
        }
        if nbytes > 4 {
            return Err(DerError::InvalidLength);
        }
        if idx + nbytes > input.len() {
            return Err(DerError::Truncated);
        }
        let mut len: usize = 0;
        for i in 0..nbytes {
            // DER §8.1.3.5(b): the long form must not encode a
            // length that fits in the short form.
            if i == 0 && input[idx] == 0 {
                return Err(DerError::InvalidLength);
            }
            len = (len << 8) | input[idx + i] as usize;
        }
        // A long-form length that fits in one byte is non-DER.
        if len < 128 {
            return Err(DerError::InvalidLength);
        }
        idx += nbytes;
        len
    };
    if idx.checked_add(len).is_none_or(|end| end > input.len()) {
        return Err(DerError::Truncated);
    }
    let value = &input[idx..idx + len];
    Ok((
        Tlv {
            class,
            constructed,
            tag,
            len,
            value,
            total_len: idx + len,
        },
        idx + len,
    ))
}

/// Parse a complete DER document: exactly one top-level TLV and no
/// trailing bytes.
pub fn parse_der(input: &[u8]) -> Result<Tlv<'_>, DerError> {
    let (tlv, used) = parse_tlv(input)?;
    if used != input.len() {
        return Err(DerError::TrailingData);
    }
    Ok(tlv)
}

/// Sequential reader over concatenated TLVs (e.g. the children of a
/// SEQUENCE). Each [`Reader::next`] returns the next TLV in order.
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    /// Create a reader over `input`.
    pub fn new(input: &'a [u8]) -> Self {
        Reader { rest: input }
    }

    /// True when no bytes remain.
    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Bytes remaining.
    pub fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// Parse and consume the next TLV.
    pub fn next_tlv(&mut self) -> Result<Tlv<'a>, DerError> {
        let (tlv, used) = parse_tlv(self.rest)?;
        self.rest = &self.rest[used..];
        Ok(tlv)
    }

    /// Parse the next TLV and check its universal tag.
    pub fn next_expect(&mut self, tag: u32) -> Result<Tlv<'a>, DerError> {
        let tlv = self.next_tlv()?;
        tlv.expect(tag)?;
        Ok(tlv)
    }
}

/// Parse two ASCII decimal digits at `off` in `v`.
fn two_digits(v: &[u8], off: usize) -> Result<u32, DerError> {
    if off + 2 > v.len() || !v[off].is_ascii_digit() || !v[off + 1].is_ascii_digit() {
        return Err(DerError::InvalidValue("time digit expected"));
    }
    Ok(((v[off] - b'0') * 10 + (v[off + 1] - b'0')) as u32)
}

/// Parse four ASCII decimal digits at `off` in `v`.
fn four_digits(v: &[u8], off: usize) -> Result<i64, DerError> {
    if off + 4 > v.len() || v[off..off + 4].iter().any(|b| !b.is_ascii_digit()) {
        return Err(DerError::InvalidValue("time digit expected"));
    }
    let mut out: i64 = 0;
    for i in 0..4 {
        out = out * 10 + (v[off + i] - b'0') as i64;
    }
    Ok(out)
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's
/// days-from-civil algorithm). Returns `None` for an out-of-range
/// month/day combination (e.g. 30 February).
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1..=12).contains(&month) || day < 1 {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let dim = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day > dim {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let b = s.as_bytes();
        let mut i = 0;
        while i + 1 < b.len() {
            out.push(u8::from_str_radix(std::str::from_utf8(&b[i..i + 2]).unwrap(), 16).unwrap());
            i += 2;
        }
        out
    }

    #[test]
    fn integer_short_and_long_length() {
        // INTEGER 258: 02 02 01 02
        let blob = hex("02020102");
        let (t, used) = parse_tlv(&blob).unwrap();
        assert_eq!(used, 4);
        assert_eq!(t.integer_bytes().unwrap(), &[0x01, 0x02]);
        assert_eq!(t.integer_u32().unwrap(), 258);
        // INTEGER with a leading zero for the sign bit: 02 02 00 80
        let blob = hex("02020080");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.integer_bytes().unwrap(), &[0x80]);
        // Non-minimal INTEGER (extra leading zero) is rejected.
        let blob = hex("0203000001");
        assert!(parse_tlv(&blob)
            .unwrap()
            .0
            .integer_bytes()
            .is_err());
        // Long-form length: OCTET STRING of 200 zero bytes.
        let mut blob = vec![0x04, 0x81, 0xC8];
        blob.extend(vec![0u8; 200]);
        let (t, used) = parse_tlv(&blob).unwrap();
        assert_eq!(used, 203);
        assert_eq!(t.octet_string().unwrap().len(), 200);
        // Indefinite length is BER, not DER: rejected.
        assert_eq!(
            parse_tlv(&[0x04, 0x80, 0x00]),
            Err(DerError::InvalidLength)
        );
        // Truncated value.
        assert_eq!(parse_tlv(&[0x02, 0x05, 0x01]), Err(DerError::Truncated));
    }

    #[test]
    fn oid_decode() {
        // 1.2.840.113549.1.1.11 (sha256WithRSAEncryption, RFC 8017 §A.2.4)
        let blob = hex("06092a864886f70d01010b");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.oid_string().unwrap(), "1.2.840.113549.1.1.11");
        assert_eq!(
            t.oid_arcs().unwrap(),
            vec![1, 2, 840, 113549, 1, 1, 11]
        );
        // 2.5.29.19 (basicConstraints, RFC 5280 §4.2.1.9)
        let blob = hex("0603551d13");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.oid_string().unwrap(), "2.5.29.19");
        // 0.9.2342.19200300.100.1.25 (domainComponent)
        let blob = hex("060a0992268993f22c640119");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.oid_string().unwrap(), "0.9.2342.19200300.100.1.25");
    }

    #[test]
    fn sequence_children_and_explicit_tag() {
        // SEQUENCE { INTEGER 1, [0] { INTEGER 2 } } — explicit [0]
        // wrapping (RFC 5280 version field is [0] EXPLICIT).
        let blob = hex("3008020101a003020102");
        let top = parse_der(&blob).unwrap();
        top.expect(tag::SEQUENCE).unwrap();
        let kids = top.children().unwrap();
        assert_eq!(kids.len(), 2);
        assert_eq!(kids[0].integer_u32().unwrap(), 1);
        assert!(kids[1].is_context() && kids[1].tag == 0 && kids[1].constructed);
        let inner = kids[1].children().unwrap();
        assert_eq!(inner[0].integer_u32().unwrap(), 2);
        // Implicit [3] (primitive, no children): BIT STRING style.
        let blob = hex("83030100ff");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert!(t.is_context() && t.tag == 3 && !t.constructed);
        assert!(t.children().is_err());
    }

    #[test]
    fn bit_string_and_octet_string() {
        // BIT STRING '0110'B with 4 unused bits: 03 02 04 60
        let blob = hex("03020460");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.bit_string().unwrap(), (4, &[0x60][..]));
        // Unused-bits count > 7 is malformed.
        let blob = hex("03020800");
        assert!(parse_tlv(&blob).unwrap().0.bit_string().is_err());
        // BOOLEAN TRUE is 0xFF in DER, FALSE is 0x00.
        let blob = hex("0101ff");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert!(t.boolean().unwrap());
        let blob = hex("010101");
        assert!(parse_tlv(&blob).unwrap().0.boolean().is_err());
    }

    #[test]
    fn string_types() {
        let blob = hex("130e726f757465722e6578616d706c65");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.string().unwrap(), "router.example");
        let blob = hex("0c0b68656c6c6f20776f726c64");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.string().unwrap(), "hello world");
        let blob = hex("160831302e302e302e31");
        let (t, _) = parse_tlv(&blob).unwrap();
        // IA5String "10.0.0.1".
        assert_eq!(t.string().unwrap(), "10.0.0.1");
    }

    #[test]
    fn time_parsing() {
        // UTCTime "261202191349Z" = 2026-12-02 19:13:49 UTC.
        let blob = hex("170d3236313230323139313334395a");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.time_unix().unwrap(), 1796238829);
        // UTCTime year 49 -> 2049, year 50 -> 1950 (RFC 5280 §4.1.2.5.1).
        let blob = hex("170d3439303130313030303030305a");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.time_unix().unwrap(), 2493072000);
        let blob = hex("170d3530303130313030303030305a");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.time_unix().unwrap(), -631152000);
        // GeneralizedTime "20361129191349Z".
        let blob = hex("180f32303336313132393139313334395a");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.time_unix().unwrap(), 2111598829);
        // Zone offset +0530 shifts the instant back by 5h30m.
        let blob = hex("17113236313230323139313334392b30353330");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert_eq!(t.time_unix().unwrap(), 1796238829 - 5 * 3600 - 1800);
        // 30 February does not exist.
        let blob = hex("170d3236303233303030303030305a");
        let (t, _) = parse_tlv(&blob).unwrap();
        assert!(t.time_unix().is_err());
    }

    #[test]
    fn trailing_data_and_empty() {
        assert_eq!(parse_der(&[]), Err(DerError::Truncated));
        assert_eq!(
            parse_der(&hex("020101020101")),
            Err(DerError::TrailingData)
        );
    }
}
