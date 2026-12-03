//! Unsigned big integers from scratch — no crates.
//!
//! Representation: little-endian `u32` limbs, no trailing zero
//! limbs (zero is the empty limb vector). All operations are
//! correctness-first schoolbook / Knuth algorithms; see the timing
//! notes on [`BigUint::modpow`].
//!
//! References:
//! - D. E. Knuth, "The Art of Computer Programming", vol. 2, §4.3.1
//!   (Algorithm D, division; Algorithm M, multiplication).
//! - RFC 3526 (MODP Diffie-Hellman groups for IKE): the prime
//!   constants [`MODP_2048_HEX`], [`MODP_3072_HEX`] and
//!   [`MODP_4096_HEX`] are transcribed from RFC 3526 §3, §4 and §5
//!   (hex values as printed there, generator 2 for all three).
//!   The primes are also checked by the tests below: `2^(p-1) = 1
//!   mod p` (Fermat) for each one, which fails if any hex digit was
//!   mistranscribed.
//!
//! Timing properties (read before using with secrets):
//! - [`BigUint::add`], [`BigUint::sub`], [`BigUint::mul`] and the
//!   limb loop of [`BigUint::select`] run in time independent of the
//!   values (only of the limb lengths).
//! - [`BigUint::divmod`] (Knuth Algorithm D) has a fixed number of
//!   outer iterations, but the quotient-digit correction loop runs
//!   0, 1 or 2 times depending on the operands, so its timing is
//!   data-dependent. [`BigUint::modpow`] therefore has a fixed
//!   iteration count and a constant-time select between the
//!   square-only and square-and-multiply results, but it is NOT
//!   fully constant-time: the reduction step leaks a small amount
//!   of timing information through `divmod`. Do not rely on it for
//!   side-channel resistance against a local timing attacker; it
//!   prevents only the gross bit-dependent multiply skip of naive
//!   square-and-multiply. A Montgomery ladder / Montgomery
//!   reduction implementation would be the next hardening step.

use std::cmp::Ordering;

/// Unsigned big integer, little-endian `u32` limbs, trimmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    /// The value zero.
    pub fn zero() -> Self {
        BigUint { limbs: Vec::new() }
    }

    /// The value one.
    pub fn one() -> Self {
        BigUint { limbs: vec![1] }
    }

    /// Build from a limb vector, trimming trailing zero limbs.
    fn from_limbs(mut limbs: Vec<u32>) -> Self {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        BigUint { limbs }
    }

    /// Build from a `u32`.
    pub fn from_u32(v: u32) -> Self {
        if v == 0 {
            BigUint::zero()
        } else {
            BigUint { limbs: vec![v] }
        }
    }

    /// Build from a `u64`.
    pub fn from_u64(v: u64) -> Self {
        if v == 0 {
            BigUint::zero()
        } else if v <= u32::MAX as u64 {
            BigUint { limbs: vec![v as u32] }
        } else {
            BigUint {
                limbs: vec![v as u32, (v >> 32) as u32],
            }
        }
    }

    /// Build from big-endian bytes. Leading zero bytes are ignored;
    /// the empty slice is zero.
    pub fn from_bytes_be(bytes: &[u8]) -> Self {
        let mut limbs: Vec<u32> = Vec::with_capacity(bytes.len().div_ceil(4));
        for chunk in bytes.rchunks(4) {
            let mut limb = 0u32;
            for &b in chunk {
                limb = (limb << 8) | b as u32;
            }
            limbs.push(limb);
        }
        BigUint::from_limbs(limbs)
    }

    /// Build from a hex string (upper- or lowercase, ASCII
    /// whitespace ignored). Errors on an odd digit count or a
    /// non-hex digit.
    pub fn from_hex(s: &str) -> Result<Self, &'static str> {
        let digits: Vec<u8> = s
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        if !digits.len().is_multiple_of(2) {
            return Err("bignum from_hex: odd number of hex digits");
        }
        let mut bytes = Vec::with_capacity(digits.len() / 2);
        for pair in digits.chunks(2) {
            let hi = hex_val(pair[0])?;
            let lo = hex_val(pair[1])?;
            bytes.push((hi << 4) | lo);
        }
        Ok(BigUint::from_bytes_be(&bytes))
    }

    /// Minimal big-endian encoding (no leading zero bytes; zero
    /// encodes as the empty vector).
    pub fn to_bytes_be(&self) -> Vec<u8> {
        if self.is_zero() {
            return Vec::new();
        }
        let n = self.bit_len().div_ceil(8);
        self.to_bytes_be_fixed(n)
            .expect("minimal width always fits")
    }

    /// Fixed-width big-endian encoding, left-padded with zero
    /// bytes. Errors if the value does not fit in `width` bytes.
    pub fn to_bytes_be_fixed(&self, width: usize) -> Result<Vec<u8>, &'static str> {
        let n = self.bit_len().div_ceil(8);
        if n > width {
            return Err("bignum to_bytes_be_fixed: value too large for width");
        }
        let mut out = vec![0u8; width];
        for (i, &limb) in self.limbs.iter().enumerate() {
            // Limb i (little-endian) occupies bytes
            // [width - 4*(i+1), width - 4*i).
            let end = width.saturating_sub(4 * i);
            let start = end.saturating_sub(4);
            let bytes = limb.to_be_bytes();
            let take = end - start;
            out[start..end].copy_from_slice(&bytes[4 - take..]);
        }
        Ok(out)
    }

    /// Hex encoding (lowercase, minimal: no leading zero nibble;
    /// zero is "0").
    pub fn to_hex(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let bytes = self.to_bytes_be();
        let mut s = String::with_capacity(bytes.len() * 2);
        // First byte without padding (drops the leading zero
        // nibble, e.g. 0x01 -> "1" not "01"); the rest are
        // two digits each.
        s.push_str(&format!("{:x}", bytes[0]));
        for b in &bytes[1..] {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// True when the value is zero.
    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    /// True when the value is one.
    pub fn is_one(&self) -> bool {
        self.limbs.len() == 1 && self.limbs[0] == 1
    }

    /// True when the value is even (including zero).
    pub fn is_even(&self) -> bool {
        self.limbs.first().is_none_or(|l| l & 1 == 0)
    }

    /// Number of bits needed to represent the value (0 for zero).
    pub fn bit_len(&self) -> usize {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize),
        }
    }

    /// Value of bit `i` (bit 0 is the least significant).
    pub fn bit(&self, i: usize) -> bool {
        let limb = i / 32;
        let off = i % 32;
        self.limbs
            .get(limb)
            .is_some_and(|l| (l >> off) & 1 == 1)
    }

    /// Add. Never fails.
    pub fn add(&self, other: &Self) -> Self {
        let n = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry: u64 = 0;
        for i in 0..n {
            let a = self.limbs.get(i).copied().unwrap_or(0) as u64;
            let b = other.limbs.get(i).copied().unwrap_or(0) as u64;
            let s = a + b + carry;
            out.push(s as u32);
            carry = s >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        BigUint { limbs: out }
    }

    /// Subtract. Errors (underflow) when `other > self`.
    pub fn sub(&self, other: &Self) -> Result<Self, &'static str> {
        if self < other {
            return Err("bignum sub: underflow");
        }
        let mut out = vec![0u32; self.limbs.len()];
        let mut borrow: i64 = 0;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as i64;
            let b = other.limbs.get(i).copied().unwrap_or(0) as i64;
            let mut d = a - b - borrow;
            if d < 0 {
                d += 1 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out[i] = d as u32;
        }
        Ok(BigUint::from_limbs(out))
    }

    /// Schoolbook multiplication (Knuth Algorithm M).
    pub fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return BigUint::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry: u64 = 0;
            for (j, &b) in other.limbs.iter().enumerate() {
                // <= (2^32-1) + (2^32-1)^2 + (2^32-1) = 2^64-1.
                let cur = out[i + j] as u64 + a as u64 * b as u64 + carry;
                out[i + j] = cur as u32;
                carry = cur >> 32;
            }
            let mut k = i + other.limbs.len();
            while carry != 0 {
                let cur = out[k] as u64 + carry;
                out[k] = cur as u32;
                carry = cur >> 32;
                k += 1;
            }
        }
        BigUint::from_limbs(out)
    }

    /// Left shift by `shift` bits.
    fn shl_bits(&self, shift: u32) -> Self {
        if shift == 0 || self.is_zero() {
            return self.clone();
        }
        let limb_shift = (shift / 32) as usize;
        let bit_shift = shift % 32;
        let mut out = vec![0u32; self.limbs.len() + limb_shift + 1];
        for (i, &limb) in self.limbs.iter().enumerate() {
            let w = (limb as u64) << bit_shift;
            out[i + limb_shift] |= w as u32;
            out[i + limb_shift + 1] |= (w >> 32) as u32;
        }
        BigUint::from_limbs(out)
    }

    /// Right shift by `shift` bits.
    fn shr_bits(&self, shift: u32) -> Self {
        if shift == 0 || self.is_zero() {
            return self.clone();
        }
        let limb_shift = (shift / 32) as usize;
        let bit_shift = shift % 32;
        if limb_shift >= self.limbs.len() {
            return BigUint::zero();
        }
        let mut out = vec![0u32; self.limbs.len() - limb_shift];
        for i in 0..out.len() {
            // When bit_shift == 0, `hi << 32` has zeros in the low
            // 32 bits, so the truncation to u32 leaves just `lo`.
            let lo = self.limbs[i + limb_shift] as u64;
            let hi = self
                .limbs
                .get(i + limb_shift + 1)
                .copied()
                .unwrap_or(0) as u64;
            out[i] = ((lo >> bit_shift) | (hi << (32 - bit_shift))) as u32;
        }
        BigUint::from_limbs(out)
    }

    /// Quotient and remainder (Knuth Algorithm D). Errors on
    /// division by zero.
    pub fn divmod(&self, divisor: &Self) -> Result<(Self, Self), &'static str> {
        if divisor.is_zero() {
            return Err("bignum divmod: division by zero");
        }
        if self < divisor {
            return Ok((BigUint::zero(), self.clone()));
        }
        if divisor.limbs.len() == 1 {
            let d = divisor.limbs[0] as u64;
            let mut rem: u64 = 0;
            let mut q = vec![0u32; self.limbs.len()];
            for i in (0..self.limbs.len()).rev() {
                let cur = (rem << 32) | self.limbs[i] as u64;
                q[i] = (cur / d) as u32;
                rem = cur % d;
            }
            return Ok((BigUint::from_limbs(q), BigUint::from_u64(rem)));
        }
        // Multi-limb divisor: Knuth Algorithm D.
        let m = divisor.limbs.len();
        let n = self.limbs.len();
        let shift = divisor.limbs[m - 1].leading_zeros();
        let v = divisor.shl_bits(shift);
        let mut u = self.shl_bits(shift);
        u.limbs.resize(n + 1, 0);
        let mut q = vec![0u32; n - m + 1];
        for j in (0..=(n - m)).rev() {
            // qhat = (u[j+m]*B + u[j+m-1]) / v[m-1]
            let numerator = ((u.limbs[j + m] as u64) << 32) | u.limbs[j + m - 1] as u64;
            let v_top = v.limbs[m - 1] as u64;
            let mut qhat = numerator / v_top;
            let mut rhat = numerator % v_top;
            // Correct qhat (Knuth D3, at most two decrements).
            // The `qhat >= 2^32` test MUST come first and
            // short-circuit: do NOT clamp qhat to 2^32-1 up front
            // and recompute rhat — that recomputed rhat can exceed
            // 2^32, and `rhat << 32` below would then overflow u64
            // (silently wrapping in release builds) and produce a
            // wrong quotient digit. That was a real bug: it fired
            // for near-modulus operands (divisor top limb
            // 0xFFFFFFFF, dividend top limbs 0xFF...), e.g.
            // mul_mod(p-1, p-1, p) != 1. With the short-circuit,
            // the second test only ever runs with rhat < 2^32, so
            // `(rhat << 32) | u[...]` fits in u64. A residual
            // over-estimate of 1 is caught by the add-back step
            // below (Knuth D6).
            loop {
                if qhat >= (1u64 << 32)
                    || (m > 1
                        && qhat * v.limbs[m - 2] as u64
                            > ((rhat << 32) | u.limbs[j + m - 2] as u64))
                {
                    qhat -= 1;
                    rhat += v_top;
                    if rhat >= (1u64 << 32) {
                        break;
                    }
                } else {
                    break;
                }
            }
            // Clamp to a single base-B digit for the
            // multiply-subtract below (qhat can still be 2^32
            // here after an early break on rhat >= B; with qhat
            // = 2^32 the borrow in the multiply-subtract could
            // reach exactly 2^32 and truncate in the `borrow as
            // u32` cast). The clamp is safe: qhat is at most the
            // true digit + 1 at this point (Knuth D3), so the
            // clamped value is the true digit or one too large,
            // and one-too-large is fixed by the add-back step.
            // (rhat is dead after this point — do NOT recompute
            // it; that was the original bug.)
            if qhat >= (1u64 << 32) {
                qhat = (1u64 << 32) - 1;
            }
            // Multiply u[j..j+m] by qhat and subtract.
            let mut borrow: u64 = 0;
            for i in 0..m {
                let p = qhat * v.limbs[i] as u64 + borrow;
                let (new_u, under) = u.limbs[j + i].overflowing_sub(p as u32);
                u.limbs[j + i] = new_u;
                borrow = (p >> 32) + u64::from(under);
            }
            let (new_top, under_top) =
                u.limbs[j + m].overflowing_sub(borrow as u32);
            u.limbs[j + m] = new_top;
            if under_top {
                // qhat was one too large: add the divisor back.
                qhat -= 1;
                let mut carry: u64 = 0;
                for i in 0..m {
                    let s = u.limbs[j + i] as u64 + v.limbs[i] as u64 + carry;
                    u.limbs[j + i] = s as u32;
                    carry = s >> 32;
                }
                u.limbs[j + m] = u.limbs[j + m].wrapping_add(carry as u32);
            }
            q[j] = qhat as u32;
        }
        let r = BigUint::from_limbs(u.limbs[..m].to_vec()).shr_bits(shift);
        Ok((BigUint::from_limbs(q), r))
    }

    /// Remainder of `self / modulus`. Errors on modulus zero.
    pub fn rem(&self, modulus: &Self) -> Result<Self, &'static str> {
        Ok(self.divmod(modulus)?.1)
    }

    /// `(self * other) mod modulus`. Errors on modulus zero.
    pub fn mul_mod(&self, other: &Self, modulus: &Self) -> Result<Self, &'static str> {
        self.mul(other).rem(modulus)
    }

    /// `(self + other) mod modulus`. Errors on modulus zero.
    pub fn add_mod(&self, other: &Self, modulus: &Self) -> Result<Self, &'static str> {
        self.add(other).rem(modulus)
    }

    /// `(self - other) mod modulus`, in `[0, modulus)`. Errors on
    /// modulus zero.
    pub fn sub_mod(&self, other: &Self, modulus: &Self) -> Result<Self, &'static str> {
        if self >= other {
            self.sub(other)?.rem(modulus)
        } else {
            // self - other + modulus (other < modulus is the
            // normal case; reduce first so the result is in range
            // even when other >= modulus).
            let a = self.rem(modulus)?;
            let b = other.rem(modulus)?;
            if a >= b {
                a.sub(&b)
            } else {
                modulus.sub(&b)?.add(&a).rem(modulus)
            }
        }
    }

    /// Constant-time select: returns `a` when `bit == 0`, `b` when
    /// `bit == 1`. The limb loop always runs over the full padded
    /// length; `bit` must be 0 or 1.
    pub fn select(a: &Self, b: &Self, bit: u32) -> Self {
        debug_assert!(bit <= 1);
        let mask = 0u32.wrapping_sub(bit);
        let n = a.limbs.len().max(b.limbs.len());
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            let x = a.limbs.get(i).copied().unwrap_or(0);
            let y = b.limbs.get(i).copied().unwrap_or(0);
            out.push((x & !mask) | (y & mask));
        }
        BigUint::from_limbs(out)
    }

    /// `base^exp mod modulus` by square-and-multiply.
    ///
    /// The loop runs once per exponent bit and always computes both
    /// the square and the square-times-base, choosing between them
    /// with constant-time [`BigUint::select`], so there is no
    /// bit-dependent multiply skip. The reduction itself
    /// ([`BigUint::divmod`]) has data-dependent timing in its
    /// quotient-digit correction, so this is NOT fully
    /// constant-time — see the module docs. Errors on modulus 0
    /// or 1.
    pub fn modpow(base: &Self, exp: &Self, modulus: &Self) -> Result<Self, &'static str> {
        if modulus.is_zero() {
            return Err("bignum modpow: modulus is zero");
        }
        if modulus.is_one() {
            return Ok(BigUint::zero());
        }
        let base = base.rem(modulus)?;
        let mut result = BigUint::one();
        for i in (0..exp.bit_len()).rev() {
            let sq = result.mul_mod(&result, modulus)?;
            let prod = sq.mul_mod(&base, modulus)?;
            result = BigUint::select(&sq, &prod, u32::from(exp.bit(i)));
        }
        Ok(result)
    }

    /// Modular inverse of `self` modulo a prime `p`, via Fermat's
    /// little theorem (`a^(p-2) mod p`). Valid only when `p` is
    /// prime and `p` does not divide `self`; errors (zero result)
    /// otherwise. Used for prime-field inversion in [`crate::ec`].
    pub fn mod_inv_prime(&self, p: &Self) -> Result<Self, &'static str> {
        if self.is_zero() {
            return Err("bignum mod_inv_prime: zero has no inverse");
        }
        let two = BigUint::from_u32(2);
        let exp = p.sub(&two)?;
        let inv = BigUint::modpow(self, &exp, p)?;
        if inv.is_zero() {
            return Err("bignum mod_inv_prime: no inverse (p not prime?)");
        }
        Ok(inv)
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for i in (0..self.limbs.len()).rev() {
            if self.limbs[i] != other.limbs[i] {
                return self.limbs[i].cmp(&other.limbs[i]);
            }
        }
        Ordering::Equal
    }
}

fn hex_val(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("bignum from_hex: invalid hex digit"),
    }
}

/// RFC 3526 §3 — 2048-bit MODP group (group 14), prime, hex.
/// Generator is 2. Transcribed from the RFC text; the Fermat test
/// in this file fails if any digit is wrong.
pub const MODP_2048_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D",
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D",
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9",
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF",
);

/// RFC 3526 §4 — 3072-bit MODP group (group 15), prime, hex.
/// Generator is 2.
pub const MODP_3072_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D",
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D",
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9",
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64",
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B",
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31",
    "43DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
);

/// RFC 3526 §5 — 4096-bit MODP group (group 16), prime, hex.
/// Generator is 2.
pub const MODP_4096_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1",
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD",
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245",
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D",
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F",
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D",
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9",
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510",
    "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64",
    "ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6B",
    "F12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB31",
    "43DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7",
    "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA",
    "2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6",
    "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED",
    "1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9",
    "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199",
    "FFFFFFFFFFFFFFFF",
);

/// The RFC 3526 group 14 prime as a [`BigUint`] (parsed once from
/// the hex constant; the hex is known-good — see the Fermat test).
pub fn modp_2048() -> BigUint {
    BigUint::from_hex(MODP_2048_HEX).expect("RFC 3526 group 14 prime is valid hex")
}

/// The RFC 3526 group 15 prime as a [`BigUint`].
pub fn modp_3072() -> BigUint {
    BigUint::from_hex(MODP_3072_HEX).expect("RFC 3526 group 15 prime is valid hex")
}

/// The RFC 3526 group 16 prime as a [`BigUint`].
pub fn modp_4096() -> BigUint {
    BigUint::from_hex(MODP_4096_HEX).expect("RFC 3526 group 16 prime is valid hex")
}

#[cfg(test)]
mod tests {
    use super::*;

    // Deterministic xorshift64 for property tests (not crypto).
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    fn small(rng: &mut Rng, max_limbs: usize) -> BigUint {
        let n = 1 + (rng.next() as usize % max_limbs);
        let mut limbs = Vec::with_capacity(n);
        for _ in 0..n {
            limbs.push(rng.next() as u32);
        }
        BigUint::from_limbs(limbs)
    }

    #[test]
    fn conversions_roundtrip_and_edges() {
        assert!(BigUint::zero().is_zero());
        assert_eq!(BigUint::zero().to_bytes_be(), Vec::<u8>::new());
        assert_eq!(BigUint::zero().to_hex(), "0");
        assert_eq!(BigUint::one().to_bytes_be(), vec![1]);
        let v = BigUint::from_bytes_be(&[0x00, 0x01, 0x02, 0x03, 0x04]);
        assert_eq!(v.to_bytes_be(), vec![0x01, 0x02, 0x03, 0x04]);
        assert_eq!(v.to_hex(), "1020304"); // minimal hex, no leading zero nibble
        assert_eq!(
            v.to_bytes_be_fixed(8).unwrap(),
            vec![0, 0, 0, 0, 1, 2, 3, 4]
        );
        assert!(v.to_bytes_be_fixed(3).is_err());
        assert_eq!(BigUint::from_u64(0x1_0000_0001).to_hex(), "100000001");
        assert_eq!(
            BigUint::from_hex("deadBEEF").unwrap().to_hex(),
            "deadbeef"
        );
        assert!(BigUint::from_hex("abc").is_err()); // odd digits
        assert!(BigUint::from_hex("zz").is_err());
        // Whitespace-tolerant hex (RFC text pasted with spaces).
        assert_eq!(
            BigUint::from_hex("FF FF\n00 01").unwrap().to_hex(),
            "ffff0001"
        );
        assert_eq!(BigUint::from_u64(255).bit_len(), 8);
        assert_eq!(BigUint::from_u64(256).bit_len(), 9);
        assert!(BigUint::from_u64(0b101).bit(0));
        assert!(!BigUint::from_u64(0b101).bit(1));
        assert!(BigUint::from_u64(0b101).bit(2));
    }

    #[test]
    fn add_sub_mul_against_u128() {
        let mut rng = Rng(0x1234_5678_9abc_def0);
        for _ in 0..500 {
            let a = small(&mut rng, 3); // <= 96 bits
            let b = small(&mut rng, 3);
            let au = u128::from_str_radix(&a.to_hex(), 16).unwrap_or(0);
            let bu = u128::from_str_radix(&b.to_hex(), 16).unwrap_or(0);
            let sum = a.add(&b);
            assert_eq!(
                u128::from_str_radix(&sum.to_hex(), 16).unwrap(),
                au.wrapping_add(bu)
            );
            if au >= bu {
                assert_eq!(
                    u128::from_str_radix(&a.sub(&b).unwrap().to_hex(), 16).unwrap(),
                    au - bu
                );
            } else {
                assert!(a.sub(&b).is_err());
            }
            // Keep the product inside u64 (both factors < 2^32).
            let av = rng.below(1 << 32);
            let bv = rng.below(1 << 32);
            let prod = BigUint::from_u64(av).mul(&BigUint::from_u64(bv));
            assert_eq!(prod, BigUint::from_u64(av * bv));
        }
        // Carry across limbs.
        assert_eq!(
            BigUint::from_hex("ffffffffffffffff")
                .unwrap()
                .add(&BigUint::one())
                .to_hex(),
            "10000000000000000"
        );
        assert_eq!(
            BigUint::from_hex("0100000000")
                .unwrap()
                .sub(&BigUint::one())
                .unwrap()
                .to_hex(),
            "ffffffff"
        );
    }

    #[test]
    fn divmod_against_u128_and_properties() {
        // Small values checked exactly against u128.
        let mut rng = Rng(0xdead_beef_cafe_babe);
        for _ in 0..500 {
            let a = BigUint::from_u64(rng.below(1 << 62));
            let b = BigUint::from_u64(1 + rng.below(1 << 31));
            let (q, r) = a.divmod(&b).unwrap();
            let au = u128::from_str_radix(&a.to_hex(), 16).unwrap();
            let bu = u128::from_str_radix(&b.to_hex(), 16).unwrap();
            assert_eq!(
                u128::from_str_radix(&q.to_hex(), 16).unwrap(),
                au / bu
            );
            assert_eq!(
                u128::from_str_radix(&r.to_hex(), 16).unwrap(),
                au % bu
            );
        }
        // Large values: a == q*b + r and r < b (multi-limb divisor).
        for _ in 0..200 {
            let a = small(&mut rng, 9);
            let b = small(&mut rng, 5);
            if b.is_zero() {
                continue;
            }
            let (q, r) = a.divmod(&b).unwrap();
            assert!(r < b);
            assert_eq!(q.mul(&b).add(&r), a);
        }
        // Edge cases.
        let big = BigUint::from_hex("123456789abcdef0123456789abcdef0").unwrap();
        let (q, r) = big.divmod(&big).unwrap();
        assert!(q.is_one() && r.is_zero());
        assert_eq!(big.divmod(&BigUint::one()).unwrap().0, big);
        assert!(big.divmod(&BigUint::zero()).is_err());
        assert_eq!(
            BigUint::from_u64(7).divmod(&BigUint::from_u64(3)).unwrap(),
            (BigUint::from_u64(2), BigUint::from_u64(1))
        );
        // Known multi-limb case: 2^200 / (2^100 + 1).
        let a = BigUint::from_u32(1).shl_bits(200);
        let b = BigUint::from_u32(1).shl_bits(100).add(&BigUint::one());
        let (q, r) = a.divmod(&b).unwrap();
        assert_eq!(q.mul(&b).add(&r), a);
        assert!(r < b);
    }

    #[test]
    fn shifts() {
        let v = BigUint::from_hex("123456789abcdef0").unwrap();
        assert_eq!(v.shl_bits(0), v);
        assert_eq!(v.shl_bits(4).to_hex(), "123456789abcdef00");
        assert_eq!(v.shl_bits(32).to_hex(), "123456789abcdef000000000");
        assert_eq!(v.shl_bits(100).shr_bits(100), v);
        assert_eq!(v.shr_bits(4).to_hex(), "123456789abcdef");
        assert!(v.shr_bits(200).is_zero());
        assert_eq!(BigUint::from_u32(1).shl_bits(64).to_hex(), "10000000000000000");
    }

    #[test]
    fn modpow_small_cases() {
        // Checked against u128 arithmetic.
        let cases: [(u64, u64, u64, u64); 5] = [
            (2, 10, 1000, 24),
            (3, 0, 7, 1),
            (0, 5, 7, 0),
            (5, 3, 13, 8),
            (7, 100, 101, 1), // 7^100 = 1 mod 101 (Fermat)
        ];
        for (b, e, m, want) in cases {
            let got = BigUint::modpow(
                &BigUint::from_u64(b),
                &BigUint::from_u64(e),
                &BigUint::from_u64(m),
            )
            .unwrap();
            assert_eq!(got, BigUint::from_u64(want), "{b}^{e} mod {m}");
        }
        // 123^456 mod 789 via u128 loop.
        let mut acc: u128 = 1;
        for _ in 0..456 {
            acc = acc * 123 % 789;
        }
        let got = BigUint::modpow(
            &BigUint::from_u64(123),
            &BigUint::from_u64(456),
            &BigUint::from_u64(789),
        )
        .unwrap();
        assert_eq!(got, BigUint::from_u64(acc as u64));
        assert!(BigUint::modpow(&BigUint::one(), &BigUint::one(), &BigUint::zero()).is_err());
        assert_eq!(
            BigUint::modpow(&BigUint::from_u64(5), &BigUint::from_u64(3), &BigUint::one())
                .unwrap(),
            BigUint::zero()
        );
        // Base larger than the modulus is reduced first.
        assert_eq!(
            BigUint::modpow(
                &BigUint::from_u64(1007),
                &BigUint::from_u64(2),
                &BigUint::from_u64(1000)
            )
            .unwrap(),
            BigUint::from_u64(49)
        );
    }

    #[test]
    fn modpow_rfc3526_primes_fermat() {
        // Fermat's little theorem: 2^(p-1) == 1 (mod p) for each
        // RFC 3526 prime. This validates both the transcription of
        // the hex constants and modpow at full size. It is a single
        // base, so it is a smoke check, not a primality proof.
        for (name, p) in [
            ("group 14", modp_2048()),
            ("group 15", modp_3072()),
            ("group 16", modp_4096()),
        ] {
            assert_eq!(p.bit_len(), match name {
                "group 14" => 2048,
                "group 15" => 3072,
                _ => 4096,
            });
            let one = BigUint::one();
            let exp = p.sub(&one).unwrap();
            let got = BigUint::modpow(&BigUint::from_u32(2), &exp, &p).unwrap();
            assert_eq!(got, one, "Fermat failed for {name}: prime mistranscribed?");
            // p-1 itself: 2^(p-1) with base p-1 == 1 as well.
            let base = p.sub(&one).unwrap();
            let got2 = BigUint::modpow(&base, &exp, &p).unwrap();
            assert_eq!(got2, one, "Fermat (base p-1) failed for {name}");
        }
    }

    #[test]
    fn mul_mod_near_modulus_regression() {
        // Regression test for the divmod qhat bug (see the D3
        // comment): mul_mod((p-1), (p-1), p) must be 1, since
        // p-1 == -1 (mod p). Exercises mul and divmod at full
        // size with near-modulus operands, for all three groups.
        for (name, p) in [
            ("group 14", modp_2048()),
            ("group 15", modp_3072()),
            ("group 16", modp_4096()),
        ] {
            let pm1 = p.sub(&BigUint::one()).unwrap();
            assert_eq!(
                pm1.mul_mod(&pm1, &p).unwrap(),
                BigUint::one(),
                "{name}: (p-1)^2 mod p != 1"
            );
            // (p-1)^2 = p*(p-2) + 1: divmod identity at full size.
            let (q, r) = pm1.mul(&pm1).divmod(&p).unwrap();
            assert_eq!(q, p.sub(&BigUint::from_u32(2)).unwrap(), "{name}: quotient");
            assert_eq!(r, BigUint::one(), "{name}: remainder");
            // More near-modulus edges.
            assert_eq!(
                pm1.mul_mod(&BigUint::from_u32(2), &p).unwrap(),
                p.sub(&BigUint::from_u32(2)).unwrap(),
                "{name}: (p-1)*2 mod p"
            );
            assert_eq!(
                pm1.mul_mod(&BigUint::one(), &p).unwrap(),
                pm1,
                "{name}: (p-1)*1 mod p"
            );
            assert_eq!(
                BigUint::zero().mul_mod(&pm1, &p).unwrap(),
                BigUint::zero(),
                "{name}: 0*x mod p"
            );
            assert_eq!(
                p.mul_mod(&BigUint::from_u32(5), &p).unwrap(),
                BigUint::zero(),
                "{name}: p*5 mod p"
            );
            assert_eq!(
                BigUint::from_u32(2).mul_mod(&pm1, &p).unwrap(),
                p.sub(&BigUint::from_u32(2)).unwrap(),
                "{name}: 2*(p-1) mod p"
            );
        }
    }

    #[test]
    fn select_is_constant_time_shape() {
        let a = BigUint::from_hex("11111111").unwrap();
        let b = BigUint::from_hex("2222222222222222").unwrap();
        assert_eq!(BigUint::select(&a, &b, 0), a);
        assert_eq!(BigUint::select(&a, &b, 1), b);
        assert_eq!(BigUint::select(&a, &a, 1), a);
    }

    #[test]
    fn mod_ops() {
        let m = BigUint::from_u64(97);
        assert_eq!(
            BigUint::from_u64(50)
                .add_mod(&BigUint::from_u64(60), &m)
                .unwrap(),
            BigUint::from_u64(13)
        );
        assert_eq!(
            BigUint::from_u64(10)
                .sub_mod(&BigUint::from_u64(30), &m)
                .unwrap(),
            BigUint::from_u64(77)
        );
        assert_eq!(
            BigUint::from_u64(10)
                .mul_mod(&BigUint::from_u64(20), &m)
                .unwrap(),
            BigUint::from_u64(6)
        );
        // 3^-1 mod 97 == 65 (3*65 = 195 = 2*97+1).
        assert_eq!(
            BigUint::from_u64(3).mod_inv_prime(&m).unwrap(),
            BigUint::from_u64(65)
        );
    }
}
