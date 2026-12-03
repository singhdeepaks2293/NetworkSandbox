//! Diffie-Hellman over the RFC 3526 MODP groups, for IKEv2.
//!
//! References:
//! - RFC 3526 (MODP groups 14/15/16: 2048/3072/4096-bit primes,
//!   generator 2). The primes live in [`crate::bignum`] and are
//!   transcribed from the RFC text.
//! - RFC 7296 §2.13 (IKEv2 key exchange): the peer public value is
//!   validated before use — it must satisfy `1 < y < p-1`. Values
//!   0, 1, `p-1` and anything `>= p` are rejected here; those are
//!   the small-subgroup / degenerate values an attacker would send
//!   to force a known shared secret (0, 1 or `p-1` all give a
//!   trivial `g^ir`).
//! - RFC 7296 §2.13 / RFC 3526 §1: the private exponent should
//!   carry at least twice the entropy of the strength of the
//!   group, so [`DhGroup::private_bits`] is 256/384/512 bits for
//!   groups 14/15/16.
//!
//! ECP groups 19/20 (P-256/P-384, RFC 4753) are NOT here — they
//! live in [`crate::ec`], which was built in the same delivery.
//! (Earlier plan: if `ec.rs` had not been feasible, this module
//! would have carried the reason for marking ECP "not
//! implemented"; it was feasible, so no such note is needed.)

use crate::bignum::{BigUint, modp_2048, modp_3072, modp_4096};

/// One MODP Diffie-Hellman group (RFC 3526).
#[derive(Clone, Debug)]
pub struct DhGroup {
    /// IKE group id (14, 15 or 16).
    pub id: u16,
    /// The prime `p`.
    pub prime: BigUint,
    /// The generator `g` (2 for all RFC 3526 groups).
    pub generator: BigUint,
}

impl DhGroup {
    /// RFC 3526 group 14 (2048-bit MODP).
    pub fn group14() -> Self {
        DhGroup {
            id: 14,
            prime: modp_2048(),
            generator: BigUint::from_u32(2),
        }
    }

    /// RFC 3526 group 15 (3072-bit MODP).
    pub fn group15() -> Self {
        DhGroup {
            id: 15,
            prime: modp_3072(),
            generator: BigUint::from_u32(2),
        }
    }

    /// RFC 3526 group 16 (4096-bit MODP).
    pub fn group16() -> Self {
        DhGroup {
            id: 16,
            prime: modp_4096(),
            generator: BigUint::from_u32(2),
        }
    }

    /// Group by IKE id, or `None` for an unsupported id.
    pub fn by_id(id: u16) -> Option<Self> {
        match id {
            14 => Some(Self::group14()),
            15 => Some(Self::group15()),
            16 => Some(Self::group16()),
            _ => None,
        }
    }

    /// Byte length of a public value / shared secret in this
    /// group (the prime's byte length).
    pub fn prime_bytes(&self) -> usize {
        self.prime.bit_len().div_ceil(8)
    }

    /// Private-exponent size in bits (RFC 3526 §1: at least
    /// twice the group's strength).
    pub fn private_bits(&self) -> usize {
        match self.id {
            14 => 256,
            15 => 384,
            16 => 512,
            _ => 256,
        }
    }

    /// Generate a fresh private exponent from the OS CSPRNG.
    ///
    /// Reads `/dev/urandom` directly with `std::fs` (the daemon
    /// runs on Linux, where `/dev/urandom` is always present; there
    /// is deliberately NO fallback to time/pid-based randomness —
    /// if the OS CSPRNG is unavailable the exchange must fail
    /// rather than proceed with weak randomness). The value is
    /// rejection-sampled into `[1, p-1)`; out-of-range draws are
    /// retried (vanishingly unlikely) and give up with an error
    /// after 16 tries.
    pub fn generate_private(&self) -> Result<BigUint, &'static str> {
        let nbytes = self.private_bits().div_ceil(8);
        for _ in 0..16 {
            let bytes = read_urandom(nbytes)?;
            // Mask off excess top bits so the value is uniformly
            // distributed over [0, 2^private_bits).
            let excess = nbytes * 8 - self.private_bits();
            let mut bytes = bytes;
            if excess > 0 {
                bytes[0] &= 0xffu8 >> excess;
            }
            let x = BigUint::from_bytes_be(&bytes);
            if !x.is_zero() && x < self.prime.sub(&BigUint::one()).unwrap() {
                return Ok(x);
            }
        }
        Err("dh generate_private: could not sample a private exponent")
    }

    /// Build a private exponent from caller-supplied bytes (used
    /// by tests and by any caller that already has entropy). The
    /// value must satisfy `0 < x < p-1`.
    pub fn private_from_bytes(&self, bytes: &[u8]) -> Result<BigUint, &'static str> {
        let x = BigUint::from_bytes_be(bytes);
        if x.is_zero() {
            return Err("dh private key: zero is not a private exponent");
        }
        if x >= self.prime.sub(&BigUint::one()).unwrap() {
            return Err("dh private key: must be < p-1");
        }
        Ok(x)
    }

    /// Public value `g^x mod p` for a private exponent `x`.
    pub fn public_key(&self, private: &BigUint) -> Result<BigUint, &'static str> {
        BigUint::modpow(&self.generator, private, &self.prime)
    }

    /// Public value as fixed-width big-endian bytes.
    pub fn public_key_bytes(&self, private: &BigUint) -> Result<Vec<u8>, &'static str> {
        let y = self.public_key(private)?;
        y.to_bytes_be_fixed(self.prime_bytes())
    }

    /// Shared secret `peer^private mod p`, returned as fixed-width
    /// big-endian bytes (the raw `g^ir` value; IKEv2 feeds it to
    /// the PRF as-is, RFC 7296 §2.13).
    ///
    /// The peer public value is validated first (RFC 7296 §2.13):
    /// it must satisfy `1 < y < p-1`. Rejected: 0, 1, `p-1`, and
    /// anything `>= p` (including over-long encodings).
    pub fn shared_secret(
        &self,
        private: &BigUint,
        peer_public_bytes: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        let peer = BigUint::from_bytes_be(peer_public_bytes);
        self.validate_peer(&peer)?;
        let secret = BigUint::modpow(&peer, private, &self.prime)?;
        secret.to_bytes_be_fixed(self.prime_bytes())
    }

    /// Validate a peer public value: `1 < y < p-1`.
    pub fn validate_peer(&self, peer: &BigUint) -> Result<(), &'static str> {
        if peer.is_zero() || peer.is_one() {
            return Err("dh peer public value: 0 or 1 rejected");
        }
        let p_minus_1 = self.prime.sub(&BigUint::one()).unwrap();
        if *peer >= p_minus_1 {
            return Err("dh peer public value: >= p-1 rejected");
        }
        Ok(())
    }
}

/// Read `n` bytes from `/dev/urandom` (Linux OS CSPRNG).
/// Shared by [`DhGroup::generate_private`] and
/// [`crate::ec::EcGroup::generate_private`].
pub(crate) fn read_urandom(n: usize) -> Result<Vec<u8>, &'static str> {
    use std::io::Read;
    let mut f = std::fs::File::open("/dev/urandom").map_err(|_| "dh: cannot open /dev/urandom")?;
    let mut buf = vec![0u8; n];
    f.read_exact(&mut buf)
        .map_err(|_| "dh: short read from /dev/urandom")?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn group_ids_and_sizes() {
        assert_eq!(DhGroup::group14().prime_bytes(), 256);
        assert_eq!(DhGroup::group15().prime_bytes(), 384);
        assert_eq!(DhGroup::group16().prime_bytes(), 512);
        assert_eq!(DhGroup::by_id(14).unwrap().id, 14);
        assert!(DhGroup::by_id(5).is_none());
        assert!(DhGroup::by_id(19).is_none()); // ECP lives in crate::ec
    }

    #[test]
    fn public_key_small_exponents() {
        // g^1 = 2, g^2 = 4, in every group.
        for g in [DhGroup::group14(), DhGroup::group15(), DhGroup::group16()] {
            let one = BigUint::one();
            assert_eq!(g.public_key(&one).unwrap(), BigUint::from_u32(2));
            let two = BigUint::from_u32(2);
            assert_eq!(g.public_key(&two).unwrap(), BigUint::from_u32(4));
            let bytes = g.public_key_bytes(&two).unwrap();
            assert_eq!(bytes.len(), g.prime_bytes());
            assert_eq!(bytes[bytes.len() - 1], 4);
            assert!(bytes[..bytes.len() - 1].iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn two_party_shared_secret_equal_for_each_group() {
        // Fixed small private exponents (deterministic, not secret).
        let xa = BigUint::from_hex("0123456789abcdef").unwrap();
        let xb = BigUint::from_hex("0fedcba987654321").unwrap();
        for g in [DhGroup::group14(), DhGroup::group15(), DhGroup::group16()] {
            let ya = g.public_key_bytes(&xa).unwrap();
            let yb = g.public_key_bytes(&xb).unwrap();
            let za = g.shared_secret(&xa, &yb).unwrap();
            let zb = g.shared_secret(&xb, &ya).unwrap();
            assert_eq!(za, zb, "group {} mismatch", g.id);
            assert_eq!(za.len(), g.prime_bytes());
            // The secret is g^(xa*xb) mod p: recompute directly.
            let direct = BigUint::modpow(
                &g.generator,
                &xa.mul(&xb),
                &g.prime,
            )
            .unwrap()
            .to_bytes_be_fixed(g.prime_bytes())
            .unwrap();
            assert_eq!(za, direct);
        }
    }

    #[test]
    fn peer_validation_rejects_degenerate_values() {
        let g = DhGroup::group14();
        let x = BigUint::from_u32(6);
        let p = &g.prime;
        let p_minus_1 = p.sub(&BigUint::one()).unwrap();
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (vec![], "empty"),
            (vec![0], "0"),
            (vec![1], "1"),
            (p_minus_1.to_bytes_be(), "p-1"),
            (p.to_bytes_be(), "p"),
            (p.add(&BigUint::one()).to_bytes_be(), "p+1"),
            // Over-long encoding of a small value is still the
            // small value, so it is rejected as 1; an over-long
            // encoding of a huge value is rejected as >= p-1.
            (vec![0, 0, 0, 1], "padded 1"),
        ];
        for (bytes, why) in cases {
            assert!(
                g.shared_secret(&x, &bytes).is_err(),
                "peer value {why} was accepted"
            );
        }
        // 2 is the smallest acceptable peer value.
        assert!(g.shared_secret(&x, &[2]).is_ok());
    }

    #[test]
    fn private_key_validation() {
        let g = DhGroup::group14();
        assert!(g.private_from_bytes(&[]).is_err());
        assert!(g.private_from_bytes(&[0]).is_err());
        assert!(g.private_from_bytes(&[1]).is_ok());
        let p_minus_1 = g.prime.sub(&BigUint::one()).unwrap();
        assert!(g.private_from_bytes(&p_minus_1.to_bytes_be()).is_err());
    }

    #[test]
    fn generate_private_in_range_and_distinct() {
        let g = DhGroup::group14();
        let a = g.generate_private().unwrap();
        let b = g.generate_private().unwrap();
        assert_ne!(a, b);
        assert!(!a.is_zero());
        assert!(a.bit_len() <= g.private_bits());
        assert!(a < g.prime.sub(&BigUint::one()).unwrap());
        // The two public values differ and round-trip to the same
        // shared secret.
        let ya = g.public_key_bytes(&a).unwrap();
        let yb = g.public_key_bytes(&b).unwrap();
        assert_ne!(ya, yb);
        assert_eq!(
            hex(&g.shared_secret(&a, &yb).unwrap()),
            hex(&g.shared_secret(&b, &ya).unwrap())
        );
    }
}
