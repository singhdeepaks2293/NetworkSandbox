//! IKEv2 PRF and key derivation (RFC 7296 §2.13, §2.17).
//!
//! HMAC-SHA-256 itself is NOT reimplemented here: it already
//! exists as [`crate::sha::hmac_sha256`] (RFC 2104, tested against
//! RFC 4231 in `sha.rs`), so this module builds on it. The IKEv2
//! PRF is HMAC-SHA-256.
//!
//! References:
//! - RFC 2104 (HMAC), RFC 4231 (HMAC-SHA test vectors, used in
//!   the tests below).
//! - RFC 7296 §2.13 (IKE SA key derivation: SKEYSEED and the
//!   prf+ expansion into SK_d/SK_ai/SK_ar/SK_ei/SK_er/SK_pi/SK_pr)
//!   and §2.17 (CHILD SA KEYMAT = prf+(SK_d, Ni | Nr)).
//!
//! Note on test vectors: RFC 7296 §2.13 gives the derivation
//! formulas but no numeric test values, so there is no published
//! RFC vector to pin the IKE SA derivation against. The tests
//! below therefore pin `prf` against RFC 4231, and pin `prf_plus`
//! and the key derivations against a second, independent
//! implementation path written inline in the test (a manual
//! HMAC loop), so a bug in the shared loop would show up as a
//! mismatch rather than a self-consistent wrong answer.

use crate::sha::hmac_sha256;

/// IKEv2 PRF (RFC 7296 §2.1): HMAC-SHA-256, 32-byte output.
pub fn prf(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256(key, data)
}

/// prf+ (RFC 7296 §2.13): expand `key` over `seed` to `len`
/// bytes: `T1 = prf(key, seed | 0x01)`,
/// `T2 = prf(key, T1 | seed | 0x02)`, ...; output is
/// `T1 | T2 | ...` truncated to `len` bytes.
///
/// `len` is small in every IKEv2 use (7×32 = 224 bytes for the
/// IKE SA keys); the octet counter wraps after 255 blocks, so
/// callers must not ask for more than 255×32 bytes.
pub fn prf_plus(key: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut t: Vec<u8> = Vec::new(); // T(0) is empty
    let mut counter: u8 = 1;
    while out.len() < len {
        let mut input = Vec::with_capacity(t.len() + seed.len() + 1);
        input.extend_from_slice(&t);
        input.extend_from_slice(seed);
        input.push(counter);
        t = prf(key, &input).to_vec();
        out.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

/// The seven keys derived for an IKE SA (RFC 7296 §2.13), all
/// 32 bytes (PRF is HMAC-SHA-256).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IkeSaKeys {
    /// SK_d — derivation key for CHILD SAs (§2.17).
    pub sk_d: [u8; 32],
    /// SK_ai — integrity key, initiator → responder.
    pub sk_ai: [u8; 32],
    /// SK_ar — integrity key, responder → initiator.
    pub sk_ar: [u8; 32],
    /// SK_ei — encryption key, initiator → responder.
    pub sk_ei: [u8; 32],
    /// SK_er — encryption key, responder → initiator.
    pub sk_er: [u8; 32],
    /// SK_pi — PRF key for the initiator's AUTH payload.
    pub sk_pi: [u8; 32],
    /// SK_pr — PRF key for the responder's AUTH payload.
    pub sk_pr: [u8; 32],
}

/// Derive the IKE SA keys (RFC 7296 §2.13):
/// `SKEYSEED = prf(Ni | Nr, g^ir)`, then
/// `SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr =
/// prf+(SKEYSEED, Ni | Nr | SPIi | SPIr)`.
///
/// `shared_secret` is the raw Diffie-Hellman value `g^ir` (the
/// fixed-width bytes [`crate::dh::DhGroup::shared_secret`]
/// returns, or the x-coordinate for ECP groups, RFC 4753 §3.2).
/// `spi_i` / `spi_r` are the 8-byte IKE SPIs.
pub fn derive_ike_sa_keys(
    shared_secret: &[u8],
    nonce_i: &[u8],
    nonce_r: &[u8],
    spi_i: &[u8; 8],
    spi_r: &[u8; 8],
) -> IkeSaKeys {
    let mut skeyseed_input = Vec::with_capacity(nonce_i.len() + nonce_r.len());
    skeyseed_input.extend_from_slice(nonce_i);
    skeyseed_input.extend_from_slice(nonce_r);
    let skeyseed = prf(&skeyseed_input, shared_secret);

    let mut seed = Vec::with_capacity(nonce_i.len() + nonce_r.len() + 16);
    seed.extend_from_slice(nonce_i);
    seed.extend_from_slice(nonce_r);
    seed.extend_from_slice(spi_i);
    seed.extend_from_slice(spi_r);
    let keymat = prf_plus(&skeyseed, &seed, 7 * 32);

    let mut keys = IkeSaKeys {
        sk_d: [0u8; 32],
        sk_ai: [0u8; 32],
        sk_ar: [0u8; 32],
        sk_ei: [0u8; 32],
        sk_er: [0u8; 32],
        sk_pi: [0u8; 32],
        sk_pr: [0u8; 32],
    };
    keys.sk_d.copy_from_slice(&keymat[0..32]);
    keys.sk_ai.copy_from_slice(&keymat[32..64]);
    keys.sk_ar.copy_from_slice(&keymat[64..96]);
    keys.sk_ei.copy_from_slice(&keymat[96..128]);
    keys.sk_er.copy_from_slice(&keymat[128..160]);
    keys.sk_pi.copy_from_slice(&keymat[160..192]);
    keys.sk_pr.copy_from_slice(&keymat[192..224]);
    keys
}

/// CHILD SA key material (RFC 7296 §2.17):
/// `KEYMAT = prf+(SK_d, Ni | Nr)`, `len` bytes. The caller splits
/// KEYMAT into the encryption/integrity keys the negotiated
/// transforms need (e.g. for AES-GCM-ESP, RFC 4106 §8.1, the first
/// 16/24/32 bytes are the AES key and the next 4 bytes the salt).
pub fn child_key_material(
    sk_d: &[u8; 32],
    nonce_i: &[u8],
    nonce_r: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut seed = Vec::with_capacity(nonce_i.len() + nonce_r.len());
    seed.extend_from_slice(nonce_i);
    seed.extend_from_slice(nonce_r);
    prf_plus(sk_d, &seed, len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn prf_rfc4231_cases_1_to_4() {
        // RFC 4231 §4.2–§4.5, HMAC-SHA-256.
        // Case 1: key 20 x 0x0b, data "Hi There".
        assert_eq!(
            hex(&prf(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Case 2: key "Jefe", data "what do ya want for nothing?".
        assert_eq!(
            hex(&prf(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Case 3: key 20 x 0xaa, data 50 x 0xdd.
        assert_eq!(
            hex(&prf(&[0xaa; 20], &[0xdd; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );
        // Case 4: key 0x01..0x19 (25 bytes), data 50 x 0xcd.
        let key: Vec<u8> = (1u8..=25).collect();
        assert_eq!(
            hex(&prf(&key, &[0xcd; 50])),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );
        // Case 5 (truncation case): key 20 x 0x0c, data "Test With
        // Truncation" — full digest, first 16 bytes are the RFC's
        // truncated value a3b6167473100ee06e0c796c2955552b.
        assert_eq!(
            &hex(&prf(&[0x0c; 20], b"Test With Truncation"))[..32],
            "a3b6167473100ee06e0c796c2955552b"
        );
    }

    #[test]
    fn prf_plus_matches_manual_loop() {
        // Second implementation path, written inline: T1/T2/T3
        // computed directly with hmac_sha256, no prf_plus call.
        let key = b"test-key-for-prf-plus";
        let seed = b"seed-material";
        let t1 = hmac_sha256(key, &[seed.as_slice(), &[1]].concat());
        let mut in2 = Vec::new();
        in2.extend_from_slice(&t1);
        in2.extend_from_slice(seed);
        in2.push(2);
        let t2 = hmac_sha256(key, &in2);
        let mut in3 = Vec::new();
        in3.extend_from_slice(&t2);
        in3.extend_from_slice(seed);
        in3.push(3);
        let t3 = hmac_sha256(key, &in3);
        let mut want = Vec::new();
        want.extend_from_slice(&t1);
        want.extend_from_slice(&t2);
        want.extend_from_slice(&t3);

        assert_eq!(prf_plus(key, seed, 96), want);
        assert_eq!(prf_plus(key, seed, 32), want[..32].to_vec());
        assert_eq!(prf_plus(key, seed, 33), want[..33].to_vec());
        assert_eq!(prf_plus(key, seed, 0), Vec::<u8>::new());
        // A different seed must give a different expansion.
        assert_ne!(prf_plus(key, b"other-seed", 64), want[..64].to_vec());
    }

    #[test]
    fn ike_sa_keys_match_manual_derivation() {
        // Fixed inputs; SKEYSEED and KEYMAT recomputed here by
        // hand with hmac_sha256 (second path), then compared key
        // by key.
        let shared = [0x42u8; 32]; // stand-in g^ir
        let ni = b"initiator-nonce-16";
        let nr = b"responder-nonce-16";
        let spi_i = [0x11u8; 8];
        let spi_r = [0x22u8; 8];

        let keys = derive_ike_sa_keys(&shared, ni, nr, &spi_i, &spi_r);

        let mut skeyseed_in = Vec::new();
        skeyseed_in.extend_from_slice(ni);
        skeyseed_in.extend_from_slice(nr);
        let skeyseed = hmac_sha256(&skeyseed_in, &shared);

        let mut seed = Vec::new();
        seed.extend_from_slice(ni);
        seed.extend_from_slice(nr);
        seed.extend_from_slice(&spi_i);
        seed.extend_from_slice(&spi_r);
        // Manual prf+ over 7 blocks.
        let mut keymat = Vec::new();
        let mut t: Vec<u8> = Vec::new();
        for counter in 1u8..=7 {
            let mut input = Vec::new();
            input.extend_from_slice(&t);
            input.extend_from_slice(&seed);
            input.push(counter);
            t = hmac_sha256(&skeyseed, &input).to_vec();
            keymat.extend_from_slice(&t);
        }
        let got = [
            keys.sk_d, keys.sk_ai, keys.sk_ar, keys.sk_ei, keys.sk_er, keys.sk_pi,
            keys.sk_pr,
        ];
        for (i, k) in got.iter().enumerate() {
            assert_eq!(&keymat[i * 32..(i + 1) * 32], k.as_slice());
        }
        // All seven keys differ from each other.
        for i in 0..7 {
            for j in i + 1..7 {
                assert_ne!(got[i], got[j]);
            }
        }
    }

    #[test]
    fn child_key_material_matches_manual_prf_plus() {
        let sk_d = [0x77u8; 32];
        let ni = b"child-ni";
        let nr = b"child-nr";
        let got = child_key_material(&sk_d, ni, nr, 40);
        // Manual: T1 = prf(SK_d, Ni|Nr|0x01), T2 = prf(SK_d, T1|Ni|Nr|0x02).
        let mut seed1 = Vec::new();
        seed1.extend_from_slice(ni);
        seed1.extend_from_slice(nr);
        seed1.push(1);
        let t1 = hmac_sha256(&sk_d, &seed1);
        let mut seed2 = Vec::new();
        seed2.extend_from_slice(&t1);
        seed2.extend_from_slice(ni);
        seed2.extend_from_slice(nr);
        seed2.push(2);
        let t2 = hmac_sha256(&sk_d, &seed2);
        let mut want = Vec::new();
        want.extend_from_slice(&t1);
        want.extend_from_slice(&t2);
        assert_eq!(got, want[..40].to_vec());
    }
}
