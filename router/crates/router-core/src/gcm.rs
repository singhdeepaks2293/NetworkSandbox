//! AES-GCM from scratch (GHASH + AES-CTR), for IPsec ESP.
//!
//! References:
//! - NIST SP 800-38D (GCM): GHASH, the `J0` derivation for
//!   non-96-bit IVs, counter mode with the 32-bit counter in the
//!   low word, and the tag equation `T = GHASH(...) XOR E(K, J0)`.
//! - McGrew & Viega, "The Galois/Counter Mode of Operation
//!   (GCM)" — the test vectors in this file are its test cases 1,
//!   2, 14 and 16. RFC 4106 §9 points at this document for the
//!   vectors; RFC 4106 itself only defines the ESP framing.
//! - RFC 4106 §4 (nonce = 4-byte salt + 8-byte IV, i.e. a 12-byte
//!   GCM IV), §5 (AAD = SPI || sequence number), §6 (ICV is the
//!   tag; 16 octets mandatory, 8 or 12 optional) and §8.1 (KEYMAT
//!   = key + 4-byte salt). The ESP framing (salt/IV split, AAD
//!   construction) belongs to the ESP worker; this module is the
//!   raw GCM primitive over key / IV / plaintext / AAD.
//!
//! ICV (tag) length — the interoperability default:
//! [`encrypt`] / [`decrypt`] always use the **16-octet ICV**.
//! That is the MUST-support length (RFC 4106 §6), ESP transform
//! ID 20, and what a default strongSwan peer negotiates
//! (`aes128gcm16` / `aes256gcm16` are in its default proposal
//! expansion). The 8- and 12-octet ICVs (transform IDs 18/19)
//! are legal but non-default everywhere: they are available ONLY
//! through the explicit [`encrypt_tag`] / [`decrypt_tag`]
//! functions, never as a default. Offer 16 first; 12/8 only as
//! extra proposals, and only when the peer is configured for
//! them. (Interop research, `research_notes/
//! ipsec-strongswan-interop-20261203/report.md` §0–§1.)
//!
//! The block cipher is [`crate::aes::encrypt_block`] /
//! [`crate::aes::decrypt_block`]; keys are 16, 24 or 32 bytes.
//! A (key, IV) pair MUST NOT be reused — reusing it destroys both
//! confidentiality and authenticity (RFC 4106 §2, SP 800-38D §8).

use crate::aes::encrypt_block;

/// Multiply in GF(2^128) with the GCM polynomial
/// `x^128 + x^7 + x^2 + x + 1` (NIST SP 800-38D Algorithm 1:
/// shift-right, bit-reflected). `x` is read MSB-first.
fn gf128_mul(x: &[u8; 16], y: &[u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = *y;
    for i in 0..128 {
        // Bit i of x, counting from the most significant bit.
        if (x[i / 8] >> (7 - (i % 8))) & 1 == 1 {
            for j in 0..16 {
                z[j] ^= v[j];
            }
        }
        // V >>= 1, reducing by R = 0xe1 || 0^120 when the
        // shifted-out bit was 1.
        let lsb = v[15] & 1;
        for j in (1..16).rev() {
            v[j] = (v[j] >> 1) | (v[j - 1] << 7);
        }
        v[0] >>= 1;
        if lsb == 1 {
            v[0] ^= 0xe1;
        }
    }
    z
}

/// GHASH over `data` under hash subkey `h` (SP 800-38D §6.4).
/// `data` is processed in 16-byte blocks; a final partial block
/// is zero-padded (the caller is responsible for the length
/// block — see [`gcm_tag`]).
pub fn ghash(h: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    for chunk in data.chunks(16) {
        let mut block = [0u8; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        for i in 0..16 {
            y[i] ^= block[i];
        }
        y = gf128_mul(&y, h);
    }
    y
}

/// `J0`, the initial counter block (SP 800-38D §7.1): for a
/// 96-bit IV, `IV || 0x00000001`; otherwise
/// `GHASH_H(IV || pad || [len(IV)]_64)`.
fn derive_j0(h: &[u8; 16], iv: &[u8]) -> [u8; 16] {
    if iv.len() == 12 {
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(iv);
        j0[15] = 1;
        return j0;
    }
    let mut data = iv.to_vec();
    while !data.len().is_multiple_of(16) {
        data.push(0);
    }
    data.extend_from_slice(&[0u8; 8]);
    data.extend_from_slice(&((iv.len() as u64) * 8).to_be_bytes());
    ghash(h, &data)
}

/// Increment the 32-bit big-endian counter in the low word of a
/// counter block. Returns `false` if the counter wrapped (the
/// caller must stop: SP 800-38D forbids reusing a counter value).
fn inc_counter(block: &mut [u8; 16]) -> bool {
    let mut ctr = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
    ctr = ctr.wrapping_add(1);
    block[12..16].copy_from_slice(&ctr.to_be_bytes());
    ctr != 0
}

/// Run AES-CTR over `data` starting from counter block `ctr`
/// (the counter is incremented before each block: the first data
/// block uses `J0 + 1`). Returns the transformed bytes.
fn ctr_crypt(
    key: &[u8],
    ctr: &[u8; 16],
    data: &[u8],
) -> Result<Vec<u8>, &'static str> {
    // SP 800-38D §8.2.1: at most 2^32-2 blocks per (key, IV).
    if data.len() > ((u32::MAX as usize - 1) * 16) {
        return Err("AES-GCM: message too long for one (key, IV)");
    }
    let mut out = Vec::with_capacity(data.len());
    let mut block = *ctr;
    for chunk in data.chunks(16) {
        if !inc_counter(&mut block) {
            return Err("AES-GCM: counter wrapped");
        }
        let keystream = encrypt_block(key, &block)?;
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ keystream[i]);
        }
    }
    Ok(out)
}

/// Compute the GCM tag input `S = GHASH_H(AAD || C ||
/// [len(AAD)]_64 || [len(C)]_64)` (SP 800-38D §7.1).
fn ghash_aad_ciphertext(h: &[u8; 16], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut data = Vec::with_capacity(
        aad.len().div_ceil(16) * 16 + ciphertext.len().div_ceil(16) * 16 + 16,
    );
    data.extend_from_slice(aad);
    while !data.len().is_multiple_of(16) {
        data.push(0);
    }
    data.extend_from_slice(ciphertext);
    while !data.len().is_multiple_of(16) {
        data.push(0);
    }
    data.extend_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    data.extend_from_slice(&((ciphertext.len() as u64) * 8).to_be_bytes());
    ghash(h, &data)
}

/// The full 16-byte tag for a message (SP 800-38D §7.1):
/// `T = E(K, J0) XOR GHASH_H(AAD || C || lengths)`.
fn full_tag(
    key: &[u8],
    h: &[u8; 16],
    j0: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; 16], &'static str> {
    let s = ghash_aad_ciphertext(h, aad, ciphertext);
    let ej0 = encrypt_block(key, j0)?;
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ ej0[i];
    }
    Ok(tag)
}

fn check_tag_len(tag_len: usize) -> Result<(), &'static str> {
    match tag_len {
        // RFC 4106 §6: 16 mandatory, 8 or 12 optional, nothing else.
        8 | 12 | 16 => Ok(()),
        _ => Err("AES-GCM: tag length must be 8, 12 or 16 bytes"),
    }
}

/// Constant-time equality for tags (no early exit on the first
/// differing byte).
fn tags_equal(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Encrypt with AES-GCM, 128-bit (16-byte) tag — the default,
/// interoperable ICV length (RFC 4106 §6, ESP transform ID 20;
/// strongSwan `*gcm16`). Returns `(ciphertext, tag)`;
/// `ciphertext.len() == plaintext.len()`. For the non-default
/// 8/12-octet ICVs use [`encrypt_tag`] explicitly.
pub fn encrypt(
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), &'static str> {
    let (ciphertext, tag) = encrypt_tag(key, iv, plaintext, aad, 16)?;
    let mut full = [0u8; 16];
    full.copy_from_slice(&tag);
    Ok((ciphertext, full))
}

/// Encrypt with AES-GCM and an explicitly truncated tag
/// (`tag_len` 8, 12 or 16 bytes — RFC 4106 §6). This is the
/// NON-DEFAULT path: 8/12-octet ICVs (ESP transform IDs 18/19)
/// are legal but no default peer negotiates them — offer them
/// only as extra proposals, after the 16-octet default.
/// Returns `(ciphertext, tag)`.
pub fn encrypt_tag(
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    tag_len: usize,
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    check_tag_len(tag_len)?;
    let h = encrypt_block(key, &[0u8; 16])?;
    let j0 = derive_j0(&h, iv);
    let ciphertext = ctr_crypt(key, &j0, plaintext)?;
    let tag = full_tag(key, &h, &j0, aad, &ciphertext)?;
    Ok((ciphertext, tag[..tag_len].to_vec()))
}

/// Decrypt with AES-GCM, 128-bit tag — the default,
/// interoperable ICV length. Returns the plaintext, or
/// an error when authentication fails — on failure NO plaintext
/// is returned (the tag is checked before anything is handed
/// back). For the non-default 8/12-octet ICVs use
/// [`decrypt_tag`] explicitly.
pub fn decrypt(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, &'static str> {
    decrypt_tag(key, iv, ciphertext, aad, tag)
}

/// Decrypt with AES-GCM and an explicitly truncated tag
/// (`tag_len` 8, 12 or 16 bytes). This is the NON-DEFAULT path
/// (see [`encrypt_tag`]). The tag must be exactly `tag_len`
/// bytes.
pub fn decrypt_tag(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, &'static str> {
    check_tag_len(tag.len())?;
    let h = encrypt_block(key, &[0u8; 16])?;
    let j0 = derive_j0(&h, iv);
    let expected = full_tag(key, &h, &j0, aad, ciphertext)?;
    if !tags_equal(&expected[..tag.len()], tag) {
        return Err("AES-GCM: authentication failed");
    }
    // CTR decryption is the same operation as encryption; the
    // keystream depends only on (key, J0), never on the
    // ciphertext, so decrypting after a passed tag check is safe.
    ctr_crypt(key, &j0, ciphertext)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn gcm_spec_case_1_empty_plaintext() {
        // McGrew & Viega GCM spec, test case 1 (AES-128, zero key,
        // zero 96-bit IV, empty plaintext, no AAD).
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let (ct, tag) = encrypt(&key, &iv, &[], &[]).unwrap();
        assert!(ct.is_empty());
        assert_eq!(hex(&tag), "58e2fccefa7e3061367f1d57a4e7455a");
        assert_eq!(decrypt(&key, &iv, &ct, &[], &tag).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn gcm_spec_case_2_one_block_no_aad() {
        // GCM spec, test case 2 (AES-128, zero key/IV, one zero
        // block, no AAD).
        let key = [0u8; 16];
        let iv = [0u8; 12];
        let pt = [0u8; 16];
        let (ct, tag) = encrypt(&key, &iv, &pt, &[]).unwrap();
        assert_eq!(hex(&ct), "0388dace60b6a392f328c2b971b2fe78");
        assert_eq!(hex(&tag), "ab6e47d42cec13bdf53a67b21257bddf");
        assert_eq!(decrypt(&key, &iv, &ct, &[], &tag).unwrap(), pt);
    }

    #[test]
    fn gcm_spec_case_14_aes256() {
        // GCM spec, test case 14 (AES-256, zero key/IV, one zero
        // block, no AAD).
        let key = [0u8; 32];
        let iv = [0u8; 12];
        let pt = [0u8; 16];
        let (ct, tag) = encrypt(&key, &iv, &pt, &[]).unwrap();
        assert_eq!(hex(&ct), "cea7403d4d606b6e074ec5d3baf39d18");
        assert_eq!(hex(&tag), "d0d1c8a799996bf0265b98b5d48ab919");
        assert_eq!(decrypt(&key, &iv, &ct, &[], &tag).unwrap(), pt);
    }

    #[test]
    fn gcm_spec_case_16_aes256_aad_60_bytes() {
        // GCM spec, test case 16 (AES-256, 60-byte plaintext,
        // 20-byte AAD, 96-bit IV).
        let key = unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let iv = unhex("cafebabefacedbaddecaf888");
        let pt = unhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let (ct, tag) = encrypt(&key, &iv, &pt, &aad).unwrap();
        assert_eq!(
            hex(&ct),
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662"
        );
        assert_eq!(hex(&tag), "76fc6ece0f4e1768cddf8853bb2d551b");
        assert_eq!(decrypt(&key, &iv, &ct, &aad, &tag).unwrap(), pt);
    }

    #[test]
    fn gcm_spec_case_4_aes128_aad_60_bytes() {
        // GCM spec, test case 4 (AES-128, 60-byte plaintext,
        // 20-byte AAD, 96-bit IV). Values as reproduced in the
        // interop research (research_notes/
        // ipsec-strongswan-interop-20261203/report.md §3.4).
        let key = unhex("feffe9928665731c6d6a8f9467308308");
        let iv = unhex("cafebabefacedbaddecaf888");
        let pt = unhex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let aad = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let (ct, tag) = encrypt(&key, &iv, &pt, &aad).unwrap();
        assert_eq!(
            hex(&ct),
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
        );
        assert_eq!(hex(&tag), "5bc94fbc3221a5db94fae95ae7121a47");
        assert_eq!(decrypt(&key, &iv, &ct, &aad, &tag).unwrap(), pt);
    }

    #[test]
    fn default_icv_is_16_octets() {
        // The default encrypt/decrypt path uses the 16-octet ICV
        // (RFC 4106 §6 MUST-support length; strongSwan *gcm16
        // default). Shorter ICVs are only reachable through the
        // explicit *_tag functions.
        let key = [0x2bu8; 32];
        let iv = [0x00u8; 12];
        let pt = b"default icv length";
        let aad = b"aad";
        let (ct, tag) = encrypt(&key, &iv, pt, aad).unwrap();
        assert_eq!(tag.len(), 16, "default tag must be 16 octets");
        // The default path is exactly encrypt_tag(..., 16).
        let (ct16, tag16) = encrypt_tag(&key, &iv, pt, aad, 16).unwrap();
        assert_eq!(ct, ct16);
        assert_eq!(tag.to_vec(), tag16);
        // A truncated tag is the PREFIX of the full tag, so the
        // 12-byte prefix verifies through the explicit *_tag
        // path — that is correct GCM truncation, not a failure.
        assert_eq!(decrypt_tag(&key, &iv, &ct, aad, &tag[..12]).unwrap(), pt);
        // ...but a TAMPERED truncated tag must fail.
        let mut bad12 = tag[..12].to_vec();
        bad12[0] ^= 1;
        assert!(decrypt_tag(&key, &iv, &ct, aad, &bad12).is_err());
        let (_ct12, tag12) = encrypt_tag(&key, &iv, pt, aad, 12).unwrap();
        assert_eq!(tag12.len(), 12);
        assert_eq!(&tag[..12], tag12.as_slice());
        assert_eq!(decrypt_tag(&key, &iv, &ct, aad, &tag12).unwrap(), pt);
    }

    #[test]
    fn tamper_detection() {
        let key = [0x2bu8; 16];
        let iv = [0x00u8; 12];
        let pt = b"authenticated encryption must fail closed";
        let aad = b"spi-and-seq";
        let (ct, tag) = encrypt(&key, &iv, pt, aad).unwrap();

        // Flipped ciphertext bit.
        let mut bad_ct = ct.clone();
        bad_ct[0] ^= 0x01;
        assert!(decrypt(&key, &iv, &bad_ct, aad, &tag).is_err());

        // Flipped tag bit.
        let mut bad_tag = tag;
        bad_tag[15] ^= 0x80;
        assert!(decrypt(&key, &iv, &ct, aad, &bad_tag).is_err());

        // Wrong AAD.
        assert!(decrypt(&key, &iv, &ct, b"spi-and-sep", &tag).is_err());
        assert!(decrypt(&key, &iv, &ct, &[], &tag).is_err());

        // Wrong key.
        let other_key = [0x2cu8; 16];
        assert!(decrypt(&other_key, &iv, &ct, aad, &tag).is_err());

        // Truncated tag (15 bytes) is not a valid length at all.
        assert!(decrypt_tag(&key, &iv, &ct, aad, &tag[..15]).is_err());
    }

    #[test]
    fn roundtrip_lengths_ivs_and_tag_sizes() {
        // Plaintext lengths around block boundaries, 96-bit and
        // non-96-bit IVs, all three tag lengths.
        let key = unhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let key128 = &key[..16];
        let ivs: Vec<Vec<u8>> = vec![
            vec![0u8; 12],
            unhex("cafebabefacedbad"),
            unhex("cafebabefacedbaddecaf888"),
            unhex("00112233445566778899aabbccddeeff"),
        ];
        for len in [0usize, 1, 15, 16, 17, 31, 32, 60, 100, 255] {
            let pt: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let aad = b"aad-bytes-here";
            for iv in &ivs {
                for tag_len in [8usize, 12, 16] {
                    let (ct, tag) =
                        encrypt_tag(key128, iv, &pt, aad, tag_len).unwrap();
                    assert_eq!(ct.len(), pt.len());
                    assert_eq!(tag.len(), tag_len);
                    assert_eq!(
                        decrypt_tag(key128, iv, &ct, aad, &tag).unwrap(),
                        pt,
                        "len={len} iv={} tag={tag_len}",
                        hex(iv)
                    );
                    // Truncated tag must verify at its own length.
                    let mut short = tag.clone();
                    short[0] ^= 1;
                    assert!(decrypt_tag(key128, iv, &ct, aad, &short).is_err());
                }
            }
        }
        // Invalid tag lengths are rejected at encrypt time.
        assert!(encrypt_tag(key128, &[0u8; 12], b"x", &[], 10).is_err());
        assert!(encrypt_tag(key128, &[0u8; 12], b"x", &[], 0).is_err());
        // Invalid key length is rejected (via aes::encrypt_block).
        assert!(encrypt(&[0u8; 15], &[0u8; 12], b"x", &[]).is_err());
    }

    #[test]
    fn ghash_known_value_via_tag_equation() {
        // Cross-check GHASH against the tag equation using spec
        // case 2: T = E(K, J0) XOR GHASH(...), so GHASH must equal
        // T XOR E(K, J0). E(K, J0) is AES-128(0, 0^96||1).
        let key = [0u8; 16];
        let h = encrypt_block(&key, &[0u8; 16]).unwrap();
        let j0 = derive_j0(&h, &[0u8; 12]);
        assert_eq!(j0[12..], [0, 0, 0, 1]);
        let tag = unhex("ab6e47d42cec13bdf53a67b21257bddf");
        let ej0 = encrypt_block(&key, &j0).unwrap();
        let mut want = [0u8; 16];
        for i in 0..16 {
            want[i] = tag[i] ^ ej0[i];
        }
        let ct = unhex("0388dace60b6a392f328c2b971b2fe78");
        let s = ghash_aad_ciphertext(&h, &[], &ct);
        assert_eq!(s, want);
    }
}
