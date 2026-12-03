//! AES-128/192/256 from scratch (FIPS 197), encrypt + decrypt,
//! single-block and CBC mode — no crates.
//!
//! References:
//! - FIPS 197 (AES): S-box / inverse S-box, key expansion, cipher
//!   and inverse cipher. Test vectors: FIPS 197 Appendix B (cipher)
//!   and Appendix C (inverse cipher), NIST SP 800-38A §F.2.1
//!   (CBC-AES128 first block, key 2b7e151628aed2a6abf7158809cf4f3c).
//! - RFC 3826 (SNMPv3 USM AES-128 in CFB mode) and RFC 7860
//!   (AES-192/256): [`snmpv3`](crate::snmpv3) uses
//!   [`encrypt_block`] for CFB; [`cbc_encrypt_raw`] /
//!   [`cbc_decrypt_raw`] are the CBC primitives.
//!
//! Keys are 16, 24 or 32 bytes; any other length is rejected with
//! an error string (never silently truncated).

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const INV_SBOX: [u8; 256] = [
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d,
];

const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

/// Number of rounds for a key length (10/12/14 for 128/192/256).
fn rounds_for(key_len: usize) -> Option<usize> {
    match key_len {
        16 => Some(10),
        24 => Some(12),
        32 => Some(14),
        _ => None,
    }
}

/// Multiply in GF(2^8) with the AES polynomial x^8+x^4+x^3+x+1.
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

/// Apply the AES S-box to each byte of a 32-bit word (FIPS 197
/// §5.2, SubWord).
fn sub_word(w: u32) -> u32 {
    let b = w.to_be_bytes();
    u32::from_be_bytes([
        SBOX[b[0] as usize],
        SBOX[b[1] as usize],
        SBOX[b[2] as usize],
        SBOX[b[3] as usize],
    ])
}

/// Rotate a 32-bit word left by one byte (FIPS 197 §5.2, RotWord).
fn rot_word(w: u32) -> u32 {
    w.rotate_left(8)
}

/// Expand `key` (16/24/32 bytes) into round keys, one 16-byte block
/// per round plus the initial key (FIPS 197 §5.2).
fn expand_key(key: &[u8]) -> Result<Vec<[u8; 16]>, &'static str> {
    let nk = key.len() / 4;
    let nr = rounds_for(key.len()).ok_or("AES key must be 16, 24 or 32 bytes")?;
    let total_words = 4 * (nr + 1);
    let mut w = vec![0u32; total_words];
    for i in 0..nk {
        w[i] = u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    for i in nk..total_words {
        let mut temp = w[i - 1];
        if i % nk == 0 {
            temp = sub_word(rot_word(temp)) ^ (u32::from(RCON[i / nk]) << 24);
        } else if nk > 6 && i % nk == 4 {
            temp = sub_word(temp);
        }
        w[i] = w[i - nk] ^ temp;
    }
    let mut out = Vec::with_capacity(nr + 1);
    for r in 0..=nr {
        let mut block = [0u8; 16];
        for c in 0..4 {
            block[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c].to_be_bytes());
        }
        out.push(block);
    }
    Ok(out)
}

fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        state[i] ^= rk[i];
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = SBOX[*b as usize];
    }
}

fn inv_sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = INV_SBOX[*b as usize];
    }
}

fn shift_rows(state: &mut [u8; 16]) {
    let s = *state;
    // State is column-major: state[4*c + r]. Row r shifts left by r.
    for r in 0..4 {
        for c in 0..4 {
            state[4 * c + r] = s[4 * ((c + r) % 4) + r];
        }
    }
}

fn inv_shift_rows(state: &mut [u8; 16]) {
    let s = *state;
    for r in 0..4 {
        for c in 0..4 {
            state[4 * c + r] = s[4 * ((c + 4 - r) % 4) + r];
        }
    }
}

fn mix_columns(state: &mut [u8; 16]) {
    for c in 0..4 {
        let i = 4 * c;
        let (a0, a1, a2, a3) = (state[i], state[i + 1], state[i + 2], state[i + 3]);
        state[i] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
        state[i + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
        state[i + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
        state[i + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
    }
}

fn inv_mix_columns(state: &mut [u8; 16]) {
    for c in 0..4 {
        let i = 4 * c;
        let (a0, a1, a2, a3) = (state[i], state[i + 1], state[i + 2], state[i + 3]);
        state[i] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
        state[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
        state[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
        state[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
    }
}

/// Encrypt one 16-byte block under `key` (16/24/32 bytes, FIPS 197
/// §5.1). Used by [`snmpv3`](crate::snmpv3) for AES-CFB (RFC 3826).
pub fn encrypt_block(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], &'static str> {
    let round_keys = expand_key(key)?;
    let nr = round_keys.len() - 1;
    let mut state = *block;
    add_round_key(&mut state, &round_keys[0]);
    for rk in &round_keys[1..nr] {
        sub_bytes(&mut state);
        shift_rows(&mut state);
        mix_columns(&mut state);
        add_round_key(&mut state, rk);
    }
    sub_bytes(&mut state);
    shift_rows(&mut state);
    add_round_key(&mut state, &round_keys[nr]);
    Ok(state)
}

/// Decrypt one 16-byte block under `key` (FIPS 197 §5.3).
pub fn decrypt_block(key: &[u8], block: &[u8; 16]) -> Result<[u8; 16], &'static str> {
    let round_keys = expand_key(key)?;
    let nr = round_keys.len() - 1;
    let mut state = *block;
    add_round_key(&mut state, &round_keys[nr]);
    for rk in round_keys[1..nr].iter().rev() {
        inv_shift_rows(&mut state);
        inv_sub_bytes(&mut state);
        add_round_key(&mut state, rk);
        inv_mix_columns(&mut state);
    }
    inv_shift_rows(&mut state);
    inv_sub_bytes(&mut state);
    add_round_key(&mut state, &round_keys[0]);
    Ok(state)
}

/// Encrypt `data` (a multiple of 16 bytes) in CBC mode with the
/// given IV (NIST SP 800-38A). No padding is added.
pub fn cbc_encrypt_raw(
    key: &[u8],
    iv: &[u8; 16],
    data: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if !data.len().is_multiple_of(16) {
        return Err("AES-CBC input must be a multiple of 16 bytes");
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        for i in 0..16 {
            block[i] = chunk[i] ^ prev[i];
        }
        let enc = encrypt_block(key, &block)?;
        out.extend_from_slice(&enc);
        prev = enc;
    }
    Ok(out)
}

/// Decrypt CBC data (a multiple of 16 bytes) with the given IV.
pub fn cbc_decrypt_raw(
    key: &[u8],
    iv: &[u8; 16],
    data: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if !data.len().is_multiple_of(16) {
        return Err("AES-CBC input must be a multiple of 16 bytes");
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.as_chunks::<16>().0 {
        let mut block = [0u8; 16];
        block.copy_from_slice(chunk);
        let dec = decrypt_block(key, &block)?;
        for i in 0..16 {
            out.push(dec[i] ^ prev[i]);
        }
        prev = block;
    }
    Ok(out)
}

/// Encrypt `data` in CBC mode with PKCS#7 padding (RFC 5652 §6.3).
pub fn cbc_encrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let pad = 16 - (data.len() % 16);
    let mut padded = data.to_vec();
    padded.extend(std::iter::repeat_n(pad as u8, pad));
    cbc_encrypt_raw(key, iv, &padded)
}

/// Decrypt CBC data with PKCS#7 padding; bad padding is an error.
pub fn cbc_decrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let plain = cbc_decrypt_raw(key, iv, data)?;
    if plain.is_empty() {
        return Err("AES-CBC padding: empty plaintext");
    }
    let pad = *plain.last().unwrap() as usize;
    if pad == 0 || pad > 16 || pad > plain.len() {
        return Err("AES-CBC padding: invalid pad length");
    }
    if plain[plain.len() - pad..].iter().any(|&b| b as usize != pad) {
        return Err("AES-CBC padding: bad padding bytes");
    }
    Ok(plain[..plain.len() - pad].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes128_fips197_appendix_b() {
        // FIPS 197 Appendix B: key 000102...0f, plaintext
        // 00112233...ff -> ciphertext 69c4e0d86a7b0430d8cdb78070b4c55a.
        let key = unhex("000102030405060708090a0b0c0d0e0f");
        let pt = unhex("00112233445566778899aabbccddeeff");
        let pt_arr: [u8; 16] = pt.clone().try_into().unwrap();
        let ct = encrypt_block(&key, &pt_arr).unwrap();
        assert_eq!(hex(&ct), "69c4e0d86a7b0430d8cdb78070b4c55a");
        let back = decrypt_block(&key, &ct).unwrap();
        assert_eq!(back, pt.as_slice());
    }

    #[test]
    fn aes128_zero_key_zero_plaintext() {
        // FIPS 197 §5.1 example family: all-zero key/plaintext.
        let ct = encrypt_block(&[0u8; 16], &[0u8; 16]).unwrap();
        assert_eq!(hex(&ct), "66e94bd4ef8a2c3b884cfa59ca342b2e");
        assert_eq!(decrypt_block(&[0u8; 16], &ct).unwrap(), [0u8; 16]);
    }

    #[test]
    fn aes192_and_aes256_fips197_appendix_c() {
        // FIPS 197 Appendix C: 192-bit and 256-bit examples.
        // 192-bit key = bytes 00..17 (24 bytes), 256-bit = 00..1f.
        let key192 = unhex("000102030405060708090a0b0c0d0e0f1011121314151617");
        let key256 = unhex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        );
        let pt = unhex("00112233445566778899aabbccddeeff");
        let pt_arr: [u8; 16] = pt.clone().try_into().unwrap();
        let ct192 = encrypt_block(&key192, &pt_arr).unwrap();
        assert_eq!(hex(&ct192), "dda97ca4864cdfe06eaf70a0ec0d7191");
        let ct256 = encrypt_block(&key256, &pt_arr).unwrap();
        assert_eq!(hex(&ct256), "8ea2b7ca516745bfeafc49904b496089");
        assert_eq!(decrypt_block(&key192, &ct192).unwrap(), pt.as_slice());
        assert_eq!(decrypt_block(&key256, &ct256).unwrap(), pt.as_slice());
    }

    #[test]
    fn aes128_cbc_nist_sp800_38a() {
        // NIST SP 800-38A §F.2.1 (AES-128 CBC, first block):
        // key 2b7e151628aed2a6abf7158809cf4f3c, IV 000102...0e0f,
        // plaintext 6bc1bee22e409f96e93d7e117393172a ->
        // ciphertext 7649abac8119b246cee98e9b12e9197d.
        // Second block below is cross-checked against Python
        // `cryptography` (OpenSSL backend) for the same key/IV.
        let key = unhex("2b7e151628aed2a6abf7158809cf4f3c");
        let iv = unhex("000102030405060708090a0b0c0d0e0f");
        let iv: [u8; 16] = iv.try_into().unwrap();
        let pt = unhex("6bc1bee22e409f96e93d7e117393172a00112233445566778899aabbccddeeff");
        let ct = cbc_encrypt_raw(&key, &iv, &pt).unwrap();
        assert_eq!(
            hex(&ct),
            "7649abac8119b246cee98e9b12e9197d5b0ce12182174f73c8992e4c2a5e91d0"
        );
        assert_eq!(cbc_decrypt_raw(&key, &iv, &ct).unwrap(), pt);
    }

    #[test]
    fn aes_cbc_pkcs7_roundtrip_and_bad_padding() {
        let key = [0x2bu8; 32];
        let iv = [0x00u8; 16];
        let msg = b"hello, snmpv3 world!";
        let ct = cbc_encrypt(&key, &iv, msg).unwrap();
        assert_eq!(ct.len() % 16, 0);
        assert_eq!(cbc_decrypt(&key, &iv, &ct).unwrap(), msg);
        let mut bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(cbc_decrypt(&key, &iv, &bad).is_err());
        assert!(encrypt_block(&[0u8; 15], &[0u8; 16]).is_err());
    }
}
