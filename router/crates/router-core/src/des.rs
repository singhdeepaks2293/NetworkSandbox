//! DES (Data Encryption Standard) from scratch (FIPS 46-3),
//! encrypt + decrypt, single-block and CBC mode — no crates.
//!
//! References:
//! - FIPS 46-3 (DES): initial/final permutations, expansion,
//!   S-boxes, P-permutation, PC-1/PC-2 key schedule. Test vectors:
//!   FIPS 46-3 example (key 133457799BBCDFF1, plaintext
//!   0123456789ABCDEF -> ciphertext 85E813540F0AB405) and the
//!   all-zero key/plaintext vector (ciphertext 8CA64DE9C1B123A7),
//!   both cross-checked against OpenSSL `des-ecb`.
//! - RFC 3414 §8.1 (SNMPv3 USM DES in CBC mode):
//!   [`snmpv3`](crate::snmpv3) uses [`cbc_encrypt_raw`] /
//!   [`cbc_decrypt_raw`] with the USM salt IV construction.
//!
//! Keys are 8 bytes (parity bits ignored, as in FIPS 46-3 — the
//! key schedule drops them via PC-1); any other length is an error.

const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

const E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17,
    18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];

const P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];

const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3,
    60, 52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37,
    29, 21, 13, 5, 28, 20, 12, 4,
];

const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41,
    52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

const SBOXES: [[[u8; 16]; 4]; 8] = [
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7],
        [0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8],
        [4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0],
        [15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
    ],
    [
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10],
        [3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5],
        [0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15],
        [13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
    ],
    [
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8],
        [13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1],
        [13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7],
        [1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
    ],
    [
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15],
        [13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9],
        [10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4],
        [3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
    ],
    [
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9],
        [14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6],
        [4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14],
        [11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
    ],
    [
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11],
        [10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8],
        [9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6],
        [4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
    ],
    [
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1],
        [13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6],
        [1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2],
        [6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
    ],
    [
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7],
        [1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2],
        [7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8],
        [2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ],
];

/// Permute the bits of `input` (a big-endian bit string) per
/// `table` (1-based bit positions, MSB-first).
fn permute(input: u64, bits: u32, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for &t in table {
        let bit = (input >> (bits - u32::from(t))) & 1;
        out = (out << 1) | bit;
    }
    out
}

/// Sixteen 48-bit round keys from an 8-byte key (FIPS 46-3 §3).
fn subkeys(key: &[u8; 8]) -> [u64; 16] {
    let k = u64::from_be_bytes(*key);
    let pc1 = permute(k, 64, &PC1); // 56 bits
    let mut c = ((pc1 >> 28) & 0x0fff_ffff) as u32;
    let mut d = (pc1 & 0x0fff_ffff) as u32;
    let mut out = [0u64; 16];
    for (i, sub) in out.iter_mut().enumerate() {
        let s = SHIFTS[i];
        c = ((c << s) | (c >> (28 - s))) & 0x0fff_ffff;
        d = ((d << s) | (d >> (28 - s))) & 0x0fff_ffff;
        let cd = ((u64::from(c) << 28) | u64::from(d)) << 8;
        *sub = permute(cd, 64, &PC2);
    }
    out
}

/// The DES round function f (expansion, key XOR, S-boxes, P).
fn feistel(r: u32, subkey: u64) -> u32 {
    let expanded = permute(u64::from(r), 32, &E);
    let xored = expanded ^ subkey;
    let mut out = 0u32;
    for (i, sbox) in SBOXES.iter().enumerate() {
        let six = ((xored >> (42 - 6 * i)) & 0x3f) as usize;
        let row = ((six & 0x20) >> 4) | (six & 0x01);
        let col = (six >> 1) & 0x0f;
        out = (out << 4) | u32::from(sbox[row][col]);
    }
    permute(u64::from(out), 32, &P) as u32
}

fn des_crypt(key: &[u8; 8], block: &[u8; 8], decrypt: bool) -> [u8; 8] {
    let subs = subkeys(key);
    let input = u64::from_be_bytes(*block);
    let ip = permute(input, 64, &IP);
    let mut l = (ip >> 32) as u32;
    let mut r = (ip & 0xffff_ffff) as u32;
    for i in 0..16 {
        let k = if decrypt { subs[15 - i] } else { subs[i] };
        let next_l = r;
        r = l ^ feistel(r, k);
        l = next_l;
    }
    // After round 16 the halves are swapped back by the final
    // permutation's input order (R16 || L16).
    let preoutput = (u64::from(r) << 32) | u64::from(l);
    permute(preoutput, 64, &FP).to_be_bytes()
}

/// Encrypt one 8-byte block under an 8-byte key (FIPS 46-3).
pub fn encrypt_block(key: &[u8; 8], block: &[u8; 8]) -> [u8; 8] {
    des_crypt(key, block, false)
}

/// Decrypt one 8-byte block under an 8-byte key.
pub fn decrypt_block(key: &[u8; 8], block: &[u8; 8]) -> [u8; 8] {
    des_crypt(key, block, true)
}

/// Encrypt `data` (a multiple of 8 bytes) in CBC mode with the
/// given IV. No padding is added.
pub fn cbc_encrypt_raw(key: &[u8; 8], iv: &[u8; 8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if !data.len().is_multiple_of(8) {
        return Err("DES-CBC input must be a multiple of 8 bytes");
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.as_chunks::<8>().0 {
        let mut block = [0u8; 8];
        for i in 0..8 {
            block[i] = chunk[i] ^ prev[i];
        }
        let enc = encrypt_block(key, &block);
        out.extend_from_slice(&enc);
        prev = enc;
    }
    Ok(out)
}

/// Decrypt CBC data (a multiple of 8 bytes) with the given IV.
pub fn cbc_decrypt_raw(key: &[u8; 8], iv: &[u8; 8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if !data.len().is_multiple_of(8) {
        return Err("DES-CBC input must be a multiple of 8 bytes");
    }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.as_chunks::<8>().0 {
        let mut block = [0u8; 8];
        block.copy_from_slice(chunk);
        let dec = decrypt_block(key, &block);
        for i in 0..8 {
            out.push(dec[i] ^ prev[i]);
        }
        prev = block;
    }
    Ok(out)
}

/// Encrypt `data` in CBC mode with PKCS#7 padding.
pub fn cbc_encrypt(key: &[u8; 8], iv: &[u8; 8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let pad = 8 - (data.len() % 8);
    let mut padded = data.to_vec();
    padded.extend(std::iter::repeat_n(pad as u8, pad));
    cbc_encrypt_raw(key, iv, &padded)
}

/// Decrypt CBC data with PKCS#7 padding; bad padding is an error.
pub fn cbc_decrypt(key: &[u8; 8], iv: &[u8; 8], data: &[u8]) -> Result<Vec<u8>, &'static str> {
    let plain = cbc_decrypt_raw(key, iv, data)?;
    if plain.is_empty() {
        return Err("DES-CBC padding: empty plaintext");
    }
    let pad = *plain.last().unwrap() as usize;
    if pad == 0 || pad > 8 || pad > plain.len() {
        return Err("DES-CBC padding: invalid pad length");
    }
    if plain[plain.len() - pad..].iter().any(|&b| b as usize != pad) {
        return Err("DES-CBC padding: bad padding bytes");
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
    fn des_fips46_3_example_vector() {
        // FIPS 46-3 example: key 133457799BBCDFF1, plaintext
        // 0123456789ABCDEF -> ciphertext 85E813540F0AB405
        // (cross-checked against OpenSSL `des-ecb`).
        let key: [u8; 8] = unhex("133457799BBCDFF1").try_into().unwrap();
        let pt: [u8; 8] = unhex("0123456789ABCDEF").try_into().unwrap();
        let ct = encrypt_block(&key, &pt);
        assert_eq!(hex(&ct), "85e813540f0ab405");
        assert_eq!(decrypt_block(&key, &ct), pt);
    }

    #[test]
    fn des_zero_key_zero_plaintext() {
        // Known DES vector: all-zero key/plaintext -> 8CA64DE9C1B123A7.
        let ct = encrypt_block(&[0u8; 8], &[0u8; 8]);
        assert_eq!(hex(&ct), "8ca64de9c1b123a7");
        assert_eq!(decrypt_block(&[0u8; 8], &ct), [0u8; 8]);
    }

    #[test]
    fn des_cbc_roundtrip_and_padding() {
        let key = [0x13u8, 0x34, 0x57, 0x79, 0x9b, 0xbc, 0xdf, 0xf1];
        let iv = [0u8; 8];
        let msg = b"snmpv3-des-test!!"; // 17 bytes -> padded to 24
        let ct = cbc_encrypt(&key, &iv, msg).unwrap();
        assert_eq!(ct.len(), 24);
        assert_eq!(cbc_decrypt(&key, &iv, &ct).unwrap(), msg);
        // Raw CBC: two blocks, decrypt inverts encrypt.
        let raw = cbc_encrypt_raw(&key, &iv, &[0x01u8; 16]).unwrap();
        assert_eq!(cbc_decrypt_raw(&key, &iv, &raw).unwrap(), vec![0x01u8; 16]);
        assert!(cbc_encrypt_raw(&key, &iv, &[0u8; 7]).is_err());
        let mut bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(cbc_decrypt(&key, &iv, &bad).is_err());
    }
}
