//! Elliptic-curve Diffie-Hellman over the NIST prime curves
//! P-256 and P-384 (IKE ECP groups 19 and 20), from scratch.
//!
//! References:
//! - RFC 4753 (ECP groups for IKE/IKEv2): group 19 = P-256,
//!   group 20 = P-384; §3.2, the shared secret is the
//!   x-coordinate of `d * Q_peer`, fixed-width.
//! - RFC 5114 §2.6/§2.7 (curve parameters p, a, b, G, n for the
//!   256-bit and 384-bit random ECP groups) and Appendix A.6/A.7
//!   (ECDH test vectors, used in the tests below).
//! - FIPS 186-4 §D.2 (same curves as P-256 / P-384).
//!
//! Arithmetic: Jacobian coordinates (X, Y, Z) with `a = p-3`
//! (the generic formulas are used, not the `a = -3` shortcut, so
//! the code stays correct if another curve is added), scalar
//! multiplication by Montgomery ladder. Field inversion is
//! Fermat (`a^(p-2) mod p`, [`crate::bignum::BigUint::mod_inv_prime`])
//! — one inversion per scalar multiplication, at the final
//! affine conversion.
//!
//! Timing properties: the Montgomery ladder performs the same
//! sequence of point operations for every scalar bit, so there
//! is no bit-dependent operation skip. But the underlying field
//! operations use [`crate::bignum::BigUint::divmod`], whose
//! quotient-digit correction is data-dependent (see
//! [`crate::bignum`]), so this is NOT fully constant-time —
//! same caveat as [`crate::dh`]. Do not rely on it against a
//! local timing attacker.

use crate::bignum::BigUint;
use crate::dh::read_urandom;

/// One prime-field elliptic curve (short Weierstrass form
/// `y^2 = x^3 + a*x + b mod p`).
#[derive(Clone, Debug)]
pub struct EcGroup {
    /// IKE group id (19 for P-256, 20 for P-384).
    pub id: u16,
    /// Field prime `p`.
    pub p: BigUint,
    /// Curve coefficient `a` (= p-3 for both curves here).
    pub a: BigUint,
    /// Curve coefficient `b`.
    pub b: BigUint,
    /// Generator x-coordinate.
    pub gx: BigUint,
    /// Generator y-coordinate.
    pub gy: BigUint,
    /// Group order `n` (prime).
    pub n: BigUint,
}

impl EcGroup {
    /// P-256 (IKE group 19). Parameters: RFC 5114 §2.6.
    pub fn p256() -> Self {
        EcGroup {
            id: 19,
            p: BigUint::from_hex(
                "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF",
            )
            .expect("P-256 p is valid hex"),
            a: BigUint::from_hex(
                "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC",
            )
            .expect("P-256 a is valid hex"),
            b: BigUint::from_hex(
                "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B",
            )
            .expect("P-256 b is valid hex"),
            gx: BigUint::from_hex(
                "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296",
            )
            .expect("P-256 gx is valid hex"),
            gy: BigUint::from_hex(
                "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5",
            )
            .expect("P-256 gy is valid hex"),
            n: BigUint::from_hex(
                "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
            )
            .expect("P-256 n is valid hex"),
        }
    }

    /// P-384 (IKE group 20). Parameters: RFC 5114 §2.7.
    pub fn p384() -> Self {
        EcGroup {
            id: 20,
            p: BigUint::from_hex(
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF",
            )
            .expect("P-384 p is valid hex"),
            a: BigUint::from_hex(
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFC",
            )
            .expect("P-384 a is valid hex"),
            b: BigUint::from_hex(
                "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF",
            )
            .expect("P-384 b is valid hex"),
            gx: BigUint::from_hex(
                "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A385502F25DBF55296C3A545E3872760AB7",
            )
            .expect("P-384 gx is valid hex"),
            gy: BigUint::from_hex(
                "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C00A60B1CE1D7E819D7A431D7C90EA0E5F",
            )
            .expect("P-384 gy is valid hex"),
            n: BigUint::from_hex(
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973",
            )
            .expect("P-384 n is valid hex"),
        }
    }

    /// Group by IKE id, or `None` for an unsupported id.
    pub fn by_id(id: u16) -> Option<Self> {
        match id {
            19 => Some(Self::p256()),
            20 => Some(Self::p384()),
            _ => None,
        }
    }

    /// Byte length of a field element / coordinate.
    pub fn field_bytes(&self) -> usize {
        self.p.bit_len().div_ceil(8)
    }

    // -- Prime-field arithmetic (inputs must be < p) --

    fn fadd(&self, a: &BigUint, b: &BigUint) -> BigUint {
        a.add_mod(b, &self.p).expect("mod p is nonzero")
    }

    fn fsub(&self, a: &BigUint, b: &BigUint) -> BigUint {
        a.sub_mod(b, &self.p).expect("mod p is nonzero")
    }

    fn fmul(&self, a: &BigUint, b: &BigUint) -> BigUint {
        a.mul_mod(b, &self.p).expect("mod p is nonzero")
    }

    fn finv(&self, a: &BigUint) -> Result<BigUint, &'static str> {
        a.mod_inv_prime(&self.p)
    }

    /// True when `(x, y)` satisfies `y^2 = x^3 + a*x + b (mod p)`.
    /// Errors when a coordinate is `>= p`.
    pub fn is_on_curve(&self, x: &BigUint, y: &BigUint) -> Result<bool, &'static str> {
        if *x >= self.p || *y >= self.p {
            return Err("ec point: coordinate >= p");
        }
        let lhs = self.fmul(y, y);
        let x2 = self.fmul(x, x);
        let x3 = self.fmul(&x2, x);
        let ax = self.fmul(&self.a, x);
        let rhs = self.fadd(&self.fadd(&x3, &ax), &self.b);
        Ok(lhs == rhs)
    }

    /// The generator as a Jacobian point.
    fn generator(&self) -> Point {
        Point {
            x: self.gx.clone(),
            y: self.gy.clone(),
            z: BigUint::one(),
        }
    }

    /// Jacobian point doubling (generic `a`; "dbl-2009-l").
    fn point_double(&self, pt: &Point) -> Point {
        if pt.z.is_zero() {
            return Point::infinity();
        }
        let a = self.fmul(&pt.x, &pt.x); // A = X^2
        let b = self.fmul(&pt.y, &pt.y); // B = Y^2
        let c = self.fmul(&b, &b); // C = B^2
        let x_plus_b = self.fadd(&pt.x, &b);
        let d = {
            // D = 2*((X+B)^2 - A - C) = 4*X*Y^2
            let t = self.fsub(&self.fsub(&self.fmul(&x_plus_b, &x_plus_b), &a), &c);
            self.fadd(&t, &t)
        };
        let z2 = self.fmul(&pt.z, &pt.z);
        let z4 = self.fmul(&z2, &z2);
        let e = {
            // E = 3*A + a*Z^4
            let three_a = self.fadd(&self.fadd(&a, &a), &a);
            self.fadd(&three_a, &self.fmul(&self.a, &z4))
        };
        let f = self.fmul(&e, &e); // F = E^2
        let x3 = self.fsub(&f, &self.fadd(&d, &d));
        let eight_c = {
            let four_c = self.fadd(&c, &c);
            let four_c = self.fadd(&four_c, &four_c);
            self.fadd(&four_c, &four_c)
        };
        let y3 = self.fsub(
            &self.fmul(&e, &self.fsub(&d, &x3)),
            &eight_c,
        );
        let z3 = self.fmul(&self.fadd(&pt.y, &pt.y), &pt.z);
        Point { x: x3, y: y3, z: z3 }
    }

    /// Jacobian point addition (generic; "add-2007-bl"). Handles
    /// infinity, doubling (`P == Q`) and negation (`P == -Q`).
    fn point_add(&self, p1: &Point, p2: &Point) -> Point {
        if p1.z.is_zero() {
            return p2.clone();
        }
        if p2.z.is_zero() {
            return p1.clone();
        }
        let z1z1 = self.fmul(&p1.z, &p1.z);
        let z2z2 = self.fmul(&p2.z, &p2.z);
        let u1 = self.fmul(&p1.x, &z2z2);
        let u2 = self.fmul(&p2.x, &z1z1);
        let s1 = self.fmul(&self.fmul(&p1.y, &p2.z), &z2z2);
        let s2 = self.fmul(&self.fmul(&p2.y, &p1.z), &z1z1);
        let h = self.fsub(&u2, &u1);
        if h.is_zero() {
            if s1 == s2 {
                return self.point_double(p1);
            }
            return Point::infinity(); // P + (-P)
        }
        let r = {
            let t = self.fsub(&s2, &s1);
            self.fadd(&t, &t)
        };
        let two_h = self.fadd(&h, &h);
        let i = self.fmul(&two_h, &two_h); // I = (2H)^2
        let j = self.fmul(&h, &i); // J = H*I
        let v = self.fmul(&u1, &i); // V = U1*I
        let x3 = self.fsub(
            &self.fsub(&self.fmul(&r, &r), &j),
            &self.fadd(&v, &v),
        );
        let y3 = self.fsub(
            &self.fmul(&r, &self.fsub(&v, &x3)),
            &self.fmul(&self.fadd(&s1, &s1), &j),
        );
        let z1_plus_z2 = self.fadd(&p1.z, &p2.z);
        let z3 = self.fmul(
            &self.fsub(
                &self.fsub(
                    &self.fmul(&z1_plus_z2, &z1_plus_z2),
                    &z1z1,
                ),
                &z2z2,
            ),
            &h,
        );
        Point { x: x3, y: y3, z: z3 }
    }

    /// Scalar multiplication by Montgomery ladder: the same
    /// sequence of point operations runs for every scalar bit
    /// (see the module docs for the timing caveat).
    fn scalar_mult(&self, scalar: &BigUint, point: &Point) -> Point {
        let mut r0 = Point::infinity();
        let mut r1 = point.clone();
        for i in (0..scalar.bit_len()).rev() {
            if scalar.bit(i) {
                r0 = self.point_add(&r0, &r1);
                r1 = self.point_double(&r1);
            } else {
                r1 = self.point_add(&r0, &r1);
                r0 = self.point_double(&r0);
            }
        }
        r0
    }

    /// Convert a Jacobian point to affine `(x, y)`; errors on
    /// the point at infinity.
    fn to_affine(&self, pt: &Point) -> Result<(BigUint, BigUint), &'static str> {
        if pt.z.is_zero() {
            return Err("ec point: point at infinity has no affine coordinates");
        }
        let zinv = self.finv(&pt.z)?;
        let zinv2 = self.fmul(&zinv, &zinv);
        let zinv3 = self.fmul(&zinv2, &zinv);
        Ok((self.fmul(&pt.x, &zinv2), self.fmul(&pt.y, &zinv3)))
    }

    /// Parse and validate a private scalar `d`: `1 <= d <= n-1`.
    fn parse_private(&self, private: &[u8]) -> Result<BigUint, &'static str> {
        let d = BigUint::from_bytes_be(private);
        if d.is_zero() {
            return Err("ec private key: zero is not a private key");
        }
        if d >= self.n {
            return Err("ec private key: must be < n");
        }
        Ok(d)
    }

    /// Generate a fresh private key from `/dev/urandom`,
    /// rejection-sampled into `[1, n-1]` (same OS-CSPRNG rule as
    /// [`crate::dh::DhGroup::generate_private`]: no fallback
    /// randomness, fail instead).
    pub fn generate_private(&self) -> Result<Vec<u8>, &'static str> {
        let nbytes = self.field_bytes();
        for _ in 0..16 {
            let bytes = read_urandom(nbytes)?;
            let d = BigUint::from_bytes_be(&bytes);
            if !d.is_zero() && d < self.n {
                return d.to_bytes_be_fixed(nbytes);
            }
        }
        Err("ec generate_private: could not sample a private key")
    }

    /// Public key `(x, y)` for a private key, as fixed-width
    /// big-endian byte strings (RFC 4753 §3: the uncompressed
    /// point without the 0x04 prefix — the IKE KE payload carries
    /// `x || y`).
    pub fn public_key(
        &self,
        private: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
        let d = self.parse_private(private)?;
        let (x, y) = self.to_affine(&self.scalar_mult(&d, &self.generator()))?;
        Ok((
            x.to_bytes_be_fixed(self.field_bytes())?,
            y.to_bytes_be_fixed(self.field_bytes())?,
        ))
    }

    /// ECDH shared secret (RFC 4753 §3.2): the x-coordinate of
    /// `d * Q_peer`, fixed-width big-endian bytes. The peer point
    /// is validated first: coordinates `< p`, on the curve, and
    /// the result is not the point at infinity.
    pub fn shared_secret(
        &self,
        private: &[u8],
        peer_x: &[u8],
        peer_y: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        let d = self.parse_private(private)?;
        let qx = BigUint::from_bytes_be(peer_x);
        let qy = BigUint::from_bytes_be(peer_y);
        if !self.is_on_curve(&qx, &qy)? {
            return Err("ec shared secret: peer point is not on the curve");
        }
        let peer = Point {
            x: qx,
            y: qy,
            z: BigUint::one(),
        };
        let shared = self.scalar_mult(&d, &peer);
        let (x, _y) = self.to_affine(&shared)?;
        x.to_bytes_be_fixed(self.field_bytes())
    }
}

/// A point in Jacobian coordinates (X, Y, Z), affine `(X/Z^2,
/// Y/Z^3)`. Infinity is `Z == 0`.
#[derive(Clone, Debug)]
struct Point {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl Point {
    fn infinity() -> Self {
        Point {
            x: BigUint::zero(),
            y: BigUint::zero(),
            z: BigUint::zero(),
        }
    }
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
    fn generator_on_curve_and_order() {
        for g in [EcGroup::p256(), EcGroup::p384()] {
            assert!(g.is_on_curve(&g.gx, &g.gy).unwrap());
            assert_eq!(g.field_bytes(), if g.id == 19 { 32 } else { 48 });
            // n*G is the point at infinity (group order check).
            let inf = g.scalar_mult(&g.n, &g.generator());
            assert!(inf.z.is_zero(), "n*G != infinity for group {}", g.id);
            // (n+1)*G == G.
            let n1 = g.n.add(&BigUint::one());
            let back = g.scalar_mult(&n1, &g.generator());
            let (x, y) = g.to_affine(&back).unwrap();
            assert_eq!(x, g.gx);
            assert_eq!(y, g.gy);
        }
    }

    #[test]
    fn add_double_consistency() {
        let g = EcGroup::p256();
        let gen = g.generator();
        let two_g = g.point_double(&gen);
        let two_g_add = g.point_add(&gen, &gen);
        assert_eq!(g.to_affine(&two_g).unwrap(), g.to_affine(&two_g_add).unwrap());
        let three_g = g.point_add(&two_g, &gen);
        let three_g_ladder = g.scalar_mult(&BigUint::from_u32(3), &gen);
        assert_eq!(
            g.to_affine(&three_g).unwrap(),
            g.to_affine(&three_g_ladder).unwrap()
        );
        // G + (-G) is infinity.
        let neg = Point {
            x: gen.x.clone(),
            y: g.p.sub(&gen.y).expect("gy < p"),
            z: BigUint::one(),
        };
        assert!(g.point_add(&gen, &neg).z.is_zero());
        // Infinity is the identity.
        assert_eq!(
            g.to_affine(&g.point_add(&gen, &Point::infinity())).unwrap(),
            (gen.x.clone(), gen.y.clone())
        );
    }

    #[test]
    fn p256_rfc5114_appendix_a6() {
        // RFC 5114 Appendix A.6 (256-bit random ECP group).
        let g = EcGroup::p256();
        let da = unhex("814264145F2F56F2E96A8E337A1284993FAF432A5ABCE59E867B7291D507A3AF");
        let db = unhex("2CE1788EC197E096DB95A200CC0AB26A19CE6BCCAD562B8EEE1B593761CF7F41");
        let (x_qa, y_qa) = g.public_key(&da).unwrap();
        assert_eq!(
            hex(&x_qa),
            "2af502f3be8952f2c9b5a8d4160d09e97165be50bc42ae4a5e8d3b4ba83aeb15"
        );
        assert_eq!(
            hex(&y_qa),
            "eb0faf4ca986c4d38681a0f9872d79d56795bd4bff6e6de3c0f5015ece5efd85"
        );
        let (x_qb, y_qb) = g.public_key(&db).unwrap();
        assert_eq!(
            hex(&x_qb),
            "b120de4aa36492795346e8de6c2c8646ae06aaea279fa775b3ab0715f6ce51b0"
        );
        assert_eq!(
            hex(&y_qb),
            "9f1b7eece20d7b5ed8ec685fa3f071d83727027092a8411385c34dde5708b2b6"
        );
        let x_qb_v = unhex("B120DE4AA36492795346E8DE6C2C8646AE06AAEA279FA775B3AB0715F6CE51B0");
        let y_qb_v = unhex("9F1B7EECE20D7B5ED8EC685FA3F071D83727027092A8411385C34DDE5708B2B6");
        let z_a = g.shared_secret(&da, &x_qb_v, &y_qb_v).unwrap();
        assert_eq!(
            hex(&z_a),
            "dd0f5396219d1ea393310412d19a08f1f5811e9dc8ec8eea7f80d21c820c2788"
        );
        // The other direction gives the same secret.
        let x_qa_v = unhex("2AF502F3BE8952F2C9B5A8D4160D09E97165BE50BC42AE4A5E8D3B4BA83AEB15");
        let y_qa_v = unhex("EB0FAF4CA986C4D38681A0F9872D79D56795BD4BFF6E6DE3C0F5015ECE5EFD85");
        let z_b = g.shared_secret(&db, &x_qa_v, &y_qa_v).unwrap();
        assert_eq!(z_b, z_a);
    }

    #[test]
    fn p384_rfc5114_appendix_a7() {
        // RFC 5114 Appendix A.7 (384-bit random ECP group).
        let g = EcGroup::p384();
        let da = unhex(
            "D27335EA71664AF244DD14E9FD1260715DFD8A7965571C48D709EE7A7962A156D706A90CBCB5DF2986F05FEADB9376F1",
        );
        let db = unhex(
            "52D1791FDB4B70F89C0F00D456C2F7023B6125262C36A7DF1F80231121CCE3D39BE52E00C194A4132C4A6C768BCD94D2",
        );
        let (x_qa, y_qa) = g.public_key(&da).unwrap();
        assert_eq!(
            hex(&x_qa),
            "793148f1787634d5da4c6d9074417d05e057ab62f82054d10ee6b0403d6279547e6a8ea9d1fd77427d016fe27a8b8c66"
        );
        assert_eq!(
            hex(&y_qa),
            "c6c41294331d23e6f480f4fb4cd40504c947392e94f4c3f06b8f398bb29e42368f7a685923de3b67baced214a1a1d128"
        );
        let (x_qb, y_qb) = g.public_key(&db).unwrap();
        assert_eq!(
            hex(&x_qb),
            "5cd42ab9c41b5347f74b8d4efb708b3d5b36db65915359b44abc17647b6b9999789d72a84865ae2f223f12b5a1abc120"
        );
        assert_eq!(
            hex(&y_qb),
            "e171458feaa939aaa3a8bfac46b404bd8f6d5b348c0fa4d80ceca16356ca933240bde8723415a8ece035b0edf36755de"
        );
        let z_a = g.shared_secret(&da, &x_qb, &y_qb).unwrap();
        assert_eq!(
            hex(&z_a),
            "5ea1fc4af7256d2055981b110575e0a8cae53160137d904c59d926eb1b8456e427aa8a4540884c37de159a58028abc0e"
        );
        let z_b = g.shared_secret(&db, &x_qa, &y_qa).unwrap();
        assert_eq!(z_b, z_a);
    }

    #[test]
    fn peer_validation_rejects_bad_points() {
        let g = EcGroup::p256();
        let d = unhex("814264145F2F56F2E96A8E337A1284993FAF432A5ABCE59E867B7291D507A3AF");
        // (0, 0) is not on the curve.
        assert!(g.shared_secret(&d, &[0u8; 32], &[0u8; 32]).is_err());
        // A valid x with the wrong y is not on the curve.
        let (x, y) = g.public_key(&d).unwrap();
        let mut bad_y = y.clone();
        bad_y[31] ^= 1;
        assert!(g.shared_secret(&d, &x, &bad_y).is_err());
        // Coordinates >= p are rejected.
        let p_bytes = g.p.to_bytes_be();
        assert!(g.shared_secret(&d, &p_bytes, &y).is_err());
        assert!(g.shared_secret(&d, &x, &p_bytes).is_err());
        // Bad private keys.
        assert!(g.public_key(&[0u8; 32]).is_err());
        assert!(g.public_key(&g.n.to_bytes_be()).is_err());
    }

    #[test]
    fn two_party_agreement_with_generated_keys() {
        for g in [EcGroup::p256(), EcGroup::p384()] {
            let da = g.generate_private().unwrap();
            let db = g.generate_private().unwrap();
            assert_ne!(da, db);
            let (xa, ya) = g.public_key(&da).unwrap();
            let (xb, yb) = g.public_key(&db).unwrap();
            assert_ne!(xa, xb);
            assert_eq!(
                g.shared_secret(&da, &xb, &yb).unwrap(),
                g.shared_secret(&db, &xa, &ya).unwrap()
            );
            assert_eq!(EcGroup::by_id(g.id).unwrap().id, g.id);
        }
        assert!(EcGroup::by_id(14).is_none());
    }
}
