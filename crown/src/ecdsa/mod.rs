#![forbid(unsafe_code)]
//! ECDSA over P-256 / P-384 / P-521 (FIPS 186-4 / RFC 6979).
//!
//! Signature is `(r, s)` with `s` low-s not enforced (raw ECDSA as in
//! FIPS 186-4). Randomized signing draws nonces from a caller-supplied
//! [`Rng`]; deterministic RFC 6979 signing is built in via
//! [`sign_deterministic`], [`sign_digest_deterministic`], and
//! [`sign_sha256_deterministic`].
//!
//! Digest selection follows the usual pairing: P-256/SHA-256,
//! P-384/SHA-384, P-521/SHA-512, though any supported [`DigestId`] may be
//! used with any curve.

use crate::bn::Bn;
use crate::core::CoreWrite;
use crate::ec::{curve, generator, mul_base, Curve, CurveId, Point};
use crate::error::{CryptoError, CryptoResult};
use crate::hash::sha256::sum256;
use crate::hash::sha512::{sum384, sum512};
use crate::hash::Hash;
use crate::mac::hmac::{MaybeMarshalable, HMAC};
use crate::rng::Rng;

use alloc::vec;
use alloc::vec::Vec;
use zeroize::{Zeroize, Zeroizing};
/// Hash algorithm used to digest the message before signing/verifying.
/// Mirrors the digest set OpenSSL's default provider registers for
/// ECDSA/DSA signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestId {
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Sm3,
    Ripemd160,
}

/// Compute the digest of `msg` under `id`.
pub fn digest(id: DigestId, msg: &[u8]) -> Vec<u8> {
    match id {
        DigestId::Sha1 => crate::hash::sha1::sum(msg).to_vec(),
        DigestId::Sha224 => crate::hash::sha256::sum224(msg).to_vec(),
        DigestId::Sha256 => sum256(msg).to_vec(),
        DigestId::Sha384 => sum384(msg).to_vec(),
        DigestId::Sha512 => sum512(msg).to_vec(),
        DigestId::Sha3_224 => crate::hash::sha3::sum224(msg).to_vec(),
        DigestId::Sha3_256 => crate::hash::sha3::sum256(msg).to_vec(),
        DigestId::Sha3_384 => crate::hash::sha3::sum384(msg).to_vec(),
        DigestId::Sha3_512 => crate::hash::sha3::sum512(msg).to_vec(),
        DigestId::Sm3 => crate::hash::sm3::sum_sm3(msg).to_vec(),
        DigestId::Ripemd160 => crate::hash::ripemd160::sum_ripemd160(msg).to_vec(),
    }
}

/// RFC 6979 §2.3.2: convert bit string `b` into an integer of at most `qlen`
/// bits (keeping the leftmost `qlen` bits when `8 * b.len() > qlen`).
fn rfc6979_bits2int(b: &[u8], qlen: usize) -> Bn {
    let blen = b.len() * 8;
    if blen <= qlen {
        return Bn::from_be_bytes(b);
    }
    let take_bytes = qlen.div_ceil(8);
    let excess = take_bytes * 8 - qlen;
    if excess == 0 {
        return Bn::from_be_bytes(&b[..take_bytes]);
    }
    let mut shifted = Zeroizing::new(vec![0u8; take_bytes]);
    let mut carry = 0u8;
    for i in 0..take_bytes {
        let byte = b[i];
        shifted[i] = (byte >> excess) | carry;
        carry = byte << (8 - excess);
    }
    Bn::from_be_bytes(&shifted)
}

/// RFC 6979 §2.3.3: encode integer `x` in `[0, n-1]` as exactly `rlen`
/// big-endian octets without branching on `x`'s byte length.
fn int2octets(x: &Bn, rlen: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(vec![0u8; rlen]);
    for i in 0..rlen {
        let limb = x.limbs.get(i / 8).copied().unwrap_or(0);
        out[rlen - 1 - i] = (limb >> ((i % 8) * 8)) as u8;
    }
    out
}

/// FIPS 186-4 B.2 / RFC 6979 §2.3.4: `e = bits2int(hash) mod n`.
fn bits2int_mod(hash: &[u8], n: &Bn) -> Bn {
    rfc6979_bits2int(hash, n.bit_len()).modulus(n)
}

/// Constant-time private-key reduction into `[1, n-1]` without `divrem`.
fn reduce_private_key(d: &Bn, n: &Bn) -> CryptoResult<Zeroizing<Bn>> {
    let d_reduced = Zeroizing::new(d.mod_mul_odd_consttime(&Bn::one(), n)?);
    if d_reduced.is_zero() {
        return Err(CryptoError::StrError("ecdsa: private key out of range"));
    }
    Ok(d_reduced)
}

/// Sample `k` uniformly in `[1, n-1]`.
fn sample_k(n: &Bn, rng: &mut impl Rng) -> CryptoResult<Bn> {
    let n_bits = n.bit_len();
    let buf_len = n_bits.div_ceil(8);
    let excess_bits = buf_len * 8 - n_bits;
    let mut buf = Zeroizing::new(vec![0u8; buf_len]);
    for _ in 0..128 {
        rng.fill_bytes(&mut buf);
        if excess_bits > 0 {
            buf[0] &= 0xffu8 >> excess_bits;
        }
        let mut k = Bn::from_be_bytes(&buf);
        if k.ct_in_range_1_to(n) {
            return Ok(k);
        }
        k.zeroize();
    }
    Err(CryptoError::StrError("ecdsa: failed to sample nonce"))
}

/// Compute `(r, s)` for a validated nonce `k` in `[1, n-1]` and reduced
/// private scalar `d_reduced` in `[1, n-1]` using constant-time scalar math.
/// Returns `Ok(None)` when `r == 0` or `s == 0` so the caller can retry.
fn sign_with_k(c: &Curve, d_reduced: &Bn, e_mod: &Bn, k: &Bn) -> CryptoResult<Option<(Bn, Bn)>> {
    let n = &c.n;
    let r_point = mul_base(c, k);
    if r_point.is_infinity() {
        return Ok(None);
    }
    let r = r_point.x.modulus(n);
    if r.is_zero() {
        return Ok(None);
    }
    // s = k^{-1} * (e + r * d) mod n
    let kinv = Zeroizing::new(k.mod_inv_prime_consttime(n)?);
    let rd = Zeroizing::new(r.mod_mul_odd_consttime(d_reduced, n)?);
    let num = Zeroizing::new(e_mod.add_mod_consttime(&rd, n));
    let s = kinv.mod_mul_odd_consttime(&num, n)?;
    if s.is_zero() {
        return Ok(None);
    }
    Ok(Some((r, s)))
}

fn hmac_pieces<const N: usize, H, F>(hash_fn: F, key: &[u8], pieces: &[&[u8]]) -> [u8; N]
where
    H: Hash<N> + MaybeMarshalable,
    F: Fn() -> H,
{
    let mut mac = HMAC::new(hash_fn, key);
    for piece in pieces {
        mac.write_all(piece).expect("HMAC write should not fail");
    }
    mac.sum()
}

/// RFC 6979 §3.2 deterministic ECDSA signing over an already-computed digest.
fn sign_digest_rfc6979_with<const HLEN: usize, H, F>(
    curve_id: CurveId,
    hash_fn: F,
    d: &Bn,
    digest_bytes: &[u8],
) -> CryptoResult<(Bn, Bn)>
where
    H: Hash<HLEN> + MaybeMarshalable,
    F: Fn() -> H + Copy,
{
    let c = curve(curve_id);
    let n = &c.n;
    let d_reduced = reduce_private_key(d, n)?;

    let qlen = n.bit_len();
    let rlen = qlen.div_ceil(8);
    let e_mod = bits2int_mod(digest_bytes, n);

    // §3.2 (a): x_octets = int2octets(x), h1_octets = bits2octets(h1)
    let x_octets = int2octets(&d_reduced, rlen);
    let h1_octets = int2octets(&e_mod, rlen);

    // §3.2 (b)-(c)
    let mut v = Zeroizing::new([0x01u8; HLEN]);
    let mut k_key = Zeroizing::new([0x00u8; HLEN]);

    // §3.2 (d)-(e)
    *k_key = hmac_pieces(hash_fn, &*k_key, &[&*v, &[0x00], &x_octets, &h1_octets]);
    *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);

    // §3.2 (f)-(g)
    *k_key = hmac_pieces(hash_fn, &*k_key, &[&*v, &[0x01], &x_octets, &h1_octets]);
    *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);

    // §3.2 (h)
    for _ in 0..128 {
        let mut t = Zeroizing::new(Vec::with_capacity(rlen + HLEN));
        while t.len() < rlen {
            *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);
            t.extend_from_slice(&*v);
        }

        let k = Zeroizing::new(rfc6979_bits2int(&t, qlen));
        if k.ct_in_range_1_to(n) {
            if let Some(sig) = sign_with_k(&c, &d_reduced, &e_mod, &k)? {
                return Ok(sig);
            }
        }

        *k_key = hmac_pieces(hash_fn, &*k_key, &[&*v, &[0x00]]);
        *v = hmac_pieces(hash_fn, &*k_key, &[&*v]);
    }

    Err(CryptoError::StrError("ecdsa: failed to produce signature"))
}

/// ECDSA sign with explicit curve and digest. Returns `(r, s)`.
pub fn sign(
    curve_id: CurveId,
    hash: DigestId,
    d: &Bn,
    msg: &[u8],
    rng: &mut impl Rng,
) -> CryptoResult<(Bn, Bn)> {
    let h = digest(hash, msg);
    sign_digest(curve_id, d, &h, rng)
}

/// ECDSA sign over an already-computed digest (FIPS 186-4: the digest is
/// reduced to `e` via leftmost-min(N, outlen) bits, then mod n).
/// Returns `(r, s)`.
pub fn sign_digest(
    curve_id: CurveId,
    d: &Bn,
    digest: &[u8],
    rng: &mut impl Rng,
) -> CryptoResult<(Bn, Bn)> {
    let c = curve(curve_id);
    let n = &c.n;
    let d_reduced = reduce_private_key(d, n)?;
    let e_mod = bits2int_mod(digest, n);

    for _ in 0..128 {
        let k = Zeroizing::new(sample_k(n, rng)?);
        if let Some(sig) = sign_with_k(&c, &d_reduced, &e_mod, &k)? {
            return Ok(sig);
        }
    }
    Err(CryptoError::StrError("ecdsa: failed to produce signature"))
}

/// Deterministic ECDSA sign over an already-computed digest per RFC 6979.
///
/// `hash` selects the underlying HMAC hash function for RFC 6979 §3.2 and
/// should match the hash used to compute `digest`. Returns `(r, s)`.
pub fn sign_digest_deterministic(
    curve_id: CurveId,
    hash: DigestId,
    d: &Bn,
    digest: &[u8],
) -> CryptoResult<(Bn, Bn)> {
    match hash {
        DigestId::Sha1 => sign_digest_rfc6979_with(curve_id, crate::hash::sha1::new, d, digest),
        DigestId::Sha224 => {
            sign_digest_rfc6979_with(curve_id, crate::hash::sha256::new224, d, digest)
        }
        DigestId::Sha256 => {
            sign_digest_rfc6979_with(curve_id, crate::hash::sha256::new256, d, digest)
        }
        DigestId::Sha384 => {
            sign_digest_rfc6979_with(curve_id, crate::hash::sha512::new384, d, digest)
        }
        DigestId::Sha512 => {
            sign_digest_rfc6979_with(curve_id, crate::hash::sha512::new512, d, digest)
        }
        DigestId::Sha3_224 => {
            sign_digest_rfc6979_with(curve_id, crate::hash::sha3::new224, d, digest)
        }
        DigestId::Sha3_256 => {
            sign_digest_rfc6979_with(curve_id, crate::hash::sha3::new256, d, digest)
        }
        DigestId::Sha3_384 => {
            sign_digest_rfc6979_with(curve_id, crate::hash::sha3::new384, d, digest)
        }
        DigestId::Sha3_512 => {
            sign_digest_rfc6979_with(curve_id, crate::hash::sha3::new512, d, digest)
        }
        DigestId::Sm3 => sign_digest_rfc6979_with(curve_id, crate::hash::sm3::new_sm3, d, digest),
        DigestId::Ripemd160 => {
            sign_digest_rfc6979_with(curve_id, crate::hash::ripemd160::new_ripemd160, d, digest)
        }
    }
}

/// Deterministic ECDSA sign with explicit curve and digest per RFC 6979.
/// Returns `(r, s)`.
pub fn sign_deterministic(
    curve_id: CurveId,
    hash: DigestId,
    d: &Bn,
    msg: &[u8],
) -> CryptoResult<(Bn, Bn)> {
    let h = digest(hash, msg);
    sign_digest_deterministic(curve_id, hash, d, &h)
}

/// Deterministic ECDSA sign with SHA-256 per RFC 6979. Returns `(r, s)`.
pub fn sign_sha256_deterministic(curve_id: CurveId, d: &Bn, msg: &[u8]) -> CryptoResult<(Bn, Bn)> {
    sign_deterministic(curve_id, DigestId::Sha256, d, msg)
}

/// ECDSA verify with explicit curve and digest. Returns `true` iff the
/// signature is valid.
pub fn verify(
    curve_id: CurveId,
    hash: DigestId,
    pub_key: &Point,
    msg: &[u8],
    r: &Bn,
    s: &Bn,
) -> CryptoResult<bool> {
    let h = digest(hash, msg);
    verify_digest(curve_id, pub_key, &h, r, s)
}

/// ECDSA verify over an already-computed digest. Returns `true` iff the
/// signature is valid.
pub fn verify_digest(
    curve_id: CurveId,
    pub_key: &Point,
    digest: &[u8],
    r: &Bn,
    s: &Bn,
) -> CryptoResult<bool> {
    let c = curve(curve_id);
    let n = &c.n;
    if pub_key.is_infinity() || !pub_key.is_on_curve(&c) {
        return Ok(false);
    }
    if r.is_zero() || !r.lt(n) || s.is_zero() || !s.lt(n) {
        return Ok(false);
    }
    let e = bits2int_mod(digest, n);

    let w = s.mod_inverse(n)?;
    let u1 = e.modmul(&w, n);
    let u2 = r.modmul(&w, n);

    let g = generator(&c);
    let p1 = g.mul_with(&c, &u1);
    let p2 = pub_key.mul_with(&c, &u2);
    let x = p1.add_with(&c, &p2);
    if x.is_infinity() {
        return Ok(false);
    }
    let v = x.x.modulus(n);
    Ok(v.eq(r))
}

/// ECDSA sign over P-256 with SHA-256. Returns `(r, s)`.
pub fn sign_sha256(d: &Bn, msg: &[u8], rng: &mut impl Rng) -> CryptoResult<(Bn, Bn)> {
    sign(CurveId::P256, DigestId::Sha256, d, msg, rng)
}

/// ECDSA verify over P-256 with SHA-256. Returns `true` iff the
/// signature is valid.
pub fn verify_sha256(pub_key: &Point, msg: &[u8], r: &Bn, s: &Bn) -> CryptoResult<bool> {
    verify(CurveId::P256, DigestId::Sha256, pub_key, msg, r, s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bn_hex(s: &str) -> Bn {
        let mut s: alloc::string::String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if s.len() % 2 == 1 {
            s.insert(0, '0');
        }
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        Bn::from_be_bytes(&bytes)
    }

    fn padded(b: &Bn, n: usize) -> Vec<u8> {
        crate::ec::coord_padded(b, n)
    }

    /// Rng that yields a single pre-chosen nonce (RFC 6979 `k`).
    struct FixedK {
        k: Vec<u8>,
        used: bool,
    }
    impl Rng for FixedK {
        fn fill_bytes(&mut self, out: &mut [u8]) {
            if !self.used {
                let n = out.len().min(self.k.len());
                let off = self.k.len().saturating_sub(out.len());
                // Right-align: sample_k buffers are order-sized, k vectors
                // may be longer (leading zero bytes) or equal length.
                if self.k.len() >= out.len() {
                    out[..n].copy_from_slice(&self.k[off..off + n]);
                } else {
                    let start = out.len() - self.k.len();
                    out[start..].copy_from_slice(&self.k);
                }
                self.used = true;
            } else {
                for b in out.iter_mut() {
                    *b = 0;
                }
            }
        }
    }

    fn fixed_k(k: &Bn, order_bytes: usize) -> FixedK {
        FixedK {
            k: padded(k, order_bytes),
            used: false,
        }
    }

    /// Deterministic counter-based RNG for random-nonce tests.
    struct CounterRng(u64);
    impl Rng for CounterRng {
        fn fill_bytes(&mut self, out: &mut [u8]) {
            for b in out.iter_mut() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (self.0 >> 33) as u8;
            }
        }
    }

    /// RFC 6979 A.2.5 — P-256 with SHA-256, message "sample".
    #[test]
    fn rfc6979_p256_sha256_sample() {
        let d = bn_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let k = bn_hex("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60");
        let expect_r = bn_hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716");
        let expect_s = bn_hex("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8");

        let msg = b"sample";
        let mut rng = fixed_k(&k, 32);
        let (r, s) = sign_sha256(&d, msg, &mut rng).unwrap();
        assert_eq!(crate::ec::coord32(&r), crate::ec::coord32(&expect_r), "r");
        assert_eq!(crate::ec::coord32(&s), crate::ec::coord32(&expect_s), "s");

        // Public key: U = d * G
        let c = curve(CurveId::P256);
        let pub_key = mul_base(&c, &d);
        assert!(verify_sha256(&pub_key, msg, &r, &s).unwrap());

        // A different message must fail.
        assert!(!verify_sha256(&pub_key, b"taste", &r, &s).unwrap());
    }

    /// RFC 6979 A.2.5 — P-256 with SHA-256, message "test".
    #[test]
    fn rfc6979_p256_sha256_test() {
        let d = bn_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let k = bn_hex("D16B6AE827F17175E040871A1C7EC3500192C4C92677336EC2537ACAEE0008E0");
        let expect_r = bn_hex("F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367");
        let expect_s = bn_hex("019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083");

        let msg = b"test";
        let mut rng = fixed_k(&k, 32);
        let (r, s) = sign_sha256(&d, msg, &mut rng).unwrap();
        assert_eq!(crate::ec::coord32(&r), crate::ec::coord32(&expect_r), "r");
        assert_eq!(crate::ec::coord32(&s), crate::ec::coord32(&expect_s), "s");

        let c = curve(CurveId::P256);
        let pub_key = mul_base(&c, &d);
        assert!(verify_sha256(&pub_key, msg, &r, &s).unwrap());
    }

    /// RFC 6979 A.2.6 — P-384 with SHA-384, message "sample".
    #[test]
    fn rfc6979_p384_sha384_sample() {
        let d = bn_hex(
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8
             96D5724E4C70A825F872C9EA60D2EDF5",
        );
        let k = bn_hex(
            "94ED910D1A099DAD3254E9242AE85ABDE4BA15168EAF0CA87A555FD56D10FBCA
             2907E3E83BA95368623B8C4686915CF9",
        );
        let expect_r = bn_hex(
            "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C
             81A648152E44ACF96E36DD1E80FABE46",
        );
        let expect_s = bn_hex(
            "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F
             A329C145786E679E7B82C71A38628AC8",
        );

        let msg = b"sample";
        let mut rng = fixed_k(&k, 48);
        let (r, s) = sign(CurveId::P384, DigestId::Sha384, &d, msg, &mut rng).unwrap();
        assert_eq!(padded(&r, 48), padded(&expect_r, 48), "r");
        assert_eq!(padded(&s, 48), padded(&expect_s, 48), "s");

        let c = curve(CurveId::P384);
        let pub_key = mul_base(&c, &d);
        assert!(verify(CurveId::P384, DigestId::Sha384, &pub_key, msg, &r, &s).unwrap());
        assert!(!verify(CurveId::P384, DigestId::Sha384, &pub_key, b"taste", &r, &s).unwrap());
    }

    /// RFC 6979 A.2.6 — P-384 with SHA-384, message "test".
    #[test]
    fn rfc6979_p384_sha384_test() {
        let d = bn_hex(
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8
             96D5724E4C70A825F872C9EA60D2EDF5",
        );
        let k = bn_hex(
            "015EE46A5BF88773ED9123A5AB0807962D193719503C527B031B4C2D225092AD
             A71F4A459BC0DA98ADB95837DB8312EA",
        );
        let expect_r = bn_hex(
            "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB
             0542A7F0812998DA8F1DD3CA3CF023DB",
        );
        let expect_s = bn_hex(
            "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E0
             6A739F040649A667BF3B828246BAA5A5",
        );

        let msg = b"test";
        let mut rng = fixed_k(&k, 48);
        let (r, s) = sign(CurveId::P384, DigestId::Sha384, &d, msg, &mut rng).unwrap();
        assert_eq!(padded(&r, 48), padded(&expect_r, 48), "r");
        assert_eq!(padded(&s, 48), padded(&expect_s, 48), "s");

        let c = curve(CurveId::P384);
        let pub_key = mul_base(&c, &d);
        assert!(verify(CurveId::P384, DigestId::Sha384, &pub_key, msg, &r, &s).unwrap());
    }

    /// RFC 6979 A.2.7 — P-521 with SHA-512, message "sample".
    #[test]
    fn rfc6979_p521_sha512_sample() {
        let d = bn_hex(
            "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C
             AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83
             538",
        );
        let k = bn_hex(
            "1DAE2EA071F8110DC26882D4D5EAE0621A3256FC8847FB9022E2B7D28E6F1019
             8B1574FDD03A9053C08A1854A168AA5A57470EC97DD5CE090124EF52A2F7ECBF
             FD3",
        );
        let expect_r = bn_hex(
            "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F1
             74E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E37
             7FA",
        );
        let expect_s = bn_hex(
            "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF2
             82623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A
             67A",
        );

        let msg = b"sample";
        let mut rng = fixed_k(&k, 66);
        let (r, s) = sign(CurveId::P521, DigestId::Sha512, &d, msg, &mut rng).unwrap();
        assert_eq!(padded(&r, 66), padded(&expect_r, 66), "r");
        assert_eq!(padded(&s, 66), padded(&expect_s, 66), "s");

        let c = curve(CurveId::P521);
        let pub_key = mul_base(&c, &d);
        assert!(verify(CurveId::P521, DigestId::Sha512, &pub_key, msg, &r, &s).unwrap());
        assert!(!verify(CurveId::P521, DigestId::Sha512, &pub_key, b"taste", &r, &s).unwrap());
    }

    /// Random-nonce sign/verify roundtrip on every curve.
    #[test]
    fn sign_verify_roundtrip() {
        let mut rng = CounterRng(0xdead_beef_cafe_babe);
        let cases = [
            (CurveId::P256, DigestId::Sha256),
            (CurveId::P384, DigestId::Sha384),
            (CurveId::P521, DigestId::Sha512),
        ];
        for (cid, did) in cases {
            let c = curve(cid);
            let d = bn_hex("1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF1234567890ABCDEF");
            let pub_key = mul_base(&c, &d);
            let msg = b"hello asymmetric world";
            let (r, s) = sign(cid, did, &d, msg, &mut rng).unwrap();
            assert!(verify(cid, did, &pub_key, msg, &r, &s).unwrap());
            assert!(!verify(cid, did, &pub_key, b"other", &r, &s).unwrap());
        }
    }

    /// `sign_digest`/`verify_digest` round-trip on P-256 and P-384 with
    /// known private scalars (the RFC 6979 A.2.5 / A.2.6 keys).
    #[test]
    fn sign_digest_verify_digest_roundtrip() {
        let d_p256 = bn_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let d_p384 = bn_hex(
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8
             96D5724E4C70A825F872C9EA60D2EDF5",
        );
        let mut rng = CounterRng(0x0123_4567_89ab_cdef);
        for (cid, d, digest_len) in [
            (CurveId::P256, &d_p256, 32usize),
            (CurveId::P384, &d_p384, 48usize),
        ] {
            let c = curve(cid);
            let pub_key = mul_base(&c, d);
            let h: Vec<u8> = (0..digest_len)
                .map(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
                .collect();
            let (r, s) = sign_digest(cid, d, &h, &mut rng).unwrap();
            assert!(verify_digest(cid, &pub_key, &h, &r, &s).unwrap(), "{cid:?}");
        }
    }

    /// Cross-check: the message-level `sign` and the digest-level
    /// `verify_digest` must agree, and vice versa.
    #[test]
    fn sign_message_verify_digest_cross_check() {
        let d = bn_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let c = curve(CurveId::P256);
        let pub_key = mul_base(&c, &d);
        let msg = b"cross-check message";

        // Message-level sign, digest-level verify.
        let k = bn_hex("A6E3C57DD01ABE90086538398355DD4C3B17AA873382B0F24D6129493D8AAD60");
        let mut rng = fixed_k(&k, 32);
        let (r, s) = sign(CurveId::P256, DigestId::Sha256, &d, msg, &mut rng).unwrap();
        let h = digest(DigestId::Sha256, msg);
        assert!(verify_digest(CurveId::P256, &pub_key, &h, &r, &s).unwrap());
        // The message-level verifier accepts the same signature.
        assert!(verify(CurveId::P256, DigestId::Sha256, &pub_key, msg, &r, &s).unwrap());

        // Digest-level sign, message-level verify.
        let mut rng = CounterRng(0xfeed_face_dead_beef);
        let (r2, s2) = sign_digest(CurveId::P256, &d, &h, &mut rng).unwrap();
        assert!(verify(CurveId::P256, DigestId::Sha256, &pub_key, msg, &r2, &s2).unwrap());
        assert!(verify_digest(CurveId::P256, &pub_key, &h, &r2, &s2).unwrap());
    }

    /// `verify_digest` must reject a corrupted digest.
    #[test]
    fn verify_digest_rejects_corrupted_digest() {
        let d = bn_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let c = curve(CurveId::P256);
        let pub_key = mul_base(&c, &d);
        let mut h = digest(DigestId::Sha256, b"negative test message");
        let mut rng = CounterRng(7);
        let (r, s) = sign_digest(CurveId::P256, &d, &h, &mut rng).unwrap();
        assert!(verify_digest(CurveId::P256, &pub_key, &h, &r, &s).unwrap());

        // Single-bit flip.
        h[0] ^= 0x01;
        assert!(!verify_digest(CurveId::P256, &pub_key, &h, &r, &s).unwrap());
        h[0] ^= 0x01;

        // Truncated digest (different `e`).
        assert!(!verify_digest(CurveId::P256, &pub_key, &h[..31], &r, &s).unwrap());
    }

    struct StagedRng {
        invalid_draws: usize,
        invalid_byte: u8,
        valid_byte: u8,
        calls: usize,
    }
    impl Rng for StagedRng {
        fn fill_bytes(&mut self, out: &mut [u8]) {
            let b = if self.calls < self.invalid_draws {
                self.invalid_byte
            } else {
                self.valid_byte
            };
            self.calls += 1;
            out.fill(b);
        }
    }

    #[test]
    fn broken_rng_returns_error_instead_of_nonce_one() {
        let d = bn_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let msg = b"broken rng must never produce k=1 signature";
        let expected_err = Err(CryptoError::StrError("ecdsa: failed to sample nonce"));

        for (cid, did) in [
            (CurveId::P256, DigestId::Sha256),
            (CurveId::P384, DigestId::Sha384),
            (CurveId::P521, DigestId::Sha512),
        ] {
            for bad_byte in [0x00u8, 0xffu8] {
                let mut broken = StagedRng {
                    invalid_draws: 128,
                    invalid_byte: bad_byte,
                    valid_byte: 0x01,
                    calls: 0,
                };
                assert_eq!(
                    sign(cid, did, &d, msg, &mut broken),
                    expected_err,
                    "broken RNG ({bad_byte:#x}) must fail on {cid:?}"
                );
                assert_eq!(broken.calls, 128, "must attempt all 128 retries on {cid:?}");
            }

            // Boundary: 127 invalid draws followed by a valid draw on attempt 128 succeeds.
            let mut boundary_ok = StagedRng {
                invalid_draws: 127,
                invalid_byte: 0x00,
                valid_byte: 0x01,
                calls: 0,
            };
            let (r, s) = sign(cid, did, &d, msg, &mut boundary_ok).unwrap();
            assert_eq!(boundary_ok.calls, 128);
            let pub_key = mul_base(&curve(cid), &d);
            assert!(verify(cid, did, &pub_key, msg, &r, &s).unwrap());
        }
    }

    /// RFC 6979 A.2.5 — built-in deterministic signing on P-256 with SHA-256
    /// for messages "sample" and "test".
    #[test]
    fn rfc6979_deterministic_p256_sha256_vectors() {
        let d = bn_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let c = curve(CurveId::P256);
        let pub_key = mul_base(&c, &d);

        let vectors = [
            (
                b"sample".as_slice(),
                "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
                "F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
            ),
            (
                b"test".as_slice(),
                "F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
                "019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083",
            ),
        ];

        for (msg, exp_r_hex, exp_s_hex) in vectors {
            let expect_r = bn_hex(exp_r_hex);
            let expect_s = bn_hex(exp_s_hex);

            let (r, s) = sign_deterministic(CurveId::P256, DigestId::Sha256, &d, msg).unwrap();
            assert_eq!(padded(&r, 32), padded(&expect_r, 32), "P-256 r");
            assert_eq!(padded(&s, 32), padded(&expect_s, 32), "P-256 s");
            assert!(verify(CurveId::P256, DigestId::Sha256, &pub_key, msg, &r, &s).unwrap());

            let (r2, s2) = sign_sha256_deterministic(CurveId::P256, &d, msg).unwrap();
            assert_eq!((r2, s2), (r.clone(), s.clone()));

            let h = digest(DigestId::Sha256, msg);
            let (r3, s3) =
                sign_digest_deterministic(CurveId::P256, DigestId::Sha256, &d, &h).unwrap();
            assert_eq!((r3, s3), (r, s));
            assert!(verify_digest(CurveId::P256, &pub_key, &h, &expect_r, &expect_s).unwrap());
        }
    }

    /// RFC 6979 A.2.6 — built-in deterministic signing on P-384 with SHA-384
    /// for messages "sample" and "test".
    #[test]
    fn rfc6979_deterministic_p384_sha384_vectors() {
        let d = bn_hex(
            "6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8
             96D5724E4C70A825F872C9EA60D2EDF5",
        );
        let c = curve(CurveId::P384);
        let pub_key = mul_base(&c, &d);

        let vectors = [
            (
                b"sample".as_slice(),
                "94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C
                 81A648152E44ACF96E36DD1E80FABE46",
                "99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F
                 A329C145786E679E7B82C71A38628AC8",
            ),
            (
                b"test".as_slice(),
                "8203B63D3C853E8D77227FB377BCF7B7B772E97892A80F36AB775D509D7A5FEB
                 0542A7F0812998DA8F1DD3CA3CF023DB",
                "DDD0760448D42D8A43AF45AF836FCE4DE8BE06B485E9B61B827C2F13173923E0
                 6A739F040649A667BF3B828246BAA5A5",
            ),
        ];

        for (msg, exp_r_hex, exp_s_hex) in vectors {
            let expect_r = bn_hex(exp_r_hex);
            let expect_s = bn_hex(exp_s_hex);

            let (r, s) = sign_deterministic(CurveId::P384, DigestId::Sha384, &d, msg).unwrap();
            assert_eq!(padded(&r, 48), padded(&expect_r, 48), "P-384 r");
            assert_eq!(padded(&s, 48), padded(&expect_s, 48), "P-384 s");
            assert!(verify(CurveId::P384, DigestId::Sha384, &pub_key, msg, &r, &s).unwrap());

            let h = digest(DigestId::Sha384, msg);
            let (r2, s2) =
                sign_digest_deterministic(CurveId::P384, DigestId::Sha384, &d, &h).unwrap();
            assert_eq!((r2, s2), (r, s));
            assert!(verify_digest(CurveId::P384, &pub_key, &h, &expect_r, &expect_s).unwrap());
        }
    }

    /// RFC 6979 A.2.7 — built-in deterministic signing on P-521 with SHA-512,
    /// exercising `qlen = 521` / `rlen = 66` and right-shifting `bits2int`.
    #[test]
    fn rfc6979_deterministic_p521_sha512_vector() {
        let d = bn_hex(
            "0FAD06DAA62BA3B25D2FB40133DA757205DE67F5BB0018FEE8C86E1B68C7E75C
             AA896EB32F1F47C70855836A6D16FCC1466F6D8FBEC67DB89EC0C08B0E996B83
             538",
        );
        let expect_r = bn_hex(
            "0C328FAFCBD79DD77850370C46325D987CB525569FB63C5D3BC53950E6D4C5F1
             74E25A1EE9017B5D450606ADD152B534931D7D4E8455CC91F9B15BF05EC36E37
             7FA",
        );
        let expect_s = bn_hex(
            "0617CCE7CF5064806C467F678D3B4080D6F1CC50AF26CA209417308281B68AF2
             82623EAA63E5B5C0723D8B8C37FF0777B1A20F8CCB1DCCC43997F1EE0E44DA4A
             67A",
        );

        let msg = b"sample";
        let (r, s) = sign_deterministic(CurveId::P521, DigestId::Sha512, &d, msg).unwrap();
        assert_eq!(padded(&r, 66), padded(&expect_r, 66), "P-521 r");
        assert_eq!(padded(&s, 66), padded(&expect_s, 66), "P-521 s");

        let h = digest(DigestId::Sha512, msg);
        let (r2, s2) = sign_digest_deterministic(CurveId::P521, DigestId::Sha512, &d, &h).unwrap();
        assert_eq!((r2, s2), (r.clone(), s.clone()));

        let c = curve(CurveId::P521);
        let pub_key = mul_base(&c, &d);
        assert!(verify(CurveId::P521, DigestId::Sha512, &pub_key, msg, &r, &s).unwrap());
        assert!(!verify(CurveId::P521, DigestId::Sha512, &pub_key, b"taste", &r, &s).unwrap());
    }

    #[test]
    fn rfc6979_bits2int_p521_shift_exact() {
        // 128-byte buffer (1024 bits) truncated to leftmost 521 bits must equal
        // Bn::from_be_bytes(&buf) >> (1024 - 521).
        let buf: Vec<u8> = (0..128)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(0x81))
            .collect();
        let got = rfc6979_bits2int(&buf, 521);
        let mut want = Bn::from_be_bytes(&buf);
        for _ in 0..(1024 - 521) {
            want.shr1();
        }
        assert_eq!(got, want);
        assert_eq!(got.bit_len(), 521);

        // Byte-aligned truncation (`excess == 0`) must keep the leftmost `qlen / 8` bytes.
        assert_eq!(
            rfc6979_bits2int(&buf[..64], 256),
            Bn::from_be_bytes(&buf[..32])
        );
        assert_eq!(
            rfc6979_bits2int(&buf[..64], 384),
            Bn::from_be_bytes(&buf[..48])
        );

        // Exact boundary (`blen == qlen`) and short inputs (`blen < qlen`) must not shift.
        assert_eq!(
            rfc6979_bits2int(&buf[..32], 256),
            Bn::from_be_bytes(&buf[..32])
        );
        assert_eq!(
            rfc6979_bits2int(&buf[..64], 521),
            Bn::from_be_bytes(&buf[..64])
        );
    }

    #[test]
    fn rfc6979_cross_hashes_determinism_and_invalid_keys() {
        let d = bn_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let msg = b"deterministic cross-hash vector";
        let combos = [
            (CurveId::P256, DigestId::Sha512),
            (CurveId::P256, DigestId::Sha3_256),
            (CurveId::P256, DigestId::Sm3),
            (CurveId::P384, DigestId::Sha256),
            (CurveId::P521, DigestId::Sha256),
            (CurveId::P521, DigestId::Sha384),
        ];
        for (cid, did) in combos {
            let c = curve(cid);
            let pub_key = mul_base(&c, &d);
            let (r1, s1) = sign_deterministic(cid, did, &d, msg).unwrap();
            let (r2, s2) = sign_deterministic(cid, did, &d, msg).unwrap();
            assert_eq!((r1.clone(), s1.clone()), (r2, s2), "{cid:?}/{did:?}");
            assert!(verify(cid, did, &pub_key, msg, &r1, &s1).unwrap());
            assert!(!verify(cid, did, &pub_key, b"other", &r1, &s1).unwrap());

            // Unreduced equivalent key `d + n` must reduce identically.
            let d_plus_n = d.add(&c.n);
            let (rn, sn) = sign_deterministic(cid, did, &d_plus_n, msg).unwrap();
            assert_eq!((rn, sn), (r1.clone(), s1.clone()), "{cid:?}/{did:?} d+n");

            let (r3, s3) = sign_deterministic(cid, did, &d, b"other").unwrap();
            assert_ne!((r1, s1), (r3, s3));
        }

        // Exercise all 11 DigestId HMAC dispatches on the same precomputed digest
        // and verify every variant produces a valid, distinct deterministic signature.
        let p256 = curve(CurveId::P256);
        let pub_p256 = mul_base(&p256, &d);
        let fixed_digest = digest(DigestId::Sha256, msg);
        let all_digests = [
            DigestId::Sha1,
            DigestId::Sha224,
            DigestId::Sha256,
            DigestId::Sha384,
            DigestId::Sha512,
            DigestId::Sha3_224,
            DigestId::Sha3_256,
            DigestId::Sha3_384,
            DigestId::Sha3_512,
            DigestId::Sm3,
            DigestId::Ripemd160,
        ];
        let sigs: Vec<_> = all_digests
            .iter()
            .map(|&did| sign_digest_deterministic(CurveId::P256, did, &d, &fixed_digest).unwrap())
            .collect();
        for i in 0..sigs.len() {
            assert!(
                verify_digest(
                    CurveId::P256,
                    &pub_p256,
                    &fixed_digest,
                    &sigs[i].0,
                    &sigs[i].1
                )
                .unwrap(),
                "{:?} must verify",
                all_digests[i]
            );
            for j in (i + 1)..sigs.len() {
                assert_ne!(
                    sigs[i], sigs[j],
                    "{:?} and {:?} must not collide",
                    all_digests[i], all_digests[j]
                );
            }
        }

        // Invalid private keys (0, n, 2n) must fail cleanly on both paths.
        let expected_err = Err(CryptoError::StrError("ecdsa: private key out of range"));
        for cid in [CurveId::P256, CurveId::P384, CurveId::P521] {
            let n = curve(cid).n;
            let mut rng = CounterRng(42);
            for bad_d in [Bn::zero(), n.clone(), n.add(&n)] {
                assert_eq!(
                    sign_deterministic(cid, DigestId::Sha256, &bad_d, msg),
                    expected_err
                );
                assert_eq!(
                    sign(cid, DigestId::Sha256, &bad_d, msg, &mut rng),
                    expected_err
                );
            }
        }
    }

    #[test]
    fn rfc6979_bits2octets_reduces_digest_mod_n_and_handles_empty_digest() {
        let d = bn_hex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
        let c = curve(CurveId::P256);
        let pub_key = mul_base(&c, &d);

        // 2^256 - 1 > P256_N: RFC 6979 §2.3.4 bits2octets must reduce bits2int(h1) mod n.
        let digest_ge_n = [0xffu8; 32];
        let reduced_bn = Bn::from_be_bytes(&digest_ge_n).modulus(&c.n);
        let digest_reduced = reduced_bn.to_be_bytes_padded(32).unwrap();
        assert_ne!(digest_ge_n.as_slice(), digest_reduced.as_slice());

        let sig_hi =
            sign_digest_deterministic(CurveId::P256, DigestId::Sha256, &d, &digest_ge_n).unwrap();
        let sig_red =
            sign_digest_deterministic(CurveId::P256, DigestId::Sha256, &d, &digest_reduced)
                .unwrap();
        assert_eq!(sig_hi, sig_red, "bits2octets must reduce h1 >= n mod n");
        assert!(
            verify_digest(CurveId::P256, &pub_key, &digest_ge_n, &sig_hi.0, &sig_hi.1).unwrap()
        );

        // Overlong 64-byte digest with leftmost 256 bits == 2^256 - 1 (> n) must
        // truncate to 256 bits and reduce identically under SHA-512.
        let digest_overlong = [0xffu8; 64];
        let sig_over =
            sign_digest_deterministic(CurveId::P256, DigestId::Sha512, &d, &digest_overlong)
                .unwrap();
        let sig_over_red =
            sign_digest_deterministic(CurveId::P256, DigestId::Sha512, &d, &digest_reduced)
                .unwrap();
        assert_eq!(sig_over, sig_over_red);
        assert!(verify_digest(
            CurveId::P256,
            &pub_key,
            &digest_overlong,
            &sig_over.0,
            &sig_over.1
        )
        .unwrap());

        // Empty digest encodes to 0 and matches an all-zero 32-byte digest.
        let sig_empty =
            sign_digest_deterministic(CurveId::P256, DigestId::Sha256, &d, &[]).unwrap();
        let sig_zero =
            sign_digest_deterministic(CurveId::P256, DigestId::Sha256, &d, &[0u8; 32]).unwrap();
        assert_eq!(sig_empty, sig_zero);
        assert!(verify_digest(CurveId::P256, &pub_key, &[], &sig_empty.0, &sig_empty.1).unwrap());
    }
}
