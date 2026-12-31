//! Minimal arbitrary-precision unsigned integers ("BigNums") for RSA.
//!
//! Numbers are little-endian vectors of 64-bit limbs; the empty vector
//! represents zero. This mirrors the parts of OpenSSL's `crypto/bn` used by
//! the RSA implementation: magnitudes with add/sub/mul, binary long
//! division, GCD and modular inversion via the extended Euclidean
//! algorithm, and Montgomery modular exponentiation for odd moduli
//! (`bn_exp.c`'s Montgomery path).
//!
//! All operations are constant-time only with respect to the Montgomery
//! exponentiation data path; key generation performs variable-time work on
//! public data, like OpenSSL's default RSA key generation.

#[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
pub(crate) mod asm;
#[cfg(crown_x86_64_asm_exp)]
pub(crate) mod rsaz;
#[cfg(test)]
mod tests;

use crate::error::{CryptoError, CryptoResult};
use alloc::vec::Vec;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeLess};
use zeroize::Zeroize;

/// An unsigned arbitrary-precision integer, little-endian 64-bit limbs
/// with no trailing zero limbs.
#[derive(Clone, Debug)]
pub struct Bn {
    pub(crate) limbs: Vec<u64>,
}

impl zeroize::Zeroize for Bn {
    fn zeroize(&mut self) {
        self.limbs.zeroize();
    }
}

impl Drop for Bn {
    fn drop(&mut self) {
        self.limbs.resize(self.limbs.capacity(), 0);
        self.limbs.zeroize();
    }
}

impl PartialEq for Bn {
    fn eq(&self, other: &Self) -> bool {
        let a = self.significant_len();
        let b = other.significant_len();
        a == b && self.limbs[..a] == other.limbs[..b]
    }
}

impl Eq for Bn {}

/// Ordering by numeric magnitude, ignoring leading zero limbs so fixed-width
/// constant-time results compare equal to their normalized form.
impl Ord for Bn {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        use core::cmp::Ordering;
        let a = self.significant_len();
        let b = other.significant_len();
        if a != b {
            return a.cmp(&b);
        }
        for i in (0..a).rev() {
            match self.limbs[i].cmp(&other.limbs[i]) {
                Ordering::Equal => continue,
                o => return o,
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for Bn {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Bn {
    pub const fn zero() -> Self {
        Bn { limbs: Vec::new() }
    }

    pub fn one() -> Self {
        Bn {
            limbs: alloc::vec![1],
        }
    }

    pub fn from_u64(v: u64) -> Self {
        if v == 0 {
            return Self::zero();
        }
        Bn {
            limbs: alloc::vec![v],
        }
    }

    pub fn from_u32(v: u32) -> Self {
        Self::from_u64(v as u64)
    }

    /// Parse a big-endian byte string.
    pub fn from_be_bytes(bytes: &[u8]) -> Self {
        let mut limbs = Vec::with_capacity(bytes.len().div_ceil(8));
        let mut acc = 0u64;
        let mut shift = 0;
        // limbs accumulate little-endian; walk bytes from the end.
        for &b in bytes.iter().rev() {
            acc |= (b as u64) << shift;
            shift += 8;
            if shift == 64 {
                limbs.push(acc);
                acc = 0;
                shift = 0;
            }
        }
        if shift > 0 {
            limbs.push(acc);
        }
        let mut bn = Bn { limbs };
        bn.normalize();
        bn
    }

    /// Serialize into exactly `len` big-endian bytes (left-padded with
    /// zeros); errors if the value does not fit.
    pub fn to_be_bytes_padded(&self, len: usize) -> CryptoResult<Vec<u8>> {
        let need = self.byte_len();
        if need > len {
            return Err(CryptoError::BufferTooSmall);
        }
        let mut out = alloc::vec![0u8; len];
        self.write_be_bytes(&mut out[len - need..]);
        Ok(out)
    }

    /// Write the value as exactly `out.len()` big-endian bytes (left-padded
    /// with zeros) in constant time with respect to leading zero bytes/limbs.
    ///
    /// Never calls `leading_zeros()`, never scans for the first non-zero byte,
    /// and iterates over the fixed public width `out.len().div_ceil(8)`.
    /// Returns [`CryptoError::BufferTooSmall`] and zeroizes `out` if the value
    /// does not fit.
    pub(crate) fn write_be_bytes_ct(&self, out: &mut [u8]) -> CryptoResult<()> {
        let len = out.len();
        let num_limbs = len.div_ceil(8);
        let mut overflow = Choice::from(0u8);

        for &limb in self.limbs.iter().skip(num_limbs) {
            overflow |= !limb.ct_eq(&0u64);
        }

        let zero_slice = [0u64; 1];
        let actual_len = self.limbs.len();
        let (limbs_slice, last_idx) = if actual_len == 0 {
            (&zero_slice[..], 0usize)
        } else {
            (&self.limbs[..], actual_len - 1)
        };

        for limb_idx in 0..num_limbs {
            let clamped = limb_idx.min(last_idx);
            let in_bounds = (limb_idx as u64).ct_lt(&(actual_len as u64));
            let limb = u64::conditional_select(&0u64, &limbs_slice[clamped], in_bounds);
            let base = limb_idx * 8;
            for byte_in_limb in 0..8 {
                let b = (limb >> (byte_in_limb * 8)) as u8;
                let pos = base + byte_in_limb;
                if pos < len {
                    out[len - 1 - pos] = b;
                } else {
                    overflow |= !b.ct_eq(&0u8);
                }
            }
        }

        if bool::from(overflow) {
            out.zeroize();
            return Err(CryptoError::BufferTooSmall);
        }
        Ok(())
    }

    /// Serialize into exactly `len` big-endian bytes (left-padded with zeros)
    /// in constant time; errors if the value does not fit.
    pub(crate) fn to_be_bytes_padded_ct(&self, len: usize) -> CryptoResult<Vec<u8>> {
        let mut out = alloc::vec![0u8; len];
        self.write_be_bytes_ct(&mut out)?;
        Ok(out)
    }

    /// Fixed-width constant-time multiply-accumulate `a * b + c`.
    ///
    /// Uses fixed limb bounds derived from `out_limbs` (at least
    /// `max(a.limbs.len() + b.limbs.len(), c.limbs.len())`), performs no
    /// early return on zero operands, and avoids variable-length carry loops
    /// so RSA CRT recombination `m2 + h * q` does not leak secret limb lengths.
    pub(crate) fn mul_add_consttime(a: &Bn, b: &Bn, c: &Bn, out_limbs: usize) -> Bn {
        let width = out_limbs
            .max(a.limbs.len() + b.limbs.len())
            .max(c.limbs.len());
        if width == 0 {
            return Bn::zero();
        }

        let copy_fixed = |src: &Bn, dst: &mut [u64]| {
            let zero_slice = [0u64; 1];
            let actual_len = src.limbs.len();
            let (slice, last_idx) = if actual_len == 0 {
                (&zero_slice[..], 0usize)
            } else {
                (&src.limbs[..], actual_len - 1)
            };
            for (idx, slot) in dst.iter_mut().enumerate() {
                let clamped = idx.min(last_idx);
                let in_bounds = (idx as u64).ct_lt(&(actual_len as u64));
                *slot = u64::conditional_select(&0u64, &slice[clamped], in_bounds);
            }
        };

        let mut a_buf = alloc::vec![0u64; width];
        let mut b_buf = alloc::vec![0u64; width];
        let mut out = alloc::vec![0u64; width + 1];
        copy_fixed(a, &mut a_buf);
        copy_fixed(b, &mut b_buf);
        copy_fixed(c, &mut out[..width]);

        for i in 0..width {
            let ai = a_buf[i] as u128;
            let mut carry = 0u128;
            for j in 0..(width - i) {
                let idx = i + j;
                let t = (out[idx] as u128) + ai * (b_buf[j] as u128) + carry;
                out[idx] = t as u64;
                carry = t >> 64;
            }
            out[width] = out[width].wrapping_add(carry as u64);
        }

        a_buf.zeroize();
        b_buf.zeroize();

        // Keep the fixed width, including a leading zero limb. Trimming it
        // would leak the magnitude of secret CRT intermediates (`m2 + h*q`).
        Bn { limbs: out }
    }

    /// Serialize into the minimal big-endian byte string (empty for zero).
    pub fn to_be_bytes(&self) -> Vec<u8> {
        let mut out = alloc::vec![0u8; self.byte_len()];
        self.write_be_bytes(&mut out);
        out
    }

    /// Number of limbs after ignoring leading zeros. Not constant-time.
    fn significant_len(&self) -> usize {
        let mut n = self.limbs.len();
        while n > 0 && self.limbs[n - 1] == 0 {
            n -= 1;
        }
        n
    }

    /// Write the minimal big-endian encoding into `out`, which must be
    /// exactly `byte_len()` bytes long.
    fn write_be_bytes(&self, out: &mut [u8]) {
        let n = self.significant_len();
        if n == 0 {
            return;
        }
        let mut off = 0;
        for i in (0..n).rev() {
            let bytes = self.limbs[i].to_be_bytes();
            if i == n - 1 {
                // most significant limb: strip leading zero bytes
                let first = bytes.iter().position(|b| *b != 0).unwrap_or(7);
                let take = 8 - first;
                out[off..off + take].copy_from_slice(&bytes[first..]);
                off += take;
            } else {
                out[off..off + 8].copy_from_slice(&bytes);
                off += 8;
            }
        }
    }

    pub fn byte_len(&self) -> usize {
        let n = self.significant_len();
        if n == 0 {
            return 0;
        }
        (n - 1) * 8 + ((64 - self.limbs[n - 1].leading_zeros()) as usize).div_ceil(8)
    }

    /// Bit length (0 for zero).
    pub fn bit_len(&self) -> usize {
        let n = self.significant_len();
        if n == 0 {
            return 0;
        }
        (n * 64) - self.limbs[n - 1].leading_zeros() as usize
    }

    pub fn bit(&self, i: usize) -> bool {
        let limb = i / 64;
        if limb >= self.limbs.len() {
            return false;
        }
        (self.limbs[limb] >> (i % 64)) & 1 == 1
    }

    pub fn is_zero(&self) -> bool {
        self.significant_len() == 0
    }

    pub fn is_one(&self) -> bool {
        self.significant_len() == 1 && self.limbs[0] == 1
    }

    pub fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|l| l & 1 == 1)
    }

    pub(crate) fn normalize(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    /// Set bit `i` (grows the number).
    pub fn set_bit(&mut self, i: usize) {
        let limb = i / 64;
        if limb >= self.limbs.len() {
            self.limbs.resize(limb + 1, 0);
        }
        self.limbs[limb] |= 1 << (i % 64);
    }

    pub fn lt(&self, other: &Bn) -> bool {
        self < other
    }

    pub fn add(&self, other: &Bn) -> Bn {
        let n = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u64;
        for i in 0..n {
            let a = self.limbs.get(i).copied().unwrap_or(0) as u128;
            let b = other.limbs.get(i).copied().unwrap_or(0) as u128;
            let s = a + b + carry as u128;
            out.push(s as u64);
            carry = (s >> 64) as u64;
        }
        if carry != 0 {
            out.push(carry);
        }
        let mut bn = Bn { limbs: out };
        bn.normalize();
        bn
    }

    /// `self - other`; errors on underflow.
    pub fn sub(&self, other: &Bn) -> CryptoResult<Bn> {
        if self.lt(other) {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue,
            ));
        }
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i];
            let b = other.limbs.get(i).copied().unwrap_or(0);
            let (s, b1) = a.overflowing_sub(b);
            let (s, b2) = s.overflowing_sub(borrow as u64);
            borrow = (b1 as i64) | (b2 as i64);
            out.push(s);
        }
        debug_assert_eq!(borrow, 0);
        let mut bn = Bn { limbs: out };
        bn.normalize();
        Ok(bn)
    }

    pub fn mul(&self, other: &Bn) -> Bn {
        if self.is_zero() || other.is_zero() {
            return Bn::zero();
        }
        let mut out = alloc::vec![0u64; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u128;
            for (j, &b) in other.limbs.iter().enumerate() {
                let t = (a as u128) * (b as u128) + (out[i + j] as u128) + carry;
                out[i + j] = t as u64;
                carry = t >> 64;
            }
            let mut k = i + other.limbs.len();
            while carry != 0 {
                let t = (out[k] as u128) + carry;
                out[k] = t as u64;
                carry = t >> 64;
                k += 1;
            }
        }
        let mut bn = Bn { limbs: out };
        bn.normalize();
        bn
    }

    /// Long division (Knuth algorithm D, Hacker's Delight `divmnu`).
    /// Returns `(quotient, remainder)`.
    pub fn divrem(&self, divisor: &Bn) -> CryptoResult<(Bn, Bn)> {
        use core::cmp::Ordering;

        if divisor.is_zero() {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue,
            ));
        }
        match self.cmp(divisor) {
            Ordering::Less => return Ok((Bn::zero(), self.clone())),
            Ordering::Equal => return Ok((Bn::one(), Bn::zero())),
            _ => {}
        }

        // Small divisor: keep the simple word-at-a-time path.
        if divisor.limbs.len() == 1 {
            let d = divisor.limbs[0];
            let mut q = alloc::vec![0u64; self.limbs.len()];
            let mut rem = 0u128;
            for i in (0..self.limbs.len()).rev() {
                let cur = (rem << 64) | self.limbs[i] as u128;
                q[i] = (cur / d as u128) as u64;
                rem = cur % d as u128;
            }
            let mut quotient = Bn { limbs: q };
            quotient.normalize();
            let remainder = if rem == 0 {
                Bn::zero()
            } else {
                Bn {
                    limbs: alloc::vec![rem as u64],
                }
            };
            return Ok((quotient, remainder));
        }

        // Normalize so the divisor's top limb has its high bit set.
        let shift = divisor.limbs.last().unwrap().leading_zeros();
        let vn = shl_limbs(&divisor.limbs, shift);
        let n = vn.len();
        let mut un = shl_limbs(&self.limbs, shift);
        un.push(0);
        let m = un.len() - n - 1;

        let mut q = alloc::vec![0u64; m + 1];
        let b: u128 = 1 << 64;
        let vn1 = vn[n - 1] as u128;
        let vn2 = vn[n - 2] as u128;

        for j in (0..=m).rev() {
            let num = ((un[j + n] as u128) << 64) | un[j + n - 1] as u128;
            let mut qhat = num / vn1;
            let mut rhat = num % vn1;

            // Knuth 4.3.1 D3: the test is against `b*rhat + u[j+n-2]`, the
            // low part of the numerator left over by the estimate.
            while qhat >= b || qhat * vn2 > ((rhat << 64) + un[j + n - 2] as u128) {
                qhat -= 1;
                rhat += vn1;
                if rhat >= b {
                    break;
                }
            }

            // Multiply and subtract: un[j..j+n+1] -= qhat * vn
            let mut borrow = 0i128;
            let mut carry = 0u128;
            for i in 0..n {
                let p = qhat * vn[i] as u128 + carry;
                carry = p >> 64;
                let sub = (un[i + j] as i128) - ((p & 0xffff_ffff_ffff_ffff) as i128) - borrow;
                un[i + j] = sub as u64;
                borrow = if sub < 0 { 1 } else { 0 };
            }
            let sub = (un[j + n] as i128) - carry as i128 - borrow;
            un[j + n] = sub as u64;
            borrow = if sub < 0 { 1 } else { 0 };

            if borrow != 0 {
                // qhat was one too large: add the divisor back.
                qhat -= 1;
                let mut carry2 = 0u128;
                for i in 0..n {
                    let t = un[i + j] as u128 + vn[i] as u128 + carry2;
                    un[i + j] = t as u64;
                    carry2 = t >> 64;
                }
                let _ = carry2;
                un[j + n] = un[j + n].wrapping_add(1);
            }
            q[j] = qhat as u64;
        }

        let mut quotient = Bn { limbs: q };
        quotient.normalize();
        let rem_limbs = shr_limbs(&un[..n], shift);
        let mut remainder = Bn { limbs: rem_limbs };
        remainder.normalize();
        Ok((quotient, remainder))
    }

    /// `self mod d` where `d` fits in a u64.
    pub fn rem_small(&self, d: u64) -> u64 {
        debug_assert!(d != 0);
        let mut rem = 0u128;
        for &limb in self.limbs.iter().rev() {
            rem = ((rem << 64) | limb as u128) % d as u128;
        }
        rem as u64
    }

    /// `self / 2` in place (rounds down).
    pub fn shr1(&mut self) {
        let mut carry = 0u64;
        for limb in self.limbs.iter_mut().rev() {
            let next = *limb & 1;
            *limb = (*limb >> 1) | (carry << 63);
            carry = next;
        }
        self.normalize();
    }

    pub fn is_even(&self) -> bool {
        !self.is_odd()
    }

    /// Greatest common divisor (Euclid).
    pub fn gcd(&self, other: &Bn) -> Bn {
        let mut a = self.clone();
        let mut b = other.clone();
        while !b.is_zero() {
            let r = a.divrem(&b).map(|(_, r)| r).unwrap_or_else(|_| Bn::zero());
            a = b;
            b = r;
        }
        a
    }

    /// Modular inverse. Uses the division-free binary extended Euclidean
    /// algorithm for odd moduli (the common case: prime fields and RSA prime
    /// moduli) and falls back to extended Euclid otherwise.
    pub fn mod_inverse(&self, modulus: &Bn) -> CryptoResult<Bn> {
        if modulus.is_zero() || modulus.is_one() {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue,
            ));
        }
        if modulus.is_odd() {
            return self.mod_inverse_odd(modulus);
        }

        let mut old_r = self.clone();
        let mut r = modulus.clone();
        let mut old_s = Bn::one();
        let mut s = Bn::zero();

        while !r.is_zero() {
            let (q, new_r) = old_r.divrem(&r)?;
            old_r = r;
            r = new_r;

            // (old_s, s) = (s, old_s - q * s) mod modulus
            let qs = q.modmul(&s, modulus);
            let new_s = if old_s.lt(&qs) {
                // old_s - qs + modulus
                let diff = qs.sub(&old_s)?;
                modulus.sub(&diff)?
            } else {
                old_s.sub(&qs)?
            };
            old_s = s;
            s = new_s;
        }

        if !old_r.is_one() {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue,
            ));
        }
        Ok(old_s)
    }

    /// Binary extended Euclidean inverse for an odd modulus (HAC Alg. 14.64).
    /// Maintains `a*x1 = u` and `a*x2 = v (mod m)`; only shifts, adds and
    /// subs, so it avoids the O(n²) division of Euclid.
    fn mod_inverse_odd(&self, modulus: &Bn) -> CryptoResult<Bn> {
        let m = modulus;
        let mut u = self.modulus(m);
        let mut v = m.clone();
        let mut x1 = Bn::one();
        let mut x2 = Bn::zero();

        while !u.is_one() && !v.is_one() {
            if u.is_zero() || v.is_zero() {
                return Err(CryptoError::InvalidParameter(
                    crate::error::ParameterError::InvalidValue,
                ));
            }
            while u.is_even() {
                u.shr1();
                // x1 = x1 / 2 (mod m): odd x1 folds in the modulus first.
                if x1.is_even() {
                    x1.shr1();
                } else {
                    x1 = x1.add(m);
                    x1.shr1();
                }
            }
            while v.is_even() {
                v.shr1();
                if x2.is_even() {
                    x2.shr1();
                } else {
                    x2 = x2.add(m);
                    x2.shr1();
                }
            }
            if u.lt(&v) {
                v = v.sub(&u)?;
                x2 = sub_mod(&x2, &x1, m);
            } else {
                u = u.sub(&v)?;
                x1 = sub_mod(&x1, &x2, m);
            }
        }

        if u.is_one() {
            Ok(x1)
        } else {
            Ok(x2)
        }
    }

    /// `(a * b) mod m` via mul + divrem (no parity restriction on m).
    pub fn modmul(&self, b: &Bn, m: &Bn) -> Bn {
        self.mul(b)
            .divrem(m)
            .map(|(_, r)| r)
            .unwrap_or_else(|_| Bn::zero())
    }

    /// `self mod m`.
    pub fn modulus(&self, m: &Bn) -> Bn {
        self.divrem(m)
            .map(|(_, r)| r)
            .unwrap_or_else(|_| Bn::zero())
    }

    /// Modular exponentiation for odd moduli (Montgomery, 4-bit windows).
    pub fn mod_pow_odd(&self, exp: &Bn, modulus: &Bn) -> CryptoResult<Bn> {
        let mont = Montgomery::new(modulus)?;
        let base = mont.to_mont(&self.modulus(modulus));
        let res = mont.pow(&base, exp);
        Ok(mont.from_mont(&res))
    }

    /// Constant-time modular exponentiation for odd moduli (private-key
    /// paths). Uses hardware-accelerated mont5/RSAZ on x86_64 with `asm`
    /// enabled (falling back to constant-time software when the limb count
    /// is out of range) and the constant-time 4-bit software window on all
    /// other targets.
    pub fn mod_pow_odd_consttime(&self, exp: &Bn, modulus: &Bn) -> CryptoResult<Bn> {
        let mont = Montgomery::new(modulus)?;
        let mut base = mont.to_mont_consttime(self);
        let mut res = mont.pow_consttime(&base, exp);
        let out = mont.reduce_from_mont_consttime(&res);
        base.zeroize();
        res.zeroize();
        Ok(out)
    }

    /// Constant-time modular multiplication `(self * other) mod modulus` for
    /// odd moduli `modulus > 1` using fixed-width CIOS Montgomery arithmetic
    /// and branchless reduction (`mont_finish_s1_ct`).
    ///
    /// Performs no variable-time division (`divrem`) on either operand:
    /// inputs with `limbs.len() <= modulus.limbs.len()` (which includes all
    /// reduced scalars in `[0, modulus)`) complete in two constant-time
    /// Montgomery multiplications (`a * R^2 * R^-1 = a * R`, then
    /// `(a * R) * b * R^-1 = a * b mod modulus`), and wider inputs are folded
    /// in base `R` via Montgomery multiplication and constant-time addition.
    pub fn mod_mul_odd_consttime(&self, other: &Bn, modulus: &Bn) -> CryptoResult<Bn> {
        if !modulus.is_odd() || modulus.is_one() {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }

        let mont = Montgomery::new(modulus)?;
        let s = mont.limbs;

        let mut a_mont = alloc::vec![0u64; s];
        mont.to_mont_limbs_ct(self, &mut a_mont);

        let mut scratch = alloc::vec![0u64; 2 * s + 1];
        let mut diff = alloc::vec![0u64; s];
        let mut out = alloc::vec![0u64; s];

        if other.limbs.len() <= s {
            let mut b_limbs = alloc::vec![0u64; s];
            for j in 0..s {
                b_limbs[j] = other.limbs.get(j).copied().unwrap_or(0);
            }
            mont.mont_mul_limbs_ct(&a_mont, &b_limbs, &mut out, &mut scratch, &mut diff);
            b_limbs.zeroize();
        } else {
            let mut b_mont = alloc::vec![0u64; s];
            mont.to_mont_limbs_ct(other, &mut b_mont);
            let mut ab_mont = alloc::vec![0u64; s];
            mont.mont_mul_limbs_ct(&a_mont, &b_mont, &mut ab_mont, &mut scratch, &mut diff);
            let mut one = alloc::vec![0u64; s];
            one[0] = 1;
            mont.mont_mul_limbs_ct(&ab_mont, &one, &mut out, &mut scratch, &mut diff);
            b_mont.zeroize();
            ab_mont.zeroize();
            one.zeroize();
        }

        a_mont.zeroize();
        scratch.zeroize();
        diff.zeroize();

        let mut res = Bn { limbs: out };
        res.normalize();
        Ok(res)
    }

    /// Constant-time modular multiplication `(self * other) mod modulus` serialized
    /// directly into `len` big-endian bytes without calling variable-time `normalize()`.
    ///
    /// Used by RSA unblinding so leading-zero limbs in the unblinded plaintext
    /// never trigger a `while limbs.last() == Some(&0)` loop.
    pub(crate) fn mod_mul_odd_consttime_be_bytes(
        &self,
        other: &Bn,
        modulus: &Bn,
        len: usize,
    ) -> CryptoResult<Vec<u8>> {
        if !modulus.is_odd() || modulus.is_one() {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }

        let mont = Montgomery::new(modulus)?;
        let s = mont.limbs;

        let mut a_mont = alloc::vec![0u64; s];
        mont.to_mont_limbs_ct(self, &mut a_mont);

        let mut scratch = alloc::vec![0u64; 2 * s + 1];
        let mut diff = alloc::vec![0u64; s];
        let mut out_limbs = alloc::vec![0u64; s];

        if other.limbs.len() <= s {
            let mut b_limbs = alloc::vec![0u64; s];
            for j in 0..s {
                b_limbs[j] = other.limbs.get(j).copied().unwrap_or(0);
            }
            mont.mont_mul_limbs_ct(&a_mont, &b_limbs, &mut out_limbs, &mut scratch, &mut diff);
            b_limbs.zeroize();
        } else {
            let mut b_mont = alloc::vec![0u64; s];
            mont.to_mont_limbs_ct(other, &mut b_mont);
            let mut ab_mont = alloc::vec![0u64; s];
            mont.mont_mul_limbs_ct(&a_mont, &b_mont, &mut ab_mont, &mut scratch, &mut diff);
            let mut one = alloc::vec![0u64; s];
            one[0] = 1;
            mont.mont_mul_limbs_ct(&ab_mont, &one, &mut out_limbs, &mut scratch, &mut diff);
            b_mont.zeroize();
            ab_mont.zeroize();
            one.zeroize();
        }

        a_mont.zeroize();
        scratch.zeroize();
        diff.zeroize();

        // Serialize fixed-width `out_limbs` directly without calling `normalize()`.
        let mut bytes = alloc::vec![0u8; len];
        let mut overflow = Choice::from(0u8);
        let num_limbs = len.div_ceil(8).max(s);
        let last_idx = s.saturating_sub(1);
        for limb_idx in 0..num_limbs {
            let clamped = limb_idx.min(last_idx);
            let in_bounds = (limb_idx as u64).ct_lt(&(s as u64));
            let limb = u64::conditional_select(&0u64, &out_limbs[clamped], in_bounds);
            let base = limb_idx * 8;
            for byte_in_limb in 0..8 {
                let b = (limb >> (byte_in_limb * 8)) as u8;
                let pos = base + byte_in_limb;
                if pos < len {
                    bytes[len - 1 - pos] = b;
                } else {
                    overflow |= !b.ct_eq(&0u8);
                }
            }
        }
        out_limbs.zeroize();

        if bool::from(overflow) {
            bytes.zeroize();
            return Err(CryptoError::BufferTooSmall);
        }
        Ok(bytes)
    }

    /// Constant-time modular inversion `self^(-1) mod prime` for an odd prime
    /// `prime > 2`, computed as `self^(prime - 2) mod prime` via Fermat's
    /// little theorem and constant-time Montgomery exponentiation.
    ///
    /// Rejects even or `<= 2` moduli and returns an error when
    /// `self mod prime == 0`.
    pub fn mod_inv_prime_consttime(&self, prime: &Bn) -> CryptoResult<Bn> {
        if !prime.is_odd() || prime.is_one() {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }

        let mont = Montgomery::new(prime)?;
        let s = mont.limbs;
        let mut base_limbs = alloc::vec![0u64; s];
        mont.to_mont_limbs_ct(self, &mut base_limbs);

        let mut nonzero = 0u64;
        for &w in &base_limbs {
            nonzero |= w;
        }
        if bool::from(nonzero.ct_eq(&0u64)) {
            base_limbs.zeroize();
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidValue,
            ));
        }

        let mut base = Bn { limbs: base_limbs };
        base.normalize();

        let mut exp = prime.sub(&Bn::from_u64(2))?;
        let mut res = mont.pow_consttime(&base, &exp);
        let out = mont.reduce_from_mont_consttime(&res);

        base.zeroize();
        exp.zeroize();
        res.zeroize();
        Ok(out)
    }

    /// Constant-time range check `0 < self < modulus` (fixed limb scan over
    /// `modulus.limbs.len()` limbs).
    pub(crate) fn ct_in_range_1_to(&self, modulus: &Bn) -> bool {
        let s = modulus.limbs.len();
        if s == 0 || self.limbs.len() > s {
            return false;
        }
        let mut nonzero = 0u64;
        let mut borrow = 0u64;
        for j in 0..s {
            let xj = self.limbs.get(j).copied().unwrap_or(0);
            nonzero |= xj;
            let (d1, b1) = xj.overflowing_sub(modulus.limbs[j]);
            let (_, b2) = d1.overflowing_sub(borrow);
            borrow = (b1 as u64) | (b2 as u64);
        }
        let is_nonzero = !nonzero.ct_eq(&0u64);
        let is_lt = !borrow.ct_eq(&0u64);
        bool::from(is_nonzero & is_lt)
    }

    /// Constant-time modular addition `(self + other) mod modulus` for
    /// `self < modulus` and `other < modulus` (`modulus > 0`).
    #[cfg(any(feature = "legacy", test))]
    pub(crate) fn add_mod_consttime(&self, other: &Bn, modulus: &Bn) -> Bn {
        debug_assert!(!modulus.is_zero());
        debug_assert!(self.lt(modulus));
        debug_assert!(other.lt(modulus));

        let s = modulus.limbs.len();
        let mut a = alloc::vec![0u64; s];
        let mut b = alloc::vec![0u64; s];
        for j in 0..s {
            a[j] = self.limbs.get(j).copied().unwrap_or(0);
            b[j] = other.limbs.get(j).copied().unwrap_or(0);
        }

        let mut sum = alloc::vec![0u64; s];
        let mut diff = alloc::vec![0u64; s];
        add_mod_limbs_ct(&a, &b, &modulus.limbs, &mut sum, &mut diff);

        a.zeroize();
        b.zeroize();
        diff.zeroize();

        let mut res = Bn { limbs: sum };
        res.normalize();
        res
    }

    /// Constant-time modular subtraction `(self - other) mod modulus` for
    /// `self < modulus` and `other < modulus` (`modulus > 0`).
    pub(crate) fn sub_mod_consttime(&self, other: &Bn, modulus: &Bn) -> Bn {
        debug_assert!(!modulus.is_zero());
        debug_assert!(self.lt(modulus));
        debug_assert!(other.lt(modulus));

        let s = modulus.limbs.len();
        let mut a = alloc::vec![0u64; s];
        let mut b = alloc::vec![0u64; s];
        copy_limbs_ct(&self.limbs, &mut a);
        copy_limbs_ct(&other.limbs, &mut b);

        let mut diff = alloc::vec![0u64; s];
        let mut borrow = 0u64;
        for j in 0..s {
            let (d1, b1) = a[j].overflowing_sub(b[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[j] = d2;
            borrow = (b1 as u64) | (b2 as u64);
        }

        let mut plus_m = alloc::vec![0u64; s];
        let mut carry = 0u64;
        for j in 0..s {
            let v = (diff[j] as u128) + (modulus.limbs[j] as u128) + (carry as u128);
            plus_m[j] = v as u64;
            carry = (v >> 64) as u64;
        }

        let underflow = !borrow.ct_eq(&0u64);
        for j in 0..s {
            diff[j] = u64::conditional_select(&diff[j], &plus_m[j], underflow);
        }

        a.zeroize();
        b.zeroize();
        plus_m.zeroize();

        // Fixed width `s`: dropping leading zero limbs leaks the secret difference.
        Bn { limbs: diff }
    }

    /// Modular exponentiation for any modulus: square-and-multiply via
    /// Montgomery when the modulus is odd, plain modmul otherwise.
    pub fn mod_pow(&self, exp: &Bn, modulus: &Bn) -> CryptoResult<Bn> {
        if modulus.is_zero() {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }
        if modulus.is_one() {
            return Ok(Bn::zero());
        }
        if modulus.is_odd() {
            return self.mod_pow_odd(exp, modulus);
        }

        // Generic path for even moduli: sliding square-and-multiply with
        // plain modmul.
        let base = self.modulus(modulus);
        let mut result = Bn::one();
        for i in (0..exp.bit_len()).rev() {
            result = result.modmul(&result, modulus);
            if exp.bit(i) {
                result = result.modmul(&base, modulus);
            }
        }
        Ok(result)
    }
}

/// Copy `src` into `dst` in `dst.len()` iterations, independent of `src.len()`.
fn copy_limbs_ct(src: &[u64], dst: &mut [u64]) {
    let zero_slice = [0u64; 1];
    let actual_len = src.len();
    let (slice, last_idx) = if actual_len == 0 {
        (&zero_slice[..], 0usize)
    } else {
        (src, actual_len - 1)
    };
    for (idx, slot) in dst.iter_mut().enumerate() {
        let clamped = idx.min(last_idx);
        let in_bounds = (idx as u64).ct_lt(&(actual_len as u64));
        *slot = u64::conditional_select(&0u64, &slice[clamped], in_bounds);
    }
}

/// Constant-time modular addition over fixed-width limb slices:
/// `out = (a + b) mod m`, assuming `a < m` and `b < m`.
fn add_mod_limbs_ct(a: &[u64], b: &[u64], m: &[u64], out: &mut [u64], diff: &mut [u64]) {
    let s = m.len();
    debug_assert_eq!(a.len(), s);
    debug_assert_eq!(b.len(), s);
    debug_assert_eq!(out.len(), s);
    debug_assert_eq!(diff.len(), s);

    let mut carry = 0u64;
    for j in 0..s {
        let v = (a[j] as u128) + (b[j] as u128) + (carry as u128);
        out[j] = v as u64;
        carry = (v >> 64) as u64;
    }

    let mut borrow = 0u64;
    for j in 0..s {
        let (d1, b1) = out[j].overflowing_sub(m[j]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[j] = d2;
        borrow = (b1 as u64) | (b2 as u64);
    }

    let do_sub = (!carry.ct_eq(&0u64)) | borrow.ct_eq(&0u64);
    for j in 0..s {
        out[j] = u64::conditional_select(&out[j], &diff[j], do_sub);
    }
}

/// `(x - y) mod m` for `x, y` in `[0, m)` (no allocation beyond the result).
fn sub_mod(x: &Bn, y: &Bn, m: &Bn) -> Bn {
    if x.lt(y) {
        x.add(m).sub(y).expect("x + m >= y")
    } else {
        x.sub(y).expect("x >= y")
    }
}

/// Shift a little-endian limb vector left by `shift` bits (< 64).
fn shl_limbs(limbs: &[u64], shift: u32) -> Vec<u64> {
    if shift == 0 {
        return limbs.to_vec();
    }
    let mut out = Vec::with_capacity(limbs.len() + 1);
    let mut carry = 0u64;
    for &limb in limbs {
        out.push((limb << shift) | carry);
        carry = limb >> (64 - shift);
    }
    if carry != 0 {
        out.push(carry);
    }
    out
}

/// Shift a little-endian limb vector right by `shift` bits (< 64).
fn shr_limbs(limbs: &[u64], shift: u32) -> Vec<u64> {
    if shift == 0 {
        return limbs.to_vec();
    }
    let mut out = Vec::with_capacity(limbs.len());
    for i in 0..limbs.len() {
        let hi = if i + 1 < limbs.len() {
            limbs[i + 1] << (64 - shift)
        } else {
            0
        };
        out.push((limbs[i] >> shift) | hi);
    }
    out
}

/// Montgomery representation helpers for an odd modulus (CIOS).
pub struct Montgomery {
    n: Bn,
    /// -n^-1 mod 2^64
    n0: u64,
    /// R^2 mod n where R = 2^(64 * limbs)
    r2: Bn,
    limbs: usize,
}

impl Clone for Montgomery {
    fn clone(&self) -> Self {
        Montgomery {
            n: self.n.clone(),
            n0: self.n0,
            r2: self.r2.clone(),
            limbs: self.limbs,
        }
    }
}

impl core::fmt::Debug for Montgomery {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Montgomery")
            .field("limbs", &self.limbs)
            .finish()
    }
}

impl Zeroize for Montgomery {
    fn zeroize(&mut self) {
        self.n.zeroize();
        self.n0.zeroize();
        self.r2.zeroize();
        self.limbs.zeroize();
    }
}

impl Drop for Montgomery {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Montgomery {
    pub fn new(n: &Bn) -> CryptoResult<Self> {
        if !n.is_odd() {
            return Err(CryptoError::InvalidParameter(
                crate::error::ParameterError::InvalidDomain,
            ));
        }
        let limbs = n.limbs.len().max(1);

        // n0 = -n^-1 mod 2^64 via Newton iteration on x = n (mod 2^64).
        let n0w = n.limbs.first().copied().unwrap_or(0);
        let mut inv = 1u64;
        for _ in 0..6 {
            inv = inv.wrapping_mul(2u64.wrapping_sub(n0w.wrapping_mul(inv)));
        }
        let n0 = inv.wrapping_neg();

        // R mod n, then R^2 mod n via repeated doubling and one squaring.
        // R = 2^(64*limbs).
        let mut r = Bn::zero();
        r.set_bit(64 * limbs);
        let r_mod = r.divrem(n).map(|(_, m)| m)?;
        let r2 = {
            // r_mod * r_mod mod n: Montgomery-free since r2 is computed once.
            let prod = r_mod.mul(&r_mod);
            prod.divrem(n).map(|(_, m)| m)?
        };

        Ok(Montgomery {
            n: n.clone(),
            n0,
            r2,
            limbs,
        })
    }

    fn mont_mul(&self, a: &Bn, b: &Bn) -> Bn {
        #[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
        {
            if let Some(r) = self.mont_mul_asm(a, b) {
                return r;
            }
        }
        self.mont_mul_generic(a, b)
    }

    /// Montgomery mul via the bn_mul_mont routine (x86_64-mont.pl or
    /// armv8-mont.pl). Returns `None` when the limb count has no accelerated
    /// body or the assembly rejects it; the caller then runs the portable
    /// CIOS.
    #[cfg(any(crown_x86_64_asm_exp, crown_aarch64_asm_exp))]
    fn mont_mul_asm(&self, a: &Bn, b: &Bn) -> Option<Bn> {
        let n = self.limbs;
        // x86_64-mont.pl only unrolls limb counts of eight and up; smaller
        // counts enter its variable-length loop, whose per-call setup
        // (stack-frame page walk, operand staging) is not repaid at
        // field-element sizes, so they stay on the portable CIOS.
        #[cfg(crown_x86_64_asm_exp)]
        {
            if n < 8 {
                return None;
            }
        }
        // Filling the padded operands in place keeps the <= 1024-bit ones on
        // the stack, so a call allocates only the result limb vector.
        let fill = |dst: &mut [u64], src: &Bn| {
            for (d, &s) in dst.iter_mut().zip(src.limbs.iter()) {
                *d = s;
            }
        };
        // `Montgomery::new` derives `limbs` from `n.limbs.len()`, so the
        // stored modulus is already exactly `n` limbs for the asm routine.
        let got = if n <= 16 {
            let mut al = [0u64; 16];
            let mut bl = [0u64; 16];
            fill(&mut al[..n], a);
            fill(&mut bl[..n], b);
            asm::mul_mont(&al[..n], &bl[..n], &self.n.limbs, self.n0)?
        } else {
            let mut al = alloc::vec![0u64; n];
            let mut bl = alloc::vec![0u64; n];
            fill(&mut al, a);
            fill(&mut bl, b);
            asm::mul_mont(&al, &bl, &self.n.limbs, self.n0)?
        };
        let mut res = Bn { limbs: got };
        res.normalize();
        if !res.lt(&self.n) {
            res = res.sub(&self.n).unwrap_or_else(|_| Bn::zero());
        }
        Some(res)
    }

    fn mont_mul_generic(&self, a: &Bn, b: &Bn) -> Bn {
        let s = self.limbs;
        // Field-element sized operands (<= 1024 bits) run entirely on the
        // stack: only the result limbs are allocated.
        if s <= 16 {
            let mut ap = [0u64; 16];
            let mut bp = [0u64; 16];
            let mut scratch = [0u64; 33]; // 2 * 16 + 1
            for (i, &x) in a.limbs.iter().take(s).enumerate() {
                ap[i] = x;
            }
            for (i, &x) in b.limbs.iter().take(s).enumerate() {
                bp[i] = x;
            }
            self.mont_mul_core(&ap[..s], &bp[..s], &mut scratch[..2 * s + 1]);
            return self.mont_result(&mut scratch[s..2 * s + 1]);
        }
        let mut scratch = alloc::vec![0u64; 2 * s + 1];
        let mut ap = alloc::vec![0u64; s];
        let mut bp = alloc::vec![0u64; s];
        for (i, &x) in a.limbs.iter().take(s).enumerate() {
            ap[i] = x;
        }
        for (i, &x) in b.limbs.iter().take(s).enumerate() {
            bp[i] = x;
        }
        self.mont_mul_core(&ap, &bp, &mut scratch);
        self.mont_result(&mut scratch[s..2 * s + 1])
    }

    /// Normalize a raw `limbs + 1`-word CIOS result and reduce it below the
    /// modulus.
    fn mont_result(&self, raw: &mut [u64]) -> Bn {
        let mut res = Bn {
            limbs: alloc::vec::Vec::from(raw),
        };
        res.normalize();
        if !res.lt(&self.n) {
            res = res.sub(&self.n).unwrap_or_else(|_| Bn::zero());
        }
        res
    }

    /// CIOS Montgomery multiplication over fixed-width limb slices.
    ///
    /// `a` and `b` must be exactly `self.limbs` limbs (values below `R`); the
    /// `limbs + 1`-word result (< 2 * modulus) is left in
    /// `scratch[limbs..2 * limbs + 1]`. `scratch` needs `2 * limbs + 1` words
    /// and is used as scratch space only. Allocation-free: the classic CIOS
    /// per-iteration whole-buffer shift is folded into a moving window base,
    /// so iteration `i` works in place on `scratch[i..]`.
    pub(crate) fn mont_mul_core(&self, a: &[u64], b: &[u64], scratch: &mut [u64]) {
        let s = self.limbs;
        debug_assert_eq!(a.len(), s);
        debug_assert_eq!(b.len(), s);
        debug_assert!(scratch.len() > 2 * s);

        scratch[..s + 1].fill(0);
        let n = &self.n.limbs[..s];

        for i in 0..s {
            // t = t + a_i * b (t is the window scratch[i..i+s+2])
            let bi = b[i] as u128;
            let mut carry = 0u128;
            for (tj, &aj) in scratch[i..i + s].iter_mut().zip(a.iter()) {
                let v = (*tj as u128) + (aj as u128) * bi + carry;
                *tj = v as u64;
                carry = v >> 64;
            }
            let v = (scratch[i + s] as u128) + carry;
            scratch[i + s] = v as u64;
            scratch[i + s + 1] = (v >> 64) as u64;

            // m = t_0 * n0 mod 2^64; t = t + m * n
            let m = scratch[i].wrapping_mul(self.n0) as u128;
            let mut carry = 0u128;
            for (tj, &nj) in scratch[i..i + s].iter_mut().zip(n.iter()) {
                let v = (*tj as u128) + m * (nj as u128) + carry;
                *tj = v as u64;
                carry = v >> 64;
            }
            let v = (scratch[i + s] as u128) + carry;
            scratch[i + s] = v as u64;
            scratch[i + s + 1] += (v >> 64) as u64;

            // the "shift t right by one limb" of the textbook CIOS is the
            // window base bump: iteration i + 1 starts at scratch[i + 1].
        }
    }

    /// Reduce a raw `limbs + 1`-word CIOS result in place to below the
    /// modulus (one conditional subtract; the input is < 2n).
    fn mont_finish_s1(&self, raw: &mut [u64]) {
        let s = self.limbs;
        let n = &self.n.limbs[..s];
        // raw >= n? Equality counts (raw == n must reduce to zero).
        let mut ge = raw[s] != 0;
        if !ge {
            ge = true;
            for j in (0..s).rev() {
                if raw[j] != n[j] {
                    ge = raw[j] > n[j];
                    break;
                }
            }
        }
        if ge {
            let mut borrow = 0u64;
            for j in 0..s {
                let (d, b1) = raw[j].overflowing_sub(n[j]);
                let (d, b2) = d.overflowing_sub(borrow);
                borrow = (b1 as u64) | (b2 as u64);
                raw[j] = d;
            }
            raw[s] = 0;
        }
    }

    /// Constant-time reduction of a raw `limbs + 1`-word CIOS result (< 2n)
    /// in place to `[0, n)`. Always computes `diff = raw - n` and selects
    /// branchlessly via `subtle::Choice`.
    fn mont_finish_s1_ct(&self, raw: &mut [u64], diff: &mut [u64]) {
        let s = self.limbs;
        debug_assert!(raw.len() > s);
        debug_assert!(diff.len() >= s);
        let n = &self.n.limbs[..s];

        let mut borrow = 0u64;
        for j in 0..s {
            let (d1, b1) = raw[j].overflowing_sub(n[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[j] = d2;
            borrow = (b1 as u64) | (b2 as u64);
        }

        // raw >= n iff raw[s] != 0 || borrow == 0 (for raw < 2n).
        let do_sub = (!raw[s].ct_eq(&0u64)) | borrow.ct_eq(&0u64);
        for j in 0..s {
            raw[j] = u64::conditional_select(&raw[j], &diff[j], do_sub);
        }
        raw[s] = 0;
    }

    /// Constant-time CIOS Montgomery multiplication over fixed-width limb
    /// slices: `out = a * b * R^-1 mod n` in `[0, n)`.
    ///
    /// At least one of `a`, `b` must be `< self.n` (the other may be any
    /// `self.limbs`-limb value `< R`), which guarantees the raw CIOS result is
    /// `< 2n` and reduced to `[0, n)` by a single `mont_finish_s1_ct`.
    fn mont_mul_limbs_ct(
        &self,
        a: &[u64],
        b: &[u64],
        out: &mut [u64],
        scratch: &mut [u64],
        diff: &mut [u64],
    ) {
        let s = self.limbs;
        debug_assert_eq!(a.len(), s);
        debug_assert_eq!(b.len(), s);
        debug_assert_eq!(out.len(), s);
        self.mont_mul_core(a, b, scratch);
        self.mont_finish_s1_ct(&mut scratch[s..2 * s + 1], diff);
        out.copy_from_slice(&scratch[s..2 * s]);
    }

    /// Constant-time conversion into Montgomery form (`a * R mod n`) into a
    /// fixed-width `self.limbs` slice, without calling `divrem`.
    ///
    /// Always uses Horner evaluation in base `R = 2^(64*s)`, including when
    /// `a` fits in one chunk (`m2 mod p` with `p < q`, or `g^k mod q`). There
    /// is no secret-length branch and no variable-time division. Each chunk is
    /// loaded with a fixed `s`-limb scan.
    pub(crate) fn to_mont_limbs_ct(&self, a: &Bn, out: &mut [u64]) {
        let s = self.limbs;
        debug_assert_eq!(out.len(), s);
        debug_assert!(s > 0);

        let mut r2 = alloc::vec![0u64; s];
        copy_limbs_ct(&self.r2.limbs, &mut r2);
        let mut scratch = alloc::vec![0u64; 2 * s + 1];
        let mut diff = alloc::vec![0u64; s];
        let mut chunk = alloc::vec![0u64; s];
        let mut acc = alloc::vec![0u64; s];
        let mut shifted = alloc::vec![0u64; s];
        let mut term = alloc::vec![0u64; s];

        let chunks = a.limbs.len().div_ceil(s).max(1);
        let top_start = (chunks - 1) * s;
        for j in 0..s {
            chunk[j] = a.limbs.get(top_start + j).copied().unwrap_or(0);
        }
        // r2 < n and chunk < R => CIOS output < 2n, then one CT subtraction.
        self.mont_mul_limbs_ct(&r2, &chunk, &mut acc, &mut scratch, &mut diff);

        for c in (0..chunks - 1).rev() {
            self.mont_mul_limbs_ct(&acc, &r2, &mut shifted, &mut scratch, &mut diff);
            let start = c * s;
            for j in 0..s {
                chunk[j] = a.limbs.get(start + j).copied().unwrap_or(0);
            }
            self.mont_mul_limbs_ct(&r2, &chunk, &mut term, &mut scratch, &mut diff);
            add_mod_limbs_ct(&shifted, &term, &self.n.limbs, &mut acc, &mut diff);
        }
        out.copy_from_slice(&acc);

        r2.zeroize();
        scratch.zeroize();
        diff.zeroize();
        chunk.zeroize();
        acc.zeroize();
        shifted.zeroize();
        term.zeroize();
    }

    /// Constant-time conversion into Montgomery form (`a * R mod n`).
    fn to_mont_consttime(&self, a: &Bn) -> Bn {
        let mut out = alloc::vec![0u64; self.limbs];
        self.to_mont_limbs_ct(a, &mut out);
        let mut res = Bn { limbs: out };
        res.normalize();
        res
    }

    /// Convert into Montgomery form: `a * R mod n`.
    ///
    /// `mont_mul` reads only `self.limbs` limbs (inputs are assumed to be
    /// `< R`). A wider or unreduced `a` would be truncated, so fold it down
    /// to `a mod n` first. The result is exact for every non-negative `a`,
    /// including `a >= n`, extra limbs, zero, and `n == 1`.
    pub fn to_mont(&self, a: &Bn) -> Bn {
        if a.limbs.len() > self.limbs || !a.lt(&self.n) {
            let reduced = a.modulus(&self.n);
            self.mont_mul(&reduced, &self.r2)
        } else {
            self.mont_mul(a, &self.r2)
        }
    }

    /// Convert out of Montgomery form: `a / R mod n`.
    #[allow(clippy::wrong_self_convention)]
    pub fn from_mont(&self, a: &Bn) -> Bn {
        let one = Bn::one();
        self.mont_mul(a, &one)
    }

    /// Convert out of Montgomery form (`a / R mod n`) using constant-time
    /// conditional reduction.
    fn reduce_from_mont_consttime(&self, a: &Bn) -> Bn {
        let s = self.limbs;
        let mut ap = alloc::vec![0u64; s];
        let mut one = alloc::vec![0u64; s];
        let mut scratch = alloc::vec![0u64; 2 * s + 1];
        let mut diff = alloc::vec![0u64; s];
        copy_limbs_ct(&a.limbs, &mut ap);
        one[0] = 1;

        self.mont_mul_core(&ap, &one, &mut scratch);
        self.mont_finish_s1_ct(&mut scratch[s..2 * s + 1], &mut diff);
        let out_limbs = scratch[s..2 * s].to_vec();

        ap.zeroize();
        one.zeroize();
        scratch.zeroize();
        diff.zeroize();

        let mut res = Bn { limbs: out_limbs };
        res.normalize();
        res
    }

    pub fn mul(&self, a: &Bn, b: &Bn) -> Bn {
        self.mont_mul(a, b)
    }

    /// `a^e mod n` with `a` in Montgomery form.
    ///
    /// Pure-software path. All intermediates stay in fixed-width limb
    /// buffers (one scratch for every multiplication, one buffer for the
    /// window table), so a full exponentiation performs no per-multiplication
    /// allocation. Exponents up to 64 bits use plain square-and-multiply;
    /// wider exponents use a 4-bit window.
    pub fn pow(&self, a_mont: &Bn, e: &Bn) -> Bn {
        let s = self.limbs;
        debug_assert_eq!(self.n.limbs.len(), s);

        let mut scratch = alloc::vec![0u64; 2 * s + 1];
        let mut base = alloc::vec![0u64; s];
        for (i, &x) in a_mont.limbs.iter().take(s).enumerate() {
            base[i] = x;
        }
        let one_m = self.to_mont(&Bn::one());

        let bits = e.bit_len();
        let mut acc = alloc::vec![0u64; s];
        if bits == 0 {
            let top = &one_m.limbs[..s.min(one_m.limbs.len())];
            acc[..top.len()].copy_from_slice(top);
            let mut res = Bn { limbs: acc };
            res.normalize();
            return res;
        }

        if bits <= 64 {
            // MSB-first square-and-multiply: bits/2 multiplications on
            // average, and no window-table setup. acc starts at a^1 (the
            // MSB is consumed by the initialization).
            acc.copy_from_slice(&base);
            for i in (0..bits - 1).rev() {
                self.mont_mul_core(&acc, &acc, &mut scratch);
                self.mont_finish_s1(&mut scratch[s..]);
                acc.copy_from_slice(&scratch[s..2 * s]);
                if e.bit(i) {
                    self.mont_mul_core(&acc, &base, &mut scratch);
                    self.mont_finish_s1(&mut scratch[s..]);
                    acc.copy_from_slice(&scratch[s..2 * s]);
                }
            }
            let mut res = Bn { limbs: acc };
            res.normalize();
            return res;
        }

        // 4-bit window table of precomputed powers a^0..a^15 (Montgomery
        // form, each reduced below the modulus).
        let mut table = alloc::vec![0u64; 16 * s];
        let top = &one_m.limbs[..s.min(one_m.limbs.len())];
        table[..top.len()].copy_from_slice(top);
        table[s..2 * s].copy_from_slice(&base);
        for i in 2..16 {
            self.mont_mul_core(&table[(i - 1) * s..i * s], &base, &mut scratch);
            self.mont_finish_s1(&mut scratch[s..]);
            table[i * s..(i + 1) * s].copy_from_slice(&scratch[s..2 * s]);
        }

        acc.copy_from_slice(&table[..s]);
        let mut i = bits;
        while i > 0 {
            // consume a 4-bit window
            let w = 4usize.min(i);
            for _ in 0..w {
                self.mont_mul_core(&acc, &acc, &mut scratch);
                self.mont_finish_s1(&mut scratch[s..]);
                acc.copy_from_slice(&scratch[s..2 * s]);
            }
            let mut nib = 0u8;
            for k in 0..w {
                // bit i-w+k maps to nibble bit k (k = w-1 is the window's
                // most significant bit).
                if e.bit(i - w + k) {
                    nib |= 1 << k;
                }
            }
            let entry = &table[nib as usize * s..nib as usize * s + s];
            self.mont_mul_core(&acc, entry, &mut scratch);
            self.mont_finish_s1(&mut scratch[s..]);
            acc.copy_from_slice(&scratch[s..2 * s]);
            i -= w;
        }
        let mut res = Bn { limbs: acc };
        res.normalize();
        res
    }

    /// Pure-Rust constant-time `a^e mod n` with `a` in Montgomery form.
    ///
    /// Uses a fixed exponent bit-width derived from `self.n.bit_len()` (or
    /// `e.bit_len()` when `e` exceeds the modulus), a 4-bit precomputed power
    /// table scanned exhaustively via `subtle::ConditionallySelectable`, and
    /// branchless Montgomery reduction (`mont_finish_s1_ct`). All local
    /// buffers are zeroized before returning.
    pub fn pow_consttime_soft(&self, a_mont: &Bn, e: &Bn) -> Bn {
        let s = self.limbs;
        debug_assert_eq!(self.n.limbs.len(), s);

        // For all RSA private exponents (d, dp, dq < modulus), `bits` depends
        // strictly on the public modulus bit-length even when `e` has leading
        // zeros.
        let bits = self.n.bit_len().max(e.bit_len());
        let e_limbs_len = bits.div_ceil(64);
        let mut e_padded = alloc::vec![0u64; e_limbs_len];
        copy_limbs_ct(&e.limbs, &mut e_padded);

        let mut scratch = alloc::vec![0u64; 2 * s + 1];
        let mut diff = alloc::vec![0u64; s];
        let mut base = alloc::vec![0u64; s];
        copy_limbs_ct(&a_mont.limbs, &mut base);
        let mut one_m = self.to_mont(&Bn::one());

        // 4-bit window table of precomputed powers a^0..a^15 in Montgomery form.
        let mut table = alloc::vec![0u64; 16 * s];
        let top = &one_m.limbs[..s.min(one_m.limbs.len())];
        table[..top.len()].copy_from_slice(top);
        table[s..2 * s].copy_from_slice(&base);
        for i in 2..16 {
            self.mont_mul_core(&table[(i - 1) * s..i * s], &base, &mut scratch);
            self.mont_finish_s1_ct(&mut scratch[s..2 * s + 1], &mut diff);
            table[i * s..(i + 1) * s].copy_from_slice(&scratch[s..2 * s]);
        }

        let mut acc = alloc::vec![0u64; s];
        acc.copy_from_slice(&table[..s]);
        let mut entry = alloc::vec![0u64; s];

        let mut i = bits;
        while i > 0 {
            let w = 4usize.min(i);
            for _ in 0..w {
                self.mont_mul_core(&acc, &acc, &mut scratch);
                self.mont_finish_s1_ct(&mut scratch[s..2 * s + 1], &mut diff);
                acc.copy_from_slice(&scratch[s..2 * s]);
            }

            let mut nib = 0u8;
            for k in 0..w {
                let bit_idx = i - w + k;
                let bit = ((e_padded[bit_idx / 64] >> (bit_idx % 64)) & 1) as u8;
                nib |= bit << k;
            }

            // Constant-time lookup: unconditionally scan all 16 table entries.
            entry.fill(0);
            for idx in 0..16u8 {
                let mask = nib.ct_eq(&idx);
                let slot = &table[idx as usize * s..(idx as usize + 1) * s];
                for j in 0..s {
                    entry[j] = u64::conditional_select(&entry[j], &slot[j], mask);
                }
            }

            self.mont_mul_core(&acc, &entry, &mut scratch);
            self.mont_finish_s1_ct(&mut scratch[s..2 * s + 1], &mut diff);
            acc.copy_from_slice(&scratch[s..2 * s]);
            i -= w;
        }

        e_padded.zeroize();
        table.zeroize();
        entry.zeroize();
        scratch.zeroize();
        diff.zeroize();
        base.zeroize();
        one_m.zeroize();

        let mut res = Bn { limbs: acc };
        res.normalize();
        res
    }

    /// Constant-time `a^e mod n` via the mont5 5-bit-window power table
    /// (`bn_scatter5` / `bn_power5` / `bn_mul_mont_gather5`). Falls back to
    /// [`Self::pow_consttime_soft`] when the asm is unavailable or the limb
    /// count is unsupported.
    #[cfg(crown_x86_64_asm_exp)]
    pub fn pow_consttime(&self, a_mont: &Bn, e: &Bn) -> Bn {
        let num = self.limbs;
        if !(2..=64).contains(&num) {
            return self.pow_consttime_soft(a_mont, e);
        }

        // RSAZ owns 512- and 1024-bit moduli (RSA-1024/2048 CRT halves)
        // when the CPU supports it; everything else stays on mont5.
        if e.limbs.len() <= num {
            if let Some(result) = crate::internal::bn::rsaz::mod_exp(self, a_mont, e) {
                return result;
            }
        }

        let pad = |b: &Bn| -> alloc::vec::Vec<u64> {
            let mut v = alloc::vec![0u64; num];
            #[allow(clippy::manual_memcpy)]
            for i in 0..num.min(b.limbs.len()) {
                v[i] = b.limbs[i];
            }
            v
        };
        let mut a = pad(a_mont);
        let n0 = self.n0;

        // scatter5 places limb i of entry idx at tbl[i*32 + idx]; the asm
        // walks 256 bytes (=32 slots) per limb and requires 64-byte alignment
        // so every cache-line stripe aligns cleanly. Allocate 8 extra u64
        // limbs and slice from the first 64-byte boundary without unsafe code.
        let needed = num * 32 + 32;
        let mut powerbuf_storage = zeroize::Zeroizing::new(alloc::vec![0u64; needed + 8]);
        let align_off = align64_offset(powerbuf_storage.as_ptr());
        debug_assert_eq!((powerbuf_storage[align_off..].as_ptr() as usize) % 64, 0);
        let powerbuf = &mut powerbuf_storage[align_off..align_off + needed];

        // Montgomery 1 is R mod n = to_mont(1); a^1 = a.
        let mut one_m = pad(&self.to_mont(&Bn::one()));
        asm::scatter5(&one_m, powerbuf, 0);
        asm::scatter5(&a, powerbuf, 1);

        let sq = |x: &alloc::vec::Vec<u64>| -> alloc::vec::Vec<u64> {
            // mul_mont returns at most `num` limbs with capacity `num`, so
            // re-padding never reallocates.
            let mut v = asm::mul_mont(x, x, &self.n.limbs, n0).unwrap_or_else(|| x.clone());
            v.resize(num, 0);
            v
        };

        let mut tmp = sq(&a);
        asm::scatter5(&tmp, powerbuf, 2);
        let mut i = 4;
        while i < 32 {
            let next = sq(&tmp);
            tmp.zeroize();
            tmp = next;
            asm::scatter5(&tmp, powerbuf, i);
            i *= 2;
        }
        tmp.zeroize();

        i = 3;
        while i < 32 {
            let g = match asm::mul_mont_gather5(&a, powerbuf, &self.n.limbs, n0, i - 1) {
                Some(mut v) => {
                    v.resize(num, 0);
                    v
                }
                None => {
                    a.zeroize();
                    one_m.zeroize();
                    return self.pow_consttime_soft(a_mont, e);
                }
            };
            asm::scatter5(&g, powerbuf, i);
            let mut cur = g;
            let mut j = 2 * i;
            while j < 32 {
                let next = sq(&cur);
                cur.zeroize();
                cur = next;
                asm::scatter5(&cur, powerbuf, j);
                j *= 2;
            }
            cur.zeroize();
            i += 2;
        }

        let bits = self.n.bit_len().max(e.bit_len());
        let e_limbs_len = bits.div_ceil(64);
        let mut e_padded = alloc::vec![0u64; e_limbs_len];
        copy_limbs_ct(&e.limbs, &mut e_padded);
        let bit = |b: usize| -> usize { ((e_padded[b / 64] >> (b % 64)) & 1) as usize };

        let mut bi = bits as i64 - 1;
        let first = (bi % 5 + 1) as usize;
        let mut w = 0usize;
        for _ in 0..first {
            w = (w << 1) | bit(bi as usize);
            bi -= 1;
        }
        let mut acc = alloc::vec![0u64; num];
        asm::gather5(&mut acc, powerbuf, w);

        let use_power5 = num.is_multiple_of(8);
        while bi >= 0 {
            let mut w = 0usize;
            for _ in 0..5 {
                w = (w << 1) | bit(bi as usize);
                bi -= 1;
            }
            if use_power5 {
                let mut v = match asm::power5(&acc, powerbuf, &self.n.limbs, n0, w) {
                    Some(v) => v,
                    None => {
                        a.zeroize();
                        one_m.zeroize();
                        e_padded.zeroize();
                        acc.zeroize();
                        return self.pow_consttime_soft(a_mont, e);
                    }
                };
                v.resize(num, 0);
                acc.zeroize();
                acc = v;
            } else {
                for _ in 0..5 {
                    let next = sq(&acc);
                    acc.zeroize();
                    acc = next;
                }
                let mut v = match asm::mul_mont_gather5(&acc, powerbuf, &self.n.limbs, n0, w) {
                    Some(v) => v,
                    None => {
                        a.zeroize();
                        one_m.zeroize();
                        e_padded.zeroize();
                        acc.zeroize();
                        return self.pow_consttime_soft(a_mont, e);
                    }
                };
                v.resize(num, 0);
                acc.zeroize();
                acc = v;
            }
        }

        a.zeroize();
        one_m.zeroize();
        e_padded.zeroize();
        drop(powerbuf_storage);

        // Constant-time final reduction below modulus.
        acc.push(0);
        let mut diff = alloc::vec![0u64; num];
        self.mont_finish_s1_ct(&mut acc, &mut diff);
        diff.zeroize();
        acc.pop();

        let mut res = Bn { limbs: acc };
        res.normalize();
        res
    }

    /// Constant-time `a^e mod n` via the pure-Rust 4-bit window implementation.
    #[cfg(not(crown_x86_64_asm_exp))]
    pub fn pow_consttime(&self, a_mont: &Bn, e: &Bn) -> Bn {
        self.pow_consttime_soft(a_mont, e)
    }
}

/// Compute the `u64` element offset into an 8-byte-aligned buffer that aligns
/// the resulting slice pointer to a 64-byte boundary (always in `0..8`).
#[cfg(any(crown_x86_64_asm_exp, test))]
#[inline]
fn align64_offset(ptr: *const u64) -> usize {
    let addr = ptr as usize;
    debug_assert_eq!(addr % 8, 0);
    ((64 - (addr % 64)) % 64) / 8
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    #[test]
    fn to_be_bytes_padded_ct_matches_reference_and_checks_bounds() {
        let cases: &[(&[u8], usize)] = &[
            (&[], 0),
            (&[], 1),
            (&[], 32),
            (&[0x00], 16),
            (&[0x01], 1),
            (&[0x01], 8),
            (&[0x01], 16),
            (&[0x00, 0x02, 0xff, 0x00, 0x42], 5),
            (&[0x00, 0x02, 0xff, 0x00, 0x42], 128),
            (&[0xff; 7], 7),
            (&[0xff; 8], 8),
            (&[0xff; 9], 9),
            (&[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x11], 32),
        ];
        for &(bytes, len) in cases {
            let bn = Bn::from_be_bytes(bytes);
            assert_eq!(
                bn.to_be_bytes_padded_ct(len).unwrap(),
                bn.to_be_bytes_padded(len).unwrap()
            );
        }

        // Overflow checks: zero length for non-zero, partial top limb overflow, extra limb overflow.
        for (bytes, len) in [
            (&[0x01u8][..], 0usize),
            (&[0x01, 0x00, 0x00, 0x00][..], 3usize),
            (
                &[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00][..],
                8usize,
            ),
            (&[0xff; 17][..], 16usize),
        ] {
            let bn = Bn::from_be_bytes(bytes);
            let mut buf = alloc::vec![0xAAu8; len];
            assert_eq!(
                bn.write_be_bytes_ct(&mut buf),
                Err(CryptoError::BufferTooSmall)
            );
            assert!(buf.iter().all(|&b| b == 0), "failed write must zeroize out");
            assert_eq!(
                bn.to_be_bytes_padded_ct(len),
                Err(CryptoError::BufferTooSmall)
            );
        }
    }

    #[test]
    fn mul_add_consttime_matches_mul_add_across_edge_cases() {
        let vals = [
            Bn::zero(),
            Bn::one(),
            Bn::from_u64(u64::MAX),
            Bn::from_be_bytes(&[0xff; 16]),
            Bn::from_be_bytes(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x11]),
            Bn::from_be_bytes(&[0xfe; 24]),
        ];
        for a in &vals {
            for b in &vals {
                for c in &vals {
                    let expected = a.mul(b).add(c);
                    for out_limbs in [0usize, 1, 4, 8] {
                        let got = Bn::mul_add_consttime(a, b, c, out_limbs);
                        assert_eq!(got, expected);
                    }
                }
            }
        }
    }

    #[test]
    fn align64_offset_always_aligns_to_64_bytes() {
        for len in [1usize, 32, 64, 544] {
            let storage = alloc::vec![0u64; len + 8];
            let off = align64_offset(storage.as_ptr());
            assert!(off < 8);
            assert_eq!((storage[off..].as_ptr() as usize) % 64, 0);
            assert!(off + len <= storage.len());
        }
    }
}
