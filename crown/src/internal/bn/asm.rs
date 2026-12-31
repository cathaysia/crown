#![allow(dead_code, unused_imports)]
//! bn_mul_mont assembly (x86_64-mont.pl) for x86_64.
//!
//! OpenSSL `crypto/bn/asm/x86_64-mont.pl` provides `bn_mul_mont`, the
//! Montgomery multiplication primitive at the heart of RSA's private-key
//! operations (`crypto/bn/bn_exp.c` calls it through `BN_mod_exp_mont`).
//!
//! C ABI (`$win64=0`, unix SysV):
//!
//! ```text
//! int bn_mul_mont(BN_ULONG *rp, const BN_ULONG *ap, const BN_ULONG *bp,
//!                 const BN_ULONG *np, const BN_ULONG *n0, int num);
//! ```
//!
//! `num` is the operand length in 64-bit limbs; the routine supports the
//! counts dispatched in-register (4, 6, 8, 12, 16, 20, ..., 64) and
//! returns 0 for unsupported counts, leaving the caller on the portable
//! path. `n0` points at `-n^-1 mod 2^64` in the low word (OpenSSL
//! `BN_MONT_CTX::n0[0]`, a second word follows for internal use).

use alloc::vec::Vec;

#[cfg(crown_x86_64_asm_exp)]
core::arch::global_asm!(
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/asm/bn/x86_64.s")),
    options(att_syntax)
);

// x86_64-mont5.pl: bn_sqr8x_internal/bn_sqrx8x_internal continue
// bn_sqr8x_mont from x86_64-mont.pl; the power5 family is the modexp core.
#[cfg(crown_x86_64_asm_exp)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/bn/mont5_x86_64.s"
    )),
    options(att_syntax)
);

// armv8-mont.pl: the ARMv8 Montgomery multiplication, including the NEON 8x
// body that CPUs advertising `OPENSSL_armv8_rsa_neonized` enter.
#[cfg(crown_aarch64_asm_exp)]
core::arch::global_asm!(
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/asm/bn/aarch64.s")),
    // The aarch64 operands carry `{v0.16b}`-style lane braces.
    options(raw)
);

#[cfg(crown_aarch64_asm_exp)]
extern "C" {
    fn crown_asm_bn_mul_mont(
        rp: *mut u64,
        ap: *const u64,
        bp: *const u64,
        np: *const u64,
        n0: *const u64,
        num: i32,
    ) -> i32;
}

#[cfg(crown_x86_64_asm_exp)]
extern "C" {
    fn crown_asm_bn_mul_mont(
        rp: *mut u64,
        ap: *const u64,
        bp: *const u64,
        np: *const u64,
        n0: *const u64,
        num: i32,
    ) -> i32;
    fn crown_asm_bn_scatter5(inp: *const u64, num: i32, tbl: *mut u64, idx: i32);
    fn crown_asm_bn_gather5(out: *mut u64, num: i32, tbl: *const u64, idx: i32);
    fn crown_asm_bn_mul_mont_gather5(
        rp: *mut u64,
        ap: *const u64,
        tbl: *const u64,
        np: *const u64,
        n0: *const u64,
        num: i32,
        idx: i32,
    ) -> i32;
    fn crown_asm_bn_power5(
        rp: *mut u64,
        ap: *const u64,
        tbl: *const u64,
        np: *const u64,
        n0: *const u64,
        num: i32,
        pwr: i32,
    ) -> i32;
}

/// Table entry stride used by bn_scatter5 / bn_gather5 (32 slots * 8 bytes).
pub const GATHER5_STRIDE: usize = 256;

/// Store `inp` (num limbs) as table entry `idx` in the scattered power table.
#[cfg(crown_x86_64_asm_exp)]
pub fn scatter5(inp: &[u64], tbl: &mut [u64], idx: usize) {
    if inp.is_empty() {
        return;
    }
    assert!(idx < 32, "scatter5 index out of range: {idx}");
    assert!(
        inp.len() <= i32::MAX as usize,
        "scatter5 limb count exceeds i32::MAX"
    );
    let needed = inp
        .len()
        .checked_mul(32)
        .expect("scatter5 table length overflow");
    assert!(tbl.len() >= needed, "scatter5 table too small");
    let num = inp.len() as i32;
    // SAFETY: `inp` has `num` readable limbs, `idx < 32`, and `tbl` has at
    // least `num * 32` writable `u64` slots matching the 256-byte limb stride.
    unsafe {
        crown_asm_bn_scatter5(inp.as_ptr(), num, tbl.as_mut_ptr(), idx as i32);
    }
}

/// Load table entry `idx` into `out` (num limbs).
#[cfg(crown_x86_64_asm_exp)]
pub fn gather5(out: &mut [u64], tbl: &[u64], idx: usize) {
    if out.is_empty() {
        return;
    }
    assert!(idx < 32, "gather5 index out of range: {idx}");
    assert!(
        out.len() <= i32::MAX as usize,
        "gather5 limb count exceeds i32::MAX"
    );
    let needed = out
        .len()
        .checked_mul(32)
        .expect("gather5 table length overflow");
    assert!(tbl.len() >= needed, "gather5 table too small");
    let num = out.len() as i32;
    // SAFETY: `out` has `num` writable limbs, `idx < 32`, and `tbl` has at
    // least `num * 32` readable `u64` slots.
    unsafe {
        crown_asm_bn_gather5(out.as_mut_ptr(), num, tbl.as_ptr(), idx as i32);
    }
}

/// `rp = ap * table[idx]` (Montgomery). Returns `None` when the limb count,
/// table size, or window index is unsupported.
#[cfg(crown_x86_64_asm_exp)]
pub fn mul_mont_gather5(
    ap: &[u64],
    tbl: &[u64],
    n: &[u64],
    n0: u64,
    idx: usize,
) -> Option<Vec<u64>> {
    let num = n.len();
    if num < 2 || num > i32::MAX as usize || ap.len() != num || idx >= 32 {
        return None;
    }
    let needed = num.checked_mul(32)?;
    if tbl.len() < needed {
        return None;
    }
    let mut rp = alloc::vec![0u64; num];
    let n0p = [n0, 0u64];
    // SAFETY: `rp`, `ap`, and `n` each hold `num >= 2` limbs, `tbl` holds at
    // least `num * 32` limbs, `idx < 32`, and `n0p` is a 2-word array.
    let ok = unsafe {
        crown_asm_bn_mul_mont_gather5(
            rp.as_mut_ptr(),
            ap.as_ptr(),
            tbl.as_ptr(),
            n.as_ptr(),
            n0p.as_ptr(),
            num as i32,
            idx as i32,
        )
    };
    if ok == 1 {
        // Keep the fixed `num`-limb width. Trimming leading zeros here leaks
        // the magnitude of secret Montgomery intermediates inside pow_consttime.
        Some(rp)
    } else {
        None
    }
}

/// `rp = ap^32 * table[pwr]` (Montgomery), the mont5 constant-time primitive.
#[cfg(crown_x86_64_asm_exp)]
pub fn power5(ap: &[u64], tbl: &[u64], n: &[u64], n0: u64, pwr: usize) -> Option<Vec<u64>> {
    let num = n.len();
    if num < 8 || !num.is_multiple_of(8) || num > i32::MAX as usize || ap.len() != num || pwr >= 32
    {
        return None;
    }
    let needed = num.checked_mul(32)?;
    if tbl.len() < needed {
        return None;
    }
    let mut rp = alloc::vec![0u64; num];
    let n0p = [n0, 0u64];
    // SAFETY: `rp`, `ap`, and `n` each hold `num` limbs (a positive multiple
    // of 8), `tbl` holds at least `num * 32` limbs, `pwr < 32`, and `n0p` is
    // a 2-word array.
    let ok = unsafe {
        crown_asm_bn_power5(
            rp.as_mut_ptr(),
            ap.as_ptr(),
            tbl.as_ptr(),
            n.as_ptr(),
            n0p.as_ptr(),
            num as i32,
            pwr as i32,
        )
    };
    if ok == 1 {
        // Keep the fixed `num`-limb width. Trimming leading zeros here leaks
        // the magnitude of secret Montgomery intermediates inside pow_consttime.
        Some(rp)
    } else {
        None
    }
}

/// Montgomery multiplication of `a` by `b` modulo `n` using the ARMv8
/// routine. `n0` is `-n^-1 mod 2^64`; the assembly reads only its first word
/// (`bn_mont.c` zeroes `n0[1]` on 64-bit platforms). Requires `num >= 2`.
#[cfg(crown_aarch64_asm_exp)]
pub fn mul_mont(a: &[u64], b: &[u64], n: &[u64], n0: u64) -> Option<Vec<u64>> {
    let num = n.len();
    if num < 2 || num > i32::MAX as usize || a.len() != num || b.len() != num {
        return None;
    }
    // The 8x NEON body is only entered when the MIDR hint says so; publish
    // the capability globals before the assembly reads them.
    crate::utils::cpuid::armcap();

    let mut rp = alloc::vec![0u64; num];
    let n0p = [n0, 0u64];
    // SAFETY: `rp`, `a`, `b`, and `n` each hold `num >= 2` limbs, `n0p` is a
    // 2-word array, and `armcap()` published `crown_asm_OPENSSL_armv8_rsa_neonized`.
    let ok = unsafe {
        crown_asm_bn_mul_mont(
            rp.as_mut_ptr(),
            a.as_ptr(),
            b.as_ptr(),
            n.as_ptr(),
            n0p.as_ptr(),
            num as i32,
        )
    };
    if ok == 1 {
        // Keep the fixed `num`-limb width. Trimming leading zeros here leaks
        // the magnitude of secret Montgomery intermediates inside pow_consttime.
        Some(rp)
    } else {
        None
    }
}

/// Montgomery multiplication of `a` by `b` modulo `n` using the assembly
/// routine. `n0` is `-n^-1 mod 2^64`. Returns `None` when `bn_mul_mont`
/// rejects the limb count (or `num < 2`).
#[cfg(crown_x86_64_asm_exp)]
pub fn mul_mont(a: &[u64], b: &[u64], n: &[u64], n0: u64) -> Option<Vec<u64>> {
    let num = n.len();
    if num < 2 || num > i32::MAX as usize || a.len() != num || b.len() != num {
        return None;
    }
    let mut rp = alloc::vec![0u64; num];
    let n0p = [n0, 0u64];
    // SAFETY: `rp`, `a`, `b`, and `n` each hold `num >= 2` limbs and `n0p` is
    // a 2-word array matching OpenSSL's `bn_mul_mont` ABI.
    let ok = unsafe {
        crown_asm_bn_mul_mont(
            rp.as_mut_ptr(),
            a.as_ptr(),
            b.as_ptr(),
            n.as_ptr(),
            n0p.as_ptr(),
            num as i32,
        )
    };
    if ok == 1 {
        // Keep the fixed `num`-limb width. Trimming leading zeros here leaks
        // the magnitude of secret Montgomery intermediates inside pow_consttime.
        Some(rp)
    } else {
        None
    }
}
