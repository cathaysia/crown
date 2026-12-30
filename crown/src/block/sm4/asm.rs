//! SM4 assembly implementation (SM4-NI on x86_64, ARMv8.4 SM4 on aarch64,
//! Zvksed on riscv64).
//!
//! On x86_64 the round-key schedule is the 32 native-endian `u32` words
//! produced by the software key expansion (`Sm4.ek`);
//! `hw_x86_64_sm4_decrypt` walks that same schedule in reverse, so no separate
//! decryption schedule is required. On aarch64 the `sm4_v8_set_*_key` routines
//! build their own schedule, which `sm4_v8_encrypt`/`sm4_v8_decrypt` consume,
//! so the caller keeps a separate pair of hardware schedules. The riscv64
//! `rv64i_zvksed_sm4_*` routines follow the aarch64 shape: they build and
//! consume their own `SM4_KEY` (`rk[32]`) in both directions.

#[cfg(crown_x86_64_asm_exp)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/sm4/x86_64.s"
    )),
    options(att_syntax)
);

#[cfg(crown_aarch64_asm_exp)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/sm4/aarch64.s"
    )),
    // The aarch64 operands carry `{v0.16b}`-style lane braces.
    options(raw)
);

#[cfg(crown_riscv64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/sm4/riscv64.s"
    )),
    options(raw)
);

extern "C" {
    #[cfg(crown_x86_64_asm_exp)]
    fn crown_asm_hw_x86_64_sm4_set_key(user_key: *const u8, key: *mut u32) -> i32;
    #[cfg(crown_x86_64_asm_exp)]
    fn crown_asm_hw_x86_64_sm4_encrypt(inp: *const u8, out: *mut u8, ks: *const u32);
    #[cfg(crown_x86_64_asm_exp)]
    fn crown_asm_hw_x86_64_sm4_decrypt(inp: *const u8, out: *mut u8, ks: *const u32);

    #[cfg(crown_aarch64_asm_exp)]
    fn crown_asm_sm4_v8_set_encrypt_key(user_key: *const u8, key: *mut u32);
    #[cfg(crown_aarch64_asm_exp)]
    fn crown_asm_sm4_v8_set_decrypt_key(user_key: *const u8, key: *mut u32);
    #[cfg(crown_aarch64_asm_exp)]
    fn crown_asm_sm4_v8_encrypt(inp: *const u8, out: *mut u8, ks: *const u32);
    #[cfg(crown_aarch64_asm_exp)]
    fn crown_asm_sm4_v8_decrypt(inp: *const u8, out: *mut u8, ks: *const u32);

    #[cfg(crown_riscv64_asm)]
    fn crown_asm_rv64i_zvksed_sm4_set_encrypt_key(user_key: *const u8, key: *mut u32) -> i32;
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_rv64i_zvksed_sm4_set_decrypt_key(user_key: *const u8, key: *mut u32) -> i32;
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_rv64i_zvksed_sm4_encrypt(inp: *const u8, out: *mut u8, ks: *const u32);
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_rv64i_zvksed_sm4_decrypt(inp: *const u8, out: *mut u8, ks: *const u32);
}

/// SM4-NI needs AVX2 (CPUID leaf 7.0 EBX bit 5 -> ia32cap[2] bit 5) plus
/// SM4-NI itself (CPUID leaf 7.1 EAX bit 2 -> ia32cap[5] bit 2), matching
/// OpenSSL's `HWSM4_CAPABLE_X86_64`.
#[cfg(crown_x86_64_asm_exp)]
pub fn sm4_supported() -> bool {
    use crate::utils::cpuid::ia32cap;
    (ia32cap(2) & (1 << 5) != 0) && (ia32cap(5) & (1 << 2) != 0)
}

/// The aarch64 side needs the ARMv8.4 SM4 crypto extension (HWCAP_SM4).
#[cfg(crown_aarch64_asm_exp)]
pub fn sm4_supported() -> bool {
    crate::utils::cpuid::armcap() & crate::utils::cpuid::ARMV8_SM4 != 0
}

/// The riscv64 side is `RISCV_HAS_ZVKB_AND_ZVKSED() && riscv_vlen() >= 128`,
/// the test `cipher_sm4_hw_rv64i.inc` selects its hardware routines with.
#[cfg(crown_riscv64_asm)]
pub fn sm4_supported() -> bool {
    use crate::utils::cpuid::{has_zvkb, riscv_vlen, riscvcap, RISCV_ZVKSED};
    has_zvkb() && riscvcap() & RISCV_ZVKSED != 0 && riscv_vlen() >= 128
}

/// Expand `user_key` into the 32 round keys, same layout as `Sm4.ek`.
#[cfg(crown_x86_64_asm_exp)]
#[allow(dead_code)] // compared against the software schedule in tests
pub fn set_key(user_key: &[u8], key: &mut [u32]) {
    assert!(user_key.len() >= 16, "SM4 key must be at least 16 bytes");
    assert!(key.len() >= 32, "SM4 key schedule must hold 32 u32 words");
    assert!(sm4_supported(), "SM4-NI not supported");
    // SAFETY: `user_key` has at least 16 readable bytes, `key` has at least 32
    // writable `u32` words, and SM4-NI support was verified above.
    unsafe {
        crown_asm_hw_x86_64_sm4_set_key(user_key.as_ptr(), key.as_mut_ptr());
    }
}

/// Build the ARMv8 forward (`enc`) and inverse (`dec`) schedules, which
/// differ from the software ones in layout, so the caller keeps them
/// alongside `Sm4.ek`/`Sm4.dk`.
#[cfg(crown_aarch64_asm_exp)]
pub fn set_keys(user_key: &[u8], enc: &mut [u32; 32], dec: &mut [u32; 32]) {
    assert!(user_key.len() >= 16, "SM4 key must be at least 16 bytes");
    assert!(sm4_supported(), "ARMv8 SM4 not supported");
    // SAFETY: `user_key` has at least 16 readable bytes, `enc` and `dec` are
    // 32-word `u32` arrays, and ARMv8 SM4 support was verified above.
    unsafe {
        crown_asm_sm4_v8_set_encrypt_key(user_key.as_ptr(), enc.as_mut_ptr());
        crown_asm_sm4_v8_set_decrypt_key(user_key.as_ptr(), dec.as_mut_ptr());
    }
}

/// The riscv64 counterpart: `rv64i_zvksed_sm4_set_*_key` fill the same
/// `SM4_KEY` pair, which `rv64i_zvksed_sm4_{en,de}crypt` consume.
#[cfg(crown_riscv64_asm)]
pub fn set_keys(user_key: &[u8], enc: &mut [u32; 32], dec: &mut [u32; 32]) {
    assert!(user_key.len() >= 16, "SM4 key must be at least 16 bytes");
    assert!(sm4_supported(), "RISC-V Zvksed SM4 not supported");
    // SAFETY: `user_key` has at least 16 readable bytes, `enc` and `dec` are
    // 32-word `u32` arrays, and Zvkb + Zvksed + VLEN >= 128 was verified above.
    unsafe {
        // The Zvksed writers return 1 on success, like the Zvkned ones.
        let rc = crown_asm_rv64i_zvksed_sm4_set_encrypt_key(user_key.as_ptr(), enc.as_mut_ptr());
        debug_assert!(rc >= 0, "rv64i_zvksed_sm4_set_encrypt_key failed: {rc}");
        let rc = crown_asm_rv64i_zvksed_sm4_set_decrypt_key(user_key.as_ptr(), dec.as_mut_ptr());
        debug_assert!(rc >= 0, "rv64i_zvksed_sm4_set_decrypt_key failed: {rc}");
    }
}

/// Encrypt one 16-byte block in place.
#[cfg(crown_x86_64_asm_exp)]
pub fn encrypt_block(inout: &mut [u8], ks: &[u32]) {
    assert!(inout.len() >= 16, "SM4 block must be at least 16 bytes");
    assert!(ks.len() >= 32, "SM4 key schedule must hold 32 u32 words");
    assert!(sm4_supported(), "SM4-NI not supported");
    let p = inout.as_mut_ptr();
    // SAFETY: `inout` has at least 16 bytes, `p` is derived once for valid
    // in-place aliasing, `ks` has 32 words, and SM4-NI is supported.
    unsafe {
        crown_asm_hw_x86_64_sm4_encrypt(p.cast_const(), p, ks.as_ptr());
    }
}

/// Decrypt one 16-byte block in place, using the forward key schedule.
#[cfg(crown_x86_64_asm_exp)]
pub fn decrypt_block(inout: &mut [u8], ks: &[u32]) {
    assert!(inout.len() >= 16, "SM4 block must be at least 16 bytes");
    assert!(ks.len() >= 32, "SM4 key schedule must hold 32 u32 words");
    assert!(sm4_supported(), "SM4-NI not supported");
    let p = inout.as_mut_ptr();
    // SAFETY: `inout` has at least 16 bytes, `p` is derived once for valid
    // in-place aliasing, `ks` has 32 words, and SM4-NI is supported.
    unsafe {
        crown_asm_hw_x86_64_sm4_decrypt(p.cast_const(), p, ks.as_ptr());
    }
}

/// Encrypt one 16-byte block in place with the ARMv8 schedule.
#[cfg(crown_aarch64_asm_exp)]
pub fn encrypt_block(inout: &mut [u8], ks: &[u32]) {
    assert!(inout.len() >= 16, "SM4 block must be at least 16 bytes");
    assert!(ks.len() >= 32, "SM4 key schedule must hold 32 u32 words");
    assert!(sm4_supported(), "ARMv8 SM4 not supported");
    let p = inout.as_mut_ptr();
    // SAFETY: `inout` has at least 16 bytes, `p` is derived once for valid
    // in-place aliasing, `ks` has 32 words, and ARMv8 SM4 is supported.
    unsafe {
        crown_asm_sm4_v8_encrypt(p.cast_const(), p, ks.as_ptr());
    }
}

/// Decrypt one 16-byte block in place with the ARMv8 inverse schedule.
#[cfg(crown_aarch64_asm_exp)]
pub fn decrypt_block(inout: &mut [u8], ks: &[u32]) {
    assert!(inout.len() >= 16, "SM4 block must be at least 16 bytes");
    assert!(ks.len() >= 32, "SM4 key schedule must hold 32 u32 words");
    assert!(sm4_supported(), "ARMv8 SM4 not supported");
    let p = inout.as_mut_ptr();
    // SAFETY: `inout` has at least 16 bytes, `p` is derived once for valid
    // in-place aliasing, `ks` has 32 words, and ARMv8 SM4 is supported.
    unsafe {
        crown_asm_sm4_v8_decrypt(p.cast_const(), p, ks.as_ptr());
    }
}

/// Encrypt one 16-byte block in place with the Zvksed schedule.
#[cfg(crown_riscv64_asm)]
pub fn encrypt_block(inout: &mut [u8], ks: &[u32]) {
    assert!(inout.len() >= 16, "SM4 block must be at least 16 bytes");
    assert!(ks.len() >= 32, "SM4 key schedule must hold 32 u32 words");
    assert!(sm4_supported(), "RISC-V Zvksed SM4 not supported");
    let p = inout.as_mut_ptr();
    // SAFETY: `inout` has at least 16 bytes, `p` is derived once for valid
    // in-place aliasing, `ks` has 32 words, and Zvkb + Zvksed + VLEN >= 128
    // was verified above.
    unsafe {
        crown_asm_rv64i_zvksed_sm4_encrypt(p.cast_const(), p, ks.as_ptr());
    }
}

/// Decrypt one 16-byte block in place with the Zvksed inverse schedule.
#[cfg(crown_riscv64_asm)]
pub fn decrypt_block(inout: &mut [u8], ks: &[u32]) {
    assert!(inout.len() >= 16, "SM4 block must be at least 16 bytes");
    assert!(ks.len() >= 32, "SM4 key schedule must hold 32 u32 words");
    assert!(sm4_supported(), "RISC-V Zvksed SM4 not supported");
    let p = inout.as_mut_ptr();
    // SAFETY: `inout` has at least 16 bytes, `p` is derived once for valid
    // in-place aliasing, `ks` has 32 words, and Zvkb + Zvksed + VLEN >= 128
    // was verified above.
    unsafe {
        crown_asm_rv64i_zvksed_sm4_decrypt(p.cast_const(), p, ks.as_ptr());
    }
}
