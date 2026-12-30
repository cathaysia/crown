#![allow(dead_code, unused_imports)]
//! GHASH assembly implementation (PCLMULQDQ on x86_64, PMULL on aarch64,
//! Zbc/Zvbc/Zvkg on riscv64).

use super::GCM_BLOCK_SIZE;

#[cfg(crown_x86_64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/aes/gcm/x86_64.s"
    )),
    options(att_syntax)
);

#[cfg(crown_aarch64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/aes/gcm/aarch64.s"
    )),
    // The aarch64 operands carry `{v0.16b}`-style lane braces.
    options(raw)
);

#[cfg(crown_riscv64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/aes/gcm/riscv64_zbc.s"
    )),
    options(raw)
);

#[cfg(crown_riscv64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/aes/gcm/riscv64_zvkb_zvbc.s"
    )),
    options(raw)
);

#[cfg(crown_riscv64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/aes/gcm/riscv64_zvkg.s"
    )),
    options(raw)
);

extern "C" {
    #[cfg(crown_x86_64_asm)]
    fn crown_asm_gcm_init_clmul(htbl: *mut u8, h: *const u8);
    #[cfg(crown_x86_64_asm)]
    fn crown_asm_gcm_init_avx(htbl: *mut u8, h: *const u8);
    #[cfg(crown_x86_64_asm)]
    fn crown_asm_gcm_ghash_clmul(xi: *mut u8, htbl: *const u8, inp: *const u8, len: usize);
    #[cfg(crown_x86_64_asm)]
    fn crown_asm_gcm_ghash_avx(xi: *mut u8, htbl: *const u8, inp: *const u8, len: usize);

    /// Builds the 256-byte PMULL Htable (H^1..H^8) from H in the byte-swapped
    /// form CRYPTO_gcm128_init stores in `ctx->H.u`.
    #[cfg(crown_aarch64_asm)]
    fn crown_asm_gcm_init_v8(htbl: *mut u8, h: *const u8);
    #[cfg(crown_aarch64_asm)]
    fn crown_asm_gcm_ghash_v8(xi: *mut u8, htbl: *const u8, inp: *const u8, len: usize);

    // ghash-riscv64.pl (Zbc scalar bit-manipulation; the `__zbb` and `__zbkb`
    // entries build the same table and run the same field arithmetic with the
    // instructions those extensions add, and gcm128.c picks them the same
    // way). The modules also export `gcm_gmult_rv64i_*`, which crown does not
    // need: gcm_ghash alone covers single and multiple blocks.
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_gcm_init_rv64i_zbc(htbl: *mut u8, h: *const u8);
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_gcm_init_rv64i_zbc__zbb(htbl: *mut u8, h: *const u8);
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_gcm_init_rv64i_zbc__zbkb(htbl: *mut u8, h: *const u8);
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_gcm_ghash_rv64i_zbc(xi: *mut u8, htbl: *const u8, inp: *const u8, len: usize);
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_gcm_ghash_rv64i_zbc__zbkb(
        xi: *mut u8,
        htbl: *const u8,
        inp: *const u8,
        len: usize,
    );

    // ghash-riscv64-zvkb-zvbc.pl (Zvkb + Zvbc vector carry-less multiply).
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_gcm_init_rv64i_zvkb_zvbc(htbl: *mut u8, h: *const u8);
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_gcm_ghash_rv64i_zvkb_zvbc(
        xi: *mut u8,
        htbl: *const u8,
        inp: *const u8,
        len: usize,
    );

    // ghash-riscv64-zvkg.pl (Zvkg vector GCM extension).
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_gcm_init_rv64i_zvkg(htbl: *mut u8, h: *const u8);
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_gcm_init_rv64i_zvkg_zvkb(htbl: *mut u8, h: *const u8);
    #[cfg(crown_riscv64_asm)]
    fn crown_asm_gcm_ghash_rv64i_zvkg(xi: *mut u8, htbl: *const u8, inp: *const u8, len: usize);
}

/// PMULL (ARMv8 crypto extensions) backs the aarch64 GHASH bodies.
#[cfg(crown_aarch64_asm)]
pub(crate) fn ghash_pmull_supported() -> bool {
    crate::utils::cpuid::armcap() & crate::utils::cpuid::ARMV8_PMULL != 0
}

/// PCLMULQDQ (CPUID leaf 1 ECX bit 1) backs the baseline x86_64 CLMUL GHASH
/// bodies (`gcm_init_clmul` / `gcm_ghash_clmul`).
#[cfg(crown_x86_64_asm)]
pub(crate) fn ghash_clmul_supported() -> bool {
    crate::utils::cpuid::ia32cap(1) & (1 << 1) != 0
}

/// AVX+PCLMULQDQ+OSXSAVE+YMM state — what gcm128.c's gcm_get_funcs needs
/// before installing the AVX Htable / gcm_ghash_avx path.
#[cfg(crown_x86_64_asm)]
pub(crate) fn ghash_avx_supported() -> bool {
    use crate::utils::cpuid::ia32cap;
    const NEEDED: u32 = (1 << 1) | (1 << 28); // PCLMULQDQ + AVX
    let caps = ia32cap(1);
    if caps & NEEDED != NEEDED || caps & (1 << 27) == 0 {
        return false;
    }
    // SAFETY: CPUID leaf 1 ECX bit 27 (`OSXSAVE`) was verified above, so
    // `XGETBV` is enabled.
    (unsafe { core::arch::x86_64::_xgetbv(0) } & 0x6) == 0x6
}

/// Build the 256-byte AVX-format Htable (H^1..H^8 at 0x00..0x70, Karatsuba
/// salts at 0x20/0x50/0x80, 0xc0 bytes written) exactly as CRYPTO_gcm128_init
/// does when gcm_get_funcs picks the AVX path: H is byte-swapped per qword
/// before the assembly sees it. The aesni-gcm stitch reads its six H keys and
/// three salts from this layout, so the shorter clmul table (which only holds
/// H^1..H^4 and zeroes the rest) must not be handed to it.
#[cfg(crown_x86_64_asm)]
pub(crate) fn init_avx_htable(h: &[u8; GCM_BLOCK_SIZE]) -> [u8; 256] {
    assert!(
        ghash_avx_supported(),
        "AVX+PCLMULQDQ required for init_avx_htable"
    );
    let mut htable = [0u8; 256];
    let mut h_swapped = [0u8; GCM_BLOCK_SIZE];
    for i in 0..8 {
        h_swapped[i] = h[7 - i];
        h_swapped[8 + i] = h[15 - i];
    }
    // SAFETY: `htable` is 256 bytes, `h_swapped` is 16 bytes, and AVX +
    // PCLMULQDQ + OS YMM support was verified above.
    unsafe { crown_asm_gcm_init_avx(htable.as_mut_ptr(), h_swapped.as_ptr()) };
    htable
}

/// Build the 256-byte PMULL Htable (H^1..H^8, 0xc0 bytes written) into
/// `htable`, mirroring the `ginit` call of `CRYPTO_gcm128_init`. `h_swapped`
/// is H byte-swapped per qword — the form `ctx->H.u` holds, and the form
/// `gcm_init_v8` consumes.
#[cfg(crown_aarch64_asm)]
pub(crate) fn init_v8_htable_into(htable: &mut [u8; 256], h_swapped: &[u8; GCM_BLOCK_SIZE]) {
    assert!(ghash_pmull_supported(), "ARMv8 PMULL required");
    // SAFETY: `htable` is 256 bytes, `h_swapped` is 16 bytes, and PMULL
    // support was verified above.
    unsafe { crown_asm_gcm_init_v8(htable.as_mut_ptr(), h_swapped.as_ptr()) };
}

/// GHASH over the assembly bodies. Only complete blocks are passed to the
/// assembly, mirroring OpenSSL's gcm128.c which zero-pads partial blocks in
/// C.
#[allow(dead_code)] // kept for parity with ghash_absorb
pub(crate) fn ghash(out: &mut [u8; GCM_BLOCK_SIZE], h: &[u8; GCM_BLOCK_SIZE], inputs: &[&[u8]]) {
    let mut state = [0u8; GCM_BLOCK_SIZE];
    ghash_absorb(&mut state, h, inputs);
    *out = state;
}

/// The riscv64 GHASH tiers, in the order `gcm_get_funcs` tries them
/// (`GHASH_ASM_RV64I` in crypto/modes/gcm128.c). Each tier has its own
/// Htable format, so the init and the ghash body always come from the same
/// module.
#[cfg(crown_riscv64_asm)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum RiscvGhashTier {
    /// `RISCV_HAS_ZVKG() && riscv_vlen() >= 128`.
    Zvkg { zvkb: bool },
    /// `RISCV_HAS_ZVKB() && RISCV_HAS_ZVBC() && riscv_vlen() >= 128`.
    ZvkbZvbc,
    /// `RISCV_HAS_ZBC()`; `Zbb`/`Zbkb` only speed up the table build.
    Zbc { zbb: bool, zbkb: bool },
}

/// The riscv64 GHASH tier this CPU gets, if any.
#[cfg(crown_riscv64_asm)]
pub(crate) fn riscv_ghash_tier() -> Option<RiscvGhashTier> {
    use crate::utils::cpuid::{
        riscv_vlen, riscvcap, RISCV_ZBB, RISCV_ZBC, RISCV_ZBKB, RISCV_ZVBC, RISCV_ZVKG,
    };
    let cap = riscvcap();
    if cap & RISCV_ZVKG != 0 && riscv_vlen() >= 128 {
        Some(RiscvGhashTier::Zvkg {
            zvkb: crate::utils::cpuid::has_zvkb(),
        })
    } else if crate::utils::cpuid::has_zvkb() && cap & RISCV_ZVBC != 0 && riscv_vlen() >= 128 {
        Some(RiscvGhashTier::ZvkbZvbc)
    } else if cap & RISCV_ZBC != 0 {
        Some(RiscvGhashTier::Zbc {
            zbb: cap & RISCV_ZBB != 0,
            zbkb: cap & RISCV_ZBKB != 0,
        })
    } else {
        None
    }
}

/// Build the 256-byte Htable for `tier` from H in the byte-swapped form
/// `CRYPTO_gcm128_init` stores in `ctx->H.u` (all three riscv64 init routines
/// consume it without a swap of their own, like `gcm_init_v8`).
#[cfg(crown_riscv64_asm)]
fn riscv_init_htable(tier: RiscvGhashTier, h_swapped: &[u8; GCM_BLOCK_SIZE]) -> [u8; 256] {
    let mut htable = [0u8; 256];
    // SAFETY: `htable` is 256 bytes, `h_swapped` is 16 bytes, and `tier` was
    // selected from `riscv_ghash_tier()` confirming the required extensions.
    unsafe {
        match tier {
            RiscvGhashTier::Zvkg { zvkb: true } => {
                crown_asm_gcm_init_rv64i_zvkg_zvkb(htable.as_mut_ptr(), h_swapped.as_ptr())
            }
            RiscvGhashTier::Zvkg { zvkb: false } => {
                crown_asm_gcm_init_rv64i_zvkg(htable.as_mut_ptr(), h_swapped.as_ptr())
            }
            RiscvGhashTier::ZvkbZvbc => {
                crown_asm_gcm_init_rv64i_zvkb_zvbc(htable.as_mut_ptr(), h_swapped.as_ptr())
            }
            RiscvGhashTier::Zbc { zbkb: true, .. } => {
                crown_asm_gcm_init_rv64i_zbc__zbkb(htable.as_mut_ptr(), h_swapped.as_ptr())
            }
            RiscvGhashTier::Zbc { zbb: true, .. } => {
                crown_asm_gcm_init_rv64i_zbc__zbb(htable.as_mut_ptr(), h_swapped.as_ptr())
            }
            RiscvGhashTier::Zbc { .. } => {
                crown_asm_gcm_init_rv64i_zbc(htable.as_mut_ptr(), h_swapped.as_ptr())
            }
        }
    }
    htable
}

/// GHASH `len` bytes (a non-zero multiple of 16) through the tier's body.
#[cfg(crown_riscv64_asm)]
fn riscv_ghash_blocks(
    tier: RiscvGhashTier,
    xi: &mut [u8; GCM_BLOCK_SIZE],
    htable: &[u8; 256],
    inp: &[u8],
    len: usize,
) {
    debug_assert!(len >= 16 && len.is_multiple_of(16) && inp.len() >= len);
    // SAFETY: `xi` is 16 bytes, `htable` is the 256-byte table produced for
    // `tier`, `inp` has at least `len` readable bytes (a non-zero multiple of
    // 16), and `tier` confirms CPU extension support.
    unsafe {
        match tier {
            RiscvGhashTier::Zvkg { .. } => {
                crown_asm_gcm_ghash_rv64i_zvkg(xi.as_mut_ptr(), htable.as_ptr(), inp.as_ptr(), len)
            }
            RiscvGhashTier::ZvkbZvbc => crown_asm_gcm_ghash_rv64i_zvkb_zvbc(
                xi.as_mut_ptr(),
                htable.as_ptr(),
                inp.as_ptr(),
                len,
            ),
            RiscvGhashTier::Zbc { zbkb: true, .. } => crown_asm_gcm_ghash_rv64i_zbc__zbkb(
                xi.as_mut_ptr(),
                htable.as_ptr(),
                inp.as_ptr(),
                len,
            ),
            RiscvGhashTier::Zbc { .. } => {
                crown_asm_gcm_ghash_rv64i_zbc(xi.as_mut_ptr(), htable.as_ptr(), inp.as_ptr(), len)
            }
        }
    }
}

/// Build the 256-byte Htable in the Zvkg format, the one
/// `rv64i_zvkb_zvkg_zvkned_aes_gcm_*` reads from the `GCM128_CONTEXT` layout
/// (Xi, H, Htable) that `aead::gcm::riscv64` mirrors. The caller must have
/// checked that `RISCV_HAS_ZVKG()` holds -- [`riscv_ghash_tier`] being
/// `Zvkg` is that check.
#[cfg(crown_riscv64_asm)]
pub(crate) fn init_zvkg_htable_into(htable: &mut [u8; 256], h_swapped: &[u8; GCM_BLOCK_SIZE]) {
    assert!(
        matches!(riscv_ghash_tier(), Some(RiscvGhashTier::Zvkg { .. })),
        "RISC-V Zvkg required"
    );
    // SAFETY: `htable` is 256 bytes, `h_swapped` is 16 bytes, and Zvkg +
    // VLEN >= 128 was verified above.
    unsafe { crown_asm_gcm_init_rv64i_zvkg(htable.as_mut_ptr(), h_swapped.as_ptr()) };
}

/// GHASH continuing from `state`. Accumulates into `xi`; prefers the AVX
/// 8x body (gcm_ghash_avx over the AVX Htable) when the CPU allows it, the
/// PMULL body (gcm_ghash_v8) on aarch64, and the Zvkg/Zvbc/Zbc bodies on
/// riscv64. Falls back to the portable constant-time GHASH when hardware
/// carryless multiplication is absent.
pub(crate) fn ghash_absorb(
    state: &mut [u8; GCM_BLOCK_SIZE],
    h: &[u8; GCM_BLOCK_SIZE],
    inputs: &[&[u8]],
) {
    #[cfg(crown_aarch64_asm)]
    {
        if !ghash_pmull_supported() {
            crate::block::aes::ghash::generic_ghash_absorb(state, h, inputs);
            return;
        }
        // CRYPTO_gcm128_init stores H byte-swapped per qword (`ctx->H.u`) and
        // gcm_init_v8 consumes it without a swap of its own; Xi on the other
        // hand is read and written in raw byte order.
        let mut h_swapped = [0u8; GCM_BLOCK_SIZE];
        for i in 0..8 {
            h_swapped[i] = h[7 - i];
            h_swapped[8 + i] = h[15 - i];
        }
        let mut htable = [0u8; 256];
        // SAFETY: `htable` is 256 bytes, `h_swapped` is 16 bytes, and PMULL
        // support was verified above.
        unsafe { crown_asm_gcm_init_v8(htable.as_mut_ptr(), h_swapped.as_ptr()) };

        let mut xi = *state;
        for input in inputs {
            let full = input.len() & !15;
            if full >= 16 {
                // SAFETY: `xi` is 16 bytes, `htable` was initialized by
                // `gcm_init_v8`, `input` has at least `full` bytes (a non-zero
                // multiple of 16), and PMULL is supported.
                unsafe {
                    crown_asm_gcm_ghash_v8(xi.as_mut_ptr(), htable.as_ptr(), input.as_ptr(), full);
                }
            }

            let tail = &input[full..];
            if !tail.is_empty() {
                let mut block = [0u8; GCM_BLOCK_SIZE];
                block[..tail.len()].copy_from_slice(tail);
                // SAFETY: `xi` and `block` are 16 bytes, `htable` is valid,
                // and PMULL is supported.
                unsafe {
                    crown_asm_gcm_ghash_v8(xi.as_mut_ptr(), htable.as_ptr(), block.as_ptr(), 16);
                }
            }
        }

        *state = xi;
    }

    #[cfg(crown_riscv64_asm)]
    {
        if let Some(tier) = riscv_ghash_tier() {
            let mut h_swapped = [0u8; GCM_BLOCK_SIZE];
            for i in 0..8 {
                h_swapped[i] = h[7 - i];
                h_swapped[8 + i] = h[15 - i];
            }
            let htable = riscv_init_htable(tier, &h_swapped);

            let mut xi = *state;
            for input in inputs {
                let full = input.len() & !15;
                if full >= 16 {
                    riscv_ghash_blocks(tier, &mut xi, &htable, input, full);
                }

                let tail = &input[full..];
                if !tail.is_empty() {
                    let mut block = [0u8; GCM_BLOCK_SIZE];
                    block[..tail.len()].copy_from_slice(tail);
                    riscv_ghash_blocks(tier, &mut xi, &htable, &block, 16);
                }
            }

            *state = xi;
        } else {
            crate::block::aes::ghash::generic_ghash_absorb(state, h, inputs);
        }
    }

    #[cfg(crown_x86_64_asm)]
    {
        if !ghash_clmul_supported() {
            crate::block::aes::ghash::generic_ghash_absorb(state, h, inputs);
            return;
        }

        // Mirror CRYPTO_gcm128_init: H is byte-swapped per qword before the
        // x86_64 assembly sees it.
        let mut h_swapped = [0u8; GCM_BLOCK_SIZE];
        for i in 0..8 {
            h_swapped[i] = h[7 - i];
            h_swapped[8 + i] = h[15 - i];
        }

        let mut xi = *state;

        if ghash_avx_supported() {
            // gcm_init_avx writes the 256-byte AVX table (H^1..H^8 + salts).
            let htable = init_avx_htable(h);
            for input in inputs {
                let full = input.len() & !15;
                if full >= 16 {
                    // SAFETY: `xi` is 16 bytes, `htable` is the 256-byte AVX
                    // table, `input` has at least `full` bytes (non-zero
                    // multiple of 16), and AVX+PCLMULQDQ was verified above.
                    unsafe {
                        crown_asm_gcm_ghash_avx(
                            xi.as_mut_ptr(),
                            htable.as_ptr(),
                            input.as_ptr(),
                            full,
                        );
                    }
                }
                let tail = &input[full..];
                if !tail.is_empty() {
                    let mut block = [0u8; GCM_BLOCK_SIZE];
                    block[..tail.len()].copy_from_slice(tail);
                    // SAFETY: `xi` and `block` are 16 bytes, `htable` is valid,
                    // and AVX+PCLMULQDQ was verified above.
                    unsafe {
                        crown_asm_gcm_ghash_avx(
                            xi.as_mut_ptr(),
                            htable.as_ptr(),
                            block.as_ptr(),
                            16,
                        );
                    }
                }
            }
            *state = xi;
            return;
        }

        // gcm_init_clmul stores H^1..H^4 plus two Karatsuba salts (0x60 bytes).
        let mut htable = [0u8; 96];
        // SAFETY: `htable` is 96 bytes, `h_swapped` is 16 bytes, and PCLMULQDQ
        // support was verified above via `ghash_clmul_supported()`.
        unsafe { crown_asm_gcm_init_clmul(htable.as_mut_ptr(), h_swapped.as_ptr()) };
        for input in inputs {
            let full = input.len() & !15;
            if full >= 16 {
                // SAFETY: `xi` is 16 bytes, `htable` was initialized by
                // `gcm_init_clmul`, `input` has at least `full` bytes (non-zero
                // multiple of 16), and PCLMULQDQ was verified above.
                unsafe {
                    crown_asm_gcm_ghash_clmul(
                        xi.as_mut_ptr(),
                        htable.as_ptr(),
                        input.as_ptr(),
                        full,
                    );
                }
            }

            let tail = &input[full..];
            if !tail.is_empty() {
                let mut block = [0u8; GCM_BLOCK_SIZE];
                block[..tail.len()].copy_from_slice(tail);
                // SAFETY: `xi` and `block` are 16 bytes, `htable` is valid,
                // and PCLMULQDQ was verified above.
                unsafe {
                    crown_asm_gcm_ghash_clmul(xi.as_mut_ptr(), htable.as_ptr(), block.as_ptr(), 16);
                }
            }
        }

        *state = xi;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::aes::ghash::generic_ghash;

    /// The hardware GHASH (gcm_ghash_avx on x86_64, gcm_ghash_v8 on aarch64,
    /// Zvkg/Zvbc/Zbc on riscv64) must match the portable GHASH for every
    /// length class the bodies special-case: <16, 16..128 short path,
    /// 128..256 tail-after-prologue, and full multi-block loop iterations.
    #[test]
    fn ghash_avx_matches_generic() {
        #[cfg(crown_x86_64_asm)]
        if !ghash_avx_supported() {
            return;
        }
        #[cfg(crown_aarch64_asm)]
        if !ghash_pmull_supported() {
            return;
        }
        #[cfg(crown_riscv64_asm)]
        if riscv_ghash_tier().is_none() {
            return;
        }
        let h = [
            0x66, 0xe9, 0x4b, 0xd4, 0xef, 0x8a, 0x2c, 0x3b, 0x88, 0x4c, 0xfa, 0x59, 0xca, 0x34,
            0x2b, 0x2e,
        ];
        // known GHASH test vector (NIST GCM spec, H above / empty data)
        let mut expect = [0u8; 16];
        generic_ghash(&mut expect, &h, &[]);

        let mut got = [0u8; 16];
        ghash_absorb(&mut got, &h, &[]);
        assert_eq!(got, expect, "empty");

        let mut data_buf = [0u8; 1024];
        for (i, b) in data_buf.iter_mut().enumerate() {
            *b = (i * 17 + 3) as u8;
        }
        for &len in &[
            1usize, 15, 16, 17, 31, 32, 48, 64, 80, 96, 112, 127, 128, 129, 144, 160, 192, 200,
            255, 256, 257, 300, 384, 512, 1024,
        ] {
            let data = &data_buf[..len];
            let mut expect = [0u8; 16];
            generic_ghash(&mut expect, &h, &[data]);

            let mut got = [0u8; 16];
            ghash_absorb(&mut got, &h, &[data]);
            assert_eq!(got, expect, "single slice len={len}");

            // multi-slice absorb must match generic with the same slices
            // (each slice is zero-padded independently, so this is *not*
            // the same as a one-shot over the concatenation).
            if len > 1 {
                let (a, b) = data.split_at(len / 2);
                let mut expect2 = [0u8; 16];
                generic_ghash(&mut expect2, &h, &[a, b]);
                let mut got2 = [0u8; 16];
                ghash_absorb(&mut got2, &h, &[a, b]);
                assert_eq!(got2, expect2, "split len={len}");
            }
        }

        // chained absorb (AAD -> data) equals one-shot over the concatenation
        let aad = b"header-aad";
        let msg: [u8; 200] = core::array::from_fn(|i| i as u8);
        let mut chained = [0u8; 16];
        ghash_absorb(&mut chained, &h, &[aad]);
        ghash_absorb(&mut chained, &h, &[&msg]);
        let mut expect = [0u8; 16];
        generic_ghash(&mut expect, &h, &[aad, &msg]);
        assert_eq!(chained, expect, "chained absorb");
    }
}
