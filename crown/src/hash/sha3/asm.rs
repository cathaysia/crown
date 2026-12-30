//! Keccak-1600 assembly implementation.
//!
//! The x86_64 module exports a bare `KeccakF1600` plus the fused
//! `SHA3_absorb`/`SHA3_squeeze`; the aarch64 module exports only the fused
//! pair (the single-permutation paths stay with the portable implementation
//! there). The ARMv8.2 crypto-extension bodies (`*_cext`) are used exactly
//! where `sha3_prov.c` uses them: behind `ARMV8_HAVE_SHA3_AND_WORTH_USING`.

#[cfg(crown_x86_64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/hash/sha3/x86_64.s"
    )),
    options(att_syntax)
);

#[cfg(crown_aarch64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/hash/sha3/aarch64.s"
    )),
    // The aarch64 operands carry `{v0.16b}`-style lane braces.
    options(raw)
);

extern "C" {
    /// Assembly function for the Keccak-f[1600] permutation (x86_64)
    #[cfg(crown_x86_64_asm)]
    fn crown_asm_KeccakF1600(state: *mut u8);

    /// XOR whole rate-sized blocks into the state and permute after each of
    /// them; returns the trailing bytes that did not fill a block.
    fn crown_asm_SHA3_absorb(state: *mut u8, inp: *const u8, len: usize, rate: usize) -> usize;

    /// Copy `len` bytes (a multiple of `rate`) out of the state, permuting
    /// between blocks. `next` must be 0: the caller hands over a state that
    /// was just permuted.
    fn crown_asm_SHA3_squeeze(state: *mut u8, out: *mut u8, len: usize, rate: usize, next: i32);

    /// ARMv8.2 SHA3 crypto-extension body of [`crown_asm_SHA3_absorb`].
    #[cfg(crown_aarch64_asm)]
    fn crown_asm_SHA3_absorb_cext(state: *mut u8, inp: *const u8, len: usize, rate: usize)
        -> usize;
}

/// Permute the Keccak state using the x86_64 assembly implementation.
#[cfg(crown_x86_64_asm)]
pub fn keccak_f1600(da: &mut [u8; 200]) {
    // SAFETY: `da` is a 200-byte mutable Keccak-f[1600] state array as
    // required by `crown_asm_KeccakF1600`.
    unsafe {
        crown_asm_KeccakF1600(da.as_mut_ptr());
    }
}

/// Absorb whole blocks of `inp` and permute, like `SHA3_absorb` of
/// `crypto/sha/keccak1600.c`. The state must be block-aligned (nothing of the
/// current block absorbed yet); `inp` must hold at least one full block. The
/// returned remainder is left to the caller, which buffers it in the state.
pub fn absorb(state: &mut [u8; 200], inp: &[u8], rate: usize) -> usize {
    assert!(
        rate > 0 && rate < 200 && rate.is_multiple_of(8),
        "invalid SHA3 rate: {rate}"
    );
    assert!(inp.len() >= rate, "SHA3 absorb input shorter than rate");

    #[cfg(crown_aarch64_asm)]
    {
        if crate::utils::cpuid::armcap() & crate::utils::cpuid::ARMV8_HAVE_SHA3_AND_WORTH_USING != 0
        {
            // SAFETY: `state` is 200 bytes, `rate` is a valid non-zero multiple
            // of 8 < 200, `inp` has at least `rate` bytes, and ARMv8.2 SHA3
            // support was verified via `armcap()`.
            return unsafe {
                crown_asm_SHA3_absorb_cext(state.as_mut_ptr(), inp.as_ptr(), inp.len(), rate)
            };
        }
    }

    // SAFETY: `state` is 200 bytes, `rate` is a valid non-zero multiple of 8
    // < 200, and `inp` has at least `rate` readable bytes.
    unsafe { crown_asm_SHA3_absorb(state.as_mut_ptr(), inp.as_ptr(), inp.len(), rate) }
}

/// Squeeze `out.len()` bytes (a whole multiple of `rate`) from a state that
/// was just permuted, like `SHA3_squeeze` of `crypto/sha/keccak1600.c` with
/// `next = 0`.
pub fn squeeze(state: &mut [u8; 200], out: &mut [u8], rate: usize) {
    assert!(
        rate > 0 && rate < 200 && rate.is_multiple_of(8),
        "invalid SHA3 rate: {rate}"
    );
    assert!(
        out.len().is_multiple_of(rate),
        "SHA3 squeeze output length must be a multiple of rate"
    );
    if out.is_empty() {
        return;
    }
    // SAFETY: `state` is 200 bytes, `rate` is a valid non-zero multiple of 8
    // < 200, and `out` is a non-empty multiple of `rate` writable bytes.
    unsafe { crown_asm_SHA3_squeeze(state.as_mut_ptr(), out.as_mut_ptr(), out.len(), rate, 0) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha3::keccakf::keccak_f1600_generic;

    /// The fused absorb must match the sponge's own loop: XOR each block into
    /// the leading lanes, permute, and leave the remainder to the caller.
    #[test]
    fn absorb_matches_generic_loop() {
        for rate in [168usize, 136, 104, 72, 144] {
            let mut state_asm = [0u8; 200];
            let mut state_gen = [0u8; 200];
            let msg: alloc::vec::Vec<u8> = (0..rate * 3 + 5).map(|i| (i * 7) as u8).collect();

            // asm path
            let left = absorb(&mut state_asm, &msg, rate);
            assert_eq!(left, msg.len() % rate);

            // generic path: same operations
            for chunk in msg.chunks_exact(rate) {
                for (dst, src) in state_gen.iter_mut().zip(chunk.iter()) {
                    *dst ^= *src;
                }
                keccak_f1600_generic(&mut state_gen);
            }
            assert_eq!(state_asm, state_gen, "rate={rate}");

            // and the trailing bytes are the ones the caller must absorb
            let tail = &msg[msg.len() - left..];
            assert_eq!(tail, &msg[msg.len() - left..]);
        }
    }

    /// The fused squeeze must match the sponge's loop: read a block, permute,
    /// read the next.
    #[test]
    fn squeeze_matches_generic_loop() {
        for rate in [168usize, 136, 104, 72, 144] {
            let mut state_asm = [0u8; 200];
            let mut state_gen = [0u8; 200];
            for i in 0..200 {
                state_asm[i] = (i * 13) as u8;
            }
            state_gen.copy_from_slice(&state_asm);
            keccak_f1600_generic(&mut state_asm);
            keccak_f1600_generic(&mut state_gen);

            let mut out_asm = alloc::vec![0u8; rate * 3];
            let mut out_gen = alloc::vec![0u8; rate * 3];
            squeeze(&mut state_asm, &mut out_asm, rate);

            for (i, chunk) in out_gen.chunks_mut(rate).enumerate() {
                chunk.copy_from_slice(&state_gen[..rate]);
                if i + 1 < 3 {
                    keccak_f1600_generic(&mut state_gen);
                }
            }
            // The fused routine permutes after every block but the last, so
            // the resulting states must agree as well.
            assert_eq!(out_asm, out_gen, "rate={rate}");
            assert_eq!(state_asm, state_gen, "state after squeeze, rate={rate}");
        }
    }
}
