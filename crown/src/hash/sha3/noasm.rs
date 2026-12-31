pub fn keccak_f1600(da: &mut [u8; 200]) {
    #[cfg(crown_x86_64_asm)]
    {
        super::asm::keccak_f1600(da);
    }

    #[cfg(all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)))]
    if super::intrinsics::supported() {
        super::intrinsics::keccak_f1600(da);
        return;
    }

    // x86_64 ELF always takes the assembly path above. Keeping the scalar
    // fallback out of that cfg avoids an unconditional `return` that makes
    // this call unreachable (`-D warnings`).
    #[cfg(not(crown_x86_64_asm))]
    {
        super::keccakf::keccak_f1600_generic(da);
    }
}
