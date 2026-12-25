pub fn keccak_f1600(da: &mut [u8; 200]) {
    #[cfg(crown_x86_64_asm)]
    {
        super::asm::keccak_f1600(da);
    }

    #[cfg(not(crown_x86_64_asm))]
    {
        super::keccakf::keccak_f1600_generic(da);
    }
}
