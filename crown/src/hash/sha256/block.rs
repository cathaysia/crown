#[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
mod asm;

#[cfg(any(
    all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
    all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
))]
mod intrinsics;

use super::Sha256Core;

pub(super) fn block<const N: usize, const IS_224: bool>(d: &mut Sha256Core<N, IS_224>, p: &[u8]) {
    #[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
    {
        // riscv64 has only the vector body, so a CPU without Zvkb/Zvknha/b
        // or with VLEN < 128 stays on the portable implementation, exactly
        // like the `sha_riscv.c` wrapper.
        #[cfg(crown_riscv64_asm)]
        if !asm::supported() {
            super::generic::block_generic(d, p);
            return;
        }
        asm::block(d, p);
    }

    #[cfg(not(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm)))]
    {
        #[cfg(any(
            all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
            all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
        ))]
        if intrinsics::supported() {
            intrinsics::block(&mut d.h, p);
            return;
        }
        super::generic::block_generic(d, p);
    }
}
