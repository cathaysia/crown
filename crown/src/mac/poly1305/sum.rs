#[allow(dead_code)]
mod generic;
#[cfg(test)]
pub(super) use generic::sum_generic;

#[cfg(any(crown_x86_64_asm, crown_aarch64_asm))]
mod asm;

#[cfg(any(
    all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
    all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
))]
mod intrinsics;

#[cfg(any(crown_x86_64_asm, crown_aarch64_asm))]
pub(crate) type Mac = asm::MacAsm;
#[cfg(any(
    all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
    all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
))]
pub(crate) type Mac = intrinsics::MacIntrinsics;
#[cfg(not(any(
    crown_x86_64_asm,
    crown_aarch64_asm,
    all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
    all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
)))]
pub(crate) type Mac = generic::MacGeneric;
