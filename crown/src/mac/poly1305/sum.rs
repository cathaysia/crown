mod generic;
pub use generic::*;

#[cfg(any(crown_x86_64_asm, crown_aarch64_asm))]
mod asm;
#[cfg(any(crown_x86_64_asm, crown_aarch64_asm))]
pub use asm::*;

#[cfg(any(
    all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
    all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
))]
mod intrinsics;

#[cfg(any(crown_x86_64_asm, crown_aarch64_asm))]
pub(crate) type Mac = MacAsm;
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
pub(crate) type Mac = MacGeneric;
