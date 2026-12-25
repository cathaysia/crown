mod generic;
pub use generic::*;

#[cfg(any(crown_x86_64_asm, crown_aarch64_asm))]
mod asm;
#[cfg(any(crown_x86_64_asm, crown_aarch64_asm))]
pub use asm::*;

#[cfg(any(crown_x86_64_asm, crown_aarch64_asm))]
pub(crate) type Mac = MacAsm;
#[cfg(not(any(crown_x86_64_asm, crown_aarch64_asm)))]
pub(crate) type Mac = MacGeneric;
