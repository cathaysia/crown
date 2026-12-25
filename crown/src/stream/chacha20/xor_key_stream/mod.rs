mod generic;

#[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
mod asm;
