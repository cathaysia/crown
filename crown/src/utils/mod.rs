#[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
pub mod cpuid;
pub mod subtle;

pub(crate) fn copy(dst: &mut [u8], src: &[u8]) -> usize {
    let len = dst.len().min(src.len());
    dst[..len].copy_from_slice(&src[..len]);
    len
}
