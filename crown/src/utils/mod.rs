#[cfg(any(
    all(feature = "asm", target_arch = "x86_64"),
    crown_aarch64_asm,
    crown_riscv64_asm
))]
pub mod cpuid;
pub mod subtle;

pub(crate) fn copy(dst: &mut [u8], src: &[u8]) -> usize {
    let len = dst.len().min(src.len());
    dst[..len].copy_from_slice(&src[..len]);
    len
}
