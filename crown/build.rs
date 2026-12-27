fn main() {
    println!("cargo::rerun-if-changed=build.rs");

    // The x86_64, aarch64, and riscv64 assembly modules are frozen output of
    // the OpenSSL / BoringSSL perlasm scripts, so they are only offered on
    // targets whose assembler and ABI accept them.
    //
    // In particular, crown/asm/**/x86_64.s uses ELF directives (.type, .size,
    // .section .rodata, .note.gnu.property) and the System V AMD64 calling
    // convention, so x86_64 assembly is restricted to ELF + SysV AMD64 OSes
    // (using cross-OS `core::arch` SIMD intrinsics or constant-time pure-Rust
    // code on Windows COFF / Win64 ABI and macOS Mach-O).
    //
    // Tier 1 (`feature = "asm"`, enabled by default) emits `crown_x86_64_asm`
    // and `crown_aarch64_asm` for vetted flat-buffer symmetric / hash / AEAD
    // kernels. Tier 2 (`feature = "asm-experimental"`) additionally emits
    // `crown_x86_64_asm_exp`, `crown_aarch64_asm_exp`, and `crown_riscv64_asm`
    // for variable-limb big-integer, elliptic-curve, ML-DSA NTT, SM3/SM4,
    // AVX-512 XTS, and RISC-V assembly modules.
    println!("cargo::rustc-check-cfg=cfg(crown_x86_64_asm)");
    println!("cargo::rustc-check-cfg=cfg(crown_aarch64_asm)");
    println!("cargo::rustc-check-cfg=cfg(crown_x86_64_asm_exp)");
    println!("cargo::rustc-check-cfg=cfg(crown_aarch64_asm_exp)");
    println!("cargo::rustc-check-cfg=cfg(crown_riscv64_asm)");

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let asm_exp = std::env::var("CARGO_FEATURE_ASM_EXPERIMENTAL").is_ok();
    let asm = std::env::var("CARGO_FEATURE_ASM").is_ok() || asm_exp;

    let is_x86_64_elf = arch == "x86_64"
        && matches!(
            os.as_str(),
            "linux" | "android" | "freebsd" | "netbsd" | "openbsd" | "dragonfly"
        );
    let is_aarch64_elf = arch == "aarch64" && (os == "linux" || os == "android");
    let is_riscv64_elf = arch == "riscv64" && (os == "linux" || os == "android");

    if asm && is_x86_64_elf {
        println!("cargo::rustc-cfg=crown_x86_64_asm");
    }
    if asm_exp && is_x86_64_elf {
        println!("cargo::rustc-cfg=crown_x86_64_asm_exp");
    }
    if asm && is_aarch64_elf {
        println!("cargo::rustc-cfg=crown_aarch64_asm");
    }
    if asm_exp && is_aarch64_elf {
        println!("cargo::rustc-cfg=crown_aarch64_asm_exp");
    }
    if asm_exp && is_riscv64_elf {
        println!("cargo::rustc-cfg=crown_riscv64_asm");
    }
}
