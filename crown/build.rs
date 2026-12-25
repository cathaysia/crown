fn main() {
    println!("cargo::rerun-if-changed=build.rs");

    // The x86_64, aarch64, and riscv64 assembly modules are frozen output of
    // the OpenSSL perlasm scripts, so they are only offered on targets whose
    // assembler and ABI accept them.
    //
    // In particular, crown/asm/**/x86_64.s uses ELF directives (.type, .size,
    // .section .rodata, .note.gnu.property) and the System V AMD64 calling
    // convention, so x86_64 assembly is restricted to ELF + SysV AMD64 OSes
    // (falling back cleanly to pure-Rust constant-time code on Windows COFF /
    // Win64 ABI and macOS Mach-O x86_64).
    //
    // These cfgs keep the module gates readable; see
    // scripts/gen-aarch64-asm.py and scripts/gen-riscv64-asm.py.
    println!("cargo::rustc-check-cfg=cfg(crown_x86_64_asm)");
    println!("cargo::rustc-check-cfg=cfg(crown_aarch64_asm)");
    println!("cargo::rustc-check-cfg=cfg(crown_riscv64_asm)");
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let asm = std::env::var("CARGO_FEATURE_ASM").is_ok();
    if asm
        && arch == "x86_64"
        && matches!(
            os.as_str(),
            "linux" | "android" | "freebsd" | "netbsd" | "openbsd" | "dragonfly"
        )
    {
        println!("cargo::rustc-cfg=crown_x86_64_asm");
    }
    if asm && arch == "aarch64" && (os == "linux" || os == "android") {
        println!("cargo::rustc-cfg=crown_aarch64_asm");
    }
    if asm && arch == "riscv64" && (os == "linux" || os == "android") {
        println!("cargo::rustc-cfg=crown_riscv64_asm");
    }
}
