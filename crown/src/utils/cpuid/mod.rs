//! CPU feature detection for the assembly dispatch.
//!
//! x86_64 reads the `crown_asm_OPENSSL_ia32cap_P` flags that the cpuid assembly
//! fills from `.init_array` at load time (with lazy fallback on first query).
//! aarch64 reads the Linux HWCAP words into `crown_asm_OPENSSL_armcap_P` (see
//! `armcap`), the global the aarch64 assembly modules test at their entry
//! points. riscv64 reads `riscv_hwprobe` (see `riscvcap`) into a capability
//! word of its own; its assembly does not self-dispatch, so the query answers
//! the dispatch sites directly.

#[cfg(crown_x86_64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/utils/cpuid/x86_64.s"
    )),
    options(att_syntax)
);

#[cfg(crown_x86_64_asm)]
extern "C" {
    static crown_asm_OPENSSL_ia32cap_P: [core::sync::atomic::AtomicU32; 10];
    fn crown_asm_OPENSSL_ia32_cpuid(out: *mut u32) -> u64;
}

/// Initialization state for `crown_asm_OPENSSL_ia32cap_P`:
/// `0` = uninitialized, `1` = initializing, `2` = ready.
#[cfg(crown_x86_64_asm)]
static INIT_STATE: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

/// Returns the CPU feature flags collected by `crown_asm_OPENSSL_cpuid_setup`,
/// or `0` if `index >= 10`.
#[cfg(crown_x86_64_asm)]
pub(crate) fn ia32cap(index: usize) -> u32 {
    use core::sync::atomic::Ordering;

    if index >= 10 {
        return 0;
    }
    if INIT_STATE.load(Ordering::Acquire) != 2 {
        crown_asm_OPENSSL_cpuid_setup();
    }
    // SAFETY: `crown_asm_OPENSSL_ia32cap_P` is the 40-byte `.comm` array
    // defined in `asm/utils/cpuid/x86_64.s` (layout-identical to
    // `[AtomicU32; 10]`), `INIT_STATE == 2` was observed with `Acquire`, and
    // `index < 10` is bounds-checked above.
    unsafe { crown_asm_OPENSSL_ia32cap_P[index].load(Ordering::Acquire) }
}

/// Called from `.init_array` emitted by `asm/utils/cpuid/x86_64.s`, mirroring
/// OpenSSL's `OPENSSL_cpuid_setup`: populates `crown_asm_OPENSSL_ia32cap_P`
/// with the CPU feature flags. The `OPENSSL_ia32CAP` environment override is
/// not supported.
#[cfg(crown_x86_64_asm)]
#[no_mangle]
extern "C" fn crown_asm_OPENSSL_cpuid_setup() {
    use core::sync::atomic::Ordering;

    if INIT_STATE.load(Ordering::Acquire) == 2 {
        return;
    }

    if INIT_STATE
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let mut buf = [0u32; 10];
        // SAFETY: `buf` is a 10-element (40-byte) aligned stack buffer matching
        // the `OPENSSL_ia32cap_P` layout expected by `crown_asm_OPENSSL_ia32_cpuid`.
        let vec = unsafe { crown_asm_OPENSSL_ia32_cpuid(buf.as_mut_ptr()) };
        buf[0] = vec as u32;
        buf[1] = (vec >> 32) as u32;

        // SAFETY: `crown_asm_OPENSSL_ia32cap_P` is the 40-byte `.comm` array
        // defined in `asm/utils/cpuid/x86_64.s` (layout-identical to
        // `[AtomicU32; 10]`). Only the thread holding `INIT_STATE == 1` writes
        // it, publishing via atomic `Release` stores before `INIT_STATE = 2`.
        unsafe {
            for (slot, &val) in crown_asm_OPENSSL_ia32cap_P.iter().zip(buf.iter()) {
                slot.store(val, Ordering::Release);
            }
        }
        INIT_STATE.store(2, Ordering::Release);
    } else {
        while INIT_STATE.load(Ordering::Acquire) != 2 {
            core::hint::spin_loop();
        }
    }
}

/// aarch64 capability detection (crypto/armcap.c). The `crown_aarch64_asm`
/// cfg (crown/build.rs) already covers the `asm` feature and the ELF targets
/// whose assembler accepts the perlasm output.
#[cfg(crown_aarch64_asm)]
mod armcap;

#[cfg(crown_aarch64_asm)]
pub(crate) use armcap::*;

/// riscv64 capability detection (crypto/riscvcap.c). The `crown_riscv64_asm`
/// cfg (crown/build.rs) already covers the `asm` feature and the ELF targets
/// whose assembler accepts the perlasm output.
#[cfg(crown_riscv64_asm)]
mod riscvcap;

#[cfg(crown_riscv64_asm)]
pub(crate) use riscvcap::*;
