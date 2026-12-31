//! Poly1305 assembly implementation.
//!
//! The OpenSSL poly1305-x86_64.pl module exports the IALU
//! `poly1305_init`/`poly1305_blocks`/`poly1305_emit` trio plus AVX, AVX2 and
//! AVX512F+VL+BW (VPMADD52) block functions; poly1305-armv8.pl exports the
//! same trio plus NEON block/emit pairs. In both modules `poly1305_init`
//! fills the function table handed to it with the best available pair and
//! returns 1; a return of 0 means no accelerated path is available and the
//! scalar entry points must be kept, exactly as `crypto/poly1305/poly1305.c`
//! does.

use zeroize::Zeroize;

#[cfg(crown_x86_64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/mac/poly1305/x86_64.s"
    )),
    // The AVX512 body carries EVEX write-mask operands like `{%k2}`, which
    // the default `global_asm!` template syntax reads as substitution braces.
    options(att_syntax, raw)
);

#[cfg(crown_aarch64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/mac/poly1305/aarch64.s"
    )),
    // The aarch64 operands carry `{v0.16b}`-style lane braces.
    options(raw)
);

extern "C" {
    /// Returns non-zero when it filled `func_table` with a faster pair.
    fn crown_asm_poly1305_init(ctx: *mut u64, key: *const u8, func_table: *mut u64) -> u64;
    fn crown_asm_poly1305_blocks(ctx: *mut u64, inp: *const u8, len: usize, padbit: u64);
    fn crown_asm_poly1305_emit(ctx: *const u64, mac: *mut u8, nonce: *const u8);
}

/// `func` in `struct poly1305_context`: the dispatch table filled by
/// `crown_asm_poly1305_init`.
#[repr(C)]
#[derive(Clone, Copy)]
struct FuncTable {
    blocks: unsafe extern "C" fn(*mut u64, *const u8, usize, u64),
    emit: unsafe extern "C" fn(*const u64, *mut u8, *const u8),
}

const TAG_SIZE: usize = 16;

/// `POLY1305_OPAQUE_SIZE`: the assembly keeps h/r/s at offsets 0..72, the
/// x86_64 base-2^44 path writes the lazily precomputed powers up to offset
/// 160 and the aarch64 path stores its powers up to offset 128.
const CTX_WORDS: usize = 24;

/// Poly1305 MAC backed by the OpenSSL assembly routines.
///
/// The context layout is the opaque area expected by the assembly (it is
/// accessed with unaligned moves only, so `[u64; 24]` matches the upstream
/// `double opaque[24]`).
#[derive(Clone, Copy)]
pub struct MacAsm {
    ctx: [u64; CTX_WORDS],
    func: FuncTable,
    s: [u8; TAG_SIZE],
    buf: [u8; TAG_SIZE],
    used: usize,
}

impl MacAsm {
    pub fn new(key: &[u8; 32]) -> Self {
        // The aarch64 `poly1305_init` picks its NEON pair from
        // crown_asm_OPENSSL_armcap_P, so the capability word must be published
        // first.
        #[cfg(crown_aarch64_asm)]
        crate::utils::cpuid::armcap();
        #[cfg(crown_x86_64_asm)]
        let _ = crate::utils::cpuid::ia32cap(0);

        let mut ctx = [0u64; CTX_WORDS];
        // Seeded with the scalar pair, which `poly1305_init` overwrites when
        // an accelerated one is available (it returns 0 without touching the
        // table otherwise).
        let mut func = FuncTable {
            blocks: crown_asm_poly1305_blocks,
            emit: crown_asm_poly1305_emit,
        };
        // SAFETY: `ctx` is a 192-byte opaque buffer (`[u64; 24]`), `key` is
        // 32 bytes, `func` is a `#[repr(C)]` two-function-pointer table
        // matching OpenSSL's `poly1305_context::func`, and CPU capabilities
        // are initialized.
        unsafe {
            crown_asm_poly1305_init(
                ctx.as_mut_ptr(),
                key.as_ptr(),
                (&mut func as *mut FuncTable).cast(),
            );
        }

        let mut s = [0u8; TAG_SIZE];
        s.copy_from_slice(&key[16..32]);

        Self {
            ctx,
            func,
            s,
            buf: [0; TAG_SIZE],
            used: 0,
        }
    }

    pub fn write(&mut self, mut p: &[u8]) -> usize {
        let total = p.len();

        if self.used > 0 {
            let want = (TAG_SIZE - self.used).min(p.len());
            self.buf[self.used..self.used + want].copy_from_slice(&p[..want]);
            self.used += want;
            p = &p[want..];

            if self.used == TAG_SIZE {
                // SAFETY: `self.ctx` was initialized by `crown_asm_poly1305_init`,
                // `self.func.blocks` is a compatible handler for this CPU, and
                // `self.buf` holds exactly `TAG_SIZE` (16) bytes.
                unsafe {
                    (self.func.blocks)(self.ctx.as_mut_ptr(), self.buf.as_ptr(), TAG_SIZE, 1);
                }
                self.used = 0;
            }
        }

        let full = p.len() & !15;
        if full > 0 {
            // SAFETY: `self.ctx` and `self.func.blocks` were initialized by
            // `crown_asm_poly1305_init`, and `p` has at least `full` bytes
            // (a non-zero multiple of 16).
            unsafe {
                (self.func.blocks)(self.ctx.as_mut_ptr(), p.as_ptr(), full, 1);
            }
            p = &p[full..];
        }

        if !p.is_empty() {
            self.buf[..p.len()].copy_from_slice(p);
            self.used = p.len();
        }

        total
    }

    pub fn sum(&self) -> [u8; TAG_SIZE] {
        let mut ctx = self.ctx;

        if self.used > 0 {
            let mut block = [0u8; TAG_SIZE];
            block[..self.used].copy_from_slice(&self.buf[..self.used]);
            block[self.used] = 1;
            // SAFETY: `ctx` is a valid copy of the initialized Poly1305 state,
            // and `block` is a 16-byte padded final block (`padbit = 0`).
            unsafe {
                (self.func.blocks)(ctx.as_mut_ptr(), block.as_ptr(), TAG_SIZE, 0);
            }
            block.zeroize();
        }

        let mut tag = [0u8; TAG_SIZE];
        // SAFETY: `ctx` is a valid Poly1305 state, `tag` is 16 writable bytes,
        // and `self.s` is the 16-byte nonce/key half.
        unsafe {
            (self.func.emit)(ctx.as_ptr(), tag.as_mut_ptr(), self.s.as_ptr());
        }
        ctx.zeroize();
        tag
    }
}
