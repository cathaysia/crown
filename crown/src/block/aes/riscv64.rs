//! riscv64 AES hardware crypto implementation (`aes-riscv64-{zkn,zv*}.pl`).
//!
//! Dispatches across the RISC-V scalar and vector AES crypto extensions
//! (`cipher_aes_hw_rv64i.inc`) and falls back cleanly to the constant-time
//! bitsliced software implementation (`generic.rs`) whenever neither hardware
//! extension is present (eliminating the non-constant-time T-table assembly):
//!
//! | tier | key schedule | block | bulk |
//! |---|---|---|---|
//! | `Zvkned` (`RISCV_HAS_ZVKNED() && vlen >= 128`) | `rv64i_zvkned_set_encrypt_key` (AES-128/256), `generic::expand_fips197_le_words` (AES-192) | `rv64i_zvkned_{encrypt,decrypt}` | `rv64i_zvkned_{cbc,ecb}_*`, `rv64i_zvkb_zvkned_ctr32_*` |
//! | `Zkn` (`RISCV_HAS_ZKND_AND_ZKNE()`) | `rv64i_zkne_set_encrypt_key` / `rv64i_zknd_set_decrypt_key` | `rv64i_zk{ne,nd}_{encrypt,decrypt}` | none (portable loops) |
//! | `Software` | `BlockExpanded` (`aes_ct`) | `generic::{encrypt,decrypt}_block_generic` | none (portable loops) |
//!
//! Two upstream `Zvkned` rules are preserved:
//!
//! * `Zvkned` generates key schedules for 128/256-bit keys only; AES-192 uses
//!   the constant-time FIPS-197 schedule from [`super::generic::expand_fips197_le_words`],
//!   whose word layout matches `rv64i_zvkned_*` byte-for-byte.
//! * All `Zvkned` bodies decrypt with the *forward* schedule, so
//!   [`set_decrypt_key`] builds the same schedule as [`set_encrypt_key`] in
//!   that tier.

pub(crate) use super::key::AesKey;

/// The AES block size, the unit the CBC/ECB bulk bodies count in.
const BLOCK_SIZE: usize = 16;

#[cfg(crown_riscv64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/aes/riscv64/zkn.s"
    )),
    options(raw)
);

#[cfg(crown_riscv64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/aes/riscv64/zvkned.s"
    )),
    options(raw)
);

#[cfg(crown_riscv64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/aes/riscv64/zvkb_zvkned_ctr32.s"
    )),
    options(raw)
);

#[cfg(crown_riscv64_asm)]
core::arch::global_asm!(
    include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/asm/block/aes/riscv64/zvbb_zvkg_zvkned_xts.s"
    )),
    options(raw)
);

extern "C" {
    // aes-riscv64-zkn.pl (Zknd/Zkne scalar crypto).
    fn crown_asm_rv64i_zkne_set_encrypt_key(
        user_key: *const u8,
        bits: i32,
        key: *mut AesKey,
    ) -> i32;
    fn crown_asm_rv64i_zknd_set_decrypt_key(
        user_key: *const u8,
        bits: i32,
        key: *mut AesKey,
    ) -> i32;
    fn crown_asm_rv64i_zkne_encrypt(inp: *const u8, out: *mut u8, key: *const AesKey);
    fn crown_asm_rv64i_zknd_decrypt(inp: *const u8, out: *mut u8, key: *const AesKey);

    // aes-riscv64-zvkned.pl (Zvkned vector crypto).
    fn crown_asm_rv64i_zvkned_set_encrypt_key(
        user_key: *const u8,
        bits: i32,
        key: *mut AesKey,
    ) -> i32;
    fn crown_asm_rv64i_zvkned_set_decrypt_key(
        user_key: *const u8,
        bits: i32,
        key: *mut AesKey,
    ) -> i32;
    fn crown_asm_rv64i_zvkned_encrypt(inp: *const u8, out: *mut u8, key: *const AesKey);
    fn crown_asm_rv64i_zvkned_decrypt(inp: *const u8, out: *mut u8, key: *const AesKey);
    fn crown_asm_rv64i_zvkned_cbc_encrypt(
        inp: *const u8,
        out: *mut u8,
        len: usize,
        key: *const AesKey,
        ivec: *mut u8,
        enc: i32,
    );
    fn crown_asm_rv64i_zvkned_cbc_decrypt(
        inp: *const u8,
        out: *mut u8,
        len: usize,
        key: *const AesKey,
        ivec: *mut u8,
        enc: i32,
    );
    fn crown_asm_rv64i_zvkned_ecb_encrypt(
        inp: *const u8,
        out: *mut u8,
        len: usize,
        key: *const AesKey,
        enc: i32,
    );
    fn crown_asm_rv64i_zvkned_ecb_decrypt(
        inp: *const u8,
        out: *mut u8,
        len: usize,
        key: *const AesKey,
        enc: i32,
    );

    // aes-riscv64-zvkb-zvkned.pl (Zvkb + Zvkned CTR32).
    fn crown_asm_rv64i_zvkb_zvkned_ctr32_encrypt_blocks(
        inp: *const u8,
        out: *mut u8,
        blocks: usize,
        key: *const AesKey,
        ivec: *const u8,
    );

    // aes-riscv64-zvbb-zvkg-zvkned.pl (Zvbb + Zvkg + Zvkned XTS).
    fn crown_asm_rv64i_zvbb_zvkg_zvkned_aes_xts_encrypt(
        inp: *const u8,
        out: *mut u8,
        len: usize,
        key1: *const AesKey,
        key2: *const AesKey,
        iv: *const u8,
    );
    fn crown_asm_rv64i_zvbb_zvkg_zvkned_aes_xts_decrypt(
        inp: *const u8,
        out: *mut u8,
        len: usize,
        key1: *const AesKey,
        key2: *const AesKey,
        iv: *const u8,
    );
}

/// The implementation tier, in `PROV_CIPHER_HW_select` order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Tier {
    /// `RISCV_HAS_ZVKNED() && riscv_vlen() >= 128`.
    Zvkned,
    /// `RISCV_HAS_ZKND_AND_ZKNE()`.
    Zkn,
    /// No hardware AES extension: handled by constant-time pure-Rust bitsliced AES.
    Software,
}

/// The tier this CPU gets.
pub(crate) fn tier() -> Tier {
    use crate::utils::cpuid::{riscv_vlen, riscvcap, RISCV_ZKND, RISCV_ZKNE, RISCV_ZVKNED};
    let cap = riscvcap();
    if cap & RISCV_ZVKNED != 0 && riscv_vlen() >= 128 {
        Tier::Zvkned
    } else if cap & RISCV_ZKND != 0 && cap & RISCV_ZKNE != 0 {
        Tier::Zkn
    } else {
        Tier::Software
    }
}

/// Returns `true` when scalar (`Zkn`) or vector (`Zvkned`) hardware AES is active.
pub(crate) fn is_hw_tier() -> bool {
    tier() != Tier::Software
}

/// `RISCV_HAS_ZVBB() && RISCV_HAS_ZVKG() && RISCV_HAS_ZVKNED() && vlen >= 128`:
/// the XTS routine of aes-riscv64-zvbb-zvkg-zvkned.pl.
pub(crate) fn xts_supported() -> bool {
    use crate::utils::cpuid::{riscv_vlen, riscvcap, RISCV_ZVBB, RISCV_ZVKG, RISCV_ZVKNED};
    let cap = riscvcap();
    cap & RISCV_ZVBB != 0 && cap & RISCV_ZVKG != 0 && cap & RISCV_ZVKNED != 0 && riscv_vlen() >= 128
}

/// `keylen * 8 == 128 || keylen * 8 == 256`: the key sizes Zvkned's key
/// schedule generation supports.
fn zvkned_key_bits(bits: usize) -> bool {
    bits == 128 || bits == 256
}

/// Build the forward schedule for a 16/24/32-byte key on active hardware tiers.
pub(crate) fn set_encrypt_key(user_key: &[u8]) -> AesKey {
    assert!(
        matches!(user_key.len(), 16 | 24 | 32),
        "invalid AES key length: {}",
        user_key.len()
    );
    let bits = (user_key.len() * 8) as i32;
    let mut key = AesKey::default();
    match tier() {
        Tier::Zvkned if zvkned_key_bits(bits as usize) => {
            // SAFETY: `user_key` is 16 or 32 bytes, `key` is a valid `AesKey`,
            // and `tier() == Tier::Zvkned` verified Zvkned + VLEN >= 128.
            let rc = unsafe {
                crown_asm_rv64i_zvkned_set_encrypt_key(user_key.as_ptr(), bits, &mut key)
            };
            debug_assert!(rc >= 0, "set_encrypt_key failed: {rc}");
        }
        // AES-192: Zvkned has no key-expansion routine for 192-bit keys, so
        // expand the FIPS-197 schedule in constant time via bitsliced SubWord.
        Tier::Zvkned => {
            let (rd_key, rounds) = super::generic::expand_fips197_le_words(user_key);
            key.rd_key = rd_key;
            key.rounds = rounds;
        }
        Tier::Zkn => {
            // SAFETY: `user_key` is 16/24/32 bytes, `key` is a valid `AesKey`,
            // and `tier() == Tier::Zkn` verified Zknd + Zkne.
            let rc =
                unsafe { crown_asm_rv64i_zkne_set_encrypt_key(user_key.as_ptr(), bits, &mut key) };
            debug_assert!(rc >= 0, "set_encrypt_key failed: {rc}");
        }
        Tier::Software => {}
    }
    key
}

/// Build the inverse schedule for a 16/24/32-byte key on active hardware tiers.
/// In the `Zvkned` tier the hardware bodies decrypt with the *forward* schedule.
pub(crate) fn set_decrypt_key(user_key: &[u8]) -> AesKey {
    assert!(
        matches!(user_key.len(), 16 | 24 | 32),
        "invalid AES key length: {}",
        user_key.len()
    );
    let bits = (user_key.len() * 8) as i32;
    let mut key = AesKey::default();
    match tier() {
        Tier::Zvkned if zvkned_key_bits(bits as usize) => {
            // SAFETY: `user_key` is 16 or 32 bytes, `key` is a valid `AesKey`,
            // and `tier() == Tier::Zvkned` verified Zvkned + VLEN >= 128.
            let rc = unsafe {
                crown_asm_rv64i_zvkned_set_decrypt_key(user_key.as_ptr(), bits, &mut key)
            };
            debug_assert!(rc >= 0, "set_decrypt_key failed: {rc}");
        }
        Tier::Zvkned => {
            let (rd_key, rounds) = super::generic::expand_fips197_le_words(user_key);
            key.rd_key = rd_key;
            key.rounds = rounds;
        }
        Tier::Zkn => {
            // SAFETY: `user_key` is 16/24/32 bytes, `key` is a valid `AesKey`,
            // and `tier() == Tier::Zkn` verified Zknd + Zkne.
            let rc =
                unsafe { crown_asm_rv64i_zknd_set_decrypt_key(user_key.as_ptr(), bits, &mut key) };
            debug_assert!(rc >= 0, "set_decrypt_key failed: {rc}");
        }
        Tier::Software => {}
    }
    key
}

/// Encrypt one block in place with the forward schedule when a hardware tier is
/// active; returns `false` on [`Tier::Software`] so the caller runs bitsliced AES.
pub(crate) fn encrypt_block(inout: &mut [u8], key: &AesKey) -> bool {
    assert!(
        inout.len() >= BLOCK_SIZE,
        "AES block must be at least 16 bytes"
    );
    let p = inout.as_mut_ptr();
    match tier() {
        Tier::Zvkned => {
            // SAFETY: `inout` has at least 16 bytes, `p` is derived once for
            // valid in-place aliasing, and Zvkned + VLEN >= 128 was verified.
            unsafe { crown_asm_rv64i_zvkned_encrypt(p.cast_const(), p, key) };
            true
        }
        Tier::Zkn => {
            // SAFETY: `inout` has at least 16 bytes, `p` is derived once for
            // valid in-place aliasing, and Zknd/Zkne was verified.
            unsafe { crown_asm_rv64i_zkne_encrypt(p.cast_const(), p, key) };
            true
        }
        Tier::Software => false,
    }
}

/// Decrypt one block in place with the inverse schedule ([`set_decrypt_key`])
/// when a hardware tier is active; returns `false` on [`Tier::Software`].
pub(crate) fn decrypt_block(inout: &mut [u8], key: &AesKey) -> bool {
    assert!(
        inout.len() >= BLOCK_SIZE,
        "AES block must be at least 16 bytes"
    );
    let p = inout.as_mut_ptr();
    match tier() {
        Tier::Zvkned => {
            // SAFETY: `inout` has at least 16 bytes, `p` is derived once for
            // valid in-place aliasing, and Zvkned + VLEN >= 128 was verified.
            unsafe { crown_asm_rv64i_zvkned_decrypt(p.cast_const(), p, key) };
            true
        }
        Tier::Zkn => {
            // SAFETY: `inout` has at least 16 bytes, `p` is derived once for
            // valid in-place aliasing, and Zknd/Zkne was verified.
            unsafe { crown_asm_rv64i_zknd_decrypt(p.cast_const(), p, key) };
            true
        }
        Tier::Software => false,
    }
}

/// In-place CBC over full blocks, updating `ivec` to the last ciphertext
/// block. Returns false when the tier has no CBC routine or when `inout` is
/// not a whole number of blocks.
pub(crate) fn cbc_encrypt(inout: &mut [u8], key: &AesKey, ivec: &mut [u8; 16], enc: bool) -> bool {
    if tier() != Tier::Zvkned || !inout.len().is_multiple_of(BLOCK_SIZE) {
        return false;
    }
    if inout.is_empty() {
        return true;
    }
    let len = inout.len();
    let ptr = inout.as_mut_ptr();
    // SAFETY: `inout` length is a non-zero multiple of 16, `ptr` is derived
    // once for valid in-place aliasing, `ivec` is 16 bytes, and Zvkned +
    // VLEN >= 128 was verified above.
    unsafe {
        if enc {
            crown_asm_rv64i_zvkned_cbc_encrypt(
                ptr.cast_const(),
                ptr,
                len,
                key,
                ivec.as_mut_ptr(),
                1,
            );
        } else {
            crown_asm_rv64i_zvkned_cbc_decrypt(
                ptr.cast_const(),
                ptr,
                len,
                key,
                ivec.as_mut_ptr(),
                0,
            );
        }
    }
    true
}

/// In-place ECB over full blocks. Returns false when the tier has no ECB
/// routine or when `inout` is not a whole number of blocks.
pub(crate) fn ecb_encrypt(inout: &mut [u8], key: &AesKey, enc: bool) -> bool {
    if tier() != Tier::Zvkned || !inout.len().is_multiple_of(BLOCK_SIZE) {
        return false;
    }
    if inout.is_empty() {
        return true;
    }
    let len = inout.len();
    let ptr = inout.as_mut_ptr();
    // SAFETY: `inout` length is a non-zero multiple of 16, `ptr` is derived
    // once for valid in-place aliasing, and Zvkned + VLEN >= 128 was verified.
    unsafe {
        if enc {
            crown_asm_rv64i_zvkned_ecb_encrypt(ptr.cast_const(), ptr, len, key, 1);
        } else {
            crown_asm_rv64i_zvkned_ecb_decrypt(ptr.cast_const(), ptr, len, key, 0);
        }
    }
    true
}

/// CTR32 over `blocks` 16-byte blocks. `ivec` is the counter block,
/// read but not written back; the 32-bit counter lives in its last four
/// bytes. Returns false when the tier lacks the Zvkb CTR32 routine.
#[allow(dead_code)]
pub(crate) fn ctr32_encrypt_blocks(
    inp: &[u8],
    out: &mut [u8],
    blocks: usize,
    key: &AesKey,
    ivec: &[u8; 16],
) -> bool {
    if tier() != Tier::Zvkned || !crate::utils::cpuid::has_zvkb() {
        return false;
    }
    if blocks == 0 {
        return true;
    }
    let byte_len = blocks
        .checked_mul(BLOCK_SIZE)
        .expect("CTR32 length overflow");
    assert!(inp.len() >= byte_len && out.len() >= byte_len);
    // SAFETY: `inp` and `out` cover `blocks * 16` bytes (`blocks > 0`), `ivec`
    // is 16 bytes, and Zvkb + Zvkned + VLEN >= 128 was verified above.
    unsafe {
        crown_asm_rv64i_zvkb_zvkned_ctr32_encrypt_blocks(
            inp.as_ptr(),
            out.as_mut_ptr(),
            blocks,
            key,
            ivec.as_ptr(),
        );
    }
    true
}

/// In-place CTR32 over `blocks` 16-byte blocks.
#[allow(dead_code)]
pub(crate) fn ctr32_encrypt_blocks_in_place(
    inout: &mut [u8],
    blocks: usize,
    key: &AesKey,
    ivec: &[u8; 16],
) -> bool {
    if tier() != Tier::Zvkned || !crate::utils::cpuid::has_zvkb() {
        return false;
    }
    if blocks == 0 {
        return true;
    }
    let byte_len = blocks
        .checked_mul(BLOCK_SIZE)
        .expect("CTR32 length overflow");
    assert!(inout.len() >= byte_len);
    let ptr = inout.as_mut_ptr();
    // SAFETY: `inout` covers `blocks * 16` bytes (`blocks > 0`), `ptr` is
    // derived once for valid in-place aliasing, `ivec` is 16 bytes, and Zvkb +
    // Zvkned + VLEN >= 128 was verified above.
    unsafe {
        crown_asm_rv64i_zvkb_zvkned_ctr32_encrypt_blocks(
            ptr.cast_const(),
            ptr,
            blocks,
            key,
            ivec.as_ptr(),
        );
    }
    true
}

/// In-place XTS over one data unit, ciphertext stealing included. `key1` is
/// the data key, `key2` the tweak key; both are *forward* schedules. Returns
/// false when the CPU lacks the Zvbb+Zvkg+Zvkned combination.
pub(crate) fn xts_crypt(
    inout: &mut [u8],
    key1: &AesKey,
    key2: &AesKey,
    iv: &[u8; 16],
    enc: bool,
) -> bool {
    if !xts_supported() || inout.len() < BLOCK_SIZE {
        return false;
    }
    let len = inout.len();
    let ptr = inout.as_mut_ptr();
    // SAFETY: `inout` has at least 16 bytes, `ptr` is derived once for valid
    // in-place aliasing, `key1`/`key2` are valid `AesKey`s, `iv` is 16 bytes,
    // and Zvbb + Zvkg + Zvkned + VLEN >= 128 was verified via `xts_supported()`.
    unsafe {
        if enc {
            crown_asm_rv64i_zvbb_zvkg_zvkned_aes_xts_encrypt(
                ptr.cast_const(),
                ptr,
                len,
                key1,
                key2,
                iv.as_ptr(),
            );
        } else {
            crown_asm_rv64i_zvbb_zvkg_zvkned_aes_xts_decrypt(
                ptr.cast_const(),
                ptr,
                len,
                key1,
                key2,
                iv.as_ptr(),
            );
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::aes::{generic, Aes, BlockExpanded};
    use crate::block::BlockCipher;

    /// Every tier must agree with the software implementation on both
    /// directions, for every key size -- including AES-192 in the Zvkned
    /// tier (constant-time FIPS-197 schedule + `rv64i_zvkned_*` bodies) and
    /// `Tier::Software` fallback through `Aes`.
    #[test]
    fn block_matches_generic() {
        for key_len in [16usize, 24, 32] {
            let mut key = alloc::vec![0u8; key_len];
            rand::fill(&mut key[..]);
            let enc_key = set_encrypt_key(&key);
            let dec_key = set_decrypt_key(&key);
            let cipher = Aes::new(&key).unwrap();
            let mut block = BlockExpanded::default();
            block.expand(&key);

            for _ in 0..32 {
                let mut buf = [0u8; 16];
                rand::fill(&mut buf);

                let mut soft = buf;
                generic::encrypt_block_generic(&block, &mut soft);

                let mut dispatched = buf;
                cipher.encrypt_block(&mut dispatched).unwrap();
                assert_eq!(
                    soft,
                    dispatched,
                    "Aes encrypt key_len={key_len} tier={:?}",
                    tier()
                );

                if is_hw_tier() {
                    let mut hw = buf;
                    assert!(encrypt_block(&mut hw, &enc_key));
                    assert_eq!(soft, hw, "hw encrypt key_len={key_len} tier={:?}", tier());

                    let mut hw_dec = hw;
                    assert!(decrypt_block(&mut hw_dec, &dec_key));
                    assert_eq!(
                        buf,
                        hw_dec,
                        "hw decrypt key_len={key_len} tier={:?}",
                        tier()
                    );
                } else {
                    let mut hw = buf;
                    assert!(!encrypt_block(&mut hw, &enc_key));
                    assert!(!decrypt_block(&mut hw, &dec_key));
                }

                let mut dispatched_dec = dispatched;
                cipher.decrypt_block(&mut dispatched_dec).unwrap();
                assert_eq!(
                    buf,
                    dispatched_dec,
                    "Aes decrypt key_len={key_len} tier={:?}",
                    tier()
                );
            }
        }
    }

    /// The Zvkned tier's schedule must be byte-identical to
    /// `generic::expand_fips197_le_words`, ensuring AES-192 can mix the
    /// constant-time software schedule with `rv64i_zvkned_*` bodies.
    #[test]
    fn zvkned_and_fips197_ct_schedules_agree() {
        if tier() != Tier::Zvkned {
            return;
        }
        for key_len in [16usize, 24, 32] {
            let mut key = alloc::vec![0u8; key_len];
            rand::fill(&mut key[..]);
            let mut zvkned = AesKey::default();
            // SAFETY: `key` has length `key_len` (16/24/32), `zvkned` is a
            // valid `AesKey`, and `tier() == Tier::Zvkned` was checked above.
            unsafe {
                crown_asm_rv64i_zvkned_set_encrypt_key(
                    key.as_ptr(),
                    (key_len * 8) as i32,
                    &mut zvkned,
                );
            }
            let (ct_words, ct_rounds) = generic::expand_fips197_le_words(&key);
            if key_len == 24 {
                assert_eq!(zvkned.rounds, 0, "Zvkned must reject AES-192");
            } else {
                assert_eq!(zvkned.rounds, ct_rounds, "rounds key_len={key_len}");
                assert_eq!(
                    zvkned.rd_key[..(zvkned.rounds as usize + 1) * 4],
                    ct_words[..(ct_rounds as usize + 1) * 4],
                    "schedule key_len={key_len}"
                );
            }
        }
    }

    /// CBC, ECB and CTR bulk bodies against the per-block software path.
    #[test]
    fn bulk_matches_generic() {
        use crate::modes::ctr::Ctr;
        use crate::stream::StreamCipher;

        for key_len in [16usize, 32] {
            let mut key = alloc::vec![0u8; key_len];
            rand::fill(&mut key[..]);
            let enc_key = set_encrypt_key(&key);
            let dec_key = set_decrypt_key(&key);
            let mut block = BlockExpanded::default();
            block.expand(&key);

            for blocks in [1usize, 2, 3, 4, 5, 8, 17] {
                let mut data = alloc::vec![0u8; blocks * 16];
                rand::fill(&mut data[..]);
                let mut iv = [0u8; 16];
                rand::fill(&mut iv);

                // ECB encrypt/decrypt.
                let mut soft = data.clone();
                for chunk in soft.as_chunks_mut::<16>().0 {
                    generic::encrypt_block_generic(&block, chunk);
                }
                let mut hw = data.clone();
                if ecb_encrypt(&mut hw, &enc_key, true) {
                    assert_eq!(soft, hw, "ecb enc blocks={blocks}");

                    let mut soft_dec = hw.clone();
                    for chunk in soft_dec.as_chunks_mut::<16>().0 {
                        generic::decrypt_block_generic(&block, chunk);
                    }
                    let mut hw_dec = hw.clone();
                    assert!(ecb_encrypt(&mut hw_dec, &dec_key, false));
                    assert_eq!(soft_dec, hw_dec, "ecb dec blocks={blocks}");
                } else {
                    assert_eq!(hw, data, "ecb must leave data untouched when unsupported");
                }

                // CBC encrypt: the software chain.
                let mut soft_cbc = data.clone();
                let mut prev = iv;
                for chunk in soft_cbc.as_chunks_mut::<16>().0 {
                    for j in 0..16 {
                        chunk[j] ^= prev[j];
                    }
                    generic::encrypt_block_generic(&block, chunk);
                    prev = *chunk;
                }
                let mut hw_cbc = data.clone();
                let mut hw_iv = iv;
                if cbc_encrypt(&mut hw_cbc, &enc_key, &mut hw_iv, true) {
                    assert_eq!(soft_cbc, hw_cbc, "cbc enc blocks={blocks}");
                    assert_eq!(hw_iv, prev, "cbc enc iv blocks={blocks}");
                }

                // CBC decrypt, the backwards chain of `cbc/decrypt.rs`.
                let mut soft_dec = soft_cbc.clone();
                let mut hl = soft_dec.len();
                while hl > 0 {
                    let start = hl - 16;
                    let mut prev_ct = [0u8; 16];
                    if start > 0 {
                        prev_ct.copy_from_slice(&soft_dec[start - 16..start]);
                    } else {
                        prev_ct = iv;
                    }
                    generic::decrypt_block_generic(&block, &mut soft_dec[start..hl]);
                    for j in 0..16 {
                        soft_dec[start + j] ^= prev_ct[j];
                    }
                    hl = start;
                }
                let mut hw_dec = soft_cbc.clone();
                let mut hw_iv = iv;
                if cbc_encrypt(&mut hw_dec, &dec_key, &mut hw_iv, false) {
                    assert_eq!(soft_dec, hw_dec, "cbc dec blocks={blocks}");
                }

                // CTR: same keystream as the portable CTR mode over the same
                // counter block (last four bytes big-endian, like OpenSSL).
                let mut ks = alloc::vec![0u8; data.len()];
                crate::block::aes::Aes::new(&key)
                    .unwrap()
                    .to_ctr(&iv[..])
                    .unwrap()
                    .apply_keystream(&mut ks)
                    .unwrap();

                let mut hw_ctr = data.clone();
                if ctr32_encrypt_blocks(&data, &mut hw_ctr, blocks, &enc_key, &iv) {
                    for i in 0..data.len() {
                        assert_eq!(hw_ctr[i], data[i] ^ ks[i], "ctr byte {i} blocks={blocks}");
                    }
                }
            }
        }
    }

    /// The whole-data-unit XTS body against the portable XTS, ciphertext
    /// stealing included (lengths that are not a multiple of 16 exercise it).
    #[test]
    fn xts_matches_portable() {
        use crate::modes::xts::Xts;

        if !xts_supported() {
            return;
        }
        for key_len in [32usize, 64] {
            let mut key = alloc::vec![0u8; key_len];
            rand::fill(&mut key[..]);
            let mut iv = [0u8; 16];
            rand::fill(&mut iv);

            let k1 = set_encrypt_key(&key[..key_len / 2]);
            let k2 = set_encrypt_key(&key[key_len / 2..]);

            let portable = Xts::<crate::block::aes::Aes>::new(&key).unwrap();
            for len in [16usize, 17, 31, 32, 48, 64, 80, 129] {
                let mut data = alloc::vec![0u8; len];
                rand::fill(&mut data[..]);

                let mut soft = data.clone();
                portable.encrypt(&iv, &mut soft).unwrap();

                let mut hw = data.clone();
                assert!(xts_crypt(&mut hw, &k1, &k2, &iv, true));
                assert_eq!(soft, hw, "xts enc len={len} key_len={key_len}");

                assert!(xts_crypt(&mut hw, &k1, &k2, &iv, false));
                assert_eq!(hw, data, "xts dec len={len} key_len={key_len}");
            }
        }
    }
}
