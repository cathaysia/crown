mod consts;
use consts::*;

#[cfg(feature = "alloc")]
pub(crate) mod cbc;
#[cfg(feature = "alloc")]
pub(crate) mod ctr;
mod generic;

#[cfg(not(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm)))]
mod noasm;
#[cfg(not(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm)))]
use noasm::*;

#[cfg(crown_x86_64_asm)]
mod asm;

#[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
pub(crate) mod key;

#[cfg(crown_x86_64_asm)]
mod ttable;

#[cfg(crown_x86_64_asm)]
pub(crate) mod aesni;

#[cfg(crown_aarch64_asm)]
pub(crate) mod aesv8;

#[cfg(crown_riscv64_asm)]
pub(crate) mod riscv64;

#[cfg(crown_x86_64_asm)]
pub(crate) mod xts_avx512;

#[cfg(crown_x86_64_asm)]
mod bsaes;

#[cfg(any(
    all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
    all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
))]
pub(crate) mod intrinsics;

#[cfg(any(
    all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
    all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
))]
pub(crate) mod ghash_intrinsics;

pub(crate) mod ghash;

#[cfg(feature = "alloc")]
pub(crate) mod gcm;

#[cfg(all(target_arch = "x86_64", feature = "unstable"))]
mod x86_64;

#[cfg(test)]
mod tests;

#[cfg(all(feature = "alloc", feature = "legacy"))]
use crate::modes::{cfb::CfbMarker, ofb::OfbMarker};

use crate::{
    block::BlockCipher,
    error::{CryptoError, CryptoResult},
};
use zeroize::Zeroize;

const AES128_KEY_SIZE: usize = 16;
const AES192_KEY_SIZE: usize = 24;
const AES256_KEY_SIZE: usize = 32;

const AES128_ROUNDS: usize = 10;
const AES192_ROUNDS: usize = 12;
const AES256_ROUNDS: usize = 14;

#[derive(Clone)]
pub struct Aes {
    /// Software schedule; kept for the no-asm path and as a test oracle.
    #[cfg_attr(
        any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm),
        allow(dead_code)
    )]
    block: BlockExpanded,
    #[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
    enc_key: key::AesKey,
    #[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
    dec_key: key::AesKey,
    #[cfg(any(
        all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
        all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
    ))]
    pub(crate) hw_key: intrinsics::AesIntrinsicsKey,
}

#[cfg(all(feature = "alloc", feature = "legacy"))]
impl OfbMarker for Aes {}

#[cfg(all(feature = "alloc", feature = "legacy"))]
impl CfbMarker for Aes {}

impl Aes {
    pub const BLOCK_SIZE: usize = 16;

    pub(crate) fn zeroize_secrets(&mut self) {
        self.block.zeroize_secrets();
        #[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
        {
            self.enc_key.zeroize();
            self.dec_key.zeroize();
        }
        #[cfg(any(
            all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
            all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
        ))]
        {
            self.hw_key.zeroize();
        }
    }

    /// creates and returns a new [cipher.Block].
    /// The key argument should be the AES key,
    /// either 16, 24, or 32 bytes to select
    /// AES-128, AES-192, or AES-256.
    pub fn new(key: &[u8]) -> CryptoResult<Self> {
        match key.len() {
            AES128_KEY_SIZE | AES192_KEY_SIZE | AES256_KEY_SIZE => {
                let block = BlockExpanded::default();
                #[cfg(crown_x86_64_asm)]
                {
                    let (enc_key, dec_key) = if aesni::supported() {
                        (aesni::set_encrypt_key(key), aesni::set_decrypt_key(key))
                    } else if crate::block::aes::asm::vpaes_supported() {
                        (
                            crate::block::aes::asm::vpaes_set_encrypt_key(key),
                            crate::block::aes::asm::vpaes_set_decrypt_key(key),
                        )
                    } else {
                        (ttable::set_encrypt_key(key), ttable::set_decrypt_key(key))
                    };
                    Ok(Aes {
                        block,
                        enc_key,
                        dec_key,
                    })
                }
                #[cfg(crown_aarch64_asm)]
                {
                    // The ARMv8 routines are only entered when the crypto
                    // extension is present; the software schedule stays the
                    // fallback (and the test oracle) either way.
                    let mut block = block;
                    block.expand(key);
                    let (enc_key, dec_key) = if aesv8::supported() {
                        (aesv8::set_encrypt_key(key), aesv8::set_decrypt_key(key))
                    } else {
                        (
                            key::AesKey {
                                rd_key: [0; 60],
                                rounds: 0,
                            },
                            key::AesKey {
                                rd_key: [0; 60],
                                rounds: 0,
                            },
                        )
                    };
                    Ok(Aes {
                        block,
                        enc_key,
                        dec_key,
                    })
                }
                #[cfg(crown_riscv64_asm)]
                {
                    // Every tier is backed by assembly on riscv64: the
                    // Zvkned or Zknd/Zkne routines when the CPU has them,
                    // the T-table bodies otherwise (upstream builds riscv64
                    // with AES_ASM unconditionally). The software schedule
                    // stays as the test oracle.
                    let mut block = block;
                    block.expand(key);
                    Ok(Aes {
                        block,
                        enc_key: riscv64::set_encrypt_key(key),
                        dec_key: riscv64::set_decrypt_key(key),
                    })
                }
                #[cfg(not(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm)))]
                {
                    let mut block = block;
                    #[cfg(any(
                        all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
                        all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
                    ))]
                    {
                        let hw_key = if intrinsics::supported() {
                            intrinsics::expand_key(key)
                        } else {
                            block.expand(key);
                            intrinsics::AesIntrinsicsKey::default()
                        };
                        Ok(Aes { block, hw_key })
                    }
                    #[cfg(not(any(
                        all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
                        all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
                    )))]
                    {
                        block.expand(key);
                        Ok(Aes { block })
                    }
                }
            }
            len => Err(CryptoError::InvalidKeySize {
                expected: "16 | 24 | 32",
                actual: len,
            }),
        }
    }

    /// Forward encrypt schedule plus whether the assembly built it. The flag
    /// is false when the assembly is unavailable, in which case the schedule
    /// is unused and the caller must stay on the portable path. x86_64 keeps
    /// the AES-NI word order, aarch64 the FIPS-197 one, which is what the
    /// ctr32 and GCM kernels of each architecture consume.
    #[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
    pub fn enc_schedule(&self) -> (key::AesKey, bool) {
        #[cfg(crown_x86_64_asm)]
        let supported = aesni::supported();
        #[cfg(crown_aarch64_asm)]
        let supported = aesv8::supported();
        // Every riscv64 tier builds an assembly schedule; the GCM/XTS
        // kernels that consume it check their own extension sets.
        #[cfg(crown_riscv64_asm)]
        let supported = true;

        (self.enc_key, supported)
    }

    pub fn encrypt_block_internal(&self, inout: &mut [u8]) {
        #[cfg(crown_x86_64_asm)]
        {
            if aesni::supported() {
                aesni::encrypt_block(inout, &self.enc_key);
            } else if crate::block::aes::asm::vpaes_supported() {
                crate::block::aes::asm::vpaes_encrypt_block(inout, &self.enc_key);
            } else {
                ttable::encrypt_block(inout, &self.enc_key);
            }
        }
        #[cfg(crown_aarch64_asm)]
        {
            if aesv8::supported() {
                aesv8::encrypt_block(inout, &self.enc_key);
            } else {
                generic::encrypt_block_generic(&self.block, inout);
            }
        }
        #[cfg(crown_riscv64_asm)]
        riscv64::encrypt_block(inout, &self.enc_key);
        #[cfg(not(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm)))]
        encrypt_block(self, inout);
    }

    /// AES-NI-format schedule for the fused mode routines (XTS, OCB): `enc`
    /// selects the forward schedule and `!enc` the inverse one.
    #[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
    pub fn bulk_schedule(&self, enc: bool) -> &key::AesKey {
        if enc {
            &self.enc_key
        } else {
            &self.dec_key
        }
    }

    /// XORs `inout` with AES-CTR keystream using hardware intrinsics when
    /// available, returning `true` if handled.
    #[cfg(all(
        feature = "alloc",
        any(
            all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
            all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
        )
    ))]
    pub(crate) fn ctr_xor_blocks(&self, inout: &mut [u8], ivlo: u64, ivhi: u64) -> bool {
        if self.hw_key.is_active() {
            intrinsics::ctr_xor_blocks(&self.hw_key, inout, ivlo, ivhi);
            return true;
        }
        false
    }

    /// CBC encrypt/decrypt of full blocks in place. `enc` selects direction.
    /// The IV is updated to the last ciphertext block. Uses the fused
    /// aesni/bsaes CBC routines when available, then the ARMv8 CBC routine,
    /// then the cross-OS `core::arch` intrinsics, then the per-block software
    /// chain.
    #[cfg(any(
        crown_x86_64_asm,
        crown_aarch64_asm,
        crown_riscv64_asm,
        all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
        all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
    ))]
    pub fn cbc_blocks(&self, inout: &mut [u8], iv: &mut [u8; 16], enc: bool) {
        #[cfg(crown_x86_64_asm)]
        {
            if aesni::supported() {
                // aesni_cbc_encrypt runs aesdec, so it needs the *decryption*
                // schedule when decypting (aesni_set_decrypt_key).
                let key = if enc { &self.enc_key } else { &self.dec_key };
                aesni::cbc_encrypt(inout, key, iv, enc);
                return;
            }
            if crate::block::aes::bsaes::supported() {
                // bsaes consumes the conventional FIPS-197 schedule (ttable
                // format), which is what enc_key/dec_key hold when AES-NI is off.
                let key = if enc { &self.enc_key } else { &self.dec_key };
                crate::block::aes::bsaes::cbc_encrypt_in_place(inout, key, iv, enc);
                return;
            }
        }
        #[cfg(crown_aarch64_asm)]
        {
            if aesv8::supported() {
                // aes_v8_cbc_encrypt runs aesd, so it needs the inverse
                // schedule when decrypting.
                let key = if enc { &self.enc_key } else { &self.dec_key };
                aesv8::cbc_encrypt(inout, key, iv, enc);
                return;
            }
        }
        #[cfg(crown_riscv64_asm)]
        {
            // Only the Zvkned tier has a CBC body (the other tiers map to
            // the portable loop upstream too).
            let key = if enc { &self.enc_key } else { &self.dec_key };
            if riscv64::cbc_encrypt(inout, key, iv, enc) {
                return;
            }
        }
        #[cfg(any(
            all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
            all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
        ))]
        {
            if self.hw_key.is_active() {
                intrinsics::cbc_crypt(&self.hw_key, inout, iv, enc);
                return;
            }
        }
        // fall through to per-block software
        let n = inout.len() / 16;
        if n == 0 {
            return;
        }
        let mut prev_ct = *iv;
        let mut saved = [0u8; 16];
        if enc {
            for i in 0..n {
                let blk = &mut inout[i * 16..i * 16 + 16];
                for j in 0..16 {
                    blk[j] ^= prev_ct[j];
                }
                self.encrypt_block_internal(blk);
                prev_ct.copy_from_slice(blk);
            }
        } else {
            for i in 0..n {
                saved.copy_from_slice(&inout[i * 16..i * 16 + 16]);
                let blk = &mut inout[i * 16..i * 16 + 16];
                self.decrypt_block(blk);
                for j in 0..16 {
                    blk[j] ^= prev_ct[j];
                }
                prev_ct = saved;
            }
        }
        *iv = prev_ct;
    }
}

impl Drop for Aes {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

impl BlockCipher for Aes {
    fn block_size(&self) -> usize {
        Self::BLOCK_SIZE
    }

    fn encrypt_block(&self, inout: &mut [u8]) {
        if inout.len() < Self::BLOCK_SIZE {
            panic!("crypto/aes: inout not full block");
        }

        #[cfg(crown_x86_64_asm)]
        {
            if aesni::supported() {
                aesni::encrypt_block(inout, &self.enc_key);
            } else if crate::block::aes::asm::vpaes_supported() {
                crate::block::aes::asm::vpaes_encrypt_block(inout, &self.enc_key);
            } else {
                ttable::encrypt_block(inout, &self.enc_key);
            }
        }
        #[cfg(crown_aarch64_asm)]
        {
            if aesv8::supported() {
                aesv8::encrypt_block(inout, &self.enc_key);
            } else {
                generic::encrypt_block_generic(&self.block, inout);
            }
        }
        #[cfg(crown_riscv64_asm)]
        riscv64::encrypt_block(inout, &self.enc_key);
        #[cfg(not(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm)))]
        encrypt_block(self, inout);
    }

    fn decrypt_block(&self, inout: &mut [u8]) {
        if inout.len() < Self::BLOCK_SIZE {
            panic!("crypto/aes: output not full block");
        }

        #[cfg(crown_x86_64_asm)]
        {
            if aesni::supported() {
                aesni::decrypt_block(inout, &self.dec_key);
            } else if crate::block::aes::asm::vpaes_supported() {
                crate::block::aes::asm::vpaes_decrypt_block(inout, &self.dec_key);
            } else {
                ttable::decrypt_block(inout, &self.dec_key);
            }
        }
        #[cfg(crown_aarch64_asm)]
        {
            if aesv8::supported() {
                aesv8::decrypt_block(inout, &self.dec_key);
            } else {
                generic::decrypt_block_generic(&self.block, inout);
            }
        }
        #[cfg(crown_riscv64_asm)]
        riscv64::decrypt_block(inout, &self.dec_key);
        #[cfg(not(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm)))]
        decrypt_block(self, inout);
    }

    fn bulk_crypt(&self, inout: &mut [u8], enc: bool) -> bool {
        #[cfg(crown_x86_64_asm)]
        {
            if aesni::supported() && inout.len().is_multiple_of(Self::BLOCK_SIZE) {
                let key = if enc { &self.enc_key } else { &self.dec_key };
                aesni::ecb_encrypt(inout, key, enc);
                return true;
            }
        }
        #[cfg(crown_aarch64_asm)]
        {
            if aesv8::supported() && inout.len().is_multiple_of(Self::BLOCK_SIZE) {
                let key = if enc { &self.enc_key } else { &self.dec_key };
                aesv8::ecb_encrypt(inout, key, enc);
                return true;
            }
        }
        #[cfg(crown_riscv64_asm)]
        {
            if inout.len().is_multiple_of(Self::BLOCK_SIZE) {
                let key = if enc { &self.enc_key } else { &self.dec_key };
                if riscv64::ecb_encrypt(inout, key, enc) {
                    return true;
                }
            }
        }
        #[cfg(any(
            all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
            all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
        ))]
        {
            if self.hw_key.is_active() && inout.len().is_multiple_of(Self::BLOCK_SIZE) {
                intrinsics::ecb_crypt(&self.hw_key, inout, enc);
                return true;
            }
        }
        #[cfg(not(any(
            crown_x86_64_asm,
            crown_aarch64_asm,
            crown_riscv64_asm,
            all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
            all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
        )))]
        let _ = (inout, enc);
        false
    }
}

#[derive(Clone)]
pub(crate) struct BlockExpanded {
    pub rounds: usize,
    pub skey: [[u32; 8]; 15],
    #[cfg(all(target_arch = "x86_64", feature = "unstable"))]
    pub enc: [u32; 60],
    #[cfg(all(target_arch = "x86_64", feature = "unstable"))]
    pub dec: [u32; 60],
}

#[allow(clippy::derivable_impls)]
impl Default for BlockExpanded {
    fn default() -> Self {
        Self {
            rounds: 0,
            skey: [[0; 8]; 15],
            #[cfg(all(target_arch = "x86_64", feature = "unstable"))]
            enc: [0; 60],
            #[cfg(all(target_arch = "x86_64", feature = "unstable"))]
            dec: [0; 60],
        }
    }
}

#[allow(dead_code)] // software key schedule; unused when asm owns key setup
impl BlockExpanded {
    pub(crate) fn expand(&mut self, key: &[u8]) {
        match key.len() {
            AES128_KEY_SIZE => self.rounds = AES128_ROUNDS,
            AES192_KEY_SIZE => self.rounds = AES192_ROUNDS,
            AES256_KEY_SIZE => self.rounds = AES256_ROUNDS,
            _ => unreachable!(),
        }
        self.expand_key_generic(key);
    }

    pub fn round_keys_size(&self) -> usize {
        (self.rounds + 1) * (128 / 32)
    }

    pub(crate) fn zeroize_secrets(&mut self) {
        self.rounds.zeroize();
        for row in &mut self.skey {
            row.zeroize();
        }
        #[cfg(all(target_arch = "x86_64", feature = "unstable"))]
        {
            self.enc.zeroize();
            self.dec.zeroize();
        }
    }
}

impl Drop for BlockExpanded {
    fn drop(&mut self) {
        self.zeroize_secrets();
    }
}

#[cfg(test)]
impl Aes {
    pub(crate) fn is_zeroized(&self) -> bool {
        #[allow(unused_mut)]
        let mut cleared = self.block.rounds == 0 && self.block.skey == [[0u32; 8]; 15];
        #[cfg(all(target_arch = "x86_64", feature = "unstable"))]
        {
            cleared &= self.block.enc == [0u32; 60] && self.block.dec == [0u32; 60];
        }
        #[cfg(any(crown_x86_64_asm, crown_aarch64_asm, crown_riscv64_asm))]
        {
            cleared &= self.enc_key.rd_key == [0u32; 60]
                && self.enc_key.rounds == 0
                && self.dec_key.rd_key == [0u32; 60]
                && self.dec_key.rounds == 0;
        }
        #[cfg(any(
            all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
            all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
        ))]
        {
            cleared &= self.hw_key.is_zeroized();
        }
        cleared
    }
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn aes_zeroize_clears_key_schedule() {
        let key = [0x5au8; 16];
        let mut cipher = Aes::new(&key).unwrap();
        assert!(!cipher.is_zeroized());

        // Populate software schedule even on x86_64+asm so `block.zeroize_secrets()`
        // is genuinely verified on every build configuration.
        cipher.block.expand(&key);
        assert_ne!(cipher.block.rounds, 0);
        assert_ne!(cipher.block.skey, [[0u32; 8]; 15]);
        #[cfg(all(target_arch = "x86_64", feature = "unstable"))]
        {
            cipher.block.enc.fill(0xdead_beef);
            cipher.block.dec.fill(0xbeef_dead);
        }
        #[cfg(any(crown_x86_64_asm, crown_riscv64_asm))]
        {
            assert_ne!(cipher.enc_key.rounds, 0);
            assert_ne!(cipher.enc_key.rd_key, [0u32; 60]);
            assert_ne!(cipher.dec_key.rounds, 0);
            assert_ne!(cipher.dec_key.rd_key, [0u32; 60]);
        }
        #[cfg(crown_aarch64_asm)]
        if aesv8::supported() {
            assert_ne!(cipher.enc_key.rounds, 0);
            assert_ne!(cipher.enc_key.rd_key, [0u32; 60]);
            assert_ne!(cipher.dec_key.rounds, 0);
            assert_ne!(cipher.dec_key.rd_key, [0u32; 60]);
        }
        #[cfg(any(
            all(feature = "asm", target_arch = "aarch64", not(crown_aarch64_asm)),
            all(feature = "asm", target_arch = "x86_64", not(crown_x86_64_asm))
        ))]
        if intrinsics::supported() {
            assert!(cipher.hw_key.is_active());
            assert!(!cipher.hw_key.is_zeroized());
        }

        cipher.zeroize_secrets();
        assert!(cipher.is_zeroized());
    }
}
