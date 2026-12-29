//! OpenSSL `AES_KEY` layout shared by the assembly-backed implementations.
//!
//! `struct aes_key_st` is `{ unsigned int rd_key[60]; int rounds; }`, shared
//! across `aesni_*`/`vpaes_*` on x86_64, `aes_v8_*` on aarch64, and the `Zkn` /
//! `Zvkned` routines on riscv64.

/// OpenSSL `AES_KEY`: 15 round keys then the round count.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct AesKey {
    pub(crate) rd_key: [u32; 60],
    pub(crate) rounds: u32,
}

#[allow(clippy::derivable_impls)]
impl Default for AesKey {
    fn default() -> Self {
        Self {
            rd_key: [0; 60],
            rounds: 0,
        }
    }
}

impl zeroize::Zeroize for AesKey {
    fn zeroize(&mut self) {
        self.rd_key.zeroize();
        self.rounds.zeroize();
    }
}
