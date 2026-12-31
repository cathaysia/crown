//! OCB3 (Offset Codebook Mode v3) authenticated-encryption mode (RFC 7253).

#[cfg(test)]
mod tests;

#[cfg(crown_x86_64_asm)]
use crate::block::aes::aesni;
use crate::block::aes::Aes;
use crate::{
    aead::{Aead, AeadUser},
    block::{BlockCipher, MAX_BLOCK_SIZE},
    error::{CryptoError, CryptoResult},
    utils::subtle::constant_time_eq,
};
use zeroize::{Zeroize, Zeroizing};

/// One OCB block; `MAX_BLOCK_SIZE` covers every supported cipher, the active
/// prefix is `block_size()` bytes.
type Block = crate::utils::StackBuf<MAX_BLOCK_SIZE>;

/// Trait for block ciphers that can be converted into OCB3 mode.
pub trait Ocb3: Sized {
    /// Concrete OCB3 AEAD type parameterized by tag and nonce sizes.
    type Cipher<const TAG_SIZE: usize, const NONCE_SIZE: usize>: Aead<TAG_SIZE>
        + Send
        + Sync
        + 'static;

    /// Converts this block cipher into OCB3 mode with the specified tag and nonce sizes.
    fn to_ocb3<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
        self,
    ) -> CryptoResult<Self::Cipher<TAG_SIZE, NONCE_SIZE>>;
}

impl Ocb3 for Aes {
    type Cipher<const TAG_SIZE: usize, const NONCE_SIZE: usize> = AesOcb3<TAG_SIZE, NONCE_SIZE>;

    fn to_ocb3<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
        self,
    ) -> CryptoResult<Self::Cipher<TAG_SIZE, NONCE_SIZE>> {
        AesOcb3::from_cipher(self)
    }
}

/// Marker trait selecting the portable [`Ocb3Cipher`] driver for non-AES block ciphers.
pub trait Ocb3Marker {}

impl<T> Ocb3 for T
where
    T: BlockCipher + Ocb3Marker + Send + Sync + 'static,
{
    type Cipher<const TAG_SIZE: usize, const NONCE_SIZE: usize> =
        Ocb3Cipher<TAG_SIZE, NONCE_SIZE, T>;

    fn to_ocb3<const TAG_SIZE: usize, const NONCE_SIZE: usize>(
        self,
    ) -> CryptoResult<Self::Cipher<TAG_SIZE, NONCE_SIZE>> {
        Ocb3Cipher::new(self)
    }
}

/// Generic OCB3 AEAD implementation over a [`BlockCipher`].
pub struct Ocb3Cipher<const TAG_SIZE: usize, const NONCE_SIZE: usize, T: BlockCipher> {
    cipher: T,
    l_star: [u8; MAX_BLOCK_SIZE],
    l_dollar: [u8; MAX_BLOCK_SIZE],
    l: [[u8; MAX_BLOCK_SIZE]; 64],
}

impl<const TAG_SIZE: usize, const NONCE_SIZE: usize, T: BlockCipher> core::fmt::Debug
    for Ocb3Cipher<TAG_SIZE, NONCE_SIZE, T>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Ocb3Cipher").finish_non_exhaustive()
    }
}

impl<const TAG_SIZE: usize, const NONCE_SIZE: usize, T: BlockCipher> Drop
    for Ocb3Cipher<TAG_SIZE, NONCE_SIZE, T>
{
    fn drop(&mut self) {
        self.l_star.zeroize();
        self.l_dollar.zeroize();
        for entry in &mut self.l {
            entry.zeroize();
        }
    }
}

impl<const TAG_SIZE: usize, const NONCE_SIZE: usize, T: BlockCipher>
    Ocb3Cipher<TAG_SIZE, NONCE_SIZE, T>
{
    /// Creates a new OCB3 AEAD cipher wrapping a 128-bit `cipher`.
    ///
    /// Returns [`CryptoError::UnsupportedBlockSize`] if `cipher.block_size() != 16`
    /// (RFC 7253 defines OCB3 exclusively for 128-bit block ciphers).
    pub fn new(cipher: T) -> CryptoResult<Self> {
        let block_size = cipher.block_size();
        if block_size != 16 {
            return Err(CryptoError::UnsupportedBlockSize(block_size));
        }
        if TAG_SIZE == 0 || TAG_SIZE > block_size {
            return Err(CryptoError::InvalidTagSize {
                expected: "1..=block_size",
                actual: TAG_SIZE,
            });
        }
        if !(1..block_size).contains(&NONCE_SIZE) {
            return Err(CryptoError::InvalidNonceSize {
                expected: "1..block_size",
                actual: NONCE_SIZE,
            });
        }

        let mut l_star = [0u8; MAX_BLOCK_SIZE];
        l_star[..block_size].fill(0);
        cipher.encrypt_block(&mut l_star[..block_size])?;

        let mut l_dollar = [0u8; MAX_BLOCK_SIZE];
        l_dollar[..block_size].copy_from_slice(&l_star[..block_size]);
        Self::double(&mut l_dollar[..block_size]);

        let mut l = [[0u8; MAX_BLOCK_SIZE]; 64];
        let mut current = [0u8; MAX_BLOCK_SIZE];
        current[..block_size].copy_from_slice(&l_dollar[..block_size]);
        Self::double(&mut current[..block_size]);
        l[0][..block_size].copy_from_slice(&current[..block_size]);

        (1..64).for_each(|i| {
            Self::double(&mut current[..block_size]);
            l[i][..block_size].copy_from_slice(&current[..block_size]);
        });
        current.zeroize();

        Ok(Self {
            cipher,
            l_star,
            l_dollar,
            l,
        })
    }

    fn double(block: &mut [u8]) {
        let mut carry = 0u8;
        for i in (0..block.len()).rev() {
            let new_carry = block[i] >> 7;
            block[i] = (block[i] << 1) | carry;
            carry = new_carry;
        }
        block[block.len() - 1] ^= 0u8.wrapping_sub(carry) & 0x87;
    }

    fn ntz(n: usize) -> usize {
        if n == 0 {
            return 64;
        }
        n.trailing_zeros() as usize
    }

    fn get_l(&self, i: usize) -> &[u8] {
        let ntz = Self::ntz(i);
        if ntz < 64 {
            &self.l[ntz][..self.cipher.block_size()]
        } else {
            &self.l_star[..self.cipher.block_size()]
        }
    }

    fn xor_blocks(dst: &mut [u8], src: &[u8]) {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d ^= *s;
        }
    }

    fn process_nonce(&self, nonce: &[u8]) -> CryptoResult<Block> {
        let block_size = self.cipher.block_size();
        let mut nonce_formatted = Zeroizing::new(new_array(block_size));
        let mut stretch = Zeroizing::new([0u8; 24]);

        let nonce_len = nonce.len();

        nonce_formatted[0] = (((TAG_SIZE * 8) % 128) as u8) << 1;
        nonce_formatted[block_size - nonce_len..block_size].copy_from_slice(nonce);
        nonce_formatted[block_size - nonce_len - 1] |= 1;

        let mut ktop = Zeroizing::new((*nonce_formatted).clone());
        ktop[block_size - 1] &= 0xc0;
        self.cipher.encrypt_block(&mut ktop)?;

        stretch[..16].copy_from_slice(&ktop[..16]);
        for i in 0..8 {
            stretch[16 + i] = ktop[i] ^ ktop[i + 1];
        }

        let bottom = nonce_formatted[block_size - 1] & 0x3f;
        let shift = bottom % 8;
        let byte_offset = (bottom / 8) as usize;

        let mut offset = new_array(block_size);

        for i in 0..block_size {
            let src_idx = byte_offset + i;
            if src_idx < 24 {
                offset[i] = stretch[src_idx];
            }
        }

        if shift > 0 {
            let mut carry = 0u8;
            for i in (0..block_size).rev() {
                let new_carry = offset[i] >> (8 - shift);
                offset[i] = (offset[i] << shift) | carry;
                carry = new_carry;
            }

            if byte_offset + block_size < 24 {
                let mask = 0xff << (8 - shift);
                offset[block_size - 1] |= (stretch[byte_offset + block_size] & mask) >> (8 - shift);
            }
        }

        Ok(offset)
    }

    /// `HASH(K, A)`: fold the additional data into `sum`. AAD keeps its own
    /// offset chain, so the message offset is untouched.
    fn aad_sum(&self, additional_data: &[u8], sum: &mut Block) -> CryptoResult<()> {
        if additional_data.is_empty() {
            return Ok(());
        }

        let block_size = self.cipher.block_size();
        let mut ad_offset = Zeroizing::new(new_array(block_size));
        let ad_full_blocks = additional_data.len() / block_size;

        for i in 0..ad_full_blocks {
            let start = i * block_size;
            let end = start + block_size;
            let mut block = Zeroizing::new(new_array(block_size));
            block[..block_size].copy_from_slice(&additional_data[start..end]);

            Self::xor_blocks(&mut ad_offset, self.get_l(i + 1));
            Self::xor_blocks(&mut block, &ad_offset);
            self.cipher.encrypt_block(&mut block)?;
            Self::xor_blocks(sum, &block);
        }

        let remaining = additional_data.len() % block_size;
        if remaining > 0 {
            Self::xor_blocks(&mut ad_offset, &self.l_star[..block_size]);
            let mut block = Zeroizing::new(new_array(block_size));
            let start = ad_full_blocks * block_size;
            block[..remaining].copy_from_slice(&additional_data[start..start + remaining]);
            block[remaining] = 0x80;
            Self::xor_blocks(&mut block, &ad_offset);
            self.cipher.encrypt_block(&mut block)?;
            Self::xor_blocks(sum, &block);
        }

        Ok(())
    }

    /// Portable whole-block loop: `Offset_i = Offset_{i-1} xor L_{ntz(i)}`,
    /// the checksum accumulates the plaintext, the offset is written back.
    fn portable_block_loop(
        &self,
        inout: &mut [u8],
        offset: &mut Block,
        checksum: &mut Block,
        enc: bool,
    ) -> CryptoResult<()> {
        let block_size = self.cipher.block_size();
        let full_blocks = inout.len() / block_size;

        for i in 0..full_blocks {
            let start = i * block_size;
            let end = start + block_size;
            let block = &mut inout[start..end];

            Self::xor_blocks(offset, self.get_l(i + 1));

            if enc {
                for j in 0..block_size {
                    checksum[j] ^= block[j];
                }
            }

            Self::xor_blocks(block, offset);
            if enc {
                self.cipher.encrypt_block(block)?;
            } else {
                self.cipher.decrypt_block(block)?;
            }
            Self::xor_blocks(block, offset);

            if !enc {
                for j in 0..block_size {
                    checksum[j] ^= block[j];
                }
            }
        }

        Ok(())
    }

    /// The trailing partial block, if any: `Offset_* = Offset_m xor L_*`,
    /// `Pad = E_K(Offset_*)`, and the checksum's `0x80` padding bit.
    fn tail(
        &self,
        inout: &mut [u8],
        offset: &mut Block,
        checksum: &mut Block,
        enc: bool,
    ) -> CryptoResult<()> {
        let block_size = self.cipher.block_size();
        let full_blocks = inout.len() / block_size;
        let remaining = inout.len() % block_size;
        if remaining == 0 {
            return Ok(());
        }

        Self::xor_blocks(offset, &self.l_star[..block_size]);
        let mut pad = Zeroizing::new(offset.clone());
        self.cipher.encrypt_block(&mut pad)?;

        let start = full_blocks * block_size;
        if enc {
            for i in 0..remaining {
                checksum[i] ^= inout[start + i];
                inout[start + i] ^= pad[i];
            }
        } else {
            for i in 0..remaining {
                inout[start + i] ^= pad[i];
                checksum[i] ^= inout[start + i];
            }
        }
        checksum[remaining] ^= 0x80;
        Ok(())
    }

    /// `Tag = E_K(Checksum xor Offset_m xor L_$ ) xor HASH(K, A)`, truncated.
    fn finalize_tag(
        &self,
        checksum: &mut Block,
        offset: &Block,
        sum: &Block,
    ) -> CryptoResult<[u8; TAG_SIZE]> {
        let block_size = self.cipher.block_size();
        Self::xor_blocks(checksum, &offset[..block_size]);
        Self::xor_blocks(checksum, &self.l_dollar[..block_size]);
        self.cipher.encrypt_block(checksum)?;
        Self::xor_blocks(checksum, &sum[..block_size]);

        let mut tag = [0u8; TAG_SIZE];
        tag.copy_from_slice(&checksum[..TAG_SIZE]);
        Ok(tag)
    }
}

impl<const TAG_SIZE: usize, const NONCE_SIZE: usize, T: BlockCipher> AeadUser
    for Ocb3Cipher<TAG_SIZE, NONCE_SIZE, T>
{
    fn nonce_size(&self) -> usize {
        NONCE_SIZE
    }

    fn tag_size(&self) -> usize {
        TAG_SIZE
    }
}

impl<const TAG_SIZE: usize, const NONCE_SIZE: usize, T: BlockCipher> Aead<TAG_SIZE>
    for Ocb3Cipher<TAG_SIZE, NONCE_SIZE, T>
{
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; TAG_SIZE]> {
        if nonce.len() != NONCE_SIZE {
            return Err(CryptoError::InvalidNonceSize {
                expected: "the configured nonce length",
                actual: nonce.len(),
            });
        }

        let block_size = self.cipher.block_size();
        let mut offset = Zeroizing::new(self.process_nonce(nonce)?);
        let mut checksum = Zeroizing::new(new_array(block_size));
        let mut sum = Zeroizing::new(new_array(block_size));

        self.aad_sum(additional_data, &mut sum)?;
        self.portable_block_loop(inout, &mut offset, &mut checksum, true)?;
        self.tail(inout, &mut offset, &mut checksum, true)?;

        self.finalize_tag(&mut checksum, &offset, &sum)
    }

    fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()> {
        if nonce.len() != NONCE_SIZE {
            return Err(CryptoError::InvalidNonceSize {
                expected: "the configured nonce length",
                actual: nonce.len(),
            });
        }

        if tag.len() != TAG_SIZE {
            return Err(CryptoError::InvalidTagSize {
                expected: "the configured tag length",
                actual: tag.len(),
            });
        }

        let block_size = self.cipher.block_size();
        let mut offset = Zeroizing::new(self.process_nonce(nonce)?);
        let mut checksum = Zeroizing::new(new_array(block_size));
        let mut sum = Zeroizing::new(new_array(block_size));

        self.aad_sum(additional_data, &mut sum)?;
        self.portable_block_loop(inout, &mut offset, &mut checksum, false)?;
        self.tail(inout, &mut offset, &mut checksum, false)?;

        let computed_tag = Zeroizing::new(self.finalize_tag(&mut checksum, &offset, &sum)?);
        if !constant_time_eq(computed_tag.as_slice(), tag) {
            inout.zeroize();
            return Err(CryptoError::AuthenticationFailed);
        }

        Ok(())
    }
}

fn new_array(block_size: usize) -> Block {
    Block::zeroed(block_size)
}

// ---- AES-OCB3 (with optional AES-NI fused body on x86_64) --------------

/// AES-OCB3 authenticated encryption cipher.
///
/// Uses the fused AES-NI whole-block body (`CRYPTO_ocb128_{encrypt,decrypt}`)
/// on `x86_64` when AES-NI is available, and falls back transparently to the
/// portable implementation on all other platforms.
pub struct AesOcb3<const TAG_SIZE: usize = 16, const NONCE_SIZE: usize = 12> {
    inner: Ocb3Cipher<TAG_SIZE, NONCE_SIZE, Aes>,
}

impl<const TAG_SIZE: usize, const NONCE_SIZE: usize> core::fmt::Debug
    for AesOcb3<TAG_SIZE, NONCE_SIZE>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AesOcb3").finish_non_exhaustive()
    }
}

impl AesOcb3<16, 12> {
    /// Creates a new AES-OCB3 cipher with 16-byte tags and 12-byte nonces.
    pub fn new(key: &[u8]) -> CryptoResult<Self> {
        Self::from_key(key)
    }
}

impl<const TAG_SIZE: usize, const NONCE_SIZE: usize> AesOcb3<TAG_SIZE, NONCE_SIZE> {
    /// Creates a new AES-OCB3 cipher from a 16-, 24-, or 32-byte AES key.
    pub fn from_key(key: &[u8]) -> CryptoResult<Self> {
        Self::from_cipher(Aes::new(key)?)
    }

    /// Creates a new AES-OCB3 cipher from an existing [`Aes`] instance.
    pub fn from_cipher(cipher: Aes) -> CryptoResult<Self> {
        Ok(Self {
            inner: Ocb3Cipher::new(cipher)?,
        })
    }

    #[cfg(crown_x86_64_asm)]
    fn validate_nonce(&self, nonce: &[u8]) -> CryptoResult<()> {
        if nonce.len() != NONCE_SIZE {
            return Err(CryptoError::InvalidNonceSize {
                expected: "the configured nonce length",
                actual: nonce.len(),
            });
        }
        Ok(())
    }

    /// The AES-NI schedule for `enc`, or `None` when the fused body is not
    /// available. OCB decryption runs the inverse cipher.
    #[cfg(crown_x86_64_asm)]
    fn fused_key(&self, enc: bool) -> Option<aesni::AesKey> {
        if !aesni::supported() {
            return None;
        }
        Some(*self.inner.cipher.bulk_schedule(enc))
    }

    /// Whole-block loop: the fused body when available, the portable loop
    /// otherwise. `Offset_i = Offset_{i-1} xor L_{ntz(i)}` for the 1-based
    /// block index, so `start_block_num` is 1.
    #[cfg(crown_x86_64_asm)]
    fn block_loop(
        &self,
        inout: &mut [u8],
        offset: &mut Block,
        checksum: &mut Block,
        enc: bool,
    ) -> CryptoResult<()> {
        let block_size = self.inner.cipher.block_size();
        let full_blocks = inout.len() / block_size;
        if full_blocks == 0 {
            return Ok(());
        }

        let Some(key) = self.fused_key(enc) else {
            return self.inner.portable_block_loop(inout, offset, checksum, enc);
        };

        // The assembly wants the `L_i` table at a 16-byte stride; the stored
        // table is `MAX_BLOCK_SIZE` wide so that one OCB3 type serves every
        // cipher.
        let mut l = Zeroizing::new([[0u8; 16]; 64]);
        for (i, entry) in self.inner.l.iter().enumerate() {
            l[i].copy_from_slice(&entry[..16]);
        }

        let mut off = Zeroizing::new([0u8; 16]);
        off.copy_from_slice(&offset[..16]);
        let mut ck = Zeroizing::new([0u8; 16]);
        ck.copy_from_slice(&checksum[..16]);

        aesni::ocb_crypt(
            &mut inout[..full_blocks * 16],
            full_blocks,
            &key,
            1,
            &mut off,
            &l,
            &mut ck,
            enc,
        );

        offset[..16].copy_from_slice(&*off);
        checksum[..16].copy_from_slice(&*ck);
        Ok(())
    }
}

impl<const TAG_SIZE: usize, const NONCE_SIZE: usize> AeadUser for AesOcb3<TAG_SIZE, NONCE_SIZE> {
    fn nonce_size(&self) -> usize {
        NONCE_SIZE
    }

    fn tag_size(&self) -> usize {
        TAG_SIZE
    }
}

impl<const TAG_SIZE: usize, const NONCE_SIZE: usize> Aead<TAG_SIZE>
    for AesOcb3<TAG_SIZE, NONCE_SIZE>
{
    fn seal_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<[u8; TAG_SIZE]> {
        #[cfg(crown_x86_64_asm)]
        {
            self.validate_nonce(nonce)?;

            let block_size = self.inner.cipher.block_size();
            let mut offset = Zeroizing::new(self.inner.process_nonce(nonce)?);
            let mut checksum = Zeroizing::new(new_array(block_size));
            let mut sum = Zeroizing::new(new_array(block_size));

            self.inner.aad_sum(additional_data, &mut sum)?;
            self.block_loop(inout, &mut offset, &mut checksum, true)?;
            self.inner.tail(inout, &mut offset, &mut checksum, true)?;

            self.inner.finalize_tag(&mut checksum, &offset, &sum)
        }

        #[cfg(not(crown_x86_64_asm))]
        self.inner
            .seal_in_place_separate_tag(inout, nonce, additional_data)
    }

    fn open_in_place_separate_tag(
        &self,
        inout: &mut [u8],
        tag: &[u8],
        nonce: &[u8],
        additional_data: &[u8],
    ) -> CryptoResult<()> {
        #[cfg(crown_x86_64_asm)]
        {
            self.validate_nonce(nonce)?;
            if tag.len() != TAG_SIZE {
                return Err(CryptoError::InvalidTagSize {
                    expected: "the configured tag length",
                    actual: tag.len(),
                });
            }

            let block_size = self.inner.cipher.block_size();
            let mut offset = Zeroizing::new(self.inner.process_nonce(nonce)?);
            let mut checksum = Zeroizing::new(new_array(block_size));
            let mut sum = Zeroizing::new(new_array(block_size));

            self.inner.aad_sum(additional_data, &mut sum)?;
            self.block_loop(inout, &mut offset, &mut checksum, false)?;
            self.inner.tail(inout, &mut offset, &mut checksum, false)?;

            let computed = Zeroizing::new(self.inner.finalize_tag(&mut checksum, &offset, &sum)?);
            if !constant_time_eq(computed.as_slice(), tag) {
                inout.zeroize();
                return Err(CryptoError::AuthenticationFailed);
            }

            Ok(())
        }

        #[cfg(not(crown_x86_64_asm))]
        self.inner
            .open_in_place_separate_tag(inout, tag, nonce, additional_data)
    }
}

#[cfg(test)]
mod block_size_tests {
    use super::*;
    use crate::block::camellia::Camellia;

    struct Dummy64BlockCipher;

    impl BlockCipher for Dummy64BlockCipher {
        fn block_size(&self) -> usize {
            8
        }
        fn encrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
            if inout.len() != 8 {
                return Err(CryptoError::InvalidBlockSize(inout.len()));
            }
            Ok(())
        }
        fn decrypt_block(&self, inout: &mut [u8]) -> CryptoResult<()> {
            if inout.len() != 8 {
                return Err(CryptoError::InvalidBlockSize(inout.len()));
            }
            Ok(())
        }
    }

    #[test]
    fn ocb3_rejects_non_128_bit_block_cipher_without_panicking() {
        assert_eq!(
            Ocb3Cipher::<8, 7, _>::new(Dummy64BlockCipher).err(),
            Some(CryptoError::UnsupportedBlockSize(8))
        );
        #[cfg(feature = "legacy")]
        {
            use crate::block::blowfish::Blowfish;
            use crate::block::des::Des;
            assert_eq!(
                Blowfish::new(&[0x11u8; 16])
                    .unwrap()
                    .to_ocb3::<8, 7>()
                    .err(),
                Some(CryptoError::UnsupportedBlockSize(8))
            );
            assert_eq!(
                Des::new(&[0x11u8; 8]).unwrap().to_ocb3::<8, 7>().err(),
                Some(CryptoError::UnsupportedBlockSize(8))
            );
        }
    }

    #[test]
    fn camellia_supports_ocb3() {
        let key = [0x42u8; 16];
        let nonce = [0x24u8; 12];
        let aead = Camellia::new(&key, None)
            .unwrap()
            .to_ocb3::<16, 12>()
            .unwrap();
        let pt = *b"camellia ocb3 roundtrip payload!";
        let mut buf = pt;
        let tag = aead
            .seal_in_place_separate_tag(&mut buf, &nonce, b"aad")
            .unwrap();
        assert_ne!(buf, pt);
        aead.open_in_place_separate_tag(&mut buf, &tag, &nonce, b"aad")
            .unwrap();
        assert_eq!(buf, pt);
    }
}

#[cfg(all(test, crown_x86_64_asm))]
mod asm_tests {
    use super::*;

    /// The fused AES-NI body must agree with the portable loop on every
    /// message length, including the empty message and the partial-block tail.
    /// On a CPU without AES-NI both sides take the portable loop, so this
    /// then compares that with itself.
    #[test]
    fn aesni_fused_matches_portable() {
        let key = [0x11u8; 16];
        let nonce = [0x22u8; 12];
        let aad = [0x33u8; 24];

        let fused = AesOcb3::<16, 12>::from_cipher(Aes::new(&key).unwrap()).unwrap();
        let portable = Ocb3Cipher::<16, 12, Aes>::new(Aes::new(&key).unwrap()).unwrap();

        let msg_buf: [u8; 100] = core::array::from_fn(|i| i as u8);
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 64, 100] {
            let msg = &msg_buf[..len];

            let mut x_buf = msg_buf;
            let mut y_buf = msg_buf;
            let x = &mut x_buf[..len];
            let y = &mut y_buf[..len];
            let tag_fused = fused.seal_in_place_separate_tag(x, &nonce, &aad).unwrap();
            let tag_portable = portable
                .seal_in_place_separate_tag(y, &nonce, &aad)
                .unwrap();
            assert_eq!(x, y, "ciphertext differs at len={len}");
            assert_eq!(tag_fused, tag_portable, "tag differs at len={len}");

            fused
                .open_in_place_separate_tag(x, &tag_fused, &nonce, &aad)
                .unwrap();
            assert_eq!(x, msg, "roundtrip differs at len={len}");
        }
    }
}
