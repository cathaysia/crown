//! # Padding Schemes
//!
//! This module defines padding schemes for buffer alignment in block cipher operations.
//! Padding enables block ciphers to handle data of arbitrary length by filling incomplete
//! blocks, effectively allowing enhanced block ciphers to operate like stream ciphers.

mod pkcs7;
pub use pkcs7::Pkcs7;

mod block_padding;
pub use block_padding::*;

use crate::{
    error::{CryptoError, CryptoResult},
    modes::{BlockDecryptor, BlockEncryptor, BlockModeUser},
};
use zeroize::Zeroize;

/// Block padding and unpadding strategy for block-aligned cipher modes.
pub trait Padding: Send + Sync {
    /// Pad `block` in place starting at byte offset `pos`.
    fn pad(&self, block: &mut [u8], pos: usize) -> CryptoResult<()>;
    /// Validate and strip padding from `block`, returning the unpadded prefix.
    fn unpad<'a>(&self, block: &'a [u8]) -> CryptoResult<&'a [u8]>;
}

/// Extension trait wrapping a block mode with a [`Padding`] implementation.
pub trait ToPaddingCrypt<C> {
    /// Wrap `self` with `padding` to encrypt and decrypt arbitrary-length payloads.
    fn to_padding_crypt<P: Padding>(self, padding: P) -> BlockPadding<C, P>;
}

impl<C> ToPaddingCrypt<C> for C
where
    C: BlockModeUser,
{
    fn to_padding_crypt<P>(self, padding: P) -> BlockPadding<C, P>
    where
        P: Padding,
    {
        BlockPadding {
            cipher: self,
            padding,
        }
    }
}

/// Block-mode adapter pairing a block cipher mode `C` with a [`Padding`] scheme `P`.
pub struct BlockPadding<C, P> {
    cipher: C,
    padding: P,
}

impl<C, P> core::fmt::Debug for BlockPadding<C, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BlockPadding").finish_non_exhaustive()
    }
}

impl<C, P> BlockPadding<C, P>
where
    C: BlockModeUser,
    P: Padding,
{
    /// Wrap `cipher` with `padding`.
    pub const fn new(cipher: C, padding: P) -> Self {
        BlockPadding { cipher, padding }
    }

    /// Return the underlying cipher mode's block size in bytes.
    pub fn block_size(&self) -> usize {
        self.cipher.block_size()
    }
}

impl<C, P> BlockPadding<C, P>
where
    C: BlockEncryptor,
    P: Padding,
{
    /// Encrypts the input data with padding
    ///
    /// ```svgbob
    /// |<------------ inout ----------->|
    /// +----------------+---------+-----+
    /// |   plaintext    | padding |     |
    /// +----------------+---------+-----+
    /// |<------- returns -------->|
    /// ```
    ///
    pub fn encrypt(&mut self, inout: &mut [u8], pos: usize) -> CryptoResult<usize> {
        let bs = self.block_size();
        if bs == 0 {
            return Err(CryptoError::InvalidBlockSize(0));
        }
        if pos > inout.len() {
            return Err(CryptoError::InvalidLength);
        }
        let mut end = pos.div_ceil(bs) * bs;

        let start = (pos / bs) * bs;
        if start == end {
            end = start + bs;
        }
        if end > inout.len() {
            return Err(CryptoError::InvalidLength);
        }
        self.padding.pad(&mut inout[start..end], pos - start)?;
        self.cipher.encrypt(&mut inout[..end])?;

        Ok(end)
    }

    /// Append padding to `inout` and encrypt it in place.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn encrypt_alloc(&mut self, inout: &mut alloc::vec::Vec<u8>) -> CryptoResult<()> {
        let bs = self.block_size();
        if bs == 0 {
            return Err(CryptoError::InvalidBlockSize(0));
        }
        let pos = inout.len();
        let mut len = inout.len().div_ceil(bs) * bs;
        if pos == len {
            len += bs;
        }
        #[cfg(debug_assertions)]
        assert!(len > pos);

        inout.resize(len, 0);
        self.encrypt(inout, pos)?;
        Ok(())
    }
}

impl<C, P> BlockPadding<C, P>
where
    C: BlockDecryptor,
    P: Padding,
{
    /// Decrypts the input data with padding
    ///
    /// ```svgbob
    /// |<------- inout ---------->|
    /// +----------------+---------+
    /// |   plaintext    | padding |
    /// +----------------+---------+
    /// |<-- returns --->|
    /// ```
    ///
    pub fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<usize> {
        let bs = self.block_size();
        if bs == 0 {
            return Err(CryptoError::InvalidBlockSize(0));
        }
        if inout.is_empty() || !inout.len().is_multiple_of(bs) {
            return Err(CryptoError::InvalidLength);
        }

        self.cipher.decrypt(inout)?;
        let start = inout.len() - bs;
        let end = inout.len();

        let new_array = match self.padding.unpad(&inout[start..end]) {
            Ok(unpadded) => unpadded,
            Err(err) => {
                inout.zeroize();
                return Err(err);
            }
        };
        let len = new_array.len();

        Ok(start + len)
    }

    /// Decrypt `inout` in place and truncate the verified padding bytes.
    #[cfg(feature = "alloc")]
    #[cfg_attr(docsrs, doc(cfg(feature = "alloc")))]
    pub fn decrypt_alloc(&mut self, inout: &mut alloc::vec::Vec<u8>) -> CryptoResult<()> {
        let len = self.decrypt(inout)?;
        inout.truncate(len);
        Ok(())
    }
}
