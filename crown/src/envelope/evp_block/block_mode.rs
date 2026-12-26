use crate::error::CryptoResult;
use crate::modes::{BlockDecryptor, BlockEncryptor};
use alloc::boxed::Box;

trait ErasedBlockModeInner: Send + Sync {
    fn block_size(&self) -> usize;
    fn encrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()>;
    fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()>;
}

pub struct ErasedBlockMode(Box<dyn ErasedBlockModeInner>);

impl ErasedBlockMode {
    pub fn new_cbc(
        enc: impl BlockEncryptor + Send + Sync + 'static,
        dec: impl BlockDecryptor + Send + Sync + 'static,
    ) -> Self {
        struct Wrapper<T, U> {
            enc: T,
            dec: U,
        }

        impl<T, U> ErasedBlockModeInner for Wrapper<T, U>
        where
            T: BlockEncryptor + Send + Sync + 'static,
            U: BlockDecryptor + Send + Sync + 'static,
        {
            fn block_size(&self) -> usize {
                self.enc.block_size()
            }

            fn encrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
                self.enc.encrypt(inout)
            }

            fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
                self.dec.decrypt(inout)
            }
        }
        Self(Box::new(Wrapper { enc, dec }))
    }

    pub fn block_size(&self) -> usize {
        self.0.block_size()
    }

    pub fn encrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        self.0.encrypt(inout)
    }

    pub fn decrypt(&mut self, inout: &mut [u8]) -> CryptoResult<()> {
        self.0.decrypt(inout)
    }
}
