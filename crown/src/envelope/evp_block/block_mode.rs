use crate::modes::BlockMode;
use alloc::boxed::Box;

trait ErasedBlockModeInner: Send + Sync {
    fn block_size(&self) -> usize;
    fn encrypt(&mut self, inout: &mut [u8]);
    fn decrypt(&mut self, inout: &mut [u8]);
}

pub struct ErasedBlockMode(Box<dyn ErasedBlockModeInner>);

impl ErasedBlockMode {
    pub fn new_cbc(
        enc: impl BlockMode + Send + Sync + 'static,
        dec: impl BlockMode + Send + Sync + 'static,
    ) -> Self {
        struct Wrapper<T, U> {
            enc: T,
            dec: U,
        }

        impl<T, U> ErasedBlockModeInner for Wrapper<T, U>
        where
            T: BlockMode + Send + Sync + 'static,
            U: BlockMode + Send + Sync + 'static,
        {
            fn block_size(&self) -> usize {
                self.enc.block_size()
            }

            fn encrypt(&mut self, inout: &mut [u8]) {
                self.enc.encrypt(inout)
            }

            fn decrypt(&mut self, inout: &mut [u8]) {
                self.dec.encrypt(inout)
            }
        }
        Self(Box::new(Wrapper { enc, dec }))
    }

    pub fn block_size(&self) -> usize {
        self.0.block_size()
    }

    pub fn encrypt(&mut self, inout: &mut [u8]) {
        self.0.encrypt(inout)
    }

    pub fn decrypt(&mut self, inout: &mut [u8]) {
        self.0.decrypt(inout)
    }
}
