use super::*;
#[cfg(feature = "marshal")]
use crate::error::CryptoResult;
#[cfg(feature = "marshal")]
use crate::mac::hmac::Marshalable;
use crate::{
    core::{ExtendableOutput, Update},
    hash::{Hash, HashUser},
};
use alloc::vec;
use alloc::vec::Vec;

#[derive(Clone)]
pub struct Shake<const N: usize> {
    pub(crate) d: Sha3<N>,

    // initBlock is the cSHAKE specific initialization set of bytes. It is initialized
    // by newCShake function and stores concatenation of N followed by S, encoded
    // by the method specified in 3.3 of [1].
    // It is stored here in order for Reset() to be able to put context into
    // initial state.
    pub(crate) init_block: Vec<u8>,
}

fn bytepad(data: &[u8], rate: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + data.len() + rate - 1);
    out.extend_from_slice(&left_encode(rate as u64));
    out.extend_from_slice(data);
    let padlen = rate - (out.len() % rate);
    if padlen < rate {
        out.resize(out.len() + padlen, 0);
    }
    out
}

fn left_encode(x: u64) -> Vec<u8> {
    // Let n be the smallest positive integer for which 2^(8n) > x.
    let n = if x == 0 {
        1
    } else {
        (64 - x.leading_zeros()).div_ceil(8)
    } as usize;

    // Return n || x with n as a byte and x an n bytes in big-endian order.
    let mut b = vec![0u8; n + 1];
    b[0] = n as u8;

    for i in 0..n {
        b[n - i] = (x >> (i * 8)) as u8;
    }

    b
}

pub(crate) fn new_cshake<const N: usize>(n: &[u8], s: &[u8], rate: usize, dsbyte: u8) -> Shake<N> {
    let mut c = Shake {
        d: Sha3 {
            a: [0; 200],
            n: 0,
            rate,
            dsbyte,
        },
        init_block: Vec::with_capacity(9 + n.len() + 9 + s.len()), // leftEncode returns max 9 bytes
    };

    c.init_block
        .extend_from_slice(&left_encode((n.len() * 8) as u64));
    c.init_block.extend_from_slice(n);
    c.init_block
        .extend_from_slice(&left_encode((s.len() * 8) as u64));
    c.init_block.extend_from_slice(s);

    let padded = bytepad(&c.init_block, c.d.rate);
    c.d.update(&padded);
    c
}

#[cfg(feature = "marshal")]
impl<const N: usize> Marshalable for Shake<N> {
    fn marshal_size(&self) -> usize {
        207 + self.init_block.len()
    }

    fn marshal_into(&self, mut b: &mut [u8]) -> CryptoResult<usize> {
        use bytes::BufMut;
        let len = b.len();
        if len < self.marshal_size() {
            return Err(crate::error::CryptoError::BufferTooSmall);
        }
        let consume = self.d.marshal_into(b)?;
        b = &mut b[consume..];
        b.put_slice(&self.init_block);
        Ok(len - b.len())
    }

    fn unmarshal_binary(&mut self, b: &[u8]) -> CryptoResult<()> {
        const MARSHALED_SIZE: usize = 207; // magic(4) + rate(1) + state(200) + n(1) + direction(1)

        if b.len() < MARSHALED_SIZE {
            return Err(crate::error::CryptoError::InvalidHashState);
        }

        self.d.unmarshal_binary(&b[..MARSHALED_SIZE])?;
        self.init_block = b[MARSHALED_SIZE..].to_vec();
        Ok(())
    }
}

impl<const N: usize> Update for Shake<N> {
    fn update(&mut self, p: &[u8]) {
        self.d.update(p);
    }
}

impl<const N: usize> ExtendableOutput for Shake<N> {
    type Reader = ShakeReader;

    fn finalize_xof(self) -> ShakeReader {
        self.d.into_reader()
    }
}

impl<const N: usize> HashUser for Shake<N> {
    fn block_size(&self) -> usize {
        self.d.block_size()
    }

    fn size(&self) -> usize {
        self.d.size()
    }

    fn reset(&mut self) {
        self.d.reset();
        if !self.init_block.is_empty() {
            let padded = bytepad(&self.init_block, self.d.rate);
            self.d.update(&padded);
        }
    }
}

impl<const N: usize> Hash<N> for Shake<N> {
    /// Compute the default-length digest (32 bytes for SHAKE128, 64 bytes for
    /// SHAKE256) without modifying the absorbing state.
    fn sum(&mut self) -> [u8; N] {
        self.d.sum()
    }

    fn finalize(self) -> [u8; N] {
        self.d.finalize()
    }
}
