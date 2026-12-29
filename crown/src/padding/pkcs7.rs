use subtle::{Choice, ConstantTimeEq, ConstantTimeLess};

use super::Padding;
use crate::error::{CryptoError, CryptoResult};

/// PKCS#7 (RFC 5652 §6.3) block padding for block sizes in `1..=255`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pkcs7;

impl Pkcs7 {
    fn unpad_inner(block: &[u8], strict: bool) -> CryptoResult<&[u8]> {
        let bs = block.len();
        if bs == 0 || bs > 255 {
            return Err(CryptoError::UnpadError);
        }
        let pad_byte = block[bs - 1];
        let n = pad_byte as usize;
        let n_u32 = pad_byte as u32;
        let bs_u32 = bs as u32;

        let n_nonzero = !n_u32.ct_eq(&0);
        let n_le_bs = !bs_u32.ct_lt(&n_u32);

        let mut bad_pad = Choice::from(0u8);
        if strict {
            for (i, &b) in block.iter().enumerate() {
                let in_pad = !((i as u32 + n_u32).ct_lt(&bs_u32));
                let byte_mismatch = !b.ct_eq(&pad_byte);
                bad_pad |= in_pad & byte_mismatch;
            }
        }

        let valid = n_nonzero & n_le_bs & !bad_pad;
        if !bool::from(valid) {
            return Err(CryptoError::UnpadError);
        }
        Ok(&block[..bs - n])
    }
}

impl Padding for Pkcs7 {
    fn pad(&self, block: &mut [u8], pos: usize) -> CryptoResult<()> {
        if block.is_empty() || block.len() > 255 || pos >= block.len() {
            return Err(CryptoError::PadError);
        }
        let n = (block.len() - pos) as u8;
        block[pos..].fill(n);
        Ok(())
    }

    fn unpad<'a>(&self, block: &'a [u8]) -> CryptoResult<&'a [u8]> {
        Pkcs7::unpad_inner(block, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pkcs7_roundtrip_and_errors() {
        let mut block = [0x58, 0xb3, 0xa9, 0x0, 0x0, 0x0, 0x0, 0x0];
        Pkcs7.pad(&mut block, 3).unwrap();
        assert_eq!(&block, &[0x58, 0xb3, 0xa9, 0x05, 0x05, 0x05, 0x05, 0x05]);
        let unpad = Pkcs7.unpad(&block).unwrap();
        assert_eq!(unpad, &[0x58, 0xb3, 0xa9]);

        // Tampering any padding byte fails without panicking.
        for idx in 3..8 {
            let mut bad = block;
            bad[idx] ^= 0x01;
            assert_eq!(Pkcs7.unpad(&bad), Err(CryptoError::UnpadError));
        }

        // Zero and out-of-range length bytes fail.
        let mut zero_len = block;
        zero_len[7] = 0;
        assert_eq!(Pkcs7.unpad(&zero_len), Err(CryptoError::UnpadError));

        let mut over_len = block;
        over_len[7] = 9;
        assert_eq!(Pkcs7.unpad(&over_len), Err(CryptoError::UnpadError));

        // Empty block and >255-byte blocks return errors instead of panicking.
        let mut empty: [u8; 0] = [];
        assert_eq!(Pkcs7.pad(&mut empty, 0), Err(CryptoError::PadError));
        assert_eq!(Pkcs7.unpad(&empty), Err(CryptoError::UnpadError));

        let mut max_block = [0u8; 255];
        Pkcs7.pad(&mut max_block, 0).unwrap();
        assert!(max_block.iter().all(|&b| b == 255));
        assert_eq!(Pkcs7.unpad(&max_block).unwrap(), b"");

        let mut oversized = [0u8; 256];
        assert_eq!(Pkcs7.pad(&mut oversized, 0), Err(CryptoError::PadError));
        oversized[255] = 1;
        assert_eq!(Pkcs7.unpad(&oversized), Err(CryptoError::UnpadError));

        // pos >= block.len() returns PadError instead of panicking.
        let mut blk = [0u8; 16];
        assert_eq!(Pkcs7.pad(&mut blk, 16), Err(CryptoError::PadError));
        assert_eq!(Pkcs7.pad(&mut blk, 17), Err(CryptoError::PadError));
    }
}
