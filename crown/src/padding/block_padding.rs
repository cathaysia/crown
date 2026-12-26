use crate::error::{CryptoError, CryptoResult};
use crate::padding::Padding;

/// ANSI X.923 padding: zero bytes followed by the padding length in the last byte.
#[derive(Debug, Clone, Copy, Default)]
pub struct AnsiX923;

impl Padding for AnsiX923 {
    fn pad(&self, block: &mut [u8], pos: usize) {
        let bs = block.len();
        debug_assert!(pos < bs);
        let pad_len = bs - pos;
        block[pos..bs - 1].fill(0);
        block[bs - 1] = pad_len as u8;
    }

    fn unpad<'a>(&self, block: &'a [u8]) -> CryptoResult<&'a [u8]> {
        let bs = block.len();
        if bs == 0 || bs > 255 {
            return Err(CryptoError::UnpadError);
        }
        let n = block[bs - 1] as usize;
        if n == 0 || n > bs {
            return Err(CryptoError::UnpadError);
        }
        let start = bs - n;
        let mut diff = 0u8;
        for &b in &block[start..bs - 1] {
            diff |= b;
        }
        if diff != 0 {
            return Err(CryptoError::UnpadError);
        }
        Ok(&block[..start])
    }
}

/// ISO 10126 padding: arbitrary padding bytes (zero-filled deterministically here)
/// followed by the padding length in the last byte.
#[derive(Debug, Clone, Copy, Default)]
pub struct Iso10126;

impl Padding for Iso10126 {
    fn pad(&self, block: &mut [u8], pos: usize) {
        let bs = block.len();
        debug_assert!(pos < bs);
        let pad_len = bs - pos;
        block[pos..bs - 1].fill(0);
        block[bs - 1] = pad_len as u8;
    }

    fn unpad<'a>(&self, block: &'a [u8]) -> CryptoResult<&'a [u8]> {
        let bs = block.len();
        if bs == 0 || bs > 255 {
            return Err(CryptoError::UnpadError);
        }
        let n = block[bs - 1] as usize;
        if n == 0 || n > bs {
            return Err(CryptoError::UnpadError);
        }
        Ok(&block[..bs - n])
    }
}

/// ISO/IEC 7816-4 padding: `0x80` byte followed by zero bytes.
#[derive(Debug, Clone, Copy, Default)]
pub struct Iso7816;

impl Padding for Iso7816 {
    fn pad(&self, block: &mut [u8], pos: usize) {
        debug_assert!(pos < block.len());
        block[pos] = 0x80;
        block[pos + 1..].fill(0);
    }

    fn unpad<'a>(&self, block: &'a [u8]) -> CryptoResult<&'a [u8]> {
        for i in (0..block.len()).rev() {
            match block[i] {
                0x00 => continue,
                0x80 => return Ok(&block[..i]),
                _ => return Err(CryptoError::UnpadError),
            }
        }
        Err(CryptoError::UnpadError)
    }
}

/// No-op padding scheme for block-aligned inputs.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPadding;

impl Padding for NoPadding {
    fn pad(&self, _block: &mut [u8], _pos: usize) {}

    fn unpad<'a>(&self, block: &'a [u8]) -> CryptoResult<&'a [u8]> {
        Ok(block)
    }
}

/// Zero-byte padding: pads trailing bytes with `0x00` and strips trailing `0x00` bytes.
#[derive(Debug, Clone, Copy, Default)]
pub struct ZeroPadding;

impl Padding for ZeroPadding {
    fn pad(&self, block: &mut [u8], pos: usize) {
        block[pos..].fill(0);
    }

    fn unpad<'a>(&self, block: &'a [u8]) -> CryptoResult<&'a [u8]> {
        let mut end = block.len();
        while end > 0 && block[end - 1] == 0 {
            end -= 1;
        }
        Ok(&block[..end])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_x923_roundtrip_and_rejection() {
        let mut block = [0xAAu8; 16];
        block[..11].copy_from_slice(b"hello world");
        AnsiX923.pad(&mut block, 11);
        assert_eq!(&block[11..], &[0, 0, 0, 0, 5]);
        assert_eq!(AnsiX923.unpad(&block).unwrap(), b"hello world");

        // Any non-zero byte across the zero-padding loop endpoints (11, 12, 14) fails.
        for bad_idx in [11usize, 12, 14] {
            let mut bad_zero = block;
            bad_zero[bad_idx] = 1;
            assert_eq!(AnsiX923.unpad(&bad_zero), Err(CryptoError::UnpadError));
        }

        let mut bad_len = block;
        bad_len[15] = 0;
        assert_eq!(AnsiX923.unpad(&bad_len), Err(CryptoError::UnpadError));
        bad_len[15] = 17;
        assert_eq!(AnsiX923.unpad(&bad_len), Err(CryptoError::UnpadError));

        // Full-block padding (pos = 0).
        let mut full = [0xAAu8; 16];
        AnsiX923.pad(&mut full, 0);
        assert_eq!(&full[..15], &[0u8; 15]);
        assert_eq!(full[15], 16);
        assert_eq!(AnsiX923.unpad(&full).unwrap(), b"");

        // 1-byte padding (pos = 15).
        let mut one = [0xAAu8; 16];
        one[..15].copy_from_slice(b"123456789012345");
        AnsiX923.pad(&mut one, 15);
        assert_eq!(one[15], 1);
        assert_eq!(AnsiX923.unpad(&one).unwrap(), b"123456789012345");

        // Empty slice rejected.
        assert_eq!(AnsiX923.unpad(&[]), Err(CryptoError::UnpadError));

        // Max 255-byte block accepted.
        let mut max_block = [0xBBu8; 255];
        AnsiX923.pad(&mut max_block, 0);
        assert_eq!(&max_block[..254], &[0u8; 254]);
        assert_eq!(max_block[254], 255);
        assert_eq!(AnsiX923.unpad(&max_block).unwrap(), b"");

        // 256-byte block rejected.
        let mut oversized = [0u8; 256];
        oversized[255] = 1;
        assert_eq!(AnsiX923.unpad(&oversized), Err(CryptoError::UnpadError));
    }

    #[test]
    fn iso10126_roundtrip_and_rejection() {
        // Dirty buffer verifies pad zeroes padding bytes before the length byte.
        let mut block = [0xCCu8; 16];
        block[..5].copy_from_slice(b"crown");
        Iso10126.pad(&mut block, 5);
        assert_eq!(&block[5..15], &[0u8; 10]);
        assert_eq!(block[15], 11);
        assert_eq!(Iso10126.unpad(&block).unwrap(), b"crown");

        // Arbitrary non-zero pad bytes before the length byte are valid.
        block[5..15].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(Iso10126.unpad(&block).unwrap(), b"crown");

        // Full-block padding (pos = 0).
        let mut full = [0xCCu8; 16];
        Iso10126.pad(&mut full, 0);
        assert_eq!(&full[..15], &[0u8; 15]);
        assert_eq!(full[15], 16);
        assert_eq!(Iso10126.unpad(&full).unwrap(), b"");
        full[..15].fill(0x5A);
        assert_eq!(Iso10126.unpad(&full).unwrap(), b"");

        // 1-byte padding (pos = 15).
        let mut one = [0xCCu8; 16];
        one[..15].copy_from_slice(b"123456789012345");
        Iso10126.pad(&mut one, 15);
        assert_eq!(one[15], 1);
        assert_eq!(Iso10126.unpad(&one).unwrap(), b"123456789012345");

        // Invalid length bytes, empty slice, and 256-byte block rejected.
        block[15] = 0;
        assert_eq!(Iso10126.unpad(&block), Err(CryptoError::UnpadError));
        block[15] = 17;
        assert_eq!(Iso10126.unpad(&block), Err(CryptoError::UnpadError));
        assert_eq!(Iso10126.unpad(&[]), Err(CryptoError::UnpadError));

        let mut oversized = [0u8; 256];
        oversized[255] = 1;
        assert_eq!(Iso10126.unpad(&oversized), Err(CryptoError::UnpadError));
    }

    #[test]
    fn iso7816_roundtrip_and_rejection() {
        let mut block = [0xFFu8; 8];
        block[..3].copy_from_slice(b"abc");
        Iso7816.pad(&mut block, 3);
        assert_eq!(&block[3..], &[0x80, 0, 0, 0, 0]);
        assert_eq!(Iso7816.unpad(&block).unwrap(), b"abc");

        // Full-block padding (pos = 0).
        let mut full = [0xFFu8; 8];
        Iso7816.pad(&mut full, 0);
        assert_eq!(full, [0x80, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Iso7816.unpad(&full).unwrap(), b"");

        // Last-byte marker (pos = 7).
        let mut last = [0xFFu8; 8];
        last[..7].copy_from_slice(b"1234567");
        Iso7816.pad(&mut last, 7);
        assert_eq!(last[7], 0x80);
        assert_eq!(Iso7816.unpad(&last).unwrap(), b"1234567");

        // Payload containing an internal 0x80 byte stops at the trailing marker.
        assert_eq!(
            Iso7816.unpad(&[0x80, 0x00, 0x80, 0x00]).unwrap(),
            &[0x80, 0x00]
        );

        // Rejections: empty slice, all zeros, no marker, non-zero byte trailing after 0x80.
        assert_eq!(Iso7816.unpad(&[]), Err(CryptoError::UnpadError));
        assert_eq!(Iso7816.unpad(&[0u8; 8]), Err(CryptoError::UnpadError));
        assert_eq!(
            Iso7816.unpad(&[1, 2, 3, 4, 5, 6, 7, 8]),
            Err(CryptoError::UnpadError)
        );
        assert_eq!(
            Iso7816.unpad(&[0x80, 0x00, 0x01]),
            Err(CryptoError::UnpadError)
        );
    }

    #[test]
    fn zero_and_no_padding() {
        let mut block = [0xFFu8; 8];
        block[..4].copy_from_slice(b"test");
        ZeroPadding.pad(&mut block, 4);
        assert_eq!(&block[4..], &[0, 0, 0, 0]);
        assert_eq!(ZeroPadding.unpad(&block).unwrap(), b"test");
        assert_eq!(ZeroPadding.unpad(&[0u8; 8]).unwrap(), b"");
        assert_eq!(ZeroPadding.unpad(&[]).unwrap(), b"");
        assert_eq!(ZeroPadding.unpad(b"abcdefgh").unwrap(), b"abcdefgh");

        let mut nop = *b"12345678";
        NoPadding.pad(&mut nop, 4);
        assert_eq!(&nop, b"12345678");
        assert_eq!(NoPadding.unpad(&nop).unwrap(), b"12345678");
        assert_eq!(NoPadding.unpad(&[]).unwrap(), b"");
    }
}
