use alloc::boxed::Box;

use crown::hash::{sha256, sha512, Hash as CrownHash};
use crown::mac::hmac::MaybeMarshalable;
use rustls::crypto::hmac;
use zeroize::{Zeroize, Zeroizing};

pub(crate) static HMAC_SHA256: Hmac<32, sha256::Sha256> = Hmac(sha256::Sha256::new);
pub(crate) static HMAC_SHA384: Hmac<48, sha512::Sha384> = Hmac(sha512::Sha384::new);

pub(crate) struct Hmac<const N: usize, H>(fn() -> H);

impl<const N: usize, H> hmac::Hmac for Hmac<N, H>
where
    H: CrownHash<N> + MaybeMarshalable + Clone + Send + Sync + 'static,
{
    fn with_key(&self, key: &[u8]) -> Box<dyn hmac::Key> {
        let (inner, outer) = precompute_hmac_states(self.0, key);
        Box::new(HmacKey { inner, outer })
    }

    fn hash_output_len(&self) -> usize {
        N
    }
}

struct HmacKey<const N: usize, H> {
    inner: H,
    outer: H,
}

fn precompute_hmac_states<const N: usize, H>(hash_fn: fn() -> H, key: &[u8]) -> (H, H)
where
    H: CrownHash<N>,
{
    let mut inner = hash_fn();
    let block_size = inner.block_size();
    let mut block = Zeroizing::new(alloc::vec![0u8; block_size]);
    if key.len() > block_size {
        let mut hasher = hash_fn();
        hasher.update(key);
        let mut digest = hasher.finalize();
        let n = digest.len().min(block_size);
        block[..n].copy_from_slice(&digest[..n]);
        digest.zeroize();
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = block.clone();
    let mut opad = block;
    for byte in ipad.iter_mut() {
        *byte ^= 0x36;
    }
    for byte in opad.iter_mut() {
        *byte ^= 0x5c;
    }
    inner.update(&ipad);
    let mut outer = hash_fn();
    outer.update(&opad);
    (inner, outer)
}

impl<const N: usize, H> hmac::Key for HmacKey<N, H>
where
    H: CrownHash<N> + MaybeMarshalable + Clone + Send + Sync + 'static,
{
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> hmac::Tag {
        let mut inner = self.inner.clone();
        inner.update(first);
        for chunk in middle {
            inner.update(chunk);
        }
        inner.update(last);
        let mut inner_sum = inner.sum();
        let mut outer = self.outer.clone();
        outer.update(&inner_sum);
        inner_sum.zeroize();
        let mut tag = outer.sum();
        let out = hmac::Tag::new(&tag);
        tag.zeroize();
        out
    }

    fn tag_len(&self) -> usize {
        N
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::hmac::Hmac as RustlsHmac;

    use super::*;

    #[test]
    fn hmac_sha256_and_sha384_rfc4231_kats_and_concat() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        const TC2_KEY: &[u8] = b"Jefe";
        const TC2_DATA: &[u8] = b"what do ya want for nothing?";
        const TC2_SHA256: [u8; 32] = [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43,
        ];
        const TC2_SHA384: [u8; 48] = [
            0xaf, 0x45, 0xd2, 0xe3, 0x76, 0x48, 0x40, 0x31, 0x61, 0x7f, 0x78, 0xd2, 0xb5, 0x8a,
            0x6b, 0x1b, 0x9c, 0x7e, 0xf4, 0x64, 0xf5, 0xa0, 0x1b, 0x47, 0xe4, 0x2e, 0xc3, 0x73,
            0x63, 0x22, 0x44, 0x5e, 0x8e, 0x22, 0x40, 0xca, 0x5e, 0x69, 0xe2, 0xc7, 0x8b, 0x32,
            0x39, 0xec, 0xfa, 0xb2, 0x16, 0x49,
        ];

        // RFC 4231 Test Case 6: 131-byte key (exceeds both 64B and 128B hash block sizes).
        const TC6_KEY: [u8; 131] = [0xaa; 131];
        const TC6_DATA: &[u8] = b"Test Using Larger Than Block-Size Key - Hash Key First";
        const TC6_SHA256: [u8; 32] = [
            0x60, 0xe4, 0x31, 0x59, 0x1e, 0xe0, 0xb6, 0x7f, 0x0d, 0x8a, 0x26, 0xaa, 0xcb, 0xf5,
            0xb7, 0x7f, 0x8e, 0x0b, 0xc6, 0x21, 0x37, 0x28, 0xc5, 0x14, 0x05, 0x46, 0x04, 0x0f,
            0x0e, 0xe3, 0x7f, 0x54,
        ];
        const TC6_SHA384: [u8; 48] = [
            0x4e, 0xce, 0x08, 0x44, 0x85, 0x81, 0x3e, 0x90, 0x88, 0xd2, 0xc6, 0x3a, 0x04, 0x1b,
            0xc5, 0xb4, 0x4f, 0x9e, 0xf1, 0x01, 0x2a, 0x2b, 0x58, 0x8f, 0x3c, 0xd1, 0x1f, 0x05,
            0x03, 0x3a, 0xc4, 0xc6, 0x0c, 0x2e, 0xf6, 0xab, 0x40, 0x30, 0xfe, 0x82, 0x96, 0x24,
            0x8d, 0xf1, 0x63, 0xf4, 0x49, 0x52,
        ];

        assert_eq!(HMAC_SHA256.hash_output_len(), 32);
        assert_eq!(HMAC_SHA384.hash_output_len(), 48);

        let k2_256 = HMAC_SHA256.with_key(TC2_KEY);
        assert_eq!(k2_256.tag_len(), 32);
        assert_eq!(k2_256.sign_concat(TC2_DATA, &[], &[]).as_ref(), &TC2_SHA256);
        assert_eq!(
            k2_256
                .sign_concat(b"what ", &[b"do ya ", b"want for "], b"nothing?")
                .as_ref(),
            &TC2_SHA256
        );
        assert_eq!(
            k2_256.sign_concat(&[], &[TC2_DATA], &[]).as_ref(),
            &TC2_SHA256
        );

        let k2_384 = HMAC_SHA384.with_key(TC2_KEY);
        assert_eq!(k2_384.tag_len(), 48);
        assert_eq!(
            k2_384
                .sign_concat(b"what ", &[b"do ya ", b"want for "], b"nothing?")
                .as_ref(),
            &TC2_SHA384
        );

        assert_eq!(
            HMAC_SHA256
                .with_key(&TC6_KEY)
                .sign_concat(TC6_DATA, &[], &[])
                .as_ref(),
            &TC6_SHA256
        );
        assert_eq!(
            HMAC_SHA384
                .with_key(&TC6_KEY)
                .sign_concat(TC6_DATA, &[], &[])
                .as_ref(),
            &TC6_SHA384
        );
    }
}
