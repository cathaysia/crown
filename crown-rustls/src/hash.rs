use alloc::boxed::Box;

use crown::hash::{sha256, sha512, Hash as CrownHash};
use rustls::crypto::hash;

pub(crate) static SHA256: Sha256 = Sha256;
pub(crate) static SHA384: Sha384 = Sha384;

pub(crate) struct Sha256;

impl hash::Hash for Sha256 {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(HashContext(sha256::new256()))
    }

    fn hash(&self, bytes: &[u8]) -> hash::Output {
        hash::Output::new(&sha256::sum256(bytes))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        hash::HashAlgorithm::SHA256
    }
}

pub(crate) struct Sha384;

impl hash::Hash for Sha384 {
    fn start(&self) -> Box<dyn hash::Context> {
        Box::new(HashContext(sha512::new384()))
    }

    fn hash(&self, bytes: &[u8]) -> hash::Output {
        hash::Output::new(&sha512::sum384(bytes))
    }

    fn output_len(&self) -> usize {
        48
    }

    fn algorithm(&self) -> hash::HashAlgorithm {
        hash::HashAlgorithm::SHA384
    }
}

struct HashContext<const N: usize, H>(H);

impl<const N: usize, H> hash::Context for HashContext<N, H>
where
    H: CrownHash<N> + Clone + Send + Sync + 'static,
{
    fn fork_finish(&self) -> hash::Output {
        let mut cloned = self.0.clone();
        hash::Output::new(&cloned.sum())
    }

    fn fork(&self) -> Box<dyn hash::Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(mut self: Box<Self>) -> hash::Output {
        hash::Output::new(&self.0.sum())
    }

    fn update(&mut self, data: &[u8]) {
        self.0
            .write_all(data)
            .expect("in-memory hash write cannot fail");
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::hash::{Hash, HashAlgorithm};

    use super::*;

    #[test]
    fn sha256_and_sha384_kat_and_fork_isolation() {
        // FIPS 180-4 test vectors for "" and "abc".
        const SHA256_EMPTY: [u8; 32] = [
            0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f,
            0xb9, 0x24, 0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b,
            0x78, 0x52, 0xb8, 0x55,
        ];
        const SHA256_ABC: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        const SHA384_EMPTY: [u8; 48] = [
            0x38, 0xb0, 0x60, 0xa7, 0x51, 0xac, 0x96, 0x38, 0x4c, 0xd9, 0x32, 0x7e, 0xb1, 0xb1,
            0xe3, 0x6a, 0x21, 0xfd, 0xb7, 0x11, 0x14, 0xbe, 0x07, 0x43, 0x4c, 0x0c, 0xc7, 0xbf,
            0x63, 0xf6, 0xe1, 0xda, 0x27, 0x4e, 0xde, 0xbf, 0xe7, 0x6f, 0x65, 0xfb, 0xd5, 0x1a,
            0xd2, 0xf1, 0x48, 0x98, 0xb9, 0x5b,
        ];
        const SHA384_ABC: [u8; 48] = [
            0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6,
            0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a,
            0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba,
            0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
        ];

        assert_eq!(SHA256.output_len(), 32);
        assert_eq!(SHA256.algorithm(), HashAlgorithm::SHA256);
        assert_eq!(SHA256.hash(b"").as_ref(), &SHA256_EMPTY);
        assert_eq!(SHA256.hash(b"abc").as_ref(), &SHA256_ABC);

        assert_eq!(SHA384.output_len(), 48);
        assert_eq!(SHA384.algorithm(), HashAlgorithm::SHA384);
        assert_eq!(SHA384.hash(b"").as_ref(), &SHA384_EMPTY);
        assert_eq!(SHA384.hash(b"abc").as_ref(), &SHA384_ABC);

        for (h, expected_abc) in [
            (&SHA256 as &dyn Hash, &SHA256_ABC[..]),
            (&SHA384 as &dyn Hash, &SHA384_ABC[..]),
        ] {
            let mut ctx = h.start();
            ctx.update(b"a");
            let mut forked = ctx.fork();
            let mid = ctx.fork_finish();

            ctx.update(b"bc");
            assert_eq!(ctx.finish().as_ref(), expected_abc);
            assert_eq!(mid.as_ref(), h.hash(b"a").as_ref());

            forked.update(b"z");
            assert_eq!(forked.finish().as_ref(), h.hash(b"az").as_ref());
        }
    }
}
