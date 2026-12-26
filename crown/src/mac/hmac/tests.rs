use hmac::Mac;

use crate::{core::Update, hash::Hash};

#[test]
fn rustcrypto_hmac_interop() {
    use rand::{rngs::StdRng, Rng, RngCore, SeedableRng};

    let mut rng = StdRng::seed_from_u64(0x5EED_4BAC);
    let boundary_lens = [0usize, 1, 31, 32, 63, 64, 65, 128];

    for (i, &key_len) in boundary_lens.iter().enumerate() {
        let msg_len = boundary_lens[(i + 3) % boundary_lens.len()];
        let mut key = vec![0u8; key_len];
        let mut msg = vec![0u8; msg_len];
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut msg);

        let mut hmac = super::new(crate::hash::sha256::new256, &key);
        hmac.update(&msg);
        let this = hmac.finalize();

        let mut rc = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
        rc.update(&msg);
        assert_eq!(
            this,
            &rc.finalize().into_bytes()[..],
            "key_len={key_len} msg_len={msg_len}"
        );
    }

    for iter in 0..256 {
        let key_len = rng.random_range(0..256);
        let msg_len = rng.random_range(0..1000);
        let mut key = vec![0u8; key_len];
        let mut msg = vec![0u8; msg_len];
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut msg);

        let mut hmac = super::new(crate::hash::sha256::new256, &key);
        hmac.update(&msg);
        let this = hmac.finalize();

        let mut rc = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
        rc.update(&msg);
        assert_eq!(
            this,
            &rc.finalize().into_bytes()[..],
            "iter={iter} key_len={key_len} msg_len={msg_len}"
        );
    }
}
