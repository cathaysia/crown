// XORs `inout` in place with the Salsa20 keystream using the given key and
// raw 16-byte counter block (nonce + block counter).

use crate::{error::CryptoResult, stream::salsa20::salsa20_ref::generic_xor_key_stream};

pub fn xor_key_stream(
    inout: &mut [u8],
    counter: &mut [u8; 16],
    key: &[u8; 32],
) -> CryptoResult<()> {
    generic_xor_key_stream(inout, counter, key);
    Ok(())
}
