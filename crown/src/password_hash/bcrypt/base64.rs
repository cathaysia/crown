use crate::error::CryptoError;
use alloc::vec::Vec;

pub(super) fn base64_encode(src: &[u8]) -> Vec<u8> {
    crate::utils::base64::encode_bcrypt(src)
}

pub(super) fn base64_decode(src: &[u8]) -> Result<Vec<u8>, CryptoError> {
    crate::utils::base64::decode_bcrypt(src).map_err(|_| CryptoError::InvalidHashPrefix(0))
}
