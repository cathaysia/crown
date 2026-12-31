use crown::core::Update;
use crown::envelope::EvpMac;
use crown::hazmat::envelope::EvpMacHazmatExt;
use wasm_bindgen::prelude::*;

/// Maximum variable-length MAC tag size (1 MiB) accepted from JS callers so
/// `sum()` cannot be forced into a WASM OOM trap by an untrusted `output_len`.
const MAX_MAC_OUTPUT_LEN: usize = 1024 * 1024;

#[wasm_bindgen]
pub struct Mac(Option<EvpMac>);

fn new_kmac128_inner(key: &[u8], custom: &[u8], output_len: usize) -> Result<Mac, String> {
    if output_len > MAX_MAC_OUTPUT_LEN {
        return Err(format!(
            "kmac128: output_len {output_len} exceeds maximum {MAX_MAC_OUTPUT_LEN}"
        ));
    }
    EvpMac::new_kmac128(key, custom, output_len)
        .map(|m| Mac(Some(m)))
        .map_err(|e| format!("{e:?}"))
}

fn new_kmac256_inner(key: &[u8], custom: &[u8], output_len: usize) -> Result<Mac, String> {
    if output_len > MAX_MAC_OUTPUT_LEN {
        return Err(format!(
            "kmac256: output_len {output_len} exceeds maximum {MAX_MAC_OUTPUT_LEN}"
        ));
    }
    EvpMac::new_kmac256(key, custom, output_len)
        .map(|m| Mac(Some(m)))
        .map_err(|e| format!("{e:?}"))
}

#[wasm_bindgen]
impl Mac {
    #[wasm_bindgen]
    pub fn new_siphash(key: &[u8], output_len: usize) -> Result<Mac, JsValue> {
        EvpMac::new_siphash(key, output_len)
            .map(|m| Mac(Some(m)))
            .map_err(|e| JsValue::from_str(&format!("{:?}", e)))
    }

    #[wasm_bindgen]
    pub fn new_kmac128(key: &[u8], custom: &[u8], output_len: usize) -> Result<Mac, JsValue> {
        new_kmac128_inner(key, custom, output_len).map_err(|e| JsValue::from_str(&e))
    }

    #[wasm_bindgen]
    pub fn new_kmac256(key: &[u8], custom: &[u8], output_len: usize) -> Result<Mac, JsValue> {
        new_kmac256_inner(key, custom, output_len).map_err(|e| JsValue::from_str(&e))
    }

    #[wasm_bindgen]
    pub fn new_cmac_aes(key: &[u8]) -> Result<Mac, JsValue> {
        EvpMac::new_cmac_aes(key)
            .map(|m| Mac(Some(m)))
            .map_err(|e| JsValue::from_str(&format!("{:?}", e)))
    }

    #[wasm_bindgen]
    pub fn new_gmac_aes(key: &[u8], iv: &[u8]) -> Result<Mac, JsValue> {
        EvpMac::new_gmac_aes(key, iv)
            .map(|m| Mac(Some(m)))
            .map_err(|e| JsValue::from_str(&format!("{:?}", e)))
    }

    fn write_inner(&mut self, data: &[u8]) -> Result<(), &'static str> {
        match self.0.as_mut() {
            Some(mac) => {
                mac.update(data);
                Ok(())
            }
            None => Err("mac already finalized"),
        }
    }

    fn sum_inner(&mut self) -> Result<Vec<u8>, &'static str> {
        self.0
            .take()
            .map(EvpMac::finalize)
            .ok_or("mac already finalized")
    }

    #[wasm_bindgen]
    pub fn write(&mut self, data: &[u8]) -> Result<(), JsValue> {
        self.write_inner(data).map_err(JsValue::from_str)
    }

    #[wasm_bindgen]
    pub fn sum(&mut self) -> Result<Vec<u8>, JsValue> {
        self.sum_inner().map_err(JsValue::from_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kmac_enforces_output_bounds_and_matches_reference_tags() {
        let key = [0x11u8; 16];
        assert_eq!(
            new_kmac128_inner(&key, b"ctx", 0).err().as_deref(),
            Some("InvalidLength")
        );
        assert_eq!(
            new_kmac128_inner(&key, b"ctx", MAX_MAC_OUTPUT_LEN + 1)
                .err()
                .as_deref(),
            Some(
                format!(
                    "kmac128: output_len {} exceeds maximum {MAX_MAC_OUTPUT_LEN}",
                    MAX_MAC_OUTPUT_LEN + 1
                )
                .as_str()
            )
        );
        assert_eq!(
            new_kmac128_inner(&key, b"ctx", usize::MAX).err().as_deref(),
            Some(
                format!(
                    "kmac128: output_len {} exceeds maximum {MAX_MAC_OUTPUT_LEN}",
                    usize::MAX
                )
                .as_str()
            )
        );

        assert_eq!(
            new_kmac256_inner(&key, b"ctx", 0).err().as_deref(),
            Some("InvalidLength")
        );
        assert_eq!(
            new_kmac256_inner(&key, b"ctx", MAX_MAC_OUTPUT_LEN + 1)
                .err()
                .as_deref(),
            Some(
                format!(
                    "kmac256: output_len {} exceeds maximum {MAX_MAC_OUTPUT_LEN}",
                    MAX_MAC_OUTPUT_LEN + 1
                )
                .as_str()
            )
        );
        assert_eq!(
            new_kmac256_inner(&key, b"ctx", usize::MAX).err().as_deref(),
            Some(
                format!(
                    "kmac256: output_len {} exceeds maximum {MAX_MAC_OUTPUT_LEN}",
                    usize::MAX
                )
                .as_str()
            )
        );

        // Upper boundary is accepted cleanly at construction.
        assert!(new_kmac128_inner(&key, b"ctx", MAX_MAC_OUTPUT_LEN).is_ok());
        assert!(new_kmac256_inner(&key, b"ctx", MAX_MAC_OUTPUT_LEN).is_ok());

        // Exact tag comparison for both KMAC128 and KMAC256, plus irreversible consumption.
        let mut expected128 = EvpMac::new_kmac128(&key, b"ctx", 32).unwrap();
        expected128.update(b"hello");
        let mut mac128 = Mac::new_kmac128(&key, b"ctx", 32).unwrap();
        mac128.write_inner(b"hello").unwrap();
        assert_eq!(mac128.sum_inner().unwrap(), expected128.finalize());
        assert_eq!(mac128.sum_inner().unwrap_err(), "mac already finalized");
        assert_eq!(
            mac128.write_inner(b"more").unwrap_err(),
            "mac already finalized"
        );

        let mut expected256 = EvpMac::new_kmac256(&key, b"ctx", 48).unwrap();
        expected256.update(b"hello");
        let mut mac256 = Mac::new_kmac256(&key, b"ctx", 48).unwrap();
        mac256.write_inner(b"hello").unwrap();
        assert_eq!(mac256.sum_inner().unwrap(), expected256.finalize());
        assert_eq!(mac256.sum_inner().unwrap_err(), "mac already finalized");
        assert_eq!(
            mac256.write_inner(b"more").unwrap_err(),
            "mac already finalized"
        );
    }
}
