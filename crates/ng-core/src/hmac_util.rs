use std::fs::File;
use std::io::Read;
use std::path::Path;

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CoreError, CoreResult};

type HmacSha256 = Hmac<Sha256>;

/// 256-bit local master integrity key protected at rest via DPAPI + ACL-locked entropy.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn generate() -> Self {
        let mut key = [0u8; 32];
        rand::fill(&mut key);
        Self(key)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn hmac_hex(&self, domain: &str, payload: &[u8]) -> CoreResult<String> {
        let mut mac = HmacSha256::new_from_slice(&self.0)
            .map_err(|_| CoreError::Crypto("invalid HMAC key length".to_string()))?;
        mac.update(domain.as_bytes());
        mac.update(b"|");
        mac.update(payload);
        Ok(hex::encode(mac.finalize().into_bytes()))
    }

    pub fn verify_hmac_hex(&self, domain: &str, payload: &[u8], expected_hex: &str) -> bool {
        let Ok(computed) = self.hmac_hex(domain, payload) else {
            return false;
        };
        let Ok(computed_bytes) = hex::decode(computed) else {
            return false;
        };
        let Ok(expected_bytes) = hex::decode(expected_hex) else {
            return false;
        };
        if computed_bytes.len() != expected_bytes.len() {
            return false;
        }
        bool::from(computed_bytes.ct_eq(&expected_bytes))
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn sha256_file_hex(path: &Path) -> CoreResult<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}
