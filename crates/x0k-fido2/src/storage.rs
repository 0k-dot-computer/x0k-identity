//! AES-256-GCM encryption/decryption using FIDO2-derived keys
//!
//! No password or Argon2 needed — the key comes directly from the
//! hardware token's hmac-secret extension via HKDF.

use aes_gcm::{
    aead::{Aead, AeadCore, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use tracing::debug;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::Fido2Error;

/// HKDF info string for deriving the AES key from the HMAC secret
const HKDF_INFO: &[u8] = b"x0k-identity-v1";

/// FIDO2-encrypted data container (parallel to EncryptedData in x0k-core)
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Fido2EncryptedData {
    /// Nonce for AES-GCM (base64)
    pub nonce: String,
    /// Encrypted data (base64)
    pub ciphertext: String,
    /// Version tag for future format changes
    pub version: u32,
}

/// A 32-byte key derived from FIDO2 hmac-secret, auto-zeroed on drop
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Fido2DerivedKey {
    bytes: [u8; 32],
}

impl std::fmt::Debug for Fido2DerivedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Fido2DerivedKey([REDACTED])")
    }
}

impl Fido2DerivedKey {
    /// Create from raw hmac-secret output (32 bytes)
    pub fn from_hmac_secret(hmac_secret: [u8; 32]) -> Self {
        Self { bytes: hmac_secret }
    }

    /// Derive an AES-256-GCM key via HKDF-SHA256
    pub fn derive_aes_key(&self) -> Result<Key<Aes256Gcm>, Fido2Error> {
        let hk = Hkdf::<Sha256>::new(None, &self.bytes);
        let mut okm = [0u8; 32];
        hk.expand(HKDF_INFO, &mut okm)
            .map_err(|e| Fido2Error::KeyDerivation(e.to_string()))?;

        #[allow(deprecated)]
        let key = *Key::<Aes256Gcm>::from_slice(&okm);
        okm.zeroize();
        Ok(key)
    }

    /// Get raw bytes for key derivation
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// Encrypt data using FIDO2-derived key
pub fn encrypt(key: &Fido2DerivedKey, plaintext: &[u8]) -> Result<Fido2EncryptedData, Fido2Error> {
    let aes_key = key.derive_aes_key()?;
    let cipher = Aes256Gcm::new(&aes_key);
    let nonce = Aes256Gcm::generate_nonce(&mut rand::thread_rng());

    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| Fido2Error::CryptoError(format!("Encryption failed: {}", e)))?;

    debug!("Encrypted {} bytes with FIDO2 key", plaintext.len());

    Ok(Fido2EncryptedData {
        nonce: STANDARD.encode(nonce),
        ciphertext: STANDARD.encode(ciphertext),
        version: 1,
    })
}

/// Decrypt data using FIDO2-derived key
pub fn decrypt(
    key: &Fido2DerivedKey,
    encrypted: &Fido2EncryptedData,
) -> Result<Vec<u8>, Fido2Error> {
    if encrypted.version != 1 {
        return Err(Fido2Error::CryptoError(format!(
            "Unsupported encryption version: {}",
            encrypted.version
        )));
    }

    let aes_key = key.derive_aes_key()?;
    let cipher = Aes256Gcm::new(&aes_key);

    let nonce_bytes = STANDARD
        .decode(&encrypted.nonce)
        .map_err(|e| Fido2Error::CryptoError(format!("Invalid nonce: {}", e)))?;
    #[allow(deprecated)]
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = STANDARD
        .decode(&encrypted.ciphertext)
        .map_err(|e| Fido2Error::CryptoError(format!("Invalid ciphertext: {}", e)))?;

    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|e| Fido2Error::CryptoError(format!("Decryption failed: {}", e)))?;

    debug!("Decrypted {} bytes with FIDO2 key", plaintext.len());
    Ok(plaintext)
}

/// Encrypt data and write to a file
pub async fn encrypt_to_file(
    key: &Fido2DerivedKey,
    plaintext: &[u8],
    path: &std::path::Path,
) -> Result<(), Fido2Error> {
    let encrypted = encrypt(key, plaintext)?;
    let json = serde_json::to_string_pretty(&encrypted)
        .map_err(|e| Fido2Error::CryptoError(format!("Serialization failed: {}", e)))?;

    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(path, json).await?;
    Ok(())
}

/// Read and decrypt data from a file
pub async fn decrypt_from_file(
    key: &Fido2DerivedKey,
    path: &std::path::Path,
) -> Result<Vec<u8>, Fido2Error> {
    let json = tokio::fs::read_to_string(path).await?;
    let encrypted: Fido2EncryptedData = serde_json::from_str(&json)
        .map_err(|e| Fido2Error::InvalidEnrollment(format!("Invalid encrypted file: {}", e)))?;

    decrypt(key, &encrypted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = Fido2DerivedKey::from_hmac_secret([42u8; 32]);
        let plaintext = b"hello world secret data";

        let encrypted = encrypt(&key, plaintext).unwrap();
        let decrypted = decrypt(&key, &encrypted).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_wrong_key_fails() {
        let key1 = Fido2DerivedKey::from_hmac_secret([1u8; 32]);
        let key2 = Fido2DerivedKey::from_hmac_secret([2u8; 32]);
        let plaintext = b"secret";

        let encrypted = encrypt(&key1, plaintext).unwrap();
        let result = decrypt(&key2, &encrypted);
        assert!(result.is_err());
    }

    #[test]
    fn test_key_zeroize() {
        let mut key = Fido2DerivedKey::from_hmac_secret([99u8; 32]);
        assert_eq!(key.as_bytes(), &[99u8; 32]);
        key.zeroize();
        assert_eq!(key.as_bytes(), &[0u8; 32]);
    }

    #[tokio::test]
    async fn test_file_encrypt_decrypt_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.fido2");
        let key = Fido2DerivedKey::from_hmac_secret([7u8; 32]);
        let plaintext = b"file round trip test";

        encrypt_to_file(&key, plaintext, &path).await.unwrap();
        let decrypted = decrypt_from_file(&key, &path).await.unwrap();
        assert_eq!(decrypted, plaintext);
    }
}
