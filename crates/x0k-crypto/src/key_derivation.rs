//! Cryptographic key derivation from seed phrases
//!
//! This module provides secure key derivation functionality for the x0k crypto system.
//! It derives Ed25519 signing and verification keys from seed phrases, ensuring
//! deterministic and secure key generation.
//!
//! # Security
//!
//! - Uses Ed25519 elliptic curve cryptography for digital signatures
//! - Derives keys from 64-byte seeds generated from BIP39 seed phrases  
//! - First 32 bytes of seed used for Ed25519 private key material
//! - Provides both signing and verification key access
//!
//! # Usage
//!
//! ```rust
//! use x0k_crypto::key_derivation::DerivedKeys;
//! # fn main() -> anyhow::Result<()> {
//!
//! // Derive keys from a 64-byte seed
//! let seed: [u8; 64] = [0u8; 64]; // example seed
//! let keys = DerivedKeys::from_seed(&seed)?;
//!
//! // Sign data
//! let signature = keys.sign(b"message to sign");
//!
//! // Verify signature
//! let is_valid = keys.verify(b"message to sign", &signature);
//! # Ok(())
//! # }
//! ```

use anyhow::Result;
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::CryptoSignature;
use crate::key_hierarchy::RootScheme;

/// Errors that can occur during key derivation
#[derive(Debug, thiserror::Error)]
pub enum KeyDerivationError {
    #[error("Invalid seed length: expected 64 bytes, got {0}")]
    InvalidSeedLength(usize),
    #[error("Key generation failed: {0}")]
    KeyGenerationFailed(String),
    #[error("Invalid signature")]
    InvalidSignature,
}

/// Derived cryptographic keys from a seed
#[derive(Clone)]
pub struct DerivedKeys {
    /// Ed25519 signing key
    signing_key: SigningKey,
    /// Ed25519 verification key (public key)
    verifying_key: VerifyingKey,
}

impl DerivedKeys {
    /// Derive keys from a 64-byte seed — the **rotation root**.
    ///
    /// Since the 2026-09-22 amendment to `x0k:architecture/identity` this is
    /// the cold key that signs successions, not the key a daemon operates
    /// with; [`Self::operating_root_from_seed`] is that one. The bytes are
    /// unchanged, and deliberately so: under [`RootScheme::Legacy`] the
    /// operating root still *is* this key, which is what lets every identity
    /// created before the amendment keep its DID with no migration.
    pub fn from_seed(seed: &[u8; 64]) -> Result<Self, KeyDerivationError> {
        // Use the first 32 bytes for Ed25519 key generation
        let key_bytes: [u8; 32] = seed[0..32]
            .try_into()
            .map_err(|_| KeyDerivationError::InvalidSeedLength(seed.len()))?;

        let signing_key = SigningKey::from_bytes(&key_bytes);
        let verifying_key = signing_key.verifying_key();

        Ok(Self {
            signing_key,
            verifying_key,
        })
    }

    /// Derive the **operating root** from a 64-byte seed under `scheme`.
    ///
    /// This is what an identity's keys are, after the 2026-09-22 amendment to
    /// `x0k:architecture/identity`: the key the DID names, the parent of
    /// device keys, class keys and corpus roots, and the key a daemon holds.
    /// [`Self::from_seed`] above it now means the *rotation root* — the cold
    /// key that signs successions — and under
    /// [`RootScheme::Legacy`] the two are still the same key, because that is
    /// what identities created before the amendment were built as.
    pub fn operating_root_from_seed(
        seed: &[u8; 64],
        scheme: RootScheme,
    ) -> Result<Self, KeyDerivationError> {
        Ok(Self::from_signing_key(scheme.operating_root(seed)))
    }

    /// Wrap an Ed25519 signing key that some other derivation produced.
    ///
    /// The seam between this module's byte-level constructors and
    /// [`crate::key_hierarchy`], which works in `SigningKey` because it
    /// composes with HKDF rather than with a seed layout.
    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }
    /// Get the public signing key bytes
    pub fn signing_public_key(&self) -> &[u8] {
        self.verifying_key.as_bytes()
    }

    /// The Ed25519 signing key itself.
    ///
    /// The byte-level `signing_key_bytes` already exposes this; the typed
    /// accessor exists so a caller handing the key to another derivation —
    /// [`Self::corpus_root`]'s parent, a succession signature — does not go
    /// through a `Vec<u8>` and a fallible length check to say something
    /// infallible.
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// The root keypair of `corpus_id` beneath these keys.
    ///
    /// Whether the answer is right depends entirely on *which* keys these
    /// are, so the rule is stated where the derivation happens rather than
    /// left to call sites: the parent must be the **operating root**
    /// (`x0k:architecture/identity`, 2026-09-22 — "it is the parent of every
    /// other derivation this corpus already specifies … corpus roots"). A
    /// corpus root derived from a *device* key would name a different
    /// namespace on every device the owner holds, which is precisely the
    /// thing per-corpus namespaces exist to prevent: two devices of one owner
    /// would stop replicating one corpus and start holding two.
    ///
    /// Every method on this type that reaches a corpus therefore goes through
    /// here, and `x0k_identity::Identity` — which holds the operating root by
    /// construction — is the type that calls it.
    pub fn corpus_root(&self, corpus_id: &str) -> Result<SigningKey, crate::CorpusRootError> {
        crate::derive_corpus_root(&self.signing_key, corpus_id)
    }

    /// The 32 public bytes of `corpus_id`'s root — the corpus's namespace id,
    /// for a caller that wants the name without the authority.
    pub fn corpus_namespace_bytes(
        &self,
        corpus_id: &str,
    ) -> Result<[u8; 32], crate::CorpusRootError> {
        Ok(self.corpus_root(corpus_id)?.verifying_key().to_bytes())
    }

    /// Get the private signing key bytes (32 bytes for Ed25519)
    /// WARNING: This exposes the private key and should only be used for device pairing
    pub fn signing_key_bytes(&self) -> Vec<u8> {
        self.signing_key.to_bytes().to_vec()
    }

    /// Reconstruct DerivedKeys from signing key bytes
    /// This is used during device pairing to reconstruct keys on the paired device
    pub fn from_signing_key_bytes(key_bytes: &[u8]) -> Result<Self, KeyDerivationError> {
        // Ensure we have exactly 32 bytes for Ed25519
        let key_array: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| KeyDerivationError::InvalidSeedLength(key_bytes.len()))?;

        let signing_key = SigningKey::from_bytes(&key_array);
        let verifying_key = signing_key.verifying_key();

        Ok(Self {
            signing_key,
            verifying_key,
        })
    }

    /// Get the verifying key
    pub fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }

    /// Sign a message and return versioned signature
    pub fn sign(&self, message: &[u8]) -> CryptoSignature {
        let signature_bytes = self.signing_key.sign(message).to_bytes().to_vec();
        CryptoSignature::ed25519(signature_bytes)
            .expect("Ed25519 always produces 64-byte signatures")
    }

    /// Verify a versioned signature
    pub fn verify(&self, message: &[u8], signature: &CryptoSignature) -> bool {
        signature
            .verify(message, self.signing_public_key())
            .unwrap_or(false)
    }

    /// Derive a child key for a specific purpose using HKDF (HMAC-based Key Derivation Function)
    ///
    /// This method uses RFC 5869 HKDF with SHA-256 for cryptographically secure key derivation.
    /// Each purpose string produces a unique, deterministic child key that cannot be used to
    /// derive other child keys or recover the parent key.
    ///
    /// # Security
    ///
    /// - Uses HMAC-SHA256 for cryptographic strength
    /// - Purpose string acts as additional input for key separation
    /// - Derived keys are computationally independent
    /// - Forward security: compromising a child key doesn't compromise parent or siblings
    ///
    /// # Arguments
    ///
    /// * `purpose` - A string identifier for the key's intended use (e.g., "device-signing", "sync-encryption")
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use x0k_crypto::key_derivation::DerivedKeys;
    /// # let parent_keys = DerivedKeys::from_seed(&[0u8; 64]).unwrap();
    /// let device_key = parent_keys.derive_child_key("device-signing")?;
    /// let sync_key = parent_keys.derive_child_key("sync-encryption")?;
    /// // device_key and sync_key are cryptographically independent
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    pub fn derive_child_key(&self, purpose: &str) -> Result<DerivedKeys, KeyDerivationError> {
        use hmac::{Hmac, Mac};
        use sha2::Sha256;

        type HmacSha256 = Hmac<Sha256>;

        // HKDF-Extract: Use parent key as input key material (IKM)
        let parent_key_bytes = self.signing_key.to_bytes();

        // Use purpose as salt for key separation
        let mut mac = HmacSha256::new_from_slice(purpose.as_bytes()).map_err(|e| {
            KeyDerivationError::KeyGenerationFailed(format!("HMAC initialization failed: {}", e))
        })?;

        mac.update(&parent_key_bytes);
        let prk = mac.finalize().into_bytes(); // Pseudo-random key (32 bytes)

        // HKDF-Expand: Generate 32 bytes of key material for Ed25519
        let info = format!("x0k-child-key:{}", purpose);
        let mut mac_expand = HmacSha256::new_from_slice(&prk).map_err(|e| {
            KeyDerivationError::KeyGenerationFailed(format!(
                "HKDF expand initialization failed: {}",
                e
            ))
        })?;

        mac_expand.update(info.as_bytes());
        mac_expand.update(&[0x01u8]); // Counter for HKDF expand (first block)
        let okm = mac_expand.finalize().into_bytes();

        // Extract first 32 bytes for Ed25519 private key
        let mut key_material = [0u8; 32];
        key_material.copy_from_slice(&okm[..32]);

        let signing_key = SigningKey::from_bytes(&key_material);
        let verifying_key = signing_key.verifying_key();

        Ok(Self {
            signing_key,
            verifying_key,
        })
    }
}

impl std::fmt::Debug for DerivedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedKeys")
            .field("public_key", &hex::encode(self.signing_public_key()))
            .finish()
    }
}

/// Secure serialization that only includes public key
impl Serialize for DerivedKeys {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("DerivedKeys", 1)?;
        state.serialize_field("public_key", &hex::encode(self.signing_public_key()))?;
        state.end()
    }
}

impl<'de> Deserialize<'de> for DerivedKeys {
    fn deserialize<D>(_deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Cannot deserialize keys directly for security
        Err(serde::de::Error::custom(
            "DerivedKeys cannot be deserialized directly",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SeedPhrase;

    #[test]
    fn test_key_derivation() {
        let seed_phrase = SeedPhrase::generate().unwrap();
        let seed = seed_phrase.to_seed("");

        let keys = DerivedKeys::from_seed(&seed).unwrap();
        assert_eq!(keys.signing_public_key().len(), 32);
    }

    #[test]
    fn test_sign_and_verify() {
        let seed_phrase = SeedPhrase::generate().unwrap();
        let seed = seed_phrase.to_seed("");
        let keys = DerivedKeys::from_seed(&seed).unwrap();

        let message = b"Hello, world!";
        let signature = keys.sign(message);

        assert!(keys.verify(message, &signature));
        assert!(!keys.verify(b"Different message", &signature));
    }

    #[test]
    fn test_child_key_derivation() {
        let seed_phrase = SeedPhrase::generate().unwrap();
        let seed = seed_phrase.to_seed("");
        let parent_keys = DerivedKeys::from_seed(&seed).unwrap();

        let child_keys = parent_keys.derive_child_key("device-signing").unwrap();

        // Child keys should be different from parent
        assert_ne!(
            parent_keys.signing_public_key(),
            child_keys.signing_public_key()
        );

        // Same derivation should produce same keys
        let child_keys2 = parent_keys.derive_child_key("device-signing").unwrap();
        assert_eq!(
            child_keys.signing_public_key(),
            child_keys2.signing_public_key()
        );
    }

    #[test]
    fn test_deterministic_derivation() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed_phrase = SeedPhrase::from_phrase(phrase).unwrap();
        let seed = seed_phrase.to_seed("");

        let keys1 = DerivedKeys::from_seed(&seed).unwrap();
        let keys2 = DerivedKeys::from_seed(&seed).unwrap();

        assert_eq!(keys1.signing_public_key(), keys2.signing_public_key());
    }

    #[test]
    fn test_from_signing_key_bytes_roundtrip() {
        // Create keys from seed
        let seed_phrase = SeedPhrase::generate().unwrap();
        let seed = seed_phrase.to_seed("");
        let original_keys = DerivedKeys::from_seed(&seed).unwrap();

        // Export signing key bytes
        let key_bytes = original_keys.signing_key_bytes();
        assert_eq!(key_bytes.len(), 32);

        // Reconstruct from bytes
        let reconstructed_keys = DerivedKeys::from_signing_key_bytes(&key_bytes).unwrap();

        // Verify public keys match
        assert_eq!(
            original_keys.signing_public_key(),
            reconstructed_keys.signing_public_key()
        );

        // Verify signatures work correctly
        let message = b"test message for signing";
        let original_sig = original_keys.sign(message);
        let reconstructed_sig = reconstructed_keys.sign(message);

        // Both should create valid signatures
        assert!(original_keys.verify(message, &reconstructed_sig));
        assert!(reconstructed_keys.verify(message, &original_sig));
    }

    #[test]
    fn test_from_signing_key_bytes_invalid_length() {
        // Test with wrong length
        let invalid_bytes = vec![0u8; 31]; // Wrong length
        let result = DerivedKeys::from_signing_key_bytes(&invalid_bytes);
        assert!(matches!(
            result,
            Err(KeyDerivationError::InvalidSeedLength(31))
        ));
    }
}
