//! BIP39 seed phrase implementation for identity recovery
//!
//! This module provides secure seed phrase generation and handling for x0k identities.
//! Seed phrases are the master secret from which all cryptographic keys are derived,
//! enabling users to recover their identity on any device.
//!
//! # Security
//!
//! - Seed phrases are never logged or serialized
//! - Debug output is redacted to prevent accidental exposure
//! - Users must securely store their seed phrase - it cannot be recovered if lost
//!
//! # Standards
//!
//! This implementation follows BIP39 (Bitcoin Improvement Proposal 39) for
//! mnemonic seed phrases, supporting both 12-word and 24-word phrases.

use anyhow::Result;
use bip39::{Language, Mnemonic};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Errors that can occur during seed phrase operations
///
/// These errors help identify specific issues with seed phrase validation
/// and provide clear feedback to users about what went wrong.
#[derive(Debug, thiserror::Error)]
pub enum SeedPhraseError {
    /// The provided mnemonic phrase is invalid according to BIP39
    #[error("Invalid mnemonic phrase: {0}")]
    InvalidMnemonic(String),

    /// The phrase has an incorrect number of words (must be 12 or 24)
    #[error("Invalid word count: expected 12 or 24, got {0}")]
    InvalidWordCount(usize),
}

/// A BIP39 seed phrase for identity recovery
///
/// Seed phrases are the foundation of x0k's identity system. They allow users
/// to recover their identity on any device by providing a human-readable
/// backup of their cryptographic keys.
///
/// # Security Considerations
///
/// - Seed phrases must be kept secret and secure
/// - They are never serialized or logged
/// - Debug output is redacted to prevent accidental exposure
/// - Loss of the seed phrase means permanent loss of the identity
///
/// # Examples
///
/// ```rust
/// # use x0k_crypto::SeedPhrase;
/// // Generate a new 12-word seed phrase
/// let seed = SeedPhrase::generate()?;
/// println!("Backup this phrase: {}", seed.as_phrase());
///
/// // Generate a 24-word phrase for enhanced security
/// let secure_seed = SeedPhrase::generate_24_words()?;
///
/// // Restore from an existing phrase
/// let restored = SeedPhrase::from_phrase(
///     "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
/// )?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone)]
pub struct SeedPhrase {
    mnemonic: Mnemonic,
}

impl SeedPhrase {
    /// Generate a new 24-word seed phrase (the default for new identities).
    ///
    /// Creates a new seed phrase with 256 bits of entropy, resulting in a
    /// 24-word mnemonic. After the 12-bit [`crate::RootScheme::HkdfV1`] scheme
    /// tag, 244 bits of effective entropy remain (~122 bits against Grover's
    /// search, `architecture:identity` §2).
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use x0k_crypto::SeedPhrase;
    /// let seed = SeedPhrase::generate()?;
    /// assert_eq!(seed.word_count(), 24);
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    pub fn generate() -> Result<Self> {
        Self::generate_24_words()
    }

    /// Generate a 12-word seed phrase (128 bits of entropy, 116 effective bits
    /// after the 12-bit scheme tag). Kept for tests and explicit short-phrase
    /// callers; new identities should use [`Self::generate`] (24 words).
    pub fn generate_12_words() -> Result<Self> {
        Self::generate_tagged::<16>()
    }

    /// Generate a new 24-word seed phrase.
    ///
    /// Creates a new seed phrase with 256 bits of entropy, resulting in
    /// a 24-word mnemonic carrying the [`crate::RootScheme::HkdfV1`] tag.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use x0k_crypto::SeedPhrase;
    /// let seed = SeedPhrase::generate_24_words()?;
    /// assert_eq!(seed.word_count(), 24);
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    pub fn generate_24_words() -> Result<Self> {
        Self::generate_tagged::<32>()
    }

    /// Draw `N` bytes of entropy until they carry the scheme tag, so the
    /// phrase names [`crate::RootScheme::HkdfV1`] by itself
    /// (`crate::key_hierarchy`, "The phrase names its scheme"). About 4096
    /// draws on average, each one HMAC.
    fn generate_tagged<const N: usize>() -> Result<Self> {
        loop {
            let entropy = rand::random::<[u8; N]>();
            if crate::key_hierarchy::carries_scheme_tag(&entropy) {
                let mnemonic = Mnemonic::from_entropy(&entropy)?;
                return Ok(Self { mnemonic });
            }
        }
    }

    /// Create a seed phrase from a mnemonic string
    ///
    /// Parses and validates a BIP39 mnemonic phrase. The phrase must
    /// be either 12 or 24 words from the BIP39 English word list.
    ///
    /// # Arguments
    ///
    /// * `phrase` - A space-separated list of BIP39 words
    ///
    /// # Errors
    ///
    /// Returns `SeedPhraseError` if:
    /// - The phrase contains invalid words
    /// - The checksum is invalid
    /// - The word count is not 12 or 24
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use x0k_crypto::SeedPhrase;
    /// let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    /// let seed = SeedPhrase::from_phrase(phrase)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_phrase(phrase: &str) -> Result<Self, SeedPhraseError> {
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
            .map_err(|e| SeedPhraseError::InvalidMnemonic(e.to_string()))?;

        // Validate word count
        let word_count = mnemonic.word_count();
        if word_count != 12 && word_count != 24 {
            return Err(SeedPhraseError::InvalidWordCount(word_count));
        }

        Ok(Self { mnemonic })
    }

    /// Get the mnemonic phrase as a string
    pub fn as_phrase(&self) -> String {
        self.mnemonic.to_string()
    }

    /// Get the individual words of the mnemonic
    pub fn words(&self) -> Vec<String> {
        self.mnemonic
            .to_string()
            .split(' ')
            .map(|s| s.to_string())
            .collect()
    }

    /// Get the word count
    pub fn word_count(&self) -> usize {
        self.mnemonic.word_count()
    }

    /// Reconstruct a seed phrase from raw entropy bytes (inverse of `to_entropy()`)
    ///
    /// This enables reconstruction from credBlob storage on FIDO2 tokens where
    /// only the raw entropy (16 or 32 bytes) is stored.
    pub fn from_entropy(entropy: &[u8]) -> Result<Self> {
        let mnemonic = Mnemonic::from_entropy(entropy)?;
        Ok(Self { mnemonic })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let phrase = String::from_utf8(bytes.to_vec())
            .map_err(|e| anyhow::anyhow!("Invalid UTF-8 in seed phrase bytes: {}", e))?;

        Self::from_phrase(&phrase).map_err(|e| anyhow::anyhow!("Invalid seed phrase: {}", e))
    }

    /// Convert to a seed with optional passphrase (BIP39)
    ///
    /// Derives a 64-byte seed from the mnemonic using PBKDF2 with 2048
    /// iterations. The optional passphrase provides additional security.
    ///
    /// # Arguments
    ///
    /// * `passphrase` - Optional passphrase (use "" for none)
    ///
    /// # Security Note
    ///
    /// The passphrase is sometimes called the "25th word". If used,
    /// it becomes part of the seed derivation and must be remembered
    /// along with the mnemonic.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use x0k_crypto::SeedPhrase;
    /// # let seed = SeedPhrase::generate()?;
    /// // Without passphrase
    /// let seed_bytes = seed.to_seed("");
    ///
    /// // With passphrase (creates different keys)
    /// let secure_seed = seed.to_seed("my-secret-passphrase");
    /// # Ok::<(), anyhow::Error>(())
    /// ```
    pub fn to_seed(&self, passphrase: &str) -> [u8; 64] {
        self.mnemonic.to_seed(passphrase)
    }

    /// Convert to entropy bytes
    pub fn to_entropy(&self) -> Vec<u8> {
        self.mnemonic.to_entropy()
    }
}

impl fmt::Display for SeedPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.mnemonic)
    }
}

impl fmt::Debug for SeedPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SeedPhrase(***)")
    }
}

/// Secure serialization that doesn't expose the seed phrase
impl Serialize for SeedPhrase {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        // Never serialize the actual seed phrase
        serializer.serialize_str("***")
    }
}

impl<'de> Deserialize<'de> for SeedPhrase {
    fn deserialize<D>(_deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Cannot deserialize a seed phrase directly for security
        Err(serde::de::Error::custom(
            "SeedPhrase cannot be deserialized directly",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_seed_phrase() {
        let seed = SeedPhrase::generate().unwrap();
        assert_eq!(seed.word_count(), 24);
        assert_eq!(seed.words().len(), 24);
    }

    #[test]
    fn test_generate_12_word_seed_phrase() {
        let seed = SeedPhrase::generate_12_words().unwrap();
        assert_eq!(seed.word_count(), 12);
        assert_eq!(seed.words().len(), 12);
    }

    #[test]
    fn test_generate_24_word_seed_phrase() {
        let seed = SeedPhrase::generate_24_words().unwrap();
        assert_eq!(seed.word_count(), 24);
        assert_eq!(seed.words().len(), 24);
    }

    #[test]
    fn test_from_phrase() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = SeedPhrase::from_phrase(phrase).unwrap();
        assert_eq!(seed.as_phrase(), phrase);
    }

    #[test]
    fn test_invalid_phrase() {
        let result = SeedPhrase::from_phrase("invalid phrase that is not valid");
        assert!(result.is_err());
    }

    #[test]
    fn test_to_seed() {
        let seed = SeedPhrase::generate().unwrap();
        let seed_bytes = seed.to_seed("");
        assert_eq!(seed_bytes.len(), 64);

        // With passphrase
        let seed_with_pass = seed.to_seed("passphrase");
        assert_eq!(seed_with_pass.len(), 64);
        assert_ne!(seed_bytes, seed_with_pass);
    }
}
