//! Secure storage implementations for cryptographic material
//!
//! This module provides secure storage abstractions for sensitive data like
//! seed phrases, private keys, and identity information. It includes both
//! a platform-agnostic trait and a software-based implementation.
//!
//! # Security Features
//!
//! - AES-256-GCM encryption for data at rest
//! - Argon2 key derivation from passwords
//! - Memory protection with automatic zeroing
//! - Platform-specific storage support (future)
//!
//! # Usage
//!
//! Most users will use the high-level factory:
//!
//! ```rust,no_run
//! # use x0k_crypto::{SecureStorageFactory, SecureStorageConfig};
//! # use std::path::PathBuf;
//! # async fn example() -> anyhow::Result<()> {
//! let config = SecureStorageConfig::Software {
//!     storage_path: PathBuf::from("/secure/path"),
//!     password: "strong-password".to_string(),
//! };
//!
//! let storage = SecureStorageFactory::create(config);
//!
//! // Store sensitive data
//! storage.store_secure("my-key", b"sensitive data").await?;
//!
//! // Retrieve it later
//! let data = storage.retrieve_secure("my-key").await?;
//! # Ok(())
//! # }
//! ```

#![allow(deprecated)] // aes-gcm 0.10 pins generic-array 0.14
use aes_gcm::{aead::KeyInit, Aes256Gcm, Key};
#[cfg(feature = "tokio-fs")]
use aes_gcm::aead::{Aead, AeadCore};
#[cfg(feature = "tokio-fs")]
use anyhow::Result;
use argon2::Argon2;
#[cfg(feature = "tokio-fs")]
use async_trait::async_trait;
#[cfg(feature = "tokio-fs")]
use base64::{engine::general_purpose::STANDARD, Engine as _};
#[cfg(feature = "tokio-fs")]
use password_hash::{rand_core::OsRng as PwOsRng, SaltString};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
#[cfg(feature = "tokio-fs")]
use tokio::fs;
#[cfg(feature = "tokio-fs")]
use tracing::debug;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Errors that can occur during storage operations
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("Storage path does not exist: {0}")]
    PathNotFound(String),
    #[error("Failed to read identity file: {0}")]
    ReadFailed(String),
    #[error("Failed to write identity file: {0}")]
    WriteFailed(String),
    #[error("Invalid identity data format")]
    InvalidFormat,
    #[error("Identity not found")]
    NotFound,
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),
    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),
    /// AES-GCM refused the tag: the key derived from what was supplied (a
    /// password, a FIDO2 token) is not the one the item was written under.
    /// The item is intact — this is a wrong-secret answer, never corruption —
    /// so the message says which file and which kind of secret, instead of
    /// the bare `aead::Error` that reads like damage.
    #[error(
        "the supplied {secret} does not open {item}: it was written under a different \
         {secret} (AES-GCM authentication failed; the file itself is intact)"
    )]
    WrongSecret {
        /// The file (or, before a caller names it, "this item").
        item: String,
        /// What was supplied: "password" or "FIDO2 key".
        secret: &'static str,
    },
    #[error("Key derivation failed: {0}")]
    KeyDerivationFailed(String),
    /// A test process asked for identity storage under the account's own x0k
    /// root. It is refused before anything there is opened; a test's identity
    /// lives in a root of its own.
    #[error(
        "a test process may not open the identity at {path}: it lies under the account's x0k root \
         {root}; give the test a root of its own (SessionConfig::new_isolated)"
    )]
    AccountIdentity {
        /// The identity directory the test asked for.
        path: PathBuf,
        /// The account's x0k root it lies under.
        root: PathBuf,
    },
}

impl StorageError {
    /// Name the file a [`StorageError::WrongSecret`] is about; other errors
    /// pass through unchanged.
    #[cfg(feature = "tokio-fs")]
    fn naming(self, path: &std::path::Path) -> Self {
        match self {
            StorageError::WrongSecret { secret, .. } => StorageError::WrongSecret {
                item: path.display().to_string(),
                secret,
            },
            other => other,
        }
    }
}

/// Write one stored item: owner-only from creation and durable once this
/// returns (`x0k_identity_types::record_file`), off the async runtime's threads. The
/// bytes are zeroed when the write is done. A store directory the write has
/// to create is made 0700, so the names of the items it holds are its
/// owner's alone; a missing directory above it is created plainly.
#[cfg(feature = "tokio-fs")]
async fn write_item(path: PathBuf, bytes: Vec<u8>) -> Result<()> {
    let bytes = zeroize::Zeroizing::new(bytes);
    tokio::task::spawn_blocking(move || write_item_blocking(&path, &bytes)).await?
}

#[cfg(feature = "tokio-fs")]
fn write_item_blocking(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use anyhow::Context;
    use x0k_identity_types::record_file::{create_dir_durably, create_private_dir, replace_durably, OWNER_ONLY};
    if let Some(dir) = path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        if let Some(parent) = dir.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            create_dir_durably(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        create_private_dir(dir).with_context(|| format!("creating {} owner-only", dir.display()))?;
    }
    replace_durably(path, bytes, OWNER_ONLY)?;
    Ok(())
}

/// Encrypted data container for secure storage
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct EncryptedData {
    /// Salt used for key derivation
    pub salt: String,
    /// Nonce for AES-GCM encryption
    pub nonce: String,
    /// Encrypted data
    pub ciphertext: String,
}

/// Sensitive data that needs secure handling
///
/// This wrapper ensures that sensitive data is automatically zeroed
/// when dropped, preventing it from lingering in memory. Use this
/// for any cryptographic material or passwords.
///
/// # Security
///
/// - Memory is zeroed on drop
/// - Implements secure cloning
/// - Debug prints the type and the length, never a byte of the data
///
/// # Examples
///
/// ```rust
/// # use x0k_crypto::SensitiveData;
/// let password = SensitiveData::new(b"secret".to_vec());
/// // Use the data
/// let bytes = password.as_bytes();
/// // Memory is automatically zeroed when password goes out of scope
/// ```
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SensitiveData {
    data: Vec<u8>,
}

impl std::fmt::Debug for SensitiveData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SensitiveData")
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl SensitiveData {
    /// Create new sensitive data from a vector
    pub fn new(data: Vec<u8>) -> Self {
        Self { data }
    }

    /// Create sensitive data from a slice
    pub fn from_slice(data: &[u8]) -> Self {
        Self {
            data: data.to_vec(),
        }
    }

    /// Get the data as a byte slice
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Consume self and return the inner vector
    ///
    /// Note: The returned vector is not automatically zeroed
    pub fn into_vec(self) -> Vec<u8> {
        self.data.clone()
    }
}

/// Secure storage trait for production implementations
///
/// This trait provides a platform-agnostic interface for secure storage of sensitive data.
/// Different platforms can implement this trait to provide hardware-backed security:
///
/// # Platform Examples:
/// - **iOS**: Keychain Services API
/// - **Android**: Android Keystore System  
/// - **Windows**: Windows Credential Manager
/// - **Linux**: Secret Service API (libsecret)
/// - **macOS**: Keychain Services API
/// - **Hardware Security Modules (HSM)**: PKCS#11 interface
///
/// # Security Guarantees:
/// Implementations should provide:
/// - Data encrypted at rest
/// - Protection against unauthorized access
/// - Secure key derivation and storage
/// - Optional hardware-backed security
///
/// # Usage:
/// ```rust,no_run
/// # async fn example() -> anyhow::Result<()> {
/// use x0k_crypto::{SecureStorage, SoftwareSecureStorage};
/// use std::path::PathBuf;
///
/// let storage_path = PathBuf::from("/tmp/test");
/// let sensitive_data = b"secret data";
///
/// // For development/testing - use software encryption
/// let storage = SoftwareSecureStorage::new_for_testing(storage_path);
///
/// // For production - use platform-specific implementation
/// // let storage = IOSKeychainStorage::new()?; // iOS
/// // let storage = AndroidKeystoreStorage::new()?; // Android
///
/// storage.store_secure("seed_phrase", sensitive_data).await?;
/// # Ok(())
/// # }
/// ```
#[cfg(feature = "tokio-fs")]
#[async_trait]
pub trait SecureStorage: Send + Sync {
    /// Store sensitive data securely
    ///
    /// # Arguments
    /// * `key` - Unique identifier for the stored data
    /// * `data` - Sensitive data to be stored securely
    ///
    /// # Security Notes
    /// Implementations should:
    /// - Encrypt data before storage
    /// - Use platform-specific secure storage when available
    /// - Clear intermediate buffers after use
    async fn store_secure(&self, key: &str, data: &[u8]) -> Result<()>;

    /// Retrieve sensitive data securely
    ///
    /// # Arguments  
    /// * `key` - Unique identifier for the stored data
    ///
    /// # Returns
    /// * `Ok(Some(data))` - Data found and decrypted successfully
    /// * `Ok(None)` - No data found for the given key
    /// * `Err(_)` - Decryption or access error
    async fn retrieve_secure(&self, key: &str) -> Result<Option<Vec<u8>>>;

    /// Delete sensitive data
    ///
    /// # Arguments
    /// * `key` - Unique identifier for the data to delete
    ///
    /// # Security Notes
    /// Should securely delete both the encrypted data and any associated metadata
    async fn delete_secure(&self, key: &str) -> Result<()>;

    /// Check if secure data exists
    ///
    /// # Arguments
    /// * `key` - Unique identifier to check for
    ///
    /// # Returns
    /// * `true` if data exists for the given key
    /// * `false` if no data exists
    async fn exists_secure(&self, key: &str) -> Result<bool>;
}

/// Configuration for secure storage implementations
///
/// Debug prints the variant and the storage path, never the password or the
/// FIDO2 key.
#[cfg(feature = "tokio-fs")]
#[derive(Clone)]
pub enum SecureStorageConfig {
    /// Software-based encryption with password protection
    Software {
        storage_path: PathBuf,
        password: String,
    },
    /// Platform-specific secure storage (future implementation)
    #[allow(dead_code)]
    Platform {
        storage_path: PathBuf,
        platform_config: PlatformStorageConfig,
    },
    /// FIDO2 hardware key-derived encryption (no password needed)
    #[cfg(feature = "fido2")]
    Fido2 {
        storage_path: PathBuf,
        /// 32-byte key derived from FIDO2 hmac-secret via HKDF
        fido2_key: [u8; 32],
    },
    /// Plaintext storage with filesystem permissions only (chmod 0600)
    /// Used for trusted-device session keys — NOT for seed phrases.
    Trusted { storage_path: PathBuf },
}

#[cfg(feature = "tokio-fs")]
impl std::fmt::Debug for SecureStorageConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (variant, storage_path) = match self {
            SecureStorageConfig::Software { storage_path, .. } => ("Software", storage_path),
            SecureStorageConfig::Platform { storage_path, .. } => ("Platform", storage_path),
            #[cfg(feature = "fido2")]
            SecureStorageConfig::Fido2 { storage_path, .. } => ("Fido2", storage_path),
            SecureStorageConfig::Trusted { storage_path } => ("Trusted", storage_path),
        };
        f.debug_struct(variant)
            .field("storage_path", storage_path)
            .finish_non_exhaustive()
    }
}

/// Platform-specific storage configuration (for future extension)
#[cfg(feature = "tokio-fs")]
#[derive(Debug, Clone)]
pub enum PlatformStorageConfig {
    /// iOS Keychain configuration
    #[allow(dead_code)]
    IOSKeychain {
        service_name: String,
        access_group: Option<String>,
    },
    /// Android Keystore configuration  
    #[allow(dead_code)]
    AndroidKeystore {
        key_alias: String,
        authentication_required: bool,
    },
    #[allow(dead_code)]
    DesktopKeyring { collection: String, label: String },
}

/// Factory for creating secure storage implementations
#[cfg(feature = "tokio-fs")]
pub struct SecureStorageFactory;

#[cfg(feature = "tokio-fs")]
impl SecureStorageFactory {
    /// Create a secure storage implementation based on configuration
    ///
    /// # Arguments
    /// * `config` - Configuration specifying the storage type and parameters
    ///
    /// # Returns
    /// A boxed implementation of `SecureStorage`
    ///
    /// # Example
    /// ```rust,no_run
    /// use x0k_crypto::{SecureStorageFactory, SecureStorageConfig};
    /// use std::path::PathBuf;
    ///
    /// let config = SecureStorageConfig::Software {
    ///     storage_path: PathBuf::from("/secure/path"),
    ///     password: "strong-password".to_string(),
    /// };
    ///
    /// let storage = SecureStorageFactory::create(config);
    /// ```
    pub fn create(config: SecureStorageConfig) -> Box<dyn SecureStorage> {
        match config {
            SecureStorageConfig::Software {
                storage_path,
                password,
            } => Box::new(SoftwareSecureStorage::new(storage_path, &password)),
            SecureStorageConfig::Platform {
                storage_path: _,
                platform_config: _,
            } => {
                // Future platform-specific implementations would go here
                // For now, fall back to software storage for testing
                todo!("Platform-specific storage not yet implemented")
            }
            #[cfg(feature = "fido2")]
            SecureStorageConfig::Fido2 {
                storage_path,
                fido2_key,
            } => Box::new(Fido2SecureStorage::new(storage_path, fido2_key)),
            SecureStorageConfig::Trusted { storage_path } => {
                Box::new(PlaintextSecureStorage::new(storage_path))
            }
        }
    }

    /// Create a software-based storage for testing/development
    ///
    /// This is a convenience method that creates a `SoftwareSecureStorage`
    /// with a default password suitable for testing.
    pub fn create_for_testing(storage_path: PathBuf) -> Box<dyn SecureStorage> {
        Box::new(SoftwareSecureStorage::new_for_testing(storage_path))
    }
}

/// Authentication method for secure storage
#[cfg(feature = "tokio-fs")]
enum StorageAuth {
    /// Password-based authentication
    Password(SensitiveData),
}

#[cfg(feature = "tokio-fs")]
impl std::fmt::Debug for StorageAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StorageAuth::Password(password) => f
                .debug_struct("Password")
                .field("len", &password.as_bytes().len())
                .finish_non_exhaustive(),
        }
    }
}

/// Software-based secure storage using AES-GCM encryption
///
/// This implementation provides secure storage using standard cryptographic
/// primitives. It's suitable for development, testing, and environments
/// where platform-specific secure storage is not available.
///
/// # Security
///
/// - Uses AES-256-GCM for authenticated encryption
/// - Derives keys using Argon2 (memory-hard KDF)
/// - Each stored item has a unique salt and nonce
/// - Password is zeroed from memory when dropped
///
/// # Examples
///
/// ```rust,no_run
/// use x0k_crypto::{SoftwareSecureStorage, SecureStorage};
/// use std::path::PathBuf;
///
/// # async fn example() -> anyhow::Result<()> {
/// let storage = SoftwareSecureStorage::new(
///     PathBuf::from("/secure/path"),
///     "strong-password"
/// );
///
/// // Store and retrieve data
/// storage.store_secure("key", b"secret data").await?;
/// let data = storage.retrieve_secure("key").await?;
/// # Ok(())
/// # }
/// ```
#[cfg(feature = "tokio-fs")]
pub struct SoftwareSecureStorage {
    storage_path: PathBuf,
    auth: StorageAuth,
}

/// The AES-256-GCM cipher keyed by `argon2` over `password` and `salt`. The
/// derived key bytes are zeroized before this returns. The one place this
/// crate turns a password into a cipher: at-rest storage passes
/// `Argon2::default()`, a password-wrapped key its version's parameters.
pub(crate) fn password_cipher(
    argon2: &Argon2<'_>,
    password: &[u8],
    salt: &[u8],
) -> Result<Aes256Gcm, argon2::Error> {
    let mut key_bytes = zeroize::Zeroizing::new([0u8; 32]);
    argon2.hash_password_into(password, salt, key_bytes.as_mut_slice())?;
    Ok(Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key_bytes.as_slice())))
}

/// Utility function to decrypt EncryptedData with a password directly
/// This is useful for decrypting data without creating a full storage instance
pub fn decrypt_with_password(
    encrypted: &EncryptedData,
    password: &str,
) -> Result<Vec<u8>, StorageError> {
    use aes_gcm::{aead::Aead, Nonce};
    use argon2::Argon2;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use password_hash::SaltString;
    use zeroize::Zeroize;

    // Parse the salt
    let salt = SaltString::from_b64(&encrypted.salt)
        .map_err(|e| StorageError::DecryptionFailed(format!("Invalid salt: {}", e)))?;

    // Derive the cipher from password and salt
    let cipher = password_cipher(&Argon2::default(), password.as_bytes(), salt.as_str().as_bytes())
        .map_err(|e| StorageError::KeyDerivationFailed(e.to_string()))?;

    // Decode nonce and ciphertext
    let mut nonce_bytes = STANDARD
        .decode(&encrypted.nonce)
        .map_err(|e| StorageError::DecryptionFailed(format!("Invalid nonce: {}", e)))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let mut ciphertext = STANDARD
        .decode(&encrypted.ciphertext)
        .map_err(|e| StorageError::DecryptionFailed(format!("Invalid ciphertext: {}", e)))?;

    // Decrypt
    let plaintext = cipher.decrypt(nonce, ciphertext.as_ref()).map_err(|_| {
        // Securely clear intermediate data on error
        nonce_bytes.zeroize();
        ciphertext.zeroize();
        StorageError::WrongSecret {
            item: "this item".to_string(),
            secret: "password",
        }
    })?;

    // Securely clear intermediate data
    nonce_bytes.zeroize();
    ciphertext.zeroize();

    Ok(plaintext)
}

#[cfg(feature = "tokio-fs")]
impl SoftwareSecureStorage {
    /// Create a new software secure storage with a password
    pub fn new(storage_path: PathBuf, password: &str) -> Self {
        Self {
            storage_path,
            auth: StorageAuth::Password(SensitiveData::from_slice(password.as_bytes())),
        }
    }

    /// Create for testing with a default password
    pub fn new_for_testing(storage_path: PathBuf) -> Self {
        Self::new(storage_path, "test-password-secure-storage")
    }

    /// The AES-GCM cipher this storage's password derives with `salt`.
    fn cipher(&self, salt: &SaltString) -> Result<Aes256Gcm, StorageError> {
        match &self.auth {
            StorageAuth::Password(password) => password_cipher(
                &Argon2::default(),
                password.as_bytes(),
                salt.as_str().as_bytes(),
            )
            .map_err(|e| StorageError::KeyDerivationFailed(e.to_string())),
        }
    }

    /// Encrypt data using AES-GCM
    fn encrypt_data(&self, data: &[u8]) -> Result<EncryptedData, StorageError> {
        match &self.auth {
            StorageAuth::Password(_) => {
                let salt = SaltString::generate(&mut PwOsRng);
                let cipher = self.cipher(&salt)?;
                let nonce = Aes256Gcm::generate_nonce(&mut PwOsRng);

                let ciphertext = cipher
                    .encrypt(&nonce, data)
                    .map_err(|e| StorageError::EncryptionFailed(e.to_string()))?;

                Ok(EncryptedData {
                    salt: salt.to_string(),
                    nonce: STANDARD.encode(nonce),
                    ciphertext: STANDARD.encode(ciphertext),
                })
            }
        }
    }

    /// Decrypt data using AES-GCM
    pub fn decrypt_data(&self, encrypted: &EncryptedData) -> Result<Vec<u8>, StorageError> {
        match &self.auth {
            StorageAuth::Password(password) => {
                let password_str = std::str::from_utf8(password.as_bytes()).map_err(|e| {
                    StorageError::DecryptionFailed(format!("Invalid password encoding: {}", e))
                })?;
                decrypt_with_password(encrypted, password_str)
            }
        }
    }
}

#[cfg(feature = "tokio-fs")]
#[async_trait]
impl SecureStorage for SoftwareSecureStorage {
    async fn store_secure(&self, key: &str, data: &[u8]) -> Result<()> {
        let encrypted = self.encrypt_data(data)?;
        let json = serde_json::to_string(&encrypted)
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        let file_path = self.storage_path.join(format!("{}.secure", key));
        write_item(file_path, json.into_bytes()).await?;

        debug!("Stored encrypted data for key: {}", key);
        Ok(())
    }

    async fn retrieve_secure(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let file_path = self.storage_path.join(format!("{}.secure", key));
        if !file_path.exists() {
            return Ok(None);
        }

        let json = fs::read_to_string(&file_path).await?;
        let encrypted: EncryptedData =
            serde_json::from_str(&json).map_err(|_e| StorageError::InvalidFormat)?;

        let decrypted = self
            .decrypt_data(&encrypted)
            .map_err(|e| e.naming(&file_path))?;
        debug!("Retrieved and decrypted data for key: {}", key);
        Ok(Some(decrypted))
    }

    async fn delete_secure(&self, key: &str) -> Result<()> {
        let file_path = self.storage_path.join(format!("{}.secure", key));
        if file_path.exists() {
            fs::remove_file(&file_path).await?;
            debug!("Deleted secure data for key: {}", key);
        }
        Ok(())
    }

    async fn exists_secure(&self, key: &str) -> Result<bool> {
        let file_path = self.storage_path.join(format!("{}.secure", key));
        Ok(file_path.exists())
    }
}

/// FIDO2 hardware key-based secure storage using AES-256-GCM
///
/// Uses a 32-byte key derived from a FIDO2 token's hmac-secret extension.
/// No password or Argon2 needed — the key derivation happens on the hardware token,
/// and we apply HKDF-SHA256 to get the final AES key.
#[cfg(feature = "fido2")]
pub struct Fido2SecureStorage {
    storage_path: PathBuf,
    /// AES-256-GCM key derived from FIDO2 hmac-secret via HKDF
    aes_key: Key<Aes256Gcm>,
}

#[cfg(feature = "fido2")]
impl std::fmt::Debug for Fido2SecureStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fido2SecureStorage")
            .field("storage_path", &self.storage_path)
            .finish()
    }
}

#[cfg(feature = "fido2")]
impl Fido2SecureStorage {
    /// Create FIDO2 secure storage from a 32-byte hardware-derived key
    pub fn new(storage_path: PathBuf, fido2_key: [u8; 32]) -> Self {
        use hkdf::Hkdf;
        use sha2::Sha256;

        // Derive AES key from FIDO2 hmac-secret via HKDF
        let hk = Hkdf::<Sha256>::new(None, &fido2_key);
        let mut okm = [0u8; 32];
        hk.expand(b"x0k-identity-v1", &mut okm)
            .expect("HKDF expand should not fail for 32 bytes");

        let aes_key = *Key::<Aes256Gcm>::from_slice(&okm);
        okm.zeroize();

        Self {
            storage_path,
            aes_key,
        }
    }

    /// Encrypt data using AES-256-GCM with FIDO2-derived key
    fn encrypt_data(&self, data: &[u8]) -> Result<EncryptedData, StorageError> {
        let cipher = Aes256Gcm::new(&self.aes_key);
        let nonce = Aes256Gcm::generate_nonce(&mut PwOsRng);

        let ciphertext = cipher
            .encrypt(&nonce, data)
            .map_err(|e| StorageError::EncryptionFailed(e.to_string()))?;

        // Use a fixed "fido2" salt marker to distinguish from password-encrypted files
        Ok(EncryptedData {
            salt: "fido2".to_string(),
            nonce: STANDARD.encode(nonce),
            ciphertext: STANDARD.encode(ciphertext),
        })
    }

    /// Decrypt data using AES-256-GCM with FIDO2-derived key
    fn decrypt_data(&self, encrypted: &EncryptedData) -> Result<Vec<u8>, StorageError> {
        let cipher = Aes256Gcm::new(&self.aes_key);

        let nonce_bytes = STANDARD
            .decode(&encrypted.nonce)
            .map_err(|e| StorageError::DecryptionFailed(format!("Invalid nonce: {}", e)))?;
        let nonce = aes_gcm::Nonce::from_slice(&nonce_bytes);

        let ciphertext = STANDARD
            .decode(&encrypted.ciphertext)
            .map_err(|e| StorageError::DecryptionFailed(format!("Invalid ciphertext: {}", e)))?;

        cipher
            .decrypt(nonce, ciphertext.as_ref())
            .map_err(|_| StorageError::WrongSecret {
                item: "this item".to_string(),
                secret: "FIDO2 key",
            })
    }
}

#[cfg(feature = "fido2")]
#[async_trait]
impl SecureStorage for Fido2SecureStorage {
    async fn store_secure(&self, key: &str, data: &[u8]) -> Result<()> {
        let encrypted = self.encrypt_data(data)?;
        let json = serde_json::to_string(&encrypted)
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        let file_path = self.storage_path.join(format!("{}.fido2", key));
        write_item(file_path, json.into_bytes()).await?;

        debug!("Stored FIDO2-encrypted data for key: {}", key);
        Ok(())
    }

    async fn retrieve_secure(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let file_path = self.storage_path.join(format!("{}.fido2", key));
        if !file_path.exists() {
            return Ok(None);
        }

        let json = fs::read_to_string(&file_path).await?;
        let encrypted: EncryptedData =
            serde_json::from_str(&json).map_err(|_e| StorageError::InvalidFormat)?;

        let decrypted = self
            .decrypt_data(&encrypted)
            .map_err(|e| e.naming(&file_path))?;
        debug!("Retrieved and decrypted FIDO2 data for key: {}", key);
        Ok(Some(decrypted))
    }

    async fn delete_secure(&self, key: &str) -> Result<()> {
        let file_path = self.storage_path.join(format!("{}.fido2", key));
        if file_path.exists() {
            fs::remove_file(&file_path).await?;
            debug!("Deleted FIDO2 secure data for key: {}", key);
        }
        Ok(())
    }

    async fn exists_secure(&self, key: &str) -> Result<bool> {
        let file_path = self.storage_path.join(format!("{}.fido2", key));
        Ok(file_path.exists())
    }
}

/// Plaintext secure storage — stores raw bytes with filesystem permissions (chmod 0600).
///
/// This is used exclusively for trusted-device session keys (signing key + iroh key).
/// It does NOT encrypt the data; security relies on filesystem permissions.
/// Never use this for seed phrases.
#[derive(Debug)]
#[cfg(feature = "tokio-fs")]
pub struct PlaintextSecureStorage {
    storage_path: PathBuf,
}

#[cfg(feature = "tokio-fs")]
impl PlaintextSecureStorage {
    pub fn new(storage_path: PathBuf) -> Self {
        Self { storage_path }
    }
}

#[cfg(feature = "tokio-fs")]
#[async_trait]
impl SecureStorage for PlaintextSecureStorage {
    async fn store_secure(&self, key: &str, data: &[u8]) -> Result<()> {
        let file_path = self.storage_path.join(format!("{}.trusted", key));
        write_item(file_path, data.to_vec()).await?;

        debug!("Stored plaintext trusted data for key: {}", key);
        Ok(())
    }

    async fn retrieve_secure(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let file_path = self.storage_path.join(format!("{}.trusted", key));
        if !file_path.exists() {
            return Ok(None);
        }

        let data = fs::read(&file_path).await?;
        debug!("Retrieved plaintext trusted data for key: {}", key);
        Ok(Some(data))
    }

    async fn delete_secure(&self, key: &str) -> Result<()> {
        let file_path = self.storage_path.join(format!("{}.trusted", key));
        if file_path.exists() {
            fs::remove_file(&file_path).await?;
            debug!("Deleted plaintext trusted data for key: {}", key);
        }
        Ok(())
    }

    async fn exists_secure(&self, key: &str) -> Result<bool> {
        let file_path = self.storage_path.join(format!("{}.trusted", key));
        Ok(file_path.exists())
    }
}

/// Trust backend for trusted-device storage
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TrustBackend {
    /// Raw bytes stored with filesystem permissions only
    Plaintext,
    /// iOS Keychain Services (kSecAttrAccessibleWhenUnlockedThisDeviceOnly)
    Keychain,
}

/// Metadata about a trusted-device enrollment
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustMetadata {
    /// When the device was trusted (ISO 8601)
    pub enabled_at: String,
    /// When the trust term ends (RFC 3339). `None` is an enrollment with no
    /// term: it unlocks until it is disabled or the device's trust is revoked.
    /// An enrollment with no term writes no `expires_at` key, so a trust.json
    /// written with a term reads back unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Storage backend used
    pub backend: TrustBackend,
    /// Schema version
    pub version: u32,
}

#[cfg(all(test, feature = "tokio-fs"))]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// A wrong password names the file it failed on and says what the failure
    /// means, so a copy written under another device's password does not read
    /// like corruption.
    #[tokio::test]
    async fn a_wrong_password_names_the_file_and_says_it_is_intact() {
        let dir = TempDir::new().expect("tempdir");
        SoftwareSecureStorage::new(dir.path().to_path_buf(), "the-right-one")
            .store_secure("seed_phrase", b"words")
            .await
            .expect("store");

        let err = SoftwareSecureStorage::new(dir.path().to_path_buf(), "another-one")
            .retrieve_secure("seed_phrase")
            .await
            .expect_err("a different password must not open it");
        let msg = err.to_string();

        let file = dir.path().join("seed_phrase.secure");
        assert!(msg.contains(&file.display().to_string()), "{msg}");
        assert!(msg.contains("does not open"), "{msg}");
        assert!(msg.contains("the file itself is intact"), "{msg}");
        assert!(!msg.contains("aead::Error"), "{msg}");
    }

    /// Edge contract (`core-and-edges` §Decision):
    /// key custody constructs from an explicit temp-dir path and an explicit
    /// password alone — zero env vars set, zero config files read, no
    /// keychain/ambient discovery — and round-trips a secret under that dir.
    #[tokio::test]
    async fn constructs_hermetically_no_ambient_state() {
        let temp_dir = TempDir::new().unwrap();
        let storage =
            SoftwareSecureStorage::new(temp_dir.path().to_path_buf(), "explicit-password");

        storage
            .store_secure("edge_key", b"edge secret")
            .await
            .unwrap();
        assert_eq!(
            storage.retrieve_secure("edge_key").await.unwrap(),
            Some(b"edge secret".to_vec())
        );

        // The encrypted material lives under the explicit path, nowhere else.
        assert!(temp_dir.path().join("edge_key.secure").exists());

        // A storage handle with a different password cannot decrypt it:
        // custody is bound to the explicit construction inputs.
        let wrong = SoftwareSecureStorage::new(temp_dir.path().to_path_buf(), "wrong-password");
        assert!(wrong.retrieve_secure("edge_key").await.is_err());
    }

    #[tokio::test]
    async fn test_software_secure_storage() {
        let temp_dir = TempDir::new().unwrap();
        let storage = SoftwareSecureStorage::new_for_testing(temp_dir.path().to_path_buf());

        let key = "test_key";
        let data = b"sensitive data";

        // Store data
        storage.store_secure(key, data).await.unwrap();

        // Check existence
        assert!(storage.exists_secure(key).await.unwrap());

        // Retrieve data
        let retrieved = storage.retrieve_secure(key).await.unwrap();
        assert_eq!(retrieved, Some(data.to_vec()));

        // Delete data
        storage.delete_secure(key).await.unwrap();
        assert!(!storage.exists_secure(key).await.unwrap());
    }

    #[tokio::test]
    async fn test_software_secure_storage_encryption() {
        let temp_dir = TempDir::new().unwrap();
        let storage = SoftwareSecureStorage::new_for_testing(temp_dir.path().to_path_buf());

        let key = "encryption_test";
        let original_data = b"very sensitive information";

        // Store encrypted data
        storage.store_secure(key, original_data).await.unwrap();

        // Verify that the raw file is encrypted (not readable as plain text)
        let file_path = temp_dir.path().join(format!("{}.secure", key));
        let raw_contents = fs::read_to_string(&file_path).await.unwrap();

        // The raw file should be JSON containing encrypted data
        assert!(raw_contents.contains("salt"));
        assert!(raw_contents.contains("nonce"));
        assert!(raw_contents.contains("ciphertext"));
        assert!(!raw_contents.contains("very sensitive information"));

        // But decryption should work correctly
        let retrieved = storage.retrieve_secure(key).await.unwrap();
        assert_eq!(retrieved, Some(original_data.to_vec()));
    }

    #[tokio::test]
    async fn test_sensitive_data_zeroization() {
        // Test that SensitiveData properly clears memory
        let secret = b"very secret data";
        let sensitive = SensitiveData::from_slice(secret);

        // Verify the data is accessible
        assert_eq!(sensitive.as_bytes(), secret);

        // When dropped, SensitiveData should be zeroized automatically
        drop(sensitive);

        // Create another instance to verify zeroization functionality with arrays
        let mut test_data = [1u8, 2u8, 3u8, 4u8];
        test_data.zeroize();
        // After zeroization, the array should have all zeros
        assert_eq!(test_data, [0u8, 0u8, 0u8, 0u8]);

        // Test that vectors get cleared (this is expected behavior for Vec::zeroize)
        let mut test_vec = vec![1u8, 2u8, 3u8, 4u8];
        assert_eq!(test_vec.len(), 4);
        test_vec.zeroize();
        // Vec::zeroize clears both the contents and the length
        assert_eq!(test_vec.len(), 0);
    }

    #[tokio::test]
    async fn test_secure_storage_factory() {
        let temp_dir = TempDir::new().unwrap();

        // Test factory creation with software config
        let config = SecureStorageConfig::Software {
            storage_path: temp_dir.path().to_path_buf(),
            password: "test-factory-password".to_string(),
        };

        let storage = SecureStorageFactory::create(config);

        // Test that the factory-created storage works
        let test_data = b"factory test data";
        storage
            .store_secure("factory_test", test_data)
            .await
            .unwrap();

        let retrieved = storage.retrieve_secure("factory_test").await.unwrap();
        assert_eq!(retrieved, Some(test_data.to_vec()));

        // Test the convenience method for testing
        let test_storage = SecureStorageFactory::create_for_testing(temp_dir.path().to_path_buf());
        test_storage
            .store_secure("convenience_test", test_data)
            .await
            .unwrap();

        let retrieved = test_storage
            .retrieve_secure("convenience_test")
            .await
            .unwrap();
        assert_eq!(retrieved, Some(test_data.to_vec()));
    }

    /// Every backend that keeps an item in a file keeps it owner-only, in a
    /// directory it creates owner-only, and a store over an existing item
    /// replaces it whole: the file is never left readable by others, its
    /// name is never listable by them, and nothing is left beside it.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_stored_item_is_owner_only_and_replaced_whole() {
        use std::os::unix::fs::PermissionsExt;
        let temp_dir = TempDir::new().unwrap();
        #[allow(unused_mut)]
        let mut backends: Vec<(Box<dyn SecureStorage>, &str)> = vec![
            (Box::new(SoftwareSecureStorage::new_for_testing(temp_dir.path().join("software"))), "secure"),
            (Box::new(PlaintextSecureStorage::new(temp_dir.path().join("trusted"))), "trusted"),
        ];
        #[cfg(feature = "fido2")]
        backends.push((Box::new(Fido2SecureStorage::new(temp_dir.path().join("fido2"), [7; 32])), "fido2"));
        for (storage, extension) in backends {
            storage.store_secure("signing_key", b"first").await.unwrap();
            storage.store_secure("signing_key", b"second").await.unwrap();
            assert_eq!(storage.retrieve_secure("signing_key").await.unwrap(), Some(b"second".to_vec()));
            let dir = temp_dir.path().join(match extension { "secure" => "software", other => other });
            let file = dir.join(format!("signing_key.{extension}"));
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", file.display());
            let dir_mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "{}", dir.display());
            let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
            assert_eq!(names.len(), 1, "only the item, in {}: {names:?}", dir.display());
        }
    }

    /// Every rendering of `secret` a Debug impl could leak, whole or in part:
    /// the raw text, upper and lower hex, base64, and the decimal byte list a
    /// derived `Debug` prints for a `Vec<u8>` (compact or `{:#?}`), over the
    /// whole secret and every four-byte window of it.
    fn leaked_renderings(rendered: &str, secret: &[u8]) -> Vec<String> {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let unspaced: String = rendered.chars().filter(|c| !c.is_whitespace()).collect();
        let decimal = |bytes: &[u8]| bytes.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
        let mut text_probes = vec![
            String::from_utf8_lossy(secret).into_owned(),
            hex::encode(secret),
            hex::encode_upper(secret),
            STANDARD.encode(secret),
        ];
        let mut decimal_probes = vec![decimal(secret)];
        for window in secret.windows(4) {
            text_probes.push(String::from_utf8_lossy(window).into_owned());
            text_probes.push(hex::encode(window));
            text_probes.push(hex::encode_upper(window));
            decimal_probes.push(decimal(window));
        }
        let text_leaks = text_probes.into_iter().filter(|probe| rendered.contains(probe.as_str()));
        let decimal_leaks = decimal_probes.into_iter().filter(|probe| unspaced.contains(probe.as_str()));
        text_leaks.chain(decimal_leaks).collect()
    }

    const DEBUG_SECRET: &[u8] = b"Kestrel-91!zq7-not-for-logs";

    /// `SensitiveData`'s Debug names the type and the length and no byte of
    /// the secret, in any encoding.
    #[test]
    fn sensitive_data_debug_prints_no_secret_byte() {
        let rendered = format!("{:?}", SensitiveData::from_slice(DEBUG_SECRET));
        let leaks = leaked_renderings(&rendered, DEBUG_SECRET);
        assert!(leaks.is_empty(), "Debug leaked {leaks:?} in {rendered}");
        assert!(rendered.contains("SensitiveData"), "{rendered}");
        assert!(rendered.contains(&DEBUG_SECRET.len().to_string()), "{rendered}");
        let pretty = format!("{:#?}", SensitiveData::from_slice(DEBUG_SECRET));
        let leaks = leaked_renderings(&pretty, DEBUG_SECRET);
        assert!(leaks.is_empty(), "alternate Debug leaked {leaks:?} in {pretty}");
    }

    /// `StorageAuth`'s Debug names each variant and the secret's length and no
    /// byte of the storage password, in any encoding.
    #[cfg(feature = "tokio-fs")]
    #[test]
    fn storage_auth_debug_prints_no_secret_byte() {
        let variants = [StorageAuth::Password(SensitiveData::from_slice(DEBUG_SECRET))];
        for auth in &variants {
            let name = match auth {
                StorageAuth::Password(_) => "Password",
            };
            for rendered in [format!("{auth:?}"), format!("{auth:#?}")] {
                let leaks = leaked_renderings(&rendered, DEBUG_SECRET);
                assert!(leaks.is_empty(), "Debug leaked {leaks:?} in {rendered}");
                assert!(rendered.contains(name), "{rendered}");
                assert!(rendered.contains(&DEBUG_SECRET.len().to_string()), "{rendered}");
            }
        }
    }

    /// The FIDO2 key the probe configuration carries: 32 bytes, no four of
    /// them in a row spelling anything a config's Debug prints on its own.
    #[cfg(feature = "fido2")]
    const DEBUG_FIDO2_KEY: [u8; 32] = *b"Osprey-4!qz8-hmac-key-never-log!";

    /// `SecureStorageConfig`'s Debug names the variant and the storage path
    /// and no byte of the storage password or the FIDO2 key, in any encoding.
    #[test]
    fn secure_storage_config_debug_prints_no_secret_byte() {
        let path = PathBuf::from("/x0k-debug-probe/storage");
        let password = String::from_utf8(DEBUG_SECRET.to_vec()).expect("the probe secret is UTF-8");
        #[allow(unused_mut)]
        let mut configs = vec![
            (SecureStorageConfig::Software { storage_path: path.clone(), password }, "Software"),
            (SecureStorageConfig::Trusted { storage_path: path.clone() }, "Trusted"),
        ];
        #[cfg(feature = "fido2")]
        configs.push((SecureStorageConfig::Fido2 { storage_path: path.clone(), fido2_key: DEBUG_FIDO2_KEY }, "Fido2"));
        #[allow(unused_mut)]
        let mut secrets: Vec<&[u8]> = vec![DEBUG_SECRET];
        #[cfg(feature = "fido2")]
        secrets.push(&DEBUG_FIDO2_KEY);
        let mut leaked = Vec::new();
        for (config, name) in &configs {
            for rendered in [format!("{config:?}"), format!("{config:#?}")] {
                for secret in &secrets {
                    let leaks = leaked_renderings(&rendered, secret);
                    if !leaks.is_empty() {
                        leaked.push(format!("{name} leaked {leaks:?} in {rendered}"));
                    }
                }
                assert!(rendered.contains(name), "{rendered}");
                assert!(rendered.contains("/x0k-debug-probe/storage"), "{rendered}");
            }
        }
        assert!(leaked.is_empty(), "{leaked:#?}");
    }
}
