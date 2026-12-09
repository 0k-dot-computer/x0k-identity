//! FIDO2 unlock: derive key from saved enrollment + connected token
//!
//! At daemon startup (or when the token is inserted), we:
//! 1. Load the enrollment from disk
//! 2. Perform a FIDO2 assertion with the saved credential_id and salt
//! 3. Derive the same AES key as during enrollment
//! 4. Use that key to decrypt the FIDO2-encrypted identity files

use crate::backend::{self, SecurityKeyBackend};
use crate::enrollment::{self, Fido2Enrollment};
use crate::error::Fido2Error;
use crate::storage;
use crate::storage::Fido2DerivedKey;
use std::path::Path;
use tracing::{debug, info};
use zeroize::Zeroizing;

/// Result of a FIDO2 unlock attempt. Its Debug names the type and no byte
/// of either secret.
pub struct Fido2UnlockResult {
    /// Decrypted seed phrase
    pub seed_phrase: String,
    /// Decrypted iroh secret key bytes
    pub iroh_secret_key: Vec<u8>,
}

impl std::fmt::Debug for Fido2UnlockResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fido2UnlockResult").finish_non_exhaustive()
    }
}

/// Attempt to unlock identity using FIDO2 hardware token
///
/// This is the main entry point for auto-unlock at daemon startup.
///
/// # Arguments
/// * `identity_path` - Path to the identity storage directory (e.g., ~/.0k/identity)
/// * `pin` - Optional device PIN
pub async fn unlock(
    identity_path: &Path,
    pin: Option<&str>,
) -> Result<Fido2UnlockResult, Fido2Error> {
    // Load enrollment
    let enrollment = enrollment::load_enrollment(identity_path).await?;

    // Open device and perform assertion
    let key = derive_key_from_token(&enrollment, pin)?;

    // Decrypt identity files
    let fido2_dir = enrollment::enrollment_dir(identity_path);

    let seed_phrase_path = fido2_dir.join("seed_phrase.fido2");
    let iroh_key_path = fido2_dir.join("iroh_secret_key.fido2");

    let seed_phrase_bytes = storage::decrypt_from_file(&key, &seed_phrase_path).await?;
    let seed_phrase = String::from_utf8(seed_phrase_bytes)
        .map_err(|e| Fido2Error::CryptoError(format!("Invalid seed phrase encoding: {}", e)))?;

    let iroh_secret_key = storage::decrypt_from_file(&key, &iroh_key_path).await?;

    info!("FIDO2 unlock successful");
    Ok(Fido2UnlockResult {
        seed_phrase,
        iroh_secret_key,
    })
}

/// Derive the FIDO2 key from a connected token using saved enrollment data.
///
/// Discovers the platform-appropriate backend and performs an assertion
/// to derive the same key that was produced during enrollment.
pub fn derive_key_from_token(
    enrollment: &Fido2Enrollment,
    pin: Option<&str>,
) -> Result<Fido2DerivedKey, Fido2Error> {
    let bk = backend::discover_backend()?;
    derive_key_with(bk.as_ref(), enrollment, pin)
}

/// [`derive_key_from_token`] through `backend`.
pub fn derive_key_with(
    backend: &dyn SecurityKeyBackend,
    enrollment: &Fido2Enrollment,
    pin: Option<&str>,
) -> Result<Fido2DerivedKey, Fido2Error> {
    let (credential_id, salt) = enrollment.credential_and_salt()?;
    debug!(
        "Performing FIDO2 assertion for unlock via {}",
        enrollment.backend
    );
    enrollment::perform_assertion(backend, pin, &credential_id, &salt)
}

/// What the token yields for an enrollment in one touch: the derived key,
/// and the seed's entropy when the enrollment keeps it in the credential's
/// credBlob. Both are wiped when it drops.
pub struct TokenMaterial {
    pub key: Fido2DerivedKey,
    pub entropy: Option<Zeroizing<Vec<u8>>>,
}

impl std::fmt::Debug for TokenMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenMaterial")
            .field("key", &"[REDACTED]")
            .field("entropy", &self.entropy.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// The token's material for `enrollment` through `backend`: a credBlob
/// enrollment yields the key and the entropy (`retrieve_seed_entropy`),
/// any other the key alone (`derive_key_with`).
pub fn token_material(
    backend: &dyn SecurityKeyBackend,
    enrollment: &Fido2Enrollment,
    pin: Option<&str>,
) -> Result<TokenMaterial, Fido2Error> {
    if enrollment.has_cred_blob {
        let (credential_id, salt) = enrollment.credential_and_salt()?;
        let (key, entropy) = enrollment::retrieve_seed_entropy(backend, pin, &credential_id, &salt)?;
        return Ok(TokenMaterial { key, entropy: Some(Zeroizing::new(entropy)) });
    }
    Ok(TokenMaterial { key: derive_key_with(backend, enrollment, pin)?, entropy: None })
}

/// Save FIDO2-encrypted copies of identity secrets
///
/// Called during enrollment to create the .fido2 encrypted files alongside
/// the existing .secure (password-encrypted) files.
pub async fn save_fido2_encrypted_identity(
    identity_path: &Path,
    key: &Fido2DerivedKey,
    seed_phrase: &str,
    iroh_secret_key_bytes: &[u8],
) -> Result<(), Fido2Error> {
    let fido2_dir = enrollment::enrollment_dir(identity_path);

    let seed_phrase_path = fido2_dir.join("seed_phrase.fido2");
    let iroh_key_path = fido2_dir.join("iroh_secret_key.fido2");

    storage::encrypt_to_file(key, seed_phrase.as_bytes(), &seed_phrase_path).await?;
    storage::encrypt_to_file(key, iroh_secret_key_bytes, &iroh_key_path).await?;

    info!("Saved FIDO2-encrypted identity files to {:?}", fido2_dir);
    Ok(())
}

/// Check if FIDO2 unlock is possible (enrollment exists + backend available)
pub async fn can_unlock(identity_path: &Path) -> bool {
    if !enrollment::has_enrollment(identity_path) {
        return false;
    }

    backend::is_backend_available()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{BackendCapabilities, CredentialCreationResult};
    use sha2::{Digest, Sha256};
    use std::sync::{Arc, Mutex, PoisonError};

    /// An authenticator in memory: its hmac-secret is SHA-256 of its own
    /// secret, the credential and the salt, and it keeps a credBlob when
    /// it supports one.
    struct SoftBackend {
        secret: [u8; 32],
        cred_blob: bool,
        blob: Arc<Mutex<Option<Vec<u8>>>>,
    }

    impl SecurityKeyBackend for SoftBackend {
        fn capabilities(&self) -> Result<BackendCapabilities, Fido2Error> {
            Ok(BackendCapabilities {
                hmac_secret: true,
                cred_blob: self.cred_blob,
                max_cred_blob_length: self.cred_blob.then_some(32),
                aaguid: None,
                backend_name: "soft",
            })
        }

        fn create_credential(
            &self,
            _pin: Option<&str>,
            seed_entropy: Option<&[u8]>,
        ) -> Result<CredentialCreationResult, Fido2Error> {
            let stored = self.cred_blob && seed_entropy.is_some();
            if stored {
                *self.blob.lock().unwrap_or_else(PoisonError::into_inner) = seed_entropy.map(<[u8]>::to_vec);
            }
            Ok(CredentialCreationResult { credential_id: b"soft-credential".to_vec(), aaguid: vec![0; 16], cred_blob_stored: stored })
        }

        fn perform_assertion(
            &self,
            _pin: Option<&str>,
            credential_id: &[u8],
            salt: &[u8; 32],
        ) -> Result<Fido2DerivedKey, Fido2Error> {
            let digest = Sha256::new().chain_update(self.secret).chain_update(credential_id).chain_update(salt).finalize();
            Ok(Fido2DerivedKey::from_hmac_secret(digest.into()))
        }

        fn retrieve_with_cred_blob(
            &self,
            pin: Option<&str>,
            credential_id: &[u8],
            salt: &[u8; 32],
        ) -> Result<(Fido2DerivedKey, Vec<u8>), Fido2Error> {
            let blob = self.blob.lock().unwrap_or_else(PoisonError::into_inner).clone();
            let blob = blob.ok_or(Fido2Error::CredBlobNotSupported)?;
            Ok((self.perform_assertion(pin, credential_id, salt)?, blob))
        }
    }

    #[test]
    fn the_token_material_is_the_enrolled_key_and_a_cred_blob_enrollments_entropy() {
        let entropy = [7u8; 16];
        for cred_blob in [false, true] {
            let backend = SoftBackend { secret: [3; 32], cred_blob, blob: Arc::default() };
            let (enrollment, enrolled_key) = enrollment::enroll(&backend, None, Some(&entropy)).expect("enrolls");
            assert_eq!(enrollment.has_cred_blob, cred_blob);
            let material = token_material(&backend, &enrollment, None).expect("the token answers");
            assert!(material.key.as_bytes() == enrolled_key.as_bytes(), "the key enrollment derived");
            let derived = derive_key_with(&backend, &enrollment, None).expect("the key alone");
            assert!(material.key.as_bytes() == derived.as_bytes(), "the key derive_key_with yields");
            let expected: Option<&[u8]> = cred_blob.then_some(&entropy);
            assert!(material.entropy.as_deref().map(Vec::as_slice) == expected, "entropy only from a credBlob enrollment");
            assert!(!format!("{material:?}").contains("7, 7"), "the material's Debug shows no bytes");
        }
    }

    #[test]
    fn an_enrollment_reads_without_a_runtime() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        assert!(matches!(enrollment::read_enrollment(dir.path()), Err(Fido2Error::NoEnrollment)));
        let backend = SoftBackend { secret: [3; 32], cred_blob: false, blob: Arc::default() };
        let (enrollment, _) = enrollment::enroll(&backend, None, None).expect("enrolls");
        std::fs::create_dir_all(enrollment::enrollment_dir(dir.path())).expect("the enrollment directory");
        let json = serde_json::to_string(&enrollment).expect("the enrollment encodes");
        std::fs::write(enrollment::enrollment_path(dir.path()), json).expect("the enrollment is written");
        let read = enrollment::read_enrollment(dir.path()).expect("it reads");
        assert_eq!((read.credential_id, read.salt), (enrollment.credential_id, enrollment.salt));
    }
}
