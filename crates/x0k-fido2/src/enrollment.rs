//! FIDO2 enrollment: one-time credential registration and key derivation
//!
//! During enrollment, we:
//! 1. Create a FIDO2 credential with hmac-secret extension on the token
//! 2. Generate a random salt and perform a first assertion to get the HMAC secret
//! 3. Derive an AES-256-GCM key from the HMAC secret via HKDF
//! 4. Store the enrollment metadata (credential_id, salt, rpid) to disk

use crate::backend::SecurityKeyBackend;
pub use crate::approval::PREFERRED_COSE_ALGS;
use crate::error::Fido2Error;
use crate::storage::Fido2DerivedKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tracing::{debug, info};

/// Relying party ID used for FIDO2 credentials.
///
/// **Post-ship, do not rename this.** RPIDs are cryptographic identifiers
/// baked into hardware-key credentials; changing it makes every existing
/// enrollment unusable (CTAP2_ERR_NO_CREDENTIALS). The l30→x0k rebrand
/// caught this value pre-ship, when re-enrollment was cheap; after ship,
/// any RPID change requires a per-user migration path.
pub const RPID: &str = "x0k.local";

/// On-disk enrollment metadata (non-secret)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fido2Enrollment {
    /// The credential ID from make_credential (hex-encoded)
    pub credential_id: String,
    /// Random salt for hmac-secret (hex-encoded, 32 bytes)
    pub salt: String,
    /// Relying party ID
    pub rpid: String,
    /// AAGUID of the authenticator (hex-encoded)
    pub aaguid: String,
    /// When the enrollment was created
    pub created_at: String,
    /// Whether the seed entropy is stored in the credential's credBlob
    #[serde(default)]
    pub has_cred_blob: bool,
    /// SHA256(derived_key) for FIDO2-based device pairing verification (hex-encoded).
    /// Allows a trusted device to verify that an untrusted device possesses the same
    /// physical key by comparing hashes without exposing the derived key.
    #[serde(default)]
    pub verification_hash: Option<String>,
    /// Which backend was used for enrollment ("usb-hid", "ios-asauth").
    /// Enrollments are per-device — different backends produce different derived
    /// keys from the same salt due to protocol differences (raw hmac-secret vs PRF).
    #[serde(default = "default_backend")]
    pub backend: String,
}

fn default_backend() -> String {
    "usb-hid".into()
}

/// Path to the enrollment directory within the identity storage
pub fn enrollment_dir(identity_path: &Path) -> PathBuf {
    identity_path.join("fido2")
}

/// Path to the enrollment.json file
pub fn enrollment_path(identity_path: &Path) -> PathBuf {
    enrollment_dir(identity_path).join("enrollment.json")
}

/// Check if a FIDO2 enrollment exists
pub fn has_enrollment(identity_path: &Path) -> bool {
    enrollment_path(identity_path).exists()
}

/// Load enrollment from disk
pub async fn load_enrollment(identity_path: &Path) -> Result<Fido2Enrollment, Fido2Error> {
    let path = enrollment_path(identity_path);
    if !path.exists() {
        return Err(Fido2Error::NoEnrollment);
    }

    let json = tokio::fs::read_to_string(&path).await?;
    parse_enrollment(&json)
}

/// Load enrollment from disk without an async runtime: the approver's signer
/// reads it on the thread that waits for the touch.
pub fn read_enrollment(identity_path: &Path) -> Result<Fido2Enrollment, Fido2Error> {
    let json = match std::fs::read_to_string(enrollment_path(identity_path)) {
        Ok(json) => json,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(Fido2Error::NoEnrollment),
        Err(error) => return Err(error.into()),
    };
    parse_enrollment(&json)
}

fn parse_enrollment(json: &str) -> Result<Fido2Enrollment, Fido2Error> {
    let enrollment: Fido2Enrollment =
        serde_json::from_str(json).map_err(|e| Fido2Error::InvalidEnrollment(e.to_string()))?;
    debug!("Loaded FIDO2 enrollment for rpid={}", enrollment.rpid);
    Ok(enrollment)
}

impl Fido2Enrollment {
    /// The credential id and the hmac-secret salt, decoded from their hex.
    pub fn credential_and_salt(&self) -> Result<(Vec<u8>, [u8; 32]), Fido2Error> {
        let credential_id = hex::decode(&self.credential_id)
            .map_err(|e| Fido2Error::InvalidEnrollment(format!("Bad credential_id hex: {}", e)))?;
        let salt_bytes = hex::decode(&self.salt)
            .map_err(|e| Fido2Error::InvalidEnrollment(format!("Bad salt hex: {}", e)))?;
        let salt: [u8; 32] = salt_bytes.as_slice().try_into().map_err(|_| {
            Fido2Error::InvalidEnrollment(format!("Salt must be 32 bytes, got {}", salt_bytes.len()))
        })?;
        Ok((credential_id, salt))
    }
}

/// Save enrollment to disk
pub async fn save_enrollment(
    identity_path: &Path,
    enrollment: &Fido2Enrollment,
) -> Result<(), Fido2Error> {
    let dir = enrollment_dir(identity_path);
    tokio::fs::create_dir_all(&dir).await?;

    let path = enrollment_path(identity_path);
    let json = serde_json::to_string_pretty(enrollment)
        .map_err(|e| Fido2Error::InvalidEnrollment(format!("Serialization failed: {}", e)))?;

    tokio::fs::write(&path, json).await?;
    info!("Saved FIDO2 enrollment to {:?}", path);
    Ok(())
}

/// Remove enrollment from disk
pub async fn remove_enrollment(identity_path: &Path) -> Result<(), Fido2Error> {
    let dir = enrollment_dir(identity_path);
    if dir.exists() {
        tokio::fs::remove_dir_all(&dir).await?;
        info!("Removed FIDO2 enrollment from {:?}", dir);
    }
    Ok(())
}

/// Perform FIDO2 enrollment: create credential with hmac-secret and derive initial key
///
/// Returns the enrollment metadata and the derived key for encrypting identity data.
///
/// # Arguments
/// * `backend` - A platform-specific security key backend
/// * `pin` - Optional PIN for the device (required if device has PIN set)
/// * `seed_entropy` - Optional seed entropy to store in the credential's credBlob (max 32 bytes)
pub fn enroll(
    backend: &dyn SecurityKeyBackend,
    pin: Option<&str>,
    seed_entropy: Option<&[u8]>,
) -> Result<(Fido2Enrollment, Fido2DerivedKey), Fido2Error> {
    let caps = backend.capabilities()?;

    if !caps.hmac_secret {
        return Err(Fido2Error::HmacSecretNotSupported);
    }

    info!(
        "Creating FIDO2 credential via {} with hmac-secret{}",
        caps.backend_name,
        if seed_entropy.is_some() {
            " + credBlob"
        } else {
            ""
        }
    );

    let creation = backend.create_credential(pin, seed_entropy)?;

    debug!(
        "Created credential: {} bytes, aaguid: {}",
        creation.credential_id.len(),
        hex::encode(&creation.aaguid)
    );

    // Generate random salt for hmac-secret
    let salt: [u8; 32] = rand::random();

    // Perform first assertion to get the HMAC secret
    let derived_key = backend.perform_assertion(pin, &creation.credential_id, &salt)?;

    // Compute verification hash for FIDO2-based device pairing
    let verification_hash = hex::encode(Sha256::digest(derived_key.as_bytes()));

    let enrollment = Fido2Enrollment {
        credential_id: hex::encode(&creation.credential_id),
        salt: hex::encode(salt),
        rpid: RPID.to_string(),
        aaguid: hex::encode(&creation.aaguid),
        created_at: chrono::Utc::now().to_rfc3339(),
        has_cred_blob: creation.cred_blob_stored,
        verification_hash: Some(verification_hash),
        backend: caps.backend_name.to_string(),
    };

    info!("FIDO2 enrollment complete (backend: {})", caps.backend_name);
    Ok((enrollment, derived_key))
}

/// Perform a FIDO2 assertion to derive the HMAC secret from the token.
///
/// Delegates to the platform backend's `perform_assertion` method.
pub fn perform_assertion(
    backend: &dyn SecurityKeyBackend,
    pin: Option<&str>,
    credential_id: &[u8],
    salt: &[u8; 32],
) -> Result<Fido2DerivedKey, Fido2Error> {
    backend.perform_assertion(pin, credential_id, salt)
}

/// Perform a FIDO2 assertion that retrieves both the HMAC secret and the credBlob.
///
/// Used when the enrollment has `has_cred_blob: true` — the seed entropy is stored
/// on the hardware token and must be retrieved alongside the HMAC key.
/// Returns `Fido2Error::CredBlobNotSupported` on platforms that don't support it.
pub fn retrieve_seed_entropy(
    backend: &dyn SecurityKeyBackend,
    pin: Option<&str>,
    credential_id: &[u8],
    salt: &[u8; 32],
) -> Result<(Fido2DerivedKey, Vec<u8>), Fido2Error> {
    backend.retrieve_with_cred_blob(pin, credential_id, salt)
}
