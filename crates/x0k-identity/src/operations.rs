//! Identity operations including loading, validation, and reconstruction

use super::{Identity, StoredIdentityData};
use iroh_base::SecretKey;
use std::path::Path;
use tokio::fs;
use tracing::debug;
use x0k_crypto::{
    DerivedKeys, Did, KeyLineage, RootScheme, SecureStorage, SeedPhrase, StorageError,
};
use x0k_identity_types::device_cert::DeviceCertificate;

/// Check if all required identity components exist in storage
pub async fn validate_identity_components(
    storage_path: &Path,
    secure_storage: &dyn SecureStorage,
) -> Result<bool, StorageError> {
    let identity_path = storage_path.join("identity.json");

    if !identity_path.exists() {
        return Ok(false);
    }

    // Which secret this store is built around depends on what kind of device
    // it is. A device that holds the operating root reaches it through the
    // seed phrase; a device admitted under the device-key flow was never given
    // a seed phrase and never will be, so demanding one would declare every
    // such store incomplete.
    let stored_data = load_identity_metadata(storage_path).await?;
    let has_secret = if is_device_credential_store(&stored_data) {
        secure_storage
            .exists_secure("device_key")
            .await
            .map_err(|e| StorageError::ReadFailed(e.to_string()))?
    } else {
        // Post-row-48 stores keep only the password-wrapped operating root,
        // never the seed phrase; legacy pre-row-48 stores on disk still open
        // via their existing `seed_phrase.secure` until re-keyed.
        secure_storage
            .exists_secure("operating_root")
            .await
            .map_err(|e| StorageError::ReadFailed(e.to_string()))?
            || secure_storage
                .exists_secure("seed_phrase")
                .await
                .map_err(|e| StorageError::ReadFailed(e.to_string()))?
    };
    if !has_secret {
        debug!("Identity metadata exists but its encrypted secret is missing");
        return Ok(false);
    }

    // Check for encrypted iroh secret key
    if !secure_storage
        .exists_secure("iroh_secret_key")
        .await
        .map_err(|e| StorageError::ReadFailed(e.to_string()))?
    {
        debug!("Identity metadata exists but no encrypted iroh secret key found");
        return Ok(false);
    }

    Ok(true)
}

/// Load identity metadata from disk
pub async fn load_identity_metadata(
    storage_path: &Path,
) -> Result<StoredIdentityData, StorageError> {
    let identity_path = storage_path.join("identity.json");

    let json = fs::read_to_string(&identity_path)
        .await
        .map_err(|e| StorageError::ReadFailed(e.to_string()))?;

    serde_json::from_str(&json).map_err(|_| StorageError::InvalidFormat)
}

/// Decrypt and load the password- or FIDO2-wrapped operating root (32 bytes).
pub async fn load_operating_root_key(
    secure_storage: &dyn SecureStorage,
) -> Result<Vec<u8>, StorageError> {
    let bytes = secure_storage
        .retrieve_secure("operating_root")
        .await
        .map_err(|e| StorageError::ReadFailed(e.to_string()))?
        .ok_or_else(|| {
            debug!("Encrypted operating root not found");
            StorageError::ReadFailed("Operating root not found".to_string())
        })?;
    if bytes.len() != 32 {
        return Err(StorageError::InvalidFormat);
    }
    Ok(bytes)
}

/// Reconstruct a device-credential identity from trusted-device storage whose
/// certificate was saved beside its device key (rather than in `identity.json`).
pub fn reconstruct_identity_from_trusted_certificate(
    stored_data: StoredIdentityData,
    device_key_bytes: &[u8],
    cert_bytes: &[u8],
    iroh_secret_key: SecretKey,
    storage_path: &Path,
) -> Result<Identity, StorageError> {
    let key_bytes: [u8; 32] = device_key_bytes
        .try_into()
        .map_err(|_| StorageError::InvalidFormat)?;
    let device_key = x0k_crypto::SigningKey::from_bytes(&key_bytes);
    let certificate = DeviceCertificate::decode(cert_bytes)
        .map_err(|e| StorageError::ReadFailed(format!("Invalid trusted device certificate: {e}")))?;
    if certificate.device_key != device_key.verifying_key().to_bytes() {
        return Err(StorageError::ReadFailed(
            "stored trusted device certificate names a different key".to_string(),
        ));
    }
    if !certificate.verify_signature() {
        return Err(StorageError::ReadFailed(
            "stored trusted device certificate does not verify".to_string(),
        ));
    }
    let lineage = lineage_of(&stored_data)?;
    let did = Did::new(stored_data.did.clone()).map_err(|_| StorageError::InvalidFormat)?;
    Ok(Identity::from_device_credential(
        did,
        device_key,
        certificate,
        lineage,
        iroh_secret_key,
        storage_path.to_path_buf(),
    ))
}

/// Decrypt and load the seed phrase from secure storage (legacy stores only)
pub async fn load_seed_phrase(
    secure_storage: &dyn SecureStorage,
) -> Result<SeedPhrase, StorageError> {
    let seed_phrase_bytes = secure_storage
        .retrieve_secure("seed_phrase")
        .await
        .map_err(|e| StorageError::ReadFailed(e.to_string()))?
        .ok_or_else(|| {
            debug!("Encrypted seed phrase not found");
            StorageError::ReadFailed("Seed phrase not found".to_string())
        })?;

    let seed_phrase_str =
        String::from_utf8(seed_phrase_bytes).map_err(|_| StorageError::InvalidFormat)?;

    SeedPhrase::from_phrase(&seed_phrase_str).map_err(|_| StorageError::InvalidFormat)
}

/// Decrypt and load the iroh secret key from secure storage
pub async fn load_iroh_secret_key(
    secure_storage: &dyn SecureStorage,
    did: &str,
) -> Result<SecretKey, StorageError> {
    let iroh_secret_key_bytes = secure_storage
        .retrieve_secure("iroh_secret_key")
        .await
        .map_err(|e| StorageError::ReadFailed(e.to_string()))?
        .ok_or_else(|| {
            debug!("Encrypted iroh secret key not found for identity: {}", did);
            StorageError::ReadFailed("Iroh secret key not found".to_string())
        })?;

    // Reconstruct the iroh SecretKey from bytes
    if iroh_secret_key_bytes.len() != 32 {
        return Err(StorageError::InvalidFormat);
    }

    let mut key_array = [0u8; 32];
    key_array.copy_from_slice(&iroh_secret_key_bytes);
    Ok(SecretKey::from_bytes(&key_array))
}

/// The key lineage `stored_data` records.
///
/// An `identity.json` with no `root_scheme` is a legacy identity — that is
/// the no-migration guarantee of x0k's succession model
/// (`x0k:architecture/identity`), and it lives in `RootScheme::from_stored`. An *unrecognized*
/// scheme is refused rather than guessed at: a store written by a newer build
/// is a store this one must not silently reinterpret.
pub fn lineage_of(stored_data: &StoredIdentityData) -> Result<KeyLineage, StorageError> {
    let scheme = RootScheme::from_stored(stored_data.root_scheme.as_deref()).ok_or_else(|| {
        StorageError::ReadFailed(format!(
            "Unknown identity root scheme {:?}; this store was written by a newer build",
            stored_data.root_scheme
        ))
    })?;
    let rotation_root = match stored_data.rotation_root.as_deref() {
        None => None,
        Some(pin) => Some(
            hex::decode(pin)
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or_else(|| StorageError::ReadFailed("the stored rotation root is not 32 bytes of hex".to_string()))?,
        ),
    };
    if scheme == RootScheme::Legacy && rotation_root.is_some() {
        return Err(StorageError::ReadFailed(
            "identity records scheme legacy beside a separate rotation_root pin".to_string(),
        ));
    }
    Ok(KeyLineage {
        scheme,
        epoch: stored_data.key_epoch,
        rotation_root,
    })
}

/// Whether `stored_data` describes a device that holds a certified device key
/// rather than the operating root.
///
/// The single place that question is asked, so "absent means the device key is
/// the operating root" is written once. Every `identity.json` written before
/// the device-key split answers `false` here, which is the no-migration
/// guarantee for the second time.
pub fn is_device_credential_store(stored_data: &StoredIdentityData) -> bool {
    stored_data.device_public_key.is_some()
}

/// Reconstruct a device that was admitted under the device-key flow.
///
/// Three things have to agree or this is not that device's store, and each
/// disagreement is silent if unchecked: the key's public half must be the one
/// `identity.json` records, the certificate must be over *that* key, and the
/// certificate's signature must check out. None of the three proves the device
/// is the *owner's* — that is `DeviceRegistry::status`'s answer, and it needs
/// the spine — but all three are answerable here, and a store that fails any
/// of them is corrupt rather than merely unsynced.
pub fn reconstruct_identity_from_device_credential(
    stored_data: StoredIdentityData,
    device_key_bytes: &[u8],
    iroh_secret_key: SecretKey,
    storage_path: &Path,
) -> Result<Identity, StorageError> {
    let key_array: [u8; 32] = device_key_bytes
        .try_into()
        .map_err(|_| StorageError::InvalidFormat)?;
    let device_key = x0k_crypto::SigningKey::from_bytes(&key_array);

    let recorded = stored_data
        .device_public_key
        .as_deref()
        .ok_or_else(|| StorageError::ReadFailed("no device key recorded".to_string()))?;
    let device_public = hex::encode(device_key.verifying_key().to_bytes());
    if device_public != recorded {
        return Err(StorageError::ReadFailed(
            "device key does not match the one this store records".to_string(),
        ));
    }

    let certificate_hex = stored_data.device_certificate.as_deref().ok_or_else(|| {
        StorageError::ReadFailed("device key is stored without its certificate".to_string())
    })?;
    let certificate = hex::decode(certificate_hex)
        .ok()
        .and_then(|bytes| DeviceCertificate::decode(&bytes).ok())
        .ok_or_else(|| {
            StorageError::ReadFailed("stored device certificate does not decode".to_string())
        })?;
    if certificate.device_key != device_key.verifying_key().to_bytes() {
        return Err(StorageError::ReadFailed(
            "stored device certificate names a different key".to_string(),
        ));
    }
    if !certificate.verify_signature() {
        return Err(StorageError::ReadFailed(
            "stored device certificate does not verify".to_string(),
        ));
    }

    let lineage = lineage_of(&stored_data)?;
    let did = Did::new(stored_data.did.clone()).map_err(|_| StorageError::InvalidFormat)?;

    debug!(
        did = %did,
        device_key = %device_public,
        "Reconstructed a device-key identity from its stored credential"
    );

    Ok(Identity::from_device_credential(
        did,
        device_key,
        certificate,
        lineage,
        iroh_secret_key,
        storage_path.to_path_buf(),
    ))
}

/// Reconstruct a full identity from session keys (signing key + iroh key)
///
/// Unlike `reconstruct_identity` which requires the seed phrase, this uses
/// `DerivedKeys::from_signing_key_bytes()` to rebuild from just the Ed25519
/// signing key. The seed phrase cannot be recovered from this path (one-way HKDF).
///
/// The key on disk here is the operating root, not the seed's key — under the
/// succession model trusted-device unlock persists the operating root by
/// rule. So the lineage comes from
/// `identity.json` beside it rather than from anything about these bytes.
pub fn reconstruct_identity_from_session_keys(
    stored_data: StoredIdentityData,
    signing_key_bytes: &[u8],
    iroh_secret_key: SecretKey,
    storage_path: &Path,
) -> Result<Identity, StorageError> {
    let keys = DerivedKeys::from_signing_key_bytes(signing_key_bytes)
        .map_err(|e| StorageError::ReadFailed(format!("Invalid signing key: {}", e)))?;
    let lineage = lineage_of(&stored_data)?;

    // Validate that the reconstructed public key matches the stored DID
    let did = Did::new(stored_data.did.clone()).map_err(|_| StorageError::InvalidFormat)?;
    let expected_public_key = hex::encode(keys.signing_public_key());
    if expected_public_key != stored_data.public_key {
        return Err(StorageError::ReadFailed(
            "Signing key does not match stored identity".to_string(),
        ));
    }

    let identity = Identity::from_components(
        did,
        keys,
        lineage,
        iroh_secret_key,
        storage_path.to_path_buf(),
    );

    debug!(
        "Successfully reconstructed identity from session keys: {}",
        stored_data.did
    );

    Ok(identity)
}

/// Reconstruct a full identity from its components
///
/// The seed reaches the operating root by the scheme `identity.json` records,
/// and the result is checked against the public key recorded beside it. That
/// check is the one that makes the succession model's no-migration promise
/// verifiable rather than asserted: a legacy identity read under the wrong
/// scheme would otherwise come back with a different DID, silently, and every
/// signature it made would stop verifying with nothing to point at.
pub fn reconstruct_identity(
    stored_data: StoredIdentityData,
    seed_phrase: SeedPhrase,
    iroh_secret_key: SecretKey,
    storage_path: &Path,
) -> Result<Identity, StorageError> {
    let stored = lineage_of(&stored_data)?;

    // Derive the operating root from the seed phrase under that scheme. The
    // seed is present, so its rotation root is pinned here even for a store
    // written before the pin; a stored pin naming another root is not this
    // seed's store.
    let seed = seed_phrase.to_seed("");
    let keys = DerivedKeys::operating_root_from_seed(&seed, stored.scheme)
        .map_err(|e| StorageError::ReadFailed(e.to_string()))?;
    let lineage = KeyLineage { epoch: stored.epoch, ..KeyLineage::of_seed(stored.scheme, &seed) };
    if stored.rotation_root.is_some_and(|pin| Some(pin) != lineage.rotation_root) {
        return Err(StorageError::ReadFailed(
            "the stored rotation root is not this seed phrase's".to_string(),
        ));
    }

    let derived_public_key = hex::encode(keys.signing_public_key());
    if derived_public_key != stored_data.public_key {
        return Err(StorageError::ReadFailed(format!(
            "Seed phrase derives {} under scheme {}, but this identity records {}",
            derived_public_key,
            lineage.scheme.as_str(),
            stored_data.public_key
        )));
    }

    // Parse the DID
    let did = Did::new(stored_data.did.clone()).map_err(|_| StorageError::InvalidFormat)?;

    // Reconstruct the identity using the constructor method
    let identity = Identity::from_components(
        did,
        keys,
        lineage,
        iroh_secret_key,
        storage_path.to_path_buf(),
    );

    debug!("Successfully reconstructed identity: {}", stored_data.did);

    Ok(identity)
}
