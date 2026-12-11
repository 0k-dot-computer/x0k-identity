//! Identity-specific storage: the identity record and the secrets that
//! rebuild it, kept with the generic secure storage primitives of
//! `x0k_crypto`.
//!
//! Identity secrets and directories are owner-only on every open, whatever
//! wrote them. Opening a store creates its directory 0700 when it is missing,
//! and tightens any `.secure` or `.trusted` file in it or in `trusted/` that
//! is wider than 0600 to 0600, and either directory wider than 0700 to 0700,
//! logging each path and both modes at warn (`identity.files.tightened`). A
//! symlink is never followed: it is skipped and logged. The non-secret
//! records (`identity.json`, `trusted/trust.json`) keep the mode they were
//! written with. A chmod that fails is logged
//! (`identity.files.tighten_failed`) and the open goes on, so a store on a
//! read-only mount still unlocks.
use crate::{operations, Identity};
use anyhow::Result;
use std::path::{Path, PathBuf};
use tokio::fs;
use tracing::debug;
use x0k_crypto::{
    SecureStorage, SecureStorageConfig, SecureStorageFactory, SeedPhrase, StorageError,
};

pub use x0k_identity_types::CleartextIdentity as StoredIdentityData;

/// The non-secret record of an identity, as `identity.json` holds it.
///
/// One function rather than four copies, because the four copies had already
/// drifted (the FIDO2 pair wrote the same six fields with different comments)
/// and the device-key split adds two more. The fields it fills say what they
/// are about: `public_key` is the **person** — the key the DID names — and
/// `device_public_key` is the **machine**, written only when the two differ.
///
/// Absence is load-bearing in both directions. An `identity.json` with no
/// `device_public_key` says this device holds the operating root, which is
/// what every file written before the split says by having been written
/// before it.
fn stored_identity_data(identity: &Identity) -> StoredIdentityData {
    let device_public_key = (!identity.holds_operating_root())
        .then(|| hex::encode(identity.device_public_key()));
    StoredIdentityData {
        did: identity.did().to_string(),
        device_id: identity.device_id().to_string(),
        public_key: identity.did_public_key_hex().to_string(),
        created_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        version: 1,
        // The lineage travels with the DID it decides. Written on every save,
        // so a store is never ambiguous about which derivation its seed takes;
        // only a file predating the succession model omits it, and absence reads as
        // legacy.
        root_scheme: Some(identity.root_scheme().as_str().to_string()),
        key_epoch: identity.epoch(),
        rotation_root: identity.lineage().rotation_root.map(hex::encode),
        device_public_key,
        device_certificate: identity
            .device_certificate()
            .map(|cert| hex::encode(cert.encode())),
    }
}

/// `identity`, having said at info which store it was rebuilt from and
/// whether it holds a device certificate: what the device proves its DID
/// with on a connection. No key material is logged.
fn loaded(path: &'static str, identity: Identity) -> Identity {
    tracing::info!(event_type = "identity.loaded", path, device_certificate = identity.device_certificate().is_some(),
        "the identity loaded");
    identity
}

/// Write a non-secret record of this identity (`identity.json`,
/// `trusted/trust.json`): replaced whole and durable once this returns, at
/// the mode a plain write gives it.
async fn write_identity_record(path: PathBuf, json: String) -> Result<(), StorageError> {
    use x0k_identity_types::record_file::{replace_durably_async, UMASK_DEFAULT};
    replace_durably_async(path, json, UMASK_DEFAULT)
        .await
        .map_err(|e| StorageError::WriteFailed(format!("{e}: {}", e.source)))
}

/// Open the identity directory at `dir`: created 0700 when it is missing (a
/// missing directory above it is created plainly), then every secret and
/// directory an earlier writer left wider than owner-only is tightened.
fn open_owner_only(dir: &Path) -> std::io::Result<()> {
    use x0k_identity_types::record_file::{create_dir_durably, create_private_dir};
    if let Some(parent) = dir.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        create_dir_durably(parent)?;
    }
    create_private_dir(dir)?;
    #[cfg(unix)]
    owner_only::tighten(dir);
    Ok(())
}

/// Tightening an identity store to owner-only. Unix modes only: off unix
/// there is nothing to tighten.
#[cfg(unix)]
mod owner_only {
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use x0k_identity_types::record_file::{OWNER_ONLY, OWNER_ONLY_DIR};

    /// The names of the files that hold a secret: a password-encrypted item
    /// and a trusted-device key.
    const SECRET_SUFFIXES: [&str; 2] = [".secure", ".trusted"];

    /// A path the open could not read or tighten. The open goes on without it.
    #[derive(Debug, thiserror::Error)]
    #[error("{action} {path}")]
    struct TightenError {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    }

    /// Tighten the identity directory `dir` and its `trusted/` directory to
    /// 0700, and each `.secure` or `.trusted` regular file directly in either
    /// to 0600, wherever one is wider. Every other file keeps its mode, and a
    /// symlink is skipped, never followed. Each failure is logged; none
    /// stops the walk.
    pub(super) fn tighten(dir: &Path) {
        let mut failed = Vec::new();
        for at in [dir.to_path_buf(), dir.join("trusted")] {
            if !tighten_entry(&at, OWNER_ONLY_DIR, std::fs::Metadata::is_dir, &mut failed) {
                continue;
            }
            let entries = match std::fs::read_dir(&at) {
                Ok(entries) => entries,
                Err(source) => {
                    failed.push(TightenError { action: "listing", path: at, source });
                    continue;
                }
            };
            for entry in entries {
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(source) => {
                        failed.push(TightenError { action: "listing", path: at.clone(), source });
                        continue;
                    }
                };
                let secret = entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| SECRET_SUFFIXES.iter().any(|suffix| name.ends_with(suffix)));
                if secret {
                    tighten_entry(&entry.path(), OWNER_ONLY, std::fs::Metadata::is_file, &mut failed);
                }
            }
        }
        for error in &failed {
            tracing::warn!(event_type = "identity.files.tighten_failed", path = %error.path.display(),
                action = error.action, source = %error.source,
                "an identity path could not be made owner-only; the store opens as it is");
        }
    }

    /// Tighten `path` to `to_mode` if it is of the kind `kind` accepts and
    /// wider than `to_mode`, never following a symlink. Answers whether
    /// `path` is a real entry of that kind: absent, another kind or a
    /// symlink answers `false`.
    fn tighten_entry(
        path: &Path,
        to_mode: u32,
        kind: fn(&std::fs::Metadata) -> bool,
        failed: &mut Vec<TightenError>,
    ) -> bool {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => return false,
            Err(source) => {
                failed.push(TightenError { action: "reading the mode of", path: path.to_path_buf(), source });
                return false;
            }
        };
        if meta.file_type().is_symlink() {
            tracing::warn!(event_type = "identity.files.symlink_skipped", path = %path.display(),
                "a symlink in the identity store is left as it is; its target is not tightened");
            return false;
        }
        if !kind(&meta) {
            return false;
        }
        let from_mode = meta.permissions().mode() & 0o777;
        if from_mode & !to_mode == 0 {
            return true;
        }
        match std::fs::set_permissions(path, std::fs::Permissions::from_mode(to_mode)) {
            Ok(()) => {
                let (from, to) = (format!("{from_mode:04o}"), format!("{to_mode:04o}"));
                tracing::warn!(event_type = "identity.files.tightened", path = %path.display(),
                    from_mode = %from, to_mode = %to,
                    "an identity path was open beyond its owner; it is owner-only now");
            }
            Err(source) => failed.push(TightenError { action: "tightening", path: path.to_path_buf(), source }),
        }
        true
    }
}

/// Secure identity storage abstraction
///
/// This provides a high-level interface for storing and retrieving identity data,
/// including encrypted seed phrases and identity metadata. The underlying secure
/// storage can be configured for different platforms and security requirements.
pub struct IdentityStorage {
    storage_path: PathBuf,
    secure_storage: Box<dyn SecureStorage>,
}

impl std::fmt::Debug for IdentityStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityStorage")
            .field("storage_path", &self.storage_path)
            .field("secure_storage", &"<secure_storage>")
            .finish()
    }
}

impl IdentityStorage {
    /// Create a new identity storage instance with default software encryption
    pub async fn new(storage_path: &Path) -> Result<Self, StorageError> {
        let config = SecureStorageConfig::Software {
            storage_path: storage_path.to_path_buf(),
            password: "default-test-password".to_string(),
        };
        Self::new_with_config(config).await
    }

    /// Create a new identity storage instance with a custom password
    pub async fn new_with_password(
        storage_path: &Path,
        password: &str,
    ) -> Result<Self, StorageError> {
        let config = SecureStorageConfig::Software {
            storage_path: storage_path.to_path_buf(),
            password: password.to_string(),
        };
        Self::new_with_config(config).await
    }

    /// Create a new identity storage instance with a specific configuration
    ///
    /// This is the most flexible constructor that allows choosing between
    /// different storage backends and configurations.
    ///
    /// # Arguments
    /// * `config` - Configuration specifying the storage type and parameters
    ///
    /// # Example
    /// ```rust,no_run
    /// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
    /// use x0k_identity::IdentityStorage;
    /// use x0k_crypto::SecureStorageConfig;
    /// use std::path::PathBuf;
    ///
    /// let config = SecureStorageConfig::Software {
    ///     storage_path: PathBuf::from("/secure/path"),
    ///     password: "strong-password".to_string(),
    /// };
    ///
    /// let storage = IdentityStorage::new_with_config(config).await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A test process (`x0k_test_process::guarded_root`) is refused, with
    /// [`StorageError::AccountIdentity`], an identity under the account's own
    /// x0k root, before anything there is opened.
    pub async fn new_with_config(config: SecureStorageConfig) -> Result<Self, StorageError> {
        #[cfg(feature = "x0k-integration")]
        {
            Self::new_outside(config, x0k_test_process::guarded_root().as_deref()).await
        }
        #[cfg(not(feature = "x0k-integration"))]
        {
            Self::new_outside(config, None).await
        }
    }

    /// [`IdentityStorage::new_with_config`], refusing a storage path that lies
    /// under `guarded` (`None`: nothing is refused).
    pub async fn new_outside(config: SecureStorageConfig, guarded: Option<&Path>) -> Result<Self, StorageError> {
        let storage_path = match &config {
            SecureStorageConfig::Software { storage_path, .. } => storage_path.clone(),
            SecureStorageConfig::Platform { storage_path, .. } => storage_path.clone(),
            #[cfg(feature = "fido2")]
            SecureStorageConfig::Fido2 { storage_path, .. } => storage_path.clone(),
            SecureStorageConfig::Trusted { storage_path } => storage_path.clone(),
        };
        let under_guarded = |root: &&Path| {
            #[cfg(feature = "x0k-integration")]
            {
                x0k_test_process::lies_under(&storage_path, root)
            }
            #[cfg(not(feature = "x0k-integration"))]
            {
                fn resolve(p: &Path) -> PathBuf {
                    let mut lexical = PathBuf::new();
                    for c in p.components() {
                        match c {
                            std::path::Component::CurDir => {}
                            std::path::Component::ParentDir => {
                                lexical.pop();
                            }
                            other => lexical.push(other.as_os_str()),
                        }
                    }
                    let mut cur = lexical.as_path();
                    let mut tail = Vec::new();
                    while !cur.exists() {
                        match (cur.parent(), cur.file_name()) {
                            (Some(parent), Some(name)) => {
                                tail.push(name.to_os_string());
                                cur = parent;
                            }
                            _ => break,
                        }
                    }
                    let mut base = std::fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
                    for name in tail.into_iter().rev() {
                        base.push(name);
                    }
                    base
                }
                resolve(&storage_path).starts_with(resolve(root))
            }
        };
        if let Some(root) = guarded.filter(under_guarded) {
            tracing::warn!(
                event_type = "identity.test_refused",
                path = %storage_path.display(),
                root = %root.display(),
                "a test process asked for the account's identity; refused before opening it"
            );
            return Err(StorageError::AccountIdentity { path: storage_path, root: root.to_path_buf() });
        }

        let dir = storage_path.clone();
        tokio::task::spawn_blocking(move || open_owner_only(&dir))
            .await
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        let secure_storage = SecureStorageFactory::create(config);

        Ok(Self {
            storage_path,
            secure_storage,
        })
    }

    /// Save a root-holding identity to storage.
    ///
    /// Persists only the wrapped operating root (`operating_root.secure`), the
    /// wrapped iroh secret key (`iroh_secret_key.secure`), and `identity.json`
    /// (carrying the rotation-root pin). Neither the recovery phrase nor the
    /// raw seed is ever written to disk.
    pub async fn save_identity(&self, identity: &Identity) -> Result<(), StorageError> {
        // RAW_OPERATING_ROOT_OK: persisting wrapped operating root to secure storage, not signing a root act
        let operating_root = identity.operating_root().ok_or_else(|| {
            StorageError::WriteFailed(
                "this identity holds a certified device key; save it with save_device_credential"
                    .to_string(),
            )
        })?;
        let identity_data = stored_identity_data(identity);

        let json = serde_json::to_string_pretty(&identity_data)
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        let identity_path = self.storage_path.join("identity.json");
        write_identity_record(identity_path.clone(), json).await?;

        // Encrypt and store only the operating root (never the seed phrase or raw seed).
        let operating_root_bytes = operating_root.to_bytes();
        self.secure_storage
            .store_secure("operating_root", &operating_root_bytes)
            .await
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        // Encrypt and store the iroh secret key securely.
        let iroh_secret_key_bytes = identity.iroh_secret_key().to_bytes();
        self.secure_storage
            .store_secure("iroh_secret_key", &iroh_secret_key_bytes)
            .await
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        debug!(
            "Saved identity to {:?} with encrypted operating root and iroh secret key (no phrase persisted)",
            identity_path
        );
        Ok(())
    }

    /// Load an identity from storage
    /// Reconstructs the full Identity from securely stored seed phrase
    pub async fn load_identity(&self) -> Result<Option<Identity>, StorageError> {
        // Validate all required components exist
        if !operations::validate_identity_components(&self.storage_path, &*self.secure_storage)
            .await?
        {
            return Ok(None);
        }

        // Load identity metadata
        let stored_data = operations::load_identity_metadata(&self.storage_path).await?;

        // Load and decrypt the iroh secret key
        let iroh_secret_key =
            operations::load_iroh_secret_key(&*self.secure_storage, &stored_data.did).await?;

        // Two kinds of device, two secrets. A device admitted under the
        // device-key flow has no seed phrase to decrypt — that is the point of
        // the flow — so it reaches its key directly.
        if operations::is_device_credential_store(&stored_data) {
            let device_key_bytes = self
                .secure_storage
                .retrieve_secure("device_key")
                .await
                .map_err(|e| StorageError::ReadFailed(e.to_string()))?
                .ok_or_else(|| {
                    StorageError::ReadFailed("Encrypted device key not found".to_string())
                })?;
            return Ok(Some(loaded("device_credential", operations::reconstruct_identity_from_device_credential(
                stored_data,
                &device_key_bytes,
                iroh_secret_key,
                &self.storage_path,
            )?)));
        }

        // Post-row-48 stores hold only the wrapped operating root, never the phrase.
        if self
            .secure_storage
            .exists_secure("operating_root")
            .await
            .map_err(|e| StorageError::ReadFailed(e.to_string()))?
        {
            let operating_root_bytes =
                operations::load_operating_root_key(&*self.secure_storage).await?;
            let identity = operations::reconstruct_identity_from_session_keys(
                stored_data,
                &operating_root_bytes,
                iroh_secret_key,
                &self.storage_path,
            )?;
            return Ok(Some(loaded("operating_root", identity)));
        }

        // Read-only fallback for legacy pre-row-48 stores already on disk.
        let seed_phrase = operations::load_seed_phrase(&*self.secure_storage).await?;
        let identity = self.reconstruct_from_seed(stored_data, seed_phrase, iroh_secret_key).await?;
        Ok(Some(loaded("seed", identity)))
    }

    /// Rebuild the identity `stored_data` records from its seed phrase, and
    /// keep the rotation root the seed pins in `identity.json` when the store
    /// recorded none, so a later reload without the phrase (a daemon's
    /// trusted unlock) reads the same pin: a node's pin goes from none to
    /// set, never back. A failed write is logged; the identity still opens.
    async fn reconstruct_from_seed(
        &self,
        stored_data: StoredIdentityData,
        seed_phrase: SeedPhrase,
        iroh_secret_key: iroh_base::SecretKey,
    ) -> Result<Identity, StorageError> {
        let recorded = stored_data.rotation_root.is_some();
        let identity = operations::reconstruct_identity(stored_data, seed_phrase, iroh_secret_key, &self.storage_path)?;
        if let (false, Some(pin)) = (recorded, identity.lineage().rotation_root) {
            let kept = async {
                let mut record = operations::load_identity_metadata(&self.storage_path).await?;
                record.rotation_root = Some(hex::encode(pin));
                let json = serde_json::to_string_pretty(&record).map_err(|e| StorageError::WriteFailed(e.to_string()))?;
                write_identity_record(self.storage_path.join("identity.json"), json).await
            };
            match kept.await {
                Ok(()) => tracing::info!(event_type = "identity.rotation_root.pinned", did = %identity.did(),
                    "the seed's rotation root is kept beside the identity"),
                Err(error) => tracing::warn!(event_type = "identity.rotation_root.unkept", %error,
                    "the seed's rotation root could not be kept; a reload without the phrase reads unpinned"),
            }
        }
        Ok(identity)
    }

    /// Save a device that holds a **certified device key** and no operating
    /// root.
    ///
    /// The counterpart of [`Self::save_identity`] for the other kind of
    /// device, and the shape of the difference is the whole change: there is
    /// no seed phrase argument because there is no seed phrase to write. What
    /// goes to disk is this device's own key, the certificate that says whose
    /// it is, and the iroh key — nothing that could act as the owner
    /// elsewhere.
    pub async fn save_device_credential(&self, identity: &Identity) -> Result<(), StorageError> {
        if identity.holds_operating_root() {
            return Err(StorageError::WriteFailed(
                "this identity holds the operating root; save it with save_identity".to_string(),
            ));
        }

        let identity_data = stored_identity_data(identity);
        let json = serde_json::to_string_pretty(&identity_data)
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;
        let identity_path = self.storage_path.join("identity.json");
        write_identity_record(identity_path.clone(), json).await?;

        self.secure_storage
            .store_secure("device_key", &identity.device_signing_key_bytes())
            .await
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        let iroh_secret_key_bytes = identity.iroh_secret_key().to_bytes();
        self.secure_storage
            .store_secure("iroh_secret_key", &iroh_secret_key_bytes)
            .await
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        tracing::info!(
            did = %identity.did(),
            device_key = %hex::encode(identity.device_public_key()),
            "identity.device_key.stored"
        );
        Ok(())
    }

    /// Check if an identity exists in storage
    pub async fn identity_exists(&self) -> bool {
        self.storage_path.join("identity.json").exists()
    }

    /// Load and decrypt the seed phrase
    /// Test-only helper: write a pre-row-48 encrypted `seed_phrase.secure` so
    /// legacy-compatibility tests (e.g. `reveal_seed_oracle`) can exercise the
    /// read-only fallback without re-enabling phrase persistence in production.
    #[cfg(any(test, feature = "test-utils"))]
    pub async fn save_legacy_seed_phrase_for_tests(&self, phrase_bytes: &[u8]) -> Result<(), StorageError> {
        self.secure_storage.store_secure("seed_phrase", phrase_bytes).await.map_err(|e| StorageError::WriteFailed(e.to_string()))?;
        Ok(())
    }

    pub async fn load_seed_phrase(&self) -> Result<SeedPhrase, StorageError> {
        operations::load_seed_phrase(&*self.secure_storage).await
    }

    /// Delete stored identity data
    pub async fn delete_identity(&self) -> Result<(), StorageError> {
        let identity_path = self.storage_path.join("identity.json");

        if identity_path.exists() {
            fs::remove_file(&identity_path)
                .await
                .map_err(|e| StorageError::WriteFailed(e.to_string()))?;
        }

        for name in ["operating_root", "device_key", "seed_phrase", "iroh_secret_key"] {
            self.secure_storage
                .delete_secure(name)
                .await
                .map_err(|e| StorageError::WriteFailed(e.to_string()))?;
        }

        debug!("Deleted identity, encrypted seed phrase, and iroh secret key from storage");
        Ok(())
    }

    /// Get identity metadata without reconstructing the full identity
    pub async fn get_identity_metadata(&self) -> Result<Option<StoredIdentityData>, StorageError> {
        let identity_path = self.storage_path.join("identity.json");

        if !identity_path.exists() {
            return Ok(None);
        }

        let json = fs::read_to_string(&identity_path)
            .await
            .map_err(|e| StorageError::ReadFailed(e.to_string()))?;

        let stored_data: StoredIdentityData =
            serde_json::from_str(&json).map_err(|_| StorageError::InvalidFormat)?;

        Ok(Some(stored_data))
    }

    /// Check if a FIDO2 enrollment exists for this identity
    #[cfg(feature = "fido2")]
    pub fn has_fido2_enrollment(&self) -> bool {
        x0k_fido2::enrollment::has_enrollment(&self.storage_path)
    }

    /// Save identity encrypted with a FIDO2-derived key (never persisting the seed phrase).
    ///
    /// Stores the FIDO2-wrapped operating root (or certified device key) and
    /// iroh secret key, plus `identity.json` if not already present.
    #[cfg(feature = "fido2")]
    pub async fn save_identity_fido2(
        &self,
        identity: &Identity,
        fido2_key: &[u8; 32],
    ) -> Result<(), StorageError> {
        let identity_path = self.storage_path.join("identity.json");
        if !identity_path.exists() {
            let identity_data = stored_identity_data(identity);
            let json = serde_json::to_string_pretty(&identity_data)
                .map_err(|e| StorageError::WriteFailed(e.to_string()))?;
            write_identity_record(identity_path.clone(), json).await?;
        }

        let fido2_config = SecureStorageConfig::Fido2 {
            storage_path: self.storage_path.join("fido2"),
            fido2_key: *fido2_key,
        };
        let fido2_storage = SecureStorageFactory::create(fido2_config);

        // RAW_OPERATING_ROOT_OK: migrating wrapped operating root to FIDO2 storage, not signing a root act
        if let Some(operating_root) = identity.operating_root() {
            fido2_storage
                .store_secure("operating_root", &operating_root.to_bytes())
                .await
                .map_err(|e| StorageError::WriteFailed(e.to_string()))?;
        } else {
            fido2_storage
                .store_secure("device_key", &identity.device_signing_key_bytes())
                .await
                .map_err(|e| StorageError::WriteFailed(e.to_string()))?;
        }

        let iroh_secret_key_bytes = identity.iroh_secret_key().to_bytes();
        fido2_storage
            .store_secure("iroh_secret_key", &iroh_secret_key_bytes)
            .await
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        tracing::info!("Saved FIDO2-encrypted identity data (no phrase persisted)");
        Ok(())
    }

    /// Load identity using a FIDO2-derived key.
    #[cfg(feature = "fido2")]
    pub async fn load_identity_fido2(
        &self,
        fido2_key: &[u8; 32],
    ) -> Result<Option<Identity>, StorageError> {
        let identity_path = self.storage_path.join("identity.json");
        if !identity_path.exists() {
            return Ok(None);
        }

        let fido2_config = SecureStorageConfig::Fido2 {
            storage_path: self.storage_path.join("fido2"),
            fido2_key: *fido2_key,
        };
        let fido2_storage = SecureStorageFactory::create(fido2_config);

        let has_operating_root = fido2_storage.exists_secure("operating_root").await.unwrap_or(false);
        let has_device_key = fido2_storage.exists_secure("device_key").await.unwrap_or(false);
        let has_legacy_seed = fido2_storage.exists_secure("seed_phrase").await.unwrap_or(false);
        if !(has_operating_root || has_device_key || has_legacy_seed) {
            return Ok(None);
        }

        let stored_data = operations::load_identity_metadata(&self.storage_path).await?;
        let iroh_secret_key =
            operations::load_iroh_secret_key(&*fido2_storage, &stored_data.did).await?;

        if operations::is_device_credential_store(&stored_data) {
            let device_key_bytes = fido2_storage
                .retrieve_secure("device_key")
                .await
                .map_err(|e| StorageError::ReadFailed(e.to_string()))?
                .ok_or_else(|| StorageError::ReadFailed("FIDO2 device key not found".to_string()))?;
            return Ok(Some(loaded("device_credential", operations::reconstruct_identity_from_device_credential(
                stored_data,
                &device_key_bytes,
                iroh_secret_key,
                &self.storage_path,
            )?)));
        }
        if has_operating_root {
            let operating_root_bytes = operations::load_operating_root_key(&*fido2_storage).await?;
            let identity = operations::reconstruct_identity_from_session_keys(
                stored_data,
                &operating_root_bytes,
                iroh_secret_key,
                &self.storage_path,
            )?;
            return Ok(Some(loaded("operating_root", identity)));
        }

        let seed_phrase = operations::load_seed_phrase(&*fido2_storage).await?;
        let identity = self.reconstruct_from_seed(stored_data, seed_phrase, iroh_secret_key).await?;
        Ok(Some(loaded("seed", identity)))
    }

    /// Save identity metadata and FIDO2-encrypted iroh key only (no seed phrase on disk)
    ///
    /// Used when the seed entropy is stored in the FIDO2 token's credBlob.
    /// The token IS the identity — nothing on disk can reconstruct it.
    #[cfg(feature = "fido2")]
    pub async fn save_identity_fido2_no_seed(
        &self,
        identity: &Identity,
        fido2_key: &[u8; 32],
    ) -> Result<(), StorageError> {
        // Save identity metadata (DID, device_id, public_key) — this is non-secret
        let identity_data = stored_identity_data(identity);

        let json = serde_json::to_string_pretty(&identity_data)
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        let identity_path = self.storage_path.join("identity.json");
        write_identity_record(identity_path.clone(), json).await?;

        // Encrypt iroh secret key with FIDO2 key (the only secret stored on disk)
        let fido2_config = SecureStorageConfig::Fido2 {
            storage_path: self.storage_path.join("fido2"),
            fido2_key: *fido2_key,
        };
        let fido2_storage = SecureStorageFactory::create(fido2_config);

        let iroh_secret_key_bytes = identity.iroh_secret_key().to_bytes();
        fido2_storage
            .store_secure("iroh_secret_key", &iroh_secret_key_bytes)
            .await
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        tracing::info!("Saved identity (no seed on disk) to {:?}", identity_path);
        Ok(())
    }

    /// Load identity from raw entropy bytes + FIDO2 key
    ///
    /// Reconstructs the full identity when the seed is stored on the hardware token.
    /// The entropy comes from the token's credBlob, the iroh key from FIDO2-encrypted disk.
    #[cfg(feature = "fido2")]
    pub async fn load_identity_from_entropy(
        &self,
        entropy: &[u8],
        fido2_key: &[u8; 32],
    ) -> Result<Option<Identity>, StorageError> {
        let identity_path = self.storage_path.join("identity.json");
        if !identity_path.exists() {
            return Ok(None);
        }

        // Load identity metadata
        let stored_data = operations::load_identity_metadata(&self.storage_path).await?;

        // Reconstruct seed phrase from entropy
        let seed_phrase = x0k_crypto::SeedPhrase::from_entropy(entropy)
            .map_err(|e| StorageError::ReadFailed(format!("Invalid entropy: {}", e)))?;

        // Load iroh secret key from FIDO2-encrypted storage
        let fido2_config = SecureStorageConfig::Fido2 {
            storage_path: self.storage_path.join("fido2"),
            fido2_key: *fido2_key,
        };
        let fido2_storage = SecureStorageFactory::create(fido2_config);

        let iroh_secret_key =
            operations::load_iroh_secret_key(&*fido2_storage, &stored_data.did).await?;

        // Reconstruct the full identity
        let identity = self.reconstruct_from_seed(stored_data, seed_phrase, iroh_secret_key).await?;

        Ok(Some(loaded("seed", identity)))
    }

    // ── Trusted Device Storage ────────────────────────────────────

    /// Check if a trusted-device enrollment exists
    pub fn has_trusted_device(&self) -> bool {
        self.storage_path
            .join("trusted")
            .join("trust.json")
            .exists()
    }

    /// Save session keys for trusted-device auto-unlock.
    ///
    /// Stores only the Ed25519 signing key and iroh secret key (NOT the seed phrase)
    /// via PlaintextSecureStorage (chmod 0600). Also writes trust.json metadata:
    /// `expires_at` is the term's end (RFC 3339), or `None` for an enrollment
    /// that unlocks until it is disabled or the device's trust is revoked.
    pub async fn save_identity_trusted(
        &self,
        identity: &Identity,
        expires_at: impl Into<Option<String>>,
    ) -> Result<(), StorageError> {
        if identity.holds_operating_root() {
            return Err(StorageError::WriteFailed(
                "refusing to write the operating root to plaintext trusted-device storage; \
                 trusted-device unlock requires a certified device credential"
                    .to_string(),
            ));
        }
        let certificate = identity.device_certificate().ok_or_else(|| {
            StorageError::WriteFailed(
                "trusted-device storage requires a certified device certificate".to_string(),
            )
        })?;
        let expires_at = expires_at.into();
        use x0k_crypto::{PlaintextSecureStorage, TrustBackend, TrustMetadata};

        let trusted_path = self.storage_path.join("trusted");

        #[cfg(target_os = "ios")]
        let storage = x0k_crypto::KeychainSecureStorage;
        #[cfg(not(target_os = "ios"))]
        let storage = PlaintextSecureStorage::new(trusted_path.clone());

        // Store only the certified device key (NEVER the operating root) beside
        // its certificate and iroh key.
        let device_key_bytes = identity.device_signing_key_bytes();
        storage
            .store_secure("signing_key", &device_key_bytes)
            .await
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        storage
            .store_secure("device_certificate", &certificate.encode())
            .await
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        // Store iroh secret key (32 bytes)
        let iroh_key_bytes = identity.iroh_secret_key().to_bytes();
        storage
            .store_secure("iroh_secret_key", &iroh_key_bytes)
            .await
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;

        // Write trust metadata
        #[cfg(target_os = "ios")]
        let backend = TrustBackend::Keychain;
        #[cfg(not(target_os = "ios"))]
        let backend = TrustBackend::Plaintext;

        let metadata = TrustMetadata {
            enabled_at: chrono::Utc::now().to_rfc3339(),
            expires_at,
            backend,
            version: 1,
        };
        let json = serde_json::to_string_pretty(&metadata)
            .map_err(|e| StorageError::WriteFailed(e.to_string()))?;
        write_identity_record(trusted_path.join("trust.json"), json).await?;

        tracing::info!("Saved trusted-device session keys");
        Ok(())
    }

    /// Load identity from trusted-device storage (session keys only).
    ///
    /// Reads signing_key + iroh_key from plaintext storage, reads DID from
    /// identity.json, and reconstructs via `DerivedKeys::from_signing_key_bytes()`.
    pub async fn load_identity_trusted(&self) -> Result<Option<Identity>, StorageError> {
        use x0k_crypto::PlaintextSecureStorage;

        let trusted_path = self.storage_path.join("trusted");
        if !trusted_path.join("trust.json").exists() {
            return Ok(None);
        }

        // Check identity metadata exists
        let identity_path = self.storage_path.join("identity.json");
        if !identity_path.exists() {
            return Ok(None);
        }

        #[cfg(target_os = "ios")]
        let storage = x0k_crypto::KeychainSecureStorage;
        #[cfg(not(target_os = "ios"))]
        let storage = PlaintextSecureStorage::new(trusted_path);

        // Load signing key
        let signing_key_bytes = storage
            .retrieve_secure("signing_key")
            .await
            .map_err(|e| StorageError::ReadFailed(e.to_string()))?
            .ok_or_else(|| StorageError::ReadFailed("Trusted signing key not found".to_string()))?;

        // Load iroh secret key
        let iroh_key_bytes = storage
            .retrieve_secure("iroh_secret_key")
            .await
            .map_err(|e| StorageError::ReadFailed(e.to_string()))?
            .ok_or_else(|| {
                StorageError::ReadFailed("Trusted iroh secret key not found".to_string())
            })?;

        if iroh_key_bytes.len() != 32 {
            return Err(StorageError::InvalidFormat);
        }
        let mut key_array = [0u8; 32];
        key_array.copy_from_slice(&iroh_key_bytes);
        let iroh_secret_key = iroh_base::SecretKey::from_bytes(&key_array);

        // Load identity metadata
        let stored_data = operations::load_identity_metadata(&self.storage_path).await?;

        // A trusted enrollment written with its own certified device certificate
        // always opens as a device credential (never holding the operating root),
        // even when `identity.json` was created by a root-holding store.
        if let Some(cert_bytes) = storage
            .retrieve_secure("device_certificate")
            .await
            .map_err(|e| StorageError::ReadFailed(e.to_string()))?
        {
            return Ok(Some(loaded(
                "device_credential",
                operations::reconstruct_identity_from_trusted_certificate(
                    stored_data,
                    &signing_key_bytes,
                    &cert_bytes,
                    iroh_secret_key,
                    &self.storage_path,
                )?,
            )));
        }

        if operations::is_device_credential_store(&stored_data) {
            return Ok(Some(loaded("device_credential", operations::reconstruct_identity_from_device_credential(
                stored_data,
                &signing_key_bytes,
                iroh_secret_key,
                &self.storage_path,
            )?)));
        }

        // Read-only fallback for legacy pre-row-48 trusted enrollments already on disk.
        let identity = operations::reconstruct_identity_from_session_keys(
            stored_data,
            &signing_key_bytes,
            iroh_secret_key,
            &self.storage_path,
        )?;

        Ok(Some(loaded("session_keys", identity)))
    }

    /// Remove trusted-device enrollment (delete the trusted/ directory)
    pub async fn remove_trusted_device(&self) -> Result<(), StorageError> {
        // Remove Keychain items on iOS
        #[cfg(target_os = "ios")]
        {
            use x0k_crypto::SecureStorage;
            let storage = x0k_crypto::KeychainSecureStorage;
            let _ = storage.delete_secure("signing_key").await;
            let _ = storage.delete_secure("device_certificate").await;
            let _ = storage.delete_secure("iroh_secret_key").await;
        }

        let trusted_path = self.storage_path.join("trusted");
        if trusted_path.exists() {
            fs::remove_dir_all(&trusted_path)
                .await
                .map_err(|e| StorageError::WriteFailed(e.to_string()))?;
            tracing::info!("Removed trusted-device enrollment");
        }
        Ok(())
    }

    /// Read trust metadata (trust.json) if it exists
    pub fn trust_metadata(&self) -> Option<x0k_crypto::TrustMetadata> {
        let trust_path = self.storage_path.join("trusted").join("trust.json");
        if !trust_path.exists() {
            return None;
        }
        let json = std::fs::read_to_string(&trust_path).ok()?;
        serde_json::from_str(&json).ok()
    }

    /// Whole days until this device's trust term ends, by trust.json: negative
    /// past it, `None` with no enrollment, an enrollment with no term, or a
    /// term that doesn't read.
    pub fn trust_days_left(&self) -> Option<i64> {
        let ends = chrono::DateTime::parse_from_rfc3339(self.trust_metadata()?.expires_at.as_deref()?).ok()?;
        Some((ends.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_days())
    }

    /// Retrieve the encrypted seed phrase for device pairing
    ///
    /// This returns the raw encrypted seed phrase that can be included in QR codes
    /// for device pairing. The encrypted data can only be decrypted with the correct password.
    pub async fn get_encrypted_seed_phrase(&self) -> Result<Option<Vec<u8>>, StorageError> {
        // We need to read the raw encrypted file, not decrypt it
        let file_path = self.storage_path.join("seed_phrase.secure");
        if !file_path.exists() {
            return Ok(None);
        }

        // Read the raw encrypted data file
        let encrypted_data = fs::read(&file_path)
            .await
            .map_err(|e| StorageError::ReadFailed(e.to_string()))?;

        Ok(Some(encrypted_data))
    }
}

/// Whether a trusted-device enrollment's term has ended at `now`. An
/// enrollment with no term never ends by time; one whose term does not read
/// as RFC 3339 counts as ended, so a damaged trust.json asks for the password
/// rather than unlocking.
pub fn trust_term_ended(metadata: &x0k_crypto::TrustMetadata, now: chrono::DateTime<chrono::Utc>) -> bool {
    match metadata.expires_at.as_deref() {
        None => false,
        Some(ends) => chrono::DateTime::parse_from_rfc3339(ends).map(|ends| ends < now).unwrap_or(true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IdentityConfig;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_identity_storage_save_and_metadata() {
        let temp_dir = TempDir::new().unwrap();
        let storage = IdentityStorage::new(temp_dir.path()).await.unwrap();

        // Create a test identity using the proper constructor
        let config = IdentityConfig {
            storage_path: temp_dir.path().to_path_buf(),
        };
        let (identity, _seed_phrase) = Identity::create_new(config).await.unwrap();

        // Save identity
        storage
            .save_identity(&identity)
            .await
            .unwrap();

        // Check existence
        assert!(storage.identity_exists().await);

        // Get metadata
        let metadata = storage.get_identity_metadata().await.unwrap();
        assert!(metadata.is_some());

        let metadata = metadata.unwrap();
        assert_eq!(metadata.did, identity.did().as_str());
        assert_eq!(metadata.device_id, identity.device_id());
    }

    #[tokio::test]
    async fn test_identity_storage_save_load_with_encryption() {
        let temp_dir = TempDir::new().unwrap();
        let storage = IdentityStorage::new(temp_dir.path()).await.unwrap();

        // Create a test identity
        let config = IdentityConfig {
            storage_path: temp_dir.path().to_path_buf(),
        };
        let (identity, seed_phrase) = Identity::create_new(config).await.unwrap();

        // Save identity with encrypted seed phrase
        storage
            .save_identity(&identity)
            .await
            .unwrap();

        // Verify identity exists
        assert!(storage.identity_exists().await);

        // Load the identity back and verify it's the same
        let loaded_identity = storage.load_identity().await.unwrap();
        assert!(loaded_identity.is_some());

        let loaded_identity = loaded_identity.unwrap();
        assert_eq!(loaded_identity.did(), identity.did());
        assert_eq!(
            loaded_identity.device_public_key(),
            identity.device_public_key()
        );

        // Row 48 (R1): no seed_phrase.secure file is ever written; operating_root.secure is encrypted.
        assert!(!temp_dir.path().join("seed_phrase.secure").exists());
        let root_file = temp_dir.path().join("operating_root.secure");
        assert!(root_file.exists());

        let raw_contents = fs::read_to_string(&root_file).await.unwrap();
        assert!(raw_contents.contains("salt"));
        assert!(raw_contents.contains("nonce"));
        assert!(raw_contents.contains("ciphertext"));
        assert!(!raw_contents.contains(&seed_phrase.as_phrase()));
    }

    #[tokio::test]
    async fn test_identity_storage_with_config() {
        let temp_dir = TempDir::new().unwrap();

        // Test creating IdentityStorage with a specific config
        let config = SecureStorageConfig::Software {
            storage_path: temp_dir.path().to_path_buf(),
            password: "custom-identity-password".to_string(),
        };

        let storage = IdentityStorage::new_with_config(config).await.unwrap();

        // Create and save identity
        let identity_config = IdentityConfig {
            storage_path: temp_dir.path().to_path_buf(),
        };
        let (identity, _seed_phrase) = Identity::create_new(identity_config).await.unwrap();

        storage
            .save_identity(&identity)
            .await
            .unwrap();

        // Load and verify
        let loaded = storage.load_identity().await.unwrap();
        assert!(loaded.is_some());
        assert_eq!(loaded.unwrap().did(), identity.did());
    }

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn write_with_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, b"bytes").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A store opened where none was creates its directory owner-only, and
    /// its first trusted-device enrollment creates `trusted/` owner-only:
    /// the names of the secrets are never listable by anyone else.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_fresh_store_creates_its_directories_owner_only() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().join("identity");
        let storage = IdentityStorage::new(&dir).await.unwrap();
        assert_eq!(mode_of(&dir), 0o700);

        let (identity, _seed_phrase) =
            Identity::create_new(IdentityConfig { storage_path: dir.clone() }).await.unwrap();
        let dev_key = x0k_crypto::SigningKey::from_bytes(&[0x42; 32]);
        let dev_pub = dev_key.verifying_key().to_bytes();
        let cert = x0k_identity_types::device_cert::DeviceCertificate::issue(
            identity.require_operating_root().unwrap(),
            dev_pub,
            x0k_identity_types::device_cert::device_id_of(&dev_pub),
            x0k_identity_types::device_cert::DeviceClassCode::Workstation,
            x0k_identity_types::Timestamp::from(1_000),
        );
        let device_identity = Identity::from_device_credential(
            identity.did().clone(),
            dev_key,
            cert,
            identity.lineage(),
            identity.iroh_secret_key().clone(),
            dir.clone(),
        );
        storage.save_identity_trusted(&device_identity, None).await.unwrap();
        assert_eq!(mode_of(&dir.join("trusted")), 0o700);
    }

    /// Opening a store tightens a secret an earlier writer left readable by
    /// others, in the identity directory and in `trusted/`, to 0600, and a
    /// `trusted/` open to others to 0700.
    #[cfg(unix)]
    #[tokio::test]
    async fn opening_tightens_wider_secrets_to_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().join("identity");
        std::fs::create_dir_all(dir.join("trusted")).unwrap();
        std::fs::set_permissions(dir.join("trusted"), std::fs::Permissions::from_mode(0o755)).unwrap();
        write_with_mode(&dir.join("seed_phrase.secure"), 0o644);
        write_with_mode(&dir.join("trusted").join("signing_key.trusted"), 0o644);

        IdentityStorage::new(&dir).await.unwrap();

        assert_eq!(mode_of(&dir.join("seed_phrase.secure")), 0o600);
        assert_eq!(mode_of(&dir.join("trusted").join("signing_key.trusted")), 0o600);
        assert_eq!(mode_of(&dir.join("trusted")), 0o700);
    }

    /// Opening a store tightens an identity directory open to others to 0700.
    #[cfg(unix)]
    #[tokio::test]
    async fn opening_tightens_a_wider_identity_directory() {
        use std::os::unix::fs::PermissionsExt;
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().join("identity");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        IdentityStorage::new(&dir).await.unwrap();

        assert_eq!(mode_of(&dir), 0o700);
    }

    /// The non-secret records keep the mode they were written with: opening
    /// tightens secrets, not every file in the store.
    #[cfg(unix)]
    #[tokio::test]
    async fn opening_leaves_the_non_secret_records_as_written() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().join("identity");
        std::fs::create_dir_all(dir.join("trusted")).unwrap();
        write_with_mode(&dir.join("identity.json"), 0o644);
        write_with_mode(&dir.join("trusted").join("trust.json"), 0o644);

        IdentityStorage::new(&dir).await.unwrap();

        assert_eq!(mode_of(&dir.join("identity.json")), 0o644);
        assert_eq!(mode_of(&dir.join("trusted").join("trust.json")), 0o644);
    }

    /// A symlink named like a secret is never followed: it stays a symlink,
    /// and the file it points at, outside the store, keeps its mode.
    #[cfg(unix)]
    #[tokio::test]
    async fn opening_never_follows_a_symlink() {
        let temp_dir = TempDir::new().unwrap();
        let dir = temp_dir.path().join("identity");
        std::fs::create_dir(&dir).unwrap();
        let target = temp_dir.path().join("elsewhere");
        write_with_mode(&target, 0o644);
        std::os::unix::fs::symlink(&target, dir.join("x.secure")).unwrap();

        IdentityStorage::new(&dir).await.unwrap();

        assert!(std::fs::symlink_metadata(dir.join("x.secure")).unwrap().file_type().is_symlink());
        assert_eq!(mode_of(&target), 0o644);
    }

    fn software(path: &Path) -> SecureStorageConfig {
        SecureStorageConfig::Software { storage_path: path.to_path_buf(), password: "guard-test".to_string() }
    }

    #[tokio::test]
    async fn an_identity_under_the_guarded_root_is_refused_before_anything_is_opened() {
        let temp = TempDir::new().unwrap();
        let root = temp.path().join(".0k");
        std::fs::create_dir_all(&root).unwrap();
        let mut refused = vec![root.join("identity"), temp.path().join("missing/../.0k/identity")];
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&root, temp.path().join("link")).unwrap();
            refused.push(temp.path().join("link/identity"));
        }
        for path in refused {
            match IdentityStorage::new_outside(software(&path), Some(&root)).await {
                Err(StorageError::AccountIdentity { path: named, root: guarded }) => {
                    assert_eq!(named, path);
                    assert_eq!(guarded, root);
                }
                other => panic!("{} was not refused: {:?}", path.display(), other.map(|_| ())),
            }
            assert!(!root.join("identity").exists(), "nothing under the root was made for {}", path.display());
            assert!(!temp.path().join("missing").exists(), "nothing on the way was made for {}", path.display());
        }
        let sibling = temp.path().join(".0k-scratch/identity");
        IdentityStorage::new_outside(software(&sibling), Some(&root)).await.expect("a sibling sharing the prefix opens");
    }

    #[tokio::test]
    async fn a_process_with_no_guarded_root_opens_the_same_identity() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join(".0k/identity");
        IdentityStorage::new_outside(software(&path), None).await.expect("a daemon opens its identity");
        assert!(path.is_dir());
    }

    /// Set in a child this binary spawns to ask for the identity its
    /// environment names.
    const IDENTITY_CHILD: &str = "X0K_IDENTITY_GUARD_CHILD";

    /// As a child only: ask for `$X0K_HOME/identity`, else
    /// `$HOME/.0k/identity`, as `x0k_env::profile::identity_dir` resolves it,
    /// and print what came back. It aims at the account's real identity by
    /// design, since the password database names it, so it does nothing past
    /// `IdentityStorage`'s construction: no create, no unlock, no read of key
    /// material, no write. A regressed guard costs at most
    /// `open_owner_only`'s mkdir and chmod on a directory that already exists
    /// at 0700.
    #[tokio::test]
    async fn identity_guard_child() {
        if std::env::var_os(IDENTITY_CHILD).is_none() {
            return;
        }
        let root = std::env::var_os("X0K_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(std::env::var_os("HOME").unwrap()).join(".0k"));
        match IdentityStorage::new(&root.join("identity")).await {
            Err(StorageError::AccountIdentity { path, .. }) => println!("refused={}", path.display()),
            other => println!("opened={:?}", other.map(|_| ()).err()),
        }
    }

    #[cfg(feature = "x0k-integration")]
    #[test]
    fn a_test_process_is_refused_the_accounts_identity_however_its_environment_spells_it() {
        let account = x0k_test_process::account_home().expect("the account has a home");
        let scratch = TempDir::new().unwrap();
        let spellings = [
            ("HOME", vec![("HOME", account.clone())]),
            ("X0K_HOME", vec![("HOME", scratch.path().to_path_buf()), ("X0K_HOME", account.join(".0k"))]),
        ];
        for (spelling, env) in spellings {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap());
            child
                .args(["--exact", "storage::tests::identity_guard_child", "--nocapture", "--test-threads=1"])
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env(IDENTITY_CHILD, "1");
            for (key, value) in env {
                child.env(key, value);
            }
            let out = child.output().expect("the child runs");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let expected = format!("refused={}", account.join(".0k/identity").display());
            assert!(stdout.contains(&expected), "{spelling}: {stdout}{}", String::from_utf8_lossy(&out.stderr));
        }
    }

    /// Row 48 (R1): FIDO2 storage persists the FIDO2-wrapped operating root and
    /// iroh key, never `fido2/seed_phrase.secure`, and reopens cleanly.
    #[cfg(feature = "fido2")]
    #[tokio::test]
    async fn row48_save_identity_fido2_persists_no_seed_phrase() {
        let temp_dir = TempDir::new().unwrap();
        let (identity, _seed_phrase) = Identity::create_new(IdentityConfig {
            storage_path: temp_dir.path().to_path_buf(),
        })
        .await
        .unwrap();
        let storage = IdentityStorage::new(temp_dir.path()).await.unwrap();
        let fido2_key = [0x33u8; 32];
        storage.save_identity_fido2(&identity, &fido2_key).await.unwrap();

        let fido2_files: Vec<String> = std::fs::read_dir(temp_dir.path().join("fido2"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            !fido2_files.iter().any(|name| name.contains("seed_phrase")),
            "row 48 (R1): save_identity_fido2 must not write any seed_phrase file, found {fido2_files:?}"
        );
        assert!(
            fido2_files.iter().any(|name| name.contains("operating_root")),
            "expected operating_root file in fido2/, found {fido2_files:?}"
        );
        let reopened = storage
            .load_identity_fido2(&fido2_key)
            .await
            .unwrap()
            .expect("FIDO2 identity must reopen without seed_phrase.secure");
        assert_eq!(reopened.did(), identity.did());
        assert_eq!(reopened.root_pin(), identity.root_pin());
        assert!(reopened.holds_operating_root());
    }
}
