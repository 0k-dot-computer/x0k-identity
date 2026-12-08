//! A device-local secret that protects this device's copy of the identity
//! when no master password was ever given to it.
//!
//! Pairing normally hands the joining device the owner's master password,
//! and the joining device encrypts its copy of the seed under it. When the
//! admitting device is unlocked by a FIDO2 key it holds no password, so none
//! crosses the wire, and the joining device needs a secret of its own. This
//! module mints one (32 random bytes, hex), keeps it in the platform's device
//! secret store, and reads it back to unlock at launch.
//!
//! The store is the one platform-specific piece, chosen in [`platform_store`]:
//!
//! - **iOS**: the Keychain, through the same Swift bridge the trusted-device
//!   session keys use (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, so the
//!   secret neither syncs nor survives a restore to another phone).
//! - **Android**: the Keystore — not implemented yet. This is the seam: an
//!   Android build supplies a `SecureStorage` over the Keystore (via JNI) and
//!   returns it here; nothing else in this module or its callers changes.
//! - **a systemd service given the credential `x0k-device-secret`**: the
//!   secret root provisioned for it, encrypted at rest under the host's
//!   credential key (`systemd-creds encrypt`, then `LoadCredentialEncrypted`
//!   on the unit). The service reads it from `$CREDENTIALS_DIRECTORY`, a
//!   private directory only the unit can read. Such a store is read-only to
//!   the process, so here minting *adopts* the provisioned secret rather than
//!   making one. This is how an unattended server joins by device-key
//!   admission: it is given no seed and no password, and nobody is there at
//!   boot to type one.
//! - **an x0kd beside 0K Computer**: the same credential, which the app
//!   keeps in its own secret store and writes into a directory of its home
//!   that the supervisor's job names in `$X0K_CREDENTIALS_DIRECTORY`
//!   (`corpora/x0k/implementation/computer/own-certificate.md`). A launchd
//!   job has no `$CREDENTIALS_DIRECTORY`; the supervisor forwards `X0K_*`.
//! - **everywhere else**: none. A desktop has no store that is better than the
//!   password it would otherwise be given, so a desktop joining without one is
//!   refused by name ([`DeviceSecretError::NoPlatformStore`]) rather than
//!   saving its seed under an empty password.
//!
//! A marker file, `device_secret.json`, sits beside `identity.json` so the
//! launch path can tell "this copy opens with the device secret" from "this
//! copy opens with a password" without probing the store.

use std::path::Path;

use x0k_crypto::SecureStorage;

/// The store key the secret lives under. One identity per app container.
const STORE_KEY: &str = "identity_storage_secret";

/// The key `storage_path`'s secret is kept under. The platform store holds
/// one home's secret, so its key is fixed; the test store holds every home a
/// test process opens, so its key names the home.
fn store_key(storage_path: &Path) -> std::borrow::Cow<'static, str> {
    #[cfg(feature = "test-utils")]
    if test_store::installed() {
        return format!("{STORE_KEY}:{}", storage_path.display()).into();
    }
    let _ = storage_path;
    STORE_KEY.into()
}
/// The marker beside `identity.json`.
const MARKER_FILE: &str = "device_secret.json";
/// The systemd credential a server's unit is given the secret under.
pub const CREDENTIAL_NAME: &str = "x0k-device-secret";
/// The marker's name for the systemd credential store.
const CREDENTIAL_STORE: &str = "systemd-credential";

/// The provisioned credential, when this process was started with one: the
/// file `$CREDENTIALS_DIRECTORY/x0k-device-secret`.
fn provisioned_credential(credentials_dir: Option<&Path>) -> Option<std::path::PathBuf> {
    let path = credentials_dir?.join(CREDENTIAL_NAME);
    path.is_file().then_some(path)
}

/// This process's credentials directory: systemd's, else the one 0K
/// Computer names.
fn credentials_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("CREDENTIALS_DIRECTORY")
        .or_else(|| std::env::var_os("X0K_CREDENTIALS_DIRECTORY"))
        .map(std::path::PathBuf::from)
}

/// Read a provisioned secret: 64 hex digits, surrounding whitespace ignored.
fn read_credential(path: &Path) -> Result<String, DeviceSecretError> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| DeviceSecretError::Store(format!("{}: {e}", path.display())))?;
    let secret = raw.trim();
    if secret.len() != 64 || !secret.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DeviceSecretError::Store(format!(
            "the {CREDENTIAL_NAME} credential must be 32 bytes as 64 hex digits"
        )));
    }
    Ok(secret.to_ascii_lowercase())
}

/// Why a device secret could not be minted or read.
#[derive(Debug, thiserror::Error)]
pub enum DeviceSecretError {
    /// This platform has no device secret store (see the module docs).
    #[error(
        "this platform has no device secret store: a device joining without the master \
         password needs one (iOS Keychain; a server's systemd credential x0k-device-secret; \
         Android Keystore not yet implemented) — pair it from a device that holds the \
         password instead"
    )]
    NoPlatformStore,
    /// The store refused a read or a write.
    #[error("device secret store: {0}")]
    Store(String),
    /// The marker could not be written or read.
    #[error("device secret marker: {0}")]
    Marker(String),
}

/// This platform's device secret store, if it has one.
pub fn platform_store() -> Option<Box<dyn SecureStorage>> {
    #[cfg(feature = "test-utils")]
    if test_store::installed() {
        return Some(Box::new(test_store::MemoryStore));
    }
    #[cfg(target_os = "ios")]
    {
        Some(Box::new(x0k_crypto::KeychainSecureStorage))
    }
    // Android: return the Keystore-backed store here once it exists.
    #[cfg(not(target_os = "ios"))]
    {
        None
    }
}

/// Mint a fresh device secret, keep it in the platform store, and mark
/// `storage_path` as opening with it. Returns the secret, which the caller
/// uses as the storage password for this device's copy of the identity.
pub async fn mint(storage_path: &Path) -> Result<String, DeviceSecretError> {
    mint_in(storage_path, credentials_dir().as_deref()).await
}

/// [`mint`], given this process's credentials directory. A provisioned
/// credential wins over the platform store: root said which secret this
/// device opens with.
pub async fn mint_in(
    storage_path: &Path,
    credentials_dir: Option<&Path>,
) -> Result<String, DeviceSecretError> {
    if let Some(credential) = provisioned_credential(credentials_dir) {
        let secret = read_credential(&credential)?;
        write_marker(storage_path, CREDENTIAL_STORE).await?;
        tracing::info!(store = CREDENTIAL_STORE, "identity.device_secret.adopted");
        return Ok(secret);
    }
    let store = platform_store().ok_or(DeviceSecretError::NoPlatformStore)?;
    let bytes: [u8; 32] = rand::random();
    let secret = hex::encode(bytes);
    store
        .store_secure(&store_key(storage_path), secret.as_bytes())
        .await
        .map_err(|e| DeviceSecretError::Store(e.to_string()))?;
    write_marker(storage_path, store_name()).await?;
    tracing::info!(store = store_name(), "identity.device_secret.minted");
    Ok(secret)
}

async fn write_marker(storage_path: &Path, store: &str) -> Result<(), DeviceSecretError> {
    use x0k_identity_types::record_file::{replace_durably_async, UMASK_DEFAULT};
    let marker = serde_json::json!({ "version": 1, "store": store });
    replace_durably_async(storage_path.join(MARKER_FILE), marker.to_string(), UMASK_DEFAULT)
        .await
        .map_err(|e| DeviceSecretError::Marker(format!("{e}: {}", e.source)))
}

/// The store the marker names.
fn marked_store(storage_path: &Path) -> Result<String, DeviceSecretError> {
    let marker = std::fs::read_to_string(storage_path.join(MARKER_FILE))
        .map_err(|e| DeviceSecretError::Marker(e.to_string()))?;
    let marker: serde_json::Value =
        serde_json::from_str(&marker).map_err(|e| DeviceSecretError::Marker(e.to_string()))?;
    Ok(marker
        .get("store")
        .and_then(|store| store.as_str())
        .unwrap_or_default()
        .to_string())
}

/// Whether this device's copy of the identity opens with a device secret.
pub fn is_marked(storage_path: &Path) -> bool {
    storage_path.join(MARKER_FILE).exists()
}

/// Read the device secret back, when this copy is marked as opening with one.
/// `Ok(None)` when it is not marked; an error when it is marked but the store
/// cannot produce the secret (which leaves the copy unopenable, and says so).
pub async fn load(storage_path: &Path) -> Result<Option<String>, DeviceSecretError> {
    load_in(storage_path, credentials_dir().as_deref()).await
}

/// [`load`], given this process's credentials directory. A copy minted from
/// a systemd credential opens only with that credential, so a unit that lost
/// its `LoadCredentialEncrypted` line says so instead of trying another store.
pub async fn load_in(
    storage_path: &Path,
    credentials_dir: Option<&Path>,
) -> Result<Option<String>, DeviceSecretError> {
    if !is_marked(storage_path) {
        return Ok(None);
    }
    if marked_store(storage_path)? == CREDENTIAL_STORE {
        let credential = provisioned_credential(credentials_dir).ok_or_else(|| {
            DeviceSecretError::Store(format!(
                "this identity opens with the systemd credential {CREDENTIAL_NAME}, and this \
                 process was started without it (LoadCredentialEncrypted on its unit)"
            ))
        })?;
        return read_credential(&credential).map(Some);
    }
    let store = platform_store().ok_or(DeviceSecretError::NoPlatformStore)?;
    let bytes = store
        .retrieve_secure(&store_key(storage_path))
        .await
        .map_err(|e| DeviceSecretError::Store(e.to_string()))?
        .ok_or_else(|| {
            DeviceSecretError::Store("marked, but the store holds no secret".to_string())
        })?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| DeviceSecretError::Store("stored secret is not UTF-8".to_string()))
}

/// Test builds only: stand an in-memory store in for this platform's, so a
/// join that mints a device secret can run in a test on any platform. Nothing
/// outside a test build can reach it; production never has a stand-in.
#[cfg(feature = "test-utils")]
pub fn install_test_store() {
    test_store::install();
}

#[cfg(feature = "test-utils")]
mod test_store {
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    static INSTALLED: AtomicBool = AtomicBool::new(false);
    static ITEMS: Mutex<Option<HashMap<String, Vec<u8>>>> = Mutex::new(None);

    pub(super) fn install() {
        INSTALLED.store(true, Ordering::SeqCst);
    }

    pub(super) fn installed() -> bool {
        INSTALLED.load(Ordering::SeqCst)
    }

    fn with<T>(f: impl FnOnce(&mut HashMap<String, Vec<u8>>) -> T) -> T {
        let mut guard = ITEMS.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        f(guard.get_or_insert_with(HashMap::new))
    }

    #[derive(Debug)]
    pub(super) struct MemoryStore;

    #[async_trait::async_trait]
    impl x0k_crypto::SecureStorage for MemoryStore {
        async fn store_secure(&self, key: &str, data: &[u8]) -> anyhow::Result<()> {
            with(|items| items.insert(key.to_string(), data.to_vec()));
            Ok(())
        }
        async fn retrieve_secure(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(with(|items| items.get(key).cloned()))
        }
        async fn delete_secure(&self, key: &str) -> anyhow::Result<()> {
            with(|items| items.remove(key));
            Ok(())
        }
        async fn exists_secure(&self, key: &str) -> anyhow::Result<bool> {
            Ok(with(|items| items.contains_key(key)))
        }
    }
}

fn store_name() -> &'static str {
    if cfg!(target_os = "ios") {
        "ios-keychain"
    } else {
        "none"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The refusal the joining side leans on: where there is no store, a
    /// device secret cannot be minted, so pairing without a password fails by
    /// name instead of saving the seed under an empty one — and leaves no
    /// marker that would later send the launch path looking for a secret.
    #[cfg(not(any(target_os = "ios", target_os = "android")))]
    #[tokio::test]
    async fn mint_refuses_by_name_without_a_platform_store() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = mint_in(dir.path(), None).await.expect_err("no store on this platform");
        assert!(matches!(err, DeviceSecretError::NoPlatformStore), "{err}");
        assert!(!is_marked(dir.path()), "a refused mint must not mark the copy");
    }

    /// A server started with the provisioned credential adopts it, opens with
    /// it at every launch, and refuses by name when a launch lacks it rather
    /// than reaching for another store.
    #[tokio::test]
    async fn a_server_opens_with_its_provisioned_systemd_credential() {
        let identity = tempfile::tempdir().expect("tempdir");
        let credentials = tempfile::tempdir().expect("tempdir");
        let provisioned = "A1".repeat(32);
        std::fs::write(credentials.path().join(CREDENTIAL_NAME), format!("{provisioned}\n"))
            .expect("provision");

        let minted = mint_in(identity.path(), Some(credentials.path())).await.expect("adopts");
        assert_eq!(minted, provisioned.to_ascii_lowercase(), "the provisioned secret, not a new one");
        assert!(is_marked(identity.path()));
        let loaded = load_in(identity.path(), Some(credentials.path())).await.expect("load");
        assert_eq!(loaded.as_deref(), Some(minted.as_str()));

        let missing = load_in(identity.path(), None).await.expect_err("no credential at launch");
        assert!(missing.to_string().contains(CREDENTIAL_NAME), "{missing}");
    }

    /// A malformed credential is refused, and leaves no marker behind.
    #[tokio::test]
    async fn a_malformed_credential_is_refused() {
        let identity = tempfile::tempdir().expect("tempdir");
        let credentials = tempfile::tempdir().expect("tempdir");
        std::fs::write(credentials.path().join(CREDENTIAL_NAME), "not-a-secret").expect("write");
        assert!(mint_in(identity.path(), Some(credentials.path())).await.is_err());
        assert!(!is_marked(identity.path()));
    }

    /// An unmarked copy is not a device-secret copy: `load` answers `None`
    /// without touching any store, so the password path is left alone.
    #[tokio::test]
    async fn an_unmarked_copy_has_no_device_secret() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(load_in(dir.path(), None).await.expect("load").is_none());
    }
}
