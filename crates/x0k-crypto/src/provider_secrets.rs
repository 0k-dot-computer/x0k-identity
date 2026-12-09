//! Node-local encrypted secret store for pasted provider API keys.
//!
//! API keys a person pastes into a native UI leaf (`secret-input`) are
//! sealed directly here with AES-256-GCM under a `0600` node-local wrapping
//! key inside `<active_profile_dir>/secrets/providers/` (never synced, never
//! written into an account config file, never exposed to WASM/PLAN guests or
//! cell journals). Callers outside native credential-injecting edges pass
//! only the opaque `secret:<slug>` locator.

#![allow(deprecated)] // aes-gcm 0.10 pins generic-array 0.14
use std::path::{Path, PathBuf};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rand::RngCore;
use zeroize::Zeroizing;

/// Prefix of every opaque provider-secret locator.
pub const SECRET_REF_PREFIX: &str = "secret:";
const MASTER_KEY_FILE: &str = ".master.key";
const MAGIC: &[u8; 4] = b"X0KS";
const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;

/// Errors returned by [`ProviderSecretStore`].
#[derive(Debug, thiserror::Error)]
pub enum ProviderSecretError {
    #[error("invalid secret_ref `{0}`: must be `secret:<slug>` with 1..=64 ASCII [a-zA-Z0-9._-] characters")]
    InvalidRef(String),
    #[error("secret plaintext must not be empty")]
    EmptySecret,
    #[error("secret `{0}` not found")]
    NotFound(String),
    #[error("secret store I/O failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("secret encryption failed")]
    Encrypt,
    #[error("secret decryption failed (corrupt file or wrong wrapping key)")]
    Decrypt,
}

/// Validate `secret_ref` (`secret:<slug>`) and return `<slug>`.
pub fn parse_secret_slug(secret_ref: &str) -> Result<&str, ProviderSecretError> {
    let slug = secret_ref
        .strip_prefix(SECRET_REF_PREFIX)
        .ok_or_else(|| ProviderSecretError::InvalidRef(secret_ref.to_string()))?;
    if slug.is_empty()
        || slug.len() > 64
        || slug.starts_with('.')
        || slug.contains("..")
        || !slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ProviderSecretError::InvalidRef(secret_ref.to_string()));
    }
    Ok(slug)
}

/// Normalize a handle (e.g. `"anthropic-prod"`) into a canonical `secret:<slug>` locator.
pub fn secret_ref_for_handle(handle: &str) -> Result<String, ProviderSecretError> {
    let candidate = if handle.starts_with(SECRET_REF_PREFIX) {
        handle.to_string()
    } else {
        format!("{SECRET_REF_PREFIX}{handle}")
    };
    parse_secret_slug(&candidate)?;
    Ok(candidate)
}

/// Node-local encrypted store for provider API keys.
#[derive(Clone, Debug)]
pub struct ProviderSecretStore {
    root: PathBuf,
}

impl ProviderSecretStore {
    /// Open a store rooted at `root` (explicit path for tests and `--x0k-root`).
    pub fn at(root: PathBuf) -> Self {
        Self { root }
    }

    /// Open the default node-local store under `<active_profile_dir>/secrets/providers`.
    #[cfg(feature = "x0k-integration")]
    pub fn default_profile() -> Self {
        Self::at(x0k_env::profile::active_profile_dir().join("secrets/providers"))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn secret_path(&self, secret_ref: &str) -> Result<PathBuf, ProviderSecretError> {
        let slug = parse_secret_slug(secret_ref)?;
        Ok(self.root.join(format!("{slug}.enc")))
    }

    fn ensure_root_dir(&self) -> Result<(), ProviderSecretError> {
        std::fs::create_dir_all(&self.root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&self.root, std::fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }

    fn load_or_create_master_key(&self) -> Result<Zeroizing<[u8; 32]>, ProviderSecretError> {
        self.ensure_root_dir()?;
        let key_path = self.root.join(MASTER_KEY_FILE);
        if key_path.is_file() {
            let bytes = Zeroizing::new(std::fs::read(&key_path)?);
            if bytes.len() != 32 {
                return Err(ProviderSecretError::Decrypt);
            }
            let mut key = Zeroizing::new([0u8; 32]);
            key.copy_from_slice(&bytes);
            return Ok(key);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rng().fill_bytes(&mut *key);
        write_atomic_0600(&key_path, &*key)?;
        Ok(key)
    }

    /// Encrypt and persist `plaintext` under `secret_ref`, returning the
    /// validated opaque `secret_ref`. Never logs `plaintext`.
    pub fn store(&self, secret_ref: &str, plaintext: &str) -> Result<String, ProviderSecretError> {
        let trimmed = Zeroizing::new(plaintext.trim().to_string());
        if trimmed.is_empty() {
            return Err(ProviderSecretError::EmptySecret);
        }
        let path = self.secret_path(secret_ref)?;
        let master = self.load_or_create_master_key()?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*master));

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, trimmed.as_bytes())
            .map_err(|_| ProviderSecretError::Encrypt)?;

        let mut out = Vec::with_capacity(4 + 1 + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);

        write_atomic_0600(&path, &out)?;
        tracing::info!(secret_ref = %secret_ref, "provider_secrets.stored");
        Ok(secret_ref.to_string())
    }

    /// Boolean-only existence check — safe to expose across capability edges
    /// (`secret/exists`) without ever decrypting or revealing secret bytes.
    pub fn exists(&self, secret_ref: &str) -> bool {
        self.secret_path(secret_ref)
            .map(|p| p.is_file())
            .unwrap_or(false)
    }

    /// Decrypt and return the stored secret inside `Zeroizing<String>`.
    /// Intended strictly for native credential-injecting edges (`x0k-model-edge`,
    /// native `http/balance` header injection), never for guest memory or logs.
    pub fn read(&self, secret_ref: &str) -> Result<Zeroizing<String>, ProviderSecretError> {
        let path = self.secret_path(secret_ref)?;
        if !path.is_file() {
            return Err(ProviderSecretError::NotFound(secret_ref.to_string()));
        }
        let key_path = self.root.join(MASTER_KEY_FILE);
        let master_bytes = Zeroizing::new(std::fs::read(&key_path)?);
        if master_bytes.len() != 32 {
            return Err(ProviderSecretError::Decrypt);
        }
        let raw = std::fs::read(&path)?;
        if raw.len() < 4 + 1 + NONCE_LEN || &raw[..4] != MAGIC || raw[4] != VERSION {
            return Err(ProviderSecretError::Decrypt);
        }
        let nonce = Nonce::from_slice(&raw[5..5 + NONCE_LEN]);
        let ciphertext = &raw[5 + NONCE_LEN..];

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&master_bytes));
        let plain_bytes = Zeroizing::new(
            cipher
                .decrypt(nonce, ciphertext)
                .map_err(|_| ProviderSecretError::Decrypt)?,
        );
        let text = String::from_utf8(plain_bytes.to_vec())
            .map_err(|_| ProviderSecretError::Decrypt)?;
        Ok(Zeroizing::new(text))
    }

    /// Remove a stored secret if present.
    pub fn delete(&self, secret_ref: &str) -> Result<(), ProviderSecretError> {
        let path = self.secret_path(secret_ref)?;
        match std::fs::remove_file(&path) {
            Ok(()) => {
                tracing::info!(secret_ref = %secret_ref, "provider_secrets.deleted");
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(ProviderSecretError::Io(e)),
        }
    }
}

fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<(), ProviderSecretError> {
    let mut suffix = [0u8; 8];
    rand::rng().fill_bytes(&mut suffix);
    let tmp = path.with_extension(format!("tmp-{}", hex::encode(suffix)));
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_encrypted_at_rest_with_0600_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ProviderSecretStore::at(dir.path().join("providers"));
        let secret = "sk-ant-api03-super-secret-value-12345";

        assert!(!store.exists("secret:anthropic-prod"));
        let stored_ref = store
            .store("secret:anthropic-prod", secret)
            .expect("store succeeds");
        assert_eq!(stored_ref, "secret:anthropic-prod");
        assert!(store.exists("secret:anthropic-prod"));

        // Ciphertext on disk must never contain plaintext.
        let on_disk = std::fs::read(dir.path().join("providers/anthropic-prod.enc")).expect("enc file");
        assert!(
            !on_disk.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "plaintext leaked to disk"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("providers/anthropic-prod.enc"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "secret file must be 0600");
        }

        let read_back = store.read("secret:anthropic-prod").expect("read back");
        assert_eq!(read_back.as_str(), secret);

        store.delete("secret:anthropic-prod").expect("delete");
        assert!(!store.exists("secret:anthropic-prod"));
    }

    #[test]
    fn rejects_path_traversal_and_empty_secrets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ProviderSecretStore::at(dir.path().join("providers"));

        assert!(matches!(
            store.store("secret:../escape", "sk-123"),
            Err(ProviderSecretError::InvalidRef(_))
        ));
        assert!(matches!(
            store.store("not-a-secret-prefix", "sk-123"),
            Err(ProviderSecretError::InvalidRef(_))
        ));
        assert!(matches!(
            store.store("secret:valid", "   "),
            Err(ProviderSecretError::EmptySecret)
        ));
    }
}
