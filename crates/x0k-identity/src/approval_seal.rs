//! This device's approval key (`corpora/x0k/implementation/approver/approver.md`,
//! "The approval key"): an ed25519 key x0kd makes on the device, kept at
//! `identity/approval-seal/key.json`, mode 0600, so `x0k-approver` can read it
//! with no passphrase and with x0kd down.
//!
//! It signs approver envelopes and nothing else. Nothing that reads an entry,
//! a grant or an iroh connection accepts it, so the file holds no authority
//! but to speak as this device on the approver's carriers until the device is
//! revoked.
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use x0k_crypto::SigningKey;
use x0k_identity_types::NodeId;

/// The key's directory in the identity directory.
pub const DIR_NAME: &str = "approval-seal";
const FILE_NAME: &str = "key.json";
const FORMAT: u32 = 1;

/// This device's approval key, and the node it speaks for.
pub struct ApprovalKey {
    node: NodeId,
    key: SigningKey,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    format: u32,
    node: String,
    secret: String,
}

/// Why the approval key did not read or was not written.
#[derive(Debug, thiserror::Error)]
pub enum ApprovalKeyError {
    #[error("{action} {path}")]
    Io { action: &'static str, path: PathBuf, #[source] source: std::io::Error },
    #[error("{path} is not an approval key")]
    NotAKey { path: PathBuf, #[source] source: serde_json::Error },
    #[error("{path} is format {found}; this build reads format {FORMAT}")]
    Format { path: PathBuf, found: u32 },
    #[error("{path} holds a malformed node or secret")]
    Malformed { path: PathBuf },
}

/// The key file's path in `identity_dir`.
pub fn key_path(identity_dir: &Path) -> PathBuf {
    identity_dir.join(DIR_NAME).join(FILE_NAME)
}

impl ApprovalKey {
    /// The key in `identity_dir`, or `None` when this device has made none.
    pub fn load(identity_dir: &Path) -> Result<Option<Self>, ApprovalKeyError> {
        let path = key_path(identity_dir);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => return Err(ApprovalKeyError::Io { action: "reading", path, source }),
        };
        let stored: Stored = serde_json::from_slice(&bytes).map_err(|source| ApprovalKeyError::NotAKey { path: path.clone(), source })?;
        if stored.format != FORMAT {
            return Err(ApprovalKeyError::Format { path, found: stored.format });
        }
        let node = stored.node.parse().map_err(|_| ApprovalKeyError::Malformed { path: path.clone() })?;
        let secret = hex::decode(&stored.secret).ok().and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
        let secret = secret.ok_or(ApprovalKeyError::Malformed { path })?;
        Ok(Some(Self { node, key: SigningKey::from_bytes(&secret) }))
    }

    /// Make a new key for `node` in `identity_dir`, replacing any held there:
    /// written owner-only to a file of its own beside it, synced, and renamed.
    pub fn make(identity_dir: &Path, node: NodeId) -> Result<Self, ApprovalKeyError> {
        let secret: [u8; 32] = rand::random();
        let path = key_path(identity_dir);
        let dir = identity_dir.join(DIR_NAME);
        let io = |action, at: &Path| {
            let at = at.to_path_buf();
            move |source| ApprovalKeyError::Io { action, path: at, source }
        };
        std::fs::create_dir_all(&dir).map_err(io("creating", &dir))?;
        #[cfg(unix)]
        std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).map_err(io("restricting", &dir))?;
        let stored = Stored { format: FORMAT, node: node.to_string(), secret: hex::encode(secret) };
        let bytes = serde_json::to_vec_pretty(&stored).map_err(|source| ApprovalKeyError::NotAKey { path: path.clone(), source })?;
        x0k_identity_types::record_file::replace_owner_only(&path, &bytes)
            .map_err(|error| ApprovalKeyError::Io { action: error.action, path: error.path, source: error.source })?;
        Ok(Self { node, key: SigningKey::from_bytes(&secret) })
    }

    /// The node this key speaks for.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The public half, which the device's fact names.
    pub fn public(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// The signing key, for the approver's seal. Nothing else takes one.
    pub fn into_signing_key(self) -> SigningKey {
        self.key
    }
}
