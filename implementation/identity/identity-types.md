# x0k-identity-types: standalone identity, key-history, and device-certificate primitives

```turtle folio:document
implementation:identity\/identity-types a x0k:Implementation ;
    x0k:status "draft" ;
    x0k:summary "Pure-Rust leaf crate holding Did, NodeId, CryptoSignature, CleartextIdentity, durable record_file writes, and the Timestamp contract shared across x0k-identity, x0k-crypto, x0k-entry-types, and x0k-types with zero Willow or daemon dependencies." ;
    x0k:concerns "identity", "keys", "crypto", "devices", "publication" ;
    x0k:cites implementation:identity\/user-credential,
        implementation:identity\/crypto-upgrade,
        implementation:identity\/key-history-succession,
        implementation:identity\/device-certificates,
        implementation:identity\/key-history-credentials,
        implementation:identity\/device-acts-by-credential ;
    x0k:implements architecture:identity ;
    folio:tangleCrate "crates/x0k-identity-types" ;
    folio:tangleRoot "src/lib.rs" .
```

`x0k-identity-types` is the neutral leaf crate beneath `x0k-crypto`,
`x0k-identity`, `x0k-entry-types`, and `x0k-types`. Every identity primitive
that does not touch Willow sync, networking, or a daemon lives here once
(`principle:one-home-per-mechanism`) so standalone consumers — `sci-ops`,
external projects, and WebAssembly verifiers — link the exact same types and
verifiers x0k itself runs.

## Invariants

- **Zero private or sync dependencies by default:** building
  `x0k-identity-types` with `--no-default-features` (or `--features credentials`)
  pulls no `willow25`, `tokio`, `x0k-types`, `x0k-env`, `rkyv`, or
  `postcard-serializable`.
- **Single wire and verification contract:** `Did`, `NodeId`, `CryptoSignature`,
  `crypto_upgrade`, `succession`, `device_cert`, `device_grant`,
  `credential_fact`, and `device_cert_credential` have one definition here and
  are re-exported by `x0k-types` and `x0k-entry-types`.

## Crate manifest

<a name="chunk-manifest"></a><sub>[`Cargo.toml`](../../crates/x0k-identity-types/Cargo.toml) · `#manifest`</sub>

```toml {#manifest file="Cargo.toml"}
[package]
name = "x0k-identity-types"
version = "0.3.0"
edition = { workspace = true }
license = "MIT"
description = "Pure-Rust identity, key-history, post-quantum crypto-upgrade, and device-certificate primitives for x0k"
repository = "https://github.com/0k-dot-computer/x0k-identity"
readme = "../../README.md"
keywords = ["identity", "did-key", "post-quantum", "fido2", "webauthn"]

# Deliberately wasm-clean by default: no tokio, no willow25, no getrandom.
[dependencies]
anyhow = "1"
base32 = "0.5"
blake3 = "1.5"
bs58 = "0.5"
ed25519-dalek = "2"
hex = "0.4"
postcard = { version = "1", features = ["alloc"] }
serde = { version = "1", features = ["derive"] }
serde_bytes = "0.11"
serde_json = "1"
sha2 = "0.10"
thiserror = "1"
tracing = "0.1"

# User credentials as root keys (credential_fact, device_cert_credential).
x0k-user-credential = { path = "../x0k-user-credential", optional = true , version = "0.3.0" }

# Async durable file replacement (record_file::replace_durably_async).
tokio = { version = "1", features = ["rt", "sync"], optional = true }

# Workspace-only integrations severed at standalone publication:
willow25 = { version = "=0.7.9", optional = true }
rkyv = { version = "0.7", features = ["validation", "alloc", "size_32"], optional = true }

[features]
default = []
credentials = ["dep:x0k-user-credential"]
tokio-fs = ["dep:tokio"]
willow-timestamp = [] # severed in this publication: not supported here; the crate declares it, this publication does not enable it
x0k-integration = [] # severed in this publication: its dependency is not published; enabling it does not build

[dev-dependencies]
# The crate's own tests and doctests run with `credentials` on, so
# `cargo test -p x0k-identity-types` runs the key history's credential fold
# and its doctests, the refusal of a bare retirement set among them.
x0k-identity-types = { path = "", features = ["credentials"] }
base64ct = { version = "1.6", features = ["alloc"] }
libcrux-ml-dsa = { version = "=0.0.13", default-features = false, features = ["mldsa65"] }
p256 = { version = "0.13", default-features = false, features = ["ecdsa", "std"] }
proptest = "1"
tempfile = "3"
tokio = { version = "1", features = ["macros", "rt", "sync"] }
```


## Library root and timestamp contract

<a name="chunk-lib"></a><sub>[`src/lib.rs`](../../crates/x0k-identity-types/src/lib.rs) · `#lib`</sub>

```rust {#lib file="src/lib.rs"}
//! Pure-Rust identity, key-history, cryptographic upgrade, and device
//! certificate primitives shared by standalone `x0k-identity` consumers,
//! `x0k-crypto`, `x0k-entry-types`, and `x0k-types`.
//!
//! By default this crate carries zero Willow, sync, daemon, or async runtime
//! dependencies and compiles cleanly to `wasm32-unknown-unknown`.

#![cfg_attr(test, allow(clippy::cloned_ref_to_slice_refs))]
pub mod crypto;
pub mod crypto_upgrade;
#[cfg(feature = "credentials")]
pub mod credential_fact;
pub mod device_ceiling;
pub mod device_cert;
#[cfg(feature = "credentials")]
pub mod device_cert_credential;
pub mod device_grant;
pub mod did;
pub mod node_id;
pub mod profile;
pub mod record_file;
pub mod succession;

pub use crypto::{CryptoSignature, SignatureAlgorithm};
pub use did::{Did, DidError};
pub use node_id::{NodeId, NodeIdError};
pub use profile::CleartextIdentity;

/// Timestamp in microseconds used to order key-history successions, crypto
/// upgrades, and device certificates.
///
/// Inside the x0k workspace (`willow-timestamp` feature), this aliases
/// `willow25::Timestamp` directly so entry-store callers need no conversion.
/// In standalone builds it is a zero-cost `u64` wrapper with the identical
/// `From<u64>` / `Into<u64>` / `Ord` contract.
#[cfg(feature = "willow-timestamp")]
pub use willow25::Timestamp;

#[cfg(not(feature = "willow-timestamp"))]
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    serde::Serialize,
    serde::Deserialize,
)]
#[repr(transparent)]
pub struct Timestamp(u64);

#[cfg(not(feature = "willow-timestamp"))]
impl From<u64> for Timestamp {
    fn from(micros: u64) -> Self {
        Self(micros)
    }
}

#[cfg(not(feature = "willow-timestamp"))]
impl From<Timestamp> for u64 {
    fn from(ts: Timestamp) -> Self {
        ts.0
    }
}
```


## Decentralized identifier (`Did`)

<a name="chunk-did"></a><sub>[`src/did.rs`](../../crates/x0k-identity-types/src/did.rs) · `#did`</sub>

`````rust {#did file="src/did.rs"}
//! Decentralized identifier (`did:key:z6Mk…` and legacy `did:key:<64-hex>`).

use std::fmt;
use std::str::FromStr;

#[cfg(feature = "x0k-integration")]
use postcard_serializable::PostcardSerializable;
#[cfg(feature = "x0k-integration")]
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

/// A Decentralized Identifier (DID) following the did:key method
///
/// DIDs are globally unique identifiers that are cryptographically derived
/// from a user's public key. They serve as the primary identifier for users
/// in the x0k network, remaining constant across all of a user's devices.
#[derive(
    Debug,
    Clone,
    PartialEq,
    Eq,
    Hash,
    Serialize,
    Deserialize,
)]
#[cfg_attr(
    feature = "x0k-integration",
    derive(PostcardSerializable, Archive, RkyvSerialize, RkyvDeserialize)
)]
#[cfg_attr(feature = "x0k-integration", archive(check_bytes))]
pub struct Did(String);

impl Default for Did {
    fn default() -> Self {
        // Placeholder DID for Default trait
        Did("did:key:placeholder".to_string())
    }
}

impl Did {
    /// Create a new DID with validation
    pub fn new(did: impl Into<String>) -> Result<Self, DidError> {
        let did_string = did.into();
        Self::validate(&did_string)?;
        Ok(Did(did_string))
    }

    /// Create a DID without validation (use with caution)
    pub fn new_unchecked(did: impl Into<String>) -> Self {
        Did(did.into())
    }

    /// Validate a DID string
    fn validate(did: &str) -> Result<(), DidError> {
        if !did.starts_with("did:key:") {
            return Err(DidError::InvalidFormat);
        }

        let key_part = &did[8..];
        if key_part.is_empty() {
            return Err(DidError::EmptyKey);
        }

        // Basic validation - key part should be alphanumeric
        if !key_part.chars().all(|c| c.is_alphanumeric()) {
            return Err(DidError::InvalidKey);
        }

        Ok(())
    }

    /// Multicodec varint prefix for an Ed25519 public key (`0xed01`).
    pub const ED25519_MULTICODEC_PREFIX: [u8; 2] = [0xed, 0x01];

    /// Create a canonical multibase base58btc `did:key:z6Mk…` DID from a raw
    /// 32-byte Ed25519 public key (`architecture:identity` §1).
    pub fn from_ed25519_public_key(public_key: &[u8; 32]) -> Self {
        let mut prefixed = [0u8; 34];
        prefixed[..2].copy_from_slice(&Self::ED25519_MULTICODEC_PREFIX);
        prefixed[2..].copy_from_slice(public_key);
        Did(format!("did:key:z{}", bs58::encode(prefixed).into_string()))
    }

    /// Decode the 32-byte Ed25519 public key from either canonical multibase
    /// base58btc (`did:key:z6Mk…`) or legacy hex (`did:key:<64-hex>`).
    pub fn ed25519_public_key(&self) -> Result<[u8; 32], DidError> {
        let key_part = self.key_part();
        if let Some(encoded) = key_part.strip_prefix('z') {
            let decoded = bs58::decode(encoded)
                .into_vec()
                .map_err(|_| DidError::InvalidKey)?;
            if decoded.len() != 34 || decoded[..2] != Self::ED25519_MULTICODEC_PREFIX {
                return Err(DidError::InvalidKey);
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&decoded[2..]);
            return Ok(key);
        }
        if key_part.len() == 64 && key_part.chars().all(|c| c.is_ascii_hexdigit()) {
            let decoded = hex::decode(key_part).map_err(|_| DidError::InvalidKey)?;
            return decoded.try_into().map_err(|_| DidError::InvalidKey);
        }
        Err(DidError::InvalidKey)
    }

    /// Return this DID in canonical multibase `did:key:z6Mk…` spelling.
    pub fn canonical(&self) -> Result<Self, DidError> {
        Ok(Self::from_ed25519_public_key(&self.ed25519_public_key()?))
    }

    /// Create a DID from a public key hex string
    pub fn from_public_key_hex(hex_key: &str) -> Result<Self, DidError> {
        if hex_key.is_empty() {
            return Err(DidError::EmptyKey);
        }
        if !hex_key.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(DidError::InvalidKey);
        }
        Ok(Did(format!("did:key:{}", hex_key)))
    }

    /// Get the full DID string
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Get just the key portion (after "did:key:")
    pub fn key_part(&self) -> &str {
        &self.0[8..]
    }

    /// Verify a signature against this DID's public key
    ///
    /// Uses the public key embedded in this DID to verify that the provided
    /// signature was created by the corresponding private key.
    ///
    /// # Arguments
    ///
    /// * `message` - The original message that was signed
    /// * `signature` - The cryptographic signature to verify
    ///
    /// # Returns
    ///
    /// `Ok(true)` if the signature is valid, `Ok(false)` if invalid,
    /// or `Err` if there was an error in the verification process.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use x0k_identity_types::{Did, CryptoSignature};
    /// let did = Did::new("did:key:abcd1234...")?;
    /// let sig_bytes = vec![0u8; 64];
    /// let signature = CryptoSignature::ed25519(sig_bytes)?;
    /// let is_valid = did.verify_signature(b"hello", &signature)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verify_signature(
        &self,
        message: &[u8],
        signature: &crate::crypto::CryptoSignature,
    ) -> Result<bool, DidError> {
        let public_key_bytes = self.ed25519_public_key()?;
        signature
            .verify(message, &public_key_bytes)
            .map_err(|_| DidError::InvalidKey)
    }

    /// Verify a hex-encoded Ed25519 signature against this DID's public key
    ///
    /// This method verifies that the provided signature was created by the private key
    /// corresponding to this DID's public key.
    ///
    /// # Arguments
    ///
    /// * `message` - The original message that was signed
    /// * `signature_hex` - The signature as a hexadecimal string
    ///
    /// # Returns
    ///
    /// `Ok(true)` if the signature is valid, `Ok(false)` if invalid,
    /// or `Err` if there was an error in the verification process.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// # use x0k_identity_types::Did;
    /// let did = Did::new("did:key:abcd1234...")?;
    /// let signature_hex = "deadbeef..."; // 64-byte signature as hex
    /// let is_valid = did.verify_hex_signature(b"hello", signature_hex)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verify_hex_signature(
        &self,
        message: &[u8],
        signature_hex: &str,
    ) -> Result<bool, DidError> {
        use ed25519_dalek::{Signature, VerifyingKey};

        let key_bytes = self.ed25519_public_key()?;
        let public_key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| DidError::InvalidKey)?;

        // Decode signature
        let signature_bytes = hex::decode(signature_hex).map_err(|_| DidError::InvalidKey)?;

        let signature =
            Signature::from_slice(&signature_bytes).map_err(|_| DidError::InvalidKey)?;

        // Verify signature
        use ed25519_dalek::Verifier;
        Ok(public_key.verify(message, &signature).is_ok())
    }
}

impl fmt::Display for Did {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl FromStr for Did {
    type Err = DidError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Did::new(s)
    }
}

impl From<Did> for String {
    fn from(did: Did) -> Self {
        did.0
    }
}

impl From<String> for Did {
    fn from(s: String) -> Self {
        Did::new(s).expect("Valid DID")
    }
}

#[derive(Debug, Clone)]
pub enum DidError {
    InvalidFormat,
    EmptyKey,
    InvalidKey,
}

impl fmt::Display for DidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DidError::InvalidFormat => write!(f, "DID must start with 'did:key:'"),
            DidError::EmptyKey => write!(f, "DID key part cannot be empty"),
            DidError::InvalidKey => write!(f, "DID key contains invalid characters"),
        }
    }
}

impl std::error::Error for DidError {}

impl Did {
    /// Create a test DID with the given suffix for use in tests
    ///
    /// This creates a valid DID with a deterministic key based on the suffix,
    /// making it suitable for tests that need predictable DID values.
    pub fn test_did(suffix: &str) -> Self {
        use sha2::{Digest, Sha256};

        // Create a deterministic 32-byte key from the suffix
        let mut hasher = Sha256::new();
        hasher.update(b"test-did-");
        hasher.update(suffix.as_bytes());
        let hash = hasher.finalize();

        // Use first 32 bytes as the key (Ed25519 public key size)
        let key_hex = hex::encode(&hash[..32]);

        Did::new_unchecked(format!("did:key:{}", key_hex))
    }
}

#[cfg(test)]
mod did_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn multibase_and_legacy_hex_did_resolve_and_verify_identically() {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let pubkey = signing_key.verifying_key().to_bytes();

        let multibase = Did::from_ed25519_public_key(&pubkey);
        let legacy = Did::from_public_key_hex(&hex::encode(pubkey)).unwrap();

        assert!(multibase.as_str().starts_with("did:key:z6Mk"));
        assert_eq!(multibase.ed25519_public_key().unwrap(), pubkey);
        assert_eq!(legacy.ed25519_public_key().unwrap(), pubkey);
        assert_eq!(legacy.canonical().unwrap(), multibase);
        assert_eq!(multibase.canonical().unwrap(), multibase);

        let message = b"x0k did multibase verification";
        let sig_bytes = signing_key.sign(message).to_bytes();
        let crypto_sig = crate::crypto::CryptoSignature::ed25519(sig_bytes.to_vec()).unwrap();
        let sig_hex = hex::encode(sig_bytes);

        assert!(multibase.verify_signature(message, &crypto_sig).unwrap());
        assert!(legacy.verify_signature(message, &crypto_sig).unwrap());
        assert!(multibase.verify_hex_signature(message, &sig_hex).unwrap());
        assert!(legacy.verify_hex_signature(message, &sig_hex).unwrap());
    }

    #[test]
    fn invalid_multicodec_prefix_and_truncated_did_are_refused() {
        let mut wrong_codec = [0u8; 34];
        wrong_codec[..2].copy_from_slice(&[0xec, 0x01]);
        let wrong_did = Did::new(format!("did:key:z{}", bs58::encode(wrong_codec).into_string())).unwrap();
        assert!(wrong_did.ed25519_public_key().is_err());

        let short = Did::new("did:key:z6Mkshort").unwrap();
        assert!(short.ed25519_public_key().is_err());

        let bad_hex = Did::new("did:key:deadbeef").unwrap();
        assert!(bad_hex.ed25519_public_key().is_err());
    }
}
`````


## Device / node identifier (`NodeId`)

<a name="chunk-node-id"></a><sub>[`src/node_id.rs`](../../crates/x0k-identity-types/src/node_id.rs) · `#node-id`</sub>

```rust {#node-id file="src/node_id.rs"}
//! Strongly-typed device/node identifier.
//!
//! Lives in `x0k-identity-types` so standalone identity consumers, `x0k-entry-types`,
//! and `x0k-types` share one definition without pulling in Willow or sync.

use std::fmt;
use std::str::FromStr;

#[cfg(feature = "x0k-integration")]
use postcard_serializable::PostcardSerializable;
#[cfg(feature = "x0k-integration")]
use rkyv::{Archive, Deserialize as RkyvDeserialize, Serialize as RkyvSerialize};
use serde::{Deserialize, Serialize};

/// A strongly-typed node identifier
///
/// Represents a unique identifier for a device/node in the P2P network.
/// Each device generates its own NodeId from its cryptographic key pair.
///
/// This is stored as a 32-byte array internally, and can be converted
/// to/from string representations. The x0k-core library provides conversions
/// to/from iroh::NodeId.
#[derive(
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
)]
#[cfg_attr(
    feature = "x0k-integration",
    derive(PostcardSerializable, Archive, RkyvSerialize, RkyvDeserialize)
)]
#[cfg_attr(feature = "x0k-integration", archive(check_bytes))]
pub struct NodeId([u8; 32]);

impl NodeId {
    /// Create a NodeId from bytes
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Get the bytes representation
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Convert to bytes (consuming self)
    pub fn into_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Parse from a hex or base32 string
    pub fn from_string(s: &str) -> Result<Self, NodeIdError> {
        // Try parsing as hex first (64 chars)
        if s.len() == 64 {
            let mut bytes = [0u8; 32];
            hex::decode_to_slice(s, &mut bytes).map_err(|_| NodeIdError::InvalidFormat)?;
            return Ok(Self(bytes));
        }

        // Try base32 encoding (52 chars, no padding)
        if s.len() == 52 {
            let alphabet = base32::Alphabet::Rfc4648Lower { padding: false };
            let decoded = base32::decode(alphabet, s).ok_or(NodeIdError::InvalidFormat)?;
            if decoded.len() != 32 {
                return Err(NodeIdError::InvalidLength);
            }
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(&decoded);
            return Ok(Self(bytes));
        }

        Err(NodeIdError::InvalidFormat)
    }

    /// Convert to base32 string (lowercase, no padding)
    pub fn to_base32(&self) -> String {
        let alphabet = base32::Alphabet::Rfc4648Lower { padding: false };
        base32::encode(alphabet, &self.0).to_lowercase()
    }

    /// Convert to hex string
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", self.to_base32())
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_base32())
    }
}

impl FromStr for NodeId {
    type Err = NodeIdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_string(s)
    }
}

#[derive(Debug, Clone)]
pub enum NodeIdError {
    InvalidFormat,
    InvalidLength,
}

impl fmt::Display for NodeIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeIdError::InvalidFormat => write!(f, "Invalid NodeId format"),
            NodeIdError::InvalidLength => write!(f, "Invalid NodeId length"),
        }
    }
}

impl std::error::Error for NodeIdError {}
```


## Versioned cryptographic signatures (`CryptoSignature`)

<a name="chunk-crypto"></a><sub>[`src/crypto.rs`](../../crates/x0k-identity-types/src/crypto.rs) · `#crypto`</sub>

```rust {#crypto file="src/crypto.rs"}
//! Versioned cryptographic signatures
//!
//! This module provides a versioned signature type that supports multiple
//! signature algorithms, starting with Ed25519 and allowing for future
//! expansion to post-quantum algorithms.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::fmt;
#[cfg(feature = "x0k-integration")]
use postcard_serializable::PostcardSerializable;

/// Supported signature algorithms
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize,
)]
#[cfg_attr(feature = "x0k-integration", derive(PostcardSerializable))]
pub enum SignatureAlgorithm {
    /// Ed25519 signature algorithm (current default)
    #[default]
    Ed25519,
}

/// A versioned cryptographic signature
///
/// This type encapsulates both the signature algorithm and the signature data,
/// allowing for future algorithm changes while maintaining backward compatibility.
#[derive(Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "x0k-integration", derive(PostcardSerializable))]
pub struct CryptoSignature {
    /// The algorithm used to create this signature
    pub algorithm: SignatureAlgorithm,
    /// The raw signature bytes
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

impl CryptoSignature {
    /// Create a new Ed25519 signature
    ///
    /// # Arguments
    ///
    /// * `signature_bytes` - The 64-byte Ed25519 signature
    ///
    /// # Errors
    ///
    /// Returns an error if the signature is not exactly 64 bytes
    pub fn ed25519(signature_bytes: Vec<u8>) -> Result<Self> {
        if signature_bytes.len() != 64 {
            return Err(anyhow::anyhow!(
                "Ed25519 signatures must be exactly 64 bytes, got {}",
                signature_bytes.len()
            ));
        }
        Ok(Self {
            algorithm: SignatureAlgorithm::Ed25519,
            data: signature_bytes,
        })
    }

    /// Verify this signature against a message and public key
    ///
    /// # Arguments
    ///
    /// * `message` - The message that was signed
    /// * `public_key` - The public key to verify against
    ///
    /// # Returns
    ///
    /// * `Ok(true)` if the signature is valid
    /// * `Ok(false)` if the signature is invalid
    /// * `Err` if there was an error during verification (e.g., unknown algorithm)
    pub fn verify(&self, message: &[u8], public_key: &[u8]) -> Result<bool> {
        match self.algorithm {
            SignatureAlgorithm::Ed25519 => {
                use ed25519_dalek::{Signature, VerifyingKey, PUBLIC_KEY_LENGTH};

                // Validate public key length
                if public_key.len() != PUBLIC_KEY_LENGTH {
                    return Ok(false);
                }

                // Create verifying key
                let verifying_key = VerifyingKey::from_bytes(
                    public_key
                        .try_into()
                        .map_err(|_| anyhow::anyhow!("Invalid public key length"))?,
                )
                .map_err(|e| anyhow::anyhow!("Invalid verifying key: {}", e))?;

                // Parse signature
                let signature = Signature::from_slice(&self.data)
                    .map_err(|e| anyhow::anyhow!("Invalid signature format: {}", e))?;

                // Verify with strict verification (prevents malleability)
                Ok(verifying_key.verify_strict(message, &signature).is_ok())
            }
        }
    }

    /// Check if the signature data is empty
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Check if this signature is the invalid fallback signature used for malformed FFI data
    ///
    /// This returns true if the signature matches the invalid pattern (all 0xFF bytes)
    /// that is used when deserialization fails at the FFI boundary.
    pub fn is_invalid_fallback(&self) -> bool {
        self.data.len() == 64 && self.data.iter().all(|&b| b == 0xFF)
    }

    /// Get the algorithm used for this signature
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Get the raw signature bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Convert to a hex string (for debugging or legacy compatibility)
    pub fn to_hex(&self) -> String {
        hex::encode(&self.data)
    }

    /// Create from a hex string and algorithm
    pub fn from_hex(hex_str: &str, algorithm: SignatureAlgorithm) -> Result<Self> {
        let data = hex::decode(hex_str)
            .map_err(|e| anyhow::anyhow!("Failed to decode hex signature: {}", e))?;

        match algorithm {
            SignatureAlgorithm::Ed25519 => Self::ed25519(data),
        }
    }
}

impl fmt::Debug for CryptoSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CryptoSignature")
            .field("algorithm", &self.algorithm)
            .field("data", &format!("{} bytes", self.data.len()))
            .finish()
    }
}

impl PartialEq for CryptoSignature {
    fn eq(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm && self.data == other.data
    }
}

impl Eq for CryptoSignature {}

impl From<CryptoSignature> for Vec<u8> {
    fn from(sig: CryptoSignature) -> Self {
        // Serialize as postcard for wire format
        // This should never fail for valid CryptoSignature instances
        postcard::to_allocvec(&sig).unwrap_or_else(|e| {
            tracing::error!(
                "Failed to serialize CryptoSignature: {}. This indicates a serious bug.",
                e
            );
            // Return empty vec rather than silently corrupting data
            Vec::new()
        })
    }
}

impl From<Vec<u8>> for CryptoSignature {
    fn from(bytes: Vec<u8>) -> Self {
        // Deserialize from postcard, handle invalid data securely
        postcard::from_bytes(&bytes).unwrap_or_else(|e| {
            tracing::warn!(
                "Invalid CryptoSignature data received via FFI (length: {}): {}. \
                 This could indicate a security attack or data corruption. \
                 Returning invalid signature that will fail all verification.",
                bytes.len(),
                e
            );

            // SECURITY: Return an obviously invalid signature that will never validate
            // We use a pattern that is recognizable as "invalid" and will always fail verification
            // The byte pattern 0xFF repeated is extremely unlikely to be a valid signature
            CryptoSignature {
                algorithm: SignatureAlgorithm::Ed25519,
                data: vec![0xFF; 64], // Invalid signature pattern - will always fail verification
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ed25519_signature_creation() {
        let sig_bytes = vec![0u8; 64];
        let sig = CryptoSignature::ed25519(sig_bytes).unwrap();
        assert_eq!(sig.algorithm, SignatureAlgorithm::Ed25519);
        assert_eq!(sig.data.len(), 64);
    }

    #[test]
    fn test_invalid_signature_length() {
        let sig_bytes = vec![0u8; 32]; // Wrong length
        assert!(CryptoSignature::ed25519(sig_bytes).is_err());
    }

    #[test]
    fn test_invalid_fallback_detection() {
        let invalid_sig = CryptoSignature {
            algorithm: SignatureAlgorithm::Ed25519,
            data: vec![0xFF; 64],
        };
        assert!(invalid_sig.is_invalid_fallback());

        let valid_sig = CryptoSignature {
            algorithm: SignatureAlgorithm::Ed25519,
            data: vec![0x00; 64],
        };
        assert!(!valid_sig.is_invalid_fallback());
    }
}
```


## Cleartext identity metadata (`CleartextIdentity`)

<a name="chunk-profile"></a><sub>[`src/profile.rs`](../../crates/x0k-identity-types/src/profile.rs) · `#profile`</sub>

```rust {#profile file="src/profile.rs"}
//! Profile metadata types for multi-profile data isolation.
//!
//! Each profile is a self-contained data directory under `~/.0k/profiles/{name}/`.
//! Document IDs are unchanged — isolation happens at the storage layer.

use serde::{Deserialize, Serialize};

/// The non-secret metadata stored in the installation-wide `identity.json`.
///
/// This type is shared by the identity writer/full loader and by lightweight
/// synchronous readers so the on-disk schema has one owner.
#[derive(Debug, Serialize, Deserialize)]
pub struct CleartextIdentity {
    /// The person-level decentralized identifier shared by their devices.
    pub did: String,
    /// The node identifier of this enrolled device.
    pub device_id: String,
    /// The identity's signing public key, encoded as hex.
    pub public_key: String,
    /// Enrollment time as Unix seconds.
    pub created_at: u64,
    /// On-disk schema version.
    pub version: u32,
    /// Which derivation takes the seed to this identity's operating root —
    /// `x0k_crypto::RootScheme`'s spelling (`"legacy"` / `"hkdf-v1"`).
    ///
    /// **Absent means legacy**, and that one line is the no-migration
    /// guarantee of `x0k:architecture/identity`'s succession model:
    /// every `identity.json` a legacy build wrote has no such field, and every
    /// one of those identities has its signing key as its operating root.
    /// Held as a string rather than the enum so this crate stays free of a
    /// dependency on the crypto floor.
    #[serde(default)]
    pub root_scheme: Option<String>,
    /// How many successions have moved this identity's operating root.
    /// Absent or `0` is genesis — the key the seed derived, needing no
    /// succession fact to be valid.
    #[serde(default)]
    pub key_epoch: u64,
    /// The public key of the rotation root this identity pins, hex-encoded:
    /// the anchor of the owner's key history (`x0k_crypto::KeyLineage`).
    ///
    /// **Absent means unpinned**: a file written before the pin existed. Such
    /// a node reads its owner's history as it did before, counting only the
    /// succession facts the owner's certified devices wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation_root: Option<String>,
    /// This device's own signing key, hex-encoded, when it is **not** the
    /// operating root.
    ///
    /// **Absent means the device key is the operating root** — the second
    /// no-migration line beside `root_scheme`, and true of every device paired
    /// before `trust-mesh-and-membership` §4's device keys existed. A device
    /// admitted under the device-key flow records its key here, because
    /// `public_key` above names the *person* and cannot also name the machine.
    #[serde(default)]
    pub device_public_key: Option<String>,
    /// The certificate proving `device_public_key` is this DID's device, as
    /// the hex of `DeviceCertificate::encode`.
    ///
    /// Stored beside the key rather than fetched from the spine so a device
    /// can present its proof to a verifier that has never synced with it —
    /// which is every verifier it meets for the first time. Absent exactly
    /// when `device_public_key` is.
    #[serde(default)]
    pub device_certificate: Option<String>,
}
```


## Durable atomic file replacement (`record_file`)

<a name="chunk-record-file"></a><sub>[`src/record_file.rs`](../../crates/x0k-identity-types/src/record_file.rs) · `#record-file`</sub>

```rust {#record-file file="src/record_file.rs"}
//! A small file replaced whole and durably: a reader sees the old one or the
//! new one and never half of either, and once [`replace_durably`] returns, a crash
//! leaves the new one.
//!
//! The one home for that replace. The bytes go to a file of their own beside
//! the target, created with its final mode (so a secret is never readable by
//! anyone else, not even for the moment between a write and a chmod), synced,
//! renamed over the target, and then the directory is synced so the rename
//! itself survives. A directory the write had to create is synced into its
//! parent the same way, and so is one made for its owner alone
//! ([`create_private_dir`]).
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// What failed, and where.
#[derive(Debug, thiserror::Error)]
#[error("{action} {path}")]
pub struct RecordFileError {
    pub action: &'static str,
    pub path: PathBuf,
    #[source]
    pub source: std::io::Error,
}

/// Readable and writable by its owner only.
pub const OWNER_ONLY: u32 = 0o600;
/// The mode a plain `fs::write` creates a file with: read and write for all,
/// less the process umask.
pub const UMASK_DEFAULT: u32 = 0o666;

/// Replace the file at `path` with `bytes`, mode 0600.
pub fn replace_owner_only(path: &Path, bytes: &[u8]) -> Result<(), RecordFileError> {
    replace_durably(path, bytes, OWNER_ONLY)
}

/// Replace the file at `path` with `bytes`, durably. The new file is created
/// with `mode` (less the umask) and keeps it; the target's earlier mode does
/// not carry over. `mode` is ignored off unix.
pub fn replace_durably(path: &Path, bytes: &[u8], mode: u32) -> Result<(), RecordFileError> {
    replace_with(path, bytes, mode, &Seams { created: &nothing, sync_dir: &sync_dir })
}

#[cfg(feature = "tokio-fs")]
/// [`replace_durably`] for async code: the write and its syncs run on tokio's
/// blocking pool, never on a runtime worker.
pub async fn replace_durably_async<B>(path: PathBuf, bytes: B, mode: u32) -> Result<(), RecordFileError>
where
    B: AsRef<[u8]> + Send + 'static,
{
    let at = path.clone();
    tokio::task::spawn_blocking(move || replace_durably(&path, bytes.as_ref(), mode))
        .await
        .map_err(|join| RecordFileError { action: "joining the write of", path: at, source: std::io::Error::other(join) })?
}

/// The two points a test observes: the file beside, just created and still
/// empty, and each directory synced.
struct Seams<'a> {
    created: &'a dyn Fn(&Path) -> std::io::Result<()>,
    sync_dir: &'a dyn Fn(&Path) -> std::io::Result<()>,
}

fn nothing(_: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Each write in this process gets a file beside of its own, so two writes of
/// one target at once never clear each other's.
static NEXT_BESIDE: AtomicU64 = AtomicU64::new(0);

fn replace_with(path: &Path, bytes: &[u8], mode: u32, seams: &Seams) -> Result<(), RecordFileError> {
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let beside = dir.join(format!(
        ".{name}.{}.{}",
        std::process::id(),
        NEXT_BESIDE.fetch_add(1, Ordering::Relaxed)
    ));
    let io = |action, at: &Path| {
        let at = at.to_path_buf();
        move |source| RecordFileError { action, path: at, source }
    };
    create_dirs(dir, DIR_DEFAULT, seams).map_err(io("creating the directory of", path))?;
    // A file left beside by an earlier process of the same id keeps its mode
    // when it is opened again, so it goes before this one is created.
    match std::fs::remove_file(&beside) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(io("clearing", &beside)(e)),
        _ => {}
    }
    let written = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, mode);
        #[cfg(not(unix))]
        let _ = mode;
        let mut file = options.open(&beside).map_err(io("creating", &beside))?;
        (seams.created)(&beside).map_err(io("creating", &beside))?;
        file.write_all(bytes).map_err(io("writing", &beside))?;
        file.sync_all().map_err(io("syncing", &beside))?;
        std::fs::rename(&beside, path).map_err(io("renaming over", path))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    written?;
    (seams.sync_dir)(dir).map_err(io("syncing the directory of", path))
}

/// Readable, writable and searchable by its owner only.
pub const OWNER_ONLY_DIR: u32 = 0o700;
/// The mode a plain `fs::create_dir` creates a directory with: everything
/// for all, less the process umask.
const DIR_DEFAULT: u32 = 0o777;

/// Create `dir` and any missing parents, each synced into its parent, so a
/// directory made for a record survives a crash with it.
pub fn create_dir_durably(dir: &Path) -> std::io::Result<()> {
    create_dirs(dir, DIR_DEFAULT, &Seams { created: &nothing, sync_dir: &sync_dir })
}

/// Create `dir` and every directory missing on the way to it, each mode
/// 0700 from the moment it exists and synced into its parent. A directory
/// already there keeps its mode. A caller whose parents are not its own to
/// close creates them first with [`create_dir_durably`]. Off unix the
/// directories are created plainly.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    create_dirs(dir, OWNER_ONLY_DIR, &Seams { created: &nothing, sync_dir: &sync_dir })
}

fn create_dirs(dir: &Path, mode: u32, seams: &Seams) -> std::io::Result<()> {
    let missing: Vec<&Path> =
        dir.ancestors().take_while(|at| !at.as_os_str().is_empty() && !at.exists()).collect();
    if missing.is_empty() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, mode);
    #[cfg(not(unix))]
    let _ = mode;
    builder.create(dir)?;
    for created in missing {
        if let Some(parent) = created.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            (seams.sync_dir)(parent)?;
        }
    }
    Ok(())
}

/// Sync a directory, so the entries it names (a rename, a new file) are on
/// disk. A filesystem that cannot sync a directory says so with
/// `InvalidInput` or `Unsupported`, and has nothing more to give.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> std::io::Result<()> {
    match std::fs::File::open(dir)?.sync_all() {
        Err(e) if matches!(e.kind(), std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported) => Ok(()),
        other => other,
    }
}

/// Off unix a directory cannot be opened to sync it.
#[cfg(not(unix))]
fn sync_dir(_: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    /// A secret is 0600 from the moment its file exists: the file beside is
    /// observed just created, still empty, and is already owner-only, and the
    /// target ends owner-only even where it was readable before.
    #[cfg(unix)]
    #[test]
    fn a_secret_is_owner_only_from_creation() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("signing_key.trusted");
        std::fs::write(&target, b"old").expect("old");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let seen = RefCell::new(None);
        let created = |beside: &Path| {
            *seen.borrow_mut() = Some((mode_of(beside), std::fs::metadata(beside)?.len()));
            Ok(())
        };
        replace_with(&target, b"secret", OWNER_ONLY, &Seams { created: &created, sync_dir: &sync_dir })
            .expect("replace");
        assert_eq!(*seen.borrow(), Some((0o600, 0)), "the file beside, as created: mode and length");
        assert_eq!(mode_of(&target), 0o600);
        assert_eq!(std::fs::read(&target).expect("read"), b"secret");
    }

    /// A failure after the file beside exists and before the rename leaves
    /// the target as it was, and nothing beside it.
    #[test]
    fn the_old_content_survives_a_failure_before_the_rename() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("identity.json");
        std::fs::write(&target, b"old").expect("old");
        let created = |_: &Path| Err(std::io::Error::other("injected"));
        let error = replace_with(&target, b"new", UMASK_DEFAULT, &Seams { created: &created, sync_dir: &sync_dir })
            .expect_err("the injected failure");
        assert_eq!(error.action, "creating");
        assert_eq!(std::fs::read(&target).expect("read"), b"old");
        let left: Vec<_> =
            std::fs::read_dir(dir.path()).expect("dir").map(|e| e.expect("entry").file_name()).collect();
        assert_eq!(left, vec![std::ffi::OsString::from("identity.json")]);
    }

    /// The directory is synced after the rename (the target already holds
    /// the new bytes when it is), and a directory the write created is synced
    /// into its parent.
    #[test]
    fn the_rename_and_a_new_directory_are_synced() {
        let root = tempfile::tempdir().expect("tempdir");
        let dir = root.path().join("trusted");
        let target = dir.join("trust.json");
        let synced = RefCell::new(Vec::new());
        let record = |at: &Path| {
            let holds = std::fs::read(&target).ok();
            synced.borrow_mut().push((at.to_path_buf(), holds));
            sync_dir(at)
        };
        replace_with(&target, b"{}", UMASK_DEFAULT, &Seams { created: &nothing, sync_dir: &record }).expect("replace");
        assert_eq!(*synced.borrow(), vec![(root.path().to_path_buf(), None), (dir.clone(), Some(b"{}".to_vec()))]);
        synced.borrow_mut().clear();
        replace_with(&target, b"[]", UMASK_DEFAULT, &Seams { created: &nothing, sync_dir: &record }).expect("again");
        assert_eq!(
            *synced.borrow(),
            vec![(dir, Some(b"[]".to_vec()))],
            "an existing directory is not synced into its parent"
        );
    }

    /// A private directory and every directory missing on the way to it are
    /// 0700 from creation, each synced into its parent once it exists.
    #[cfg(unix)]
    #[test]
    fn a_private_directory_is_its_owners_alone_and_synced() {
        let root = tempfile::tempdir().expect("tempdir");
        let outer = root.path().join("profiles");
        let dir = outer.join("main");
        let synced = RefCell::new(Vec::new());
        let record = |at: &Path| {
            synced.borrow_mut().push((at.to_path_buf(), mode_of(at)));
            sync_dir(at)
        };
        create_dirs(&dir, OWNER_ONLY_DIR, &Seams { created: &nothing, sync_dir: &record }).expect("create");
        assert_eq!(mode_of(&outer), 0o700);
        assert_eq!(mode_of(&dir), 0o700);
        let root_mode = mode_of(root.path());
        assert_eq!(*synced.borrow(), vec![(outer.clone(), 0o700), (root.path().to_path_buf(), root_mode)]);
        create_private_dir(&dir).expect("again");
        assert_eq!(mode_of(&dir), 0o700);
    }

    /// A directory already there keeps its mode: neither it nor its parent
    /// is touched or synced.
    #[cfg(unix)]
    #[test]
    fn an_existing_directory_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().expect("tempdir");
        let dir = root.path().join("keyring");
        std::fs::create_dir(&dir).expect("dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).expect("chmod");
        let synced = RefCell::new(Vec::new());
        let record = |at: &Path| {
            synced.borrow_mut().push(at.to_path_buf());
            sync_dir(at)
        };
        create_dirs(&dir, OWNER_ONLY_DIR, &Seams { created: &nothing, sync_dir: &record }).expect("create");
        assert_eq!(mode_of(&dir), 0o750);
        assert!(synced.borrow().is_empty(), "nothing created, nothing synced");
        create_private_dir(&dir).expect("public face");
        assert_eq!(mode_of(&dir), 0o750);
    }

    /// A directory made durably for a record gets what a plain create gives it.
    #[cfg(unix)]
    #[test]
    fn a_durable_directory_has_a_plain_creates_mode() {
        let root = tempfile::tempdir().expect("tempdir");
        let plain = root.path().join("plain");
        std::fs::create_dir(&plain).expect("plain");
        let durable = root.path().join("durable").join("inner");
        create_dir_durably(&durable).expect("durable");
        assert_eq!(mode_of(&durable), mode_of(&plain));
        assert_eq!(mode_of(durable.parent().expect("parent")), mode_of(&plain));
    }

    /// A file written with the default mode gets what a plain write gives it.
    #[cfg(unix)]
    #[test]
    fn the_default_mode_is_a_plain_writes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let plain = dir.path().join("plain");
        std::fs::write(&plain, b"x").expect("plain");
        let replaced = dir.path().join("replaced");
        replace_durably(&replaced, b"x", UMASK_DEFAULT).expect("replace");
        assert_eq!(mode_of(&replaced), mode_of(&plain));
    }
}
```

