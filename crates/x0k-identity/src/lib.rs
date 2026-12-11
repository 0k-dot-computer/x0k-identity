//! # Identity Module
//! Decentralized identity management with cryptographic keys, device pairing, and secure storage.
//!
//! ## Overview
//! The identity module provides DID-based identity management with BIP39 seed phrase recovery,
//! multi-device support through device-specific P2P keys, and encrypted storage with async I/O
//! operations for non-blocking identity lifecycle management.
//!
//! ## Architecture
//! Built on cryptographic primitives with async storage operations:
//! - DID derived from Ed25519 signing keys for cryptographic identity proof
//! - Hierarchical key derivation from BIP39 seed phrases for recovery scenarios
//! - Device-specific Iroh secret keys enable P2P networking with identity verification
//! - Encrypted storage abstraction supports various platform security backends
//!
//! ## Key Types
//! - [`Identity`] - Core identity with DID, cryptographic keys, and device networking keys
//! - [`IdentityConfig`] - Configuration for identity creation and storage path
//! - [`IdentityStorage`] - High-level storage abstraction with encrypted backends
//! - [`StoredIdentityData`] - Serializable identity metadata with version support
//!
//! ## Usage Example
//! ```rust,no_run
//! # use x0k_identity::{Identity, IdentityConfig};
//! # use x0k_crypto::SeedPhrase;
//! # async fn example() -> anyhow::Result<()> {
//! // Create new identity with automatic storage
//! let config = IdentityConfig { storage_path: "/path/to/storage".into() };
//! let (identity, seed_phrase) = Identity::create_new(config.clone()).await?;
//!
//! // Recover from backed up seed phrase
//! let seed = SeedPhrase::from_phrase("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")?;
//! let identity = Identity::recover_from_seed(
//!     config.clone(),
//!     &seed,
//!     None,
//! )
//! .await?;
//!
//! // Load existing identity from storage
//! let identity = Identity::load(config).await?;
//! # Ok(())
//! # }
//! ```
//!
//! ## Implementation Notes
//! - Ed25519 signatures provide cryptographic foundation for all identity operations
//! - A `did:key` DID encodes the identity's Ed25519 public key
//! - Password-protected storage encryption with configurable secure storage backends
//! - Integration points with trust mesh for device pairing and contact management

#[cfg(feature = "tokio-fs")]
pub mod approval_seal;
#[cfg(feature = "tokio-fs")]
pub mod device_secret;
#[cfg(feature = "tokio-fs")]
pub mod operations;
#[cfg(feature = "x0k-integration")]
pub mod root_key_succession;

pub use x0k_crypto;
pub use x0k_identity_types;
pub use x0k_user_credential;
#[cfg(feature = "tokio-fs")]
pub mod storage;

#[cfg(feature = "tokio-fs")]
pub use storage::{trust_term_ended, IdentityStorage, StoredIdentityData};

#[cfg(feature = "tokio-fs")]
mod native_identity {

use anyhow::Result;
use iroh_base::SecretKey;
use x0k_crypto::SigningKey;
use x0k_crypto::{
    CryptoSignature, DerivedKeys, Did, KeyLineage, RootScheme, SecureStorageConfig, SeedPhrase,
    SensitiveData,
};
use x0k_identity_types::device_cert::DeviceCertificate;
use x0k_identity_types::succession::{KeyAnchor, KeyHistory, RootPin};
use x0k_identity_types::NodeId;
// rand::rng() returns ThreadRng which implements CryptoRng (infallible)
// OsRng only implements TryCryptoRng in rand 0.9
use tracing::{debug, info};

/// Convert an iroh EndpointId to an x0k_types NodeId.
///
/// Inlined from `x0k_core::types::from_iroh_node_id` to avoid a cycle
/// (x0k-identity cannot depend on x0k-core).
#[inline]
fn from_iroh_node_id(iroh_id: iroh_base::EndpointId) -> NodeId {
    NodeId::from_bytes(*iroh_id.as_bytes())
}

/// Configuration for identity management
#[derive(Debug, Clone)]
pub struct IdentityConfig {
    /// Path to store identity data
    pub storage_path: std::path::PathBuf,
}

/// Represents a user's identity with cryptographic keys
///
/// ## The DID and the device key are two different things
///
/// With one field, the key the seed derived would be the DID, what signed,
/// and what pairing copied onto every new device — so "whose identity is
/// this" and "which machine is writing" would have one answer and no way to
/// tell them apart. `trust-mesh-and-membership` §4 bounds
/// the blast radius of a device compromise to that device, and a single
/// conflated key cannot express that bound at all.
///
/// So this type carries them separately:
///
/// - `did` is the **person** — the operating root's verifying key, whether or
///   not this device holds the key behind it.
/// - [`Self::device_key`] is **this machine** — what signs here, and what a
///   `DeviceCertificate` names.
///
/// On a device that predates the device-key split the two are the same key, and that
/// is a *state* rather than a coincidence: [`Self::operating_root`] is `Some`,
/// the certificate is `None`, and `DeviceRegistry::status` answers
/// `DeviceStatus::Owner` with no fact owed. That is the migration rule
/// expressed in the type — an identity created or recovered from a seed phrase
/// holds the operating root, and nothing about it changes.
///
/// A device admitted under the device-key flow is the other state: it holds a
/// key it made itself, plus the certificate an operating root it has never
/// seen issued saying that key is this DID's. Its
/// [`Self::operating_root`] is `None`, so every derivation that needs the
/// operating root — corpus roots above all — is honestly unavailable rather
/// than silently computed from the wrong parent.
#[derive(Debug, Clone)]
pub struct Identity {
    /// The decentralized identifier (DID)
    pub did: Did,
    /// The **operating root** — the key this DID currently names — when this
    /// device is one that holds it.
    ///
    /// Under x0k's succession model (`x0k:architecture/identity`) this is
    /// deliberately not "the key from the seed": it is the key one step below
    /// the cold rotation root, and the parent of every device key, class key
    /// and corpus root beneath it. For a legacy identity the two coincide,
    /// which is exactly why those identities need no migration.
    ///
    /// `None` on a device admitted under the device-key flow, which by
    /// construction never receives it. That absence is the flow's whole
    /// purpose, so it is modelled rather than faked.
    operating_root: Option<DerivedKeys>,
    /// **This device's** signing key.
    ///
    /// Equal to the operating root exactly when this device holds it. The two
    /// are separate fields rather than one because every caller reaching for a
    /// key means one or the other, and before the split none of them could say
    /// which.
    device_key: DerivedKeys,
    /// The proof that [`Self::device_key`] is this DID's device.
    ///
    /// `None` when the device key *is* the operating root: that key is the
    /// owner by definition, and a certificate over it would be the owner
    /// certifying itself. Every other device carries one and presents it to any
    /// verifier that has not already folded it off the spine.
    device_certificate: Option<DeviceCertificate>,
    /// Which derivation reached the operating root, and how many successions
    /// have moved it. See [`KeyLineage`].
    lineage: KeyLineage,
    /// iroh secret key for P2P networking (device-specific)
    iroh_secret_key: SecretKey,
    /// Storage path where this identity's data is stored
    storage_path: std::path::PathBuf,
}

impl Identity {
    /// Create an identity from loaded components (for storage reconstruction)
    ///
    /// Elevated from `pub(crate)` to `pub` during the Wave 8 extraction of
    /// x0k-identity from x0k-core: downstream x0k-core modules (session,
    /// network::protocols::sync::permissions, operations::fido2_ops) still
    /// construct Identity this way across the new crate boundary.
    ///
    /// `lineage` is explicit rather than defaulted because a wrong answer is
    /// silent and total: reconstruct a legacy identity as `HkdfV1`, or a new
    /// one as `Legacy`, and the DID changes with nothing to notice it. Every
    /// caller knows which it holds — from `identity.json`, from a DID it is
    /// pairing against, or because it is minting the identity right now.
    ///
    /// This is the **operating-root** constructor: the caller is handing over
    /// the key the DID names, so this device's key *is* that key and no
    /// certificate is owed. Every path that reaches an identity through a seed
    /// phrase — creation, recovery, password unlock, FIDO2 — arrives here, and
    /// so does every device that exists today.
    /// [`Self::from_device_credential`] is the other door.
    pub fn from_components(
        did: Did,
        keys: DerivedKeys,
        lineage: KeyLineage,
        iroh_secret_key: SecretKey,
        storage_path: std::path::PathBuf,
    ) -> Self {
        let device_key = DerivedKeys::from_signing_key(keys.signing_key().clone());
        Self {
            did,
            operating_root: Some(keys),
            device_key,
            device_certificate: None,
            lineage,
            iroh_secret_key,
            storage_path,
        }
    }

    /// An identity for a device that holds a **certified device key** and
    /// nothing above it.
    ///
    /// The shape `trust-mesh-and-membership` §4's trusted flow produces: the
    /// admitting device derived `device_key` beneath its operating root,
    /// certified it, and handed both over. The joining device can sign as
    /// itself and prove whose it is; it cannot certify another device, cannot
    /// derive a corpus root, and cannot sign a succession — all three of which
    /// belong to a key it does not have.
    ///
    /// `did` comes from the admitting device rather than from these bytes,
    /// because a device key does not name a person. The certificate is what
    /// ties the two together, and it is stored so a verifier meeting this
    /// device for the first time can be shown the proof rather than asked to
    /// already hold it.
    ///
    /// `lineage` is the *owner's*, not the device's: it says which derivation
    /// reached the operating root that issued this certificate, which is what
    /// a later re-certification beneath a successor has to be judged against.
    pub fn from_device_credential(
        did: Did,
        device_key: SigningKey,
        certificate: DeviceCertificate,
        lineage: KeyLineage,
        iroh_secret_key: SecretKey,
        storage_path: std::path::PathBuf,
    ) -> Self {
        Self {
            did,
            operating_root: None,
            device_key: DerivedKeys::from_signing_key(device_key),
            device_certificate: Some(certificate),
            lineage,
            iroh_secret_key,
            storage_path,
        }
    }

    /// Create a new identity with a fresh seed phrase
    ///
    /// The phrase this returns is the **rotation root** and is returned
    /// exactly once (`x0k auth reveal-seed` is the later second look). A
    /// minted phrase carries the scheme tag, so the identity operates under
    /// [`RootScheme::HkdfV1`] — a key derived from the phrase, never the
    /// phrase's own key — and the phrase can go cold the moment its owner has
    /// written it down.
    pub async fn create_new(config: IdentityConfig) -> Result<(Self, SeedPhrase)> {
        info!("Creating new identity with seed phrase");

        // Generate a new seed phrase
        let seed_phrase = SeedPhrase::generate()?;

        // Derive the operating root beneath it, pinning the rotation root
        let seed = seed_phrase.to_seed("");
        let lineage = KeyLineage::of_seed(RootScheme::of_phrase(&seed_phrase), &seed);
        let keys = DerivedKeys::operating_root_from_seed(&seed, lineage.scheme)?;

        // Generate iroh secret key for P2P networking
        let iroh_secret_key = SecretKey::generate();

        // Create DID from public key
        let did = Did::from_public_key_hex(&hex::encode(keys.signing_public_key()))?;

        let identity = Self::from_components(
            did.clone(),
            keys,
            lineage,
            iroh_secret_key,
            config.storage_path.clone(),
        );

        // Save to storage (wrapped operating root + iroh key; no phrase persisted)
        let storage = crate::storage::IdentityStorage::new(&config.storage_path).await?;
        storage.save_identity(&identity).await?;

        debug!(
            did = %did,
            root_scheme = lineage.scheme.as_str(),
            epoch = lineage.epoch,
            "identity.created"
        );
        Ok((identity, seed_phrase))
    }

    /// Recover an identity from a seed phrase, under the scheme the phrase
    /// names (`RootScheme::of_phrase`).
    pub async fn recover_from_seed(
        config: IdentityConfig,
        seed_phrase: &SeedPhrase,
        passphrase: Option<&str>,
    ) -> Result<Self> {
        let scheme = RootScheme::of_phrase(seed_phrase);
        info!(
            root_scheme = scheme.as_str(),
            "Recovering identity from seed phrase"
        );

        // Derive the operating root from the seed, pinning the rotation root
        let seed = seed_phrase.to_seed(passphrase.unwrap_or(""));
        let lineage = KeyLineage::of_seed(scheme, &seed);
        let keys = DerivedKeys::operating_root_from_seed(&seed, scheme)?;

        // Generate iroh secret key for P2P networking (new device)
        let iroh_secret_key = SecretKey::generate();

        // Create DID from public key
        let did = Did::from_public_key_hex(&hex::encode(keys.signing_public_key()))?;

        let identity = Self::from_components(
            did.clone(),
            keys,
            lineage,
            iroh_secret_key,
            config.storage_path.clone(),
        );

        // Save to storage (wrapped operating root + iroh key; no phrase persisted)
        let storage = crate::storage::IdentityStorage::new(&config.storage_path).await?;
        storage.save_identity(&identity).await?;

        debug!("Recovered identity with DID: {}", did);
        Ok(identity)
    }

    /// The checks [`Self::adopt_device_credential`] makes before anything
    /// reaches disk, as a judgment alone: a joiner that must show its person
    /// whom a credential makes it before adopting asks this first, and the
    /// adoption asks it again. `device_public` is the public half of the key
    /// the certificate must name.
    pub fn check_device_credential(
        did: &Did,
        lineage: KeyLineage,
        owner_history: &KeyHistory,
        device_public: [u8; 32],
        certificate: &DeviceCertificate,
    ) -> Result<()> {
        let did_key = did
            .ed25519_public_key()
            .map_err(|e| anyhow::anyhow!("paired DID {did} does not carry a 32-byte Ed25519 key: {e}"))?;

        let anchor = owner_history.anchor();
        let pinned_here = match lineage.root_pin() {
            RootPin::Legacy => anchor == KeyAnchor::legacy(did_key),
            RootPin::Pinned(rotation_root) => anchor.rotation_root == rotation_root,
            RootPin::Unpinned => true,
        };
        if anchor.genesis_operating_root != did_key || !pinned_here {
            anyhow::bail!("the key history passed for {did} is not anchored on {did} where its lineage pins");
        }
        if owner_history.epoch() < lineage.epoch {
            anyhow::bail!(
                "the key history passed for {did} reaches epoch {}, short of the owner's epoch {}: \
                 the admitter handed over fewer successions than its lineage counts",
                owner_history.epoch(),
                lineage.epoch
            );
        }
        let mut owners_roots = [did_key, anchor.rotation_root, anchor.genesis_operating_root]
            .into_iter()
            .chain(owner_history.accepted().iter().map(|succession| succession.successor));
        if owners_roots.any(|root| root == device_public) {
            anyhow::bail!(
                "pairing delivered the operating root of {did}, not a device key — \
                 a joining device must never receive a key its owner's history names"
            );
        }
        if certificate.device_key != device_public {
            anyhow::bail!("paired certificate names a different device key");
        }
        let now = x0k_identity_types::Timestamp::from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_micros() as u64,
        );
        if !(owner_history.issuer_valid_at(&certificate.issuer_key, certificate.issued_at)
            && owner_history.issuer_valid_at(&certificate.issuer_key, now))
        {
            anyhow::bail!(
                "paired certificate was not issued by a key {did}'s history holds valid \
                 when it was issued and now"
            );
        }
        if !certificate.verify_signature() {
            anyhow::bail!("paired certificate does not verify");
        }
        Ok(())
    }

    /// Adopt the credential an admitting device sent, becoming one of this
    /// DID's devices without ever holding its key.
    ///
    /// The joining half of `trust-mesh-and-membership` §4's trusted flow. The
    /// key is one this device made, and what arrives is a certificate over
    /// its public half; what is stored is exactly that, and nothing that
    /// could act as the owner anywhere else. Compare `Self::recover_from_seed`, which is what
    /// pairing used to be: it hands over the rotation root, from which every
    /// key the owner has ever had falls out.
    ///
    /// `owner_history` is the owner's key history as the caller folded it:
    /// anchored where `lineage` pins the owner's rotation root, over the
    /// successions the admitter handed over. This device has no spine to fold
    /// one from, and this crate reads none. At epoch 0, which is every
    /// identity today, the history is the anchor alone and its only valid
    /// issuer is the key `did` names. The history must be `did`'s, anchored
    /// on the lineage's pin, and reach at least the lineage's epoch, or the
    /// credential is refused before any check below.
    ///
    /// Four things are checked before anything reaches disk, and the first is
    /// the one the whole flow exists for.
    ///
    /// 1. **The key is not an owner's root.** A credential whose key is the
    ///    one `did` names, the rotation root, or any operating root the
    ///    history names is not a device key at all — it is the owner's key
    ///    under a device key's name, and adopting it would silently restore
    ///    exactly the unbounded blast radius §4 is here to bound. This is the
    ///    assertion the oracle falsifies.
    /// 2. The certificate is over *this* key.
    /// 3. Its issuer is a key `owner_history` holds valid both when the
    ///    certificate was issued and now (`KeyHistory::issuer_valid_at`, the
    ///    predecessor rule), as a peer judges a device proof: after a
    ///    succession the successor's certificate is adopted, and the
    ///    predecessor's is refused.
    /// 4. Its signature verifies.
    ///
    /// The class is *in* the certificate and therefore the admitting device's
    /// to assign — `device-pairing`'s rule that class decides
    /// grants, enforced by there being nowhere for a joining device to put a
    /// class of its own.
    #[allow(clippy::too_many_arguments)]
    pub async fn adopt_device_credential(
        config: IdentityConfig,
        did: Did,
        lineage: KeyLineage,
        owner_history: &KeyHistory,
        device_key: SigningKey,
        certificate: DeviceCertificate,
        iroh_secret_key: SecretKey,
        password: &str,
    ) -> Result<Self> {
        Self::check_device_credential(&did, lineage, owner_history, device_key.verifying_key().to_bytes(), &certificate)?;
        let device_public = device_key.verifying_key().to_bytes();

        let identity = Self::from_device_credential(
            did,
            device_key,
            certificate,
            lineage,
            iroh_secret_key,
            config.storage_path.clone(),
        );

        let storage =
            crate::storage::IdentityStorage::new_with_password(&config.storage_path, password).await?;
        storage.save_device_credential(&identity).await?;

        info!(
            did = %identity.did(),
            device_key = %hex::encode(device_public),
            root_scheme = identity.root_scheme().as_str(),
            epoch = identity.epoch(),
            "identity.device_key.adopted"
        );
        Ok(identity)
    }

    /// Check if an identity exists in storage
    pub async fn exists(config: IdentityConfig) -> Result<bool> {
        let storage = crate::storage::IdentityStorage::new(&config.storage_path)
            .await
            .map_err(|e| anyhow::anyhow!("Storage error: {}", e))?;
        Ok(storage.identity_exists().await)
    }

    /// Load an existing identity from storage
    pub async fn load(config: IdentityConfig) -> Result<Option<Self>> {
        let storage = crate::storage::IdentityStorage::new(&config.storage_path)
            .await
            .map_err(|e| anyhow::anyhow!("Storage error: {}", e))?;
        storage
            .load_identity()
            .await
            .map_err(|e| anyhow::anyhow!("Storage error: {}", e))
    }

    /// Load this device's identity the way a **daemon** can — from the
    /// trusted-device enrollment, with no password and no prompt.
    ///
    /// A long-running process has no one to ask for a passphrase, so the only
    /// operating root it can reach is the one trusted-device unlock already
    /// persisted (`identity/trusted/`, mode 0600). `None` means the device is
    /// not enrolled, which is a fact about the device and not a failure: a
    /// daemon that cannot reach the operating root derives no corpus roots and
    /// keeps writing into the legacy namespace, which is where every fact it
    /// has ever written already sits.
    ///
    /// Distinct from [`Self::load`] in two ways that matter to a daemon: it
    /// never decrypts the seed phrase (so the rotation root stays cold, per
    /// `x0k:architecture/identity`), and it never
    /// creates anything.
    pub async fn load_trusted(config: IdentityConfig) -> Result<Option<Self>> {
        let storage = crate::storage::IdentityStorage::new(&config.storage_path)
            .await
            .map_err(|e| anyhow::anyhow!("Storage error: {}", e))?;
        storage
            .load_identity_trusted()
            .await
            .map_err(|e| anyhow::anyhow!("Storage error: {}", e))
    }

    /// Create or load an identity
    pub async fn create_or_load(config: IdentityConfig) -> Result<Self> {
        if let Some(identity) = Self::load(config.clone()).await? {
            info!("Loaded existing identity");
            Ok(identity)
        } else {
            info!("No existing identity found, creating new one");
            let (identity, _seed_phrase) = Self::create_new(config).await?;
            Ok(identity)
        }
    }

    /// Get the iroh NodeId for this identity instance
    pub fn node_id(&self) -> NodeId {
        from_iroh_node_id(self.iroh_secret_key.public())
    }

    /// The key this node signs its entries with: the one whose public half
    /// is [`Self::node_id`], the subspace its entries are written in, so their
    /// author signatures verify. The device key is not it.
    pub fn entry_signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.iroh_secret_key.to_bytes())
    }

    /// Get the device ID for this identity instance (NodeId as string)
    pub fn device_id(&self) -> String {
        self.node_id().to_string()
    }

    /// Get the iroh SecretKey for P2P networking
    pub fn iroh_secret_key(&self) -> &SecretKey {
        &self.iroh_secret_key
    }

    /// Get the DID for this identity
    pub fn did(&self) -> &Did {
        &self.did
    }

    /// This identity's key lineage — which derivation reached its operating
    /// root, and how many successions have moved it.
    pub fn lineage(&self) -> KeyLineage {
        self.lineage
    }

    /// What this identity says of its owner's rotation root: the anchor
    /// this node's history of its owner's key starts from
    /// (`KeyLineage::root_pin`).
    pub fn root_pin(&self) -> x0k_identity_types::succession::RootPin {
        self.lineage.root_pin()
    }

    /// Which derivation takes this identity's seed to its operating root.
    pub fn root_scheme(&self) -> RootScheme {
        self.lineage.scheme
    }

    /// How many successions have moved this identity's operating root.
    /// `0` is genesis, which is every identity that has never rotated.
    pub fn epoch(&self) -> u64 {
        self.lineage.epoch
    }

    /// Sign a message **as this device**.
    ///
    /// The signature is the device key's, which on every device holding the
    /// operating root is byte-for-byte the signature this returned before the
    /// split. On a device admitted under the device-key flow it is that
    /// device's own key, and a verifier reads [`Self::device_certificate`] to
    /// learn whose device that is.
    pub fn sign(&self, message: &[u8]) -> CryptoSignature {
        self.device_key.sign(message)
    }

    /// Verify a signature this device made.
    ///
    /// A self-check against [`Self::device_public_key`], not an ownership
    /// question: whether a *device* key is the owner's is
    /// `DeviceRegistry::status`'s answer and needs facts this type does not
    /// hold.
    pub fn verify(&self, message: &[u8], signature: &CryptoSignature) -> bool {
        self.device_key.verify(message, signature)
    }

    /// The 32 public bytes the **DID** names — the operating root's public
    /// half, whether or not this device holds the secret behind it.
    ///
    /// Read off the DID rather than off a key, which is the whole reason this
    /// exists: a device that does not hold the operating root still knows
    /// exactly which key its person is. Every caller that used to reach for
    /// `signing_public_key()` meaning "the identity's key" means this one.
    pub fn did_public_key(&self) -> Result<[u8; 32]> {
        self.did
            .ed25519_public_key()
            .map_err(|e| anyhow::anyhow!("DID {} does not carry a 32-byte Ed25519 key: {e}", self.did))
    }

    /// Canonical W3C multibase spelling (`did:key:z6Mk…`) of this identity's
    /// genesis DID (`architecture:identity` §7).
    pub fn canonical_did_multibase(&self) -> Result<Did> {
        let key = self.did_public_key()?;
        Ok(Did::from_ed25519_public_key(&key))
    }

    /// Sign a v2 `RotationAnchorStatement` binding this identity's operating
    /// root, classical rotation root, and generation-0 post-quantum
    /// (`SLH-DSA-SHA2-128s`, SHA-256) hash commitment derived from `seed`.
    pub fn v2_rotation_anchor_statement(
        &self,
        seed: &[u8; 64],
    ) -> Result<x0k_identity_types::succession::RotationAnchorStatement> {
        let rotation_root = x0k_crypto::rotation_root(seed);
        let commitment = x0k_crypto::default_genesis_commitment(seed);
        Ok(x0k_identity_types::succession::RotationAnchorStatement::sign_v2(
            // RAW_OPERATING_ROOT_OK: signs the v2 RotationAnchorStatement that anchors the rotation root itself
            self.require_operating_root()?,
            rotation_root.verifying_key().to_bytes(),
            commitment,
        ))
    }

    /// The hex spelling of [`Self::did_public_key`] — the DID's key part,
    /// which is what `identity.json` records and what every DID comparison
    /// already uses.
    pub fn did_public_key_hex(&self) -> &str {
        self.did.key_part()
    }

    /// The 32 public bytes of this device's signing key.
    ///
    /// This is what a certificate names and what a revocation revokes. It is
    /// **not** the DID's key on a device admitted under the device-key flow —
    /// use `did()` for the person and this for the machine.
    pub fn device_public_key(&self) -> [u8; 32] {
        self.device_key.verifying_key().to_bytes()
    }

    /// This device's signing key.
    pub fn device_key(&self) -> &SigningKey {
        self.device_key.signing_key()
    }

    /// This device's signing key as the 32 raw bytes every minting surface
    /// wants.
    ///
    /// Infallible where the old `signing_key_bytes() -> Vec<u8>` forced a
    /// length check at each of its ten call sites, none of which could fail.
    pub fn device_signing_key_bytes(&self) -> [u8; 32] {
        self.device_key.signing_key().to_bytes()
    }

    /// The proof that this device's key is the DID's, when one is owed.
    ///
    /// `None` on a device that holds the operating root: `DeviceRegistry`
    /// answers `DeviceStatus::Owner` for that key off the key history alone,
    /// with no fact on the spine and nothing for the owner to do. That is the
    /// no-migration guarantee, and it is why this is an `Option` rather than a
    /// thing every device must carry.
    pub fn device_certificate(&self) -> Option<&DeviceCertificate> {
        self.device_certificate.as_ref()
    }

    /// Whether this device holds the key its DID names.
    ///
    /// True for every device that exists today and for every identity reached
    /// through a seed phrase; false for one admitted under the device-key
    /// flow. Callers that need the operating root ask
    /// [`Self::operating_root`] and handle `None`; this is for the ones that
    /// only want to *describe* the device.
    pub fn holds_operating_root(&self) -> bool {
        self.operating_root.is_some()
    }

    /// Get the storage path for this identity
    pub fn storage_path(&self) -> &std::path::Path {
        &self.storage_path
    }

    /// This identity's **operating root** — the key its DID currently names,
    /// and the parent every device key, class key and corpus root derives
    /// from (`x0k:architecture/identity`) — when this device holds it.
    ///
    /// For a legacy identity at epoch 0 this is the key the seed phrase has
    /// always produced, which is why nothing built on it needs a migration.
    ///
    /// `None` on a device admitted under the device-key flow. Three jobs
    /// belong to this key and to no other — certifying a device, deriving a
    /// corpus root, signing a succession — and on such a device all three are
    /// unavailable rather than performed with the wrong parent.
    pub fn operating_root(&self) -> Option<&SigningKey> {
        self.operating_root.as_ref().map(|keys| keys.signing_key())
    }

    /// The operating root, or an error naming why this device does not have
    /// it.
    ///
    /// For the callers whose whole job needs the key, so the refusal reads the
    /// same everywhere instead of being spelled out per site.
    /// Return the operating root only after verifying `history` holds no
    /// unanchored candidate rotation root (`row 43`, security 896 T1).
    ///
    /// Every root-act signing site must use this checked accessor (or
    /// `x0k::operating_root()`) instead of calling the raw accessor directly.
    pub fn anchored_operating_root(&self, history: &KeyHistory) -> Result<&SigningKey> {
        history.require_anchored()?;
        // RAW_OPERATING_ROOT_OK: anchored choke-point; history.require_anchored() just passed above
        self.require_operating_root()
    }

    // RAW_OPERATING_ROOT_OK: definition of the raw accessor guarded by raw-operating-root-use
    pub fn require_operating_root(&self) -> Result<&SigningKey> {
        self.operating_root().ok_or_else(|| {
            anyhow::anyhow!(
                "this device holds a certified device key, not the operating root of {}",
                self.did
            )
        })
    }

    /// The root keypair of `corpus_id`, derived from this identity's
    /// **operating root**.
    ///
    /// A daemon needs a corpus root to frame what it writes, and the operating
    /// root is what a node can honestly derive one from. `self.keys` *is* the
    /// operating root (`x0k:architecture/identity`), and for a legacy identity
    /// at epoch 0 it is the same key the seed has always produced. So this
    /// works unchanged for a legacy identity, with no migration and nothing
    /// asked of its owner.
    ///
    /// It is deliberately *not* reachable from a device key. A device-derived
    /// corpus root names a different namespace per device, so one owner's
    /// two machines would hold two corpora that never converge; the derivation
    /// exists to stop exactly that. Device keys live one level below this one
    /// and derive nothing — which since the device-key split is enforced by
    /// this returning an error on a device that holds only one.
    pub fn corpus_root(&self, corpus_id: &str) -> Result<SigningKey> {
        Ok(x0k_crypto::derive_corpus_root(
            // RAW_OPERATING_ROOT_OK: deterministic local corpus-root derivation, not a root-act spine write
            self.require_operating_root()?,
            corpus_id,
        )?)
    }

    /// The namespace id of `corpus_id` under this identity: the 32 public
    /// bytes of [`Self::corpus_root`], which is what the substrate compares.
    pub fn corpus_namespace_bytes(&self, corpus_id: &str) -> Result<[u8; 32]> {
        Ok(self.corpus_root(corpus_id)?.verifying_key().to_bytes())
    }

    /// Get the encrypted seed phrase from storage
    ///
    /// This is used during device pairing to securely transfer the identity
    /// to a new device. The encrypted data can only be decrypted with the correct password.
    pub async fn get_encrypted_seed_phrase(&self) -> Result<Vec<u8>> {
        // Create identity storage to read the encrypted seed
        // We use a dummy password since we're just reading the already-encrypted data
        let secure_config = SecureStorageConfig::Software {
            storage_path: self.storage_path.clone(),
            password: "dummy".to_string(), // Not used for reading encrypted data
        };

        let storage = crate::storage::IdentityStorage::new_with_config(secure_config).await?;

        match storage.get_encrypted_seed_phrase().await {
            Ok(Some(encrypted_data)) => Ok(encrypted_data),
            Ok(None) => Err(anyhow::anyhow!("No encrypted seed phrase found in storage")),
            Err(e) => Err(anyhow::anyhow!(
                "Failed to read encrypted seed phrase: {}",
                e
            )),
        }
    }

    /// Verify that `password` unlocks this identity's stored encrypted key
    /// (`operating_root`, `device_key`, or legacy `seed_phrase`) and matches
    /// this identity's DID.
    pub async fn verify_password(&self, password: &str) -> Result<()> {
        let storage =
            crate::storage::IdentityStorage::new_with_password(&self.storage_path, password)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to open identity storage: {e}"))?;
        let loaded = storage
            .load_identity()
            .await
            .map_err(|e| anyhow::anyhow!("Password verification failed: {e}"))?
            .ok_or_else(|| anyhow::anyhow!("Identity not found in storage"))?;
        if loaded.did() != self.did() {
            anyhow::bail!("Unlocked identity DID does not match active session");
        }
        Ok(())
    }

    /// Get the decrypted seed phrase using the provided password (legacy stores only)
    ///
    /// This method is primarily used for device pairing, where we need to
    /// transfer the seed phrase to a new device. Returns the phrase as
    /// SensitiveData for secure transport.
    pub async fn get_seed_phrase(&self, password: &str) -> Result<SensitiveData> {
        // Create identity storage with the password
        let secure_config = SecureStorageConfig::Software {
            storage_path: self.storage_path.clone(),
            password: password.to_string(),
        };

        let storage = crate::storage::IdentityStorage::new_with_config(secure_config).await?;

        // Load and decrypt the seed phrase
        let seed_phrase = storage
            .load_seed_phrase()
            .await
            .map_err(|e| anyhow::anyhow!("Failed to decrypt seed phrase: {}", e))?;

        // Convert to SensitiveData for secure transport
        let phrase_bytes = seed_phrase.as_phrase().as_bytes().to_vec();
        Ok(SensitiveData::new(phrase_bytes))
    }
}

}

#[cfg(feature = "tokio-fs")]
pub use native_identity::{Identity, IdentityConfig};
