# crypto upgrade — suite-tagged signatures, post-quantum KEMs, and KERI chained pre-rotation

```turtle folio:document
implementation:identity\/crypto-upgrade a x0k:Implementation ;
    x0k:status "draft" ;
    x0k:summary "Explicit suite-tagged signature and KEM identifiers (Ed25519, ES256, ES384, ML-DSA-65, SLH-DSA, HybridEd25519MlDsa65, X25519MlKem768), KERI-style chained hash pre-rotation commitments, and the order-insensitive UpgradeHistory fold." ;
    x0k:concerns "identity", "crypto", "post-quantum", "rotation", "security" ;
    x0k:cites implementation:identity\/identity-types ;
    x0k:implements architecture:identity ;
    folio:tangleCrate "crates/x0k-identity-types" ;
    folio:tangleRoot "src/crypto_upgrade.rs" .
```

Implements `architecture:identity` §7: cryptographic suites upgrade in-protocol
through chained hash pre-rotation (`RotationCommitment`, `CryptoUpgradeFact`,
`UpgradeHistory`), with monotone suite retirement and explicit length-prefixed
suite tags.

<a name="chunk-crypto-upgrade"></a><sub>[`src/crypto_upgrade.rs`](../../crates/x0k-identity-types/src/crypto_upgrade.rs) · `#crypto-upgrade`</sub>

```rust {#crypto-upgrade file="src/crypto_upgrade.rs"}
//! In-protocol cryptographic suite upgrades via chained hash pre-rotation
//! (`architecture:identity` §7).
//!
//! No signature algorithm is assumed permanent. An identity's anchor and every
//! cold upgrade fact carry a 32-byte hash commitment ([`RotationCommitment`])
//! to the *next* cold rotation key (`suite_id || pubkey_len || pubkey`),
//! keeping that next key's public bytes off the wire until the owner uses it
//! to upgrade. When an upgrade fires, the owner reveals the pre-committed key,
//! signs a [`CryptoUpgradeFact`] under that key's suite, binds a fresh
//! `next_rotation_commitment` for the following generation, and may retire one
//! or more compromised suites monotonically while anchoring pre-cutoff history
//! by digest (`frontier_digest`).
//!
//! Because every upgrade binds a fresh commitment, upgrades are perpetual: an
//! identity that migrates from Ed25519 to a post-quantum suite can later
//! migrate again if that newer suite breaks, without losing continuity or
//! re-pairing contacts.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use crate::Timestamp;

/// Domain separator for a rotation commitment preimage.
pub const ROTATION_COMMITMENT_DOMAIN: &[u8] = b"x0k.rotation-commitment.v1\0";

/// Where cryptographic upgrade facts live in each writer's subspace (`identity/upgrade/<generation>`).
pub const UPGRADE_PATH_PREFIX: &[&[u8]] = &[b"identity", b"upgrade"];


/// Domain separator for a [`CryptoUpgradeFact`]'s signed bytes.
pub const CRYPTO_UPGRADE_DOMAIN: &[u8] = b"x0k-crypto-upgrade:v1\0";

/// Maximum public key size accepted on the wire (16 KiB; accommodates
/// classical, ML-DSA, SLH-DSA, and hybrid public keys).
pub const MAX_KEY_BYTES: usize = 16 * 1024;

/// Maximum signature size accepted on the wire (64 KiB; accommodates
/// SLH-DSA, ML-DSA, and hybrid signatures).
pub const MAX_SIG_BYTES: usize = 64 * 1024;

/// Maximum digest size accepted inside a [`RotationCommitment`].
pub const MAX_DIGEST_BYTES: usize = 64;

/// Maximum number of suites retired in a single upgrade fact.
pub const MAX_RETIRED_SUITES: usize = 32;

/// Cryptographic signature suite tag carried on the identity wire.
///
/// Unknown suite identifiers decode cleanly by their length prefix and fail
/// closed during verification (`UpgradeRefusal::UnsupportedSuite`), so an
/// older node never misparses a newer upgrade record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureSuite {
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// ECDSA over NIST P-256 with SHA-256 (COSE -7).
    Es256,
    /// ECDSA over NIST P-384 with SHA-384 (COSE -35).
    Es384,
    /// NIST FIPS 204 ML-DSA-65 (Dilithium3).
    MlDsa65,
    /// NIST FIPS 205 SLH-DSA-SHA2-128s (stateless hash-based, 32-byte pubkey).
    SlhDsaSha2_128s,
    /// Hybrid Ed25519 + ML-DSA-65 composite signature.
    HybridEd25519MlDsa65,
    /// A future or unrecognized suite identifier.
    Unknown(u16),
}

impl SignatureSuite {
    /// Stable 16-bit wire identifier.
    pub const fn code(self) -> u16 {
        match self {
            Self::Ed25519 => 1,
            Self::Es256 => 2,
            Self::Es384 => 3,
            Self::MlDsa65 => 4,
            Self::SlhDsaSha2_128s => 5,
            Self::HybridEd25519MlDsa65 => 6,
            Self::Unknown(code) => code,
        }
    }

    /// Decode a 16-bit wire identifier.
    pub const fn from_code(code: u16) -> Self {
        match code {
            1 => Self::Ed25519,
            2 => Self::Es256,
            3 => Self::Es384,
            4 => Self::MlDsa65,
            5 => Self::SlhDsaSha2_128s,
            6 => Self::HybridEd25519MlDsa65,
            other => Self::Unknown(other),
        }
    }

    /// Canonical display name for known suites.
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::Ed25519 => Some("Ed25519"),
            Self::Es256 => Some("ES256"),
            Self::Es384 => Some("ES384"),
            Self::MlDsa65 => Some("ML-DSA-65"),
            Self::SlhDsaSha2_128s => Some("SLH-DSA-SHA2-128s"),
            Self::HybridEd25519MlDsa65 => Some("Ed25519+ML-DSA-65"),
            Self::Unknown(_) => None,
        }
    }
}

impl PartialOrd for SignatureSuite {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SignatureSuite {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.code().cmp(&other.code())
    }
}

/// Hash algorithm tag for a [`RotationCommitment`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CommitmentHash {
    /// SHA-256 (32 bytes).
    Sha256,
    /// BLAKE3 (32 bytes).
    Blake3,
    /// A future or unrecognized digest algorithm.
    Unknown(u8),
}

impl CommitmentHash {
    pub const fn code(self) -> u8 {
        match self {
            Self::Sha256 => 1,
            Self::Blake3 => 2,
            Self::Unknown(code) => code,
        }
    }

    pub const fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Sha256,
            2 => Self::Blake3,
            other => Self::Unknown(other),
        }
    }

    pub const fn prefix(self) -> Option<&'static str> {
        match self {
            Self::Sha256 => Some("sha256"),
            Self::Blake3 => Some("blake3"),
            Self::Unknown(_) => None,
        }
    }
}


/// Wire-stable identifier for a key encapsulation (KEM) suite used to seal
/// conversation epoch secrets and role credentials against harvest-now-decrypt-later
/// (HNDL) attacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KemSuite {
    /// Classical X25519 ECDH (32-byte public key).
    X25519,
    /// Hybrid X25519 (32 bytes) || NIST FIPS 203 ML-KEM-768 (1,184 bytes) = 1,216 bytes.
    X25519MlKem768,
    /// Unrecognized future KEM suite — handled fail-closed.
    Unknown(u16),
}

/// Byte length of an X25519 public key.
pub const X25519_PK_LEN: usize = 32;
/// Byte length of a NIST FIPS 203 ML-KEM-768 encapsulation key.
pub const ML_KEM_768_EK_LEN: usize = 1184;
/// Byte length of a hybrid X25519 || ML-KEM-768 public key.
pub const HYBRID_X25519_ML_KEM_768_PK_LEN: usize = X25519_PK_LEN + ML_KEM_768_EK_LEN;

impl KemSuite {
    /// Stable 16-bit wire identifier.
    pub const fn code(self) -> u16 {
        match self {
            Self::X25519 => 1,
            Self::X25519MlKem768 => 2,
            Self::Unknown(code) => code,
        }
    }

    /// Decode a 16-bit wire identifier.
    pub const fn from_code(code: u16) -> Self {
        match code {
            1 => Self::X25519,
            2 => Self::X25519MlKem768,
            other => Self::Unknown(other),
        }
    }

    /// Expected canonical public-key byte length for known suites.
    pub const fn public_key_len(self) -> Option<usize> {
        match self {
            Self::X25519 => Some(X25519_PK_LEN),
            Self::X25519MlKem768 => Some(HYBRID_X25519_ML_KEM_768_PK_LEN),
            Self::Unknown(_) => None,
        }
    }

    /// Whether this KEM suite defends against harvest-now-decrypt-later quantum attacks.
    pub const fn is_post_quantum(self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }
}

/// A suite-tagged KEM public key (`suite: u16_be || len: u16_be || bytes`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TaggedKemPublicKey {
    pub suite: KemSuite,
    pub bytes: Vec<u8>,
}

impl TaggedKemPublicKey {
    /// Wrap a legacy 32-byte X25519 public key.
    pub fn x25519(key: [u8; 32]) -> Self {
        Self { suite: KemSuite::X25519, bytes: key.to_vec() }
    }

    /// Wrap a hybrid X25519 (32 B) || ML-KEM-768 (1,184 B) public key.
    pub fn x25519_ml_kem_768(x25519_pk: [u8; 32], ml_kem_768_ek: &[u8]) -> Option<Self> {
        if ml_kem_768_ek.len() != ML_KEM_768_EK_LEN {
            return None;
        }
        let mut bytes = Vec::with_capacity(HYBRID_X25519_ML_KEM_768_PK_LEN);
        bytes.extend_from_slice(&x25519_pk);
        bytes.extend_from_slice(ml_kem_768_ek);
        Some(Self { suite: KemSuite::X25519MlKem768, bytes })
    }

    /// Extract the 32-byte X25519 public key component (present in both `X25519`
    /// and as the leading 32 bytes of `X25519MlKem768`).
    pub fn x25519_component(&self) -> Option<[u8; 32]> {
        match self.suite {
            KemSuite::X25519 if self.bytes.len() == X25519_PK_LEN => self.bytes.as_slice().try_into().ok(),
            KemSuite::X25519MlKem768 if self.bytes.len() == HYBRID_X25519_ML_KEM_768_PK_LEN => {
                self.bytes[..X25519_PK_LEN].try_into().ok()
            }
            _ => None,
        }
    }

    /// Extract the 1,184-byte ML-KEM-768 encapsulation key when present.
    pub fn ml_kem_768_component(&self) -> Option<&[u8]> {
        match self.suite {
            KemSuite::X25519MlKem768 if self.bytes.len() == HYBRID_X25519_ML_KEM_768_PK_LEN => {
                Some(&self.bytes[X25519_PK_LEN..])
            }
            _ => None,
        }
    }

    /// Whether the byte length matches the declared known suite (unknown suites are allowed
    /// as opaque bytes up to 64 KiB for forward parsing, rejected at encapsulation time).
    pub fn has_valid_length(&self) -> bool {
        match self.suite.public_key_len() {
            Some(expected) => self.bytes.len() == expected,
            None => !self.bytes.is_empty() && self.bytes.len() <= u16::MAX as usize,
        }
    }

    /// Canonical wire encoding: `suite: u16_be || len: u16_be || bytes`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.bytes.len());
        out.extend_from_slice(&self.suite.code().to_be_bytes());
        out.extend_from_slice(&(self.bytes.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Decode a canonical wire encoding, refusing truncated or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 4 {
            return None;
        }
        let suite = KemSuite::from_code(u16::from_be_bytes([bytes[0], bytes[1]]));
        let len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        if bytes.len() != 4 + len {
            return None;
        }
        let key = Self { suite, bytes: bytes[4..].to_vec() };
        key.has_valid_length().then_some(key)
    }
}

/// A suite-tagged, length-prefixed public key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TaggedPublicKey {
    pub suite: SignatureSuite,
    pub bytes: Vec<u8>,
}

impl TaggedPublicKey {
    /// Build a tagged Ed25519 public key from 32 raw bytes.
    pub fn ed25519(bytes: [u8; 32]) -> Self {
        Self { suite: SignatureSuite::Ed25519, bytes: bytes.to_vec() }
    }

    /// Build a tagged key for any suite. Refuses empty or oversized keys.
    pub fn new(suite: SignatureSuite, bytes: Vec<u8>) -> Result<Self, UpgradeEncodingError> {
        if bytes.is_empty() || bytes.len() > MAX_KEY_BYTES {
            return Err(UpgradeEncodingError::BadKeyLength);
        }
        Ok(Self { suite, bytes })
    }

    /// Canonical wire encoding: `u16_be(suite) || u32_be(len) || bytes`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + 4 + self.bytes.len());
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.suite.code().to_be_bytes());
        out.extend_from_slice(&(self.bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.bytes);
    }

    pub fn decode_from(rest: &mut &[u8]) -> Result<Self, UpgradeEncodingError> {
        let suite_code = u16::from_be_bytes(UpgradeWireCursor::fixed::<2>(rest)?);
        let len = u32::from_be_bytes(UpgradeWireCursor::fixed::<4>(rest)?) as usize;
        if len == 0 || len > MAX_KEY_BYTES {
            return Err(UpgradeEncodingError::BadKeyLength);
        }
        let bytes = UpgradeWireCursor::slice(rest, len)?.to_vec();
        Ok(Self { suite: SignatureSuite::from_code(suite_code), bytes })
    }
}

/// A suite-tagged, length-prefixed cryptographic signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TaggedSignature {
    pub suite: SignatureSuite,
    pub bytes: Vec<u8>,
}

impl TaggedSignature {
    /// Build a tagged Ed25519 signature from 64 raw bytes.
    pub fn ed25519(bytes: [u8; 64]) -> Self {
        Self { suite: SignatureSuite::Ed25519, bytes: bytes.to_vec() }
    }

    /// Build a tagged signature for any suite. Refuses empty or oversized bytes.
    pub fn new(suite: SignatureSuite, bytes: Vec<u8>) -> Result<Self, UpgradeEncodingError> {
        if bytes.is_empty() || bytes.len() > MAX_SIG_BYTES {
            return Err(UpgradeEncodingError::BadSignatureLength);
        }
        Ok(Self { suite, bytes })
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.suite.code().to_be_bytes());
        out.extend_from_slice(&(self.bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.bytes);
    }

    pub fn decode_from(rest: &mut &[u8]) -> Result<Self, UpgradeEncodingError> {
        let suite_code = u16::from_be_bytes(UpgradeWireCursor::fixed::<2>(rest)?);
        let len = u32::from_be_bytes(UpgradeWireCursor::fixed::<4>(rest)?) as usize;
        if len == 0 || len > MAX_SIG_BYTES {
            return Err(UpgradeEncodingError::BadSignatureLength);
        }
        let bytes = UpgradeWireCursor::slice(rest, len)?.to_vec();
        Ok(Self { suite: SignatureSuite::from_code(suite_code), bytes })
    }
}

/// Hash commitment to the next cold rotation key (`architecture:identity` §7).
///
/// The committed public key stays off the wire until the owner reveals it in a
/// [`CryptoUpgradeFact`], protecting the next rotation root by hash preimage
/// resistance even if the currently active signature suite breaks.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RotationCommitment {
    pub hash: CommitmentHash,
    pub digest: Vec<u8>,
}

impl RotationCommitment {
    /// Compute the domain-separated commitment for `key` under `hash`.
    pub fn of_key(key: &TaggedPublicKey, hash: CommitmentHash) -> Result<Self, UpgradeRefusal> {
        let mut preimage = Vec::with_capacity(ROTATION_COMMITMENT_DOMAIN.len() + 6 + key.bytes.len());
        preimage.extend_from_slice(ROTATION_COMMITMENT_DOMAIN);
        key.encode_into(&mut preimage);
        let digest = match hash {
            CommitmentHash::Sha256 => Sha256::digest(&preimage).to_vec(),
            CommitmentHash::Blake3 => blake3::hash(&preimage).as_bytes().to_vec(),
            other => return Err(UpgradeRefusal::UnsupportedHash(other)),
        };
        Ok(Self { hash, digest })
    }

    /// Check whether `key` is the preimage committed by `self`.
    pub fn matches(&self, key: &TaggedPublicKey) -> Result<bool, UpgradeRefusal> {
        let expected = Self::of_key(key, self.hash)?;
        Ok(constant_time_eq(&self.digest, &expected.digest))
    }

    /// Canonical wire encoding: `u8(hash) || u16_be(len) || digest`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + 2 + self.digest.len());
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.hash.code());
        out.extend_from_slice(&(self.digest.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.digest);
    }

    pub fn decode_from(rest: &mut &[u8]) -> Result<Self, UpgradeEncodingError> {
        let hash_code = UpgradeWireCursor::fixed::<1>(rest)?[0];
        let len = u16::from_be_bytes(UpgradeWireCursor::fixed::<2>(rest)?) as usize;
        if len == 0 || len > MAX_DIGEST_BYTES {
            return Err(UpgradeEncodingError::BadDigestLength);
        }
        let digest = UpgradeWireCursor::slice(rest, len)?.to_vec();
        Ok(Self { hash: CommitmentHash::from_code(hash_code), digest })
    }

    /// Format as `"sha256:<hex>"` or `"blake3:<hex>"` for records and APIs.
    pub fn to_prefixed_string(&self) -> Option<String> {
        let prefix = self.hash.prefix()?;
        Some(format!("{prefix}:{}", hex::encode(&self.digest)))
    }

    /// Parse `"sha256:<hex>"` or `"blake3:<hex>"`.
    pub fn from_prefixed_string(s: &str) -> Result<Self, UpgradeEncodingError> {
        let (prefix, hex_part) = s.split_once(':').ok_or(UpgradeEncodingError::BadCommitmentString)?;
        let hash = match prefix {
            "sha256" => CommitmentHash::Sha256,
            "blake3" => CommitmentHash::Blake3,
            _ => return Err(UpgradeEncodingError::BadCommitmentString),
        };
        let digest = hex::decode(hex_part).map_err(|_| UpgradeEncodingError::BadCommitmentString)?;
        if digest.len() != 32 {
            return Err(UpgradeEncodingError::BadDigestLength);
        }
        Ok(Self { hash, digest })
    }
}

/// Errors decoding an upgrade fact or commitment off the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UpgradeEncodingError {
    #[error("upgrade payload ended early")]
    BadLength,
    #[error("upgrade payload does not carry the x0k-crypto-upgrade:v1 domain")]
    BadDomain,
    #[error("tagged public key length is empty or exceeds {MAX_KEY_BYTES} bytes")]
    BadKeyLength,
    #[error("tagged signature length is empty or exceeds {MAX_SIG_BYTES} bytes")]
    BadSignatureLength,
    #[error("commitment digest length is empty or exceeds {MAX_DIGEST_BYTES} bytes")]
    BadDigestLength,
    #[error("upgrade fact is not canonical: generation 0, unsorted/duplicate retire_suites, bad option tag, or trailing bytes")]
    NotCanonical,
    #[error("commitment string must be 'sha256:<64-hex>' or 'blake3:<64-hex>'")]
    BadCommitmentString,
}

/// Why an upgrade fact was refused by the fold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UpgradeRefusal {
    #[error("revealed rotation key does not match the pinned commitment")]
    CommitmentMismatch,
    #[error("signature suite {0:?} has already been retired by an earlier upgrade")]
    SuiteRetired(SignatureSuite),
    #[error("signature suite {sig:?} does not match revealed key suite {key:?}")]
    SuiteMismatch { key: SignatureSuite, sig: SignatureSuite },
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("verifier does not support signature suite {0:?}")]
    UnsupportedSuite(SignatureSuite),
    #[error("verifier does not support commitment hash {0:?}")]
    UnsupportedHash(CommitmentHash),
}

/// Pluggable signature verifier for [`UpgradeHistory::fold`].
///
/// Keeping verification behind a small trait lets `x0k-entry-types` stay
/// pure-Rust and wasm-clean while hosts plug in `ES384`, `ML-DSA-65`,
/// `SLH-DSA-SHA2-128s`, hybrids, or future suites without altering wire format
/// or fold semantics.
pub trait SuiteVerifier {
    fn verify(
        &self,
        key: &TaggedPublicKey,
        message: &[u8],
        signature: &TaggedSignature,
    ) -> Result<bool, UpgradeRefusal>;
}

/// Built-in verifier supporting Ed25519 natively and failing closed on every
/// other suite.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultSuiteVerifier;

impl SuiteVerifier for DefaultSuiteVerifier {
    fn verify(
        &self,
        key: &TaggedPublicKey,
        message: &[u8],
        signature: &TaggedSignature,
    ) -> Result<bool, UpgradeRefusal> {
        if key.suite != signature.suite {
            return Err(UpgradeRefusal::SuiteMismatch { key: key.suite, sig: signature.suite });
        }
        match key.suite {
            SignatureSuite::Ed25519 => {
                let Ok(pk_bytes) = <[u8; 32]>::try_from(key.bytes.as_slice()) else {
                    return Ok(false);
                };
                let Ok(sig_bytes) = <[u8; 64]>::try_from(signature.bytes.as_slice()) else {
                    return Ok(false);
                };
                let Ok(vk) = VerifyingKey::from_bytes(&pk_bytes) else {
                    return Ok(false);
                };
                if vk.is_weak() {
                    return Ok(false);
                }
                Ok(vk.verify_strict(message, &Signature::from_bytes(&sig_bytes)).is_ok())
            }
            other => Err(UpgradeRefusal::UnsupportedSuite(other)),
        }
    }
}

/// A self-renewing cryptographic upgrade fact (`architecture:identity` §7).
///
/// Reveals the pre-committed cold rotation key for `generation`, commits a
/// fresh `next_rotation_commitment` for `generation + 1`, optionally installs
/// a new suite-agile operating root, optionally retires compromised suites
/// monotonically, and optionally hash-anchors the pre-cutoff history frontier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoUpgradeFact {
    /// Monotonic upgrade generation, starting at 1.
    pub generation: u64,
    /// When the upgrade takes effect on the spine.
    pub valid_time: Timestamp,
    /// The cold rotation key whose hash matched the previously pinned commitment.
    pub revealed_rotation_key: TaggedPublicKey,
    /// Hash commitment to the *next* cold rotation key (`generation + 1`).
    pub next_rotation_commitment: RotationCommitment,
    /// Optional replacement operating root under any (possibly new) suite.
    pub new_operating_root: Option<TaggedPublicKey>,
    /// Suites retired monotonically from this generation forward (strictly ascending).
    pub retire_suites: Vec<SignatureSuite>,
    /// Optional 32-byte digest anchoring the identity's pre-cutoff history frontier.
    pub frontier_digest: Option<[u8; 32]>,
    /// Signature by `revealed_rotation_key` over [`Self::signed_bytes`].
    pub signature: TaggedSignature,
}

impl CryptoUpgradeFact {
    /// Construct and sign an upgrade fact using an arbitrary signing closure
    /// (works for Ed25519, ES384, ML-DSA, SLH-DSA, hybrids, or hardware signers).
    pub fn sign_with<F>(
        generation: u64,
        valid_time: Timestamp,
        revealed_rotation_key: TaggedPublicKey,
        next_rotation_commitment: RotationCommitment,
        new_operating_root: Option<TaggedPublicKey>,
        mut retire_suites: Vec<SignatureSuite>,
        frontier_digest: Option<[u8; 32]>,
        sign: F,
    ) -> Result<Self, UpgradeEncodingError>
    where
        F: FnOnce(&[u8]) -> Result<TaggedSignature, UpgradeEncodingError>,
    {
        if generation == 0 || retire_suites.len() > MAX_RETIRED_SUITES {
            return Err(UpgradeEncodingError::NotCanonical);
        }
        retire_suites.sort();
        retire_suites.dedup();
        let placeholder = TaggedSignature {
            suite: revealed_rotation_key.suite,
            bytes: vec![0u8; 1],
        };
        let mut fact = Self {
            generation,
            valid_time,
            revealed_rotation_key,
            next_rotation_commitment,
            new_operating_root,
            retire_suites,
            frontier_digest,
            signature: placeholder,
        };
        let to_sign = fact.signed_bytes();
        fact.signature = sign(&to_sign)?;
        Ok(fact)
    }

    /// Convenience constructor for signing an upgrade fact with an Ed25519 key.
    pub fn sign_ed25519(
        signing_key: &SigningKey,
        generation: u64,
        valid_time: Timestamp,
        next_rotation_commitment: RotationCommitment,
        new_operating_root: Option<TaggedPublicKey>,
        retire_suites: Vec<SignatureSuite>,
        frontier_digest: Option<[u8; 32]>,
    ) -> Result<Self, UpgradeEncodingError> {
        let revealed = TaggedPublicKey::ed25519(signing_key.verifying_key().to_bytes());
        Self::sign_with(
            generation,
            valid_time,
            revealed,
            next_rotation_commitment,
            new_operating_root,
            retire_suites,
            frontier_digest,
            |msg| Ok(TaggedSignature::ed25519(signing_key.sign(msg).to_bytes())),
        )
    }

    /// Canonical injective bytes signed by `revealed_rotation_key`.
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut out = CRYPTO_UPGRADE_DOMAIN.to_vec();
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&u64::from(self.valid_time).to_le_bytes());
        self.revealed_rotation_key.encode_into(&mut out);
        self.next_rotation_commitment.encode_into(&mut out);
        match &self.new_operating_root {
            Some(key) => {
                out.push(1);
                key.encode_into(&mut out);
            }
            None => out.push(0),
        }
        out.push(self.retire_suites.len() as u8);
        for suite in &self.retire_suites {
            out.extend_from_slice(&suite.code().to_be_bytes());
        }
        match &self.frontier_digest {
            Some(digest) => {
                out.push(1);
                out.extend_from_slice(digest);
            }
            None => out.push(0),
        }
        out
    }

    /// Canonical payload bytes: `signed_bytes() || signature`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signed_bytes();
        self.signature.encode_into(&mut out);
        out
    }

    /// Decode a canonical [`CryptoUpgradeFact`] off the wire. Does not verify
    /// the signature or commitment; [`UpgradeHistory::fold`] does.
    pub fn decode(bytes: &[u8]) -> Result<Self, UpgradeEncodingError> {
        if !bytes.starts_with(CRYPTO_UPGRADE_DOMAIN) {
            return Err(UpgradeEncodingError::BadDomain);
        }
        let mut rest = &bytes[CRYPTO_UPGRADE_DOMAIN.len()..];
        let generation = u64::from_le_bytes(UpgradeWireCursor::fixed::<8>(&mut rest)?);
        if generation == 0 {
            return Err(UpgradeEncodingError::NotCanonical);
        }
        let valid_time = Timestamp::from(u64::from_le_bytes(UpgradeWireCursor::fixed::<8>(&mut rest)?));
        let revealed_rotation_key = TaggedPublicKey::decode_from(&mut rest)?;
        let next_rotation_commitment = RotationCommitment::decode_from(&mut rest)?;
        let new_operating_root = match UpgradeWireCursor::fixed::<1>(&mut rest)?[0] {
            0 => None,
            1 => Some(TaggedPublicKey::decode_from(&mut rest)?),
            _ => return Err(UpgradeEncodingError::NotCanonical),
        };
        let retire_count = UpgradeWireCursor::fixed::<1>(&mut rest)?[0] as usize;
        if retire_count > MAX_RETIRED_SUITES {
            return Err(UpgradeEncodingError::NotCanonical);
        }
        let mut retire_suites = Vec::with_capacity(retire_count);
        for _ in 0..retire_count {
            retire_suites.push(SignatureSuite::from_code(u16::from_be_bytes(UpgradeWireCursor::fixed::<2>(&mut rest)?)));
        }
        if !retire_suites.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(UpgradeEncodingError::NotCanonical);
        }
        let frontier_digest = match UpgradeWireCursor::fixed::<1>(&mut rest)?[0] {
            0 => None,
            1 => Some(UpgradeWireCursor::fixed::<32>(&mut rest)?),
            _ => return Err(UpgradeEncodingError::NotCanonical),
        };
        let signature = TaggedSignature::decode_from(&mut rest)?;
        if !rest.is_empty() {
            return Err(UpgradeEncodingError::NotCanonical);
        }
        let fact = Self {
            generation,
            valid_time,
            revealed_rotation_key,
            next_rotation_commitment,
            new_operating_root,
            retire_suites,
            frontier_digest,
            signature,
        };
        if fact.encode() != bytes {
            return Err(UpgradeEncodingError::NotCanonical);
        }
        Ok(fact)
    }
}

/// Pure deterministic, order-insensitive fold over an identity's chained
/// pre-rotation upgrade facts (`architecture:identity` §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeHistory {
    initial_commitment: RotationCommitment,
    pinned_commitment: RotationCommitment,
    accepted: Vec<CryptoUpgradeFact>,
    retired_suites: BTreeSet<SignatureSuite>,
    active_operating_root: Option<TaggedPublicKey>,
    frontier_anchors: Vec<(u64, [u8; 32])>,
    refusals: Vec<(u64, UpgradeRefusal)>,
}

impl UpgradeHistory {
    /// Fold observed `facts` starting from `initial_commitment` (pinned from a
    /// v2 rotation anchor statement).
    pub fn fold(
        initial_commitment: RotationCommitment,
        facts: &[CryptoUpgradeFact],
        verifier: &dyn SuiteVerifier,
    ) -> Self {
        let mut by_generation: BTreeMap<u64, Vec<&CryptoUpgradeFact>> = BTreeMap::new();
        for fact in facts {
            by_generation.entry(fact.generation).or_default().push(fact);
        }

        let mut pinned_commitment = initial_commitment.clone();
        let mut accepted = Vec::new();
        let mut retired_suites = BTreeSet::new();
        let mut active_operating_root = None;
        let mut frontier_anchors = Vec::new();
        let mut refusals = Vec::new();

        let mut next_gen = 1u64;
        while let Some(candidates) = by_generation.get(&next_gen) {
            let mut valid: Vec<([u8; 32], &CryptoUpgradeFact)> = Vec::new();
            for &fact in candidates {
                match verify_candidate(fact, &pinned_commitment, &retired_suites, verifier) {
                    Ok(()) => {
                        let id: [u8; 32] = Sha256::digest(fact.encode()).into();
                        valid.push((id, fact));
                    }
                    Err(reason) => refusals.push((next_gen, reason)),
                }
            }
            if valid.is_empty() {
                break;
            }
            // Deterministic, order-insensitive tiebreak if two valid facts
            // exist at the same generation.
            valid.sort_by_key(|(id, _)| *id);
            let winner = valid[0].1.clone();
            pinned_commitment = winner.next_rotation_commitment.clone();
            for suite in &winner.retire_suites {
                retired_suites.insert(*suite);
            }
            if let Some(root) = &winner.new_operating_root {
                active_operating_root = Some(root.clone());
            }
            if let Some(digest) = winner.frontier_digest {
                frontier_anchors.push((next_gen, digest));
            }
            accepted.push(winner);
            next_gen += 1;
        }

        Self {
            initial_commitment,
            pinned_commitment,
            accepted,
            retired_suites,
            active_operating_root,
            frontier_anchors,
            refusals,
        }
    }

    pub fn initial_commitment(&self) -> &RotationCommitment {
        &self.initial_commitment
    }

    /// Current pinned commitment that the next upgrade (`generation() + 1`)
    /// must satisfy.
    pub fn pinned_commitment(&self) -> &RotationCommitment {
        &self.pinned_commitment
    }

    /// Number of accepted cryptographic upgrades (0 at genesis).
    pub fn generation(&self) -> u64 {
        self.accepted.len() as u64
    }

    /// Accepted upgrade facts in generation order (`1..=generation()`).
    pub fn accepted(&self) -> &[CryptoUpgradeFact] {
        &self.accepted
    }

    /// The latest revealed cold rotation key, once at least one upgrade landed.
    pub fn active_rotation_key(&self) -> Option<&TaggedPublicKey> {
        self.accepted.last().map(|fact| &fact.revealed_rotation_key)
    }

    /// The latest suite-agile operating root installed by an upgrade, if any.
    pub fn active_operating_root(&self) -> Option<&TaggedPublicKey> {
        self.active_operating_root.as_ref()
    }

    /// Whether `suite` has been retired by an accepted upgrade.
    pub fn is_suite_retired(&self, suite: SignatureSuite) -> bool {
        self.retired_suites.contains(&suite)
    }

    /// All monotonically retired suites.
    pub fn retired_suites(&self) -> &BTreeSet<SignatureSuite> {
        &self.retired_suites
    }

    /// Recorded `(generation, frontier_digest)` history anchors.
    pub fn frontier_anchors(&self) -> &[(u64, [u8; 32])] {
        &self.frontier_anchors
    }

    /// Refusals observed while evaluating candidates during fold.
    pub fn refusals(&self) -> &[(u64, UpgradeRefusal)] {
        &self.refusals
    }
}

fn verify_candidate(
    fact: &CryptoUpgradeFact,
    pinned: &RotationCommitment,
    retired_suites: &BTreeSet<SignatureSuite>,
    verifier: &dyn SuiteVerifier,
) -> Result<(), UpgradeRefusal> {
    if retired_suites.contains(&fact.revealed_rotation_key.suite) {
        return Err(UpgradeRefusal::SuiteRetired(fact.revealed_rotation_key.suite));
    }
    if fact.signature.suite != fact.revealed_rotation_key.suite {
        return Err(UpgradeRefusal::SuiteMismatch {
            key: fact.revealed_rotation_key.suite,
            sig: fact.signature.suite,
        });
    }
    if !pinned.matches(&fact.revealed_rotation_key)? {
        return Err(UpgradeRefusal::CommitmentMismatch);
    }
    let ok = verifier.verify(&fact.revealed_rotation_key, &fact.signed_bytes(), &fact.signature)?;
    if !ok {
        return Err(UpgradeRefusal::InvalidSignature);
    }
    Ok(())
}

struct UpgradeWireCursor;

impl UpgradeWireCursor {
    fn fixed<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], UpgradeEncodingError> {
        let current: &[u8] = *rest;
        let (head, tail) = current.split_first_chunk::<N>().ok_or(UpgradeEncodingError::BadLength)?;
        *rest = tail;
        Ok(*head)
    }

    fn slice<'a>(rest: &mut &'a [u8], len: usize) -> Result<&'a [u8], UpgradeEncodingError> {
        if rest.len() < len {
            return Err(UpgradeEncodingError::BadLength);
        }
        let (head, tail) = rest.split_at(len);
        *rest = tail;
        Ok(head)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test verifier that verifies Ed25519 natively and simulates future suites
    /// (ML-DSA-65, SLH-DSA-SHA2-128s, and a hypothetical Unknown(99) 2035 suite)
    /// using deterministic keyed BLAKE3 MACs as stand-in signatures so we can
    /// test multi-generation crypto upgrades end-to-end without waiting on
    /// external C/PQ crates in the wasm-clean core.
    struct MultiSuiteTestVerifier;

    fn mock_sign(suite: SignatureSuite, secret: &[u8; 32], message: &[u8]) -> TaggedSignature {
        let mut hasher = blake3::Hasher::new_keyed(secret);
        hasher.update(&suite.code().to_be_bytes());
        hasher.update(message);
        TaggedSignature { suite, bytes: hasher.finalize().as_bytes().to_vec() }
    }

    fn mock_pubkey(suite: SignatureSuite, secret: &[u8; 32]) -> TaggedPublicKey {
        // Test-only: embed secret hash + secret tag so verifier can check mock sigs.
        let mut bytes = Vec::with_capacity(64);
        bytes.extend_from_slice(blake3::hash(secret).as_bytes());
        bytes.extend_from_slice(secret);
        TaggedPublicKey { suite, bytes }
    }

    impl SuiteVerifier for MultiSuiteTestVerifier {
        fn verify(
            &self,
            key: &TaggedPublicKey,
            message: &[u8],
            signature: &TaggedSignature,
        ) -> Result<bool, UpgradeRefusal> {
            if key.suite == SignatureSuite::Ed25519 {
                return DefaultSuiteVerifier.verify(key, message, signature);
            }
            if key.suite != signature.suite {
                return Err(UpgradeRefusal::SuiteMismatch { key: key.suite, sig: signature.suite });
            }
            if key.bytes.len() != 64 {
                return Ok(false);
            }
            let secret: [u8; 32] = key.bytes[32..64].try_into().unwrap();
            let expected = mock_sign(key.suite, &secret, message);
            Ok(constant_time_eq(&expected.bytes, &signature.bytes))
        }
    }

    /// Claim (`architecture:identity` §7): An identity upgrades perpetually
    /// across multiple cryptographic generations — even when an earlier
    /// post-quantum suite itself is later retired — while advancing the pinned
    /// commitment, preserving pre-cutoff frontier digests, and rejecting
    /// forgeries under retired suites or uncommitted keys.
    #[test]
    fn perpetual_multi_generation_crypto_upgrade_retires_suites_and_advances_pin() {
        // Generation 1 pre-committed key: ML-DSA-65 (replaces Ed25519)
        let gen1_secret = [0x11u8; 32];
        let gen1_key = mock_pubkey(SignatureSuite::MlDsa65, &gen1_secret);
        let commit_1 = RotationCommitment::of_key(&gen1_key, CommitmentHash::Sha256).unwrap();

        // Generation 2 pre-committed key: SLH-DSA-SHA2-128s (replaces ML-DSA-65 if lattices break!)
        let gen2_secret = [0x22u8; 32];
        let gen2_key = mock_pubkey(SignatureSuite::SlhDsaSha2_128s, &gen2_secret);
        let commit_2 = RotationCommitment::of_key(&gen2_key, CommitmentHash::Blake3).unwrap();

        // Generation 3 pre-committed key: hypothetical future suite 99 (replaces SLH-DSA)
        let gen3_secret = [0x33u8; 32];
        let gen3_key = mock_pubkey(SignatureSuite::Unknown(99), &gen3_secret);
        let commit_3 = RotationCommitment::of_key(&gen3_key, CommitmentHash::Sha256).unwrap();

        let frontier_before_pq = [0xAAu8; 32];
        let frontier_before_hash = [0xBBu8; 32];

        // Upgrade 1: reveal ML-DSA-65 key, retire Ed25519 + ES256, commit SLH-DSA-128s.
        let upgrade_1 = CryptoUpgradeFact::sign_with(
            1,
            Timestamp::from(1_000_000u64),
            gen1_key.clone(),
            commit_2.clone(),
            Some(gen1_key.clone()),
            vec![SignatureSuite::Ed25519, SignatureSuite::Es256],
            Some(frontier_before_pq),
            |msg| Ok(mock_sign(SignatureSuite::MlDsa65, &gen1_secret, msg)),
        )
        .unwrap();

        // Upgrade 2: ML-DSA-65 itself is now suspected weak! Reveal SLH-DSA-128s,
        // retire ML-DSA-65, and pre-commit future suite 99.
        let upgrade_2 = CryptoUpgradeFact::sign_with(
            2,
            Timestamp::from(2_000_000u64),
            gen2_key.clone(),
            commit_3.clone(),
            Some(gen2_key.clone()),
            vec![SignatureSuite::MlDsa65],
            Some(frontier_before_hash),
            |msg| Ok(mock_sign(SignatureSuite::SlhDsaSha2_128s, &gen2_secret, msg)),
        )
        .unwrap();

        // Wire round-trip check for both upgrade facts (including unknown suite inside commitment).
        let decoded_1 = CryptoUpgradeFact::decode(&upgrade_1.encode()).unwrap();
        let decoded_2 = CryptoUpgradeFact::decode(&upgrade_2.encode()).unwrap();
        assert_eq!(decoded_1, upgrade_1);
        assert_eq!(decoded_2, upgrade_2);

        // Order-insensitive fold: supply upgrade_2 before upgrade_1.
        let history = UpgradeHistory::fold(
            commit_1.clone(),
            &[decoded_2, decoded_1],
            &MultiSuiteTestVerifier,
        );

        assert_eq!(history.generation(), 2);
        assert_eq!(history.pinned_commitment(), &commit_3);
        assert_eq!(history.active_rotation_key(), Some(&gen2_key));
        assert_eq!(history.active_operating_root(), Some(&gen2_key));
        assert!(history.is_suite_retired(SignatureSuite::Ed25519));
        assert!(history.is_suite_retired(SignatureSuite::Es256));
        assert!(history.is_suite_retired(SignatureSuite::MlDsa65));
        assert!(!history.is_suite_retired(SignatureSuite::SlhDsaSha2_128s));
        assert_eq!(
            history.frontier_anchors(),
            &[(1, frontier_before_pq), (2, frontier_before_hash)]
        );
        assert!(history.refusals().is_empty());

        // Now verify an attacker who broke Ed25519 or ML-DSA-65 cannot inject
        // generation 3: even if a bogus Ed25519 key or uncommitted key tries to
        // claim generation 3, the fold refuses it and keeps commit_3 pinned.
        let attacker_ed = SigningKey::from_bytes(&[0x99u8; 32]);
        let forged_gen3_ed = CryptoUpgradeFact::sign_ed25519(
            &attacker_ed,
            3,
            Timestamp::from(3_000_000u64),
            commit_1.clone(),
            None,
            vec![],
            None,
        )
        .unwrap();

        let with_forgery = UpgradeHistory::fold(
            commit_1.clone(),
            &[upgrade_1.clone(), upgrade_2.clone(), forged_gen3_ed],
            &MultiSuiteTestVerifier,
        );
        assert_eq!(with_forgery.generation(), 2);
        assert_eq!(with_forgery.pinned_commitment(), &commit_3);
        assert_eq!(
            with_forgery.refusals(),
            &[(3, UpgradeRefusal::SuiteRetired(SignatureSuite::Ed25519))]
        );

        // And DefaultSuiteVerifier fails closed on an unsupported PQ suite rather
        // than accepting or misparsing it.
        let fail_closed = UpgradeHistory::fold(commit_1, &[upgrade_1], &DefaultSuiteVerifier);
        assert_eq!(fail_closed.generation(), 0);
        assert_eq!(
            fail_closed.refusals(),
            &[(1, UpgradeRefusal::UnsupportedSuite(SignatureSuite::MlDsa65))]
        );
    }

    /// Claim: An uncommitted key (wrong hash preimage) is refused by name even
    /// with a cryptographically valid Ed25519 signature.
    #[test]
    fn uncommitted_key_is_refused_even_with_valid_signature() {
        let genuine = SigningKey::from_bytes(&[0x01u8; 32]);
        let impostor = SigningKey::from_bytes(&[0x02u8; 32]);
        let next = SigningKey::from_bytes(&[0x03u8; 32]);

        let pinned = RotationCommitment::of_key(
            &TaggedPublicKey::ed25519(genuine.verifying_key().to_bytes()),
            CommitmentHash::Sha256,
        )
        .unwrap();
        let next_commit = RotationCommitment::of_key(
            &TaggedPublicKey::ed25519(next.verifying_key().to_bytes()),
            CommitmentHash::Sha256,
        )
        .unwrap();

        let impostor_fact = CryptoUpgradeFact::sign_ed25519(
            &impostor,
            1,
            Timestamp::from(100u64),
            next_commit.clone(),
            None,
            vec![],
            None,
        )
        .unwrap();

        let history = UpgradeHistory::fold(pinned.clone(), &[impostor_fact], &DefaultSuiteVerifier);
        assert_eq!(history.generation(), 0);
        assert_eq!(history.pinned_commitment(), &pinned);
        assert_eq!(history.refusals(), &[(1, UpgradeRefusal::CommitmentMismatch)]);

        // Genuine key matching the commitment succeeds under DefaultSuiteVerifier.
        let genuine_fact = CryptoUpgradeFact::sign_ed25519(
            &genuine,
            1,
            Timestamp::from(100u64),
            next_commit.clone(),
            None,
            vec![],
            None,
        )
        .unwrap();
        let ok_history = UpgradeHistory::fold(pinned, &[genuine_fact], &DefaultSuiteVerifier);
        assert_eq!(ok_history.generation(), 1);
        assert_eq!(ok_history.pinned_commitment(), &next_commit);
    }

    #[test]
    fn commitment_prefixed_string_round_trips() {
        let key = TaggedPublicKey::ed25519([0x42u8; 32]);
        for hash in [CommitmentHash::Sha256, CommitmentHash::Blake3] {
            let c = RotationCommitment::of_key(&key, hash).unwrap();
            let s = c.to_prefixed_string().unwrap();
            let parsed = RotationCommitment::from_prefixed_string(&s).unwrap();
            assert_eq!(parsed, c);
            assert!(parsed.matches(&key).unwrap());
        }
        assert!(RotationCommitment::from_prefixed_string("md5:deadbeef").is_err());
    }
}
```

