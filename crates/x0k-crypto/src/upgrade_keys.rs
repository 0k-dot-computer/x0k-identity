//! Concrete post-quantum and interim signature suites for in-protocol
//! cryptographic upgrades (`architecture:identity` §7).
//!
//! Derives per-generation cold upgrade keys deterministically from a BIP39
//! 64-byte seed via [`crate::derive_upgrade_root_seed`], computes the default
//! genesis pre-rotation commitment (`SLH-DSA-SHA2-128s`, SHA-256), and
//! implements [`CompositeSuiteVerifier`] across classical, interim, NIST
//! post-quantum, and hybrid signature suites.

use ed25519_dalek::{Signature as Ed25519Signature, Signer as Ed25519Signer, SigningKey as Ed25519SigningKey};
use libcrux_ml_dsa::ml_dsa_65;
use rand::rngs::OsRng;
use rand::TryRngCore;
use fips205::slh_dsa_sha2_128s;
use fips205::traits::{KeyGen as Fips205KeyGen, SerDes as Fips205SerDes, Signer as Fips205Signer, Verifier as Fips205Verifier};
use hkdf::Hkdf;
use sha2::Sha256;
use x0k_identity_types::crypto_upgrade::{
    CommitmentHash, DefaultSuiteVerifier, RotationCommitment, SignatureSuite, SuiteVerifier,
    TaggedPublicKey, TaggedSignature, UpgradeRefusal,
};
use zeroize::Zeroizing;

/// Errors deriving or signing with an upgrade key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpgradeKeyError {
    #[error("signature suite {0:?} is not supported for deterministic cold key derivation")]
    UnsupportedSuite(SignatureSuite),
    #[error("signing failed under suite {suite:?}: {reason}")]
    SigningFailed { suite: SignatureSuite, reason: &'static str },
}

/// A cold upgrade signing key derived for a specific [`SignatureSuite`].
///
/// Underlying secret material is zeroized on drop by each suite crate.
#[allow(clippy::large_enum_variant)]
pub enum UpgradeSigningKey {
    Ed25519(Ed25519SigningKey),
    Es384(p384::ecdsa::SigningKey),
    MlDsa65 {
        public: Box<[u8; ml_dsa_65::MLDSA65VerificationKey::len()]>,
        secret: Box<Zeroizing<[u8; ml_dsa_65::MLDSA65SigningKey::len()]>>,
    },
    SlhDsaSha2_128s {
        public: slh_dsa_sha2_128s::PublicKey,
        secret: slh_dsa_sha2_128s::PrivateKey,
    },
    HybridEd25519MlDsa65 {
        ed25519: Ed25519SigningKey,
        ml_dsa_public: Box<[u8; ml_dsa_65::MLDSA65VerificationKey::len()]>,
        ml_dsa_secret: Box<Zeroizing<[u8; ml_dsa_65::MLDSA65SigningKey::len()]>>,
    },
}

impl std::fmt::Debug for UpgradeSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpgradeSigningKey")
            .field("suite", &self.suite())
            .finish_non_exhaustive()
    }
}

impl UpgradeSigningKey {
    /// Which signature suite this signing key belongs to.
    pub fn suite(&self) -> SignatureSuite {
        match self {
            Self::Ed25519(_) => SignatureSuite::Ed25519,
            Self::Es384(_) => SignatureSuite::Es384,
            Self::MlDsa65 { .. } => SignatureSuite::MlDsa65,
            Self::SlhDsaSha2_128s { .. } => SignatureSuite::SlhDsaSha2_128s,
            Self::HybridEd25519MlDsa65 { .. } => SignatureSuite::HybridEd25519MlDsa65,
        }
    }

    /// The suite-tagged canonical public key.
    pub fn public_key(&self) -> TaggedPublicKey {
        match self {
            Self::Ed25519(sk) => TaggedPublicKey::ed25519(sk.verifying_key().to_bytes()),
            Self::Es384(sk) => TaggedPublicKey {
                suite: SignatureSuite::Es384,
                bytes: sk.verifying_key().to_encoded_point(false).as_bytes().to_vec(),
            },
            Self::MlDsa65 { public, .. } => TaggedPublicKey {
                suite: SignatureSuite::MlDsa65,
                bytes: public.as_slice().to_vec(),
            },
            Self::SlhDsaSha2_128s { public, .. } => TaggedPublicKey {
                suite: SignatureSuite::SlhDsaSha2_128s,
                bytes: public.clone().into_bytes().to_vec(),
            },
            Self::HybridEd25519MlDsa65 { ed25519, ml_dsa_public, .. } => {
                let mut bytes = Vec::with_capacity(32 + ml_dsa_65::MLDSA65VerificationKey::len());
                bytes.extend_from_slice(&ed25519.verifying_key().to_bytes());
                bytes.extend_from_slice(ml_dsa_public.as_slice());
                TaggedPublicKey { suite: SignatureSuite::HybridEd25519MlDsa65, bytes }
            }
        }
    }

    /// Compute the pre-rotation hash commitment for this key under `hash`.
    pub fn commitment(&self, hash: CommitmentHash) -> Result<RotationCommitment, UpgradeRefusal> {
        RotationCommitment::of_key(&self.public_key(), hash)
    }

    /// Sign `message` under this key's declared suite.
    pub fn sign(&self, message: &[u8]) -> Result<TaggedSignature, UpgradeKeyError> {
        match self {
            Self::Ed25519(sk) => Ok(TaggedSignature::ed25519(sk.sign(message).to_bytes())),
            Self::Es384(sk) => {
                use p384::ecdsa::signature::Signer as _;
                let sig: p384::ecdsa::Signature = sk.sign(message);
                let low_s = sig.normalize_s().unwrap_or(sig);
                Ok(TaggedSignature {
                    suite: SignatureSuite::Es384,
                    bytes: low_s.to_der().as_bytes().to_vec(),
                })
            }
            Self::MlDsa65 { secret, .. } => {
                let mut rnd = Zeroizing::new([0u8; 32]);
                OsRng.try_fill_bytes(&mut *rnd).map_err(|_| UpgradeKeyError::SigningFailed {
                    suite: SignatureSuite::MlDsa65,
                    reason: "OS RNG failed for hedged ML-DSA-65 signing",
                })?;
                let mut sig = [0u8; ml_dsa_65::MLDSA65Signature::len()];
                ml_dsa_65::portable::sign_mut(&**secret, message, &[], *rnd, &mut sig).map_err(|_| {
                    UpgradeKeyError::SigningFailed {
                        suite: SignatureSuite::MlDsa65,
                        reason: "libcrux ML-DSA-65 signing failed",
                    }
                })?;
                Ok(TaggedSignature {
                    suite: SignatureSuite::MlDsa65,
                    bytes: sig.to_vec(),
                })
            }
            Self::SlhDsaSha2_128s { secret, .. } => {
                let sig = secret.try_sign(message, &[], true).map_err(|reason| {
                    UpgradeKeyError::SigningFailed { suite: SignatureSuite::SlhDsaSha2_128s, reason }
                })?;
                Ok(TaggedSignature {
                    suite: SignatureSuite::SlhDsaSha2_128s,
                    bytes: sig.to_vec(),
                })
            }
            Self::HybridEd25519MlDsa65 { ed25519, ml_dsa_secret, .. } => {
                let ed_sig = ed25519.sign(message).to_bytes();
                let mut rnd = Zeroizing::new([0u8; 32]);
                OsRng.try_fill_bytes(&mut *rnd).map_err(|_| UpgradeKeyError::SigningFailed {
                    suite: SignatureSuite::HybridEd25519MlDsa65,
                    reason: "OS RNG failed for hedged ML-DSA-65 signing",
                })?;
                let mut pq_sig = [0u8; ml_dsa_65::MLDSA65Signature::len()];
                ml_dsa_65::portable::sign_mut(&**ml_dsa_secret, message, &[], *rnd, &mut pq_sig).map_err(|_| {
                    UpgradeKeyError::SigningFailed {
                        suite: SignatureSuite::HybridEd25519MlDsa65,
                        reason: "libcrux ML-DSA-65 signing failed",
                    }
                })?;
                let mut bytes = Vec::with_capacity(64 + ml_dsa_65::MLDSA65Signature::len());
                bytes.extend_from_slice(&ed_sig);
                bytes.extend_from_slice(&pq_sig);
                Ok(TaggedSignature { suite: SignatureSuite::HybridEd25519MlDsa65, bytes })
            }
        }
    }
}

/// Expand `ikm` via HKDF-SHA256 under `info` into a fixed-size zeroizing array.
fn expand_fixed<const N: usize>(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; N]> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; N]);
    hk.expand(info, &mut *out)
        .expect("HKDF-SHA256 output length is within RFC 5869 bounds");
    out
}

/// Which key an upgrade key is: the cold rotation key a commitment names and
/// an upgrade reveals, or the operating root an upgrade installs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeKeyRole {
    /// The cold rotation key. Its HKDF info is `x0k-upgrade-key:v1:<suite>`,
    /// the label every genesis commitment was derived under.
    Rotation,
    /// The operating root an upgrade installs, under
    /// `x0k-upgrade-key:v1:operating:<suite>`, so at one generation and suite
    /// it is never the cold key.
    Operating,
}

impl UpgradeKeyRole {
    /// The HKDF info for `label`, a suite's derivation label, in this role.
    fn info(self, label: &str) -> Vec<u8> {
        match self {
            Self::Rotation => format!("x0k-upgrade-key:v1:{label}"),
            Self::Operating => format!("x0k-upgrade-key:v1:operating:{label}"),
        }
        .into_bytes()
    }
}

/// Derive the deterministic cold rotation key for `generation` and `suite`
/// from the 64-byte BIP39 `seed` (`architecture:identity` §7): the key a
/// commitment names and an upgrade reveals, under the HKDF info every
/// genesis commitment was derived under.
pub fn derive_upgrade_key(
    seed: &[u8; 64],
    generation: u64,
    suite: SignatureSuite,
) -> Result<UpgradeSigningKey, UpgradeKeyError> {
    derive_in_role(seed, generation, suite, UpgradeKeyRole::Rotation)
}

/// Derive the operating root an upgrade at `generation` installs under
/// `suite`, from the 64-byte BIP39 `seed`: under its own HKDF info, so at
/// one generation and suite it is never the cold key
/// [`derive_upgrade_key`] derives.
pub fn derive_operating_upgrade_key(
    seed: &[u8; 64],
    generation: u64,
    suite: SignatureSuite,
) -> Result<UpgradeSigningKey, UpgradeKeyError> {
    derive_in_role(seed, generation, suite, UpgradeKeyRole::Operating)
}

fn derive_in_role(
    seed: &[u8; 64],
    generation: u64,
    suite: SignatureSuite,
    role: UpgradeKeyRole,
) -> Result<UpgradeSigningKey, UpgradeKeyError> {
    let gen_seed = crate::derive_upgrade_root_seed(seed, generation);
    match suite {
        SignatureSuite::Ed25519 => {
            let key_bytes = expand_fixed::<32>(&*gen_seed, &role.info("ed25519"));
            Ok(UpgradeSigningKey::Ed25519(Ed25519SigningKey::from_bytes(&key_bytes)))
        }
        SignatureSuite::Es384 => {
            for counter in 0u32..256 {
                let scalar = expand_fixed::<48>(&*gen_seed, &role.info(&format!("es384:{counter}")));
                if let Ok(sk) = p384::ecdsa::SigningKey::from_slice(&*scalar) {
                    return Ok(UpgradeSigningKey::Es384(sk));
                }
            }
            Err(UpgradeKeyError::SigningFailed {
                suite: SignatureSuite::Es384,
                reason: "rejection sampling exceeded 256 attempts",
            })
        }
        SignatureSuite::MlDsa65 => {
            let xi = expand_fixed::<32>(&*gen_seed, &role.info("ml-dsa-65"));
            let mut secret = Box::new(Zeroizing::new([0u8; ml_dsa_65::MLDSA65SigningKey::len()]));
            let mut public = Box::new([0u8; ml_dsa_65::MLDSA65VerificationKey::len()]);
            ml_dsa_65::portable::generate_key_pair_mut(*xi, &mut **secret, &mut *public);
            Ok(UpgradeSigningKey::MlDsa65 { public, secret })
        }
        SignatureSuite::SlhDsaSha2_128s => {
            let raw = expand_fixed::<48>(&*gen_seed, &role.info("slh-dsa-sha2-128s"));
            let sk_seed: [u8; 16] = raw[0..16].try_into().expect("16 bytes");
            let sk_prf: [u8; 16] = raw[16..32].try_into().expect("16 bytes");
            let pk_seed: [u8; 16] = raw[32..48].try_into().expect("16 bytes");
            let (public, secret) =
                slh_dsa_sha2_128s::KG::keygen_from_seed(&sk_seed, &sk_prf, &pk_seed);
            Ok(UpgradeSigningKey::SlhDsaSha2_128s { public, secret })
        }
        SignatureSuite::HybridEd25519MlDsa65 => {
            let ed_bytes = expand_fixed::<32>(&*gen_seed, &role.info("hybrid-ed25519"));
            let pq_xi = expand_fixed::<32>(&*gen_seed, &role.info("hybrid-ml-dsa-65"));
            let mut ml_dsa_secret = Box::new(Zeroizing::new([0u8; ml_dsa_65::MLDSA65SigningKey::len()]));
            let mut ml_dsa_public = Box::new([0u8; ml_dsa_65::MLDSA65VerificationKey::len()]);
            ml_dsa_65::portable::generate_key_pair_mut(*pq_xi, &mut **ml_dsa_secret, &mut *ml_dsa_public);
            Ok(UpgradeSigningKey::HybridEd25519MlDsa65 {
                ed25519: Ed25519SigningKey::from_bytes(&ed_bytes),
                ml_dsa_public,
                ml_dsa_secret,
            })
        }
        other => Err(UpgradeKeyError::UnsupportedSuite(other)),
    }
}

/// Compute the default genesis pre-rotation commitment for a 64-byte BIP39
/// seed: generation 0 `SLH-DSA-SHA2-128s` (hash-only, 32-byte public key)
/// hashed with SHA-256 (`architecture:identity` §7).
pub fn default_genesis_commitment(seed: &[u8; 64]) -> RotationCommitment {
    let key = derive_upgrade_key(seed, 0, SignatureSuite::SlhDsaSha2_128s)
        .expect("SLH-DSA-SHA2-128s derivation is infallible");
    key.commitment(CommitmentHash::Sha256)
        .expect("SHA-256 commitment is infallible")
}

/// Composite signature verifier supporting all six standard suites
/// (`Ed25519`, `Es256`, `Es384`, `MlDsa65`, `SlhDsaSha2_128s`,
/// `HybridEd25519MlDsa65`) and failing closed on [`SignatureSuite::Unknown`].
#[derive(Debug, Default, Clone, Copy)]
pub struct CompositeSuiteVerifier;

impl SuiteVerifier for CompositeSuiteVerifier {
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
            SignatureSuite::Ed25519 => DefaultSuiteVerifier.verify(key, message, signature),
            SignatureSuite::Es256 => {
                use p256::ecdsa::signature::Verifier as _;
                let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key.bytes) else {
                    return Ok(false);
                };
                // Enforce canonical uncompressed SEC1 (0x04 || x || y) so a
                // single ECDSA key cannot take multiple wire encodings in
                // byte-hashed objects (commitments, delegations, upgrade facts).
                if vk.to_encoded_point(false).as_bytes() != key.bytes.as_slice() {
                    return Ok(false);
                }
                let Ok(sig) = p256::ecdsa::Signature::from_der(&signature.bytes) else {
                    return Ok(false);
                };
                // Refuse non-canonical DER encodings and high-S (s > n/2)
                // signatures so signature-bearing objects hashed by wire bytes
                // (e.g. SuiteDelegation::to_cid(), UpgradeHistory::fold) cannot
                // be malleated into a second valid digest.
                if sig.to_der().as_bytes() != signature.bytes.as_slice()
                    || sig.normalize_s().is_some()
                {
                    return Ok(false);
                }
                Ok(vk.verify(message, &sig).is_ok())
            }
            SignatureSuite::Es384 => {
                use p384::ecdsa::signature::Verifier as _;
                let Ok(vk) = p384::ecdsa::VerifyingKey::from_sec1_bytes(&key.bytes) else {
                    return Ok(false);
                };
                if vk.to_encoded_point(false).as_bytes() != key.bytes.as_slice() {
                    return Ok(false);
                }
                let Ok(sig) = p384::ecdsa::Signature::from_der(&signature.bytes) else {
                    return Ok(false);
                };
                // Refuse non-canonical DER encodings and high-S (s > n/2)
                // signatures so signature-bearing objects hashed by wire bytes
                // (e.g. SuiteDelegation::to_cid(), UpgradeHistory::fold) cannot
                // be malleated into a second valid digest.
                if sig.to_der().as_bytes() != signature.bytes.as_slice()
                    || sig.normalize_s().is_some()
                {
                    return Ok(false);
                }
                Ok(vk.verify(message, &sig).is_ok())
            }
            SignatureSuite::MlDsa65 => {
                let Ok(pk_arr) = <[u8; ml_dsa_65::MLDSA65VerificationKey::len()]>::try_from(key.bytes.as_slice()) else {
                    return Ok(false);
                };
                let Ok(sig_arr) = <[u8; ml_dsa_65::MLDSA65Signature::len()]>::try_from(signature.bytes.as_slice()) else {
                    return Ok(false);
                };
                let vk = ml_dsa_65::MLDSA65VerificationKey::new(pk_arr);
                let sig = ml_dsa_65::MLDSA65Signature::new(sig_arr);
                Ok(ml_dsa_65::verify(&vk, message, &[], &sig).is_ok())
            }
            SignatureSuite::SlhDsaSha2_128s => {
                let Ok(pk_arr) = <[u8; slh_dsa_sha2_128s::PK_LEN]>::try_from(key.bytes.as_slice()) else {
                    return Ok(false);
                };
                let Ok(sig_arr) =
                    <[u8; slh_dsa_sha2_128s::SIG_LEN]>::try_from(signature.bytes.as_slice())
                else {
                    return Ok(false);
                };
                let Ok(pk) = slh_dsa_sha2_128s::PublicKey::try_from_bytes(pk_arr) else {
                    return Ok(false);
                };
                Ok(pk.verify(message, &sig_arr, &[]))
            }
            SignatureSuite::HybridEd25519MlDsa65 => {
                if key.bytes.len() != 32 + ml_dsa_65::MLDSA65VerificationKey::len()
                    || signature.bytes.len() != 64 + ml_dsa_65::MLDSA65Signature::len()
                {
                    return Ok(false);
                }
                let ed_pk: [u8; 32] = key.bytes[0..32].try_into().expect("32 bytes");
                let ed_sig: [u8; 64] = signature.bytes[0..64].try_into().expect("64 bytes");
                let Ok(ed_vk) = ed25519_dalek::VerifyingKey::from_bytes(&ed_pk) else {
                    return Ok(false);
                };
                if ed_vk.is_weak()
                    || ed_vk
                        .verify_strict(message, &Ed25519Signature::from_bytes(&ed_sig))
                        .is_err()
                {
                    return Ok(false);
                }
                let pq_pk_arr: [u8; ml_dsa_65::MLDSA65VerificationKey::len()] =
                    key.bytes[32..].try_into().expect("ML-DSA-65 pk len");
                let pq_sig_arr: [u8; ml_dsa_65::MLDSA65Signature::len()] =
                    signature.bytes[64..].try_into().expect("ML-DSA-65 sig len");
                let pq_vk = ml_dsa_65::MLDSA65VerificationKey::new(pq_pk_arr);
                let pq_sig = ml_dsa_65::MLDSA65Signature::new(pq_sig_arr);
                Ok(ml_dsa_65::verify(&pq_vk, message, &[], &pq_sig).is_ok())
            }
            other => Err(UpgradeRefusal::UnsupportedSuite(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use x0k_identity_types::crypto_upgrade::{upgrade_anchor, ChainAnchor, CryptoUpgradeFact, UpgradeAnchor, UpgradeHistory};
    use x0k_identity_types::succession::{RootPin, RotationAnchorStatement};
    use x0k_identity_types::Timestamp;

    /// The chain anchor the pin rule finds for `commitment` in the v2
    /// statement of the legacy identity whose DID key is `legacy`'s: outside
    /// the defining crate, the one way to an anchor is through
    /// `upgrade_anchor`, for the identity whose key signed the statement.
    fn legacy_anchor(legacy: &ed25519_dalek::SigningKey, commitment: RotationCommitment) -> ChainAnchor {
        let did_key = legacy.verifying_key().to_bytes();
        let statement = RotationAnchorStatement::sign_v2(legacy, did_key, commitment);
        match upgrade_anchor(did_key, RootPin::Legacy, &[statement], &[], &[]) {
            UpgradeAnchor::Anchored(anchor) => anchor,
            other => panic!("a legacy v2 statement did not anchor: {other:?}"),
        }
    }

    fn test_seed() -> [u8; 64] {
        crate::SeedPhrase::from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap()
        .to_seed("")
    }

    /// The rotation role derives the keys genesis commitments name: every
    /// genesis since the upgrade keys landed published a commitment to a key
    /// derived under this info, so a drift here strands them. Each vector is
    /// such a key's commitment for the fixture seed.
    #[test]
    fn the_rotation_role_derives_the_keys_genesis_commitments_name() {
        let seed = test_seed();
        for (generation, suite, commitment) in [
            (0, SignatureSuite::SlhDsaSha2_128s, "sha256:18d051705bd972a5de3121ae02a65861ffae62b2b7969a390030df7ab0ee1f30"),
            (1, SignatureSuite::MlDsa65, "sha256:c565c9ca8f2d598f221050995c25baee6d59e2575bf3375ee87085e3b94fdaea"),
            (2, SignatureSuite::Es384, "sha256:27c8863f169302858dcff26d77025448495d3ed615a0f2c73fb369776c21edd0"),
            (3, SignatureSuite::HybridEd25519MlDsa65, "sha256:fd8549953297dcd97fdc47483030d8bc9658409ebc11ba4184cc7f364fc4e1b8"),
            (4, SignatureSuite::Ed25519, "sha256:01d579529cf84b0e67ccfaee23cd1f08affc0eda0ba1d400b1cff42d3bd81096"),
        ] {
            let key = derive_upgrade_key(&seed, generation, suite).unwrap();
            assert_eq!(
                key.commitment(CommitmentHash::Sha256).unwrap().to_prefixed_string().as_deref(),
                Some(commitment),
                "the rotation key at generation {generation} under {suite:?} drifted"
            );
        }
        assert_eq!(
            default_genesis_commitment(&seed).to_prefixed_string().as_deref(),
            Some("sha256:18d051705bd972a5de3121ae02a65861ffae62b2b7969a390030df7ab0ee1f30")
        );
    }

    /// At one generation and suite, the operating root an upgrade installs is
    /// never the cold rotation key.
    #[test]
    fn the_operating_role_never_derives_the_rotation_key() {
        let seed = test_seed();
        for suite in [
            SignatureSuite::Ed25519,
            SignatureSuite::Es384,
            SignatureSuite::MlDsa65,
            SignatureSuite::SlhDsaSha2_128s,
            SignatureSuite::HybridEd25519MlDsa65,
        ] {
            let rotation = derive_upgrade_key(&seed, 1, suite).unwrap().public_key();
            let operating = derive_operating_upgrade_key(&seed, 1, suite).unwrap().public_key();
            assert_ne!(rotation, operating, "under {suite:?} the operating root is the cold key");
        }
    }

    /// Claim (`architecture:identity` §7): Real NIST FIPS 205 (SLH-DSA-SHA2-128s),
    /// FIPS 204 (ML-DSA-65), ES384 (P-384), and Hybrid Ed25519+ML-DSA-65 keys
    /// execute a live multi-generation pre-rotation chain through
    /// `UpgradeHistory::fold` with `CompositeSuiteVerifier`, monotonically
    /// retiring earlier suites and rejecting tampered or retired-suite forgeries.
    #[test]
    fn real_nist_pq_multi_generation_upgrade_chain_verifies_and_retires_suites() {
        let seed = test_seed();
        let verifier = CompositeSuiteVerifier;

        // Genesis commits generation 0 SLH-DSA-SHA2-128s (hash-only, 32-byte pubkey).
        let gen0_slh = derive_upgrade_key(&seed, 0, SignatureSuite::SlhDsaSha2_128s).unwrap();
        assert_eq!(gen0_slh.public_key().bytes.len(), 32);
        let commit_0 = default_genesis_commitment(&seed);
        assert!(commit_0.matches(&gen0_slh.public_key()).unwrap());

        // Pre-derive generation 1 (ML-DSA-65), generation 2 (ES384), generation 3 (Hybrid).
        let gen1_mldsa = derive_upgrade_key(&seed, 1, SignatureSuite::MlDsa65).unwrap();
        assert_eq!(gen1_mldsa.public_key().bytes.len(), ml_dsa_65::MLDSA65VerificationKey::len());
        let commit_1 = gen1_mldsa.commitment(CommitmentHash::Sha256).unwrap();

        let gen2_es384 = derive_upgrade_key(&seed, 2, SignatureSuite::Es384).unwrap();
        let commit_2 = gen2_es384.commitment(CommitmentHash::Blake3).unwrap();

        let gen3_hybrid = derive_upgrade_key(&seed, 3, SignatureSuite::HybridEd25519MlDsa65).unwrap();
        let commit_3 = gen3_hybrid.commitment(CommitmentHash::Sha256).unwrap();

        // Upgrade 1: real SLH-DSA-SHA2-128s signs, retires Ed25519 & Es256, commits ML-DSA-65.
        let up1 = CryptoUpgradeFact::sign_with(
            1,
            Timestamp::from(1_000_000u64),
            gen0_slh.public_key(),
            commit_1.clone(),
            Some(gen1_mldsa.public_key()),
            vec![SignatureSuite::Ed25519, SignatureSuite::Es256],
            Some([0x11u8; 32]),
            |msg| gen0_slh.sign(msg).map_err(|_| x0k_identity_types::crypto_upgrade::UpgradeEncodingError::BadSignatureLength),
        )
        .unwrap();

        // Upgrade 2: real ML-DSA-65 signs, retires SLH-DSA-128s, commits ES384.
        let up2 = CryptoUpgradeFact::sign_with(
            2,
            Timestamp::from(2_000_000u64),
            gen1_mldsa.public_key(),
            commit_2.clone(),
            Some(gen2_es384.public_key()),
            vec![SignatureSuite::SlhDsaSha2_128s],
            Some([0x22u8; 32]),
            |msg| gen1_mldsa.sign(msg).map_err(|_| x0k_identity_types::crypto_upgrade::UpgradeEncodingError::BadSignatureLength),
        )
        .unwrap();

        // Upgrade 3: real ES384 signs, retires ML-DSA-65, commits Hybrid Ed25519+ML-DSA-65.
        let up3 = CryptoUpgradeFact::sign_with(
            3,
            Timestamp::from(3_000_000u64),
            gen2_es384.public_key(),
            commit_3.clone(),
            Some(gen3_hybrid.public_key()),
            vec![SignatureSuite::MlDsa65],
            Some([0x33u8; 32]),
            |msg| gen2_es384.sign(msg).map_err(|_| x0k_identity_types::crypto_upgrade::UpgradeEncodingError::BadSignatureLength),
        )
        .unwrap();

        // Wire round-trip every real NIST upgrade fact.
        let decoded = [
            CryptoUpgradeFact::decode(&up3.encode()).unwrap(),
            CryptoUpgradeFact::decode(&up1.encode()).unwrap(),
            CryptoUpgradeFact::decode(&up2.encode()).unwrap(),
        ];

        let history = UpgradeHistory::fold(&legacy_anchor(&crate::rotation_root(&seed), commit_0.clone()), &decoded, &verifier);
        assert_eq!(history.generation(), 3);
        assert_eq!(history.pinned_commitment(), &commit_3);
        assert!(history.is_suite_retired(SignatureSuite::Ed25519));
        assert!(history.is_suite_retired(SignatureSuite::Es256));
        assert!(history.is_suite_retired(SignatureSuite::SlhDsaSha2_128s));
        assert!(history.is_suite_retired(SignatureSuite::MlDsa65));
        assert!(!history.is_suite_retired(SignatureSuite::Es384));
        assert!(!history.is_suite_retired(SignatureSuite::HybridEd25519MlDsa65));
        assert!(history.refusals().is_empty());

        // Hybrid signature verifies and refuses flipping either its Ed25519 half or its ML-DSA half.
        let msg = b"hybrid integrity check";
        let hybrid_sig = gen3_hybrid.sign(msg).unwrap();
        assert!(verifier.verify(&gen3_hybrid.public_key(), msg, &hybrid_sig).unwrap());

        let mut bad_ed = hybrid_sig.clone();
        bad_ed.bytes[0] ^= 0x01;
        assert!(!verifier.verify(&gen3_hybrid.public_key(), msg, &bad_ed).unwrap());

        let mut bad_pq = hybrid_sig.clone();
        bad_pq.bytes[64] ^= 0x01;
        assert!(!verifier.verify(&gen3_hybrid.public_key(), msg, &bad_pq).unwrap());

        // Unknown suite fails closed.
        let unknown_key = TaggedPublicKey { suite: SignatureSuite::Unknown(999), bytes: vec![1; 32] };
        let unknown_sig = TaggedSignature { suite: SignatureSuite::Unknown(999), bytes: vec![2; 64] };
        assert_eq!(
            verifier.verify(&unknown_key, msg, &unknown_sig),
            Err(UpgradeRefusal::UnsupportedSuite(SignatureSuite::Unknown(999)))
        );
    }

    /// Security 910 (red-first): CompositeSuiteVerifier MUST refuse high-S
    /// (s > n/2) ECDSA signatures for both ES256 and ES384, and
    /// UpgradeSigningKey::Es384 MUST always emit canonical low-S DER.
    #[test]
    fn ecdsa_high_s_malleated_signatures_are_refused_for_es256_and_es384() {
        use p256::ecdsa::signature::Signer as _;
        let verifier = CompositeSuiteVerifier;
        let msg = b"x0k-ecdsa-low-s-malleability-check";

        // --- ES256 (P-256) ---
        let p256_sk = p256::ecdsa::SigningKey::from_slice(&[0x25u8; 32]).unwrap();
        let p256_pk = TaggedPublicKey {
            suite: SignatureSuite::Es256,
            bytes: p256_sk.verifying_key().to_encoded_point(false).as_bytes().to_vec(),
        };
        let p256_raw: p256::ecdsa::Signature = p256_sk.sign(msg);
        let p256_low = p256_raw.normalize_s().unwrap_or(p256_raw);
        let (r256, s256) = p256_low.split_scalars();
        let p256_high = p256::ecdsa::Signature::from_scalars(*r256, -*s256).unwrap();
        assert!(p256_low.normalize_s().is_none(), "low-S control must be normalized");
        assert!(p256_high.normalize_s().is_some(), "high-S twin must have s > n/2");
        assert_ne!(p256_low.to_der().as_bytes(), p256_high.to_der().as_bytes());

        let low_sig_256 = TaggedSignature {
            suite: SignatureSuite::Es256,
            bytes: p256_low.to_der().as_bytes().to_vec(),
        };
        let high_sig_256 = TaggedSignature {
            suite: SignatureSuite::Es256,
            bytes: p256_high.to_der().as_bytes().to_vec(),
        };
        assert_eq!(verifier.verify(&p256_pk, msg, &low_sig_256).unwrap(), true);
        assert_eq!(
            verifier.verify(&p256_pk, msg, &high_sig_256).unwrap(),
            false,
            "ES256 high-S signature (s > n/2) MUST be refused"
        );

        // --- ES384 (P-384) ---
        let p384_sk = p384::ecdsa::SigningKey::from_slice(&[0x38u8; 48]).unwrap();
        let p384_pk = TaggedPublicKey {
            suite: SignatureSuite::Es384,
            bytes: p384_sk.verifying_key().to_encoded_point(false).as_bytes().to_vec(),
        };
        let p384_raw: p384::ecdsa::Signature = p384_sk.sign(msg);
        let p384_low = p384_raw.normalize_s().unwrap_or(p384_raw);
        let (r384, s384) = p384_low.split_scalars();
        let p384_high = p384::ecdsa::Signature::from_scalars(*r384, -*s384).unwrap();
        assert!(p384_low.normalize_s().is_none(), "low-S control must be normalized");
        assert!(p384_high.normalize_s().is_some(), "high-S twin must have s > n/2");
        assert_ne!(p384_low.to_der().as_bytes(), p384_high.to_der().as_bytes());

        let low_sig_384 = TaggedSignature {
            suite: SignatureSuite::Es384,
            bytes: p384_low.to_der().as_bytes().to_vec(),
        };
        let high_sig_384 = TaggedSignature {
            suite: SignatureSuite::Es384,
            bytes: p384_high.to_der().as_bytes().to_vec(),
        };
        assert_eq!(verifier.verify(&p384_pk, msg, &low_sig_384).unwrap(), true);
        assert_eq!(
            verifier.verify(&p384_pk, msg, &high_sig_384).unwrap(),
            false,
            "ES384 high-S signature (s > n/2) MUST be refused"
        );

        // UpgradeSigningKey::Es384 must always emit low-S canonical DER across many messages.
        let seed = test_seed();
        let upg_es384 = derive_operating_upgrade_key(&seed, 1, SignatureSuite::Es384).unwrap();
        let upg_pk = upg_es384.public_key();
        for i in 0u8..32 {
            let m = [b'x', b'0', b'k', i];
            let sig = upg_es384.sign(&m).unwrap();
            let parsed = p384::ecdsa::Signature::from_der(&sig.bytes).expect("valid DER");
            assert!(parsed.normalize_s().is_none(), "UpgradeSigningKey::Es384 emitted high-S on msg {i}");
            assert_eq!(parsed.to_der().as_bytes(), sig.bytes.as_slice(), "non-canonical DER");
            assert_eq!(verifier.verify(&upg_pk, &m, &sig).unwrap(), true);
        }

        // Trailing bytes / non-canonical DER must be refused for both suites.
        let mut padded_256 = low_sig_256.clone();
        padded_256.bytes.push(0x00);
        assert_eq!(verifier.verify(&p256_pk, msg, &padded_256).unwrap(), false);

        let mut padded_384 = low_sig_384.clone();
        padded_384.bytes.push(0x00);
        assert_eq!(verifier.verify(&p384_pk, msg, &padded_384).unwrap(), false);

        // Fixed-width raw (r||s) bytes (non-DER) must be refused.
        let raw_256 = TaggedSignature {
            suite: SignatureSuite::Es256,
            bytes: p256_low.to_bytes().to_vec(),
        };
        assert_eq!(verifier.verify(&p256_pk, msg, &raw_256).unwrap(), false);
        let raw_384 = TaggedSignature {
            suite: SignatureSuite::Es384,
            bytes: p384_low.to_bytes().to_vec(),
        };
        assert_eq!(verifier.verify(&p384_pk, msg, &raw_384).unwrap(), false);

        // Non-canonical ASN.1 DER encodings must be refused (long-form SEQUENCE
        // length, long-form INTEGER length, redundant leading 0x00, r=0/s=0).
        fn non_canonical_der_variants(der: &[u8]) -> Vec<Vec<u8>> {
            assert_eq!(der[0], 0x30);
            let seq_len = der[1];
            let body = &der[2..];
            let mut out = Vec::new();
            // 1. Long-form SEQUENCE length (0x30 0x81 <len> ...)
            let mut long_seq = vec![0x30, 0x81, seq_len];
            long_seq.extend_from_slice(body);
            out.push(long_seq);
            // 2. Long-form first INTEGER length (0x02 0x81 <r_len> ...)
            assert_eq!(body[0], 0x02);
            let r_len = body[1] as usize;
            let mut long_r = vec![0x30, seq_len + 1, 0x02, 0x81, body[1]];
            long_r.extend_from_slice(&body[2..]);
            out.push(long_r);
            // 3. Redundant leading 0x00 on r INTEGER
            let mut extra_zero_r = vec![0x30, seq_len + 1, 0x02, (r_len + 1) as u8, 0x00];
            extra_zero_r.extend_from_slice(&body[2..]);
            out.push(extra_zero_r);
            // 4. r == 0, s == 1 and r == 1, s == 0
            out.push(vec![0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]);
            out.push(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00]);
            out
        }
        for bad in non_canonical_der_variants(&low_sig_256.bytes) {
            let sig = TaggedSignature { suite: SignatureSuite::Es256, bytes: bad };
            assert_eq!(verifier.verify(&p256_pk, msg, &sig).unwrap(), false, "non-canonical ES256 DER must be refused");
        }
        for bad in non_canonical_der_variants(&low_sig_384.bytes) {
            let sig = TaggedSignature { suite: SignatureSuite::Es384, bytes: bad };
            assert_eq!(verifier.verify(&p384_pk, msg, &sig).unwrap(), false, "non-canonical ES384 DER must be refused");
        }

        // Exact half-order boundary: s = floor(n/2) is low-S, s = floor(n/2) + 1 is high-S.
        {
            use p256::elliptic_curve::ops::Reduce;
            use p256::elliptic_curve::Curve;
            let half_256 = p256::Scalar::reduce(p256::NistP256::ORDER.shr_vartime(1));
            let one_256 = p256::Scalar::ONE;
            let sig_half_256 = p256::ecdsa::Signature::from_scalars(one_256, half_256).unwrap();
            let sig_over_256 = p256::ecdsa::Signature::from_scalars(one_256, half_256 + one_256).unwrap();
            assert!(sig_half_256.normalize_s().is_none(), "P-256 floor(n/2) must be low-S");
            assert!(sig_over_256.normalize_s().is_some(), "P-256 floor(n/2)+1 must be high-S");

            let half_384 = p384::Scalar::reduce(p384::NistP384::ORDER.shr_vartime(1));
            let one_384 = p384::Scalar::ONE;
            let sig_half_384 = p384::ecdsa::Signature::from_scalars(one_384, half_384).unwrap();
            let sig_over_384 = p384::ecdsa::Signature::from_scalars(one_384, half_384 + one_384).unwrap();
            assert!(sig_half_384.normalize_s().is_none(), "P-384 floor(n/2) must be low-S");
            assert!(sig_over_384.normalize_s().is_some(), "P-384 floor(n/2)+1 must be high-S");
        }

        // M1: Compressed (0x02/0x03) and compact (0x05) SEC1 public keys must be refused.
        let p256_compressed_pk = TaggedPublicKey {
            suite: SignatureSuite::Es256,
            bytes: p256_sk.verifying_key().to_encoded_point(true).as_bytes().to_vec(),
        };
        assert_eq!(
            verifier.verify(&p256_compressed_pk, msg, &low_sig_256).unwrap(),
            false,
            "compressed ES256 SEC1 public key must be refused"
        );
        let mut p256_compact_bytes = p256_sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
        p256_compact_bytes[0] = 0x05;
        let p256_compact_pk = TaggedPublicKey { suite: SignatureSuite::Es256, bytes: p256_compact_bytes };
        assert_eq!(verifier.verify(&p256_compact_pk, msg, &low_sig_256).unwrap(), false);

        let p384_compressed_pk = TaggedPublicKey {
            suite: SignatureSuite::Es384,
            bytes: p384_sk.verifying_key().to_encoded_point(true).as_bytes().to_vec(),
        };
        assert_eq!(
            verifier.verify(&p384_compressed_pk, msg, &low_sig_384).unwrap(),
            false,
            "compressed ES384 SEC1 public key must be refused"
        );
        let mut p384_compact_bytes = p384_sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
        p384_compact_bytes[0] = 0x05;
        let p384_compact_pk = TaggedPublicKey { suite: SignatureSuite::Es384, bytes: p384_compact_bytes };
        assert_eq!(verifier.verify(&p384_compact_pk, msg, &low_sig_384).unwrap(), false);

        // End-to-end UpgradeHistory::fold regression: a high-S malleated ES384
        // CryptoUpgradeFact MUST be refused by UpgradeHistory::fold and cannot
        // compete in candidate digest selection.
        let legacy = crate::rotation_root(&seed);
        let gen0_es384 = derive_upgrade_key(&seed, 0, SignatureSuite::Es384).unwrap();
        let gen1_pq = derive_upgrade_key(&seed, 1, SignatureSuite::MlDsa65).unwrap();
        let anchor = legacy_anchor(&legacy, gen0_es384.commitment(CommitmentHash::Sha256).unwrap());
        let valid_fact = CryptoUpgradeFact::sign_with(
            1,
            Timestamp::from(10_000u64),
            gen0_es384.public_key(),
            gen1_pq.commitment(CommitmentHash::Sha256).unwrap(),
            None,
            vec![],
            None,
            |m| Ok(gen0_es384.sign(m).expect("es384 sign")),
        )
        .unwrap();
        let parsed_fact_sig = p384::ecdsa::Signature::from_der(&valid_fact.signature.bytes).unwrap();
        let (fr, fs) = parsed_fact_sig.split_scalars();
        let high_fact_sig = p384::ecdsa::Signature::from_scalars(*fr, -*fs).unwrap();
        let mut malleated_fact = valid_fact.clone();
        malleated_fact.signature.bytes = high_fact_sig.to_der().as_bytes().to_vec();
        assert_ne!(valid_fact.encode(), malleated_fact.encode());

        // High-S fact alone MUST NOT advance generation.
        let only_high = UpgradeHistory::fold(&anchor, &[malleated_fact.clone()], &verifier);
        assert_eq!(only_high.generation(), 0, "high-S ES384 CryptoUpgradeFact must be rejected by UpgradeHistory::fold");
        // Together with valid low-S fact, only the canonical low-S fact is accepted.
        let both = UpgradeHistory::fold(&anchor, &[malleated_fact, valid_fact.clone()], &verifier);
        assert_eq!(both.generation(), 1);
        assert_eq!(both.accepted()[0].signature.bytes, valid_fact.signature.bytes);
    }
}
