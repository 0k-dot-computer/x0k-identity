//! Hybrid post-quantum key encapsulation (`X25519 + NIST FIPS 203 ML-KEM-768`)
//! for sealing conversation epoch secrets and role credentials against
//! harvest-now-decrypt-later (HNDL) attacks.
//!
//! Combines classical X25519 Diffie-Hellman with ML-KEM-768 using an X-Wing-style
//! domain-separated HKDF-SHA256 combiner over both shared secrets, both ephemeral
//! ciphertexts, both recipient public keys, and caller-supplied context AAD.
//! Breaking confidentiality requires breaking BOTH X25519 and ML-KEM-768.
//!
//! Legacy `KemSuite::X25519` recipients remain supported for mixed-fleet rollout,
//! using the same `0KKE` v1 envelope framing with explicit suite tags.

#![allow(deprecated)] // aes-gcm 0.10 pins generic-array 0.14
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use libcrux_ml_kem::mlkem768;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::TryRngCore;
use sha2::{Digest, Sha256};
use x0k_identity_types::crypto_upgrade::{
    KemSuite, TaggedKemPublicKey, HYBRID_X25519_ML_KEM_768_PK_LEN, ML_KEM_768_EK_LEN, X25519_PK_LEN,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

/// Binary envelope magic (`0KKE` = "0k KEM envelope").
pub const KEM_ENVELOPE_MAGIC: &[u8; 4] = b"0KKE";
/// Current envelope format version.
pub const KEM_ENVELOPE_VERSION: u8 = 1;
/// HKDF info label for deriving a person's deterministic hybrid receive keypair from a 64-byte BIP39 seed.
const RECEIVE_KEY_DERIVE_INFO: &[u8] = b"x0k-receive-key:v2:x25519-mlkem768";
/// Domain label for the hybrid X25519 + ML-KEM-768 HKDF combiner.
const HYBRID_COMBINER_DOMAIN: &[u8] = b"x0k.kem.x25519-mlkem768.v1\0";
/// Domain label for the classical X25519 fallback HKDF combiner.
const X25519_COMBINER_DOMAIN: &[u8] = b"x0k.kem.x25519.v1\0";
/// AES-256-GCM nonce length.
const NONCE_LEN: usize = 12;
/// ML-KEM-768 ciphertext byte length.
const ML_KEM_768_CT_LEN: usize = 1088;
/// Hybrid KEM ciphertext byte length (32-byte X25519 ephemeral pk || 1,088-byte ML-KEM-768 ct).
const HYBRID_CT_LEN: usize = X25519_PK_LEN + ML_KEM_768_CT_LEN;
/// Maximum payload ciphertext length accepted when decoding a sealed envelope.
const MAX_AEAD_CT_LEN: usize = 64 * 1024;

/// Failure reasons when sealing or opening a KEM envelope.
#[derive(Debug, thiserror::Error)]
pub enum HybridKemError {
    #[error("unsupported KEM suite {0:?}")]
    UnsupportedSuite(KemSuite),
    #[error("malformed KEM public or secret key")]
    MalformedKey,
    #[error("malformed KEM envelope ({len} bytes)")]
    MalformedEnvelope { len: usize },
    #[error("unknown KEM envelope version {0}")]
    UnknownVersion(u8),
    #[error("KEM encapsulation failed")]
    EncapsulationFailed,
    #[error("KEM decapsulation failed")]
    DecapsulationFailed,
    #[error("AEAD seal or open failed (wrong key, tampered ciphertext, or mismatched context)")]
    AeadFailed,
    #[error("no envelope entry matches recipient")]
    NoMatchingRecipient,
    #[error("cryptographic RNG failure")]
    RngFailed,
}

fn fill_os_random(buf: &mut [u8]) -> Result<(), HybridKemError> {
    OsRng.try_fill_bytes(buf).map_err(|_| HybridKemError::RngFailed)
}

/// A person's hybrid `X25519 + ML-KEM-768` receive keypair.
///
/// The X25519 half also opens legacy `KemSuite::X25519` envelopes during
/// mixed-fleet transition. All secret key seeds are zeroized on drop.
pub struct HybridReceiveKeypair {
    x25519_secret: Zeroizing<[u8; 32]>,
    ml_kem_d: Zeroizing<[u8; 32]>,
    ml_kem_z: Zeroizing<[u8; 32]>,
    x25519_public: [u8; 32],
    ml_kem_public: [u8; ML_KEM_768_EK_LEN],
}

impl std::fmt::Debug for HybridReceiveKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridReceiveKeypair")
            .field("x25519_secret", &"<redacted>")
            .field("ml_kem_d", &"<redacted>")
            .field("ml_kem_z", &"<redacted>")
            .field("x25519_public", &hex::encode(self.x25519_public))
            .finish_non_exhaustive()
    }
}

impl HybridReceiveKeypair {
    /// Generate a fresh random hybrid receive keypair from OS entropy.
    pub fn generate() -> Result<Self, HybridKemError> {
        let mut x25519_secret = Zeroizing::new([0u8; 32]);
        let mut ml_kem_d = Zeroizing::new([0u8; 32]);
        let mut ml_kem_z = Zeroizing::new([0u8; 32]);
        fill_os_random(&mut *x25519_secret)?;
        fill_os_random(&mut *ml_kem_d)?;
        fill_os_random(&mut *ml_kem_z)?;
        Ok(Self::from_seeds(x25519_secret, ml_kem_d, ml_kem_z))
    }

    /// Deterministically derive a person's generation-0 hybrid receive keypair
    /// from their 64-byte BIP39 master seed (`x0k-receive-key:v2:x25519-mlkem768`).
    pub fn derive_from_seed(seed_64: &[u8; 64]) -> Self {
        let hk = Hkdf::<Sha256>::new(None, seed_64);
        let mut okm = Zeroizing::new([0u8; 96]);
        hk.expand(RECEIVE_KEY_DERIVE_INFO, &mut *okm)
            .expect("96 bytes is valid for HKDF-SHA256");
        let mut x25519_secret = Zeroizing::new([0u8; 32]);
        let mut ml_kem_d = Zeroizing::new([0u8; 32]);
        let mut ml_kem_z = Zeroizing::new([0u8; 32]);
        x25519_secret.copy_from_slice(&okm[0..32]);
        ml_kem_d.copy_from_slice(&okm[32..64]);
        ml_kem_z.copy_from_slice(&okm[64..96]);
        Self::from_seeds(x25519_secret, ml_kem_d, ml_kem_z)
    }

    fn from_seeds(
        x25519_secret: Zeroizing<[u8; 32]>,
        ml_kem_d: Zeroizing<[u8; 32]>,
        ml_kem_z: Zeroizing<[u8; 32]>,
    ) -> Self {
        let x_sk = X25519StaticSecret::from(*x25519_secret);
        let x_pk = X25519PublicKey::from(&x_sk).to_bytes();
        let mut dz = Zeroizing::new([0u8; 64]);
        dz[..32].copy_from_slice(&*ml_kem_d);
        dz[32..].copy_from_slice(&*ml_kem_z);
        let kp = mlkem768::generate_key_pair(*dz);
        let ml_kem_public: [u8; ML_KEM_768_EK_LEN] = *kp.pk();
        Self {
            x25519_secret,
            ml_kem_d,
            ml_kem_z,
            x25519_public: x_pk,
            ml_kem_public,
        }
    }

    /// The suite-tagged hybrid `X25519 + ML-KEM-768` public key (1,216 bytes).
    pub fn public_key(&self) -> TaggedKemPublicKey {
        TaggedKemPublicKey::x25519_ml_kem_768(self.x25519_public, &self.ml_kem_public)
            .expect("ML-KEM-768 encapsulation key is always 1,184 bytes")
    }

    /// The 32-byte X25519 public key (for legacy v1 receive-key compatibility).
    pub fn x25519_public_bytes(&self) -> [u8; 32] {
        self.x25519_public
    }

    /// Legacy `KemSuite::X25519` public key view of this keypair.
    pub fn legacy_x25519_public_key(&self) -> TaggedKemPublicKey {
        TaggedKemPublicKey::x25519(self.x25519_public)
    }

    fn decaps_ml_kem(&self, ct_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, HybridKemError> {
        let ct_arr: [u8; ML_KEM_768_CT_LEN] = ct_bytes
            .try_into()
            .map_err(|_| HybridKemError::DecapsulationFailed)?;
        let ct = mlkem768::MlKem768Ciphertext::from(ct_arr);
        let mut dz = Zeroizing::new([0u8; 64]);
        dz[..32].copy_from_slice(&*self.ml_kem_d);
        dz[32..].copy_from_slice(&*self.ml_kem_z);
        let kp = mlkem768::generate_key_pair(*dz);
        let ss = mlkem768::decapsulate(kp.private_key(), &ct);
        Ok(Zeroizing::new(ss))
    }
}

/// Derive the AES-256-GCM wrapping key for hybrid `X25519 + ML-KEM-768`.
fn derive_hybrid_kek(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    eph_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    ct_mlkem: &[u8],
    recipient_mlkem_ek: &[u8],
    context_aad: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss_mlkem);
    ikm[32..].copy_from_slice(ss_x25519);

    let ct_hash = Sha256::digest(ct_mlkem);
    let ek_hash = Sha256::digest(recipient_mlkem_ek);
    let mut info = Vec::with_capacity(
        HYBRID_COMBINER_DOMAIN.len() + 32 + 32 + 32 + 32 + context_aad.len(),
    );
    info.extend_from_slice(HYBRID_COMBINER_DOMAIN);
    info.extend_from_slice(eph_x25519_pk);
    info.extend_from_slice(recipient_x25519_pk);
    info.extend_from_slice(&ct_hash);
    info.extend_from_slice(&ek_hash);
    info.extend_from_slice(context_aad);

    let hk = Hkdf::<Sha256>::new(None, &*ikm);
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *kek)
        .expect("32 bytes is valid for HKDF-SHA256");
    kek
}

/// Derive the AES-256-GCM wrapping key for legacy `X25519`-only recipients.
fn derive_x25519_kek(
    ss_x25519: &[u8; 32],
    eph_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    context_aad: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(X25519_COMBINER_DOMAIN.len() + 32 + 32 + context_aad.len());
    info.extend_from_slice(X25519_COMBINER_DOMAIN);
    info.extend_from_slice(eph_x25519_pk);
    info.extend_from_slice(recipient_x25519_pk);
    info.extend_from_slice(context_aad);

    let hk = Hkdf::<Sha256>::new(None, ss_x25519);
    let mut kek = Zeroizing::new([0u8; 32]);
    hk.expand(&info, &mut *kek)
        .expect("32 bytes is valid for HKDF-SHA256");
    kek
}

fn envelope_aead_aad(suite: KemSuite, kem_ciphertext: &[u8], context_aad: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + 1 + 2 + 2 + kem_ciphertext.len() + context_aad.len());
    aad.extend_from_slice(KEM_ENVELOPE_MAGIC);
    aad.push(KEM_ENVELOPE_VERSION);
    aad.extend_from_slice(&suite.code().to_be_bytes());
    aad.extend_from_slice(&(kem_ciphertext.len() as u16).to_be_bytes());
    aad.extend_from_slice(kem_ciphertext);
    aad.extend_from_slice(context_aad);
    aad
}

/// A single-recipient KEM-sealed secret (`0KKE` v1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedKeyEnvelope {
    pub suite: KemSuite,
    pub kem_ciphertext: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
    pub aead_ciphertext: Vec<u8>,
}

impl SealedKeyEnvelope {
    /// Seal `secret` to `recipient` under `context_aad`.
    /// Supports both `KemSuite::X25519MlKem768` (recommended) and legacy `KemSuite::X25519`.
    pub fn seal(
        recipient: &TaggedKemPublicKey,
        secret: &[u8],
        context_aad: &[u8],
    ) -> Result<Self, HybridKemError> {
        let mut eph_seed = Zeroizing::new([0u8; 32]);
        fill_os_random(&mut *eph_seed)?;
        let eph_sk = X25519StaticSecret::from(*eph_seed);
        let eph_pk = X25519PublicKey::from(&eph_sk).to_bytes();

        let (suite, kem_ciphertext, kek) = match recipient.suite {
            KemSuite::X25519MlKem768 => {
                if recipient.bytes.len() != HYBRID_X25519_ML_KEM_768_PK_LEN {
                    return Err(HybridKemError::MalformedKey);
                }
                let rx_bytes: [u8; 32] = recipient.bytes[..32]
                    .try_into()
                    .map_err(|_| HybridKemError::MalformedKey)?;
                let rx_pk = X25519PublicKey::from(rx_bytes);
                let ss_x = eph_sk.diffie_hellman(&rx_pk);
                if !ss_x.was_contributory() {
                    return Err(HybridKemError::MalformedKey);
                }
                let ek_arr: [u8; ML_KEM_768_EK_LEN] = recipient.bytes[32..]
                    .try_into()
                    .map_err(|_| HybridKemError::MalformedKey)?;
                let ek = mlkem768::MlKem768PublicKey::from(ek_arr);
                if !mlkem768::validate_public_key(&ek) {
                    return Err(HybridKemError::MalformedKey);
                }
                let mut encap_rnd = Zeroizing::new([0u8; 32]);
                fill_os_random(&mut *encap_rnd)?;
                let (ct_pq, ss_pq) = mlkem768::encapsulate(&ek, *encap_rnd);
                let ct_pq_bytes: &[u8] = ct_pq.as_ref();
                let ss_pq_bytes = Zeroizing::new(ss_pq);
                let ss_x_bytes = Zeroizing::new(ss_x.to_bytes());
                let kek = derive_hybrid_kek(
                    &ss_pq_bytes,
                    &ss_x_bytes,
                    &eph_pk,
                    &rx_bytes,
                    &ct_pq_bytes,
                    &recipient.bytes[32..],
                    context_aad,
                );
                let mut kem_ct = Vec::with_capacity(HYBRID_CT_LEN);
                kem_ct.extend_from_slice(&eph_pk);
                kem_ct.extend_from_slice(&ct_pq_bytes);
                (KemSuite::X25519MlKem768, kem_ct, kek)
            }
            KemSuite::X25519 => {
                let rx_bytes: [u8; 32] = recipient
                    .bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| HybridKemError::MalformedKey)?;
                let rx_pk = X25519PublicKey::from(rx_bytes);
                let ss_x = eph_sk.diffie_hellman(&rx_pk);
                if !ss_x.was_contributory() {
                    return Err(HybridKemError::MalformedKey);
                }
                let ss_x_bytes = Zeroizing::new(ss_x.to_bytes());
                let kek = derive_x25519_kek(&ss_x_bytes, &eph_pk, &rx_bytes, context_aad);
                (KemSuite::X25519, eph_pk.to_vec(), kek)
            }
            other => return Err(HybridKemError::UnsupportedSuite(other)),
        };

        let mut nonce = [0u8; NONCE_LEN];
        fill_os_random(&mut nonce)?;
        let cipher = Aes256Gcm::new_from_slice(&*kek).map_err(|_| HybridKemError::AeadFailed)?;
        let aad = envelope_aead_aad(suite, &kem_ciphertext, context_aad);
        let aead_ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: secret, aad: &aad })
            .map_err(|_| HybridKemError::AeadFailed)?;

        Ok(Self {
            suite,
            kem_ciphertext,
            nonce,
            aead_ciphertext,
        })
    }

    /// Open this sealed envelope using `keypair` and `context_aad`.
    pub fn open(
        &self,
        keypair: &HybridReceiveKeypair,
        context_aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, HybridKemError> {
        let x_sk = X25519StaticSecret::from(*keypair.x25519_secret);
        let kek = match self.suite {
            KemSuite::X25519MlKem768 => {
                if self.kem_ciphertext.len() != HYBRID_CT_LEN {
                    return Err(HybridKemError::DecapsulationFailed);
                }
                let eph_pk_bytes: [u8; 32] = self.kem_ciphertext[..32]
                    .try_into()
                    .map_err(|_| HybridKemError::DecapsulationFailed)?;
                let eph_pk = X25519PublicKey::from(eph_pk_bytes);
                let ss_x = x_sk.diffie_hellman(&eph_pk);
                if !ss_x.was_contributory() {
                    return Err(HybridKemError::DecapsulationFailed);
                }
                let ss_pq = keypair.decaps_ml_kem(&self.kem_ciphertext[32..])?;
                let ss_x_bytes = Zeroizing::new(ss_x.to_bytes());
                derive_hybrid_kek(
                    &ss_pq,
                    &ss_x_bytes,
                    &eph_pk_bytes,
                    &keypair.x25519_public,
                    &self.kem_ciphertext[32..],
                    &keypair.ml_kem_public,
                    context_aad,
                )
            }
            KemSuite::X25519 => {
                let eph_pk_bytes: [u8; 32] = self
                    .kem_ciphertext
                    .as_slice()
                    .try_into()
                    .map_err(|_| HybridKemError::DecapsulationFailed)?;
                let eph_pk = X25519PublicKey::from(eph_pk_bytes);
                let ss_x = x_sk.diffie_hellman(&eph_pk);
                if !ss_x.was_contributory() {
                    return Err(HybridKemError::DecapsulationFailed);
                }
                let ss_x_bytes = Zeroizing::new(ss_x.to_bytes());
                derive_x25519_kek(
                    &ss_x_bytes,
                    &eph_pk_bytes,
                    &keypair.x25519_public,
                    context_aad,
                )
            }
            other => return Err(HybridKemError::UnsupportedSuite(other)),
        };

        let cipher = Aes256Gcm::new_from_slice(&*kek).map_err(|_| HybridKemError::AeadFailed)?;
        let aad = envelope_aead_aad(self.suite, &self.kem_ciphertext, context_aad);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&self.nonce),
                Payload { msg: &self.aead_ciphertext, aad: &aad },
            )
            .map_err(|_| HybridKemError::AeadFailed)?;
        Ok(Zeroizing::new(plaintext))
    }

    /// Encode to canonical `0KKE` v1 wire bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            4 + 1 + 2 + 2 + self.kem_ciphertext.len() + NONCE_LEN + 2 + self.aead_ciphertext.len(),
        );
        out.extend_from_slice(KEM_ENVELOPE_MAGIC);
        out.push(KEM_ENVELOPE_VERSION);
        out.extend_from_slice(&self.suite.code().to_be_bytes());
        out.extend_from_slice(&(self.kem_ciphertext.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.kem_ciphertext);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.aead_ciphertext.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.aead_ciphertext);
        out
    }

    /// Decode from canonical `0KKE` v1 wire bytes, failing closed on unknown version,
    /// unknown suite, truncation, or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HybridKemError> {
        let malformed = || HybridKemError::MalformedEnvelope { len: bytes.len() };
        if bytes.len() < 4 + 1 + 2 + 2 + NONCE_LEN + 2 || !bytes.starts_with(KEM_ENVELOPE_MAGIC) {
            return Err(malformed());
        }
        let version = bytes[4];
        if version != KEM_ENVELOPE_VERSION {
            return Err(HybridKemError::UnknownVersion(version));
        }
        let suite = KemSuite::from_code(u16::from_be_bytes([bytes[5], bytes[6]]));
        if !matches!(suite, KemSuite::X25519 | KemSuite::X25519MlKem768) {
            return Err(HybridKemError::UnsupportedSuite(suite));
        }
        let mut rest = &bytes[7..];
        let kem_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        rest = &rest[2..];
        if rest.len() < kem_len + NONCE_LEN + 2 {
            return Err(malformed());
        }
        let kem_ciphertext = rest[..kem_len].to_vec();
        rest = &rest[kem_len..];
        let nonce: [u8; NONCE_LEN] = rest[..NONCE_LEN].try_into().map_err(|_| malformed())?;
        rest = &rest[NONCE_LEN..];
        let aead_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        rest = &rest[2..];
        if aead_len > MAX_AEAD_CT_LEN || rest.len() != aead_len {
            return Err(malformed());
        }
        let aead_ciphertext = rest.to_vec();
        Ok(Self {
            suite,
            kem_ciphertext,
            nonce,
            aead_ciphertext,
        })
    }
}

/// Multi-recipient sealed key bundle for conversation epochs and role credentials.
/// Each recipient entry binds `recipient_id` (`[u8; 32]`) into the per-recipient AAD.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiRecipientEnvelope {
    pub entries: Vec<([u8; 32], SealedKeyEnvelope)>,
}

impl MultiRecipientEnvelope {
    /// Seal a 32-byte epoch or role key to all `recipients`.
    pub fn seal_to_recipients(
        recipients: &[([u8; 32], TaggedKemPublicKey)],
        payload_key: &[u8; 32],
        context_aad: &[u8],
    ) -> Result<Self, HybridKemError> {
        let mut entries = Vec::with_capacity(recipients.len());
        for (recipient_id, kem_key) in recipients {
            let mut per_recipient_aad = Vec::with_capacity(32 + context_aad.len());
            per_recipient_aad.extend_from_slice(recipient_id);
            per_recipient_aad.extend_from_slice(context_aad);
            let sealed = SealedKeyEnvelope::seal(kem_key, payload_key, &per_recipient_aad)?;
            entries.push((*recipient_id, sealed));
        }
        Ok(Self { entries })
    }

    /// Open the 32-byte epoch or role key addressed to `recipient_id`.
    pub fn open_for_recipient(
        &self,
        recipient_id: &[u8; 32],
        keypair: &HybridReceiveKeypair,
        context_aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, HybridKemError> {
        let (_, envelope) = self
            .entries
            .iter()
            .find(|(id, _)| id == recipient_id)
            .ok_or(HybridKemError::NoMatchingRecipient)?;
        let mut per_recipient_aad = Vec::with_capacity(32 + context_aad.len());
        per_recipient_aad.extend_from_slice(recipient_id);
        per_recipient_aad.extend_from_slice(context_aad);
        let plain = envelope.open(keypair, &per_recipient_aad)?;
        let mut key = Zeroizing::new([0u8; 32]);
        if plain.len() != 32 {
            return Err(HybridKemError::AeadFailed);
        }
        key.copy_from_slice(&plain);
        Ok(key)
    }
}

impl Drop for HybridReceiveKeypair {
    fn drop(&mut self) {
        self.x25519_public.zeroize();
        self.ml_kem_public.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_x25519_ml_kem_768_seal_open_round_trip_and_tamper_resistance() {
        let seed_a = [0x11u8; 64];
        let seed_b = [0x22u8; 64];
        let alice = HybridReceiveKeypair::derive_from_seed(&seed_a);
        let alice_again = HybridReceiveKeypair::derive_from_seed(&seed_a);
        let bob = HybridReceiveKeypair::derive_from_seed(&seed_b);

        assert_eq!(alice.public_key(), alice_again.public_key());
        assert_eq!(alice.public_key().suite, KemSuite::X25519MlKem768);
        assert_eq!(alice.public_key().bytes.len(), HYBRID_X25519_ML_KEM_768_PK_LEN);
        assert_ne!(alice.public_key(), bob.public_key());

        let epoch_secret = [0xabu8; 32];
        let aad = b"conv:0123456789abcdef:epoch:7";
        let env = SealedKeyEnvelope::seal(&alice.public_key(), &epoch_secret, aad).unwrap();
        assert_eq!(env.suite, KemSuite::X25519MlKem768);

        let wire = env.to_bytes();
        let decoded = SealedKeyEnvelope::from_bytes(&wire).unwrap();
        assert_eq!(decoded, env);

        let opened = decoded.open(&alice, aad).unwrap();
        assert_eq!(opened.as_slice(), &epoch_secret);

        assert!(matches!(decoded.open(&bob, aad), Err(HybridKemError::AeadFailed)));
        assert!(matches!(
            decoded.open(&alice, b"conv:0123456789abcdef:epoch:8"),
            Err(HybridKemError::AeadFailed)
        ));

        let mut bad_x = decoded.clone();
        bad_x.kem_ciphertext[0] ^= 0x01;
        assert!(matches!(bad_x.open(&alice, aad), Err(HybridKemError::AeadFailed)));

        let mut bad_pq = decoded.clone();
        bad_pq.kem_ciphertext[32] ^= 0x01;
        assert!(matches!(bad_pq.open(&alice, aad), Err(HybridKemError::AeadFailed)));

        let mut bad_ct = decoded.clone();
        bad_ct.aead_ciphertext[0] ^= 0x80;
        assert!(matches!(bad_ct.open(&alice, aad), Err(HybridKemError::AeadFailed)));

        let mut unknown_ver = wire.clone();
        unknown_ver[4] = 99;
        assert!(matches!(
            SealedKeyEnvelope::from_bytes(&unknown_ver),
            Err(HybridKemError::UnknownVersion(99))
        ));
        let mut unknown_suite = wire;
        unknown_suite[5] = 0x00;
        unknown_suite[6] = 0x7f;
        assert!(matches!(
            SealedKeyEnvelope::from_bytes(&unknown_suite),
            Err(HybridKemError::UnsupportedSuite(KemSuite::Unknown(0x7f)))
        ));
    }

    #[test]
    fn multi_recipient_sealing_supports_mixed_hybrid_pq_and_legacy_x25519_fleet() {
        let alice = HybridReceiveKeypair::generate().unwrap();
        let bob = HybridReceiveKeypair::generate().unwrap();
        let carol = HybridReceiveKeypair::generate().unwrap();
        let outsider = HybridReceiveKeypair::generate().unwrap();

        let epoch_key = [0x5cu8; 32];
        let aad = b"group:alpha:epoch:1";
        let bundle = MultiRecipientEnvelope::seal_to_recipients(
            &[
                ([1u8; 32], alice.public_key()),
                ([2u8; 32], bob.legacy_x25519_public_key()),
                ([3u8; 32], carol.public_key()),
            ],
            &epoch_key,
            aad,
        )
        .unwrap();

        assert_eq!(*bundle.open_for_recipient(&[1u8; 32], &alice, aad).unwrap(), epoch_key);
        assert_eq!(*bundle.open_for_recipient(&[2u8; 32], &bob, aad).unwrap(), epoch_key);
        assert_eq!(*bundle.open_for_recipient(&[3u8; 32], &carol, aad).unwrap(), epoch_key);

        assert!(matches!(
            bundle.open_for_recipient(&[4u8; 32], &outsider, aad),
            Err(HybridKemError::NoMatchingRecipient)
        ));
        assert!(matches!(
            bundle.open_for_recipient(&[1u8; 32], &bob, aad),
            Err(HybridKemError::AeadFailed)
        ));
    }
}
