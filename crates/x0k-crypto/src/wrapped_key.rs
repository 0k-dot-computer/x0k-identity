//! Password-wrapped signing keys — the password kind of user credential.
//!
//! x0k's identity design names three kinds of user credential; this module
//! is the password-wrapped one: an
//! Ed25519 signing key sealed under a key that Argon2id derives from a
//! password. The sealed form, [`WrappedKey`], is plain data that syncs like
//! any other bytes; opening it puts the secret in memory for one act and
//! erases it when the [`UnwrappedKey`] drops.
//!
//! It is as strong as its password. Every device that holds a wrapped copy
//! can guess at the password offline, and each guess costs one Argon2id
//! derivation at the version's parameters (below) and nothing more.
//!
//! # Version 1
//!
//! - **KDF:** Argon2id v1.3, 64 MiB of memory, three passes, four lanes,
//!   a 32-byte output — RFC 9106 §4's second recommended setting, sized for
//!   an interactive unlock on a phone or laptop. One derivation takes
//!   roughly 0.15 s on one core of a current desktop CPU and 0.3–0.6 s on
//!   a laptop core. The
//!   `argon2` crate fills the four lanes on one thread, so the unlock costs
//!   the same single-core time, while the lanes still set an attacker's
//!   memory-hardness. These are version 1's settled parameters: a phone
//!   pays the same 64 MiB, and a stronger cost is a new version, not a
//!   tunable.
//! - **Password:** Unicode NFC of the password, as UTF-8, so the same typed
//!   password opens the blob on every device whatever form its keyboard
//!   produced ("é" composed and "e" followed by U+0301 are one password).
//! - **Salt:** 16 random bytes per wrap.
//! - **AEAD:** AES-256-GCM, the cipher every other at-rest path in this
//!   crate uses, with a random 12-byte nonce. The key is fresh per salt, so
//!   no key ever sees a second nonce.
//! - **Associated data:** `magic ‖ version ‖ public key`, so an altered
//!   version or public key fails the tag exactly as a wrong password does.
//! - **Plaintext:** the 32-byte Ed25519 secret key (the RFC 8032 seed).
//!
//! The version fixes every parameter; nothing in the blob chooses a cost,
//! so a blob cannot ask a device for unbounded memory or for a cheap
//! derivation. A new cost or cipher is a new version.
//!
//! # Encoding (version 1, 113 bytes)
//!
//! ```text
//! magic "0KWK" (4) ‖ version 0x01 (1) ‖ salt (16) ‖ nonce (12)
//!   ‖ public key (32) ‖ ciphertext with GCM tag (32 + 16)
//! ```
//!
//! The encoding is canonical: one key, password, salt and nonce give one
//! byte string, and [`WrappedKey::from_bytes`] accepts exactly the strings
//! [`WrappedKey::to_bytes`] writes.
//!
//! # Refusals
//!
//! A wrong password and an altered blob are one refusal,
//! [`KeyWrapError::WrongPassword`]: the tag check cannot tell them apart and
//! the answer does not try. A blob whose secret does not derive its embedded
//! public key — which only a wrapper that knew the password could make — is
//! [`KeyWrapError::PublicKeyMismatch`]. A version this build does not know is
//! [`KeyWrapError::UnknownVersion`].
//!
//! # Wrapped secrets
//!
//! [`WrappedSecret`] seals any 32-byte secret, such as a keyring's erasure
//! root, under version 1's derivation and cipher, with its own magic `0KWS`
//! so neither form is ever read as the other. Its encoding is 81 bytes:
//!
//! ```text
//! magic "0KWS" (4) ‖ version 0x01 (1) ‖ salt (16) ‖ nonce (12)
//!   ‖ ciphertext with GCM tag (32 + 16)
//! ```
//!
//! Its associated data is `magic ‖ version`. A wrong password and an
//! altered blob are the one refusal [`KeyWrapError::WrongPassword`], as for a
//! wrapped key.
//!
//! # What is and is not erased
//!
//! The opened signing key, the opened secret, the decrypted seed, the
//! normalized password and the derived AES key are zeroized when they drop. Argon2id's 64 MiB of
//! work memory is not: the `argon2` crate frees it without clearing it.

#![allow(deprecated)] // aes-gcm 0.10 pins generic-array 0.14
use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use password_hash::rand_core::{OsRng, RngCore};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::storage::password_cipher;

/// Blob magic: `0KWK`, "0k wrapped key".
const MAGIC: &[u8; 4] = b"0KWK";
/// Blob magic: `0KWS`, "0k wrapped secret".
const SECRET_MAGIC: &[u8; 4] = b"0KWS";
/// Version 1: fixed 32-byte Ed25519 signing key.
const VERSION_1: u8 = 1;
/// Version 2: suite-tagged variable-length signing key (Ed25519, ML-DSA-65, HybridEd25519MlDsa65).
const VERSION_2: u8 = 2;

/// Version 1's Argon2id memory, in KiB: 64 MiB.
const V1_MEMORY_KIB: u32 = 64 * 1024;
/// Version 1's Argon2id passes over memory.
const V1_PASSES: u32 = 3;
/// Version 1's Argon2id lanes.
const V1_LANES: u32 = 4;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const PUBLIC_KEY_LEN: usize = 32;
const SECRET_LEN: usize = 32;
const TAG_LEN: usize = 16;
const CIPHERTEXT_LEN: usize = SECRET_LEN + TAG_LEN;
const HEADER_LEN: usize = MAGIC.len() + 1;

/// Length of a version-1 wrapped key's encoding.
pub const WRAPPED_KEY_V1_LEN: usize =
    HEADER_LEN + SALT_LEN + NONCE_LEN + PUBLIC_KEY_LEN + CIPHERTEXT_LEN;
/// Length of a version-1 wrapped secret's encoding.
pub const WRAPPED_SECRET_V1_LEN: usize = HEADER_LEN + SALT_LEN + NONCE_LEN + CIPHERTEXT_LEN;

/// What can go wrong wrapping, opening or signing. No variant carries the
/// password, the secret key or the plaintext; an error is safe to log.
#[derive(Debug, thiserror::Error)]
pub enum KeyWrapError {
    /// The password is wrong, or the blob was altered. One refusal for both.
    #[error("the password is wrong, or the wrapped key was altered")]
    WrongPassword,
    /// The blob opened, but its secret does not derive its public key.
    #[error("the wrapped key's secret does not derive the public key it names")]
    PublicKeyMismatch,
    /// The blob's version is one this build cannot open.
    #[error("wrapped key version {0}, which this build cannot open")]
    UnknownVersion(u8),
    /// The bytes are not a wrapped key: wrong magic, or the wrong length for
    /// their version.
    #[error("not a wrapped key ({len} bytes)")]
    Malformed { len: usize },
    /// Argon2id refused its inputs (a password longer than 2^32 − 1 bytes).
    #[error("password key derivation failed: {0}")]
    KeyDerivation(argon2::Error),
    /// AES-GCM refused to seal (a plaintext past its length bound).
    #[error("sealing the key failed")]
    Seal,
    /// The wrapped key names a signature suite this build cannot open or wrap.
    #[error("unsupported wrapped key suite {0:?}")]
    UnsupportedSuite(x0k_identity_types::crypto_upgrade::SignatureSuite),
}

/// An Ed25519 signing key sealed under a password, as plain data.
///
/// Built only by [`wrap_signing_key`] or [`WrappedKey::from_bytes`], so a
/// value of this type is always a version this build opens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedKey {
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    public_key: [u8; PUBLIC_KEY_LEN],
    ciphertext: [u8; CIPHERTEXT_LEN],
}

impl WrappedKey {
    /// The public key the wrapped secret signs for.
    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.public_key
    }

    /// The canonical encoding (module docs, "Encoding").
    pub fn to_bytes(&self) -> [u8; WRAPPED_KEY_V1_LEN] {
        let mut out = [0u8; WRAPPED_KEY_V1_LEN];
        let parts: [&[u8]; 6] = [
            MAGIC,
            &[VERSION_1],
            &self.salt,
            &self.nonce,
            &self.public_key,
            &self.ciphertext,
        ];
        let mut at = 0;
        for part in parts {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        out
    }

    /// Decode a canonical encoding. Refuses wrong magic or length as
    /// [`KeyWrapError::Malformed`] and any version but 1 as
    /// [`KeyWrapError::UnknownVersion`], whatever its length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyWrapError> {
        let malformed = KeyWrapError::Malformed { len: bytes.len() };
        if bytes.len() < HEADER_LEN || !bytes.starts_with(MAGIC) {
            return Err(malformed);
        }
        let version = bytes[MAGIC.len()];
        if version != VERSION_1 {
            return Err(KeyWrapError::UnknownVersion(version));
        }
        if bytes.len() != WRAPPED_KEY_V1_LEN {
            return Err(malformed);
        }
        let (salt, rest) = bytes[HEADER_LEN..].split_at(SALT_LEN);
        let (nonce, rest) = rest.split_at(NONCE_LEN);
        let (public_key, ciphertext) = rest.split_at(PUBLIC_KEY_LEN);
        let fixed = |_| KeyWrapError::Malformed { len: bytes.len() };
        Ok(Self {
            salt: salt.try_into().map_err(fixed)?,
            nonce: nonce.try_into().map_err(fixed)?,
            public_key: public_key.try_into().map_err(fixed)?,
            ciphertext: ciphertext.try_into().map_err(fixed)?,
        })
    }
}

/// An opened signing key, held for one act. The secret is in memory only
/// and is zeroized when this drops; it has no accessor.
pub struct UnwrappedKey {
    signing: SigningKey,
}

impl UnwrappedKey {
    /// Sign `message` with the opened key.
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing.sign(message)
    }

    /// The public key this opened key signs for.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }
}

impl std::fmt::Debug for UnwrappedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnwrappedKey")
            .field("public_key", &hex::encode(self.signing.verifying_key().as_bytes()))
            .finish_non_exhaustive()
    }
}

/// Wrap `signing_key` under `password` at version 1, with a fresh random
/// salt and nonce.
pub fn wrap_signing_key(
    signing_key: &SigningKey,
    password: &str,
) -> Result<WrappedKey, KeyWrapError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let secret = Zeroizing::new(signing_key.to_bytes());
    seal_v1(
        &secret,
        signing_key.verifying_key().to_bytes(),
        password,
        salt,
        nonce,
    )
}

/// Open `wrapped` with `password` for one act. See the module docs,
/// "Refusals", for what each refusal means.
pub fn unwrap_signing_key(
    wrapped: &WrappedKey,
    password: &str,
) -> Result<UnwrappedKey, KeyWrapError> {
    let cipher = v1_cipher(password, &wrapped.salt)?;
    let aad = associated_data(&wrapped.public_key);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&wrapped.nonce),
                Payload {
                    msg: &wrapped.ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| KeyWrapError::WrongPassword)?,
    );
    let secret: Zeroizing<[u8; SECRET_LEN]> = Zeroizing::new(
        plaintext
            .as_slice()
            .try_into()
            .map_err(|_| KeyWrapError::Malformed {
                len: WRAPPED_KEY_V1_LEN,
            })?,
    );
    let signing = SigningKey::from_bytes(&secret);
    if signing.verifying_key().to_bytes() != wrapped.public_key {
        return Err(KeyWrapError::PublicKeyMismatch);
    }
    Ok(UnwrappedKey { signing })
}

/// Open `wrapped`, sign `message` and drop the opened key before returning.
pub fn sign_once(
    wrapped: &WrappedKey,
    password: &str,
    message: &[u8],
) -> Result<Signature, KeyWrapError> {
    Ok(unwrap_signing_key(wrapped, password)?.sign(message))
}

/// A 32-byte secret sealed under a password, as plain data (module docs,
/// "Wrapped secrets").
///
/// Built only by [`wrap_secret`] or [`WrappedSecret::from_bytes`]. Its
/// `Debug` shows lengths only.
#[derive(Clone, PartialEq, Eq)]
pub struct WrappedSecret {
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    ciphertext: [u8; CIPHERTEXT_LEN],
}

impl std::fmt::Debug for WrappedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WrappedSecret").field("len", &WRAPPED_SECRET_V1_LEN).finish_non_exhaustive()
    }
}

impl WrappedSecret {
    /// The canonical encoding (module docs, "Wrapped secrets").
    pub fn to_bytes(&self) -> [u8; WRAPPED_SECRET_V1_LEN] {
        let mut out = [0u8; WRAPPED_SECRET_V1_LEN];
        let parts: [&[u8]; 5] = [SECRET_MAGIC, &[VERSION_1], &self.salt, &self.nonce, &self.ciphertext];
        let mut at = 0;
        for part in parts {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        out
    }

    /// Decode a canonical encoding, refusing as [`WrappedKey::from_bytes`]
    /// does.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyWrapError> {
        let malformed = || KeyWrapError::Malformed { len: bytes.len() };
        if bytes.len() < HEADER_LEN || !bytes.starts_with(SECRET_MAGIC) {
            return Err(malformed());
        }
        let version = bytes[SECRET_MAGIC.len()];
        if version != VERSION_1 {
            return Err(KeyWrapError::UnknownVersion(version));
        }
        if bytes.len() != WRAPPED_SECRET_V1_LEN {
            return Err(malformed());
        }
        let (salt, rest) = bytes[HEADER_LEN..].split_at(SALT_LEN);
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        Ok(Self {
            salt: salt.try_into().map_err(|_| malformed())?,
            nonce: nonce.try_into().map_err(|_| malformed())?,
            ciphertext: ciphertext.try_into().map_err(|_| malformed())?,
        })
    }
}

/// Seal `secret` under `password` at version 1, with a fresh random salt
/// and nonce.
pub fn wrap_secret(secret: &[u8; SECRET_LEN], password: &str) -> Result<WrappedSecret, KeyWrapError> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let cipher = v1_cipher(password, &salt)?;
    let aad = [SECRET_MAGIC.as_slice(), &[VERSION_1]].concat();
    let sealed = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: secret, aad: &aad })
        .map_err(|_| KeyWrapError::Seal)?;
    let ciphertext = sealed.as_slice().try_into().map_err(|_| KeyWrapError::Seal)?;
    Ok(WrappedSecret { salt, nonce, ciphertext })
}

/// Open `wrapped` with `password`. The secret is zeroized when the answer
/// drops.
pub fn unwrap_secret(
    wrapped: &WrappedSecret,
    password: &str,
) -> Result<Zeroizing<[u8; SECRET_LEN]>, KeyWrapError> {
    let cipher = v1_cipher(password, &wrapped.salt)?;
    let aad = [SECRET_MAGIC.as_slice(), &[VERSION_1]].concat();
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&wrapped.nonce), Payload { msg: &wrapped.ciphertext, aad: &aad })
            .map_err(|_| KeyWrapError::WrongPassword)?,
    );
    let mut secret = Zeroizing::new([0u8; SECRET_LEN]);
    if plaintext.len() != SECRET_LEN {
        return Err(KeyWrapError::Malformed { len: WRAPPED_SECRET_V1_LEN });
    }
    secret.copy_from_slice(&plaintext);
    Ok(secret)
}

/// Seal `secret` under `password` with the given salt and nonce, naming
/// `public_key`. [`wrap_signing_key`] draws the salt and nonce; tests pass
/// fixed ones to pin the encoding.
fn seal_v1(
    secret: &[u8; SECRET_LEN],
    public_key: [u8; PUBLIC_KEY_LEN],
    password: &str,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<WrappedKey, KeyWrapError> {
    let cipher = v1_cipher(password, &salt)?;
    let aad = associated_data(&public_key);
    let sealed = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: secret,
                aad: &aad,
            },
        )
        .map_err(|_| KeyWrapError::Seal)?;
    let ciphertext = sealed.as_slice().try_into().map_err(|_| KeyWrapError::Seal)?;
    Ok(WrappedKey {
        salt,
        nonce,
        public_key,
        ciphertext,
    })
}

/// Version 1's cipher: Argon2id over the NFC password and `salt`, keying
/// AES-256-GCM (module docs, "Version 1").
fn v1_cipher(password: &str, salt: &[u8; SALT_LEN]) -> Result<Aes256Gcm, KeyWrapError> {
    let password = nfc_password(password);
    password_cipher(&v1_kdf()?, password.as_bytes(), salt).map_err(KeyWrapError::KeyDerivation)
}

/// The password in Unicode NFC, in a buffer zeroized on drop. NFC grows a
/// string by at most three times, so the buffer never reallocates and
/// leaves no unerased copy behind.
fn nfc_password(password: &str) -> Zeroizing<String> {
    let mut normalized = Zeroizing::new(String::with_capacity(password.len() * 3));
    normalized.extend(password.nfc());
    normalized
}

/// Version 1's Argon2id instance (module docs, "Version 1").
fn v1_kdf() -> Result<Argon2<'static>, KeyWrapError> {
    let params = Params::new(V1_MEMORY_KIB, V1_PASSES, V1_LANES, Some(32))
        .map_err(KeyWrapError::KeyDerivation)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// `magic ‖ version ‖ public key`, the AEAD's associated data.
fn associated_data(public_key: &[u8; PUBLIC_KEY_LEN]) -> [u8; HEADER_LEN + PUBLIC_KEY_LEN] {
    let mut aad = [0u8; HEADER_LEN + PUBLIC_KEY_LEN];
    aad[..MAGIC.len()].copy_from_slice(MAGIC);
    aad[MAGIC.len()] = VERSION_1;
    aad[HEADER_LEN..].copy_from_slice(public_key);
    aad
}


/// A suite-agile password-wrapped signing key (`0KWK` v2), supporting Ed25519,
/// NIST FIPS 204 ML-DSA-65, and Hybrid Ed25519 + ML-DSA-65. Also decodes
/// legacy v1 (`0KWK` v1) blobs as `SignatureSuite::Ed25519`.
///
/// Wire encoding (v2):
/// `b"0KWK" || 0x02 || suite: u16_be || salt[16] || nonce[12] || pk_len: u16_be || pk || ct_len: u16_be || ct`
/// AEAD AAD binds `b"0KWK" || 0x02 || suite: u16_be || pk_len: u16_be || pk`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedSigningKey {
    version: u8,
    suite: x0k_identity_types::crypto_upgrade::SignatureSuite,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    public_key: Vec<u8>,
    ciphertext: Vec<u8>,
}

/// An opened suite-agile signing key, held for one act and zeroized on drop.
pub struct UnwrappedSigningKey {
    suite: x0k_identity_types::crypto_upgrade::SignatureSuite,
    secret_seed: Zeroizing<Vec<u8>>,
    public_key: Vec<u8>,
}

impl std::fmt::Debug for UnwrappedSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnwrappedSigningKey")
            .field("suite", &self.suite)
            .field("secret_seed", &"<redacted>")
            .field("public_key_len", &self.public_key.len())
            .finish()
    }
}

impl UnwrappedSigningKey {
    /// The suite of this unwrapped key.
    pub fn suite(&self) -> x0k_identity_types::crypto_upgrade::SignatureSuite {
        self.suite
    }

    /// The canonical public key bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Sign `message` with the opened key.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyWrapError> {
        use x0k_identity_types::crypto_upgrade::SignatureSuite;
        match self.suite {
            SignatureSuite::Ed25519 => {
                let seed = Zeroizing::new(
                    <[u8; 32]>::try_from(self.secret_seed.as_slice())
                        .map_err(|_| KeyWrapError::Malformed { len: self.secret_seed.len() })?,
                );
                let sk = SigningKey::from_bytes(&seed);
                Ok(sk.sign(message).to_bytes().to_vec())
            }
            SignatureSuite::MlDsa65 => {
                use libcrux_ml_dsa::ml_dsa_65;
                let seed = Zeroizing::new(
                    <[u8; 32]>::try_from(self.secret_seed.as_slice())
                        .map_err(|_| KeyWrapError::Malformed { len: self.secret_seed.len() })?,
                );
                let mut sk = Box::new(Zeroizing::new([0u8; ml_dsa_65::MLDSA65SigningKey::len()]));
                let mut pk = Box::new([0u8; ml_dsa_65::MLDSA65VerificationKey::len()]);
                ml_dsa_65::portable::generate_key_pair_mut(*seed, &mut **sk, &mut *pk);
                let mut rnd = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(&mut *rnd);
                let mut sig = [0u8; ml_dsa_65::MLDSA65Signature::len()];
                ml_dsa_65::portable::sign_mut(&**sk, message, &[], *rnd, &mut sig)
                    .map_err(|_| KeyWrapError::Seal)?;
                Ok(sig.to_vec())
            }
            SignatureSuite::HybridEd25519MlDsa65 => {
                use libcrux_ml_dsa::ml_dsa_65;
                if self.secret_seed.len() != 64 {
                    return Err(KeyWrapError::Malformed { len: self.secret_seed.len() });
                }
                let ed_seed = Zeroizing::new(
                    <[u8; 32]>::try_from(&self.secret_seed[..32])
                        .map_err(|_| KeyWrapError::Malformed { len: self.secret_seed.len() })?,
                );
                let pq_seed = Zeroizing::new(
                    <[u8; 32]>::try_from(&self.secret_seed[32..64])
                        .map_err(|_| KeyWrapError::Malformed { len: self.secret_seed.len() })?,
                );
                let ed_sk = SigningKey::from_bytes(&ed_seed);
                let mut pq_sk = Box::new(Zeroizing::new([0u8; ml_dsa_65::MLDSA65SigningKey::len()]));
                let mut pq_pk = Box::new([0u8; ml_dsa_65::MLDSA65VerificationKey::len()]);
                ml_dsa_65::portable::generate_key_pair_mut(*pq_seed, &mut **pq_sk, &mut *pq_pk);
                let mut rnd = Zeroizing::new([0u8; 32]);
                OsRng.fill_bytes(&mut *rnd);
                let mut pq_sig = [0u8; ml_dsa_65::MLDSA65Signature::len()];
                ml_dsa_65::portable::sign_mut(&**pq_sk, message, &[], *rnd, &mut pq_sig)
                    .map_err(|_| KeyWrapError::Seal)?;
                let mut out = Vec::with_capacity(64 + pq_sig.len());
                out.extend_from_slice(&ed_sk.sign(message).to_bytes());
                out.extend_from_slice(&pq_sig);
                Ok(out)
            }
            other => Err(KeyWrapError::UnsupportedSuite(other)),
        }
    }
}

fn derive_public_for_suite(
    suite: x0k_identity_types::crypto_upgrade::SignatureSuite,
    secret_seed: &[u8],
) -> Result<Vec<u8>, KeyWrapError> {
    use x0k_identity_types::crypto_upgrade::SignatureSuite;
    match suite {
        SignatureSuite::Ed25519 => {
            let seed = Zeroizing::new(
                <[u8; 32]>::try_from(secret_seed)
                    .map_err(|_| KeyWrapError::Malformed { len: secret_seed.len() })?,
            );
            Ok(SigningKey::from_bytes(&seed).verifying_key().to_bytes().to_vec())
        }
        SignatureSuite::MlDsa65 => {
            use libcrux_ml_dsa::ml_dsa_65;
            let seed = Zeroizing::new(
                <[u8; 32]>::try_from(secret_seed)
                    .map_err(|_| KeyWrapError::Malformed { len: secret_seed.len() })?,
            );
            let mut sk = Box::new(Zeroizing::new([0u8; ml_dsa_65::MLDSA65SigningKey::len()]));
            let mut pk = Box::new([0u8; ml_dsa_65::MLDSA65VerificationKey::len()]);
            ml_dsa_65::portable::generate_key_pair_mut(*seed, &mut **sk, &mut *pk);
            Ok(pk.as_slice().to_vec())
        }
        SignatureSuite::HybridEd25519MlDsa65 => {
            use libcrux_ml_dsa::ml_dsa_65;
            if secret_seed.len() != 64 {
                return Err(KeyWrapError::Malformed { len: secret_seed.len() });
            }
            let ed_seed = Zeroizing::new(
                <[u8; 32]>::try_from(&secret_seed[..32])
                    .map_err(|_| KeyWrapError::Malformed { len: secret_seed.len() })?,
            );
            let pq_seed = Zeroizing::new(
                <[u8; 32]>::try_from(&secret_seed[32..64])
                    .map_err(|_| KeyWrapError::Malformed { len: secret_seed.len() })?,
            );
            let ed_pk = SigningKey::from_bytes(&ed_seed).verifying_key().to_bytes();
            let mut pq_sk = Box::new(Zeroizing::new([0u8; ml_dsa_65::MLDSA65SigningKey::len()]));
            let mut pq_pk = Box::new([0u8; ml_dsa_65::MLDSA65VerificationKey::len()]);
            ml_dsa_65::portable::generate_key_pair_mut(*pq_seed, &mut **pq_sk, &mut *pq_pk);
            let mut out = Vec::with_capacity(32 + ml_dsa_65::MLDSA65VerificationKey::len());
            out.extend_from_slice(&ed_pk);
            out.extend_from_slice(pq_pk.as_slice());
            Ok(out)
        }
        other => Err(KeyWrapError::UnsupportedSuite(other)),
    }
}

fn associated_data_v2(
    suite: x0k_identity_types::crypto_upgrade::SignatureSuite,
    public_key: &[u8],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(MAGIC.len() + 1 + 2 + 2 + public_key.len());
    aad.extend_from_slice(MAGIC);
    aad.push(VERSION_2);
    aad.extend_from_slice(&suite.code().to_be_bytes());
    aad.extend_from_slice(&(public_key.len() as u16).to_be_bytes());
    aad.extend_from_slice(public_key);
    aad
}

impl WrappedSigningKey {
    /// The blob version (`1` for legacy Ed25519, `2` for suite-tagged).
    pub fn version(&self) -> u8 {
        self.version
    }

    /// The cryptographic suite of the wrapped signing key.
    pub fn suite(&self) -> x0k_identity_types::crypto_upgrade::SignatureSuite {
        self.suite
    }

    /// The canonical public key bytes.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Generate a fresh random key for `suite` (`Ed25519`, `MlDsa65`, or
    /// `HybridEd25519MlDsa65`) and seal its seed under `password` at v2.
    pub fn generate_and_wrap(
        suite: x0k_identity_types::crypto_upgrade::SignatureSuite,
        password: &str,
    ) -> Result<Self, KeyWrapError> {
        use x0k_identity_types::crypto_upgrade::SignatureSuite;
        let seed_len = match suite {
            SignatureSuite::Ed25519 | SignatureSuite::MlDsa65 => 32,
            SignatureSuite::HybridEd25519MlDsa65 => 64,
            other => return Err(KeyWrapError::UnsupportedSuite(other)),
        };
        let mut seed = Zeroizing::new(vec![0u8; seed_len]);
        OsRng.fill_bytes(&mut seed);
        Self::wrap_seed(suite, &seed, password)
    }

    /// Seal `secret_seed` for `suite` under `password` at version 2.
    pub fn wrap_seed(
        suite: x0k_identity_types::crypto_upgrade::SignatureSuite,
        secret_seed: &[u8],
        password: &str,
    ) -> Result<Self, KeyWrapError> {
        let public_key = derive_public_for_suite(suite, secret_seed)?;
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);
        let cipher = v1_cipher(password, &salt)?;
        let aad = associated_data_v2(suite, &public_key);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: secret_seed, aad: &aad })
            .map_err(|_| KeyWrapError::Seal)?;
        Ok(Self {
            version: VERSION_2,
            suite,
            salt,
            nonce,
            public_key,
            ciphertext,
        })
    }

    /// Open this wrapped key with `password`, verifying that the decrypted
    /// seed reproduces the public key bound in the header.
    pub fn unwrap(&self, password: &str) -> Result<UnwrappedSigningKey, KeyWrapError> {
        use x0k_identity_types::crypto_upgrade::SignatureSuite;
        let cipher = v1_cipher(password, &self.salt)?;
        let aad = if self.version == VERSION_1 {
            let pk_arr: [u8; PUBLIC_KEY_LEN] = self
                .public_key
                .as_slice()
                .try_into()
                .map_err(|_| KeyWrapError::Malformed { len: self.public_key.len() })?;
            associated_data(&pk_arr).to_vec()
        } else {
            associated_data_v2(self.suite, &self.public_key)
        };
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&self.nonce),
                    Payload { msg: &self.ciphertext, aad: &aad },
                )
                .map_err(|_| KeyWrapError::WrongPassword)?,
        );
        let expected_seed_len = match self.suite {
            SignatureSuite::Ed25519 | SignatureSuite::MlDsa65 => 32,
            SignatureSuite::HybridEd25519MlDsa65 => 64,
            other => return Err(KeyWrapError::UnsupportedSuite(other)),
        };
        if plaintext.len() != expected_seed_len {
            return Err(KeyWrapError::Malformed { len: plaintext.len() });
        }
        let derived_pk = derive_public_for_suite(self.suite, &plaintext)?;
        if derived_pk != self.public_key {
            return Err(KeyWrapError::PublicKeyMismatch);
        }
        Ok(UnwrappedSigningKey {
            suite: self.suite,
            secret_seed: plaintext,
            public_key: self.public_key.clone(),
        })
    }

    /// Encode to canonical `0KWK` bytes (v1 for v1 blobs, v2 for v2 blobs).
    pub fn to_bytes(&self) -> Vec<u8> {
        if self.version == VERSION_1 {
            let mut out = Vec::with_capacity(WRAPPED_KEY_V1_LEN);
            out.extend_from_slice(MAGIC);
            out.push(VERSION_1);
            out.extend_from_slice(&self.salt);
            out.extend_from_slice(&self.nonce);
            out.extend_from_slice(&self.public_key);
            out.extend_from_slice(&self.ciphertext);
            return out;
        }
        let mut out = Vec::with_capacity(
            HEADER_LEN + 2 + SALT_LEN + NONCE_LEN + 2 + self.public_key.len() + 2 + self.ciphertext.len(),
        );
        out.extend_from_slice(MAGIC);
        out.push(VERSION_2);
        out.extend_from_slice(&self.suite.code().to_be_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.public_key.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.public_key);
        out.extend_from_slice(&(self.ciphertext.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out
    }

    /// Decode either a v1 (`0KWK\x01`) or v2 (`0KWK\x02`) wrapped key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyWrapError> {
        use x0k_identity_types::crypto_upgrade::SignatureSuite;
        let malformed = || KeyWrapError::Malformed { len: bytes.len() };
        if bytes.len() < HEADER_LEN || !bytes.starts_with(MAGIC) {
            return Err(malformed());
        }
        match bytes[MAGIC.len()] {
            VERSION_1 => {
                let v1 = WrappedKey::from_bytes(bytes)?;
                Ok(Self {
                    version: VERSION_1,
                    suite: SignatureSuite::Ed25519,
                    salt: v1.salt,
                    nonce: v1.nonce,
                    public_key: v1.public_key.to_vec(),
                    ciphertext: v1.ciphertext.to_vec(),
                })
            }
            VERSION_2 => {
                let mut rest = &bytes[HEADER_LEN..];
                if rest.len() < 2 + SALT_LEN + NONCE_LEN + 2 {
                    return Err(malformed());
                }
                let suite = SignatureSuite::from_code(u16::from_be_bytes([rest[0], rest[1]]));
                if !matches!(
                    suite,
                    SignatureSuite::Ed25519 | SignatureSuite::MlDsa65 | SignatureSuite::HybridEd25519MlDsa65
                ) {
                    return Err(KeyWrapError::UnsupportedSuite(suite));
                }
                rest = &rest[2..];
                let salt: [u8; SALT_LEN] = rest[..SALT_LEN].try_into().map_err(|_| malformed())?;
                rest = &rest[SALT_LEN..];
                let nonce: [u8; NONCE_LEN] = rest[..NONCE_LEN].try_into().map_err(|_| malformed())?;
                rest = &rest[NONCE_LEN..];
                if rest.len() < 2 {
                    return Err(malformed());
                }
                let pk_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
                rest = &rest[2..];
                if rest.len() < pk_len + 2 {
                    return Err(malformed());
                }
                let public_key = rest[..pk_len].to_vec();
                rest = &rest[pk_len..];
                let ct_len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
                rest = &rest[2..];
                if rest.len() != ct_len || ct_len < TAG_LEN {
                    return Err(malformed());
                }
                let ciphertext = rest.to_vec();
                Ok(Self {
                    version: VERSION_2,
                    suite,
                    salt,
                    nonce,
                    public_key,
                    ciphertext,
                })
            }
            other => Err(KeyWrapError::UnknownVersion(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Verifier;

    const PASSWORD: &str = "correct horse battery staple";
    const SEED: [u8; SECRET_LEN] = [7; SECRET_LEN];
    const SALT: [u8; SALT_LEN] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const NONCE: [u8; NONCE_LEN] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
    ];

    /// `seal_v1(SEED, pk(SEED), PASSWORD, SALT, NONCE)`, computed outside this
    /// crate: Ed25519 public key and Argon2id (m=65536, t=3, p=4) from the
    /// OpenSSL 3.6 CLI, AES-256-GCM from libcrypto's EVP interface.
    /// `PASSWORD` is ASCII, which NFC leaves unchanged, so OpenSSL's
    /// derivation over its raw bytes is version 1's derivation.
    const GOLDEN_V1: &str = "304b574b01000102030405060708090a0b0c0d0e0f101112131415161718191a1b\
        ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c\
        294e256cd39a7b37647d7feaadb9500dcc52135e852e456f2e55862297bedff3\
        ad89b52a94c3892964a9e5922590bd54";
    const GOLDEN_PUBLIC_KEY: &str =
        "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&SEED)
    }

    fn wrapped() -> WrappedKey {
        wrap_signing_key(&signing_key(), PASSWORD).expect("wrap")
    }

    fn golden_bytes() -> Vec<u8> {
        hex::decode(GOLDEN_V1).expect("golden hex")
    }

    /// Flip one bit of the encoding at `at` and decode it again.
    fn tampered(wrapped: &WrappedKey, at: usize) -> WrappedKey {
        let mut bytes = wrapped.to_bytes();
        bytes[at] ^= 0x01;
        WrappedKey::from_bytes(&bytes).expect("tampered bytes still decode")
    }

    fn assert_wrong_password(result: Result<UnwrappedKey, KeyWrapError>) {
        match result {
            Err(KeyWrapError::WrongPassword) => {}
            other => panic!("expected WrongPassword, got {other:?}"),
        }
    }

    #[test]
    fn a_wrapped_key_round_trips_through_its_encoding_and_password() {
        let wrapped = wrapped();
        let decoded = WrappedKey::from_bytes(&wrapped.to_bytes()).expect("decode");
        assert_eq!(decoded, wrapped);
        let opened = unwrap_signing_key(&decoded, PASSWORD).expect("unwrap");
        assert_eq!(opened.verifying_key(), signing_key().verifying_key());
        assert_eq!(decoded.public_key(), signing_key().verifying_key().as_bytes());
    }

    #[test]
    fn each_wrap_draws_a_fresh_salt_and_nonce() {
        let first = wrapped();
        let second = wrapped();
        assert_ne!(first.salt, second.salt);
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);
    }

    #[test]
    fn composed_and_decomposed_forms_of_one_password_open_the_same_blob() {
        let composed = "caf\u{e9} cr\u{e8}me";
        let decomposed = "cafe\u{301} cre\u{300}me";
        assert_ne!(composed.as_bytes(), decomposed.as_bytes());
        let public_key = signing_key().verifying_key().to_bytes();
        let from_composed = seal_v1(&SEED, public_key, composed, SALT, NONCE).expect("seal");
        let from_decomposed = seal_v1(&SEED, public_key, decomposed, SALT, NONCE).expect("seal");
        assert_eq!(from_composed, from_decomposed);
        let wrapped = wrap_signing_key(&signing_key(), decomposed).expect("wrap");
        let opened = unwrap_signing_key(&wrapped, composed).expect("composed opens");
        assert_eq!(opened.verifying_key(), signing_key().verifying_key());
        let wrapped = wrap_signing_key(&signing_key(), composed).expect("wrap");
        let opened = unwrap_signing_key(&wrapped, decomposed).expect("decomposed opens");
        assert_eq!(opened.verifying_key(), signing_key().verifying_key());
    }

    #[test]
    fn a_wrong_password_is_refused() {
        assert_wrong_password(unwrap_signing_key(&wrapped(), "correct horse battery stapler"));
    }

    #[test]
    fn an_altered_salt_nonce_ciphertext_or_public_key_is_the_wrong_password_refusal() {
        let wrapped = wrapped();
        let salt_at = HEADER_LEN;
        let nonce_at = salt_at + SALT_LEN;
        let public_key_at = nonce_at + NONCE_LEN;
        let ciphertext_at = public_key_at + PUBLIC_KEY_LEN;
        let tag_at = WRAPPED_KEY_V1_LEN - 1;
        for at in [salt_at, nonce_at, public_key_at, ciphertext_at, tag_at] {
            assert_wrong_password(unwrap_signing_key(&tampered(&wrapped, at), PASSWORD));
        }
    }

    #[test]
    fn a_blob_naming_a_public_key_its_secret_does_not_derive_is_refused() {
        let other = SigningKey::from_bytes(&[9; SECRET_LEN]).verifying_key().to_bytes();
        let lying = seal_v1(&SEED, other, PASSWORD, SALT, NONCE).expect("seal");
        match unwrap_signing_key(&lying, PASSWORD) {
            Err(KeyWrapError::PublicKeyMismatch) => {}
            other => panic!("expected PublicKeyMismatch, got {other:?}"),
        }
    }

    #[test]
    fn an_unknown_version_is_refused_whatever_its_length() {
        let mut bytes = wrapped().to_bytes().to_vec();
        bytes[MAGIC.len()] = 2;
        assert!(matches!(
            WrappedKey::from_bytes(&bytes),
            Err(KeyWrapError::UnknownVersion(2))
        ));
        bytes.push(0);
        assert!(matches!(
            WrappedKey::from_bytes(&bytes),
            Err(KeyWrapError::UnknownVersion(2))
        ));
        bytes[MAGIC.len()] = 0;
        assert!(matches!(
            WrappedKey::from_bytes(&bytes),
            Err(KeyWrapError::UnknownVersion(0))
        ));
    }

    #[test]
    fn wrong_magic_or_length_is_malformed() {
        let good = wrapped().to_bytes();
        let mut magic = good;
        magic[0] = b'X';
        assert!(matches!(
            WrappedKey::from_bytes(&magic),
            Err(KeyWrapError::Malformed { len: WRAPPED_KEY_V1_LEN })
        ));
        assert!(matches!(
            WrappedKey::from_bytes(&good[..WRAPPED_KEY_V1_LEN - 1]),
            Err(KeyWrapError::Malformed { .. })
        ));
        let mut long = good.to_vec();
        long.push(0);
        assert!(matches!(
            WrappedKey::from_bytes(&long),
            Err(KeyWrapError::Malformed { .. })
        ));
        assert!(matches!(
            WrappedKey::from_bytes(&good[..3]),
            Err(KeyWrapError::Malformed { len: 3 })
        ));
    }

    #[test]
    fn a_wrapped_secret_round_trips_through_its_encoding_and_password() {
        let secret = [42u8; SECRET_LEN];
        let wrapped = wrap_secret(&secret, PASSWORD).expect("wrap");
        let decoded = WrappedSecret::from_bytes(&wrapped.to_bytes()).expect("decode");
        assert_eq!(decoded, wrapped);
        assert_eq!(*unwrap_secret(&decoded, PASSWORD).expect("unwrap"), secret);
        assert_ne!(wrap_secret(&secret, PASSWORD).expect("wrap").to_bytes(), wrapped.to_bytes(), "a fresh salt and nonce");
    }

    #[test]
    fn a_wrapped_secret_refuses_a_wrong_password_or_an_altered_byte() {
        let wrapped = wrap_secret(&[42u8; SECRET_LEN], PASSWORD).expect("wrap");
        assert!(matches!(unwrap_secret(&wrapped, "correct horse battery stapler"), Err(KeyWrapError::WrongPassword)));
        for at in [HEADER_LEN, HEADER_LEN + SALT_LEN, WRAPPED_SECRET_V1_LEN - 1] {
            let mut bytes = wrapped.to_bytes();
            bytes[at] ^= 0x01;
            let altered = WrappedSecret::from_bytes(&bytes).expect("still decodes");
            assert!(matches!(unwrap_secret(&altered, PASSWORD), Err(KeyWrapError::WrongPassword)), "byte {at}");
        }
    }

    #[test]
    fn a_wrapped_key_and_a_wrapped_secret_are_never_read_as_each_other() {
        let secret = wrap_secret(&[42u8; SECRET_LEN], PASSWORD).expect("wrap").to_bytes();
        assert!(matches!(WrappedKey::from_bytes(&secret), Err(KeyWrapError::Malformed { .. })));
        assert!(matches!(WrappedSecret::from_bytes(&wrapped().to_bytes()), Err(KeyWrapError::Malformed { .. })));
        assert!(!format!("{:?}", WrappedSecret::from_bytes(&secret).expect("decode")).contains("ciphertext"));
    }

    #[test]
    fn the_version_1_encoding_matches_its_golden_vector() {
        let sealed = seal_v1(
            &SEED,
            signing_key().verifying_key().to_bytes(),
            PASSWORD,
            SALT,
            NONCE,
        )
        .expect("seal");
        assert_eq!(WRAPPED_KEY_V1_LEN, 113);
        assert_eq!(hex::encode(sealed.to_bytes()), hex::encode(golden_bytes()));
        assert_eq!(hex::encode(sealed.public_key()), GOLDEN_PUBLIC_KEY);
    }

    #[test]
    fn the_golden_vector_opens_to_its_seed() {
        let golden = WrappedKey::from_bytes(&golden_bytes()).expect("decode golden");
        let opened = unwrap_signing_key(&golden, PASSWORD).expect("unwrap golden");
        assert_eq!(opened.verifying_key(), signing_key().verifying_key());
    }

    #[test]
    fn sign_once_verifies_under_the_embedded_public_key() {
        let wrapped = wrapped();
        let message = b"approve: register device";
        let signature = sign_once(&wrapped, PASSWORD, message).expect("sign");
        let embedded = VerifyingKey::from_bytes(wrapped.public_key()).expect("public key");
        embedded.verify(message, &signature).expect("verifies");
        assert!(embedded.verify(b"approve: something else", &signature).is_err());
        assert!(matches!(
            sign_once(&wrapped, "not the password", message),
            Err(KeyWrapError::WrongPassword)
        ));
    }

    #[test]
    fn an_opened_key_prints_only_its_public_key() {
        let opened = unwrap_signing_key(&wrapped(), PASSWORD).expect("unwrap");
        let printed = format!("{opened:?}");
        assert!(printed.contains(GOLDEN_PUBLIC_KEY));
        assert!(!printed.contains(&hex::encode(SEED)));
    }

    #[test]
    fn wrapped_signing_key_v2_round_trips_ml_dsa_65_and_hybrid_and_rejects_tamper() {
        use crate::upgrade_keys::CompositeSuiteVerifier;
        use x0k_identity_types::crypto_upgrade::{
            SignatureSuite, SuiteVerifier, TaggedPublicKey, TaggedSignature,
        };

        let verifier = CompositeSuiteVerifier;
        let msg = b"x0k-wrapped-pq-signing-test";

        for suite in [
            SignatureSuite::Ed25519,
            SignatureSuite::MlDsa65,
            SignatureSuite::HybridEd25519MlDsa65,
        ] {
            let wrapped = WrappedSigningKey::generate_and_wrap(suite, PASSWORD).unwrap();
            assert_eq!(wrapped.version(), VERSION_2);
            assert_eq!(wrapped.suite(), suite);
            let encoded = wrapped.to_bytes();
            let decoded = WrappedSigningKey::from_bytes(&encoded).unwrap();
            assert_eq!(decoded, wrapped);

            let unwrapped = decoded.unwrap(PASSWORD).unwrap();
            let sig = unwrapped.sign(msg).unwrap();
            assert!(verifier
                .verify(
                    &TaggedPublicKey { suite, bytes: unwrapped.public_key().to_vec() },
                    msg,
                    &TaggedSignature { suite, bytes: sig },
                )
                .unwrap());

            // Wrong password fails closed
            assert!(matches!(decoded.unwrap("wrong password"), Err(KeyWrapError::WrongPassword)));

            // Flipping the suite tag in the header fails AEAD AAD check
            let mut mutated = encoded.clone();
            mutated[6] ^= 0x01;
            if let Ok(bad) = WrappedSigningKey::from_bytes(&mutated) {
                assert!(matches!(bad.unwrap(PASSWORD), Err(KeyWrapError::WrongPassword)));
            }
        }

        // Legacy v1 WrappedKey decodes through WrappedSigningKey::from_bytes as Ed25519
        let sk = SigningKey::from_bytes(&[0x5a; 32]);
        let v1 = wrap_signing_key(&sk, PASSWORD).unwrap();
        let compat = WrappedSigningKey::from_bytes(&v1.to_bytes()).unwrap();
        assert_eq!(compat.version(), VERSION_1);
        assert_eq!(compat.suite(), SignatureSuite::Ed25519);
        assert_eq!(compat.to_bytes(), v1.to_bytes());
        let sig = compat.unwrap(PASSWORD).unwrap().sign(msg).unwrap();
        assert!(verifier
            .verify(
                &TaggedPublicKey {
                    suite: SignatureSuite::Ed25519,
                    bytes: compat.public_key().to_vec(),
                },
                msg,
                &TaggedSignature { suite: SignatureSuite::Ed25519, bytes: sig },
            )
            .unwrap());
    }
}
