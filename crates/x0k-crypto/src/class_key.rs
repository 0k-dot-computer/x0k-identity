//! Class keys — sealing bytes at rest under the owner's identity.
//!
//! x0k's encrypt-at-rest decision (§3 of that ADR) places sealing beneath the
//! lowest edge: a data key is never a value an application, a guest program,
//! or an agent can hold. This module is that floor. What leaves it is a
//! [`ClassKey`]/[`ClassKeyring`] *handle* whose only observable operations are
//! `seal` and `open`; the key bytes have no accessor and are zeroized on drop.
//! The store above the floor holds the handle and moves ciphertext.
//!
//! §4 chains class keys to the owner's identity: they are derived from the
//! profile's BIP39 master seed, so readability follows the owner rather than
//! the machine, and the seed phrase already written down is the whole recovery
//! story. Derivation happens here, on a device that holds the seed, and the
//! seed is not retained past construction — [`ClassKeyring::from_master_seed`]
//! derives the enabled classes and drops it.
//!
//! ## What this module deliberately does not decide
//!
//! The ADR leaves rotation, sharing, and per-class-vs-single-owner-key open,
//! and this module answers none of them. The interim reading it is built
//! under is **one owner key with per-class enablement**: a class is either
//! enabled on the keyring or it is not, and nothing here or above depends on
//! two classes having *different* keys. That the derivation is labelled per
//! class (§4 "labelled by owner and class") is a labelling choice which admits
//! either answer later; it is not a ruling that per-class blast-radius
//! containment is the design. See `sealed_class_label` and
//! [`ClassKeyring::open`] for where the reading bites.
//!
//! Rotation and sharing are simply absent. The header's `version` byte is the
//! hook a rotation scheme would hang a key epoch off; until one exists, a
//! device that derives a class key can read that class forever, which the ADR
//! states as a known consequence rather than an oversight.

#![allow(deprecated)] // aes-gcm 0.10 pins generic-array 0.14
use std::collections::BTreeMap;

use aes_gcm::{
    aead::{Aead, Payload},
    AeadCore, Aes256Gcm, Key, KeyInit, Nonce,
};
use hkdf::Hkdf;
use password_hash::rand_core::OsRng;
use sha2::Sha256;
use zeroize::Zeroizing;

/// What can go wrong sealing or opening. No variant carries key material,
/// plaintext, or ciphertext — an error is safe to log at any level.
#[derive(Debug, thiserror::Error)]
pub enum ClassKeyError {
    #[error("class label must be 1..=255 bytes of [A-Za-z0-9._-]")]
    InvalidClassLabel,
    #[error("key derivation failed")]
    Derivation,
    #[error("sealing failed")]
    Seal,
    #[error("unsealing failed: wrong key, wrong class, or altered bytes")]
    Open,
    #[error("not a sealed blob, or truncated")]
    Malformed,
    #[error("sealed blob has envelope version {0}, which this build cannot open")]
    UnsupportedVersion(u8),
    #[error("class {0:?} is not enabled on this keyring")]
    ClassNotEnabled(String),
}

/// Envelope magic: `0KSL`, "0k sealed".
const MAGIC: &[u8; 4] = b"0KSL";
/// Envelope version. Bumped when the layout or the AEAD changes.
const VERSION: u8 = 1;
/// AEAD identifier for AES-256-GCM. AES-GCM is what every other at-rest path
/// in `x0k-crypto` already uses (`storage::SoftwareSecureStorage`,
/// `Fido2SecureStorage`) and `aes-gcm` is already in the tree — sealing adds
/// no new cryptographic dependency and no second cipher to reason about.
const AEAD_AES_256_GCM: u8 = 1;
const NONCE_LEN: usize = 12;
/// Bytes before the variable-length label: magic(4) version(1) aead(1)
/// label_len(1) nonce(12).
const HEADER_FIXED_LEN: usize = 4 + 1 + 1 + 1 + NONCE_LEN;

/// # Sealed blob layout
///
/// ```text
/// offset  size  field
/// ------  ----  ----------------------------------------------------------
///      0     4  magic       b"0KSL"
///      4     1  version     envelope version (currently 1)
///      5     1  aead        AEAD identifier (1 = AES-256-GCM)
///      6     1  label_len   L, length of the class label in bytes (1..=255)
///      7    12  nonce       AES-GCM nonce, freshly random per seal
///     19     L  label       class label, UTF-8, [A-Za-z0-9._-]
///   19+L   ..N  ciphertext  AES-256-GCM ciphertext ‖ 16-byte tag
/// ```
///
/// The whole header — bytes `0..19+L` — is the AEAD's **associated data**, so
/// it is authenticated but not encrypted. Two consequences are the point of
/// putting it there. A reader can learn which class a blob belongs to without
/// holding any key, which is what lets `open` select a key and lets tooling on
/// a node that cannot read a blob still report it honestly as *encrypted*
/// rather than as corruption. And nobody can relabel a blob, downgrade its
/// version, or swap its nonce without the tag check failing: the framing is as
/// unforgeable as the contents.
///
/// The label is plaintext metadata, and that is a deliberate, bounded leak —
/// "this blob is a session transcript" is visible to any holder. Nothing more
/// specific than the class name is exposed.
struct SealedHeader<'a> {
    nonce: [u8; NONCE_LEN],
    label: &'a str,
    /// `sealed[..header_len]` — the exact bytes fed to the AEAD as AAD.
    header_len: usize,
}

/// Parse and validate the envelope header of `sealed`.
fn parse_header(sealed: &[u8]) -> Result<SealedHeader<'_>, ClassKeyError> {
    if sealed.len() < HEADER_FIXED_LEN || &sealed[..4] != MAGIC {
        return Err(ClassKeyError::Malformed);
    }
    let version = sealed[4];
    if version != VERSION {
        return Err(ClassKeyError::UnsupportedVersion(version));
    }
    if sealed[5] != AEAD_AES_256_GCM {
        return Err(ClassKeyError::UnsupportedVersion(version));
    }
    let label_len = sealed[6] as usize;
    let header_len = HEADER_FIXED_LEN + label_len;
    if label_len == 0 || sealed.len() < header_len {
        return Err(ClassKeyError::Malformed);
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&sealed[7..HEADER_FIXED_LEN]);
    let label = std::str::from_utf8(&sealed[HEADER_FIXED_LEN..header_len])
        .map_err(|_| ClassKeyError::Malformed)?;
    Ok(SealedHeader {
        nonce,
        label,
        header_len,
    })
}

/// The class a sealed blob belongs to, readable without any key.
///
/// This is what makes "a node without the key cannot inspect its own store"
/// (`encrypt-at-rest` Consequences) survivable: inventory and repair tooling
/// can name what it is holding even when it cannot open it.
pub fn sealed_class_label(sealed: &[u8]) -> Result<&str, ClassKeyError> {
    parse_header(sealed).map(|h| h.label)
}

/// Whether `bytes` carry the sealed envelope at all.
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.len() >= HEADER_FIXED_LEN && &bytes[..4] == MAGIC
}

/// Class labels are constrained so the derivation info string below can join
/// them with `:` unambiguously — and so a label can never be confused for a
/// path segment or an owner DID (which contains `:` itself).
fn validate_class_label(label: &str) -> Result<(), ClassKeyError> {
    if label.is_empty() || label.len() > 255 {
        return Err(ClassKeyError::InvalidClassLabel);
    }
    if label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        Ok(())
    } else {
        Err(ClassKeyError::InvalidClassLabel)
    }
}

/// HKDF info prefix. Mirrors the labelling discipline of the identity floor's
/// existing real HKDF (`x0k-fido2::storage`, which expands
/// `b"x0k-identity-v1"` with no salt): a versioned, purpose-naming label so
/// two derivations from the same seed can never collide.
///
/// The label reads `x0k-class-key:v1:<class>:<owner>`. Class comes before
/// owner because the class charset excludes `:` while an owner DID contains
/// it — putting the free-form field last is what makes the joined string
/// injective, and injectivity is the whole safety property of an info string.
fn derivation_info(class_label: &str, owner: &str) -> String {
    format!("x0k-class-key:v1:{class_label}:{owner}")
}

/// A sealing handle for one (owner × class). Holds key material; exposes none.
pub struct ClassKey {
    label: String,
    /// Zeroized on drop. There is no accessor, by construction: §3's rule is
    /// that the key never becomes a value a layer above can hold.
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for ClassKey {
    /// Prints the class, never the key. A `{:?}` of a key handle appearing in
    /// a log line must not be the way key material escapes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClassKey")
            .field("class", &self.label)
            .finish_non_exhaustive()
    }
}

/// Derive the key for one (owner × class) from the profile's BIP39 master
/// seed (`encrypt-at-rest` §4).
///
/// The full 64-byte seed is the input keying material — unlike
/// `DerivedKeys::from_seed`, which takes only the first 32 bytes because
/// Ed25519 wants exactly that. Nothing is discarded here.
pub fn derive_class_key(
    master_seed: &[u8; 64],
    owner: &str,
    class_label: &str,
) -> Result<ClassKey, ClassKeyError> {
    validate_class_label(class_label)?;
    let hk = Hkdf::<Sha256>::new(None, master_seed);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(derivation_info(class_label, owner).as_bytes(), &mut *okm)
        .map_err(|_| ClassKeyError::Derivation)?;
    Ok(ClassKey {
        label: class_label.to_string(),
        key: okm,
    })
}

impl ClassKey {
    /// The class this key seals for.
    pub fn label(&self) -> &str {
        &self.label
    }

    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&*self.key))
    }

    /// Seal `plaintext` into a framed blob (see `SealedHeader`).
    ///
    /// The nonce is fresh and random per call, which is why sealing the same
    /// bytes twice yields two different blobs with two different content
    /// hashes. That costs cross-copy deduplication for sealed classes — a
    /// consequence `encrypt-at-rest` names and accepts — and buys the property
    /// that matters more: identical plaintexts are not identifiable as such by
    /// a holder who cannot read them.
    ///
    /// Random 96-bit nonces under a per-class key are safe well past any
    /// plausible volume for a sealed class (birthday-bound collision risk
    /// stays below 2^-32 out to ~2^32 seals under one key).
    pub fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, ClassKeyError> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let label = self.label.as_bytes();
        debug_assert!(label.len() <= 255, "label length validated at derivation");

        let mut sealed = Vec::with_capacity(HEADER_FIXED_LEN + label.len() + plaintext.len() + 16);
        sealed.extend_from_slice(MAGIC);
        sealed.push(VERSION);
        sealed.push(AEAD_AES_256_GCM);
        sealed.push(label.len() as u8);
        sealed.extend_from_slice(&nonce);
        sealed.extend_from_slice(label);

        let ciphertext = self
            .cipher()
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &sealed,
                },
            )
            .map_err(|_| ClassKeyError::Seal)?;
        sealed.extend_from_slice(&ciphertext);
        Ok(sealed)
    }

    /// Open a blob sealed for this key's class.
    ///
    /// Every failure — wrong key, wrong class, flipped bit, truncated tail —
    /// arrives as [`ClassKeyError::Open`] with nothing recoverable in it. A
    /// caller learns that it may not read these bytes and no more.
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, ClassKeyError> {
        let header = parse_header(sealed)?;
        if header.label != self.label {
            return Err(ClassKeyError::Open);
        }
        self.cipher()
            .decrypt(
                Nonce::from_slice(&header.nonce),
                Payload {
                    msg: &sealed[header.header_len..],
                    aad: &sealed[..header.header_len],
                },
            )
            .map_err(|_| ClassKeyError::Open)
    }
}

/// The set of classes this profile has confidentiality enabled for.
///
/// A keyring is the whole of "who can read what" as far as this slice is
/// concerned: a class present is readable, a class absent is refused. The
/// declarative policy surface that decides *which* classes are present — the
/// per-(owner × class) confidentiality target of `encrypt-at-rest` §1 — is not
/// built yet; today the caller passes the list.
pub struct ClassKeyring {
    keys: BTreeMap<String, ClassKey>,
}

impl std::fmt::Debug for ClassKeyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClassKeyring")
            .field("classes", &self.keys.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl ClassKeyring {
    /// Derive keys for `enabled_classes` and forget the seed.
    ///
    /// Eager derivation is what lets the keyring not retain the master seed:
    /// enabling a class later means building a new keyring on a device that
    /// holds the seed, not keeping the seed around in case.
    pub fn from_master_seed(
        master_seed: &[u8; 64],
        owner: &str,
        enabled_classes: &[&str],
    ) -> Result<Self, ClassKeyError> {
        let mut keys = BTreeMap::new();
        for class in enabled_classes {
            let key = derive_class_key(master_seed, owner, class)?;
            keys.insert(key.label.clone(), key);
        }
        Ok(Self { keys })
    }

    /// Build from already-derived keys — the shape a paired device uses, which
    /// receives class keys through the pairing trusted flow rather than
    /// deriving them (`encrypt-at-rest` §4). That flow is not built yet; this
    /// constructor is the seam it will attach to.
    pub fn from_keys(keys: impl IntoIterator<Item = ClassKey>) -> Self {
        Self {
            keys: keys.into_iter().map(|k| (k.label.clone(), k)).collect(),
        }
    }

    /// Class labels this keyring can read and write.
    pub fn enabled_classes(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }

    pub fn is_enabled(&self, class_label: &str) -> bool {
        self.keys.contains_key(class_label)
    }

    /// Seal for `class_label`, or refuse if the class is not enabled.
    pub fn seal(&self, class_label: &str, plaintext: &[u8]) -> Result<Vec<u8>, ClassKeyError> {
        self.keys
            .get(class_label)
            .ok_or_else(|| ClassKeyError::ClassNotEnabled(class_label.to_string()))?
            .seal(plaintext)
    }

    /// Open a blob, selecting the key by the class named in its header.
    ///
    /// Selecting by header is where the interim "one owner key with per-class
    /// enablement" reading bites: because the label is authenticated, this
    /// dispatch is safe under *either* answer to the ADR's per-class-key open
    /// question. If per-class derivation is later collapsed to a single owner
    /// key, the lookup becomes a membership check and nothing above changes.
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, ClassKeyError> {
        let label = sealed_class_label(sealed)?;
        self.keys
            .get(label)
            .ok_or_else(|| ClassKeyError::ClassNotEnabled(label.to_string()))?
            .open(sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "did:key:z6MkExampleOwnerIdentifier";
    const OTHER_OWNER: &str = "did:key:z6MkSomeoneElseEntirely";
    const CLASS: &str = "session-transcript";

    fn seed(fill: u8) -> [u8; 64] {
        [fill; 64]
    }

    #[test]
    fn seals_and_unseals_a_round_trip() {
        let key = derive_class_key(&seed(1), OWNER, CLASS).unwrap();
        let plaintext = b"{\"type\":\"user\",\"secret\":\"sk-do-not-replicate\"}\n";

        let sealed = key.seal(plaintext).unwrap();

        assert_eq!(key.open(&sealed).unwrap(), plaintext);
    }

    #[test]
    fn ciphertext_does_not_contain_the_plaintext() {
        let key = derive_class_key(&seed(1), OWNER, CLASS).unwrap();
        let needle = b"sk-do-not-replicate";
        let sealed = key.seal(b"prefix sk-do-not-replicate suffix").unwrap();

        assert!(
            !sealed.windows(needle.len()).any(|w| w == needle),
            "sealed blob leaked its plaintext"
        );
    }

    #[test]
    fn header_layout_is_the_documented_one() {
        let key = derive_class_key(&seed(1), OWNER, CLASS).unwrap();
        let sealed = key.seal(b"body").unwrap();

        assert_eq!(&sealed[..4], MAGIC);
        assert_eq!(sealed[4], VERSION);
        assert_eq!(sealed[5], AEAD_AES_256_GCM);
        assert_eq!(sealed[6] as usize, CLASS.len());
        let header_len = HEADER_FIXED_LEN + CLASS.len();
        assert_eq!(&sealed[HEADER_FIXED_LEN..header_len], CLASS.as_bytes());
        // 4 bytes of body + a 16-byte GCM tag.
        assert_eq!(sealed.len(), header_len + 4 + 16);
        assert!(is_sealed(&sealed));
    }

    #[test]
    fn the_class_is_readable_without_a_key() {
        let key = derive_class_key(&seed(1), OWNER, CLASS).unwrap();
        let sealed = key.seal(b"body").unwrap();

        assert_eq!(sealed_class_label(&sealed).unwrap(), CLASS);
    }

    #[test]
    fn derivation_is_deterministic_and_separated_by_owner_and_class() {
        let a = derive_class_key(&seed(1), OWNER, CLASS).unwrap();
        let again = derive_class_key(&seed(1), OWNER, CLASS).unwrap();
        assert_eq!(*a.key, *again.key, "same seed+owner+class must re-derive");

        let other_class = derive_class_key(&seed(1), OWNER, "journal").unwrap();
        let other_owner = derive_class_key(&seed(1), OTHER_OWNER, CLASS).unwrap();
        let other_seed = derive_class_key(&seed(2), OWNER, CLASS).unwrap();

        assert_ne!(*a.key, *other_class.key);
        assert_ne!(*a.key, *other_owner.key);
        assert_ne!(*a.key, *other_seed.key);
    }

    #[test]
    fn a_wrong_key_fails_cleanly() {
        let mine = derive_class_key(&seed(1), OWNER, CLASS).unwrap();
        let theirs = derive_class_key(&seed(2), OWNER, CLASS).unwrap();
        let sealed = mine.seal(b"private").unwrap();

        let err = theirs.open(&sealed).unwrap_err();

        assert!(matches!(err, ClassKeyError::Open));
        // The refusal says nothing about the bytes it refused.
        assert!(!err.to_string().contains("private"));
    }

    #[test]
    fn a_key_for_another_class_will_not_open_it() {
        let seed = seed(1);
        let transcripts = derive_class_key(&seed, OWNER, CLASS).unwrap();
        let journal = derive_class_key(&seed, OWNER, "journal").unwrap();
        let sealed = transcripts.seal(b"private").unwrap();

        assert!(matches!(journal.open(&sealed), Err(ClassKeyError::Open)));
    }

    #[test]
    fn tampering_with_the_authenticated_header_is_detected() {
        let key = derive_class_key(&seed(1), OWNER, CLASS).unwrap();
        let sealed = key.seal(b"private").unwrap();

        // Flip a nonce byte: still parses as a header, fails the tag check.
        let mut nonce_tampered = sealed.clone();
        nonce_tampered[8] ^= 0xff;
        assert!(matches!(
            key.open(&nonce_tampered),
            Err(ClassKeyError::Open)
        ));

        // Flip a ciphertext byte.
        let mut body_tampered = sealed.clone();
        let last = body_tampered.len() - 1;
        body_tampered[last] ^= 0xff;
        assert!(matches!(key.open(&body_tampered), Err(ClassKeyError::Open)));
    }

    #[test]
    fn a_non_sealed_blob_is_rejected_as_malformed_not_as_a_key_failure() {
        let key = derive_class_key(&seed(1), OWNER, CLASS).unwrap();

        assert!(matches!(key.open(b""), Err(ClassKeyError::Malformed)));
        assert!(matches!(
            key.open(b"plain jsonl bytes that were never sealed"),
            Err(ClassKeyError::Malformed)
        ));
        assert!(!is_sealed(b"plain jsonl"));
    }

    #[test]
    fn an_unknown_envelope_version_is_named_rather_than_guessed() {
        let key = derive_class_key(&seed(1), OWNER, CLASS).unwrap();
        let mut sealed = key.seal(b"body").unwrap();
        sealed[4] = 9;

        assert!(matches!(
            key.open(&sealed),
            Err(ClassKeyError::UnsupportedVersion(9))
        ));
    }

    #[test]
    fn class_labels_are_constrained() {
        let s = seed(1);
        assert!(matches!(
            derive_class_key(&s, OWNER, ""),
            Err(ClassKeyError::InvalidClassLabel)
        ));
        assert!(matches!(
            derive_class_key(&s, OWNER, "has:colon"),
            Err(ClassKeyError::InvalidClassLabel)
        ));
        assert!(matches!(
            derive_class_key(&s, OWNER, "has/slash"),
            Err(ClassKeyError::InvalidClassLabel)
        ));
        assert!(derive_class_key(&s, OWNER, "session-transcript.v1_a").is_ok());
    }

    #[test]
    fn a_keyring_reads_what_it_enables_and_refuses_what_it_does_not() {
        let ring = ClassKeyring::from_master_seed(&seed(1), OWNER, &[CLASS]).unwrap();
        let sealed = ring.seal(CLASS, b"private").unwrap();

        assert_eq!(ring.open(&sealed).unwrap(), b"private");
        assert!(ring.is_enabled(CLASS));
        assert_eq!(ring.enabled_classes().collect::<Vec<_>>(), vec![CLASS]);

        assert!(matches!(
            ring.seal("journal", b"private"),
            Err(ClassKeyError::ClassNotEnabled(_))
        ));

        // A blob of a class this keyring has not enabled: refused by name, so
        // tooling can say "encrypted, class not enabled here" honestly.
        let journal = derive_class_key(&seed(1), OWNER, "journal").unwrap();
        let foreign = journal.seal(b"other class").unwrap();
        assert!(matches!(
            ring.open(&foreign),
            Err(ClassKeyError::ClassNotEnabled(c)) if c == "journal"
        ));
    }

    #[test]
    fn a_keyring_built_from_handed_over_keys_reads_the_same_bytes() {
        let derived = ClassKeyring::from_master_seed(&seed(1), OWNER, &[CLASS]).unwrap();
        let sealed = derived.seal(CLASS, b"private").unwrap();

        // What a paired device would hold: the key, never the seed.
        let paired =
            ClassKeyring::from_keys([derive_class_key(&seed(1), OWNER, CLASS).unwrap()]);

        assert_eq!(paired.open(&sealed).unwrap(), b"private");
    }

    #[test]
    fn a_fresh_nonce_per_seal_means_two_seals_of_one_plaintext_differ() {
        let key = derive_class_key(&seed(1), OWNER, CLASS).unwrap();

        let a = key.seal(b"identical").unwrap();
        let b = key.seal(b"identical").unwrap();

        assert_ne!(a, b, "nonce reuse would make equal plaintexts linkable");
        assert_eq!(key.open(&a).unwrap(), key.open(&b).unwrap());
    }

    #[test]
    fn debug_never_prints_key_material() {
        let key = derive_class_key(&seed(0xab), OWNER, CLASS).unwrap();
        let rendered = format!("{key:?}");

        assert!(rendered.contains(CLASS), "the class is the useful part");
        let hex: String = key.key.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!rendered.contains(&hex));
        // Even a short run of the key must not appear.
        assert!(!rendered.contains(&hex[..8]));

        let ring = ClassKeyring::from_master_seed(&seed(0xab), OWNER, &[CLASS]).unwrap();
        assert!(!format!("{ring:?}").contains(&hex[..8]));
    }
}
