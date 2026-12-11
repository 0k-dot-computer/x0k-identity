# key history succession — operating-root succession and rotation anchor statements

```turtle folio:document
implementation:identity\/key-history-succession a x0k:Implementation ;
    x0k:status "draft" ;
    x0k:summary "KeyAnchor, RotationAnchorStatement (v1 and v2 with pre-rotation commitment), SuccessionFact, and the order-insensitive KeyHistory fold tracking operating roots and installed user credentials across epochs." ;
    x0k:concerns "identity", "keys", "rotation", "succession", "security" ;
    x0k:cites implementation:identity\/identity-types,
        implementation:identity\/crypto-upgrade ;
    x0k:implements architecture:identity ;
    folio:tangleCrate "crates/x0k-identity-types" ;
    folio:tangleRoot "src/succession.rs" .
```

The owner's key history is a pure fold over signed succession facts anchored by
the rotation root (`KeyAnchor`) and announced to peers through
`RotationAnchorStatement` (v1 or v2 with a Clause 7 `RotationCommitment`).

<a name="chunk-succession"></a><sub>[`src/succession.rs`](../../crates/x0k-identity-types/src/succession.rs) · `#succession`</sub>

```rust {#succession file="src/succession.rs"}
//! Successions — moving the key a person's DID names.
//!
//! x0k's identity design (`x0k:architecture/identity`) makes an identity a
//! succession of keys under a cold root: a person's DID is a *current-key
//! pointer* rather than a permanent
//! name, and this module is the fact that moves it and the rule that reads it.
//!
//! A bare key has no answer to its own compromise: there is nothing above it
//! to say "not that one any more." The design answers that with precedence.
//! The **rotation root** is the seed phrase, cold, signing successions and
//! nothing else. The **operating root** is what devices hold and what the DID
//! names. A succession signed by the rotation root outranks one signed by an
//! operating root and wins the epoch both claim, whatever time either states
//! — which is exactly what makes an operating-root compromise survivable. An
//! attacker holding it can rotate; the owner voids that rotation with the
//! phrase.
//!
//! ## No window limits the rotation root
//!
//! The identity decision's §4 says a succession by the rotation root is never
//! limited by a window. The fold reads no window at all: the only times a
//! fact carries are the ones its signer chose, so a window measured from one
//! is a window a stolen operating root closes by backdating. The recovery
//! window §4 sets runs from when the owner's nodes first observed a fact;
//! carrying a first-observed record to the fold is open.
//!
//! ## The predecessor rule is why history survives a rotation
//!
//! Rotating would be worthless if it orphaned everything the old key signed.
//! So [`KeyHistory::issuer_valid_at`] accepts a *predecessor* as the person's
//! key for entries dated before the succession that replaced it, and refuses
//! it after. An entry written yesterday under a key rotated away this morning
//! still verifies; one written this afternoon under that same key does not.
//! The boundary is the succession's `valid_time`, which is data on the fact
//! rather than a wall clock, so two nodes that have seen the same facts draw
//! it in the same place.
//!
//! ## Shaped after `revocation.rs`, for the same reason
//!
//! `revocation` computes authorization as a **derived predicate** over
//! observed facts rather than as a substrate-enforced field, because deletion
//! is not convergent over a grow-only log. Succession has the identical shape
//! and inherits the identical argument: [`KeyHistory::fold`] is a pure
//! function of the observed fact set, order-insensitive, with a total order as
//! arbiter wherever two facts compete. Two nodes holding the same facts agree
//! on the current key exactly; a node that has not yet seen a succession is
//! behind, never divergent.
//!
//! ## Two encodings, one fold
//!
//! A **v1** succession (`x0k-succession:v1`, a fixed [`PAYLOAD_LEN`] bytes)
//! moves the current key to its successor, signed by the rotation root or by
//! the operating root it replaces. A **v2** succession (`x0k-succession:v2`)
//! also names the root keys it installs and those it retires, as
//! `architecture:identity` §3 has a succession do: each install is a user
//! credential's canonical bytes, each retire a key fingerprint, both carried
//! here as opaque bytes, so this module needs no credential types and the
//! epoch and the current key read the same in every build. A v2 either keeps
//! the operating root or replaces it, never with the rotation root, and the
//! rotation root always signs it.
//! The epoch-1 succession is a v2 that keeps the operating root and installs
//! the owner's first credential beside it (§2). What the installs and retires
//! do to the root keys is the credential fold's (`entry::credential_fact`).
//! [`SuccessionFact::decode`] reads either version by its domain, so a reader
//! that decodes successions reads both.
//!
//! ## The anchor statement names the rotation root under the DID key
//!
//! The fold cannot anchor itself ([`KeyAnchor`]), and a genesis fact cannot
//! anchor it either for a stranger: [`KeyAnchor::from_genesis`] takes the
//! rotation root from the fact's own signer, so anyone can mint a genesis
//! naming a rotation root they hold. An `HkdfV1` identity's DID names its
//! operating root, not its rotation root, so the one key a contact already
//! trusts for this person is the DID key. A [`RotationAnchorStatement`] is
//! that key saying, once, "my rotation root is this one": the genesis
//! operating root and the rotation root, signed by the DID key under its own
//! domain, so no succession or other signature verifies as one.
//! [`KeyAnchor::from_statement`] takes the anchor from it only when it names
//! the DID key as its operating root and the DID key signed it.
//!
//! It lives at `anchor_path`, `identity/anchor/<DID key hex>`, in the
//! subspace of the node that wrote it, which a contact's standing identity
//! scope reads. Ed25519 signs deterministically, so every device of the
//! owner writes the same bytes. A legacy identity writes none: its DID key
//! is its rotation root ([`KeyAnchor::legacy`]).
//!
//! What this module does **not** decide: where on the spine succession facts live,
//! and who writes them. They are payload values — the bytes
//! [`SuccessionFact::encode`] produces are what an entry's payload digest
//! resolves to, in the owner's own subspace — exactly as `revocation.rs`'s
//! facts are "as they would be decoded from an auth entry's payload."

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use crate::Timestamp;

use crate::crypto_upgrade::RotationCommitment;

#[cfg(feature = "credentials")]
use crate::credential_fact::CredentialFold;

/// Domain separator for the signed bytes. Versioned, so a later succession
/// encoding cannot be confused for this one by a verifier that knows both.
const SUCCESSION_DOMAIN: &[u8] = b"x0k-succession:v1";

/// Domain separator of a v2 succession: one that names the root keys it
/// installs and retires. It differs from v1's, so a signature over one
/// version never verifies as the other.
const SUCCESSION_DOMAIN_V2: &[u8] = b"x0k-succession:v2";

/// The v2 operation tag that keeps the operating root.
const KEEP: u8 = 0;
/// The v2 operation tag that replaces the operating root with a successor.
/// Tag 2 is reserved for retiring the operating root without a successor,
/// which waits on `open-question:identity-derivations-without-operating-root`;
/// a v2 carrying it does not decode.
const REPLACE: u8 = 1;

/// The most root keys one v2 succession installs.
pub const MAX_INSTALLS: usize = 16;

/// The most root keys one v2 succession retires.
pub const MAX_RETIRES: usize = 64;

/// The recovery window the design proposes: 72 hours, in microseconds.
///
/// Policy data, not a constant of the design — the design is explicit that
/// the number is "policy data, not a constant", so it travels as an argument
/// to [`KeyHistory::fold`] and this is only the default an owner has not
/// overridden. It bounds no succession: a rotation-root succession wins its
/// epoch at any distance from the operating-root one it voids, and the
/// window the design sets runs from a first observation no fact carries yet.
pub const DEFAULT_RECOVERY_WINDOW_MICROS: u64 = 72 * 60 * 60 * 1_000_000;

/// Which key signed a succession, and therefore how much it outranks.
///
/// Ordered: [`SuccessionSigner::RotationRoot`] is greater, and `derive(Ord)`
/// over the declaration order is the precedence the design states. It is
/// an ordering rather than a boolean because the design names later layers
/// — a threshold split of the root, a guardian quorum — that would sit above
/// the rotation root, and they would be new arms here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SuccessionSigner {
    /// Signed by the operating root being replaced. A person rotating
    /// routinely — and also an attacker who has stolen that key.
    OperatingRoot,
    /// Signed by the cold rotation root: the seed phrase. Top of precedence,
    /// and the only thing that can void an operating-root succession.
    RotationRoot,
}

/// One succession, as it would be decoded from an entry's payload.
///
/// `signer_key` is carried explicitly rather than inferred, because who is
/// *allowed* to have signed depends on the arm: a rotation-root succession
/// must come from the identity's anchor, and an operating-root one must come
/// from the very key it is replacing. Both are checked in the fold
/// ([`KeyHistory::fold`]); the fact alone only proves someone holding
/// `signer_key` wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuccessionFact {
    /// Ed25519 public key whose holder signed this fact.
    pub signer_key: [u8; 32],
    /// Which key in the hierarchy that is.
    pub signer: SuccessionSigner,
    /// The operating root being replaced. `None` only at genesis (epoch 0),
    /// where there is nothing to replace.
    pub predecessor: Option<[u8; 32]>,
    /// The operating root taking over.
    pub successor: [u8; 32],
    /// How many successions deep this is. Genesis is 0.
    pub epoch: u64,
    /// When the succession takes effect. The boundary the predecessor rule
    /// draws: entries before it still verify under the predecessor.
    pub valid_time: Timestamp,
    /// Ed25519 signature over [`SuccessionFact::signed_bytes`].
    pub signature: [u8; 64],
    /// The root keys a v2 succession installs and retires; `None` for a v1.
    /// A v2 is always the rotation root's, names a predecessor, and keeps
    /// the operating root when `successor == predecessor`.
    pub roots: Option<RootChange>,
}

/// The root keys a v2 succession installs and retires, each list in strictly
/// ascending byte order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootChange {
    /// The canonical bytes of each user credential it installs as a root key
    /// (`UserCredential::encode`), each under 2^16 bytes.
    pub installs: Vec<Vec<u8>>,
    /// The key fingerprint of each root key it retires.
    pub retires: Vec<[u8; 32]>,
}

impl RootChange {
    /// Whether both lists are within their bounds, strictly ascending, and
    /// every install fits its two-byte length.
    fn is_canonical(&self) -> bool {
        self.installs.len() <= MAX_INSTALLS
            && self.retires.len() <= MAX_RETIRES
            && self.installs.iter().all(|install| install.len() <= usize::from(u16::MAX))
            && self.installs.windows(2).all(|pair| pair[0] < pair[1])
            && self.retires.windows(2).all(|pair| pair[0] < pair[1])
    }

    fn is_empty(&self) -> bool {
        self.installs.is_empty() && self.retires.is_empty()
    }
}

/// The bytes a v1 succession signs over, and the bytes it is stored as.
///
/// Every field is fixed-width and the predecessor's presence is its own byte,
/// so the encoding is injective: no two distinct successions produce the same
/// bytes, and no field can absorb another's. That is what stops a signature
/// being replayed onto a different succession — the property a variable-width
/// concatenation would quietly lack.
fn signing_bytes(
    signer: SuccessionSigner,
    predecessor: Option<[u8; 32]>,
    successor: [u8; 32],
    epoch: u64,
    valid_time: Timestamp,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SUCCESSION_DOMAIN.len() + 1 + 8 + 8 + 1 + 32 + 32);
    bytes.extend_from_slice(SUCCESSION_DOMAIN);
    bytes.push(match signer {
        SuccessionSigner::OperatingRoot => 0,
        SuccessionSigner::RotationRoot => 1,
    });
    bytes.extend_from_slice(&epoch.to_le_bytes());
    bytes.extend_from_slice(&u64::from(valid_time).to_le_bytes());
    match predecessor {
        Some(key) => {
            bytes.push(1);
            bytes.extend_from_slice(&key);
        }
        None => {
            bytes.push(0);
            bytes.extend_from_slice(&[0u8; 32]);
        }
    }
    bytes.extend_from_slice(&successor);
    bytes
}

/// The bytes a v2 succession signs over: the v2 domain, the epoch and
/// valid time, the predecessor, the operation (keep, or replace and the
/// successor), then the installs, each after its two-byte big-endian length,
/// and the retires, each list after its one-byte count. There is no signer
/// byte: only the rotation root signs a v2. Every variable field is counted
/// or length-prefixed, so the encoding stays injective.
fn signing_bytes_v2(
    predecessor: [u8; 32],
    successor: [u8; 32],
    epoch: u64,
    valid_time: Timestamp,
    roots: &RootChange,
) -> Vec<u8> {
    let mut bytes = SUCCESSION_DOMAIN_V2.to_vec();
    bytes.extend_from_slice(&epoch.to_le_bytes());
    bytes.extend_from_slice(&u64::from(valid_time).to_le_bytes());
    bytes.extend_from_slice(&predecessor);
    if successor == predecessor {
        bytes.push(KEEP);
    } else {
        bytes.push(REPLACE);
        bytes.extend_from_slice(&successor);
    }
    bytes.push(roots.installs.len() as u8);
    for install in &roots.installs {
        bytes.extend_from_slice(&(install.len() as u16).to_be_bytes());
        bytes.extend_from_slice(install);
    }
    bytes.push(roots.retires.len() as u8);
    for retire in &roots.retires {
        bytes.extend_from_slice(retire);
    }
    bytes
}

/// What went wrong reading a succession off the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SuccessionError {
    #[error("succession payload is not as long as its version's encoding")]
    BadLength,
    #[error("succession payload does not carry an x0k-succession domain")]
    BadDomain,
    #[error("succession payload names an unknown signer class")]
    BadSigner,
    #[error(
        "v2 succession is not canonical: epoch 0, an unknown or reserved operation, a replace naming its predecessor \
         or its signer, unsorted or duplicate entries, more than {MAX_INSTALLS} installs or {MAX_RETIRES} retires, trailing bytes, \
         or no change at all"
    )]
    BadEncoding,
}

/// The next `N` bytes of a v2 payload, moving `rest` past them; running out
/// is [`SuccessionError::BadLength`].
fn next<const N: usize>(rest: &mut &[u8]) -> Result<[u8; N], SuccessionError> {
    let current: &[u8] = rest;
    let (head, tail) = current.split_first_chunk::<N>().ok_or(SuccessionError::BadLength)?;
    *rest = tail;
    Ok(*head)
}

/// Wire length of an encoded v1 succession: the signed bytes, the signer
/// key, and the signature.
pub const PAYLOAD_LEN: usize = 17 + 1 + 8 + 8 + 1 + 32 + 32 + 32 + 64;

impl SuccessionFact {
    /// The genesis succession: the rotation root naming the operating root it
    /// derived, at epoch 0, replacing nothing.
    ///
    /// Minted once, when an identity is created. It is what lets a verifier
    /// that has never met this person learn their rotation root — every later
    /// rotation-root succession is checked against the key this one carries.
    /// A legacy identity has no genesis fact and needs none: its operating
    /// root *is* its seed key, so the anchor is the DID itself
    /// ([`KeyAnchor::legacy`]).
    ///
    /// Its `valid_time` is fixed at zero, which makes the whole fact a pure
    /// function of the two keys. That is worth more than a creation timestamp
    /// would be: genesis has no "before" for the predecessor rule to protect,
    /// and determinism means every device of the same person mints
    /// byte-identical genesis, so a re-paired or recovered device converges
    /// with the others instead of racing them into two epoch-0 facts that
    /// differ only in when they were written.
    pub fn genesis(rotation_root: &SigningKey, operating_root: [u8; 32]) -> Self {
        Self::sign(
            rotation_root,
            SuccessionSigner::RotationRoot,
            None,
            operating_root,
            0,
            Timestamp::from(0),
        )
    }

    /// Sign a v1 succession with `key`.
    pub fn sign(
        key: &SigningKey,
        signer: SuccessionSigner,
        predecessor: Option<[u8; 32]>,
        successor: [u8; 32],
        epoch: u64,
        valid_time: Timestamp,
    ) -> Self {
        let message = signing_bytes(signer, predecessor, successor, epoch, valid_time);
        Self {
            signer_key: *key.verifying_key().as_bytes(),
            signer,
            predecessor,
            successor,
            epoch,
            valid_time,
            signature: key.sign(&message).to_bytes(),
            roots: None,
        }
    }

    /// Sign a v2 succession with the rotation root: at `epoch`, from
    /// `predecessor`, keeping the operating root when `successor` is the
    /// predecessor and replacing it otherwise, installing and retiring the
    /// root keys `roots` names. The lists are sorted here; a v2 that would
    /// not decode — epoch 0, a duplicate, a list over its bound, a keep
    /// that changes nothing, or a replace whose successor is the rotation
    /// root — is refused with
    /// [`SuccessionError::BadEncoding`].
    pub fn sign_v2(
        rotation_root: &SigningKey,
        predecessor: [u8; 32],
        successor: [u8; 32],
        mut roots: RootChange,
        epoch: u64,
        valid_time: Timestamp,
    ) -> Result<Self, SuccessionError> {
        roots.installs.sort();
        roots.retires.sort();
        let unsigned = Self {
            signer_key: *rotation_root.verifying_key().as_bytes(),
            signer: SuccessionSigner::RotationRoot,
            predecessor: Some(predecessor),
            successor,
            epoch,
            valid_time,
            signature: [0; 64],
            roots: Some(roots),
        };
        unsigned.check_v2()?;
        let signature = rotation_root.sign(&unsigned.signed_bytes()).to_bytes();
        Ok(Self { signature, ..unsigned })
    }

    /// Whether this fact keeps the operating root rather than moving it: a
    /// v2 whose successor is its predecessor.
    pub fn keeps_operating_root(&self) -> bool {
        self.roots.is_some() && self.predecessor == Some(self.successor)
    }

    /// The v2 rules a decoded or signed v2 meets: the rotation root's, at an
    /// epoch past genesis, from a predecessor, with canonical lists,
    /// changing something, and never replacing the operating root with the
    /// rotation root that signs it. A v1 meets them trivially.
    ///
    /// A successor that is also one of the same fact's installs or retires
    /// is not refused here: its fingerprint needs the `credentials` feature,
    /// and a rule that only some builds apply would split the current key
    /// between them. The credential fold installs and retires no operating
    /// root, so such an entry changes nothing there.
    fn check_v2(&self) -> Result<(), SuccessionError> {
        let Some(roots) = &self.roots else {
            return Ok(());
        };
        let keeps = self.predecessor == Some(self.successor);
        if self.signer != SuccessionSigner::RotationRoot
            || self.predecessor.is_none()
            || self.epoch == 0
            || !roots.is_canonical()
            || (keeps && roots.is_empty())
            || (!keeps && self.successor == self.signer_key)
        {
            return Err(SuccessionError::BadEncoding);
        }
        Ok(())
    }

    /// The bytes the signature covers: v1's fixed fields, or a v2's.
    pub fn signed_bytes(&self) -> Vec<u8> {
        match &self.roots {
            None => signing_bytes(
                self.signer,
                self.predecessor,
                self.successor,
                self.epoch,
                self.valid_time,
            ),
            Some(roots) => signing_bytes_v2(
                self.predecessor.unwrap_or([0; 32]),
                self.successor,
                self.epoch,
                self.valid_time,
                roots,
            ),
        }
    }

    /// Whether the signature is `signer_key`'s over this fact's own fields.
    ///
    /// This is authenticity only. Whether that key was *allowed* to sign this
    /// succession is a question about the identity's history, answered in
    /// [`KeyHistory::fold`], and keeping the two apart is deliberate: a fact
    /// can be perfectly authentic and still carry no authority. A v2 that
    /// breaks the v2 rules verifies as nothing.
    pub fn verify_signature(&self) -> bool {
        if self.check_v2().is_err() {
            return false;
        }
        let Ok(key) = VerifyingKey::from_bytes(&self.signer_key) else {
            return false;
        };
        key.verify(&self.signed_bytes(), &Signature::from_bytes(&self.signature))
            .is_ok()
    }

    /// The payload bytes this fact is stored as: the signed bytes, the
    /// signer key, the signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.signed_bytes();
        bytes.extend_from_slice(&self.signer_key);
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    /// Read a fact back from an entry payload, v1 or v2 by its domain.
    ///
    /// Decoding does not verify — a caller that decodes and forgets to check
    /// would be holding an unsigned assertion — so [`Self::verify_signature`]
    /// is a separate step, and [`KeyHistory::fold`] performs it on everything
    /// it is given.
    pub fn decode(bytes: &[u8]) -> Result<Self, SuccessionError> {
        let Some(domain) = bytes.get(0..17) else {
            return Err(SuccessionError::BadLength);
        };
        if domain == SUCCESSION_DOMAIN_V2 {
            return Self::decode_v2(&bytes[17..]);
        }
        if bytes.len() != PAYLOAD_LEN {
            return Err(SuccessionError::BadLength);
        }
        if domain != SUCCESSION_DOMAIN {
            return Err(SuccessionError::BadDomain);
        }
        let signer = match bytes[17] {
            0 => SuccessionSigner::OperatingRoot,
            1 => SuccessionSigner::RotationRoot,
            _ => return Err(SuccessionError::BadSigner),
        };
        let epoch = u64::from_le_bytes(bytes[18..26].try_into().unwrap());
        let valid_time = Timestamp::from(u64::from_le_bytes(bytes[26..34].try_into().unwrap()));
        let predecessor = match bytes[34] {
            0 => None,
            _ => Some(bytes[35..67].try_into().unwrap()),
        };
        Ok(Self {
            signer_key: bytes[99..131].try_into().unwrap(),
            signer,
            predecessor,
            successor: bytes[67..99].try_into().unwrap(),
            epoch,
            valid_time,
            signature: bytes[131..195].try_into().unwrap(),
            roots: None,
        })
    }

    /// Read a v2 from the bytes after its domain. Anything but its one
    /// canonical encoding is refused, so each v2 has one encoding and one
    /// act id.
    fn decode_v2(bytes: &[u8]) -> Result<Self, SuccessionError> {
        let mut rest = bytes;
        let epoch = u64::from_le_bytes(next(&mut rest)?);
        let valid_time = Timestamp::from(u64::from_le_bytes(next(&mut rest)?));
        let predecessor: [u8; 32] = next(&mut rest)?;
        let successor = match next::<1>(&mut rest)?[0] {
            KEEP => predecessor,
            REPLACE => {
                let successor: [u8; 32] = next(&mut rest)?;
                if successor == predecessor {
                    return Err(SuccessionError::BadEncoding);
                }
                successor
            }
            _ => return Err(SuccessionError::BadEncoding),
        };
        let install_count = usize::from(next::<1>(&mut rest)?[0]);
        if install_count > MAX_INSTALLS {
            return Err(SuccessionError::BadEncoding);
        }
        let mut installs = Vec::with_capacity(install_count);
        for _ in 0..install_count {
            let length = usize::from(u16::from_be_bytes(next(&mut rest)?));
            let (install, tail) = rest.split_at_checked(length).ok_or(SuccessionError::BadLength)?;
            installs.push(install.to_vec());
            rest = tail;
        }
        let retire_count = usize::from(next::<1>(&mut rest)?[0]);
        if retire_count > MAX_RETIRES {
            return Err(SuccessionError::BadEncoding);
        }
        let mut retires: Vec<[u8; 32]> = Vec::with_capacity(retire_count);
        for _ in 0..retire_count {
            retires.push(next(&mut rest)?);
        }
        let signer_key: [u8; 32] = next(&mut rest)?;
        let signature: [u8; 64] = next(&mut rest)?;
        if !rest.is_empty() {
            return Err(SuccessionError::BadEncoding);
        }
        let fact = Self {
            signer_key,
            signer: SuccessionSigner::RotationRoot,
            predecessor: Some(predecessor),
            successor,
            epoch,
            valid_time,
            signature,
            roots: Some(RootChange { installs, retires }),
        };
        fact.check_v2()?;
        Ok(fact)
    }
}

/// What a verifier must already know about a person before reading their
/// successions: the rotation root that may authorize one, and the operating
/// root the chain starts from.
///
/// This is the trust anchor, and it has to come from outside the fact set —
/// a chain that authorized its own anchor would authorize anything. In
/// practice it comes from the rotation anchor statement the DID key signed
/// ([`Self::from_statement`]) or from the genesis fact, pinned the first time
/// this person is met, or from [`Self::legacy`] for an identity that predates
/// successions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyAnchor {
    /// The cold key allowed to sign rotation-root successions.
    pub rotation_root: [u8; 32],
    /// The operating root at epoch 0.
    pub genesis_operating_root: [u8; 32],
}

impl KeyAnchor {
    /// The anchor of an identity minted under the original one-key scheme.
    ///
    /// Its signing key is both its rotation root and its operating root,
    /// because that is what those identities were built as. The design is
    /// explicit that this needs no migration and no fact: such a person is at
    /// epoch 0 until the day they rotate, and on that day their phrase —
    /// which *is* this key — signs the succession that moves them.
    pub fn legacy(signing_key: [u8; 32]) -> Self {
        Self {
            rotation_root: signing_key,
            genesis_operating_root: signing_key,
        }
    }

    /// The anchor a genesis fact establishes, if this fact is one.
    pub fn from_genesis(fact: &SuccessionFact) -> Option<Self> {
        if fact.epoch != 0
            || fact.roots.is_some()
            || fact.predecessor.is_some()
            || fact.signer != SuccessionSigner::RotationRoot
            || !fact.verify_signature()
        {
            return None;
        }
        Some(Self {
            rotation_root: fact.signer_key,
            genesis_operating_root: fact.successor,
        })
    }

    /// The anchor a rotation anchor statement establishes for the identity
    /// whose DID key is `did_key`, if that key signed it
    /// ([`RotationAnchorStatement::verify`]).
    pub fn from_statement(statement: &RotationAnchorStatement, did_key: [u8; 32]) -> Option<Self> {
        statement.verify(did_key).then_some(Self {
            rotation_root: statement.rotation_root,
            genesis_operating_root: did_key,
        })
    }
}

/// Domain separator of a v1 rotation anchor statement's signed bytes. Neither
/// it nor a succession's domain is a prefix of the other, so a signature
/// over one never verifies as the other.
const ROTATION_ANCHOR_DOMAIN: &[u8] = b"x0k.rotation-anchor.v1\0";

/// Domain separator of a v2 rotation anchor statement, which additionally
/// binds a [`RotationCommitment`] for chained pre-rotation cryptographic
/// upgrades (`architecture:identity` §7).
const ROTATION_ANCHOR_DOMAIN_V2: &[u8] = b"x0k.rotation-anchor.v2\0";

/// Wire length of an encoded v1 rotation anchor statement: the domain, the
/// genesis operating root, the rotation root and the signature.
pub const ROTATION_ANCHOR_LEN: usize = ROTATION_ANCHOR_DOMAIN.len() + 32 + 32 + 64;

/// Where the rotation anchor statements live, in each writer's subspace.
pub const ANCHOR_PATH_PREFIX: &[&[u8]] = &[b"identity", b"anchor"];


/// An `HkdfV1` identity's DID key naming its rotation root: what a contact
/// pins the identity's anchor from ([`KeyAnchor::from_statement`]).
///
/// - **v1** (`x0k.rotation-anchor.v1\0`): `genesis_operating_root || rotation_root`,
///   encoded as signed bytes then signature ([`ROTATION_ANCHOR_LEN`] bytes).
/// - **v2** (`x0k.rotation-anchor.v2\0`): `genesis_operating_root || rotation_root
///   || next_rotation_commitment`, committing to the next cold upgrade key
///   without exposing its public bytes (`architecture:identity` §7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationAnchorStatement {
    /// The operating root at epoch 0: the key the DID names.
    pub genesis_operating_root: [u8; 32],
    /// The public key of the cold root allowed to sign rotation-root
    /// successions.
    pub rotation_root: [u8; 32],
    /// Optional pre-rotation hash commitment to the next cold upgrade key (v2).
    pub next_rotation_commitment: Option<RotationCommitment>,
    /// The genesis operating root's signature over the signed bytes.
    pub signature: [u8; 64],
}

/// What went wrong reading a rotation anchor statement off the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AnchorStatementError {
    #[error("rotation anchor statement is not a valid length for its version")]
    BadLength,
    #[error("rotation anchor statement does not carry an x0k.rotation-anchor domain")]
    BadDomain,
}

impl RotationAnchorStatement {
    /// The v1 statement `operating_root`, the key the DID names, signs naming
    /// `rotation_root`.
    pub fn sign(operating_root: &SigningKey, rotation_root: [u8; 32]) -> Self {
        let genesis_operating_root = operating_root.verifying_key().to_bytes();
        let signature = operating_root
            .sign(&Self::signing_bytes(&genesis_operating_root, &rotation_root))
            .to_bytes();
        Self { genesis_operating_root, rotation_root, next_rotation_commitment: None, signature }
    }

    /// The v2 statement `operating_root` signs naming `rotation_root` and
    /// binding `next_rotation_commitment` for chained pre-rotation upgrades
    /// (`architecture:identity` §7).
    pub fn sign_v2(
        operating_root: &SigningKey,
        rotation_root: [u8; 32],
        next_rotation_commitment: RotationCommitment,
    ) -> Self {
        let genesis_operating_root = operating_root.verifying_key().to_bytes();
        let signed = Self::signing_bytes_v2(
            &genesis_operating_root,
            &rotation_root,
            &next_rotation_commitment,
        );
        let signature = operating_root.sign(&signed).to_bytes();
        Self {
            genesis_operating_root,
            rotation_root,
            next_rotation_commitment: Some(next_rotation_commitment),
            signature,
        }
    }

    fn signing_bytes(genesis_operating_root: &[u8; 32], rotation_root: &[u8; 32]) -> Vec<u8> {
        [ROTATION_ANCHOR_DOMAIN, &genesis_operating_root[..], &rotation_root[..]].concat()
    }

    fn signing_bytes_v2(
        genesis_operating_root: &[u8; 32],
        rotation_root: &[u8; 32],
        commitment: &RotationCommitment,
    ) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(ROTATION_ANCHOR_DOMAIN_V2.len() + 32 + 32 + 3 + commitment.digest.len());
        bytes.extend_from_slice(ROTATION_ANCHOR_DOMAIN_V2);
        bytes.extend_from_slice(genesis_operating_root);
        bytes.extend_from_slice(rotation_root);
        commitment.encode_into(&mut bytes);
        bytes
    }

    /// The bytes the genesis operating root signs.
    pub fn signed_bytes(&self) -> Vec<u8> {
        match &self.next_rotation_commitment {
            None => Self::signing_bytes(&self.genesis_operating_root, &self.rotation_root),
            Some(commitment) => Self::signing_bytes_v2(
                &self.genesis_operating_root,
                &self.rotation_root,
                commitment,
            ),
        }
    }

    /// Whether this is the statement of the identity whose DID key is
    /// `did_key`: it names `did_key` as its genesis operating root, and
    /// `did_key` signed it.
    pub fn verify(&self, did_key: [u8; 32]) -> bool {
        if self.genesis_operating_root != did_key {
            return false;
        }
        let Ok(key) = VerifyingKey::from_bytes(&did_key) else {
            return false;
        };
        key.verify_strict(&self.signed_bytes(), &Signature::from_bytes(&self.signature))
            .is_ok()
    }

    /// The payload bytes this statement is stored as: the signed bytes, then
    /// the signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.signed_bytes();
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    /// Read a v1 or v2 statement back from an entry payload. Decoding does not
    /// verify; [`Self::verify`] and [`KeyAnchor::from_statement`] do.
    pub fn decode(bytes: &[u8]) -> Result<Self, AnchorStatementError> {
        let short = |_| AnchorStatementError::BadLength;
        if let Some(mut rest) = bytes.strip_prefix(ROTATION_ANCHOR_DOMAIN) {
            if bytes.len() != ROTATION_ANCHOR_LEN {
                return Err(AnchorStatementError::BadLength);
            }
            let genesis_operating_root: [u8; 32] = next(&mut rest).map_err(short)?;
            let rotation_root: [u8; 32] = next(&mut rest).map_err(short)?;
            let signature: [u8; 64] = next(&mut rest).map_err(short)?;
            return Ok(Self {
                genesis_operating_root,
                rotation_root,
                next_rotation_commitment: None,
                signature,
            });
        }
        if let Some(mut rest) = bytes.strip_prefix(ROTATION_ANCHOR_DOMAIN_V2) {
            let genesis_operating_root: [u8; 32] = next(&mut rest).map_err(short)?;
            let rotation_root: [u8; 32] = next(&mut rest).map_err(short)?;
            let commitment = RotationCommitment::decode_from(&mut rest)
                .map_err(|_| AnchorStatementError::BadLength)?;
            let signature: [u8; 64] = next(&mut rest).map_err(short)?;
            if !rest.is_empty() {
                return Err(AnchorStatementError::BadLength);
            }
            return Ok(Self {
                genesis_operating_root,
                rotation_root,
                next_rotation_commitment: Some(commitment),
                signature,
            });
        }
        if bytes.len() < ROTATION_ANCHOR_DOMAIN.len() {
            return Err(AnchorStatementError::BadLength);
        }
        Err(AnchorStatementError::BadDomain)
    }
}

/// What a node holds of a person's rotation root, from outside the fact set:
/// the anchor a history of that person's key starts from.
///
/// For the node's own owner it is set where the seed is present (creation,
/// recovery) and carried to devices that never hold the seed by the
/// credential that admits them. For a contact it is the first anchor the
/// contact's DID key signed into the identity grants exchanged at pairing,
/// which the node stores and keeps
/// (`x0k_network::trust_mesh::identity_grants::ContactAnchors`). The rule
/// that turns it into a history is
/// `x0k_system_projection::owner_key_history_written`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootPin {
    /// A legacy identity: its DID key is its rotation root and its operating
    /// root ([`KeyAnchor::legacy`]), and no genesis fact names it.
    Legacy,
    /// The public key of the rotation root the identity pinned.
    Pinned([u8; 32]),
    /// No pin is held: an identity stored before pins existed, or a contact
    /// that stored none and whose grants name no anchor.
    Unpinned,
}

/// A person's key, the keys it used to be, and the root keys beside it.
///
/// With the `credentials` feature, the root keys, the operating root and the
/// user credentials registered beside it, are folded in by
/// `KeyHistory::with_credentials`; the queries on them live with that fold
/// in `entry::credential_fact`. Without it the history holds successions
/// only.
/// A certified device other than the DID key wrote a genesis succession naming
/// a candidate rotation root, and no DID-signed [`RotationAnchorStatement`]
/// names it yet. While a candidate stands unanchored, the operating root stays
/// unmoved and root acts are refused by name until the person confirms and
/// writes the anchor (`x0k auth write-anchor`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a certified device proposed candidate rotation root {} with no DID-signed anchor statement; verify the fingerprint and run `x0k auth write-anchor` before performing root acts", hex::encode(.candidate))]
pub struct UnanchoredCandidateRoot {
    pub candidate: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyHistory {
    anchor: KeyAnchor,
    /// The accepted successions, one per epoch, in epoch order starting at 1.
    accepted: Vec<SuccessionFact>,
    /// A candidate rotation root proposed by a certified device other than the
    /// DID key under `RootPin::Unpinned` with no DID-signed anchor statement.
    /// When `Some`, the operating root stays at the DID key and root acts are
    /// refused by name until anchored.
    unanchored_candidate: Option<[u8; 32]>,
    /// The credential facts folded in, placed in causal order.
    #[cfg(feature = "credentials")]
    pub(super) credentials: CredentialFold,
}

impl KeyHistory {
    /// Fold observed facts into a key history.
    ///
    /// A pure function of `(anchor, facts)` — the fold is
    /// order-insensitive and every competition between facts is settled by a
    /// total order, so two nodes holding the same facts reach the same
    /// history. Four things happen to each fact, in this order:
    ///
    /// 1. **Authenticity.** An unverifiable signature is not a fact. A v2
    ///    from a key other than the rotation root is set aside before its
    ///    signature is checked, so a writer with no authority costs a reader
    ///    no check over up to about 1 MiB of installs; the order changes no
    ///    answer, since step 2 refuses that v2 anyway.
    /// 2. **Authority.** A rotation-root succession must come from the
    ///    anchor's rotation root; an operating-root one must come from the
    ///    very key it replaces. Anything else is someone else's opinion about
    ///    this person's identity. A v2 is the rotation root's alone, and only
    ///    a v2 may keep the operating root: a v1 naming its predecessor as
    ///    its successor moves nothing.
    /// 3. **Precedence within an epoch.** If a rotation-root succession and an
    ///    operating-root succession both claim one epoch, the rotation-root
    ///    one wins, whatever time either states. A succession by the rotation
    ///    root is never limited by a window (identity.md §4), and a time on a
    ///    fact is its signer's claim: a stolen operating root that dates its
    ///    succession before any window would otherwise beat the owner's
    ///    phrase, at every epoch it holds the key for.
    /// 4. **Linkage.** Epochs are walked from 1 upward, and only a succession
    ///    naming the current key as its predecessor contends for an epoch, so
    ///    a fact of another identity's history held beside this one never wins
    ///    or blocks it. An epoch with no linked contender ends the chain rather
    ///    than skipping — a gap means the fact that would have bridged it has
    ///    not arrived.
    ///
    /// `recovery_window` decides no contest. §4 measures the window from when
    /// the owner's nodes first observed a fact, no fact carries that time,
    /// and a window measured from a signed time is one a backdating signer
    /// closes at will. Carrying a first-observed record to the fold, which
    /// would give the window a part to play, is open.
    pub fn fold(anchor: KeyAnchor, facts: &[SuccessionFact], _recovery_window: u64) -> Self {
        // (1) and (2): authenticity, then authority, except that a v2 not
        // from the rotation root is set aside before its signature is
        // checked. The match below refuses it too, so the set is the same.
        let authorized: Vec<&SuccessionFact> = facts
            .iter()
            .filter(|fact| fact.epoch > 0)
            .filter(|fact| fact.roots.is_none() || fact.signer_key == anchor.rotation_root)
            .filter(|fact| fact.verify_signature())
            .filter(|fact| match (fact.signer, &fact.roots) {
                (SuccessionSigner::RotationRoot, _) => fact.signer_key == anchor.rotation_root,
                (SuccessionSigner::OperatingRoot, None) => fact.predecessor == Some(fact.signer_key),
                (SuccessionSigner::OperatingRoot, Some(_)) => false,
            })
            .filter(|fact| fact.roots.is_some() || fact.predecessor != Some(fact.successor))
            .collect();

        let mut accepted = Vec::new();
        let mut current = anchor.genesis_operating_root;
        for epoch in 1.. {
            // (4) linkage comes first: only a succession naming the current
            // key contends for this epoch, so a fact of another identity's
            // history, held beside this one's, can neither win nor block it.
            let contenders: Vec<&SuccessionFact> = authorized
                .iter()
                .copied()
                .filter(|f| f.epoch == epoch && f.predecessor == Some(current))
                .collect();
            if contenders.is_empty() {
                break;
            }
            let Some(winner) = settle_epoch(&contenders) else {
                break;
            };
            current = winner.successor;
            accepted.push(winner.clone());
        }

        Self {
            anchor,
            accepted,
            unanchored_candidate: None,
            #[cfg(feature = "credentials")]
            credentials: CredentialFold::default(),
        }
    }

    /// A history with no successions: the anchor, alone, at epoch 0.
    pub fn genesis(anchor: KeyAnchor) -> Self {
        Self {
            anchor,
            accepted: Vec::new(),
            unanchored_candidate: None,
            #[cfg(feature = "credentials")]
            credentials: CredentialFold::default(),
        }
    }

    /// Mark this history as holding an unanchored candidate rotation root
    /// proposed by a certified device other than the DID key.
    pub fn with_unanchored_candidate(mut self, candidate: [u8; 32]) -> Self {
        self.unanchored_candidate = Some(candidate);
        self
    }

    /// The candidate rotation root proposed by a certified device under
    /// `RootPin::Unpinned` without a DID-signed anchor statement, if any.
    pub fn unanchored_candidate(&self) -> Option<[u8; 32]> {
        self.unanchored_candidate
    }

    /// Refuse root acts by name while a certified device's candidate rotation
    /// root stands without a DID-signed anchor statement.
    pub fn require_anchored(&self) -> Result<(), UnanchoredCandidateRoot> {
        match self.unanchored_candidate {
            Some(candidate) => Err(UnanchoredCandidateRoot { candidate }),
            None => Ok(()),
        }
    }

    /// The key this person's DID names right now.
    pub fn current_key(&self) -> [u8; 32] {
        self.accepted
            .last()
            .map(|f| f.successor)
            .unwrap_or(self.anchor.genesis_operating_root)
    }

    /// How many successions have been applied. 0 is an identity that has
    /// never rotated.
    pub fn epoch(&self) -> u64 {
        self.accepted.len() as u64
    }

    /// The anchor this history was folded against.
    pub fn anchor(&self) -> KeyAnchor {
        self.anchor
    }

    /// The successions this history accepted, in epoch order.
    pub fn accepted(&self) -> &[SuccessionFact] {
        &self.accepted
    }

    /// When `key` stopped being this person's key, if it has: the valid time
    /// of the succession that moved the current key off it. A succession
    /// that keeps the operating root ends nothing.
    pub fn superseded_at(&self, key: &[u8; 32]) -> Option<Timestamp> {
        self.accepted
            .iter()
            .find(|f| f.predecessor.as_ref() == Some(key) && f.successor != *key)
            .map(|f| f.valid_time)
    }

    /// **The predecessor rule.** Whether `issuer` was this person's key for
    /// something dated `at`.
    ///
    /// The current key always is. A superseded key is, for anything dated
    /// strictly before the succession that replaced it, and is not afterward
    /// — so a rotation does not orphan history, and does not leave a stolen
    /// key able to write new history either. A key that was never this
    /// person's is never accepted, whatever its date.
    pub fn issuer_valid_at(&self, issuer: &[u8; 32], at: Timestamp) -> bool {
        if *issuer == self.current_key() {
            return true;
        }
        match self.superseded_at(issuer) {
            Some(valid_time) => at < valid_time,
            None => false,
        }
    }
}

/// Which of several successions claiming one epoch wins.
///
/// Precedence decides: the highest-precedence signer among the contenders
/// wins, so a rotation-root succession wins over every operating-root one at
/// its epoch, whatever time either states. Ties inside the winning class are
/// broken by earliest `valid_time` and then by signature bytes — an
/// arbitrary but *total* order, which is what keeps the fold
/// order-insensitive. Two facts that two nodes both observe settle the same
/// way on both. A v2 is in the rotation-root class, beside a rotation-root
/// v1: it is the rotation root's alone, and the fold refuses one in any
/// other class before it contends.
fn settle_epoch<'a>(contenders: &[&'a SuccessionFact]) -> Option<&'a SuccessionFact> {
    let top = contenders.iter().map(|f| f.signer).max()?;
    contenders
        .iter()
        .copied()
        .filter(|f| f.signer == top)
        .min_by(|a, b| {
            a.valid_time
                .cmp(&b.valid_time)
                .then_with(|| a.signature.cmp(&b.signature))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic keys, so every vector below is reproducible from this
    /// file rather than from a random draw.
    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public(key: &SigningKey) -> [u8; 32] {
        *key.verifying_key().as_bytes()
    }

    fn at(micros: u64) -> Timestamp {
        Timestamp::from(micros)
    }

    /// One hour, in the units the window is measured in.
    const HOUR: u64 = 60 * 60 * 1_000_000;

    /// A person with a rotation root, an operating root, and a genesis fact.
    struct Person {
        rotation: SigningKey,
        operating: SigningKey,
        anchor: KeyAnchor,
    }

    fn person() -> Person {
        let rotation = key(1);
        let operating = key(2);
        let genesis = SuccessionFact::genesis(&rotation, public(&operating));
        let anchor = KeyAnchor::from_genesis(&genesis).expect("genesis establishes an anchor");
        Person {
            rotation,
            operating,
            anchor,
        }
    }

    // ── The fact ────────────────────────────────────────────────

    #[test]
    fn a_signed_succession_verifies_and_a_tampered_one_does_not() {
        let p = person();
        let next = public(&key(3));
        let fact = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&p.operating)),
            next,
            1,
            at(HOUR),
        );
        assert!(fact.verify_signature());

        // Every field is covered by the signature, so moving any one of them
        // breaks it. The successor is the one an attacker would want.
        let mut forged = fact.clone();
        forged.successor = public(&key(9));
        assert!(!forged.verify_signature());

        let mut backdated = fact.clone();
        backdated.valid_time = at(0);
        assert!(!backdated.verify_signature());
    }

    #[test]
    fn encoding_round_trips_and_rejects_junk() {
        let p = person();
        let fact = SuccessionFact::sign(
            &p.operating,
            SuccessionSigner::OperatingRoot,
            Some(public(&p.operating)),
            public(&key(3)),
            1,
            at(HOUR),
        );
        let bytes = fact.encode();
        assert_eq!(bytes.len(), PAYLOAD_LEN);
        assert_eq!(SuccessionFact::decode(&bytes).unwrap(), fact);

        assert_eq!(
            SuccessionFact::decode(&bytes[..PAYLOAD_LEN - 1]),
            Err(SuccessionError::BadLength)
        );
        let mut wrong_domain = bytes.clone();
        wrong_domain[0] = b'y';
        assert_eq!(
            SuccessionFact::decode(&wrong_domain),
            Err(SuccessionError::BadDomain)
        );
    }

    #[test]
    fn a_legacy_identity_anchors_on_its_own_signing_key() {
        // No genesis fact, no migration: the seed key is both roots.
        let signing = public(&key(7));
        let anchor = KeyAnchor::legacy(signing);
        let history = KeyHistory::genesis(anchor);
        assert_eq!(history.current_key(), signing);
        assert_eq!(history.epoch(), 0);
        assert!(history.issuer_valid_at(&signing, at(0)));
        assert!(history.issuer_valid_at(&signing, at(u64::MAX / 2)));
    }

    // ── Assertion 1: a succession moves the person's current key ──

    #[test]
    fn a_succession_moves_the_current_key() {
        let p = person();
        let next = key(3);
        let fact = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&p.operating)),
            public(&next),
            1,
            at(HOUR),
        );

        let history = KeyHistory::fold(p.anchor, &[fact], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!(history.current_key(), public(&next));
        assert_eq!(history.epoch(), 1);
    }

    /// Falsified: a succession nobody with authority signed moves nothing.
    /// Same shape, same epoch, same predecessor — only the signer differs.
    #[test]
    fn a_succession_from_a_stranger_moves_nothing() {
        let p = person();
        let stranger = key(42);
        let fact = SuccessionFact::sign(
            &stranger,
            SuccessionSigner::RotationRoot,
            Some(public(&p.operating)),
            public(&key(3)),
            1,
            at(HOUR),
        );
        assert!(fact.verify_signature(), "it is authentic — just not theirs");

        let history = KeyHistory::fold(p.anchor, &[fact], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!(history.current_key(), public(&p.operating));
        assert_eq!(history.epoch(), 0);
    }

    /// Another identity's succession, held beside this one's (a contact's
    /// identity facts reach this node), decides nothing about this one's
    /// history, however early it is dated: it does not link to this owner's
    /// key, so it never contends for this owner's epoch.
    #[test]
    fn another_identitys_earlier_succession_does_not_stop_this_owners() {
        let p = person();
        let next = key(3);
        let mine = SuccessionFact::sign(&p.operating, SuccessionSigner::OperatingRoot,
            Some(public(&p.operating)), public(&next), 1, at(HOUR));
        let stranger = key(42);
        let theirs = SuccessionFact::sign(&stranger, SuccessionSigner::OperatingRoot,
            Some(public(&stranger)), public(&key(43)), 1, at(1));
        let history = KeyHistory::fold(p.anchor, &[theirs, mine], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!(history.current_key(), public(&next), "this owner's rotation stands");
        assert_eq!(history.epoch(), 1);
    }

    /// An operating root may rotate itself — it signs as the key it replaces.
    #[test]
    fn an_operating_root_may_sign_its_own_succession() {
        let p = person();
        let next = key(3);
        let fact = SuccessionFact::sign(
            &p.operating,
            SuccessionSigner::OperatingRoot,
            Some(public(&p.operating)),
            public(&next),
            1,
            at(HOUR),
        );
        let history = KeyHistory::fold(p.anchor, &[fact], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!(history.current_key(), public(&next));
    }

    /// …but only its own. Claiming to replace a key it does not hold is the
    /// obvious forgery, and it is refused.
    #[test]
    fn an_operating_root_may_not_sign_someone_elses_succession() {
        let p = person();
        let thief = key(42);
        let fact = SuccessionFact::sign(
            &thief,
            SuccessionSigner::OperatingRoot,
            Some(public(&p.operating)),
            public(&thief),
            1,
            at(HOUR),
        );
        let history = KeyHistory::fold(p.anchor, &[fact], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!(history.current_key(), public(&p.operating));
    }

    // ── Assertion 2: the predecessor rule ────────────────────────

    #[test]
    fn a_predecessor_verifies_before_the_succession_and_not_after() {
        let p = person();
        let next = key(3);
        let cutover = 10 * HOUR;
        let fact = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&p.operating)),
            public(&next),
            1,
            at(cutover),
        );
        let history = KeyHistory::fold(p.anchor, &[fact], DEFAULT_RECOVERY_WINDOW_MICROS);

        let old = public(&p.operating);
        // History survives the rotation: what the old key signed yesterday
        // still verifies.
        assert!(history.issuer_valid_at(&old, at(cutover - 1)));
        // And a stolen old key writes no new history.
        assert!(!history.issuer_valid_at(&old, at(cutover)));
        assert!(!history.issuer_valid_at(&old, at(cutover + 1)));

        // The current key is good throughout.
        assert!(history.issuer_valid_at(&public(&next), at(cutover + HOUR)));
        // A key that was never theirs never is, at any date.
        assert!(!history.issuer_valid_at(&public(&key(99)), at(0)));
        assert!(!history.issuer_valid_at(&public(&key(99)), at(cutover + HOUR)));
    }

    /// Falsified: with no succession folded, the same "old" key is simply the
    /// current one and is valid at every date — so the test above is reading
    /// the rule and not a constant `false`.
    #[test]
    fn without_a_succession_the_key_is_valid_at_every_date() {
        let p = person();
        let history = KeyHistory::genesis(p.anchor);
        let old = public(&p.operating);
        assert!(history.issuer_valid_at(&old, at(0)));
        assert!(history.issuer_valid_at(&old, at(100 * HOUR)));
    }

    // ── Assertion 3: the rotation root wins its epoch ────────────

    /// Every order of `facts`, so a test can show the fold reads the set.
    fn every_order(facts: &[SuccessionFact]) -> Vec<Vec<SuccessionFact>> {
        if facts.len() <= 1 {
            return vec![facts.to_vec()];
        }
        let mut orders = Vec::new();
        for (index, first) in facts.iter().enumerate() {
            let mut rest = facts.to_vec();
            rest.remove(index);
            for mut order in every_order(&rest) {
                order.insert(0, first.clone());
                orders.push(order);
            }
        }
        orders
    }

    /// The compromise story the design exists for. An attacker holding the
    /// operating root rotates to a key of their own; the owner reaches their
    /// phrase and voids it.
    #[test]
    fn a_rotation_root_voids_an_operating_root_succession_inside_the_window() {
        let p = person();
        let attacker = key(66);
        let rescue = key(3);
        let stolen = SuccessionFact::sign(
            &p.operating,
            SuccessionSigner::OperatingRoot,
            Some(public(&p.operating)),
            public(&attacker),
            1,
            at(10 * HOUR),
        );
        let owner = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&p.operating)),
            public(&rescue),
            1,
            at(10 * HOUR + 24 * HOUR), // well inside 72h
        );

        let history = KeyHistory::fold(
            p.anchor,
            &[stolen.clone(), owner.clone()],
            DEFAULT_RECOVERY_WINDOW_MICROS,
        );
        assert_eq!(
            history.current_key(),
            public(&rescue),
            "the owner could not void a stolen rotation"
        );

        // Order-insensitivity: the fold is a function of the fact *set*, so
        // seeing them the other way round settles identically. Anything else
        // and two synced nodes could disagree about who someone is.
        let reversed = KeyHistory::fold(p.anchor, &[owner, stolen], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!(reversed, history);
    }

    /// A time on a fact is its signer's claim. A stolen operating root
    /// dates its succession 100 hours before the owner's rotation-root
    /// succession at the same epoch; the owner's still wins, in every order
    /// the two arrive.
    #[test]
    fn a_backdated_stolen_succession_never_beats_the_rotation_root() {
        let p = person();
        let attacker = key(66);
        let rescue = key(3);
        let now = 1_000 * HOUR;
        let stolen = SuccessionFact::sign(
            &p.operating,
            SuccessionSigner::OperatingRoot,
            Some(public(&p.operating)),
            public(&attacker),
            1,
            at(now - 100 * HOUR),
        );
        let owner = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&p.operating)),
            public(&rescue),
            1,
            at(now),
        );

        for order in every_order(&[stolen, owner.clone()]) {
            let history = KeyHistory::fold(p.anchor, &order, DEFAULT_RECOVERY_WINDOW_MICROS);
            assert_eq!(history.current_key(), public(&rescue), "the backdated succession won");
            assert_eq!(history.accepted(), std::slice::from_ref(&owner));
        }
    }

    /// The attacker who stole the rescue key too repeats the backdating at
    /// the next epoch; the owner's rotation-root succession wins that epoch
    /// as it won the first, and the key follows it.
    #[test]
    fn a_backdated_stolen_succession_loses_at_every_epoch() {
        let p = person();
        let rescue = key(3);
        let second_rescue = key(4);
        let now = 1_000 * HOUR;
        let first_stolen = SuccessionFact::sign(
            &p.operating,
            SuccessionSigner::OperatingRoot,
            Some(public(&p.operating)),
            public(&key(66)),
            1,
            at(now - 100 * HOUR),
        );
        let first_owner = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&p.operating)),
            public(&rescue),
            1,
            at(now),
        );
        let second_stolen = SuccessionFact::sign(
            &rescue,
            SuccessionSigner::OperatingRoot,
            Some(public(&rescue)),
            public(&key(67)),
            2,
            at(now - 100 * HOUR),
        );
        let second_owner = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&rescue)),
            public(&second_rescue),
            2,
            at(now + HOUR),
        );

        let facts = [first_stolen, first_owner.clone(), second_stolen, second_owner.clone()];
        for order in every_order(&facts) {
            let history = KeyHistory::fold(p.anchor, &order, DEFAULT_RECOVERY_WINDOW_MICROS);
            assert_eq!(history.current_key(), public(&second_rescue), "a backdated succession won an epoch");
            assert_eq!(history.accepted(), &[first_owner.clone(), second_owner.clone()][..]);
        }
    }

    /// The rotation root is never limited by a window: a rotation-root
    /// succession dated long after the operating-root succession it contests
    /// still wins its epoch.
    #[test]
    fn a_rotation_root_voids_outside_the_window_too() {
        let p = person();
        let attacker = key(66);
        let rescue = key(3);
        let stolen = SuccessionFact::sign(
            &p.operating,
            SuccessionSigner::OperatingRoot,
            Some(public(&p.operating)),
            public(&attacker),
            1,
            at(10 * HOUR),
        );
        let late = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&p.operating)),
            public(&rescue),
            1,
            at(10 * HOUR + 73 * HOUR), // one hour past 72h
        );

        let history = KeyHistory::fold(p.anchor, &[stolen, late], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!(history.current_key(), public(&rescue));
    }

    /// The window decides no contest: the same two facts settle the same
    /// way under no window, the default one and a long one.
    #[test]
    fn the_window_decides_no_contest() {
        let p = person();
        let attacker = key(66);
        let rescue = key(3);
        let stolen = SuccessionFact::sign(
            &p.operating,
            SuccessionSigner::OperatingRoot,
            Some(public(&p.operating)),
            public(&attacker),
            1,
            at(10 * HOUR),
        );
        let late = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&p.operating)),
            public(&rescue),
            1,
            at(10 * HOUR + 73 * HOUR),
        );
        let facts = [stolen, late];

        for window in [0, DEFAULT_RECOVERY_WINDOW_MICROS, 90 * 24 * HOUR] {
            assert_eq!(KeyHistory::fold(p.anchor, &facts, window).current_key(), public(&rescue));
        }
    }

    /// An operating-root succession no rotation-root succession contests
    /// settles, whatever time it states and whatever the window.
    #[test]
    fn an_uncontested_operating_root_succession_settles() {
        let p = person();
        let next = key(3);
        let fact = SuccessionFact::sign(
            &p.operating,
            SuccessionSigner::OperatingRoot,
            Some(public(&p.operating)),
            public(&next),
            1,
            at(1_000 * HOUR - 100 * HOUR),
        );

        for window in [0, DEFAULT_RECOVERY_WINDOW_MICROS, u64::MAX] {
            let history = KeyHistory::fold(p.anchor, std::slice::from_ref(&fact), window);
            assert_eq!(history.current_key(), public(&next));
            assert_eq!(history.epoch(), 1);
        }
    }

    // ── The chain ────────────────────────────────────────────────

    #[test]
    fn successions_chain_and_a_broken_link_stops_the_chain() {
        let p = person();
        let second = key(3);
        let third = key(4);

        let one = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&p.operating)),
            public(&second),
            1,
            at(HOUR),
        );
        let two = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&second)),
            public(&third),
            2,
            at(2 * HOUR),
        );
        let history = KeyHistory::fold(
            p.anchor,
            &[two.clone(), one.clone()],
            DEFAULT_RECOVERY_WINDOW_MICROS,
        );
        assert_eq!(history.current_key(), public(&third));
        assert_eq!(history.epoch(), 2);
        // Every key in the chain is still good for its own era.
        assert!(history.issuer_valid_at(&public(&p.operating), at(0)));
        assert!(history.issuer_valid_at(&public(&second), at(HOUR)));
        assert!(!history.issuer_valid_at(&public(&second), at(2 * HOUR)));

        // Epoch 2 alone does not link to genesis, so the chain stops at 0
        // rather than skipping ahead to a key it cannot justify.
        let gap = KeyHistory::fold(p.anchor, &[two], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!(gap.current_key(), public(&p.operating));
        assert_eq!(gap.epoch(), 0);
    }

    /// Genesis is a pure function of the two keys, so two devices of the
    /// same person mint the same bytes rather than two competing facts.
    #[test]
    fn genesis_is_deterministic() {
        let rotation = key(1);
        let operating = public(&key(2));
        assert_eq!(
            SuccessionFact::genesis(&rotation, operating).encode(),
            SuccessionFact::genesis(&rotation, operating).encode()
        );
    }

    #[test]
    fn a_genesis_fact_is_only_a_genesis_fact() {
        let p = person();
        // Not epoch 0.
        let not_genesis = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            None,
            public(&key(3)),
            1,
            at(0),
        );
        assert!(KeyAnchor::from_genesis(&not_genesis).is_none());

        // Epoch 0, but signed by an operating root rather than the cold key.
        let wrong_class = SuccessionFact::sign(
            &p.operating,
            SuccessionSigner::OperatingRoot,
            None,
            public(&key(3)),
            0,
            at(0),
        );
        assert!(KeyAnchor::from_genesis(&wrong_class).is_none());

        // And a real one names both roots.
        let genesis = SuccessionFact::genesis(&p.rotation, public(&p.operating));
        let anchor = KeyAnchor::from_genesis(&genesis).unwrap();
        assert_eq!(anchor.rotation_root, public(&p.rotation));
        assert_eq!(anchor.genesis_operating_root, public(&p.operating));
    }

    /// A v1's bytes, laid out by hand: the domain, the signer class, the
    /// epoch and valid time little-endian, the predecessor's presence and
    /// key, the successor, then the signer key and the signature over all
    /// that came before them.
    #[test]
    fn a_v1_encodes_byte_for_byte_as_it_always_has() {
        let p = person();
        let next = public(&key(3));
        let fact = SuccessionFact::sign(
            &p.rotation,
            SuccessionSigner::RotationRoot,
            Some(public(&p.operating)),
            next,
            1,
            at(HOUR),
        );
        let mut signed = b"x0k-succession:v1".to_vec();
        signed.push(1);
        signed.extend_from_slice(&1u64.to_le_bytes());
        signed.extend_from_slice(&HOUR.to_le_bytes());
        signed.push(1);
        signed.extend_from_slice(&public(&p.operating));
        signed.extend_from_slice(&next);
        let mut stored = signed.clone();
        stored.extend_from_slice(&public(&p.rotation));
        stored.extend_from_slice(&fact.signature);
        assert_eq!(fact.encode(), stored);
        assert_eq!(stored.len(), PAYLOAD_LEN);
        assert!(VerifyingKey::from_bytes(&public(&p.rotation))
            .unwrap()
            .verify(&signed, &Signature::from_bytes(&fact.signature))
            .is_ok());
        assert_eq!(SuccessionFact::decode(&stored).unwrap().roots, None);
    }

    // ── v2: a succession that installs and retires root keys ────

    fn installing(credentials: &[&[u8]]) -> RootChange {
        RootChange {
            installs: credentials.iter().map(|bytes| bytes.to_vec()).collect(),
            retires: Vec::new(),
        }
    }

    /// The epoch-1 succession: the rotation root keeps the operating root
    /// and installs a credential beside it.
    fn keep_and_install(p: &Person, valid_time: u64) -> SuccessionFact {
        let operating = public(&p.operating);
        SuccessionFact::sign_v2(&p.rotation, operating, operating, installing(&[b"a credential"]), 1, at(valid_time))
            .expect("a canonical v2")
    }

    #[test]
    fn a_v2_keep_moves_the_epoch_and_keeps_the_current_key() {
        let p = person();
        let keep = keep_and_install(&p, HOUR);
        assert!(keep.keeps_operating_root());
        let bytes = keep.encode();
        assert_eq!(&bytes[..17], b"x0k-succession:v2");
        assert_eq!(SuccessionFact::decode(&bytes).unwrap(), keep);

        let history = KeyHistory::fold(p.anchor, &[keep], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!(history.epoch(), 1);
        assert_eq!(history.current_key(), public(&p.operating));
        assert_eq!(history.superseded_at(&public(&p.operating)), None, "a keep ends nothing");
        assert!(history.issuer_valid_at(&public(&p.operating), at(10 * HOUR)));
    }

    #[test]
    fn a_v2_replace_moves_the_current_key_and_carries_its_installs() {
        let p = person();
        let next = public(&key(3));
        let replace = SuccessionFact::sign_v2(
            &p.rotation,
            public(&p.operating),
            next,
            installing(&[b"b credential", b"a credential"]),
            1,
            at(HOUR),
        )
        .unwrap();
        assert!(!replace.keeps_operating_root());
        let installs = &replace.roots.as_ref().unwrap().installs;
        assert_eq!(installs, &vec![b"a credential".to_vec(), b"b credential".to_vec()], "signing sorts the installs");
        assert_eq!(SuccessionFact::decode(&replace.encode()).unwrap(), replace);
        let history = KeyHistory::fold(p.anchor, &[replace], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!(history.current_key(), next);
        assert_eq!(history.superseded_at(&public(&p.operating)), Some(at(HOUR)));
    }

    /// Falsified: a v2 is the rotation root's alone. The operating root's or
    /// a stranger's signature over v2 bytes moves nothing, and a v2 that
    /// claims the operating-root class verifies as nothing.
    #[test]
    fn a_v2_not_signed_by_the_rotation_root_moves_nothing() {
        let p = person();
        let operating = public(&p.operating);
        let stranger = key(42);
        for signer in [&p.operating, &stranger] {
            let fact = SuccessionFact::sign_v2(signer, operating, operating, installing(&[b"a credential"]), 1, at(HOUR)).unwrap();
            assert!(fact.verify_signature(), "it is authentic — just not the rotation root's");
            let history = KeyHistory::fold(p.anchor, &[fact], DEFAULT_RECOVERY_WINDOW_MICROS);
            assert_eq!(history.epoch(), 0);
        }
        let mut claimed = SuccessionFact::sign_v2(&p.operating, operating, operating, installing(&[b"a credential"]), 1, at(HOUR)).unwrap();
        claimed.signer = SuccessionSigner::OperatingRoot;
        assert!(!claimed.verify_signature());
        assert_eq!(KeyHistory::fold(p.anchor, &[claimed], DEFAULT_RECOVERY_WINDOW_MICROS).epoch(), 0);
    }

    /// The domains differ, so a signature over one version's bytes never
    /// verifies as the other's.
    #[test]
    fn a_signature_never_crosses_versions() {
        let p = person();
        let next = public(&key(3));
        let v1 = SuccessionFact::sign(&p.rotation, SuccessionSigner::RotationRoot, Some(public(&p.operating)), next, 1, at(HOUR));
        let mut as_v2 = v1.clone();
        as_v2.roots = Some(installing(&[b"a credential"]));
        assert!(!as_v2.verify_signature(), "a v1 signature does not carry v2 bytes");
        let v2 = SuccessionFact::sign_v2(&p.rotation, public(&p.operating), next, installing(&[b"a credential"]), 1, at(HOUR)).unwrap();
        let mut as_v1 = v2.clone();
        as_v1.roots = None;
        assert!(!as_v1.verify_signature(), "nor a v2 signature v1 bytes");
    }

    #[test]
    fn a_v2_decodes_only_from_its_canonical_bytes() {
        let p = person();
        let operating = public(&p.operating);
        let roots = RootChange { installs: vec![b"a".to_vec(), b"b".to_vec()], retires: vec![[1; 32], [2; 32]] };
        let fact = SuccessionFact::sign_v2(&p.rotation, operating, operating, roots, 1, at(HOUR)).unwrap();
        // domain 0..17, epoch 17..25, valid time 25..33, predecessor 33..65,
        // operation 65, install count 66, "a" after its length at 69, "b" at
        // 72, retire count 73, retires 74..106 and 106..138, signer key and
        // signature after.
        let bytes = fact.encode();
        assert_eq!(bytes.len(), 138 + 32 + 64);
        assert_eq!(SuccessionFact::decode(&bytes).unwrap(), fact);
        fn changed(bytes: &[u8], mutate: impl Fn(&mut Vec<u8>)) -> Result<SuccessionFact, SuccessionError> {
            let mut changed = bytes.to_vec();
            mutate(&mut changed);
            SuccessionFact::decode(&changed)
        }
        let refused = |mutate: fn(&mut Vec<u8>)| changed(&bytes, mutate);
        let bad = Err(SuccessionError::BadEncoding);
        assert_eq!(refused(|b| b[17..25].copy_from_slice(&0u64.to_le_bytes())), bad, "epoch 0");
        assert_eq!(refused(|b| b.swap(69, 72)), bad, "unsorted installs");
        assert_eq!(refused(|b| b[106..138].copy_from_slice(&[1; 32])), bad, "a duplicate retire");
        assert_eq!(refused(|b| b.push(0)), bad, "trailing bytes");
        assert_eq!(refused(|b| b[65] = 2), bad, "the reserved operation");
        assert_eq!(refused(|b| b[65] = 3), bad, "an unknown operation");
        assert_eq!(refused(|b| b[66] = (MAX_INSTALLS + 1) as u8), bad, "too many installs");
        assert_eq!(refused(|b| b[73] = (MAX_RETIRES + 1) as u8), bad, "too many retires");
        assert_eq!(refused(|b| b.truncate(b.len() - 1)), Err(SuccessionError::BadLength), "truncated");
        let replacing_itself = refused(|b| {
            let tail = b.split_off(65);
            let predecessor = b[33..65].to_vec();
            b.push(1);
            b.extend_from_slice(&predecessor);
            b.extend_from_slice(&tail[1..]);
        });
        assert_eq!(replacing_itself, bad, "a replace naming its predecessor");
        let changing_nothing = refused(|b| {
            b.truncate(66);
            b.extend_from_slice(&[0, 0]);
            b.extend_from_slice(&[0; 96]);
        });
        assert_eq!(changing_nothing, bad, "a keep that installs and retires nothing");

        let sign = |roots: RootChange, epoch: u64| SuccessionFact::sign_v2(&p.rotation, operating, operating, roots, epoch, at(HOUR));
        assert_eq!(sign(RootChange::default(), 1).err(), Some(SuccessionError::BadEncoding), "signing refuses a keep that changes nothing");
        assert_eq!(sign(installing(&[b"a"]), 0).err(), Some(SuccessionError::BadEncoding), "and epoch 0");
        assert_eq!(sign(installing(&[b"a", b"a"]), 1).err(), Some(SuccessionError::BadEncoding), "and a duplicate");
        let many: Vec<Vec<u8>> = (0..=MAX_INSTALLS as u8).map(|n| vec![n]).collect();
        assert_eq!(sign(RootChange { installs: many, retires: Vec::new() }, 1).err(), Some(SuccessionError::BadEncoding), "and too many");
    }

    /// Only a v2 keeps the operating root: a v1 naming its predecessor as
    /// its successor is not accepted.
    #[test]
    fn a_v1_self_succession_moves_nothing() {
        let p = person();
        let operating = public(&p.operating);
        let fact = SuccessionFact::sign(&p.rotation, SuccessionSigner::RotationRoot, Some(operating), operating, 1, at(HOUR));
        assert!(fact.verify_signature());
        assert_eq!(KeyHistory::fold(p.anchor, &[fact], DEFAULT_RECOVERY_WINDOW_MICROS).epoch(), 0);
    }

    /// A v2 never makes the rotation root the operating root: signing and
    /// decoding refuse a replace whose successor is its signer. A keep
    /// under a legacy anchor, whose one key is both roots, still moves the
    /// epoch.
    #[test]
    fn a_v2_never_replaces_the_operating_root_with_the_rotation_root() {
        let p = person();
        let rotation = public(&p.rotation);
        let to_rotation = SuccessionFact::sign_v2(&p.rotation, public(&p.operating), rotation, installing(&[b"a credential"]), 1, at(HOUR));
        assert_eq!(to_rotation.err(), Some(SuccessionError::BadEncoding));
        let replace =
            SuccessionFact::sign_v2(&p.rotation, public(&p.operating), public(&key(3)), installing(&[b"a credential"]), 1, at(HOUR)).unwrap();
        // The successor of a replace sits at 66..98, after the operation byte.
        let mut bytes = replace.encode();
        bytes[66..98].copy_from_slice(&rotation);
        assert_eq!(SuccessionFact::decode(&bytes), Err(SuccessionError::BadEncoding), "nor does one decode");

        let keep = SuccessionFact::sign_v2(&p.rotation, rotation, rotation, installing(&[b"a credential"]), 1, at(HOUR)).unwrap();
        let legacy = KeyHistory::fold(KeyAnchor::legacy(rotation), &[keep], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!((legacy.epoch(), legacy.current_key()), (1, rotation), "a legacy identity keeps its one key");
    }

    /// A keep at epoch 1 does not end the operating root: the replace at
    /// epoch 2 does, at its own valid time.
    #[test]
    fn a_keep_then_a_replace_supersedes_the_root_at_the_replace() {
        let p = person();
        let operating = public(&p.operating);
        let next = key(3);
        let keep = keep_and_install(&p, HOUR);
        let replace = SuccessionFact::sign(&p.rotation, SuccessionSigner::RotationRoot, Some(operating), public(&next), 2, at(5 * HOUR));
        let history = KeyHistory::fold(p.anchor, &[replace, keep], DEFAULT_RECOVERY_WINDOW_MICROS);
        assert_eq!(history.epoch(), 2);
        assert_eq!(history.current_key(), public(&next));
        assert_eq!(history.superseded_at(&operating), Some(at(5 * HOUR)));
        assert!(history.issuer_valid_at(&operating, at(5 * HOUR - 1)), "between the keep and the replace it is still the key");
        assert!(!history.issuer_valid_at(&operating, at(5 * HOUR)));
    }

    /// A v2 is in the rotation-root class, so a keep that only installs
    /// wins its epoch over an operating-root succession contending for it,
    /// whatever time either states: inside the old window, a long way
    /// outside it, and against a stolen succession backdated before it.
    #[test]
    fn a_v2_keep_wins_its_epoch_over_an_operating_root_succession() {
        let p = person();
        let stolen = |valid_time: u64| {
            SuccessionFact::sign(
                &p.operating,
                SuccessionSigner::OperatingRoot,
                Some(public(&p.operating)),
                public(&key(66)),
                1,
                at(valid_time),
            )
        };
        for (stolen_at, keep_at) in [(10 * HOUR, 34 * HOUR), (10 * HOUR, 200 * HOUR), (HOUR, 101 * HOUR)] {
            let keep = keep_and_install(&p, keep_at);
            for facts in [[stolen(stolen_at), keep.clone()], [keep.clone(), stolen(stolen_at)]] {
                for window in [0, DEFAULT_RECOVERY_WINDOW_MICROS] {
                    let history = KeyHistory::fold(p.anchor, &facts, window);
                    assert_eq!(history.current_key(), public(&p.operating));
                    assert_eq!(history.accepted(), std::slice::from_ref(&keep));
                }
            }
        }
    }

    // ── The rotation anchor statement ──────────────────────────

    /// A statement the DID key signed is the anchor: its rotation root and
    /// the DID key as the genesis operating root, the anchor the genesis
    /// fact names.
    #[test]
    fn a_statement_the_did_key_signed_is_the_anchor() {
        let p = person();
        let did_key = public(&p.operating);
        let statement = RotationAnchorStatement::sign(&p.operating, public(&p.rotation));
        assert_eq!(
            KeyAnchor::from_statement(&statement, did_key),
            Some(KeyAnchor { rotation_root: public(&p.rotation), genesis_operating_root: did_key })
        );
        assert_eq!(KeyAnchor::from_statement(&statement, did_key), Some(p.anchor));
        let decoded = RotationAnchorStatement::decode(&statement.encode()).expect("a statement round-trips");
        assert_eq!(decoded, statement);
        assert_eq!(KeyAnchor::from_statement(&decoded, did_key), Some(p.anchor));
    }

    /// A statement signed by any key but the DID key, or naming another
    /// operating root, anchors nothing: the rotation root, a stranger, or a
    /// stranger naming the owner's DID key.
    #[test]
    fn a_statement_not_the_did_keys_anchors_nothing() {
        let p = person();
        let did_key = public(&p.operating);
        let by_rotation_root = RotationAnchorStatement::sign(&p.rotation, public(&key(9)));
        assert_eq!(KeyAnchor::from_statement(&by_rotation_root, did_key), None);
        let by_stranger = RotationAnchorStatement::sign(&key(8), public(&key(9)));
        assert_eq!(KeyAnchor::from_statement(&by_stranger, did_key), None);

        let mut naming_the_owner = by_stranger.clone();
        naming_the_owner.genesis_operating_root = did_key;
        assert_eq!(KeyAnchor::from_statement(&naming_the_owner, did_key), None);

        let owners = RotationAnchorStatement::sign(&p.operating, public(&p.rotation));
        assert_eq!(KeyAnchor::from_statement(&owners, public(&key(8))), None, "the owner's statement anchors no other DID");

        let elsewhere = public(&key(7));
        let signature = p
            .operating
            .sign(&RotationAnchorStatement::signing_bytes(&elsewhere, &public(&p.rotation)))
            .to_bytes();
        let names_another_root = RotationAnchorStatement {
            genesis_operating_root: elsewhere,
            rotation_root: public(&p.rotation),
            next_rotation_commitment: None,
            signature,
        };
        assert_eq!(
            KeyAnchor::from_statement(&names_another_root, did_key),
            None,
            "a statement the DID key signed naming another operating root anchors nothing"
        );
    }

    /// Truncated, lengthened or re-domained bytes do not decode, and a
    /// changed key or signature decodes and does not verify.
    #[test]
    fn a_truncated_or_tampered_statement_is_refused() {
        let p = person();
        let did_key = public(&p.operating);
        let bytes = RotationAnchorStatement::sign(&p.operating, public(&p.rotation)).encode();
        assert_eq!(bytes.len(), ROTATION_ANCHOR_LEN);
        assert_eq!(ROTATION_ANCHOR_LEN, 23 + 32 + 32 + 64);
        assert_eq!(&bytes[..23], b"x0k.rotation-anchor.v1\0");

        assert_eq!(RotationAnchorStatement::decode(&bytes[..ROTATION_ANCHOR_LEN - 1]), Err(AnchorStatementError::BadLength));
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(RotationAnchorStatement::decode(&longer), Err(AnchorStatementError::BadLength));
        let mut wrong_domain = bytes.clone();
        wrong_domain[0] = b'y';
        assert_eq!(RotationAnchorStatement::decode(&wrong_domain), Err(AnchorStatementError::BadDomain));

        for at in [23, 23 + 32, 23 + 64, ROTATION_ANCHOR_LEN - 1] {
            let mut tampered = bytes.clone();
            tampered[at] ^= 1;
            let statement = RotationAnchorStatement::decode(&tampered).expect("a tampered field still decodes");
            assert_eq!(KeyAnchor::from_statement(&statement, did_key), None, "a byte changed at {at} still anchors");
        }
    }

    /// A legacy identity's anchor is its DID key as both roots, with no
    /// statement read, and its history stands on it.
    #[test]
    fn a_legacy_identity_needs_no_statement() {
        let did_key = public(&key(7));
        let anchor = KeyAnchor::legacy(did_key);
        assert_eq!(anchor, KeyAnchor { rotation_root: did_key, genesis_operating_root: did_key });
        let history = KeyHistory::genesis(anchor);
        assert_eq!(history.current_key(), did_key);
        assert!(history.issuer_valid_at(&did_key, at(0)));
    }


    /// A v2 rotation anchor statement binds a pre-rotation commitment under
    /// the DID key's signature, round-trips cleanly, and refuses tampered
    /// commitment bytes.
    #[test]
    fn v2_rotation_anchor_statement_binds_pre_rotation_commitment() {
        use super::super::crypto_upgrade::{CommitmentHash, SignatureSuite, TaggedPublicKey};

        let p = person();
        let did_key = public(&p.operating);
        let pq_next = TaggedPublicKey::new(SignatureSuite::SlhDsaSha2_128s, vec![0x55u8; 32]).unwrap();
        let commitment = RotationCommitment::of_key(&pq_next, CommitmentHash::Sha256).unwrap();

        let statement = RotationAnchorStatement::sign_v2(&p.operating, public(&p.rotation), commitment.clone());
        let encoded = statement.encode();
        assert!(encoded.starts_with(b"x0k.rotation-anchor.v2\0"));

        let decoded = RotationAnchorStatement::decode(&encoded).unwrap();
        assert_eq!(decoded, statement);
        assert_eq!(decoded.next_rotation_commitment.as_ref(), Some(&commitment));
        assert!(decoded.verify(did_key));
        assert_eq!(
            KeyAnchor::from_statement(&decoded, did_key),
            Some(KeyAnchor { rotation_root: public(&p.rotation), genesis_operating_root: did_key })
        );

        // Tampering with the commitment digest invalidates the signature.
        let mut tampered = encoded.clone();
        let commitment_byte_idx = 23 + 32 + 32 + 3;
        tampered[commitment_byte_idx] ^= 0x01;
        let decoded_tampered = RotationAnchorStatement::decode(&tampered).unwrap();
        assert!(!decoded_tampered.verify(did_key));
        assert_eq!(KeyAnchor::from_statement(&decoded_tampered, did_key), None);
    }
}
```

