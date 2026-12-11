# x0k-user-credential: what a person's credential signs, and how the acting node checks it

```turtle folio:document
implementation:identity\/user-credential a x0k:Implementation ;
    x0k:status "draft" ;
    x0k:summary "A user credential (WebAuthn with its allowed origins, platform-bound or password-wrapped, ES256 or EdDSA), its stable reference and its key fingerprint; the one domain-separated challenge a root act's assertion signs, naming the payload hash, the request id, the act's kind and namespace, the owner's typed genesis DID and the acting node; the four assertion formats (WebAuthn client data, raw CTAP2, a secure-hardware P-256 signature, an Ed25519 signature) and the pure check that refuses each mismatch by name and reports the authenticator's flags; and the act-key certificate, a credential's assertion that hands one payload to a fresh Ed25519 key, its expiry checked once by the issuing node." ;
    x0k:concerns "identity", "keys", "signing", "approver", "authorization" ;
    x0k:cites architecture:approver,
        architecture:service-authorization,
        implementation:approver\/root-kinds ;
    x0k:implements affordance:approve-where-you-are ;
    x0k:motivatedBy architecture:identity ;
    folio:tangleCrate "crates/x0k-user-credential" ;
    folio:tangleRoot "src/lib.rs" .
```

An identity's root acts are signed by the person's own credentials, never by
a key a device holds (`architecture:identity` §2, §5). A **root act** is a
card and an assertion: the acting node files a request, the person reads the
card on a device where a credential is in reach, and the credential signs.
The acting node then checks the assertion and issues the act. This crate is
that check, and the record it checks against. It answers one question: did
this credential sign this exact act, asked by this node, for this identity?

The central idea is one challenge for every act. The credential never signs
the act's bytes directly. It signs a short, domain-separated statement that
names the hash of those bytes, the request id, the act's kind and namespace,
the owner's genesis DID and the acting node. Four hardware and software
signers answer that statement in four formats, and one function verifies
all four.

The carried example is Alice. She registered three credentials: a YubiKey,
her MacBook's Secure Enclave key, and a password-wrapped key for the day she
has neither. Alice pairs a new phone. Her laptop is the acting node: it
files a device-certificate request, and Alice answers it with a touch of the
YubiKey. Every type below appears in that one act.

## The contract

The crate performs no I/O. It reads no clock and draws no randomness: a time
is an argument, and the caller generates keys. It depends on no other x0k
crate, and every dependency builds for `wasm32`, so the key history in
`x0k-entry-types` can depend on it and keep `x0k-sync` free of `tokio`.

- `UserCredential` is a credential the key history registers. Its
  constructor refuses a kind that cannot sign with the algorithm, a public
  key that is malformed, weak or not in canonical form, and an origin that
  cannot be compared exactly. `CredentialRef` is the SHA-256 of its
  canonical bytes; `KeyFingerprint` names its public key alone.
- `RootActChallenge` is the statement a credential signs for one act. It has
  one encoding and one hash.
- `CredentialAssertion` is the answer, in one of four formats.
- `verify_root_act(credential, challenge, assertion)` returns the
  authenticator's flags, or a `Refusal` that names what failed.
- `ActKeyCertificate` hands one act to a fresh Ed25519 key, so that key can
  sign the act in a format a door already reads.
- `AdmissionChallenge` is the statement a credential signs to admit one
  machine in one touch: its certificates and the delegations to its device
  key, named by the hash of their ordered manifest.
  `verify_admission(credential, challenge, assertion)` takes it only from a
  credential whose kind shows presence (`CredentialKind::shows_presence`).
- `ProtectedActChallenge` is the statement a credential signs for an act
  that is no root act: a cell dispatch at the protected tier. Its domain
  keeps its assertion from answering a root act, and the reverse.
- `Approve` is the one way to ask for a root act's approval: an `Act` in,
  an `Answer` out, from whichever of the identity's credentials answers.
  `verify_approval` is the check any holder of the owner's key history runs
  on that answer.
- `PairingRole` is which side of a contact pairing an act is: the one that
  scanned the card and asks, or the one that issued it and answers.

Verification answers whether a signature is valid, and nothing more. Two
questions stay with the caller. Is the credential inside the frontier of its
acts the owner still accepts (`architecture:identity` §4)? The key history
answers that, and a revoked credential's signature verifies here as well as
it did before. And did the acting node the challenge names really ask? A
root-act record counts only when the acting node it names countersigns it as
a certified device of the owner. The slices that write and admit root-act
records keep both rules.

<a name="chunk-lib"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#lib`</sub>

```rust {#lib file="src/lib.rs"}
//! A person's user credentials, the one challenge a root act's assertion
//! signs, the four formats an assertion arrives in, and the check the acting
//! node runs on them (`architecture:identity` §2, §5). Pure: no I/O, no
//! clock, no randomness. A valid signature is not yet authority: the caller
//! checks the credential against the key history's frontier, and a root-act
//! record counts only when the acting node it names countersigns it.

mod act_key;
mod admission;
mod approve;
mod assertion;
mod challenge;
mod contact_pairing;
mod credential;
mod protected_act;
mod root_keys;

pub use act_key::{ActKeyCertificate, ActKeyChallenge, ACT_KEY_DOMAIN};
pub use admission::{verify_admission, AdmissionChallenge, ADMISSION_CHALLENGE_DOMAIN};
pub use approve::{verify_approval, Act, Answer, Approval, Approve, Approved, ApprovalUnavailable, Asked, NotApproved, Needs};
pub use assertion::{
    verify_authenticator_assertion, verify_root_act, AssertionFlags, CredentialAssertion, Refusal,
    MAX_ASSERTION_FIELD_LEN,
};
pub use challenge::{GenesisDid, RootActChallenge, RootActKind, ROOT_ACT_DOMAIN};
pub use contact_pairing::PairingRole;
pub use credential::{
    CredentialAlgorithm, CredentialKind, CredentialRef, InvalidCredential, KeyFingerprint, UserCredential,
    CREDENTIAL_DOMAIN, CREDENTIAL_DOMAIN_V2, KEY_DOMAIN, MAX_CREDENTIAL_ID_LEN, MAX_ORIGINS, MAX_ORIGIN_LEN,
    MAX_RP_ID_LEN,
};
pub use protected_act::{verify_protected_act, ProtectedActChallenge, ProtectedActKind, PROTECTED_ACT_DOMAIN};
pub use root_keys::{NotARootKey, RootKeys};
```

## Which side of a pairing

A contact pairing has two sides. The side that scanned the contact's card
asks; the side that issued the card answers. Every device and door that
reads a pairing names its side from this one closed vocabulary, so a role
outside it is no role at all: a request, as the byte 1 or the word
`request`, and a response, as the byte 2 or the word `response`. Nothing
else reads as either, an upper-case spelling included.

<a name="chunk-contact-pairing"></a><sub>[`src/contact_pairing.rs`](../../crates/x0k-user-credential/src/contact_pairing.rs) · `#contact-pairing`</sub>

```rust {#contact-pairing file="src/contact_pairing.rs"}
/// Which side of a pairing an act is: the one that scanned the card and
/// asks, or the one that issued it and answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingRole {
    Request,
    Response,
}

impl PairingRole {
    /// Its one byte: 1 for a request, 2 for a response.
    pub fn byte(self) -> u8 {
        match self {
            Self::Request => 1,
            Self::Response => 2,
        }
    }

    /// The role whose byte is `byte`; none for any other byte.
    pub fn of(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Request),
            2 => Some(Self::Response),
            _ => None,
        }
    }

    /// Its one word: `request` or `response`.
    pub fn word(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }

    /// The role whose word is exactly `word`; none for any other string.
    pub fn of_word(word: &str) -> Option<Self> {
        match word {
            "request" => Some(Self::Request),
            "response" => Some(Self::Response),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::PairingRole;

    /// Each role reads back from its byte and its word, and nothing else
    /// reads as a role.
    #[test]
    fn a_role_reads_back_only_from_its_own_byte_or_word() {
        for role in [PairingRole::Request, PairingRole::Response] {
            assert_eq!(PairingRole::of(role.byte()), Some(role));
            assert_eq!(PairingRole::of_word(role.word()), Some(role));
        }
        assert_eq!((PairingRole::Request.byte(), PairingRole::Response.byte()), (1, 2));
        for byte in [0, 3, 255] {
            assert_eq!(PairingRole::of(byte), None);
        }
        for word in ["owner", "Request", "RESPONSE", "", "request "] {
            assert_eq!(PairingRole::of_word(word), None, "{word:?}");
        }
    }
}
```

## A credential and its name

`architecture:identity` §5 names three kinds of user credential:

- A **WebAuthn** credential is a FIDO2 security key or a passkey. It is
  scoped to a relying party id, and the key history carries its credential
  id, so a non-resident credential can be asked for at any device. It also
  lists the origins a browser may ask it from. Alice's YubiKey is one, under
  the relying party `x0k.approval`.
- A **platform-bound** credential is a key kept on one device: in its
  Secure Enclave or TPM, or a plain software key. Its registration names
  that device by the device's Ed25519 key. Its signature carries no flag
  a verifier reads, so it answers everyday acts only: no root act and no
  protected act takes it, which take a passkey whose assertion shows user
  presence and verification, or a security key. Alice's Secure Enclave key
  is one.
- A **password-wrapped** credential is an Ed25519 key wrapped under a key
  derived from a password.

Each signs with one of two algorithms. ES256 is ECDSA over P-256 with
SHA-256, which most authenticators and all secure hardware use. EdDSA is
Ed25519. The names and COSE numbers are WebAuthn's, so a record written by
the FIDO2 approval credential (`x0k-fido2`) reads the same here; that crate
re-exports this type as its `ApprovalAlgorithm`.

<a name="chunk-credential"></a><sub>[`src/credential.rs`](../../crates/x0k-user-credential/src/credential.rs) · `#credential` · assembles [algorithm-keys](#chunk-algorithm-keys) · [credential-kind](#chunk-credential-kind) · [user-credential](#chunk-user-credential) · [credential-bytes](#chunk-credential-bytes) · [invalid-credential](#chunk-invalid-credential)</sub>

```rust {#credential file="src/credential.rs"}
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// How a user credential signs. The serde names are WebAuthn/COSE's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CredentialAlgorithm {
    /// ECDSA P-256 with SHA-256 (COSE -7). Public key: a SEC1 point, held
    /// uncompressed (65 bytes); signature: ASN.1 DER.
    #[serde(rename = "ES256")]
    Es256,
    /// Ed25519 (COSE -8). Public key: 32 bytes; signature: 64 bytes.
    #[serde(rename = "EdDSA")]
    EdDsa,
    /// ECDSA P-384 with SHA-384 (COSE -35). Public key: a SEC1 point, held
    /// uncompressed (97 bytes); signature: ASN.1 DER.
    #[serde(rename = "ES384")]
    Es384,
    /// NIST FIPS 204 ML-DSA-65 (COSE -49). Public key: 1,952 bytes;
    /// signature: 3,309 bytes.
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    /// Hybrid Ed25519 || ML-DSA-65. Public key: 32 + 1,952 = 1,984 bytes;
    /// signature: 64 + 3,309 = 3,373 bytes. Both halves must verify.
    #[serde(rename = "Ed25519+ML-DSA-65")]
    HybridEd25519MlDsa65,
}

<<algorithm-keys>>

<<credential-kind>>

<<user-credential>>

<<credential-bytes>>

<<invalid-credential>>
```

A key has more than one spelling. A P-256 point can be compressed or
uncompressed, and the reference of a credential is a hash of its bytes, so
two spellings of one key would give one credential two names. The
constructor therefore holds a P-256 key as its uncompressed point. An
Ed25519 key has 32 bytes, but its y coordinate can also be written as a
value at or above the field prime 2^255 − 19, which decodes to the same
point; the constructor refuses such an encoding rather than rewriting it. It
also refuses an Ed25519 key of small order, because such a key verifies
signatures that no private key made.

<a name="chunk-algorithm-keys"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#algorithm-keys`</sub>

```rust {#algorithm-keys}
/// Byte length of a NIST FIPS 204 ML-DSA-65 public key.
const ML_DSA_65_PK_LEN: usize = libcrux_ml_dsa::ml_dsa_65::MLDSA65VerificationKey::len();

impl CredentialAlgorithm {
    /// The COSE algorithm identifier (private-use range for hybrid).
    pub fn cose_alg(self) -> i32 {
        match self {
            Self::Es256 => -7,
            Self::EdDsa => -8,
            Self::Es384 => -35,
            Self::MlDsa65 => -49,
            Self::HybridEd25519MlDsa65 => -65536,
        }
    }

    /// Whether this algorithm uses the v2 length-prefixed credential encoding.
    pub fn uses_v2_encoding(self) -> bool {
        !matches!(self, Self::Es256 | Self::EdDsa)
    }

    /// Whether this algorithm provides post-quantum signature security.
    pub fn is_post_quantum(self) -> bool {
        matches!(self, Self::MlDsa65 | Self::HybridEd25519MlDsa65)
    }

    /// `public_key` in its canonical form: ES256/ES384 as uncompressed SEC1
    /// points (65 / 97 bytes), Ed25519 as 32 bytes, ML-DSA-65 as 1,952 bytes,
    /// and Hybrid as 32-byte Ed25519 || 1,952-byte ML-DSA-65. Refuses keys
    /// that do not parse, curve identity points, non-canonical Ed25519 y
    /// coordinates, and Ed25519 keys of small order.
    pub fn canonical_public_key(self, public_key: &[u8]) -> Result<Vec<u8>, InvalidCredential> {
        use libcrux_ml_dsa::ml_dsa_65;
        match self {
            Self::Es256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                .map(|key| key.to_encoded_point(false).as_bytes().to_vec())
                .map_err(|_| InvalidCredential::PublicKey(self)),
            Self::EdDsa => ed25519_key(public_key)
                .map(|key| key.to_bytes().to_vec())
                .ok_or(InvalidCredential::PublicKey(self)),
            Self::Es384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                .map(|key| key.to_encoded_point(false).as_bytes().to_vec())
                .map_err(|_| InvalidCredential::PublicKey(self)),
            Self::MlDsa65 => {
                let arr: [u8; ML_DSA_65_PK_LEN] =
                    public_key.try_into().map_err(|_| InvalidCredential::PublicKey(self))?;
                let pk = ml_dsa_65::MLDSA65VerificationKey::new(arr);
                Ok(pk.as_slice().to_vec())
            }
            Self::HybridEd25519MlDsa65 => {
                if public_key.len() != 32 + ML_DSA_65_PK_LEN {
                    return Err(InvalidCredential::PublicKey(self));
                }
                let ed = ed25519_key(&public_key[..32]).ok_or(InvalidCredential::PublicKey(self))?;
                let pq_arr: [u8; ML_DSA_65_PK_LEN] =
                    public_key[32..].try_into().map_err(|_| InvalidCredential::PublicKey(self))?;
                let pq = ml_dsa_65::MLDSA65VerificationKey::new(pq_arr);
                let mut out = Vec::with_capacity(32 + ML_DSA_65_PK_LEN);
                out.extend_from_slice(&ed.to_bytes());
                out.extend_from_slice(pq.as_slice());
                Ok(out)
            }
        }
    }

    fn tag(self) -> u8 {
        match self {
            Self::Es256 => 1,
            Self::EdDsa => 2,
            Self::Es384 => 3,
            Self::MlDsa65 => 4,
            Self::HybridEd25519MlDsa65 => 5,
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Es256 => 65,
            Self::EdDsa => 32,
            Self::Es384 => 97,
            Self::MlDsa65 => ML_DSA_65_PK_LEN,
            Self::HybridEd25519MlDsa65 => 32 + ML_DSA_65_PK_LEN,
        }
    }
}

/// An Ed25519 public key in canonical encoding and not of small order.
pub(crate) fn ed25519_key(bytes: &[u8]) -> Option<ed25519_dalek::VerifyingKey> {
    let bytes: &[u8; 32] = bytes.try_into().ok()?;
    if !canonical_y(bytes) {
        return None;
    }
    let key = ed25519_dalek::VerifyingKey::from_bytes(bytes).ok()?;
    (!key.is_weak()).then_some(key)
}

/// Whether an Ed25519 encoding's y, its low 255 bits little-endian, is below
/// the field prime 2^255 − 19.
fn canonical_y(bytes: &[u8; 32]) -> bool {
    let at_or_above_prime = bytes[31] & 0x7f == 0x7f && bytes[1..31].iter().all(|byte| *byte == 0xff) && bytes[0] >= 0xed;
    !at_or_above_prime
}
```

A kind fixes which algorithms it can sign with. Secure hardware signs with
P-256, so a platform-bound credential is ES256. A password-wrapped key is
Ed25519 by decision. A WebAuthn authenticator may offer either.

A WebAuthn credential lists its **origins**: the pages and apps a browser or
platform API may ask it from. The default is exactly `https://` followed by
the relying party id, which is what a platform passkey API writes and what a
page at the relying party's own host writes. The list is part of the
credential's canonical bytes, so registering a credential fixes where it can
answer, and widening that is a new registration.

<a name="chunk-credential-kind"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#credential-kind`</sub>

```rust {#credential-kind}
/// What kind of user credential a key is, and what names it beyond its key.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CredentialKind {
    /// A FIDO2 security key or a passkey, scoped to `rp_id`. The
    /// `credential_id` lets any device ask a non-resident credential for an
    /// assertion; `origins` are the client-data origins it may answer from.
    Webauthn { rp_id: String, credential_id: Vec<u8>, origins: Vec<String> },
    /// A key kept on one device, in secure hardware or software, named by
    /// that device's Ed25519 key. A platform credential's device_key is the
    /// device's node key. No assertion proves where the key lives, nor
    /// that the person was present or verified, so it answers everyday acts
    /// only: no root act or protected act takes it.
    PlatformBound { device_key: [u8; 32] },
    /// An Ed25519 key wrapped under a key derived from a password.
    PasswordWrapped,
}

impl CredentialKind {
    /// A WebAuthn credential whose one origin is `https://{rp_id}`.
    pub fn webauthn(rp_id: impl Into<String>, credential_id: Vec<u8>) -> Self {
        let rp_id = rp_id.into();
        let origins = vec![format!("https://{rp_id}")];
        Self::Webauthn { rp_id, credential_id, origins }
    }

    /// The kind's name, as refusals write it.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Webauthn { .. } => "webauthn",
            Self::PlatformBound { .. } => "platform-bound",
            Self::PasswordWrapped => "password-wrapped",
        }
    }

    /// Whether an answer of this kind proves the person was present: a
    /// FIDO2 security key's or a WebAuthn passkey's, whose authenticator
    /// data carries the user-presence flag the check requires. A
    /// platform-bound key and a password-wrapped key sign with no flag a
    /// verifier reads, so neither proves presence; a password-wrapped key
    /// may still certify a device one act at a time, and a platform-bound
    /// key answers everyday acts only.
    pub fn shows_presence(&self) -> bool {
        matches!(self, Self::Webauthn { .. })
    }

    /// Whether a credential of this kind can sign with `algorithm`.
    pub fn signs_with(&self, algorithm: CredentialAlgorithm) -> bool {
        match self {
            Self::Webauthn { .. } => true,
            Self::PlatformBound { .. } => matches!(
                algorithm,
                CredentialAlgorithm::Es256
                    | CredentialAlgorithm::Es384
                    | CredentialAlgorithm::MlDsa65
                    | CredentialAlgorithm::HybridEd25519MlDsa65
            ),
            Self::PasswordWrapped => matches!(
                algorithm,
                CredentialAlgorithm::EdDsa
                    | CredentialAlgorithm::MlDsa65
                    | CredentialAlgorithm::HybridEd25519MlDsa65
            ),
        }
    }

    fn tag(&self) -> u8 {
        match self {
            Self::Webauthn { .. } => 1,
            Self::PlatformBound { .. } => 2,
            Self::PasswordWrapped => 3,
        }
    }
}
```

A `UserCredential` is built only through `new`, so every value obeys these
rules. A WebAuthn relying party id is a DNS name of at most 255 bytes, and
WebAuthn caps a credential id at 1023 bytes. An origin is at most 255 bytes
of visible ASCII with no quote and no backslash, so the bytes in the client
data compare equal to it exactly, with no JSON escape between them. The
constructor sorts the origins and drops repeats, so one list has one
encoding.

<a name="chunk-user-credential"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#user-credential`</sub>

```rust {#user-credential}
/// The longest relying party id a WebAuthn credential names, in bytes.
pub const MAX_RP_ID_LEN: usize = 255;

/// The longest credential id WebAuthn allows, in bytes.
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// The most origins a WebAuthn credential lists.
pub const MAX_ORIGINS: usize = 255;

/// The longest origin a WebAuthn credential lists, in bytes.
pub const MAX_ORIGIN_LEN: usize = 255;

/// A credential the key history registers: its kind, its algorithm and its
/// public key in canonical form. Built only by [`UserCredential::new`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UserCredential {
    kind: CredentialKind,
    algorithm: CredentialAlgorithm,
    public_key: Vec<u8>,
}

impl UserCredential {
    /// A credential, once its kind can sign with `algorithm`, its names are
    /// in bounds and its key parses. Holds the key in canonical form and the
    /// origins sorted, each once.
    pub fn new(
        mut kind: CredentialKind,
        algorithm: CredentialAlgorithm,
        public_key: &[u8],
    ) -> Result<Self, InvalidCredential> {
        if let CredentialKind::Webauthn { rp_id, credential_id, origins } = &mut kind {
            if rp_id.is_empty() || rp_id.len() > MAX_RP_ID_LEN {
                return Err(InvalidCredential::RelyingParty);
            }
            if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID_LEN {
                return Err(InvalidCredential::CredentialId);
            }
            origins.sort();
            origins.dedup();
            let comparable = origins.iter().all(|origin| comparable_origin(origin.as_str()));
            if origins.is_empty() || origins.len() > MAX_ORIGINS || !comparable {
                return Err(InvalidCredential::Origin);
            }
        }
        if !kind.signs_with(algorithm) {
            return Err(InvalidCredential::Algorithm { kind: kind.name(), algorithm });
        }
        let public_key = algorithm.canonical_public_key(public_key)?;
        Ok(Self { kind, algorithm, public_key })
    }

    pub fn kind(&self) -> &CredentialKind {
        &self.kind
    }

    pub fn algorithm(&self) -> CredentialAlgorithm {
        self.algorithm
    }

    /// The public key in canonical form.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }
}

/// Whether `origin` is 1 to 255 bytes of visible ASCII with no quote and no
/// backslash, so client data carries it with no escape.
fn comparable_origin(origin: &str) -> bool {
    (1..=MAX_ORIGIN_LEN).contains(&origin.len())
        && origin.bytes().all(|byte| byte.is_ascii_graphic() && byte != b'"' && byte != b'\\')
}
```

The canonical bytes are what the reference hashes, and what a key-history
fact will carry. They open with their own domain, then the kind, its names,
the algorithm and the key. The key's length follows from the algorithm, so
only the WebAuthn names carry a length, and the origin list a count. `decode`
is strict: it refuses an unknown tag, trailing bytes, and a field not in
canonical form, so the bytes of one credential are unique and
`encode(decode(b)) == b`.

<a name="chunk-credential-bytes"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#credential-bytes`</sub>

```rust {#credential-bytes}
/// The domain a v1 credential's canonical bytes open with (ES256, EdDSA).
pub const CREDENTIAL_DOMAIN: &[u8] = b"x0k.user-credential.v1\0";

/// The domain a v2 length-prefixed credential's canonical bytes open with
/// (ES384, ML-DSA-65, HybridEd25519MlDsa65, and every future algorithm).
pub const CREDENTIAL_DOMAIN_V2: &[u8] = b"x0k.user-credential.v2\0";

/// The stable name of a user credential: the SHA-256 of its canonical bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CredentialRef(pub [u8; 32]);

impl UserCredential {
    /// The canonical bytes: the domain (v1 for ES256/EdDSA, v2 with a
    /// `u16_be` public-key length prefix for ES384/PQ/hybrid), the kind's tag
    /// and names, the algorithm's tag, and the public key.
    pub fn encode(&self) -> Vec<u8> {
        let v2 = self.algorithm.uses_v2_encoding();
        let mut out = if v2 { CREDENTIAL_DOMAIN_V2.to_vec() } else { CREDENTIAL_DOMAIN.to_vec() };
        out.push(self.kind.tag());
        match &self.kind {
            CredentialKind::Webauthn { rp_id, credential_id, origins } => {
                put_bounded(&mut out, rp_id.as_bytes());
                put_bounded(&mut out, credential_id);
                out.push(origins.len() as u8);
                for origin in origins {
                    put_bounded(&mut out, origin.as_bytes());
                }
            }
            CredentialKind::PlatformBound { device_key } => out.extend_from_slice(device_key),
            CredentialKind::PasswordWrapped => {}
        }
        out.push(self.algorithm.tag());
        if v2 {
            put_bounded(&mut out, &self.public_key);
        } else {
            out.extend_from_slice(&self.public_key);
        }
        out
    }

    /// The SHA-256 of [`UserCredential::encode`].
    pub fn credential_ref(&self) -> CredentialRef {
        CredentialRef(Sha256::digest(self.encode()).into())
    }

    /// The credential whose canonical bytes are `bytes`, and nothing else.
    pub fn decode(bytes: &[u8]) -> Result<Self, InvalidCredential> {
        let mut reader = Reader(bytes);
        let credential = reader.credential().ok_or(InvalidCredential::Encoding)??;
        if !reader.0.is_empty() || credential.encode() != bytes {
            return Err(InvalidCredential::Encoding);
        }
        Ok(credential)
    }
}

/// A field whose length the constructor bounds below 2^16, after its length.
fn put_bounded(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}
```

One key can be registered twice: as two credential ids, or as a WebAuthn
credential and a platform key. The two registrations have two references,
and an assertion by the key verifies under both, because nothing the
authenticator signs names the credential id or the kind. So the reference
cannot be what revocation names. The **key fingerprint** names the public
key alone, and the key history keeps two rules on it: it refuses to register
a key whose fingerprint it already holds under any kind, and a revocation
names the fingerprint.

<a name="chunk-credential-bytes-2"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#credential-bytes` · continues</sub>

```rust {#credential-bytes}

/// The domain a key fingerprint's hash opens with.
pub const KEY_DOMAIN: &[u8] = b"x0k.credential-key.v1\0";

/// The name of a credential's public key, whatever kind registered it: the
/// SHA-256 of [`KEY_DOMAIN`] and the canonical public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyFingerprint(pub [u8; 32]);

impl KeyFingerprint {
    /// The fingerprint of `public_key`, given in its canonical form. The key
    /// history fingerprints its own Ed25519 keys, the operating root among
    /// them, by this, so no credential can register one of them.
    pub fn of_public_key(public_key: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(KEY_DOMAIN);
        hasher.update(public_key);
        KeyFingerprint(hasher.finalize().into())
    }
}

impl UserCredential {
    /// The fingerprint of this credential's public key.
    pub fn key_fingerprint(&self) -> KeyFingerprint {
        KeyFingerprint::of_public_key(&self.public_key)
    }
}
```

The reader is grungy byte-shuffling. It returns `None` when the bytes run
out or a tag is unknown, and the constructor's own refusal when the fields
decode but break a rule.

<a name="chunk-credential-bytes-3"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#credential-bytes` · continues</sub>

```rust {#credential-bytes}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, rest) = (self.0.get(..len)?, self.0.get(len..)?);
        self.0 = rest;
        Some(head)
    }

    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|byte| byte[0])
    }

    fn bounded(&mut self) -> Option<&'a [u8]> {
        let len = self.take(2)?;
        self.take(usize::from(u16::from_be_bytes([len[0], len[1]])))
    }

    fn text(&mut self) -> Option<String> {
        String::from_utf8(self.bounded()?.to_vec()).ok()
    }

    fn credential(&mut self) -> Option<Result<UserCredential, InvalidCredential>> {
        let domain = self.take(CREDENTIAL_DOMAIN.len())?;
        let is_v2 = if domain == CREDENTIAL_DOMAIN {
            false
        } else if domain == CREDENTIAL_DOMAIN_V2 {
            true
        } else {
            return None;
        };
        let kind = match self.byte()? {
            1 => {
                let (rp_id, credential_id) = (self.text()?, self.bounded()?.to_vec());
                let count = self.byte()?;
                let origins = (0..count).map(|_| self.text()).collect::<Option<Vec<_>>>()?;
                CredentialKind::Webauthn { rp_id, credential_id, origins }
            }
            2 => CredentialKind::PlatformBound { device_key: self.take(32)?.try_into().ok()? },
            3 => CredentialKind::PasswordWrapped,
            _ => return None,
        };
        let algorithm = match self.byte()? {
            1 if !is_v2 => CredentialAlgorithm::Es256,
            2 if !is_v2 => CredentialAlgorithm::EdDsa,
            3 if is_v2 => CredentialAlgorithm::Es384,
            4 if is_v2 => CredentialAlgorithm::MlDsa65,
            5 if is_v2 => CredentialAlgorithm::HybridEd25519MlDsa65,
            _ => return None,
        };
        let public_key = if is_v2 {
            let bytes = self.bounded()?;
            if bytes.len() != algorithm.key_len() {
                return Some(Err(InvalidCredential::PublicKey(algorithm)));
            }
            bytes
        } else {
            self.take(algorithm.key_len())?
        };
        Some(UserCredential::new(kind, algorithm, public_key))
    }
}
```

Each refusal of a credential names its rule.

<a name="chunk-invalid-credential"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#invalid-credential`</sub>

```rust {#invalid-credential}
/// Why a credential cannot be registered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidCredential {
    #[error("a WebAuthn credential names a relying party id of 1 to 255 bytes")]
    RelyingParty,
    #[error("a WebAuthn credential id is 1 to 1023 bytes")]
    CredentialId,
    #[error("a WebAuthn credential lists 1 to 255 origins, each 1 to 255 bytes of visible ASCII with no quote or backslash")]
    Origin,
    #[error("a {kind} credential does not sign with {algorithm:?}")]
    Algorithm { kind: &'static str, algorithm: CredentialAlgorithm },
    #[error("the public key is not a valid {0:?} key in canonical form")]
    PublicKey(CredentialAlgorithm),
    #[error("the bytes are not a credential's canonical encoding")]
    Encoding,
}
```

## The challenge

`architecture:identity` §5 fixes what an assertion covers:

> the credential signs a challenge naming the hash of those bytes, the
> request id, the act's kind and namespace, and the owner's genesis DID, so
> an assertion covers one act on exactly those bytes for one identity, and
> is never valid for another kind or another DID that registered the same
> key.

Each field closes one replay. The payload hash binds the exact bytes the
card was drawn from. The request id is the acting node's nonce, so an
answer to one request settles no other. The kind and namespace keep a
signature for a device revocation from reading as a device certificate. The
genesis DID keeps Alice's assertion from counting for Bob, even if Bob
registered the same YubiKey. The challenge adds one field the decision does
not list: the **acting node**, by its device key. An assertion then counts
only for the node that asked, and the record of the act can be held to the
rule in the contract: it counts only when that node countersigns it.
Freshness is not here: the acting node accepts an answer only before its
own request's not-after, by its own clock.

The genesis DID is typed. Today a genesis DID is an Ed25519 `did:key`, and
the challenge writes it as `did:key` does: the multicodec prefix for an
Ed25519 public key (`0xed 0x01`), then the key. A genesis DID over another
key type adds a variant with its own prefix, and no existing encoding
changes.

The kinds are the root kinds of `architecture:approver` §8, with the names
and namespaces the approver gives them. The namespace follows from the
kind, so a challenge cannot pair a kind with another kind's namespace. The
root acts the key history itself needs, registering and revoking a
credential, are two more kinds with their own names and namespaces
(`implementation:identity/key-history-credentials`). Those two alone need
user verification, a PIN or a biometric rather than a touch
(`architecture:identity` §5), and the kind says so
(`needs_user_verification`), so a verifier reads the requirement from the
act it checks and no caller can forget to ask for it. A test pins both
challenges' hashes, computed apart from this code. This enum is the one
source of the root kinds' names and namespaces: the approver's request kind
holds a root kind as one of these and asks it for both
(`implementation:approver/credential-answer`).

<a name="chunk-challenge"></a><sub>[`src/challenge.rs`](../../crates/x0k-user-credential/src/challenge.rs) · `#challenge` · assembles [root-act-challenge](#chunk-root-act-challenge)</sub>

```rust {#challenge file="src/challenge.rs"}
use sha2::{Digest, Sha256};

/// The root acts a user credential signs: the approver's root kinds
/// (`architecture:approver` §8), and registering and revoking a credential
/// in the key history (`architecture:identity` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RootActKind {
    DeviceCertificate,
    DeviceRevocation,
    CapabilityGrant,
    ClassPolicy,
    /// Registering a user credential as a root key in the key history.
    CredentialRegistration,
    /// Revoking a user credential's root key in the key history.
    CredentialRevocation,
}

impl RootActKind {
    /// Every kind.
    pub const ALL: [Self; 6] = [
        Self::DeviceCertificate,
        Self::DeviceRevocation,
        Self::CapabilityGrant,
        Self::ClassPolicy,
        Self::CredentialRegistration,
        Self::CredentialRevocation,
    ];

    /// The kind's name, as the approver writes it.
    pub fn name(self) -> &'static str {
        match self {
            Self::DeviceCertificate => "device-certificate",
            Self::DeviceRevocation => "device-revocation",
            Self::CapabilityGrant => "capability-grant",
            Self::ClassPolicy => "class-policy",
            Self::CredentialRegistration => "credential-registration",
            Self::CredentialRevocation => "credential-revocation",
        }
    }

    /// Whether an assertion answers this kind only with user verification,
    /// a PIN or a biometric, beyond a touch: registering and revoking a
    /// credential (`architecture:identity` §5). The acting node and the key
    /// history read the requirement from the act, never from the caller.
    pub fn needs_user_verification(self) -> bool {
        matches!(self, Self::CredentialRegistration | Self::CredentialRevocation)
    }

    /// The namespace this kind is signed under.
    pub fn namespace(self) -> &'static str {
        match self {
            Self::DeviceCertificate => "x0k-device-cert",
            Self::DeviceRevocation => "x0k-device-revoke",
            Self::CapabilityGrant => "x0k-capability-grant",
            Self::ClassPolicy => "x0k-class-policy",
            Self::CredentialRegistration => "x0k-credential-register",
            Self::CredentialRevocation => "x0k-credential-revoke",
        }
    }
}

/// The owner's genesis DID, by its key type and key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenesisDid {
    /// An Ed25519 `did:key`.
    Ed25519([u8; 32]),
}

impl GenesisDid {
    /// The multicodec-prefixed public key, as `did:key` encodes it.
    pub(crate) fn put(&self, out: &mut Vec<u8>) {
        match self {
            Self::Ed25519(key) => {
                out.extend_from_slice(&[0xed, 0x01]);
                out.extend_from_slice(key);
            }
        }
    }
}

<<root-act-challenge>>
```

The payload hash and the challenge hash are SHA-256. Every signer here
hashes with SHA-256 already: a FIDO2 authenticator signs a SHA-256 client
data hash, WebAuthn carries the challenge it was given, and secure hardware
signs ECDSA over SHA-256. One hash family keeps the statement checkable by
any WebAuthn library.

The encoding is fixed-order and has no optional field. It opens with the
domain `x0k.root-act.v1\0`, which no other x0k signing domain extends. The
two names carry a one-byte length; the typed DID is self-delimiting; the
32-byte fields carry none. Alice's device certificate encodes to 181 bytes,
and a test pins their hash.

<a name="chunk-root-act-challenge"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#root-act-challenge`</sub>

```rust {#root-act-challenge}
/// The domain a root act's challenge opens with.
pub const ROOT_ACT_DOMAIN: &[u8] = b"x0k.root-act.v1\0";

/// What a credential signs to answer one root act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootActChallenge {
    /// The SHA-256 of the exact bytes the act issues.
    pub payload_hash: [u8; 32],
    /// The acting node's request id: its nonce for this act.
    pub request_id: [u8; 32],
    pub kind: RootActKind,
    pub genesis_did: GenesisDid,
    /// The device key of the node that filed the request and issues the act.
    pub acting_node: [u8; 32],
}

impl RootActChallenge {
    /// The challenge for issuing `payload`.
    pub fn new(
        payload: &[u8],
        request_id: [u8; 32],
        kind: RootActKind,
        genesis_did: GenesisDid,
        acting_node: [u8; 32],
    ) -> Self {
        Self { payload_hash: Sha256::digest(payload).into(), request_id, kind, genesis_did, acting_node }
    }

    /// The one encoding: the domain, then the fields.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = ROOT_ACT_DOMAIN.to_vec();
        self.put_fields(&mut out);
        out
    }

    /// The SHA-256 of [`RootActChallenge::encode`].
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    /// The kind's name and namespace, the genesis DID, the acting node, the
    /// request id and the payload hash.
    pub(crate) fn put_fields(&self, out: &mut Vec<u8>) {
        for name in [self.kind.name(), self.kind.namespace()] {
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
        self.genesis_did.put(out);
        out.extend_from_slice(&self.acting_node);
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.payload_hash);
    }
}
```

## Four ways to answer

Four assertion formats answer the challenge, one for each way a credential
signs:

| Format | Credential | What was signed |
|---|---|---|
| WebAuthn | WebAuthn | `authenticatorData ‖ SHA-256(clientDataJSON)`; the client data is a `webauthn.get` whose challenge is the challenge hash, base64url, from a listed origin |
| raw CTAP2 | WebAuthn | `authenticatorData ‖ SHA-256(encoding)` |
| P-256 | platform-bound, ES256 | ECDSA P-256 with SHA-256 over the encoding |
| Ed25519 | password-wrapped, EdDSA | Ed25519 over the encoding |

The WebAuthn format is what a browser or a platform passkey API returns: the
client builds the client data, and the authenticator signs its hash. The raw
CTAP2 format is what x0k gets when it speaks to a security key directly, as
`x0k-fido2` does: x0k chooses the client data hash, and it chooses the
SHA-256 of the challenge's encoding. Alice's YubiKey answers in this
format. The two cannot be confused: client data opens with `{"type"` and the
encoding with `x0k.`, so no client data hash is both.

Secure hardware signs the encoding as a native key, without WebAuthn's
relying-party binding. Its signature carries no flags; the key's access
control demands Touch ID or a PIN on each use, and the operator counts that
as presence. A password-wrapped key signs the encoding with Ed25519. These
two keys sign nothing but the two x0k challenge domains, never a UCAN, a
`did:key` record or another x0k record, because domain separation holds only
while a key is dedicated to it.

<a name="chunk-assertion"></a><sub>[`src/assertion.rs`](../../crates/x0k-user-credential/src/assertion.rs) · `#assertion` · assembles [assertion-encoding](#chunk-assertion-encoding) · [assertion-flags](#chunk-assertion-flags) · [refusal](#chunk-refusal) · [verify-root-act](#chunk-verify-root-act) · [client-data](#chunk-client-data) · [verify-authenticator](#chunk-verify-authenticator) · [verify-signature](#chunk-verify-signature)</sub>

```rust {#assertion file="src/assertion.rs"}
use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};

use crate::credential::ed25519_key;
use crate::{CredentialAlgorithm, CredentialKind, RootActChallenge, UserCredential};

/// A user credential's answer to a challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialAssertion {
    /// A WebAuthn assertion: a signature over `authenticator_data ||
    /// SHA-256(client_data_json)`, where the client data is a
    /// `webauthn.get` over the challenge hash.
    Webauthn { authenticator_data: Vec<u8>, client_data_json: Vec<u8>, signature: Vec<u8> },
    /// A raw CTAP2 assertion: a signature over `authenticator_data ||
    /// SHA-256(encoding)`.
    Ctap2 { authenticator_data: Vec<u8>, signature: Vec<u8> },
    /// A secure-hardware ECDSA P-256 signature (DER) over the encoding.
    P256 { signature: Vec<u8> },
    /// An Ed25519 signature over the encoding.
    Ed25519 { signature: [u8; 64] },
    /// A secure-hardware ECDSA P-384 signature (DER) over the encoding.
    P384 { signature: Vec<u8> },
    /// A NIST FIPS 204 ML-DSA-65 signature (3,309 bytes) over the encoding.
    MlDsa65 { signature: Vec<u8> },
    /// A hybrid Ed25519 (64 bytes) + ML-DSA-65 (3,309 bytes) signature over the encoding.
    HybridEd25519MlDsa65 { ed25519_signature: [u8; 64], ml_dsa_65_signature: Vec<u8> },
}

impl CredentialAssertion {
    /// The format's name, as refusals write it.
    pub fn format(&self) -> &'static str {
        match self {
            Self::Webauthn { .. } => "webauthn",
            Self::Ctap2 { .. } => "ctap2",
            Self::P256 { .. } => "p256",
            Self::Ed25519 { .. } => "ed25519",
            Self::P384 { .. } => "p384",
            Self::MlDsa65 { .. } => "ml-dsa-65",
            Self::HybridEd25519MlDsa65 { .. } => "ed25519+ml-dsa-65",
        }
    }
}

<<assertion-encoding>>

<<assertion-flags>>

<<refusal>>

<<verify-root-act>>

<<client-data>>

<<verify-authenticator>>

<<verify-signature>>
```

An assertion travels: the device the person answers on makes it, and the
acting node checks it. So it has one canonical encoding. A format byte
comes first, then each variable-length field as a big-endian `u32` length
and its bytes, in the order the type lists them; an Ed25519 signature is its
64 bytes. A reader takes only those bytes: an unknown format byte, a field
longer than 64 KiB, a short field or a trailing byte is refused, and what it
reads must encode back to exactly the bytes it read. The encoding names
neither the request nor the credential. The answer that carries it does
(`implementation:approver/credential-answer`). `ecdsa_canonical_twins` exposes
the canonical low-S and high-S DER twins of an ECDSA assertion so legacy
raw-bytes ceiling digests remain matchable across `s -> n - s`.

<a name="chunk-assertion-encoding"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#assertion-encoding`</sub>

```rust {#assertion-encoding}
/// The longest field an encoded assertion carries, in bytes.
pub const MAX_ASSERTION_FIELD_LEN: usize = 64 * 1024;

impl CredentialAssertion {
    /// The canonical encoding: the format byte, then the fields.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Webauthn { authenticator_data, client_data_json, signature } => {
                out.push(1);
                for field in [authenticator_data, client_data_json, signature] {
                    put_field(&mut out, field);
                }
            }
            Self::Ctap2 { authenticator_data, signature } => {
                out.push(2);
                put_field(&mut out, authenticator_data);
                put_field(&mut out, signature);
            }
            Self::P256 { signature } => {
                out.push(3);
                put_field(&mut out, signature);
            }
            Self::Ed25519 { signature } => {
                out.push(4);
                out.extend_from_slice(signature);
            }
            Self::P384 { signature } => {
                out.push(5);
                put_field(&mut out, signature);
            }
            Self::MlDsa65 { signature } => {
                out.push(6);
                put_field(&mut out, signature);
            }
            Self::HybridEd25519MlDsa65 { ed25519_signature, ml_dsa_65_signature } => {
                out.push(7);
                out.extend_from_slice(ed25519_signature);
                put_field(&mut out, ml_dsa_65_signature);
            }
        }
        out
    }

    /// The assertion whose canonical encoding is `bytes`, and nothing else.
    pub fn decode(bytes: &[u8]) -> Result<Self, Refusal> {
        let mut rest = bytes;
        let assertion = read_assertion(&mut rest).ok_or(Refusal::Encoding)?;
        if !rest.is_empty() || assertion.encode() != bytes {
            return Err(Refusal::Encoding);
        }
        Ok(assertion)
    }

    /// Canonical DER low-S and high-S twin variants of this assertion when it
    /// carries an ECDSA (P-256 or P-384) signature.
    ///
    /// Allows `DeviceClasses::standing` to match pre-existing ceilings keyed
    /// by a legacy raw-bytes certificate digest even if a capped device
    /// republishes its own certificate with `s -> n - s` (overwriting the
    /// original copy).
    pub fn ecdsa_canonical_twins(&self) -> Vec<Self> {
        fn p256_der_twins(sig_bytes: &[u8]) -> Vec<Vec<u8>> {
            let Ok(sig) = p256::ecdsa::Signature::from_der(sig_bytes) else {
                return Vec::new();
            };
            let low = sig.normalize_s().unwrap_or(sig);
            let (r, s) = low.split_scalars();
            let mut out = vec![low.to_der().as_bytes().to_vec()];
            if let Ok(high) = p256::ecdsa::Signature::from_scalars(*r, -*s) {
                let high_der = high.to_der().as_bytes().to_vec();
                if high_der != out[0] {
                    out.push(high_der);
                }
            }
            out
        }
        fn p384_der_twins(sig_bytes: &[u8]) -> Vec<Vec<u8>> {
            let Ok(sig) = p384::ecdsa::Signature::from_der(sig_bytes) else {
                return Vec::new();
            };
            let low = sig.normalize_s().unwrap_or(sig);
            let (r, s) = low.split_scalars();
            let mut out = vec![low.to_der().as_bytes().to_vec()];
            if let Ok(high) = p384::ecdsa::Signature::from_scalars(*r, -*s) {
                let high_der = high.to_der().as_bytes().to_vec();
                if high_der != out[0] {
                    out.push(high_der);
                }
            }
            out
        }
        fn der_twins_either(sig_bytes: &[u8]) -> Vec<Vec<u8>> {
            // Try P-256 first so a P-256 signature is never re-interpreted as a
            // P-384 scalar (every P-256 scalar satisfies < n_384/2).
            let p256_twins = p256_der_twins(sig_bytes);
            if !p256_twins.is_empty() {
                p256_twins
            } else {
                p384_der_twins(sig_bytes)
            }
        }
        match self {
            Self::Webauthn { authenticator_data, client_data_json, signature } => der_twins_either(signature)
                .into_iter()
                .map(|signature| Self::Webauthn {
                    authenticator_data: authenticator_data.clone(),
                    client_data_json: client_data_json.clone(),
                    signature,
                })
                .collect(),
            Self::Ctap2 { authenticator_data, signature } => der_twins_either(signature)
                .into_iter()
                .map(|signature| Self::Ctap2 {
                    authenticator_data: authenticator_data.clone(),
                    signature,
                })
                .collect(),
            Self::P256 { signature } => p256_der_twins(signature)
                .into_iter()
                .map(|signature| Self::P256 { signature })
                .collect(),
            Self::P384 { signature } => p384_der_twins(signature)
                .into_iter()
                .map(|signature| Self::P384 { signature })
                .collect(),
            Self::Ed25519 { .. } | Self::MlDsa65 { .. } | Self::HybridEd25519MlDsa65 { .. } => Vec::new(),
        }
    }
}

/// A field: its length as a big-endian `u32`, then its bytes.
fn put_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

fn take_prefix<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (head, tail) = (rest.get(..len)?, rest.get(len..)?);
    *rest = tail;
    Some(head)
}

fn take_field(rest: &mut &[u8]) -> Option<Vec<u8>> {
    let len = u32::from_be_bytes(take_prefix(rest, 4)?.try_into().ok()?) as usize;
    if len > MAX_ASSERTION_FIELD_LEN {
        return None;
    }
    take_prefix(rest, len).map(<[u8]>::to_vec)
}

fn read_assertion(rest: &mut &[u8]) -> Option<CredentialAssertion> {
    Some(match take_prefix(rest, 1)?[0] {
        1 => CredentialAssertion::Webauthn {
            authenticator_data: take_field(rest)?,
            client_data_json: take_field(rest)?,
            signature: take_field(rest)?,
        },
        2 => CredentialAssertion::Ctap2 { authenticator_data: take_field(rest)?, signature: take_field(rest)? },
        3 => CredentialAssertion::P256 { signature: take_field(rest)? },
        4 => CredentialAssertion::Ed25519 { signature: take_prefix(rest, 64)?.try_into().ok()? },
        5 => CredentialAssertion::P384 { signature: take_field(rest)? },
        6 => CredentialAssertion::MlDsa65 { signature: take_field(rest)? },
        7 => CredentialAssertion::HybridEd25519MlDsa65 {
            ed25519_signature: take_prefix(rest, 64)?.try_into().ok()?,
            ml_dsa_65_signature: take_field(rest)?,
        },
        _ => return None,
    })
}
```

A verified assertion reports what its authenticator's flags said. The
user-verified flag says the authenticator checked a PIN or a biometric, not
only a touch; the backup-eligible flag says the credential may be synced,
as a passkey is. The check requires neither. Later slices read them to
require verification per credential, and to refuse synced passkeys until
the operator admits them. A format that carries no flags reports `None`.

<a name="chunk-assertion-flags"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#assertion-flags`</sub>

```rust {#assertion-flags}
/// authenticatorData flag bit: User Present.
const FLAG_UP: u8 = 0x01;
/// authenticatorData flag bit: User Verified (PIN or biometric).
const FLAG_UV: u8 = 0x04;
/// authenticatorData flag bit: Backup Eligible (the credential may sync).
const FLAG_BE: u8 = 0x08;

/// What a verified assertion's authenticator flags said; `None` for a format
/// that carries no flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssertionFlags {
    pub user_verified: Option<bool>,
    pub backup_eligible: Option<bool>,
}

impl AssertionFlags {
    /// A format with no flags.
    pub const NOT_CARRIED: Self = Self { user_verified: None, backup_eligible: None };

    fn of(flags: u8) -> Self {
        Self { user_verified: Some(flags & FLAG_UV != 0), backup_eligible: Some(flags & FLAG_BE != 0) }
    }
}
```

A refusal names the one rule that failed, so the acting node can trace
why it issued nothing.

<a name="chunk-refusal"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#refusal`</sub>

```rust {#refusal}
/// Why an assertion, or an act key, does not count.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("a {kind} credential with {algorithm:?} does not answer in the {format} format")]
    Format { kind: &'static str, algorithm: CredentialAlgorithm, format: &'static str },
    #[error("the authenticator data is shorter than 37 bytes")]
    AuthenticatorData,
    #[error("the authenticator data is for another relying party")]
    RelyingParty,
    #[error("the authenticator data lacks the user-presence flag")]
    UserPresence,
    #[error("the client data is not a webauthn.get over this challenge")]
    ClientData,
    #[error("the client data names an origin the credential does not list")]
    Origin,
    #[error("the client data says it was asked from inside another origin")]
    CrossOrigin,
    #[error("the public key is malformed for its algorithm")]
    PublicKey,
    #[error("the signature is not encoded as its algorithm requires")]
    SignatureEncoding,
    #[error("the signature does not verify")]
    Signature,
    #[error("the act key is certified for another act or identity")]
    Act,
    #[error("the act key is certified for another payload")]
    Payload,
    #[error("the act key expired at {expires_at}, and it is {now}")]
    Expired { expires_at: u64, now: u64 },
    #[error("the act key is not a valid Ed25519 key")]
    ActKey,
    #[error("the act key's signature over the payload does not verify")]
    ActSignature,
    #[error("the bytes are not an assertion's canonical encoding")]
    Encoding,
    #[error("a {kind} credential's answer is no proof of presence, and this act takes one")]
    NotPresence { kind: &'static str },
}
```

## Verifying

Verification dispatches on the credential's kind, its algorithm and the
assertion's format together. A pair the table does not list is refused
before any signature is read, so a password-wrapped key's signature never
counts as a platform key's, and the other way round.

The verifier receives the challenge, never reads it from the assertion. The
acting node builds it from its own request: the payload it filed, its
request id, the kind, the owner's genesis DID and its own device key. An
assertion over any other challenge therefore fails. In the WebAuthn format
the client data names the wrong challenge; in every other format the
signature is over other bytes.

A platform-bound credential's signature verifies here like any other, but
no verifier of a root act or a protected act takes it: the key may sit in
a Secure Enclave or a TPM, or be a plain software key on that device
(`architecture:identity` §5), and no assertion proves which, nor that the
person was present or verified. Those refusals live in each verifier that
judges an act (`verify_approval` below,
`implementation:approver/credential-answer`,
`implementation:identity/key-history-credentials`), not in this pure
signature check.

<a name="chunk-verify-root-act"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#verify-root-act`</sub>

```rust {#verify-root-act}
/// Checks the assertion only; it does not judge the credential's tier: use
/// [`verify_approval`](crate::verify_approval) on an
/// [`Approve::approve`](crate::Approve::approve) answer for an act's tier,
/// and `x0k_identity_types::credential_fact::user_verified_for` for the key
/// history's. A platform-bound credential's valid answer is `Ok` here, and
/// `verify_approval` refuses it.
///
/// Whether `assertion` is `credential`'s answer to `challenge`, and what its
/// flags said.
pub fn verify_root_act(
    credential: &UserCredential,
    challenge: &RootActChallenge,
    assertion: &CredentialAssertion,
) -> Result<AssertionFlags, Refusal> {
    verify_encoded(credential, &challenge.encode(), assertion)
}

/// Whether `assertion` is `credential`'s answer to the challenge `encoded`.
pub(crate) fn verify_encoded(
    credential: &UserCredential,
    encoded: &[u8],
    assertion: &CredentialAssertion,
) -> Result<AssertionFlags, Refusal> {
    let challenge_hash: [u8; 32] = Sha256::digest(encoded).into();
    let (algorithm, key) = (credential.algorithm(), credential.public_key());
    match (credential.kind(), algorithm, assertion) {
        (CredentialKind::Webauthn { rp_id, origins, .. }, _, CredentialAssertion::Webauthn { authenticator_data, client_data_json, signature }) => {
            let origin = webauthn_get_origin(&challenge_hash, client_data_json)?;
            if !origins.iter().any(|listed| listed.as_bytes() == origin) {
                return Err(Refusal::Origin);
            }
            let client_data_hash: [u8; 32] = Sha256::digest(client_data_json).into();
            verify_authenticator_assertion(rp_id, algorithm, key, &client_data_hash, authenticator_data, signature)
        }
        (CredentialKind::Webauthn { rp_id, .. }, _, CredentialAssertion::Ctap2 { authenticator_data, signature }) => {
            verify_authenticator_assertion(rp_id, algorithm, key, &challenge_hash, authenticator_data, signature)
        }
        (CredentialKind::PlatformBound { .. }, CredentialAlgorithm::Es256, CredentialAssertion::P256 { signature }) => {
            verify_signature(algorithm, key, encoded, signature).map(|()| AssertionFlags::NOT_CARRIED)
        }
        (CredentialKind::PlatformBound { .. }, CredentialAlgorithm::Es384, CredentialAssertion::P384 { signature }) => {
            verify_signature(algorithm, key, encoded, signature).map(|()| AssertionFlags::NOT_CARRIED)
        }
        (
            CredentialKind::PlatformBound { .. } | CredentialKind::PasswordWrapped,
            CredentialAlgorithm::MlDsa65,
            CredentialAssertion::MlDsa65 { signature },
        ) => verify_signature(algorithm, key, encoded, signature).map(|()| AssertionFlags::NOT_CARRIED),
        (
            CredentialKind::PlatformBound { .. } | CredentialKind::PasswordWrapped,
            CredentialAlgorithm::HybridEd25519MlDsa65,
            CredentialAssertion::HybridEd25519MlDsa65 { ed25519_signature, ml_dsa_65_signature },
        ) => {
            let mut combined = Vec::with_capacity(64 + ml_dsa_65_signature.len());
            combined.extend_from_slice(ed25519_signature);
            combined.extend_from_slice(ml_dsa_65_signature);
            verify_signature(algorithm, key, encoded, &combined).map(|()| AssertionFlags::NOT_CARRIED)
        }
        (CredentialKind::PasswordWrapped, CredentialAlgorithm::EdDsa, CredentialAssertion::Ed25519 { signature }) => {
            verify_signature(algorithm, key, encoded, signature).map(|()| AssertionFlags::NOT_CARRIED)
        }
        (kind, _, assertion) => Err(Refusal::Format { kind: kind.name(), algorithm, format: assertion.format() }),
    }
}
```

The client data check follows WebAuthn's limited verification, which fixes
the order the client writes its members: type, challenge, origin, then
`crossOrigin` when present. The check reads the opening up to the origin as
fixed bytes, so the type must be `webauthn.get` and the challenge the
challenge hash in unpadded base64url. It reads the origin to the next quote
and refuses one holding a backslash, because no listed origin holds one. The
origin must be one the credential lists: the relying party id alone admits
any subdomain page and any related origin the relying party names, and the
list narrows that to the pages the owner registered.

A page embedded in another site's frame asks with `crossOrigin` true and,
in WebAuthn's newer level, a `topOrigin`. The check refuses `crossOrigin`
true directly after the origin, and refuses client data that names either
member anywhere later, so no page framed by another site answers a root act.

<a name="chunk-client-data"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#client-data`</sub>

```rust {#client-data}
/// The origin of client data that opens as a `webauthn.get` over
/// `challenge_hash`, once it was not asked from inside another origin.
fn webauthn_get_origin<'a>(challenge_hash: &[u8; 32], client_data: &'a [u8]) -> Result<&'a [u8], Refusal> {
    let mut opening = br#"{"type":"webauthn.get","challenge":""#.to_vec();
    opening.extend_from_slice(Base64UrlUnpadded::encode_string(challenge_hash).as_bytes());
    opening.extend_from_slice(br#"","origin":""#);
    let rest = client_data.strip_prefix(opening.as_slice()).ok_or(Refusal::ClientData)?;
    let end = rest.iter().position(|byte| *byte == b'"').ok_or(Refusal::ClientData)?;
    let (origin, after) = (&rest[..end], &rest[end + 1..]);
    if origin.contains(&b'\\') {
        return Err(Refusal::ClientData);
    }
    let after = after.strip_prefix(br#","crossOrigin":false"#.as_slice()).unwrap_or(after);
    let names = |member: &[u8]| after.windows(member.len()).any(|window| window == member);
    if names(br#""crossOrigin""#.as_slice()) || names(br#""topOrigin""#.as_slice()) {
        return Err(Refusal::CrossOrigin);
    }
    Ok(origin)
}
```

Both authenticator formats end in the same check, the one `x0k-fido2`'s
approval credential also runs: the authenticator data is long enough,
scoped to the credential's relying party, and carries the user-presence
flag, and the signature covers it and the client data hash. It is public so
`x0k-fido2` calls it rather than keeping a copy.

<a name="chunk-verify-authenticator"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#verify-authenticator`</sub>

```rust {#verify-authenticator}
/// rpIdHash (32) + flags (1) + signCount (4).
const AUTH_DATA_MIN_LEN: usize = 37;

/// Whether `signature` is a FIDO2 authenticator's, under `rp_id` with the
/// user-presence flag, over `authenticator_data || client_data_hash`, and
/// what its flags said.
pub fn verify_authenticator_assertion(
    rp_id: &str,
    algorithm: CredentialAlgorithm,
    public_key: &[u8],
    client_data_hash: &[u8; 32],
    authenticator_data: &[u8],
    signature: &[u8],
) -> Result<AssertionFlags, Refusal> {
    if authenticator_data.len() < AUTH_DATA_MIN_LEN {
        return Err(Refusal::AuthenticatorData);
    }
    if authenticator_data[..32] != Sha256::digest(rp_id.as_bytes())[..] {
        return Err(Refusal::RelyingParty);
    }
    let flags = authenticator_data[32];
    if flags & FLAG_UP == 0 {
        return Err(Refusal::UserPresence);
    }
    let mut message = Vec::with_capacity(authenticator_data.len() + client_data_hash.len());
    message.extend_from_slice(authenticator_data);
    message.extend_from_slice(client_data_hash);
    verify_signature(algorithm, public_key, &message, signature).map(|()| AssertionFlags::of(flags))
}
```

The signature check itself is one call per algorithm. ES256 and ES384
require canonical uncompressed SEC1 public keys (`0x04 || X || Y`, 65 or 97
bytes) and canonical DER signatures (`parsed.to_der().as_bytes() == signature`),
while continuing to accept high-S scalars produced by hardware tokens
(FIDO2 authenticators and the Secure Enclave). Ed25519 uses
`verify_strict`, which refuses the non-canonical signatures plain
verification lets through.

<a name="chunk-verify-signature"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#verify-signature`</sub>

```rust {#verify-signature}
/// Whether `signature` is `public_key`'s over `message`.
fn verify_signature(
    algorithm: CredentialAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), Refusal> {
    match algorithm {
        CredentialAlgorithm::Es256 => {
            use p256::ecdsa::signature::Verifier as _;
            if public_key.len() != 65 || public_key[0] != 0x04 {
                return Err(Refusal::PublicKey);
            }
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| Refusal::PublicKey)?;
            if key.to_encoded_point(false).as_bytes() != public_key {
                return Err(Refusal::PublicKey);
            }
            let parsed = p256::ecdsa::Signature::from_der(signature).map_err(|_| Refusal::SignatureEncoding)?;
            if parsed.to_der().as_bytes() != signature {
                return Err(Refusal::SignatureEncoding);
            }
            // Hardware tokens (FIDO2 / Secure Enclave) may emit high-S ECDSA signatures;
            // canonical DER is enforced while high-S remains accepted.
            key.verify(message, &parsed).map_err(|_| Refusal::Signature)
        }
        CredentialAlgorithm::EdDsa => {
            let key = ed25519_key(public_key).ok_or(Refusal::PublicKey)?;
            let signature = ed25519_dalek::Signature::from_slice(signature).map_err(|_| Refusal::SignatureEncoding)?;
            key.verify_strict(message, &signature).map_err(|_| Refusal::Signature)
        }
        CredentialAlgorithm::Es384 => {
            use p384::ecdsa::signature::Verifier as _;
            if public_key.len() != 97 || public_key[0] != 0x04 {
                return Err(Refusal::PublicKey);
            }
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| Refusal::PublicKey)?;
            if key.to_encoded_point(false).as_bytes() != public_key {
                return Err(Refusal::PublicKey);
            }
            let parsed = p384::ecdsa::Signature::from_der(signature).map_err(|_| Refusal::SignatureEncoding)?;
            if parsed.to_der().as_bytes() != signature {
                return Err(Refusal::SignatureEncoding);
            }
            // Hardware tokens may emit high-S ECDSA signatures; canonical DER is enforced
            // while high-S remains accepted.
            key.verify(message, &parsed).map_err(|_| Refusal::Signature)
        }
        CredentialAlgorithm::MlDsa65 => {
            use libcrux_ml_dsa::ml_dsa_65;
            let pk_arr: [u8; ml_dsa_65::MLDSA65VerificationKey::len()] =
                public_key.try_into().map_err(|_| Refusal::PublicKey)?;
            let key = ml_dsa_65::MLDSA65VerificationKey::new(pk_arr);
            let sig_arr: [u8; ml_dsa_65::MLDSA65Signature::len()] =
                signature.try_into().map_err(|_| Refusal::SignatureEncoding)?;
            let sig = ml_dsa_65::MLDSA65Signature::new(sig_arr);
            ml_dsa_65::verify(&key, message, &[], &sig).map_err(|_| Refusal::Signature)
        }
        CredentialAlgorithm::HybridEd25519MlDsa65 => {
            use libcrux_ml_dsa::ml_dsa_65;
            if public_key.len() != 32 + ml_dsa_65::MLDSA65VerificationKey::len() {
                return Err(Refusal::PublicKey);
            }
            if signature.len() != 64 + ml_dsa_65::MLDSA65Signature::len() {
                return Err(Refusal::SignatureEncoding);
            }
            let ed_key = ed25519_key(&public_key[..32]).ok_or(Refusal::PublicKey)?;
            let pq_pk_arr: [u8; ml_dsa_65::MLDSA65VerificationKey::len()] =
                public_key[32..].try_into().map_err(|_| Refusal::PublicKey)?;
            let pq_key = ml_dsa_65::MLDSA65VerificationKey::new(pq_pk_arr);
            let ed_sig =
                ed25519_dalek::Signature::from_slice(&signature[..64]).map_err(|_| Refusal::SignatureEncoding)?;
            let pq_sig_arr: [u8; ml_dsa_65::MLDSA65Signature::len()] =
                signature[64..].try_into().map_err(|_| Refusal::SignatureEncoding)?;
            let pq_sig = ml_dsa_65::MLDSA65Signature::new(pq_sig_arr);
            ed_key.verify_strict(message, &ed_sig).map_err(|_| Refusal::Signature)?;
            ml_dsa_65::verify(&pq_key, message, &[], &pq_sig).map_err(|_| Refusal::Signature)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_signature_enforces_canonical_der_and_uncompressed_sec1_while_allowing_high_s() {
        use p256::ecdsa::signature::Signer as _;
        use p384::ecdsa::signature::Signer as _;

        let msg = b"medium-trio-ecdsa-assertion";

        // P-256: canonical low-S & high-S succeed; non-minimal DER & compressed SEC1 refused.
        let sk256 = p256::ecdsa::SigningKey::from_slice(&[0x33u8; 32]).unwrap();
        let vk256 = *sk256.verifying_key();
        let pk256_uncomp = vk256.to_encoded_point(false).as_bytes().to_vec();
        let pk256_comp = vk256.to_encoded_point(true).as_bytes().to_vec();
        let raw256: p256::ecdsa::Signature = sk256.sign(msg);
        let low256 = raw256.normalize_s().unwrap_or(raw256);
        let (r256, s256) = low256.split_scalars();
        let high256 = p256::ecdsa::Signature::from_scalars(*r256, -*s256).unwrap();
        let low256_der = low256.to_der().as_bytes().to_vec();
        let high256_der = high256.to_der().as_bytes().to_vec();

        assert!(verify_signature(CredentialAlgorithm::Es256, &pk256_uncomp, msg, &low256_der).is_ok());
        assert!(
            verify_signature(CredentialAlgorithm::Es256, &pk256_uncomp, msg, &high256_der).is_ok(),
            "hardware-token high-S canonical DER MUST remain accepted"
        );

        let mut long_form = vec![0x30, 0x81, low256_der[1]];
        long_form.extend_from_slice(&low256_der[2..]);
        let mut extra_zero = vec![0x30, low256_der[1] + 1, 0x02, low256_der[3] + 1, 0x00];
        extra_zero.extend_from_slice(&low256_der[4..]);
        let mut trailing = low256_der.clone();
        trailing.push(0x00);
        for bad_der in [&long_form, &extra_zero, &trailing] {
            assert_eq!(
                verify_signature(CredentialAlgorithm::Es256, &pk256_uncomp, msg, bad_der),
                Err(Refusal::SignatureEncoding),
                "non-canonical P-256 DER must be refused"
            );
        }
        assert_eq!(
            verify_signature(CredentialAlgorithm::Es256, &pk256_comp, msg, &low256_der),
            Err(Refusal::PublicKey),
            "compressed P-256 SEC1 key must be refused"
        );

        // P-384: canonical low-S & high-S succeed; non-minimal DER & compressed SEC1 refused.
        let sk384 = p384::ecdsa::SigningKey::from_slice(&[0x44u8; 48]).unwrap();
        let vk384 = *sk384.verifying_key();
        let pk384_uncomp = vk384.to_encoded_point(false).as_bytes().to_vec();
        let pk384_comp = vk384.to_encoded_point(true).as_bytes().to_vec();
        let raw384: p384::ecdsa::Signature = sk384.sign(msg);
        let low384 = raw384.normalize_s().unwrap_or(raw384);
        let (r384, s384) = low384.split_scalars();
        let high384 = p384::ecdsa::Signature::from_scalars(*r384, -*s384).unwrap();
        let low384_der = low384.to_der().as_bytes().to_vec();
        let high384_der = high384.to_der().as_bytes().to_vec();

        assert!(verify_signature(CredentialAlgorithm::Es384, &pk384_uncomp, msg, &low384_der).is_ok());
        assert!(verify_signature(CredentialAlgorithm::Es384, &pk384_uncomp, msg, &high384_der).is_ok());

        let mut p384_long_form = vec![0x30, 0x81, low384_der[1]];
        p384_long_form.extend_from_slice(&low384_der[2..]);
        assert_eq!(
            verify_signature(CredentialAlgorithm::Es384, &pk384_uncomp, msg, &p384_long_form),
            Err(Refusal::SignatureEncoding),
            "non-canonical P-384 DER must be refused"
        );
        assert_eq!(
            verify_signature(CredentialAlgorithm::Es384, &pk384_comp, msg, &low384_der),
            Err(Refusal::PublicKey),
            "compressed P-384 SEC1 key must be refused"
        );
    }
}
```

An ES256 signature is malleable: `(r, s)` and `(r, n − s)` both verify. So
the bytes of an assertion are no name for it. A record of which answer
settled a request, or of an extra answer, names the request id and the
credential, never the signature bytes.

## A key for one act

A door that admits a capability grant reads a standard UCAN, and a UCAN's
issuer signs with Ed25519. A YubiKey signs with P-256, and it signs the
challenge, not the UCAN's bytes. The operator's answer is a key for one
act: the acting node generates a fresh Ed25519 key, and the credential's
assertion certifies that key for one payload. The act key then signs the
UCAN, and the door checks both signatures.

The act key's challenge holds the root act's fields and adds the act key
and an expiry. It opens with its own domain, `x0k.act-key.v1\0`, so an
assertion that certifies an act key never reads as an assertion of the act
itself, and the reverse.

<a name="chunk-act-key"></a><sub>[`src/act_key.rs`](../../crates/x0k-user-credential/src/act_key.rs) · `#act-key` · assembles [act-key-certificate](#chunk-act-key-certificate)</sub>

```rust {#act-key file="src/act_key.rs"}
use sha2::{Digest, Sha256};

use crate::assertion::verify_encoded;
use crate::credential::ed25519_key;
use crate::{AssertionFlags, CredentialAssertion, GenesisDid, Refusal, RootActChallenge, RootActKind, UserCredential};

/// The domain an act key's challenge opens with.
pub const ACT_KEY_DOMAIN: &[u8] = b"x0k.act-key.v1\0";

/// What a credential signs to hand one act to a fresh Ed25519 key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActKeyChallenge {
    /// The act: its payload hash, request id, kind, identity and acting node.
    pub act: RootActChallenge,
    /// The fresh Ed25519 public key that signs the act's payload.
    pub act_key: [u8; 32],
    /// Unix seconds by the acting node's clock: it signs with the act key
    /// only before this time. No door compares it.
    pub expires_at: u64,
}

impl ActKeyChallenge {
    /// The one encoding: the domain, the act's fields, the act key and the
    /// expiry as a big-endian `u64`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = ACT_KEY_DOMAIN.to_vec();
        self.act.put_fields(&mut out);
        out.extend_from_slice(&self.act_key);
        out.extend_from_slice(&self.expires_at.to_be_bytes());
        out
    }

    /// The SHA-256 of [`ActKeyChallenge::encode`].
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
}

<<act-key-certificate>>
```

The expiry is checked once, by the issuing node, and never by a door.
`architecture:identity` §5 makes a time a record, never compared across
machines. A door cannot tell when the act key signed, so a door that read
the expiry would make the grant itself die at it, and two doors with
different clocks would decide one grant two ways. The acting node chose the
expiry when it filed the request, so its own clock is the one that may
read it: `check_issue` refuses a certificate at or after its expiry, and the
acting node runs it before the act key signs. The grant's own lifetime is
the UCAN's, which the door reads as it reads any UCAN. The expiry still
bounds the window in which a stolen act key could be used by the node that
holds it.

The door's check takes what the door knows on its own: the kind it expects,
the identity whose grant it reads, the payload and the act key's signature
over it. It runs the cheap comparisons first and the signatures last.

<a name="chunk-act-key-certificate"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#act-key-certificate`</sub>

```rust {#act-key-certificate}
/// A credential's assertion that an act key may sign one payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActKeyCertificate {
    pub challenge: ActKeyChallenge,
    pub assertion: CredentialAssertion,
}

impl ActKeyCertificate {
    /// Whether `credential` certified the act key for `payload`, `kind` and
    /// `genesis_did`.
    pub fn verify_certified(
        &self,
        credential: &UserCredential,
        kind: RootActKind,
        genesis_did: &GenesisDid,
        payload: &[u8],
    ) -> Result<AssertionFlags, Refusal> {
        let act = &self.challenge.act;
        if act.kind != kind || act.genesis_did != *genesis_did {
            return Err(Refusal::Act);
        }
        if act.payload_hash[..] != Sha256::digest(payload)[..] {
            return Err(Refusal::Payload);
        }
        verify_encoded(credential, &self.challenge.encode(), &self.assertion)
    }

    /// The issuing node's check before the act key signs: the certificate
    /// holds, and `now`, by the issuing node's clock, is before the expiry.
    pub fn check_issue(
        &self,
        credential: &UserCredential,
        kind: RootActKind,
        genesis_did: &GenesisDid,
        payload: &[u8],
        now: u64,
    ) -> Result<AssertionFlags, Refusal> {
        if now >= self.challenge.expires_at {
            return Err(Refusal::Expired { expires_at: self.challenge.expires_at, now });
        }
        self.verify_certified(credential, kind, genesis_did, payload)
    }

    /// The door's check: the certificate holds and `signature` is the act
    /// key's over `payload`. Reads no clock.
    pub fn verify(
        &self,
        credential: &UserCredential,
        kind: RootActKind,
        genesis_did: &GenesisDid,
        payload: &[u8],
        signature: &[u8; 64],
    ) -> Result<AssertionFlags, Refusal> {
        let flags = self.verify_certified(credential, kind, genesis_did, payload)?;
        let act_key = ed25519_key(&self.challenge.act_key).ok_or(Refusal::ActKey)?;
        act_key
            .verify_strict(payload, &ed25519_dalek::Signature::from_bytes(signature))
            .map_err(|_| Refusal::ActSignature)?;
        Ok(flags)
    }
}
```

The act key signs only a payload whose hash the credential named, so a
leaked act key signs nothing else that counts.

## A protected act

Some acts are not root acts and still ask more of the person than their
presence. A cell's verb may answer only when the person acted and a
credential they registered answered too: the protected tier of
`architecture:service-authorization` §10. Alice sends a message from her
window, and the host stamps it protected only when her YubiKey answered for
that exact message, at that door, on that host. Before Alice registers any
credential, §10's fallback holds instead: the host stamps the act protected
on her direct act alone, and the stamp says that nothing guarded it
(`implementation:approver/act-presence`).

The credential signs a **protected act's challenge**, not a root act's. It
names the act's hash, the door the act was offered at, the act's kind and
namespace, and the acting node: the host that admits the act, by its node
key. The act's hash already binds the cell, the verb, the call id and the
body (`implementation:malleable-runtime/dispatch-presence`). The door keeps
an answer for one face from counting at another. The acting node keeps an
answer for arca from counting on the Mac. The challenge carries no genesis
DID: the acting node is one owner's certified device, so it names the
identity already.

The challenge opens with its own domain, `x0k.protected-act.v1\0`. The root
act's domain, `x0k.root-act.v1\0`, and the act key's, `x0k.act-key.v1\0`,
differ from it in their fifth byte, so no encoding of one is an encoding of
another. Every format signs the encoding or its SHA-256, so an assertion
over a protected act never verifies as a root act's answer, and a root
act's never verifies as a protected act's. Its kind is no `RootActKind`
either, so no caller can hand it where a root kind is read.

The kind says whether its answer needs user verification, as a root kind
does. A cell dispatch needs a touch only: the operator's protected tier is
the person's act and a key's touch.

<a name="chunk-protected-act"></a><sub>[`src/protected_act.rs`](../../crates/x0k-user-credential/src/protected_act.rs) · `#protected-act`</sub>

```rust {#protected-act file="src/protected_act.rs"}
use sha2::{Digest, Sha256};

use crate::assertion::verify_encoded;
use crate::{AssertionFlags, CredentialAssertion, Refusal, UserCredential};

/// The domain a protected act's challenge opens with.
pub const PROTECTED_ACT_DOMAIN: &[u8] = b"x0k.protected-act.v1\0";

/// The acts a credential answers beyond a person's presence, none of them
/// a root act.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProtectedActKind {
    /// A cell's verb, called at a host's door.
    CellDispatch,
}

impl ProtectedActKind {
    /// The kind's name.
    pub fn name(self) -> &'static str {
        match self {
            Self::CellDispatch => "cell-dispatch",
        }
    }

    /// The namespace this kind is signed under.
    pub fn namespace(self) -> &'static str {
        match self {
            Self::CellDispatch => "x0k-protected-cell-dispatch",
        }
    }

    /// Whether an assertion answers this kind only with user verification,
    /// beyond a touch. A cell dispatch takes a touch.
    pub fn needs_user_verification(self) -> bool {
        match self {
            Self::CellDispatch => false,
        }
    }
}
```

The encoding writes the kind's name and namespace as the root act's does,
then the acting node, the door framed by its length, and the act's hash.
The door is the only field of no fixed length, so its frame is what keeps
two challenges from reading alike.

<a name="chunk-protected-act-2"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#protected-act` · continues</sub>

```rust {#protected-act}

/// What a credential signs to answer one protected act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedActChallenge {
    pub kind: ProtectedActKind,
    /// The hash of the act: for a cell dispatch, its cell, verb, call id
    /// and body.
    pub act: [u8; 32],
    /// The door the act is offered at, as the acting node's face names it.
    pub door: String,
    /// The node key of the host that admits the act.
    pub acting_node: [u8; 32],
}

impl ProtectedActChallenge {
    /// The one encoding: the domain, the kind's name and namespace, the
    /// acting node, the door framed by its length, and the act.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = PROTECTED_ACT_DOMAIN.to_vec();
        for name in [self.kind.name(), self.kind.namespace()] {
            out.push(name.len() as u8);
            out.extend_from_slice(name.as_bytes());
        }
        out.extend_from_slice(&self.acting_node);
        out.extend_from_slice(&(self.door.len() as u32).to_be_bytes());
        out.extend_from_slice(self.door.as_bytes());
        out.extend_from_slice(&self.act);
        out
    }

    /// The SHA-256 of [`ProtectedActChallenge::encode`].
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
}

/// Whether `assertion` is `credential`'s answer to `challenge`, and what its
/// flags said. Whether the kind needs user verification, and whether the
/// credential is a root key now, are the acting node's to ask.
pub fn verify_protected_act(
    credential: &UserCredential,
    challenge: &ProtectedActChallenge,
    assertion: &CredentialAssertion,
) -> Result<AssertionFlags, Refusal> {
    verify_encoded(credential, &challenge.encode(), assertion)
}
```

## An admission in one touch

Admitting a machine is several acts: a certificate for its node key, one for
its device key naming that node, and a delegation of `/dm` and of `/group`
to the device key on behalf of the node. Alice admits her new tablet with
one touch of her YubiKey, and that touch answers every one of them. The
credential signs an **admission challenge**: the hash of the admission's
ordered manifest, which names each act by its kind and the SHA-256 of its
bytes, beside the owner, the acting node and the request id. What a
manifest admits, and how a reader checks each act against it, is
`implementation:trust-mesh/admission-bundle`'s; this crate fixes only what
the credential signs and whose answer counts.

The challenge opens with its own domain, `x0k.admission-challenge.v1\0`. It
differs from the root act's, the act key's and the protected act's before
either ends, and from `x0k.admission.v1\0`, the approval credential's older
admission prefix (`x0k-fido2`), at the byte after `x0k.admission`. So an
admission's assertion answers no other challenge, and no other answer is an
admission's.

An admission takes **presence**: an answer proving the person was at the
authenticator. Only a FIDO2 security key or a WebAuthn passkey proves it:
its authenticator data carries the user-presence flag, and
`verify_authenticator_assertion` refuses an answer without it
(`Refusal::UserPresence`). A password-wrapped key signs with whatever holds
the password, and a platform-bound key's signature carries no flag a
verifier reads, so neither proves anyone was there. They may still certify
a device one act at a time, for recovery, but `verify_admission` refuses
their answer to an admission by name, `NotPresence`, before it checks a
signature. User verification beyond the touch is the act's to ask: an
admission is device certification, which takes a touch
(`RootActKind::DeviceCertificate.needs_user_verification()` is false), and
no device class requires user verification yet. Where one would is the
admission bundle's to say, from the class its certificates name
(`implementation:trust-mesh/admission-bundle`, "Any reader's check").

<a name="chunk-admission"></a><sub>[`src/admission.rs`](../../crates/x0k-user-credential/src/admission.rs) · `#admission`</sub>

```rust {#admission file="src/admission.rs"}
use sha2::{Digest, Sha256};

use crate::assertion::verify_encoded;
use crate::{AssertionFlags, CredentialAssertion, GenesisDid, Refusal, UserCredential};

/// The domain an admission's challenge opens with.
pub const ADMISSION_CHALLENGE_DOMAIN: &[u8] = b"x0k.admission-challenge.v1\0";

/// What a credential signs to admit one machine in one touch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionChallenge {
    /// The SHA-256 of the admission's ordered manifest: every act it
    /// admits, by kind and hash, with the act key that signs its
    /// delegations.
    pub manifest_hash: [u8; 32],
    /// The acting node's nonce for this admission.
    pub request_id: [u8; 32],
    pub genesis_did: GenesisDid,
    /// The device key of the node that filed the admission and issues it.
    pub acting_node: [u8; 32],
}

impl AdmissionChallenge {
    /// The one encoding: the domain, the genesis DID, the acting node, the
    /// request id and the manifest's hash.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = ADMISSION_CHALLENGE_DOMAIN.to_vec();
        self.genesis_did.put(&mut out);
        out.extend_from_slice(&self.acting_node);
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.manifest_hash);
        out
    }

    /// The SHA-256 of [`AdmissionChallenge::encode`].
    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
}

/// Whether `assertion` is `credential`'s answer to `challenge` with the
/// person present, and what its flags said: refused as `NotPresence` for a
/// credential whose kind shows no presence, before any signature is read.
/// Whether the credential is a root key at the admission's place is the
/// caller's to ask.
pub fn verify_admission(
    credential: &UserCredential,
    challenge: &AdmissionChallenge,
    assertion: &CredentialAssertion,
) -> Result<AssertionFlags, Refusal> {
    if !credential.kind().shows_presence() {
        return Err(Refusal::NotPresence { kind: credential.kind().name() });
    }
    verify_encoded(credential, &challenge.encode(), assertion)
}
```

## What the key history answers

A valid assertion is not yet authority. The acting node also asks whether
the credential is a root key now: registered in the owner's key history and
not revoked, at the frontier its own fold has reached. The key history lives
in `x0k-entry-types`, which depends on this crate, so the question is a
trait here and the key history answers it there. Its contract is exact,
because the acting node issues on its answer:

- `Ok(credential)` only when the fold, at this node's current frontier,
  holds a registration of `credential` whose `credential_ref()` is the ref
  asked about, and holds no revocation naming that credential's key
  fingerprint.
- `Revoked` when it holds such a registration but the credential's key is
  no root key at that frontier: a revocation naming its fingerprint
  applied, or the registration was voided. The acting node asks for an act
  it is about to issue, so every revocation it holds counts, wherever it
  falls in causal order. Revoking a device revokes the platform credentials
  registered to it in the same act (`architecture:approver` §8): the act
  that revokes a device also writes the credential revocations of its
  platform credentials, so the key history sees them as revocations. That
  is an obligation on the slice that writes device revocations. Until then
  a revoked device's platform key stays a root key here, but it answers no
  root act or protected act anywhere
  (`implementation:approver/credential-answer`).
- `Unknown` when it holds no authorized registration under that ref, a
  waiting one included. The operating root is no user credential, so it is
  unknown here too.
- `Stale` when this node's fold cannot answer for the credential: a fact it
  holds waits for a parent and would revoke the credential's key or a key
  up its chain, or the fold holds more facts than it places
  (`implementation:identity/key-history-credentials`). The acting node then
  issues nothing (`degrade-by-kind`). A fold that holds no sign of a
  revocation it has not received still answers `Ok`: a node offline for a
  week whose fold lacks a revocation cannot tell. A bound on how long a
  fold may go without exchanging its frontier with a certified peer is an
  open obligation on the key-history slice.
- The answer reads only the fold already held: no I/O, no clock, and the
  same answer for the same frontier.

The history refuses a second registration of one key fingerprint under any
kind, so at most one root key answers for a fingerprint.

A host's door asks two more questions of the same fold, to know whether a
protected act with no credential may take the owner's direct act alone,
the decided fallback while no credential has been registered, said to be
unguarded (`architecture:service-authorization` §10,
`implementation:approver/act-presence`). The first: does the owner register
a user credential as a root key now?

- `Some(true)` when at least one credential is a root key at this node's
  current frontier.
- `Some(false)` only when this node holds no trace of a credential
  registration for the owner at all: no credential fact placed, pending,
  or held and not counted, and no entry under the credential facts' path it
  could not read. The operating root is no user credential, so a history
  that holds only it, and no such trace, answers `Some(false)`.
- `None` otherwise: the fold cannot say, or a credential was registered
  once and is no root key now. A holder that does not answer the question
  answers `None`. The door reads `None` as a credential it cannot rule out,
  so a protected act with no credential stays refused.

The second: does the node asking hold the operating root the owner's
history names now? The interim form of §10 counts a direct act alone only
in the window of the app that holds the operating root, since its
signature is the root's. A holder that does not answer it answers no.

<a name="chunk-root-keys"></a><sub>[`src/root_keys.rs`](../../crates/x0k-user-credential/src/root_keys.rs) · `#root-keys`</sub>

```rust {#root-keys file="src/root_keys.rs"}
use crate::{CredentialRef, UserCredential};

/// Why a credential is not a root key at the acting node's frontier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotARootKey {
    #[error("the key history registers no such credential")]
    Unknown,
    #[error("the key history revoked the credential's key")]
    Revoked,
    #[error("this node's fold of the key history is not current")]
    Stale,
    #[error("the credential's cryptographic suite was retired by an upgrade fact")]
    SuiteRetired,
}

/// The owner's root keys, as the acting node's fold of the key history
/// holds them at its current frontier.
pub trait RootKeys {
    /// The credential `credential` names, when it is a root key now.
    fn root_key(&self, credential: &CredentialRef) -> Result<UserCredential, NotARootKey>;

    /// Whether any user credential is a root key now: `Some(false)` only
    /// when this node holds no trace of a credential registration for the
    /// owner at all, and `None` when it cannot say or one was registered
    /// once, which is every holder's answer unless it gives its own.
    fn registers_a_credential(&self) -> Option<bool> {
        None
    }

    /// Whether the node asking holds the operating root the owner's history
    /// names now; no unless the holder says so.
    fn holds_the_operating_root(&self) -> bool {
        false
    }
}
```

## One way to ask

A privileged act is approved one way, whatever the person approves it with
and wherever they are. The caller builds an `Act`, the act it would issue and
how much of the person it needs, and hands it to an `Approve`. What comes
back is an `Answer`: a credential's assertion over the act's challenge, or,
while a device or its approver still holds the operating root, that root's
signature. The caller never names a method. Which credential answers, on
which device, is the implementation's business: the identity may register
several, of any kind, and the first valid answer wins.

The challenge is derived, never supplied. An `Act` holds the payload the act
issues, its kind, the owner's genesis DID and the acting node; the answer
names the request id it signed, which the approver derives from the whole
request it filed, so no caller picks it. A verifier that holds the act
rebuilds the challenge from those and the answer's request id, and never
trusts a challenge the requester sent. Whether that request id is fresh is
the verifier's own question: the acting node knows the id of its own
request, and a node the act was sent to keeps the ids it has spent for the
act's window. The same holds for the act's `not_after`: it is the verifier's own
bound, so a verifier that takes it from another node, rather than from an act
it filed itself, reads it from inside the signed payload and checks that
value; a `not_after` beside the payload is unsigned. Neither tier's statement
carries it. An act also names its tier: `Needs::Presence`, a person's touch, or
`Needs::UserVerification`, their PIN, biometric or password. A kind that
needs user verification (`RootActKind::needs_user_verification`) asks for
it whatever the caller says. And it carries `not_after`, in milliseconds
since 1970, past which no answer counts: an approval that travels to
another node waits at most that long.

An act is of one of two tiers (`Asked`). A root act issues a payload the
owner signs; a protected act is a host's admission of one act at its door,
named by its `ProtectedActChallenge`. Each tier's statement opens with its
own domain, so a protected act's answer never verifies as a root act's, nor
the reverse, and the interim operating root answers root acts alone. Both
tiers are asked the same way and may be answered from any of the owner's
devices.

`Approve::approve` is asynchronous, since an answer may take a person's
touch or a card's trip to another device. The trait returns a boxed future
of the standard library's own, so the crate still names no runtime and
builds for `wasm32`.

`verify_approval` is the check any holder of the owner's key history runs:
the acting node, a contact the act was sent to, a door. It refuses an answer
after `not_after`, a credential that is no root key now, an assertion that is
not over the act's challenge, an answer below the act's tier, and an
operating root signature when the verifier holds no operating root to check
it against. The interim operating root signs the act's payload itself, as it
always has (`implementation:approver/credential-answer`), so its answer
binds no request id and carries none: a verifier keeps a root answer from
counting twice by the payload's own nonce or time, keyed on the payload's
hash, until no device holds the root. A format that carries no flags (a raw P-256 or Ed25519
signature) answers at the tier its kind gives: a password-wrapped key's use
asks for the password, so it verifies the user. A raw platform key's shows
nothing a verifier reads, so it never verifies the user, and since it
answers everyday acts only, its answer to any root act or protected act is
refused by name (`PlatformKeyAnswersEverydayOnly`), before the tier check,
so the person reads what to register. Whether
the acting node really asked stays the caller's question, as for every
root act.

Delegation that answers without the person, bounded to one named device, a
count and an expiry (operator 11-17), would plug in here as another
`Approve`, and only on the owner's request. None exists.

<a name="chunk-approve"></a><sub>[`src/approve.rs`](../../crates/x0k-user-credential/src/approve.rs) · `#approve`</sub>

```rust {#approve file="src/approve.rs"}
//! The one way to ask for a root act's approval, and the check any holder of
//! the owner's key history runs on the answer.

use std::future::Future;
use std::pin::Pin;

use crate::{
    verify_protected_act, verify_root_act, AssertionFlags, CredentialAssertion, CredentialKind, CredentialRef, GenesisDid,
    NotARootKey, ProtectedActChallenge, Refusal, RootActChallenge, RootActKind, RootKeys,
};

/// How much of the person an act needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Needs {
    /// Their presence: a touch.
    Presence,
    /// Their verification: a PIN, a biometric or a password.
    UserVerification,
}

/// What an act asks the person to approve: a root act the owner issues, or
/// a protected act a host admits at its door. Each tier signs its own
/// statement under its own domain, so neither tier's answer answers the
/// other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// A root act issuing `payload` for the owner whose genesis DID is
    /// `genesis_did`, asked by `acting_node`.
    Root { payload: Vec<u8>, kind: RootActKind, genesis_did: GenesisDid, acting_node: [u8; 32] },
    /// A protected act, as its statement names it.
    Protected(ProtectedActChallenge),
}

/// One act to be approved: what it asks, its tier and the instant past which
/// no answer counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Act {
    asked: Asked,
    needs: Needs,
    not_after: u64,
}

impl Act {
    /// The root act issuing `payload`, asked by `acting_node` for the owner
    /// whose genesis DID is `genesis_did`, needing at least `needs` (a kind
    /// that needs user verification needs it whatever `needs` says),
    /// answerable until `not_after` in ms since 1970.
    pub fn new(
        payload: Vec<u8>,
        kind: RootActKind,
        genesis_did: GenesisDid,
        acting_node: [u8; 32],
        needs: Needs,
        not_after: u64,
    ) -> Self {
        let needs = if kind.needs_user_verification() { Needs::UserVerification } else { needs };
        Self { asked: Asked::Root { payload, kind, genesis_did, acting_node }, needs, not_after }
    }

    /// The protected act `challenge` names, needing at least `needs`,
    /// answerable until `not_after` in ms since 1970.
    pub fn protected(challenge: ProtectedActChallenge, needs: Needs, not_after: u64) -> Self {
        Self { asked: Asked::Protected(challenge), needs, not_after }
    }

    pub fn asked(&self) -> &Asked {
        &self.asked
    }

    /// The statement an answer under `request_id` signs, for a root act.
    pub fn challenge(&self, request_id: [u8; 32]) -> Option<RootActChallenge> {
        match &self.asked {
            Asked::Root { payload, kind, genesis_did, acting_node } => {
                Some(RootActChallenge::new(payload, request_id, *kind, *genesis_did, *acting_node))
            }
            Asked::Protected(_) => None,
        }
    }

    /// A root act's kind.
    pub fn kind(&self) -> Option<RootActKind> {
        match &self.asked {
            Asked::Root { kind, .. } => Some(*kind),
            Asked::Protected(_) => None,
        }
    }

    /// The node that asked.
    pub fn acting_node(&self) -> [u8; 32] {
        match &self.asked {
            Asked::Root { acting_node, .. } => *acting_node,
            Asked::Protected(challenge) => challenge.acting_node,
        }
    }

    /// The bytes a root act issues, for a card to show.
    pub fn payload(&self) -> Option<&[u8]> {
        match &self.asked {
            Asked::Root { payload, .. } => Some(payload),
            Asked::Protected(_) => None,
        }
    }

    pub fn needs(&self) -> Needs {
        self.needs
    }

    /// The instant past which no answer counts, in ms since 1970.
    pub fn not_after(&self) -> u64 {
        self.not_after
    }
}

/// An answer to one act.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A registered credential's assertion over the act's challenge under
    /// `request_id`, which the assertion signs.
    Credential { request_id: [u8; 32], credential: CredentialRef, assertion: CredentialAssertion },
    /// The operating root's Ed25519 signature over the act's payload, from a
    /// device or approver that still holds it. It signs no request id, so it
    /// carries none: an id beside it would be unsigned, and a replay check
    /// keyed on it beatable.
    OperatingRoot { signature: [u8; 64] },
}

impl Answer {
    /// The request id the answer signed: a credential's, and none for the
    /// operating root's.
    pub fn request_id(&self) -> Option<[u8; 32]> {
        match self {
            Self::Credential { request_id, .. } => Some(*request_id),
            Self::OperatingRoot { .. } => None,
        }
    }
}

/// Why no answer came.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalUnavailable {
    /// The approver refused the act, in its own words: the person said no,
    /// or a rule refused the ask before any card.
    #[error("the approver refused the act: {reason}")]
    Declined { reason: String },
    #[error("no answer came before the act's not-after")]
    Expired,
    #[error("no fold of the owner's key history is held here, so no credential answers for the owner")]
    NoKeyHistory,
    #[error("the act cannot be answered here: {0}")]
    NotAnswerable(String),
}

/// What an answer's future resolves to.
pub type Approval<'a> = Pin<Box<dyn Future<Output = Result<Answer, ApprovalUnavailable>> + Send + 'a>>;

/// The one way to ask for an act's approval.
pub trait Approve: Send + Sync {
    /// An answer to `act` from whichever of the identity's credentials
    /// answers first, wherever it is, before the act's not-after.
    fn approve<'a>(&'a self, act: &'a Act) -> Approval<'a>;
}

/// Who an answer verified as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approved {
    Credential { credential: CredentialRef, flags: AssertionFlags },
    OperatingRoot,
}

/// Why an answer is no approval of the act.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NotApproved {
    #[error("the answer came at {now}, after the act's not-after {not_after}")]
    Expired { not_after: u64, now: u64 },
    #[error("the answering credential is no root key now: {0}")]
    NotARootKey(NotARootKey),
    #[error("the assertion is no answer to this act: {0}")]
    Refused(Refusal),
    #[error("the act needs the user verified, and the answer verified only their presence")]
    BelowTier,
    #[error("this device's platform key (Touch ID / Windows Hello) answers everyday acts only; register a passkey or a security key for this act")]
    PlatformKeyAnswersEverydayOnly,
    #[error("the answer is the operating root's, and this verifier holds no operating root to check it against")]
    NoOperatingRoot,
    #[error("the operating root's signature does not verify over this act's payload")]
    OperatingRootSignature,
    #[error("the operating root answers root acts alone, and this act is a protected one")]
    RootAnswersNoProtectedAct,
}

/// Whether `answer` approves `act` at `now` (ms since 1970), judged by the
/// owner's root keys as `keys` holds them and, for an operating root answer,
/// by `operating_root`, the root's public key when this verifier holds one.
pub fn verify_approval(
    act: &Act,
    answer: &Answer,
    keys: &impl RootKeys,
    operating_root: Option<&[u8; 32]>,
    now: u64,
) -> Result<Approved, NotApproved> {
    if now > act.not_after {
        return Err(NotApproved::Expired { not_after: act.not_after, now });
    }
    match answer {
        Answer::Credential { request_id, credential, assertion } => {
            let root = keys.root_key(credential).map_err(NotApproved::NotARootKey)?;
            let flags = match &act.asked {
                Asked::Root { .. } => {
                    let challenge = act.challenge(*request_id).expect("a root act names its challenge");
                    verify_root_act(&root, &challenge, assertion)
                }
                Asked::Protected(challenge) => verify_protected_act(&root, challenge, assertion),
            }
            .map_err(NotApproved::Refused)?;
            if matches!(root.kind(), CredentialKind::PlatformBound { .. }) {
                return Err(NotApproved::PlatformKeyAnswersEverydayOnly);
            }
            let verified = flags.user_verified.unwrap_or_else(|| matches!(root.kind(), CredentialKind::PasswordWrapped));
            if act.needs == Needs::UserVerification && !verified {
                return Err(NotApproved::BelowTier);
            }
            Ok(Approved::Credential { credential: *credential, flags })
        }
        Answer::OperatingRoot { signature, .. } => {
            let Asked::Root { payload, .. } = &act.asked else { return Err(NotApproved::RootAnswersNoProtectedAct) };
            let key = operating_root.ok_or(NotApproved::NoOperatingRoot)?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| NotApproved::OperatingRootSignature)?;
            key.verify_strict(payload, &ed25519_dalek::Signature::from_bytes(signature))
                .map_err(|_| NotApproved::OperatingRootSignature)?;
            Ok(Approved::OperatingRoot)
        }
    }
}
```

An approval is asked through `Approve` and judged by `verify_approval`. The
tests answer through a soft approver, a password-wrapped key held in the
test, behind the trait as any approver is, and poll its future on a waker
that does nothing, since a soft key answers at once.

<a name="chunk-test-approve"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#test-approve`</sub>

```rust {#test-approve}
/// The owner's root keys: the credentials registered, none revoked.
struct Registered(Vec<UserCredential>);

impl RootKeys for Registered {
    fn root_key(&self, credential: &CredentialRef) -> Result<UserCredential, NotARootKey> {
        self.0.iter().find(|held| held.credential_ref() == *credential).cloned().ok_or(NotARootKey::Unknown)
    }
}

/// An approver whose one credential answers every act at once.
struct SoftApprover(TestKey, CredentialKind);

impl Approve for SoftApprover {
    fn approve<'a>(&'a self, act: &'a Act) -> Approval<'a> {
        let credential = self.0.credential(self.1.clone()).credential_ref();
        let request_id = [0x33; 32];
        let encoded = act.challenge(request_id).expect("a root act").encode();
        let assertion = match &self.0 {
            TestKey::Ed25519(_) => raw(&self.0, &encoded),
            TestKey::P256(_) => webauthn_over(&self.0, &Sha256::digest(&encoded).into()),
        };
        Box::pin(async move { Ok(Answer::Credential { request_id, credential, assertion }) })
    }
}

/// The answer a future that is ready at once resolves to.
fn answered(approval: Approval<'_>) -> Answer {
    let mut approval = approval;
    let waker = std::task::Waker::noop();
    match approval.as_mut().poll(&mut std::task::Context::from_waker(waker)) {
        std::task::Poll::Ready(Ok(answer)) => answer,
        other => panic!("a soft approver answers at once: {other:?}"),
    }
}

const NOW: u64 = 1_795_000_000_000;

fn pairing_act(payload: &[u8], needs: Needs) -> Act {
    Act::new(payload.to_vec(), RootActKind::DeviceCertificate, ALICE, LAPTOP, needs, NOW + 300_000)
}

#[test]
fn any_approvers_answer_verifies_against_the_act_the_verifier_holds_and_no_other() {
    let approver = SoftApprover(TestKey::ed25519(9), CredentialKind::PasswordWrapped);
    let keys = Registered(vec![approver.0.credential(CredentialKind::PasswordWrapped)]);
    let act = pairing_act(b"alice-phone-certificate", Needs::Presence);
    let answer = answered((&approver as &dyn Approve).approve(&act));
    assert!(matches!(verify_approval(&act, &answer, &keys, None, NOW), Ok(Approved::Credential { .. })));
    let other = pairing_act(b"mallory-phone-certificate", Needs::Presence);
    assert!(matches!(verify_approval(&other, &answer, &keys, None, NOW), Err(NotApproved::Refused(Refusal::Signature))),
        "the answer signs its own act's challenge, which the verifier rebuilds from the act it holds");
    assert_eq!(verify_approval(&act, &answer, &Registered(vec![]), None, NOW), Err(NotApproved::NotARootKey(NotARootKey::Unknown)));
    let Answer::Credential { credential, assertion, .. } = answer.clone() else { unreachable!() };
    let renamed = Answer::Credential { request_id: [0x34; 32], credential, assertion };
    assert!(matches!(verify_approval(&act, &renamed, &keys, None, NOW), Err(NotApproved::Refused(Refusal::Signature))),
        "the request id is part of what the answer signed");
}

#[test]
fn an_answer_after_the_acts_not_after_is_refused() {
    let approver = SoftApprover(TestKey::ed25519(9), CredentialKind::PasswordWrapped);
    let keys = Registered(vec![approver.0.credential(CredentialKind::PasswordWrapped)]);
    let act = pairing_act(b"alice-phone-certificate", Needs::Presence);
    let answer = answered(approver.approve(&act));
    assert_eq!(verify_approval(&act, &answer, &keys, None, NOW + 300_001),
        Err(NotApproved::Expired { not_after: NOW + 300_000, now: NOW + 300_001 }));
}

#[test]
fn a_presence_only_answer_to_an_act_that_needs_user_verification_is_refused() {
    let key = TestKey::p256(5);
    let credential = key.credential(webauthn_kind());
    let keys = Registered(vec![credential.clone()]);
    let act = pairing_act(b"alice-phone-certificate", Needs::UserVerification);
    let hash: [u8; 32] = Sha256::digest(act.challenge([0x33; 32]).expect("a root act").encode()).into();
    let touched = Answer::Credential { request_id: [0x33; 32], credential: credential.credential_ref(), assertion: webauthn(&key, RP_ID, FLAG_UP, client_data("webauthn.get", &hash)) };
    assert_eq!(verify_approval(&act, &touched, &keys, None, NOW), Err(NotApproved::BelowTier));
    let verified = Answer::Credential { request_id: [0x33; 32], credential: credential.credential_ref(), assertion: webauthn(&key, RP_ID, FLAG_UP | FLAG_UV, client_data("webauthn.get", &hash)) };
    assert!(verify_approval(&act, &verified, &keys, None, NOW).is_ok(), "the same key with the person verified approves");
    let presence = pairing_act(b"alice-phone-certificate", Needs::Presence);
    let presence_hash: [u8; 32] = Sha256::digest(presence.challenge([0x33; 32]).expect("a root act").encode()).into();
    let touched = Answer::Credential { request_id: [0x33; 32], credential: credential.credential_ref(), assertion: webauthn(&key, RP_ID, FLAG_UP, client_data("webauthn.get", &presence_hash)) };
    assert!(verify_approval(&presence, &touched, &keys, None, NOW).is_ok(), "a touch answers an act that needs only presence");
}

/// A raw platform key answers everyday acts only: its answer to a device
/// certificate, a capability grant, a credential registration or a protected
/// act is no approval, where a passkey showing user presence and
/// verification approves each, and a password-wrapped key answers as it
/// always has. The platform key is named before the tier is read, so a
/// registration says what to register too.
#[test]
fn a_raw_platform_key_answers_no_root_act_and_no_protected_act() {
    let (platform, passkey, wrapped) = (TestKey::p256(5), TestKey::p256(6), TestKey::ed25519(9));
    let (platform, passkey, wrapped) = (
        (platform.credential(platform_kind()), platform),
        (passkey.credential(webauthn_kind()), passkey),
        (wrapped.credential(CredentialKind::PasswordWrapped), wrapped),
    );
    let keys = Registered(vec![platform.0.clone(), passkey.0.clone(), wrapped.0.clone()]);
    let root = |kind| Act::new(b"alice-act".to_vec(), kind, ALICE, LAPTOP, Needs::Presence, NOW + 60_000);
    let dispatch = ProtectedActChallenge { kind: ProtectedActKind::CellDispatch, act: [0x5a; 32], door: "arca/cells".into(), acting_node: LAPTOP };
    let encoded = |act: &Act| act.challenge([0x33; 32]).map_or_else(|| dispatch.encode(), |challenge| challenge.encode());
    for (act, platform_refused, case) in [
        (root(RootActKind::DeviceCertificate), NotApproved::PlatformKeyAnswersEverydayOnly, "a device certificate"),
        (root(RootActKind::CapabilityGrant), NotApproved::PlatformKeyAnswersEverydayOnly, "a capability grant"),
        (root(RootActKind::CredentialRegistration), NotApproved::PlatformKeyAnswersEverydayOnly, "a credential registration"),
        (Act::protected(dispatch.clone(), Needs::Presence, NOW + 60_000), NotApproved::PlatformKeyAnswersEverydayOnly, "a protected act"),
    ] {
        let signed = encoded(&act);
        let answer = |(credential, _): &(UserCredential, TestKey), assertion| {
            Answer::Credential { request_id: [0x33; 32], credential: credential.credential_ref(), assertion }
        };
        let by_platform = answer(&platform, raw(&platform.1, &signed));
        assert_eq!(verify_approval(&act, &by_platform, &keys, None, NOW), Err(platform_refused), "{case}: a raw platform key");
        let hash: [u8; 32] = Sha256::digest(&signed).into();
        let by_passkey = answer(&passkey, webauthn(&passkey.1, RP_ID, FLAG_UP | FLAG_UV, client_data("webauthn.get", &hash)));
        assert!(matches!(verify_approval(&act, &by_passkey, &keys, None, NOW), Ok(Approved::Credential { .. })),
            "{case}: a passkey showing user presence and verification");
        let by_wrapped = answer(&wrapped, raw(&wrapped.1, &signed));
        assert!(matches!(verify_approval(&act, &by_wrapped, &keys, None, NOW), Ok(Approved::Credential { .. })),
            "{case}: a password-wrapped key, as before");
    }
    let said = NotApproved::PlatformKeyAnswersEverydayOnly.to_string();
    assert!(said.contains("platform key (Touch ID / Windows Hello)") && said.contains("register a passkey or a security key"), "{said}");
}

#[test]
fn a_kind_that_needs_user_verification_asks_for_it_whatever_the_caller_says() {
    let act = Act::new(b"a-new-key".to_vec(), RootActKind::CredentialRegistration, ALICE, LAPTOP, Needs::Presence, NOW);
    assert_eq!(act.needs(), Needs::UserVerification);
}

#[test]
fn a_protected_acts_answer_verifies_as_that_act_and_never_as_a_root_act_and_the_reverse() {
    let key = TestKey::ed25519(9);
    let credential = key.credential(CredentialKind::PasswordWrapped);
    let keys = Registered(vec![credential.clone()]);
    let challenge = ProtectedActChallenge { kind: ProtectedActKind::CellDispatch, act: [0x5a; 32], door: "arca/cells".into(), acting_node: LAPTOP };
    let protected = Act::protected(challenge.clone(), Needs::Presence, NOW + 60_000);
    let answered = Answer::Credential { request_id: [0; 32], credential: credential.credential_ref(), assertion: raw(&key, &challenge.encode()) };
    assert!(matches!(verify_approval(&protected, &answered, &keys, None, NOW), Ok(Approved::Credential { .. })));
    let root = pairing_act(b"alice-phone-certificate", Needs::Presence);
    assert!(matches!(verify_approval(&root, &answered, &keys, None, NOW), Err(NotApproved::Refused(_))),
        "a protected act's answer never answers a root act");
    let rooted = Answer::Credential { request_id: [0x33; 32], credential: credential.credential_ref(),
        assertion: raw(&key, &root.challenge([0x33; 32]).expect("a root act").encode()) };
    assert!(matches!(verify_approval(&protected, &rooted, &keys, None, NOW), Err(NotApproved::Refused(_))),
        "nor a root act's answer a protected act");
}

#[test]
fn the_operating_root_answers_no_protected_act() {
    let root = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
    let challenge = ProtectedActChallenge { kind: ProtectedActKind::CellDispatch, act: [0x5a; 32], door: "arca/cells".into(), acting_node: LAPTOP };
    let protected = Act::protected(challenge.clone(), Needs::Presence, NOW + 60_000);
    use ed25519_dalek::Signer;
    let answer = Answer::OperatingRoot { signature: root.sign(&challenge.encode()).to_bytes() };
    assert_eq!(verify_approval(&protected, &answer, &Registered(vec![]), Some(&root.verifying_key().to_bytes()), NOW),
        Err(NotApproved::RootAnswersNoProtectedAct));
}

#[test]
fn an_operating_root_answer_verifies_over_the_payload_and_only_against_the_root_the_verifier_holds() {
    let root = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
    let act = pairing_act(b"alice-phone-certificate", Needs::Presence);
    use ed25519_dalek::Signer;
    let answer = Answer::OperatingRoot { signature: root.sign(act.payload().expect("a root act")).to_bytes() };
    let held = root.verifying_key().to_bytes();
    let keys = Registered(vec![]);
    assert_eq!(verify_approval(&act, &answer, &keys, Some(&held), NOW), Ok(Approved::OperatingRoot));
    assert_eq!(verify_approval(&act, &answer, &keys, None, NOW), Err(NotApproved::NoOperatingRoot));
    let other = ed25519_dalek::SigningKey::from_bytes(&[0x56; 32]).verifying_key().to_bytes();
    assert_eq!(verify_approval(&act, &answer, &keys, Some(&other), NOW), Err(NotApproved::OperatingRootSignature));
    let over_the_challenge = Answer::OperatingRoot { signature: root.sign(&act.challenge([0x33; 32]).expect("a root act").encode()).to_bytes() };
    assert_eq!(verify_approval(&act, &over_the_challenge, &keys, Some(&held), NOW), Err(NotApproved::OperatingRootSignature),
        "the root signs the payload, as the approver's root signer does");
}
```

## The manifest

The crate is light: it carries no `workspace-hack`, and `.config/hakari.toml`
lists it beside `x0k-entry-types`, so the key history can depend on it
without pulling `tokio` into `x0k-sync`. Because hakari does not unify its
features, the manifest asks for each one it uses: `p256`'s `pkcs8` feature
is what turns on ECDSA's DER signature form. It asks for no `std`: the
crate only verifies, so it needs no randomness, and `p256`'s `std` turns on
`rand_core`'s `getrandom`, which does not build for the WebAssembly guests
that link `x0k-entry-types`.

<a name="chunk-manifest"></a><sub>[`Cargo.toml`](../../crates/x0k-user-credential/Cargo.toml) · `#manifest`</sub>

```toml {#manifest file="Cargo.toml"}
[package]
name = "x0k-user-credential"
version = "0.3.0"
edition = { workspace = true }
license = "MIT"
description = "A person's user credentials, the challenge a root act's assertion signs, and the check of its four assertion formats"
repository = "https://github.com/0k-dot-computer/x0k-identity"
readme = "../../README.md"
keywords = ["identity", "did-key", "post-quantum", "fido2", "webauthn"]

[lib]
path = "src/lib.rs"

[dependencies]
base64ct = { version = "1.6", features = ["alloc"] }
ed25519-dalek = "2"
libcrux-ml-dsa = { version = "=0.0.13", default-features = false, features = ["mldsa65"] }
p256 = { version = "0.13", default-features = false, features = ["ecdsa", "pkcs8"] }
p384 = { version = "0.13", default-features = false, features = ["ecdsa", "pkcs8"] }
serde = { version = "1", features = ["derive"] }
sha2 = "0.10"
thiserror = "1"
```

## What the tests pin

The tests generate every key from a fixed seed with `p256` and
`ed25519-dalek`, and build WebAuthn client data the way a browser writes
it. Each format has a known-answer case that verifies, and each refusal of
the contract has a case that shows it. The helpers come first.

<a name="chunk-tests"></a><sub>[`tests/user_credential.rs`](../../crates/x0k-user-credential/tests/user_credential.rs) · `#tests` · assembles [test-keys](#chunk-test-keys) · [test-assertions](#chunk-test-assertions) · [test-formats](#chunk-test-formats) · [test-refusals](#chunk-test-refusals) · [test-origins](#chunk-test-origins) · [test-other-protocols](#chunk-test-other-protocols) · [test-encoding](#chunk-test-encoding) · [test-act-key](#chunk-test-act-key) · [test-protected-act](#chunk-test-protected-act) · [test-approve](#chunk-test-approve) · [test-admission](#chunk-test-admission)</sub>

```rust {#tests file="tests/user_credential.rs"}
//! The credential record, the challenge, the four assertion formats and the
//! act-key certificate (`implementation:identity/user-credential`).

use base64ct::{Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256, Sha512};
use x0k_user_credential::{
    verify_admission, verify_approval, verify_protected_act, verify_root_act, Act, ActKeyCertificate, AdmissionChallenge,
    Answer, Approval, Approve,
    Approved, CredentialRef, Needs, NotARootKey, NotApproved, RootKeys, ActKeyChallenge, AssertionFlags, CredentialAlgorithm,
    CredentialAssertion, CredentialKind, GenesisDid, InvalidCredential, ProtectedActChallenge, ProtectedActKind,
    Refusal, RootActChallenge, RootActKind, UserCredential, ACT_KEY_DOMAIN, ADMISSION_CHALLENGE_DOMAIN, CREDENTIAL_DOMAIN,
    CREDENTIAL_DOMAIN_V2, MAX_ASSERTION_FIELD_LEN, PROTECTED_ACT_DOMAIN, ROOT_ACT_DOMAIN,
};

const RP_ID: &str = "x0k.approval";
const ORIGIN: &str = "https://x0k.approval";
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const ALICE: GenesisDid = GenesisDid::Ed25519([0x22; 32]);
const BOB: GenesisDid = GenesisDid::Ed25519([0x44; 32]);
const LAPTOP: [u8; 32] = [0x77; 32];
const SERVER: [u8; 32] = [0x78; 32];

<<test-keys>>

<<test-assertions>>

<<test-formats>>

<<test-refusals>>

<<test-origins>>

<<test-other-protocols>>

<<test-encoding>>

<<test-act-key>>

<<test-protected-act>>

<<test-approve>>

<<test-admission>>
```

A test key is the signing half of one credential.

<a name="chunk-test-keys"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#test-keys`</sub>

```rust {#test-keys}
enum TestKey {
    P256(p256::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
}

impl TestKey {
    fn p256(seed: u8) -> Self {
        Self::P256(p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap())
    }

    fn ed25519(seed: u8) -> Self {
        Self::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
    }

    fn algorithm(&self) -> CredentialAlgorithm {
        match self {
            Self::P256(_) => CredentialAlgorithm::Es256,
            Self::Ed25519(_) => CredentialAlgorithm::EdDsa,
        }
    }

    fn public_key(&self) -> Vec<u8> {
        match self {
            Self::P256(key) => key.verifying_key().to_encoded_point(false).as_bytes().to_vec(),
            Self::Ed25519(key) => key.verifying_key().to_bytes().to_vec(),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::P256(key) => {
                use p256::ecdsa::signature::Signer as _;
                let signature: p256::ecdsa::Signature = key.sign(message);
                signature.to_der().as_bytes().to_vec()
            }
            Self::Ed25519(key) => {
                use ed25519_dalek::Signer as _;
                key.sign(message).to_bytes().to_vec()
            }
        }
    }

    fn credential(&self, kind: CredentialKind) -> UserCredential {
        UserCredential::new(kind, self.algorithm(), &self.public_key()).unwrap()
    }
}

fn webauthn_kind() -> CredentialKind {
    CredentialKind::webauthn(RP_ID, vec![7; 16])
}

fn platform_kind() -> CredentialKind {
    CredentialKind::PlatformBound { device_key: LAPTOP }
}

fn device_certificate(payload: &[u8], genesis_did: GenesisDid) -> RootActChallenge {
    RootActChallenge::new(payload, [0x11; 32], RootActKind::DeviceCertificate, genesis_did, LAPTOP)
}
```

Each format's answer is built the way its signer builds it. The WebAuthn
client data carries `crossOrigin` false, as a browser writes it, after the
members the check reads.

<a name="chunk-test-assertions"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#test-assertions`</sub>

```rust {#test-assertions}
fn authenticator_data(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&1u32.to_be_bytes());
    data
}

fn client_data_from(kind: &str, challenge: &[u8], origin: &str, tail: &str) -> Vec<u8> {
    let challenge = Base64UrlUnpadded::encode_string(challenge);
    format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}"{tail}"#).into_bytes()
}

fn client_data(kind: &str, challenge_hash: &[u8; 32]) -> Vec<u8> {
    client_data_from(kind, challenge_hash, ORIGIN, r#","crossOrigin":false}"#)
}

fn webauthn(key: &TestKey, rp_id: &str, flags: u8, client_data_json: Vec<u8>) -> CredentialAssertion {
    let authenticator_data = authenticator_data(rp_id, flags);
    let mut signed = authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(&client_data_json));
    CredentialAssertion::Webauthn { signature: key.sign(&signed), authenticator_data, client_data_json }
}

fn webauthn_over(key: &TestKey, challenge_hash: &[u8; 32]) -> CredentialAssertion {
    webauthn(key, RP_ID, FLAG_UP, client_data("webauthn.get", challenge_hash))
}

fn ctap2(key: &TestKey, rp_id: &str, flags: u8, client_data: &[u8]) -> CredentialAssertion {
    let authenticator_data = authenticator_data(rp_id, flags);
    let mut signed = authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(client_data));
    CredentialAssertion::Ctap2 { signature: key.sign(&signed), authenticator_data }
}

fn raw(key: &TestKey, encoded: &[u8]) -> CredentialAssertion {
    match key {
        TestKey::P256(_) => CredentialAssertion::P256 { signature: key.sign(encoded) },
        TestKey::Ed25519(_) => CredentialAssertion::Ed25519 { signature: key.sign(encoded).try_into().unwrap() },
    }
}
```

Alice answers her device certificate in each format her credentials offer.
A WebAuthn credential answers in both authenticator formats, with either
algorithm. The flags come back as the authenticator set them, and as `None`
from the formats that carry none.

<a name="chunk-test-formats"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#test-formats`</sub>

```rust {#test-formats}
#[test]
fn a_webauthn_credential_answers_in_webauthn_and_raw_ctap2_with_either_algorithm() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    for key in [TestKey::p256(1), TestKey::ed25519(2)] {
        let credential = key.credential(webauthn_kind());
        verify_root_act(&credential, &challenge, &webauthn_over(&key, &challenge.hash())).unwrap();
        verify_root_act(&credential, &challenge, &ctap2(&key, RP_ID, FLAG_UP, &challenge.encode())).unwrap();
    }
}

#[test]
fn a_platform_key_answers_with_a_raw_p256_signature() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let key = TestKey::p256(3);
    verify_root_act(&key.credential(platform_kind()), &challenge, &raw(&key, &challenge.encode())).unwrap();
}

/// A platform-bound credential's signature over a challenge naming another
/// acting node verifies here like any signature. Whether its answer approves
/// an act is each verifier's check, which refuses it for every root act and
/// protected act (`verify_approval`), not this pure one.
#[test]
fn a_platform_keys_signature_verifies_over_another_nodes_challenge() {
    let key = TestKey::p256(3);
    let credential = key.credential(platform_kind());
    let elsewhere = RootActChallenge { acting_node: SERVER, ..device_certificate(b"alice-phone-certificate", ALICE) };
    assert!(verify_root_act(&credential, &elsewhere, &raw(&key, &elsewhere.encode())).is_ok());
    let challenge = ActKeyChallenge { act: elsewhere, act_key: [0x55; 32], expires_at: 1_800_000_000 };
    let certificate = ActKeyCertificate { assertion: raw(&key, &challenge.encode()), challenge };
    let certified = certificate.verify_certified(&credential, RootActKind::DeviceCertificate, &ALICE, b"alice-phone-certificate");
    assert!(certified.is_ok(), "{certified:?}");
}

#[test]
fn a_password_wrapped_key_answers_with_an_ed25519_signature() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let key = TestKey::ed25519(4);
    let credential = key.credential(CredentialKind::PasswordWrapped);
    verify_root_act(&credential, &challenge, &raw(&key, &challenge.encode())).unwrap();
}

#[test]
fn the_flags_are_reported_and_not_required() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let yubikey = TestKey::p256(1);
    let credential = yubikey.credential(webauthn_kind());
    let verified = webauthn(&yubikey, RP_ID, FLAG_UP | FLAG_UV | FLAG_BE, client_data("webauthn.get", &challenge.hash()));
    let flags = verify_root_act(&credential, &challenge, &verified).unwrap();
    assert_eq!(flags, AssertionFlags { user_verified: Some(true), backup_eligible: Some(true) });
    let touched = verify_root_act(&credential, &challenge, &ctap2(&yubikey, RP_ID, FLAG_UP, &challenge.encode())).unwrap();
    assert_eq!(touched, AssertionFlags { user_verified: Some(false), backup_eligible: Some(false) });
    let enclave = TestKey::p256(3);
    let native = verify_root_act(&enclave.credential(platform_kind()), &challenge, &raw(&enclave, &challenge.encode()));
    assert_eq!(native, Ok(AssertionFlags::NOT_CARRIED));
}
```

Each refusal is shown with an assertion that the credential's own key
signed correctly, so only the rule under test can refuse it. A format
answered by the wrong kind of credential is refused even though its
signature would verify.

<a name="chunk-test-refusals"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#test-refusals`</sub>

```rust {#test-refusals}
#[test]
fn a_format_the_credential_does_not_answer_in_is_refused() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let encoded = challenge.encode();
    let yubikey = TestKey::p256(1);
    let enclave = TestKey::p256(3);
    let wrapped = TestKey::ed25519(4);
    let cases = [
        (yubikey.credential(webauthn_kind()), raw(&yubikey, &encoded)),
        (enclave.credential(platform_kind()), ctap2(&enclave, RP_ID, FLAG_UP, &encoded)),
        (enclave.credential(platform_kind()), webauthn_over(&enclave, &challenge.hash())),
        (wrapped.credential(CredentialKind::PasswordWrapped), ctap2(&wrapped, RP_ID, FLAG_UP, &encoded)),
        (TestKey::ed25519(2).credential(webauthn_kind()), raw(&TestKey::ed25519(2), &encoded)),
    ];
    for (credential, assertion) in cases {
        let refused = verify_root_act(&credential, &challenge, &assertion);
        assert!(matches!(refused, Err(Refusal::Format { .. })), "{credential:?} {}: {refused:?}", assertion.format());
    }
}

#[test]
fn an_answer_for_another_did_kind_node_request_or_payload_is_refused() {
    let signed = device_certificate(b"alice-phone-certificate", ALICE);
    let others = [
        device_certificate(b"alice-phone-certificate", BOB),
        RootActChallenge { kind: RootActKind::DeviceRevocation, ..signed.clone() },
        RootActChallenge { acting_node: SERVER, ..signed.clone() },
        RootActChallenge { request_id: [0x12; 32], ..signed.clone() },
        device_certificate(b"mallory-phone-certificate", ALICE),
    ];
    let yubikey = TestKey::p256(1);
    let enclave = TestKey::p256(3);
    let wrapped = TestKey::ed25519(4);
    let answers = [
        (yubikey.credential(webauthn_kind()), webauthn_over(&yubikey, &signed.hash()), Refusal::ClientData),
        (yubikey.credential(webauthn_kind()), ctap2(&yubikey, RP_ID, FLAG_UP, &signed.encode()), Refusal::Signature),
        (enclave.credential(platform_kind()), raw(&enclave, &signed.encode()), Refusal::Signature),
        (wrapped.credential(CredentialKind::PasswordWrapped), raw(&wrapped, &signed.encode()), Refusal::Signature),
    ];
    for (credential, assertion, refusal) in answers {
        verify_root_act(&credential, &signed, &assertion).unwrap();
        for other in &others {
            assert_eq!(verify_root_act(&credential, other, &assertion), Err(refusal.clone()), "{}", assertion.format());
        }
    }
}

#[test]
fn an_authenticator_answer_without_the_user_presence_flag_is_refused() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let key = TestKey::p256(1);
    let credential = key.credential(webauthn_kind());
    let untouched = [
        webauthn(&key, RP_ID, FLAG_UV, client_data("webauthn.get", &challenge.hash())),
        ctap2(&key, RP_ID, FLAG_UV, &challenge.encode()),
    ];
    for assertion in untouched {
        assert_eq!(verify_root_act(&credential, &challenge, &assertion), Err(Refusal::UserPresence));
    }
}

#[test]
fn an_answer_for_another_relying_party_is_refused() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let key = TestKey::p256(1);
    let credential = key.credential(webauthn_kind());
    let elsewhere = [
        webauthn(&key, "evil.example", FLAG_UP, client_data("webauthn.get", &challenge.hash())),
        ctap2(&key, "evil.example", FLAG_UP, &challenge.encode()),
    ];
    for assertion in elsewhere {
        assert_eq!(verify_root_act(&credential, &challenge, &assertion), Err(Refusal::RelyingParty));
    }
}

#[test]
fn client_data_that_is_not_a_webauthn_get_over_this_challenge_is_refused() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let key = TestKey::p256(1);
    let credential = key.credential(webauthn_kind());
    let created = webauthn(&key, RP_ID, FLAG_UP, client_data("webauthn.create", &challenge.hash()));
    assert_eq!(verify_root_act(&credential, &challenge, &created), Err(Refusal::ClientData));
    let mut extended = challenge.hash().to_vec();
    extended.push(0);
    let longer = webauthn(&key, RP_ID, FLAG_UP, client_data_from("webauthn.get", &extended, ORIGIN, "}"));
    assert_eq!(verify_root_act(&credential, &challenge, &longer), Err(Refusal::ClientData));
}

#[test]
fn a_malformed_or_foreign_answer_is_refused_by_name() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let key = TestKey::p256(1);
    let credential = key.credential(webauthn_kind());
    let short = CredentialAssertion::Ctap2 { authenticator_data: vec![0; 36], signature: vec![0; 70] };
    assert_eq!(verify_root_act(&credential, &challenge, &short), Err(Refusal::AuthenticatorData));
    let garbled = CredentialAssertion::Ctap2 { authenticator_data: authenticator_data(RP_ID, FLAG_UP), signature: vec![0xff; 8] };
    assert_eq!(verify_root_act(&credential, &challenge, &garbled), Err(Refusal::SignatureEncoding));
    let forged = ctap2(&TestKey::p256(9), RP_ID, FLAG_UP, &challenge.encode());
    assert_eq!(verify_root_act(&credential, &challenge, &forged), Err(Refusal::Signature));
}
```

A WebAuthn answer counts only from an origin the credential lists, and only
when no other site framed the page that asked. Client data from a browser
that writes no `crossOrigin` member is accepted.

<a name="chunk-test-origins"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#test-origins`</sub>

```rust {#test-origins}
#[test]
fn the_default_origin_and_a_listed_origin_answer_and_another_origin_does_not() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let key = TestKey::p256(1);
    let tail = r#","crossOrigin":false}"#;
    let from = |origin: &str| webauthn(&key, RP_ID, FLAG_UP, client_data_from("webauthn.get", &challenge.hash(), origin, tail));
    let credential = key.credential(webauthn_kind());
    verify_root_act(&credential, &challenge, &from(ORIGIN)).unwrap();
    assert_eq!(verify_root_act(&credential, &challenge, &from("https://app.x0k.approval")), Err(Refusal::Origin));
    let origins = vec![ORIGIN.to_string(), "https://app.x0k.approval".to_string()];
    let widened = key.credential(CredentialKind::Webauthn { rp_id: RP_ID.to_string(), credential_id: vec![7; 16], origins });
    verify_root_act(&widened, &challenge, &from("https://app.x0k.approval")).unwrap();
}

#[test]
fn client_data_asked_from_inside_another_origin_is_refused() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let key = TestKey::p256(1);
    let credential = key.credential(webauthn_kind());
    let with_tail = |tail: &str| webauthn(&key, RP_ID, FLAG_UP, client_data_from("webauthn.get", &challenge.hash(), ORIGIN, tail));
    let framed = [
        r#","crossOrigin":true}"#,
        r#","crossOrigin":false,"topOrigin":"https://evil.example"}"#,
        r#","other":1,"crossOrigin":true}"#,
    ];
    for tail in framed {
        assert_eq!(verify_root_act(&credential, &challenge, &with_tail(tail)), Err(Refusal::CrossOrigin), "{tail}");
    }
    verify_root_act(&credential, &challenge, &with_tail("}")).unwrap();
}
```

An assertion made for another protocol by the same key is no root act.
That covers the other x0k format relabelled, the FIDO2 approval
credential's three domains (`x0k-fido2`'s `ADMISSION_DOMAIN`,
`PAIRING_DOMAIN` and `PRESENCE_KEY_DOMAIN`, written out here because that
crate depends on this one), and release-metadata's two FIDO2 SSHSIG forms,
whose preimage opens with `SSHSIG`.

<a name="chunk-test-other-protocols"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#test-other-protocols`</sub>

```rust {#test-other-protocols}
#[test]
fn a_raw_ctap2_answer_relabelled_as_webauthn_and_back_is_refused() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let key = TestKey::p256(1);
    let credential = key.credential(webauthn_kind());
    let CredentialAssertion::Ctap2 { authenticator_data, signature } = ctap2(&key, RP_ID, FLAG_UP, &challenge.encode()) else {
        unreachable!()
    };
    let relabelled = CredentialAssertion::Webauthn { authenticator_data, client_data_json: challenge.encode(), signature };
    assert_eq!(verify_root_act(&credential, &challenge, &relabelled), Err(Refusal::ClientData));
    let CredentialAssertion::Webauthn { authenticator_data, signature, .. } = webauthn_over(&key, &challenge.hash()) else {
        unreachable!()
    };
    let relabelled = CredentialAssertion::Ctap2 { authenticator_data, signature };
    assert_eq!(verify_root_act(&credential, &challenge, &relabelled), Err(Refusal::Signature));
}

#[test]
fn an_approval_credential_assertion_by_the_same_key_is_no_root_act() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let key = TestKey::p256(1);
    let credential = key.credential(webauthn_kind());
    let domains: [&[u8]; 3] = [b"x0k.admission.v1\0", b"x0k.pair-certify.v1\0", b"x0k.approver-presence-key.v1\0"];
    for domain in domains {
        for inner in [challenge.encode(), challenge.hash().to_vec()] {
            let client_data = [domain, inner.as_slice()].concat();
            let as_ctap2 = ctap2(&key, RP_ID, FLAG_UP, &client_data);
            assert_eq!(verify_root_act(&credential, &challenge, &as_ctap2), Err(Refusal::Signature));
            let as_webauthn = webauthn(&key, RP_ID, FLAG_UP, client_data);
            assert_eq!(verify_root_act(&credential, &challenge, &as_webauthn), Err(Refusal::ClientData));
        }
    }
}

/// The SSHSIG signed data (OpenSSH PROTOCOL.sshsig) over `message`.
fn sshsig_signed_data(namespace: &str, message: &[u8]) -> Vec<u8> {
    let digest = Sha512::digest(message);
    let fields: [&[u8]; 4] = [namespace.as_bytes(), b"", b"sha512", &digest];
    let mut data = b"SSHSIG".to_vec();
    for field in fields {
        data.extend_from_slice(&(field.len() as u32).to_be_bytes());
        data.extend_from_slice(field);
    }
    data
}

#[test]
fn a_release_metadata_signature_by_the_same_key_is_no_root_act() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let key = TestKey::p256(1);
    let credential = key.credential(webauthn_kind());
    let signed = sshsig_signed_data("release-metadata", &challenge.encode());
    let sk_ecdsa = ctap2(&key, RP_ID, FLAG_UP, &signed);
    assert_eq!(verify_root_act(&credential, &challenge, &sk_ecdsa), Err(Refusal::Signature));
    let client_data = client_data_from("webauthn.get", &signed, ORIGIN, r#","crossOrigin":false}"#);
    let webauthn_sk = webauthn(&key, RP_ID, FLAG_UP, client_data);
    assert_eq!(verify_root_act(&credential, &challenge, &webauthn_sk), Err(Refusal::ClientData));
}
```

The encodings are pinned by hashes computed outside the crate from the byte
layouts this chapter states. A change to a layout turns these red, which is
the point: a stored reference or a pending assertion would stop matching.
The two credential kinds are named and namespaced here too, and only they
need user verification. An assertion in each format reads back from its own
bytes and from no longer, shorter or foreign bytes.

<a name="chunk-test-encoding"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#test-encoding`</sub>

```rust {#test-encoding}
/// The P-256 generator, uncompressed and compressed.
const P256_G: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
const P256_G_COMPRESSED: &str = "036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect()
}

#[test]
fn the_root_act_challenge_has_one_stable_encoding() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    assert_eq!(challenge.encode().len(), 181);
    assert_eq!(hex(&challenge.hash()), "57eadc2329887ecc41ccfa40aca502cde15c290e8b142aeb79abf822562ede99");
    let names: Vec<_> = RootActKind::ALL.iter().map(|kind| (kind.name(), kind.namespace())).collect();
    assert_eq!(
        names,
        [
            ("device-certificate", "x0k-device-cert"),
            ("device-revocation", "x0k-device-revoke"),
            ("capability-grant", "x0k-capability-grant"),
            ("class-policy", "x0k-class-policy"),
            ("credential-registration", "x0k-credential-register"),
            ("credential-revocation", "x0k-credential-revoke"),
        ]
    );
}

#[test]
fn registering_and_revoking_a_credential_have_their_own_stable_encodings_and_alone_need_user_verification() {
    let challenge = |kind| RootActChallenge::new(b"alice-yubikey-registration", [0x11; 32], kind, ALICE, LAPTOP);
    let registration = challenge(RootActKind::CredentialRegistration);
    assert_eq!(registration.encode().len(), 194);
    assert_eq!(hex(&registration.hash()), "1ac40684f6c0b5bfbd84b026cce9c9b20ab9f81e9cc25e6fe2358361bbfb0548");
    let revocation = challenge(RootActKind::CredentialRevocation);
    assert_eq!(revocation.encode().len(), 190);
    assert_eq!(hex(&revocation.hash()), "ea41fba126850e4c58f2c01979f222227829c056030381cf4f37ef9143cced6d");
    let verified: Vec<_> = RootActKind::ALL.iter().filter(|kind| kind.needs_user_verification()).map(|kind| kind.name()).collect();
    assert_eq!(verified, ["credential-registration", "credential-revocation"]);
}

#[test]
fn ecdsa_canonical_twins_returns_exact_curve_low_and_high_s_pairs() {
    use p256::ecdsa::signature::Signer as _;
    let msg = b"x0k-twin-check";
    let p256_sk = p256::ecdsa::SigningKey::from_slice(&[0x25u8; 32]).unwrap();
    let p256_sig: p256::ecdsa::Signature = p256_sk.sign(msg);
    let p256_low = p256_sig.normalize_s().unwrap_or(p256_sig);
    let (r256, s256) = p256_low.split_scalars();
    let p256_high = p256::ecdsa::Signature::from_scalars(*r256, -*s256).unwrap();

    let a256_low = CredentialAssertion::P256 { signature: p256_low.to_der().as_bytes().to_vec() };
    let a256_high = CredentialAssertion::P256 { signature: p256_high.to_der().as_bytes().to_vec() };
    let twins_256 = a256_low.ecdsa_canonical_twins();
    assert_eq!(twins_256.len(), 2, "P-256 must produce exactly 2 twins (never a bogus P-384 twin)");
    assert_eq!(twins_256, vec![a256_low.clone(), a256_high.clone()]);
    assert_eq!(a256_high.ecdsa_canonical_twins(), twins_256);

    // WebAuthn & Ctap2 with P-256 must also yield exactly 2 twins.
    let ctap_256 = CredentialAssertion::Ctap2 {
        authenticator_data: vec![0xaa; 37],
        signature: p256_low.to_der().as_bytes().to_vec(),
    };
    assert_eq!(ctap_256.ecdsa_canonical_twins().len(), 2);
    let webauthn_256 = CredentialAssertion::Webauthn {
        authenticator_data: vec![0xaa; 37],
        client_data_json: b"{}".to_vec(),
        signature: p256_high.to_der().as_bytes().to_vec(),
    };
    assert_eq!(webauthn_256.ecdsa_canonical_twins().len(), 2);

    // P-384 produces exactly 2 P-384 twins.
    let p384_sk = p384::ecdsa::SigningKey::from_slice(&[0x38u8; 48]).unwrap();
    let p384_sig: p384::ecdsa::Signature = p384_sk.sign(msg);
    let p384_low = p384_sig.normalize_s().unwrap_or(p384_sig);
    let (r384, s384) = p384_low.split_scalars();
    let p384_high = p384::ecdsa::Signature::from_scalars(*r384, -*s384).unwrap();
    let a384_low = CredentialAssertion::P384 { signature: p384_low.to_der().as_bytes().to_vec() };
    let a384_high = CredentialAssertion::P384 { signature: p384_high.to_der().as_bytes().to_vec() };
    let twins_384 = a384_low.ecdsa_canonical_twins();
    assert_eq!(twins_384.len(), 2);
    assert_eq!(twins_384, vec![a384_low.clone(), a384_high.clone()]);
    assert_eq!(a384_high.ecdsa_canonical_twins(), twins_384);
    let webauthn_384 = CredentialAssertion::Webauthn {
        authenticator_data: vec![0xbb; 37],
        client_data_json: b"{}".to_vec(),
        signature: p384_high.to_der().as_bytes().to_vec(),
    };
    assert_eq!(webauthn_384.ecdsa_canonical_twins().len(), 2);

    // Non-ECDSA and malformed DER yield empty.
    assert!(CredentialAssertion::Ed25519 { signature: [7u8; 64] }.ecdsa_canonical_twins().is_empty());
    assert!(CredentialAssertion::P256 { signature: vec![0x30, 0x00] }.ecdsa_canonical_twins().is_empty());
}

#[test]
fn an_assertion_reads_back_only_from_its_own_canonical_bytes() {
    let challenge = device_certificate(b"alice-phone-certificate", ALICE);
    let (p256, ed25519) = (TestKey::p256(1), TestKey::ed25519(2));
    let assertions = [
        webauthn_over(&p256, &challenge.hash()),
        ctap2(&p256, RP_ID, FLAG_UP | FLAG_UV, &challenge.encode()),
        raw(&p256, &challenge.encode()),
        raw(&ed25519, &challenge.encode()),
    ];
    for assertion in &assertions {
        let bytes = assertion.encode();
        assert_eq!(CredentialAssertion::decode(&bytes).as_ref(), Ok(assertion), "{}", assertion.format());
        assert_eq!(CredentialAssertion::decode(&[bytes.as_slice(), &[0]].concat()), Err(Refusal::Encoding));
        assert_eq!(CredentialAssertion::decode(&bytes[..bytes.len() - 1]), Err(Refusal::Encoding));
    }
    assert_eq!(assertions[3].encode().len(), 65);
    assert_eq!(CredentialAssertion::decode(&[5]), Err(Refusal::Encoding));
    assert_eq!(CredentialAssertion::decode(&[]), Err(Refusal::Encoding));
    let too_long = [&[3u8][..], &((MAX_ASSERTION_FIELD_LEN + 1) as u32).to_be_bytes(), &vec![0; MAX_ASSERTION_FIELD_LEN + 1]].concat();
    assert_eq!(CredentialAssertion::decode(&too_long), Err(Refusal::Encoding));
    let longest = CredentialAssertion::P256 { signature: vec![0; MAX_ASSERTION_FIELD_LEN] };
    assert_eq!(CredentialAssertion::decode(&longest.encode()), Ok(longest));
}

#[test]
fn compressed_and_uncompressed_points_give_one_credential_ref() {
    let credential = UserCredential::new(webauthn_kind(), CredentialAlgorithm::Es256, &unhex(P256_G)).unwrap();
    assert_eq!(hex(&credential.credential_ref().0), "dda606fbdcd38e8b3d65fb0f39c37c1513c8587a4647a0186748e45c986284c8");
    let compressed = UserCredential::new(webauthn_kind(), CredentialAlgorithm::Es256, &unhex(P256_G_COMPRESSED)).unwrap();
    assert_eq!(compressed.credential_ref(), credential.credential_ref());
}

#[test]
fn one_key_under_two_registrations_has_two_refs_and_one_fingerprint() {
    let webauthn = UserCredential::new(webauthn_kind(), CredentialAlgorithm::Es256, &unhex(P256_G)).unwrap();
    let platform = UserCredential::new(platform_kind(), CredentialAlgorithm::Es256, &unhex(P256_G_COMPRESSED)).unwrap();
    let other_id = CredentialKind::webauthn(RP_ID, vec![8; 16]);
    let other_id = UserCredential::new(other_id, CredentialAlgorithm::Es256, &unhex(P256_G)).unwrap();
    assert_ne!(webauthn.credential_ref(), platform.credential_ref());
    assert_ne!(webauthn.credential_ref(), other_id.credential_ref());
    assert_eq!(webauthn.key_fingerprint(), platform.key_fingerprint());
    assert_eq!(webauthn.key_fingerprint(), other_id.key_fingerprint());
    assert_eq!(hex(&webauthn.key_fingerprint().0), "c9ac477c812d439c524e03e38e37cf3e9ad306032f101446d46d349f0c7d9c64");
}

#[test]
fn a_credential_decodes_only_from_its_own_canonical_bytes() {
    let credentials = [
        TestKey::p256(1).credential(webauthn_kind()),
        TestKey::p256(3).credential(platform_kind()),
        TestKey::ed25519(4).credential(CredentialKind::PasswordWrapped),
    ];
    for credential in credentials {
        let bytes = credential.encode();
        assert_eq!(UserCredential::decode(&bytes), Ok(credential));
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(UserCredential::decode(&longer), Err(InvalidCredential::Encoding));
        assert_eq!(UserCredential::decode(&bytes[..bytes.len() - 1]), Err(InvalidCredential::Encoding));
        let mut unknown_kind = bytes.clone();
        unknown_kind[CREDENTIAL_DOMAIN.len()] = 9;
        assert_eq!(UserCredential::decode(&unknown_kind), Err(InvalidCredential::Encoding));
    }
}

#[test]
fn origins_are_held_sorted_once_and_must_compare_exactly() {
    let key = TestKey::p256(1);
    let kind = |origins: &[&str]| CredentialKind::Webauthn {
        rp_id: RP_ID.to_string(),
        credential_id: vec![7; 16],
        origins: origins.iter().map(|origin| origin.to_string()).collect(),
    };
    let listed = key.credential(kind(&["https://b.example", "https://a.example", "https://b.example"]));
    assert_eq!(listed, key.credential(kind(&["https://a.example", "https://b.example"])));
    let bad: [&[&str]; 4] = [&[], &[r#"https://a"b"#], &[r"https://a\b"], &[""]];
    for origins in bad {
        assert_eq!(UserCredential::new(kind(origins), CredentialAlgorithm::Es256, &key.public_key()), Err(InvalidCredential::Origin));
    }
}

#[test]
fn a_credential_whose_kind_cannot_sign_with_its_algorithm_or_whose_key_is_bad_is_refused() {
    let p256 = TestKey::p256(3).public_key();
    let ed25519 = TestKey::ed25519(4).public_key();
    assert!(matches!(
        UserCredential::new(platform_kind(), CredentialAlgorithm::EdDsa, &ed25519),
        Err(InvalidCredential::Algorithm { .. })
    ));
    assert!(matches!(
        UserCredential::new(CredentialKind::PasswordWrapped, CredentialAlgorithm::Es256, &p256),
        Err(InvalidCredential::Algorithm { .. })
    ));
    let mut identity = [0u8; 32];
    identity[0] = 1;
    assert_eq!(
        UserCredential::new(CredentialKind::PasswordWrapped, CredentialAlgorithm::EdDsa, &identity),
        Err(InvalidCredential::PublicKey(CredentialAlgorithm::EdDsa))
    );
    assert_eq!(
        UserCredential::new(platform_kind(), CredentialAlgorithm::Es256, &[0u8]),
        Err(InvalidCredential::PublicKey(CredentialAlgorithm::Es256))
    );
}

#[test]
fn an_ed25519_key_whose_y_is_written_at_or_above_the_prime_is_refused() {
    let mut canonical = [0u8; 32];
    canonical[0] = 3;
    UserCredential::new(CredentialKind::PasswordWrapped, CredentialAlgorithm::EdDsa, &canonical).unwrap();
    let mut above = [0xffu8; 32];
    above[0] = 0xed + 3;
    above[31] = 0x7f;
    assert_eq!(
        UserCredential::new(CredentialKind::PasswordWrapped, CredentialAlgorithm::EdDsa, &above),
        Err(InvalidCredential::PublicKey(CredentialAlgorithm::EdDsa))
    );
}
```

The act key's certificate is checked in two places. The issuing node's
check accepts it before its expiry and refuses it at and after; the door's
check takes no time at all. Both refuse it for another payload or another
act. Its assertion does not answer the act it names, because the two
challenges open with different domains. The payload refusal holds even when
the act key itself signed the other payload: an act key that leaks still
signs only what the credential named.

<a name="chunk-test-act-key"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#test-act-key`</sub>

```rust {#test-act-key}
const EXPIRES_AT: u64 = 1_800_000_000;

fn act_key_certificate(credential_key: &TestKey, act_key: &ed25519_dalek::SigningKey) -> ActKeyCertificate {
    let challenge = ActKeyChallenge {
        act: RootActChallenge::new(b"ucan-signing-input", [0x11; 32], RootActKind::CapabilityGrant, ALICE, LAPTOP),
        act_key: act_key.verifying_key().to_bytes(),
        expires_at: EXPIRES_AT,
    };
    let assertion = ctap2(credential_key, RP_ID, FLAG_UP, &challenge.encode());
    ActKeyCertificate { challenge, assertion }
}

fn act_sign(act_key: &ed25519_dalek::SigningKey, payload: &[u8]) -> [u8; 64] {
    use ed25519_dalek::Signer as _;
    act_key.sign(payload).to_bytes()
}

#[test]
fn the_issuing_node_refuses_an_expired_certificate_and_the_door_reads_no_clock() {
    let yubikey = TestKey::p256(1);
    let act_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
    let certificate = act_key_certificate(&yubikey, &act_key);
    let credential = yubikey.credential(webauthn_kind());
    let issue = |now: u64| certificate.check_issue(&credential, RootActKind::CapabilityGrant, &ALICE, b"ucan-signing-input", now);
    issue(EXPIRES_AT - 1).unwrap();
    assert_eq!(issue(EXPIRES_AT), Err(Refusal::Expired { expires_at: EXPIRES_AT, now: EXPIRES_AT }));
    assert!(matches!(issue(EXPIRES_AT + 3600), Err(Refusal::Expired { .. })));
    let signature = act_sign(&act_key, b"ucan-signing-input");
    certificate.verify(&credential, RootActKind::CapabilityGrant, &ALICE, b"ucan-signing-input", &signature).unwrap();
}

#[test]
fn an_act_key_is_refused_for_another_payload_act_identity_or_signer() {
    let yubikey = TestKey::p256(1);
    let act_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
    let certificate = act_key_certificate(&yubikey, &act_key);
    let credential = yubikey.credential(webauthn_kind());
    let other = act_sign(&act_key, b"another-signing-input");
    let other_payload = certificate.verify(&credential, RootActKind::CapabilityGrant, &ALICE, b"another-signing-input", &other);
    assert_eq!(other_payload, Err(Refusal::Payload));
    let issued = certificate.check_issue(&credential, RootActKind::CapabilityGrant, &ALICE, b"another-signing-input", EXPIRES_AT - 1);
    assert_eq!(issued, Err(Refusal::Payload));
    let signature = act_sign(&act_key, b"ucan-signing-input");
    let other_kind = certificate.verify(&credential, RootActKind::ClassPolicy, &ALICE, b"ucan-signing-input", &signature);
    assert_eq!(other_kind, Err(Refusal::Act));
    let other_did = certificate.verify(&credential, RootActKind::CapabilityGrant, &BOB, b"ucan-signing-input", &signature);
    assert_eq!(other_did, Err(Refusal::Act));
    let forged = act_sign(&ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]), b"ucan-signing-input");
    let other_signer = certificate.verify(&credential, RootActKind::CapabilityGrant, &ALICE, b"ucan-signing-input", &forged);
    assert_eq!(other_signer, Err(Refusal::ActSignature));
}

#[test]
fn a_weak_act_key_is_refused() {
    let yubikey = TestKey::p256(1);
    let mut challenge = act_key_certificate(&yubikey, &ed25519_dalek::SigningKey::from_bytes(&[0x55; 32])).challenge;
    challenge.act_key = [0u8; 32];
    challenge.act_key[0] = 1;
    let assertion = ctap2(&yubikey, RP_ID, FLAG_UP, &challenge.encode());
    let certificate = ActKeyCertificate { challenge, assertion };
    let credential = yubikey.credential(webauthn_kind());
    let refused = certificate.verify(&credential, RootActKind::CapabilityGrant, &ALICE, b"ucan-signing-input", &[0; 64]);
    assert_eq!(refused, Err(Refusal::ActKey));
}

#[test]
fn an_act_key_assertion_is_no_answer_to_the_act_itself_and_back() {
    let yubikey = TestKey::p256(1);
    let act_key = ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]);
    let certificate = act_key_certificate(&yubikey, &act_key);
    let credential = yubikey.credential(webauthn_kind());
    let act = &certificate.challenge.act;
    assert_eq!(verify_root_act(&credential, act, &certificate.assertion), Err(Refusal::Signature));
    let direct = ActKeyCertificate { assertion: ctap2(&yubikey, RP_ID, FLAG_UP, &act.encode()), ..certificate.clone() };
    let signature = act_sign(&act_key, b"ucan-signing-input");
    let refused = direct.verify(&credential, RootActKind::CapabilityGrant, &ALICE, b"ucan-signing-input", &signature);
    assert_eq!(refused, Err(Refusal::Signature));
    let pinned = ActKeyChallenge {
        act: device_certificate(b"alice-phone-certificate", ALICE),
        act_key: [0x33; 32],
        expires_at: EXPIRES_AT,
    };
    assert_eq!(pinned.encode().len(), 220);
    assert_eq!(hex(&pinned.hash()), "995f00f40a178e330236b7c13f6fbac2b993de6c20d8bda7c30f0ee6485fe6c9");
}
```

A protected act is answered in every format a credential answers a root act
in, and its challenge binds each of its fields. Its assertion is no answer
to a root act or an act key's challenge, nor theirs to it, in any format: a
WebAuthn answer names another challenge in its client data, and every other
format signs other bytes. The domains differ before either ends, and a test
pins one challenge's hash, computed apart from this code.

<a name="chunk-test-protected-act"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#test-protected-act`</sub>

```rust {#test-protected-act}
fn protected_act(door: &str, acting_node: [u8; 32]) -> ProtectedActChallenge {
    ProtectedActChallenge { kind: ProtectedActKind::CellDispatch, act: [0x5a; 32], door: door.to_string(), acting_node }
}

/// Each format's answer over `encoded`, beside the credential that made it.
fn every_format(encoded: &[u8]) -> Vec<(UserCredential, CredentialAssertion)> {
    let challenge_hash: [u8; 32] = Sha256::digest(encoded).into();
    let (yubikey, enclave, wrapped) = (TestKey::p256(1), TestKey::p256(3), TestKey::ed25519(4));
    vec![
        (yubikey.credential(webauthn_kind()), webauthn_over(&yubikey, &challenge_hash)),
        (yubikey.credential(webauthn_kind()), ctap2(&yubikey, RP_ID, FLAG_UP, encoded)),
        (enclave.credential(platform_kind()), raw(&enclave, encoded)),
        (wrapped.credential(CredentialKind::PasswordWrapped), raw(&wrapped, encoded)),
    ]
}

#[test]
fn a_protected_act_is_answered_in_every_format_and_binds_its_act_door_and_acting_node() {
    let challenge = protected_act("in-process", LAPTOP);
    for (credential, assertion) in every_format(&challenge.encode()) {
        assert!(verify_protected_act(&credential, &challenge, &assertion).is_ok(), "{}", assertion.format());
        for other in [ProtectedActChallenge { act: [0x5b; 32], ..challenge.clone() }, protected_act("elsewhere", LAPTOP),
            protected_act("in-process", SERVER)] {
            assert!(verify_protected_act(&credential, &other, &assertion).is_err(), "{}: {other:?}", assertion.format());
        }
    }
    assert!(!ProtectedActKind::CellDispatch.needs_user_verification(), "a cell dispatch takes a touch");
}

#[test]
fn a_protected_act_assertion_is_no_root_act_answer_and_back() {
    for domain in [ROOT_ACT_DOMAIN, ACT_KEY_DOMAIN] {
        assert!(!domain.starts_with(PROTECTED_ACT_DOMAIN) && !PROTECTED_ACT_DOMAIN.starts_with(domain));
    }
    let root = RootActChallenge::new(b"alice-message", [0x11; 32], RootActKind::DeviceCertificate, ALICE, LAPTOP);
    let protected = ProtectedActChallenge { act: root.payload_hash, ..protected_act("in-process", LAPTOP) };
    let act_key = ActKeyChallenge { act: root.clone(), act_key: [0x55; 32], expires_at: EXPIRES_AT };
    for (credential, assertion) in every_format(&protected.encode()) {
        assert!(verify_protected_act(&credential, &protected, &assertion).is_ok(), "the detector: {}", assertion.format());
        assert!(verify_root_act(&credential, &root, &assertion).is_err(), "a protected act's {}", assertion.format());
        let certificate = ActKeyCertificate { challenge: act_key.clone(), assertion: assertion.clone() };
        let certified = certificate.verify_certified(&credential, RootActKind::DeviceCertificate, &ALICE, b"alice-message");
        assert!(certified.is_err(), "a protected act's {} certifies no act key", assertion.format());
    }
    for encoded in [root.encode(), act_key.encode()] {
        for (credential, assertion) in every_format(&encoded) {
            assert!(verify_protected_act(&credential, &protected, &assertion).is_err(), "a root act's {}", assertion.format());
        }
    }
    let pinned = protected_act("in-process", LAPTOP);
    assert_eq!(pinned.encode().len(), 141);
    assert_eq!(hex(&pinned.hash()), "6f17d2a4c4af668e877aeed0a5400c9be4badebb91e3b12bf754b875f5f9a2ef");
}
```

An admission is answered by a security key or a passkey, in either of their
formats, and its challenge binds each of its fields. A password-wrapped key
and a platform-bound key sign the very same challenge validly, and their
answer is still no presence: `verify_admission` refuses it by name. A
security key's answer without the user-presence flag is refused too. The
domain is a prefix of no other, an admission's assertion answers no root
act or act key's challenge and theirs answer no admission, nor does an
approval credential's answer under the older `x0k.admission.v1\0` prefix.
A test pins one challenge's hash, computed apart from this code.

<a name="chunk-test-admission"></a><sub>[`src/lib.rs`](../../crates/x0k-user-credential/src/lib.rs) · `#test-admission`</sub>

```rust {#test-admission}
fn admission(acting_node: [u8; 32]) -> AdmissionChallenge {
    AdmissionChallenge { manifest_hash: [0x5a; 32], request_id: [0x11; 32], genesis_did: ALICE, acting_node }
}

#[test]
fn an_admission_is_answered_by_a_security_key_and_binds_each_field() {
    let challenge = admission(LAPTOP);
    let key = TestKey::p256(1);
    let credential = key.credential(webauthn_kind());
    let answers = [webauthn_over(&key, &challenge.hash()), ctap2(&key, RP_ID, FLAG_UP, &challenge.encode())];
    for assertion in &answers {
        assert!(verify_admission(&credential, &challenge, assertion).is_ok(), "{}", assertion.format());
        for other in [
            AdmissionChallenge { manifest_hash: [0x5b; 32], ..challenge.clone() },
            AdmissionChallenge { request_id: [0x12; 32], ..challenge.clone() },
            AdmissionChallenge { genesis_did: BOB, ..challenge.clone() },
            admission(SERVER),
        ] {
            assert!(verify_admission(&credential, &other, assertion).is_err(), "{}: {other:?}", assertion.format());
        }
    }
    let untouched = ctap2(&key, RP_ID, 0, &challenge.encode());
    assert_eq!(verify_admission(&credential, &challenge, &untouched), Err(Refusal::UserPresence));
}

#[test]
fn a_password_wrapped_or_platform_answer_to_an_admission_is_no_presence() {
    let challenge = admission(LAPTOP);
    let (wrapped, enclave) = (TestKey::ed25519(4), TestKey::p256(3));
    for (credential, assertion) in [
        (wrapped.credential(CredentialKind::PasswordWrapped), raw(&wrapped, &challenge.encode())),
        (enclave.credential(platform_kind()), raw(&enclave, &challenge.encode())),
    ] {
        let kind = credential.kind().name();
        assert!(!credential.kind().shows_presence(), "{kind}");
        assert_eq!(verify_admission(&credential, &challenge, &assertion), Err(Refusal::NotPresence { kind }));
    }
    assert!(webauthn_kind().shows_presence(), "a security key's or a passkey's answer is presence");
}

#[test]
fn an_admission_assertion_answers_no_other_challenge_and_back() {
    for domain in [ROOT_ACT_DOMAIN, ACT_KEY_DOMAIN, PROTECTED_ACT_DOMAIN, b"x0k.admission.v1\0".as_slice()] {
        assert!(!domain.starts_with(ADMISSION_CHALLENGE_DOMAIN) && !ADMISSION_CHALLENGE_DOMAIN.starts_with(domain));
    }
    let challenge = admission(LAPTOP);
    let root = RootActChallenge::new(b"alice-tablet", [0x11; 32], RootActKind::DeviceCertificate, ALICE, LAPTOP);
    let act_key = ActKeyChallenge { act: root.clone(), act_key: [0x55; 32], expires_at: EXPIRES_AT };
    let key = TestKey::p256(1);
    let credential = key.credential(webauthn_kind());
    for assertion in [webauthn_over(&key, &challenge.hash()), ctap2(&key, RP_ID, FLAG_UP, &challenge.encode())] {
        assert!(verify_root_act(&credential, &root, &assertion).is_err(), "an admission's {}", assertion.format());
        let certificate = ActKeyCertificate { challenge: act_key.clone(), assertion: assertion.clone() };
        assert!(certificate.verify_certified(&credential, RootActKind::DeviceCertificate, &ALICE, b"alice-tablet").is_err());
    }
    let older = [b"x0k.admission.v1\0".as_slice(), &challenge.hash()].concat();
    for encoded in [root.encode(), act_key.encode(), older] {
        let assertion = ctap2(&key, RP_ID, FLAG_UP, &encoded);
        assert!(verify_admission(&credential, &challenge, &assertion).is_err(), "another challenge's answer");
    }
    assert_eq!(challenge.encode().len(), 157);
    assert_eq!(hex(&challenge.hash()), "1b3eb56a0aab1ac98f647849d8b3a37457a5fdc885ee1a1a68f1a8ca516e8356");
}

#[test]
fn pq_and_es384_credentials_encode_v2_and_verify_assertions() {
    use ed25519_dalek::Signer as _;
    use libcrux_ml_dsa::ml_dsa_65;

    let challenge = device_certificate(b"pq-credential-act", ALICE);
    let encoded = challenge.encode();

    // ES384 PlatformBound
    let p384_sk = p384::ecdsa::SigningKey::from_slice(&[0x33; 48]).unwrap();
    let p384_pk_uncompressed = p384_sk.verifying_key().to_encoded_point(false).as_bytes().to_vec();
    let p384_pk_compressed = p384_sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
    assert_eq!(p384_pk_uncompressed.len(), 97);
    let es384_cred = UserCredential::new(platform_kind(), CredentialAlgorithm::Es384, &p384_pk_compressed).unwrap();
    assert_eq!(es384_cred.public_key(), p384_pk_uncompressed.as_slice());
    let es384_bytes = es384_cred.encode();
    assert!(es384_bytes.starts_with(CREDENTIAL_DOMAIN_V2));
    assert_eq!(UserCredential::decode(&es384_bytes).unwrap(), es384_cred);

    let p384_sig: p384::ecdsa::Signature = p384_sk.sign(&encoded);
    let p384_assertion = CredentialAssertion::P384 { signature: p384_sig.to_der().as_bytes().to_vec() };
    assert_eq!(CredentialAssertion::decode(&p384_assertion.encode()).unwrap(), p384_assertion);
    assert_eq!(verify_root_act(&es384_cred, &challenge, &p384_assertion).unwrap(), AssertionFlags::NOT_CARRIED);

    // ML-DSA-65 PasswordWrapped
    let pq_kp = ml_dsa_65::generate_key_pair([0x45; 32]);
    let pq_pk_bytes = *pq_kp.verification_key.as_ref();
    let pq_cred = UserCredential::new(
        CredentialKind::PasswordWrapped,
        CredentialAlgorithm::MlDsa65,
        &pq_pk_bytes,
    )
    .unwrap();
    assert!(pq_cred.encode().starts_with(CREDENTIAL_DOMAIN_V2));
    assert_eq!(UserCredential::decode(&pq_cred.encode()).unwrap(), pq_cred);
    let pq_sig = ml_dsa_65::sign(&pq_kp.signing_key, &encoded, &[], [0x11; 32])
        .unwrap()
        .as_slice()
        .to_vec();
    // Pre-swap FIPS 204 golden digests: UserCredential v2 public key and
    // CredentialAssertion signature bytes are invariant across ML-DSA-65 backends.
    assert_eq!(hex(Sha256::digest(&encoded).as_slice()), "58f0ab5075d3372cabc7998b43cb3d70526bf58f6d37325b185c827bd5c12d97");
    assert_eq!(hex(Sha256::digest(&pq_pk_bytes).as_slice()), "1086381f06bd0ab3f96f765d497344e68244c7b541688d24da11bb4f7172fa3e");
    assert_eq!(hex(Sha256::digest(&pq_sig).as_slice()), "a3747db9d3e8ed721dd3b77cd93048ac968bbe707120b29987e63de2320f62bf");
    let pq_assertion = CredentialAssertion::MlDsa65 { signature: pq_sig.clone() };
    assert_eq!(CredentialAssertion::decode(&pq_assertion.encode()).unwrap(), pq_assertion);
    assert_eq!(verify_root_act(&pq_cred, &challenge, &pq_assertion).unwrap(), AssertionFlags::NOT_CARRIED);

    let mut bad_pq_sig = pq_sig.clone();
    bad_pq_sig[0] ^= 0x01;
    assert_eq!(
        verify_root_act(&pq_cred, &challenge, &CredentialAssertion::MlDsa65 { signature: bad_pq_sig }),
        Err(Refusal::Signature)
    );

    // Malformed ML-DSA-65 hint encodings (count > omega=55, non-monotonic indices) and wrong lengths must fail closed.
    let mut overflow_hint = pq_sig.clone();
    let sig_len = ml_dsa_65::MLDSA65Signature::len();
    overflow_hint[sig_len - 1] = 200;
    assert_eq!(
        verify_root_act(&pq_cred, &challenge, &CredentialAssertion::MlDsa65 { signature: overflow_hint }),
        Err(Refusal::Signature)
    );
    let mut non_mono_hint = pq_sig.clone();
    let h_start = sig_len - (55 + 6);
    non_mono_hint[h_start] = 5;
    non_mono_hint[h_start + 1] = 3;
    non_mono_hint[sig_len - 6] = 2;
    assert_eq!(
        verify_root_act(&pq_cred, &challenge, &CredentialAssertion::MlDsa65 { signature: non_mono_hint }),
        Err(Refusal::Signature)
    );
    assert_eq!(
        verify_root_act(&pq_cred, &challenge, &CredentialAssertion::MlDsa65 { signature: pq_sig[..sig_len - 1].to_vec() }),
        Err(Refusal::SignatureEncoding)
    );

    // Hybrid Ed25519 + ML-DSA-65 PasswordWrapped
    let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x66; 32]);
    let mut hybrid_pk = Vec::with_capacity(32 + ml_dsa_65::MLDSA65VerificationKey::len());
    hybrid_pk.extend_from_slice(ed_sk.verifying_key().as_bytes());
    hybrid_pk.extend_from_slice(&pq_pk_bytes);
    let hybrid_cred = UserCredential::new(
        CredentialKind::PasswordWrapped,
        CredentialAlgorithm::HybridEd25519MlDsa65,
        &hybrid_pk,
    )
    .unwrap();
    assert_eq!(UserCredential::decode(&hybrid_cred.encode()).unwrap(), hybrid_cred);

    let ed_sig = ed_sk.sign(&encoded).to_bytes();
    let hybrid_assertion = CredentialAssertion::HybridEd25519MlDsa65 {
        ed25519_signature: ed_sig,
        ml_dsa_65_signature: pq_sig.clone(),
    };
    assert_eq!(CredentialAssertion::decode(&hybrid_assertion.encode()).unwrap(), hybrid_assertion);
    assert_eq!(verify_root_act(&hybrid_cred, &challenge, &hybrid_assertion).unwrap(), AssertionFlags::NOT_CARRIED);

    // Corrupting EITHER half of hybrid must fail closed
    let mut bad_ed = ed_sig;
    bad_ed[0] ^= 0x80;
    assert_eq!(
        verify_root_act(
            &hybrid_cred,
            &challenge,
            &CredentialAssertion::HybridEd25519MlDsa65 {
                ed25519_signature: bad_ed,
                ml_dsa_65_signature: pq_sig.clone(),
            }
        ),
        Err(Refusal::Signature)
    );
    let mut bad_pq = pq_sig;
    bad_pq[10] ^= 0x40;
    assert_eq!(
        verify_root_act(
            &hybrid_cred,
            &challenge,
            &CredentialAssertion::HybridEd25519MlDsa65 {
                ed25519_signature: ed_sig,
                ml_dsa_65_signature: bad_pq,
            }
        ),
        Err(Refusal::Signature)
    );
}

```

What is hard here is not the signature math but the binding. Each field of
the challenge exists because an assertion without it could be replayed
somewhere it was not meant: another act, another request, another
identity, another kind, another acting node. The tests show each one
refused by name.

Some things stay open. The verifier reads no signature counter, so it
cannot see a cloned authenticator. Synced passkeys wait on the
relying-party domain the operator has not chosen; until then the
backup-eligible flag is reported for a later slice to refuse. Registering
and revoking a credential take user verification (`architecture:identity`
§5); the key history reads that from the flags reported here and from the
credential's kind (`implementation:identity/key-history-credentials`), and
so does the acting node (`implementation:approver/credential-answer`). An
assertion has its canonical encoding, and the approver's answer that
carries it names the request and the credential. An act-key certificate
has no wire encoding yet: the slice that answers a capability grant with a
credential gives it one.
