# key history credentials — a person's user credentials are root keys of their key history, and a revocation ends one at its place in the causal order

```turtle folio:document
implementation:identity\/key-history-credentials a x0k:Implementation ;
    x0k:status "draft" ;
    x0k:summary "A credential fact registers or revokes one user credential as a root key of the owner's key history: a root act approved by a registered credential's assertion with user verification, or by an operating root, naming the credential facts and the other root acts it causally follows, successions among them; the one order-insensitive fold that places the facts in causal order, judges each at its place, applies the remover rule (a revoked key's concurrent revocations and registrations are void unless aimed at a key that revoked it), cascades through voided registrations, takes the credentials an accepted succession installs as root keys beside the operating root, cuts a retired operating root and a credential a succession retires off at the first notice of the retirement, refuses a second registration of a key fingerprint, fails closed while facts wait, and answers which keys are root at a frontier, whether an act survived, and what a revocation keeps." ;
    x0k:concerns "identity", "keys", "revocation", "authorization", "security" ;
    x0k:cites implementation:identity\/user-credential,
        implementation:trust-mesh\/owner-devices-by-certificate ;
    x0k:implements architecture:identity ;
    folio:tangleCrate "crates/x0k-identity-types" ;
    folio:tangleRoot "src/credential_fact.rs" .
```

`architecture:identity` §2 makes the root keys of an identity the person's
own user credentials: a security key, a Secure Enclave key under Touch ID,
a password-wrapped key. Each is registered in the key history, each signs
with equal standing, and the operating root stands beside them as the
interim root key until a later succession retires it. The epoch-1
succession, which the owner signs with the rotation root, installs the
first credential beside the operating root. §3 says a succession names the
root keys it retires and installs, and that registering or revoking one
credential afterwards is a key-history fact a registered credential signs,
inside an epoch. §4 says how one ends:

> Revoking a root key voids every act that key signed which does not
> causally precede the revocation. The revocation names the frontier of
> acts it follows: an act of that key inside the frontier stands, and an act
> concurrent with the revocation or after it is void, whatever time it
> states.

This chapter is that fact and that rule. `x0k-user-credential`
(`implementation:identity/user-credential`) answers whether a credential
signed an act. This module answers the question that crate leaves to the
key history: was that credential a root key at the act's place, and did
the act survive every revocation since?

The carried example is Alice again. Her epoch-1 succession, signed with her
phrase, installs her YubiKey beside the operating root. The YubiKey
registers a password-wrapped backup. Later she loses the YubiKey, and the
backup revokes it from her phone.

The module sits behind `x0k-entry-types`' `credentials` feature, which is
off by default. WebAssembly guests link `x0k-entry-types`, and they must
stay free of `getrandom`. This module needs `x0k-user-credential`, whose
`p256` brings `ecdsa`. `ecdsa` turns on `signature`'s `rand_core`, and
`signature`'s `std` is already on through `ed25519-dalek`. Together they
pull `getrandom`, which refuses `wasm32-unknown-unknown` without a `js`
backend, and the guests take none. So only the native crates that fold or
read credential facts turn the feature on: `x0k-system-projection` for the
owner registry, and `x0k-network` for the owner's standing. Without it,
`KeyHistory` holds successions only, as it did before credentials. The
crate's own credential tests run with the feature on
(`cargo nextest run -p x0k-entry-types --features credentials`).

## The fact

A credential fact has a body and an approval. The body is what is signed:

- the owner's genesis DID, so a fact counts for one identity only;
- the change, `Register` with the credential or `Revoke` with a key
  fingerprint;
- the approver, the operating root by its key or a credential by its key
  fingerprint;
- the acting node's nonce for this act and its device key, as every root
  act's challenge names them;
- its **parents**, the credential facts it causally follows;
- its **acts**, the other root acts of the owner it causally follows: device
  certificates, grants, whatever the slices that write them name by a
  32-byte id.

The approval is the operating root's Ed25519 signature or a credential's
assertion, over the root act's challenge for the body. The challenge's
payload is the body's canonical bytes, its kind is
`CredentialRegistration` or `CredentialRevocation`, and the fact's id is
the SHA-256 of the body, which is the payload hash the approval covers. So
the id names the request and the credential and never the signature
bytes: a second copy with another valid signature is the same fact.

The nonce is 32 bytes the acting node chooses for the act, at random. It is
not the approver's request id: that id hashes the whole request, the
payload among its bytes, and a credential registration's payload is this
body, so a body holding its own request's id is a fixed point nobody can
build. The body names everything its approval covers, and a verifier that
holds only the fact checks it. The approver asks a root key for exactly
this approval: a credential answers the body's own challenge, and the
operating root signs that challenge's encoding
(`implementation:approver/credential-answer`), so an answer to the request
is the fact's approval as it stands.

The parents make causal order computable. A fact follows its parents and
everything they follow; two facts neither of which follows the other are
concurrent. The acts list carries the same order out to acts that are not
credential facts: a revocation keeps exactly the acts its causal past
names.

<a name="chunk-fact"></a><sub>[`src/credential_fact.rs`](../../crates/x0k-identity-types/src/credential_fact.rs) · `#fact`</sub>

```rust {#fact}
//! Credential facts: a person's user credentials registered and revoked as
//! root keys of their key history, and the fold that says which keys are
//! root at a place in it
//! (`implementation/identity/key-history-credentials.md`).

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use x0k_user_credential::verify_root_act;
pub use x0k_user_credential::{
    AssertionFlags, CredentialAlgorithm, CredentialAssertion, CredentialKind, GenesisDid, KeyFingerprint,
    RootActChallenge, RootActKind, UserCredential,
};

use super::crypto_upgrade::{SignatureSuite, UpgradeHistory};
use super::succession::{KeyHistory, RootChange, SuccessionFact};

/// The cryptographic signature suite a credential algorithm maps to for
/// in-protocol suite retirement (`architecture:identity` §7).
pub fn credential_algorithm_suite(algorithm: CredentialAlgorithm) -> SignatureSuite {
    match algorithm {
        CredentialAlgorithm::Es256 => SignatureSuite::Es256,
        CredentialAlgorithm::EdDsa => SignatureSuite::Ed25519,
        CredentialAlgorithm::Es384 => SignatureSuite::Es384,
        CredentialAlgorithm::MlDsa65 => SignatureSuite::MlDsa65,
        CredentialAlgorithm::HybridEd25519MlDsa65 => SignatureSuite::HybridEd25519MlDsa65,
    }
}

/// The domain a credential fact's bytes open with.
pub const CREDENTIAL_FACT_DOMAIN: &[u8] = b"x0k.credential-fact.v1\0";

/// The most credential facts one fact names as its parents.
pub const MAX_PARENTS: usize = 256;

/// The most other root acts one fact names as causally before it.
pub const MAX_ACTS: usize = 4096;

/// The longest encoded credential fact.
pub const MAX_FACT_LEN: usize = 256 * 1024;

/// A credential fact's name: the SHA-256 of its body, which is the payload
/// hash its approval signs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CredentialFactId(pub [u8; 32]);

/// A root act of the owner that is not a credential fact, by the 32-byte id
/// the slice that writes it gives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ActId(pub [u8; 32]);

/// The domain an act id's hash opens with.
pub const ACT_ID_DOMAIN: &[u8] = b"x0k.act-id.v1\0";

impl ActId {
    /// The id of an act of kind `kind` whose canonical bytes are `bytes`:
    /// the SHA-256 of [`ACT_ID_DOMAIN`], the kind's length and name, and the
    /// bytes, so acts of two kinds never share an id.
    pub fn tagged(kind: &str, bytes: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(ACT_ID_DOMAIN);
        hasher.update([kind.len() as u8]);
        hasher.update(kind.as_bytes());
        hasher.update(bytes);
        ActId(hasher.finalize().into())
    }

    /// A succession's id. A credential fact names it among its acts to say
    /// it follows that succession.
    pub fn of_succession(succession: &SuccessionFact) -> Self {
        Self::tagged("succession", &succession.encode())
    }
}

/// A set of credential facts read as a place in the key history: they and
/// everything they causally follow.
pub type Frontier = BTreeSet<CredentialFactId>;

/// What a credential fact changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialChange {
    /// Install a credential as a root key.
    Register(UserCredential),
    /// End the root key with this fingerprint, under whatever kind it was
    /// registered, and every later registration of it.
    Revoke(KeyFingerprint),
}

impl CredentialChange {
    /// The root act this change is.
    pub fn kind(&self) -> RootActKind {
        match self {
            Self::Register(_) => RootActKind::CredentialRegistration,
            Self::Revoke(_) => RootActKind::CredentialRevocation,
        }
    }

    /// The key fingerprint the change names.
    pub fn fingerprint(&self) -> KeyFingerprint {
        match self {
            Self::Register(credential) => credential.key_fingerprint(),
            Self::Revoke(fingerprint) => *fingerprint,
        }
    }
}

/// The root key that approves a credential fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Approver {
    /// The interim operating root, by its Ed25519 public key.
    OperatingRoot([u8; 32]),
    /// A registered credential, by its key fingerprint.
    Credential(KeyFingerprint),
}

impl Approver {
    /// The approving key's fingerprint; the operating root's is that of its
    /// Ed25519 key.
    pub fn fingerprint(&self) -> KeyFingerprint {
        match self {
            Self::OperatingRoot(key) => KeyFingerprint::of_public_key(key),
            Self::Credential(fingerprint) => *fingerprint,
        }
    }
}

/// What a credential fact signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialBody {
    pub genesis_did: GenesisDid,
    pub change: CredentialChange,
    pub approver: Approver,
    /// The acting node's nonce for this act.
    pub request_id: [u8; 32],
    /// The device key of the node that filed the request and writes the fact.
    pub acting_node: [u8; 32],
    /// The credential facts this one causally follows.
    pub parents: Frontier,
    /// The other root acts this one causally follows.
    pub acts: BTreeSet<ActId>,
}

/// A credential fact's approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    /// The operating root's Ed25519 signature over the challenge's encoding.
    OperatingRoot([u8; 64]),
    /// A registered credential's assertion over the challenge.
    Credential(CredentialAssertion),
}

/// One registration or revocation, as an entry's payload carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialFact {
    pub body: CredentialBody,
    pub approval: Approval,
}
```

### Its bytes

The encoding is fixed-order. It opens with the domain
`x0k.credential-fact.v1\0`, then the change's tag, so a reader that knows
neither a later version nor a later change refuses the bytes and drops the
fact rather than misreading it. Every variable field carries a four-byte
length. The parents and the acts are written in ascending order, each once,
and the decoder refuses any other order, so each fact has one encoding. A
succession payload opens with `x0k-succession:v1` (a fixed 195 bytes) or
`x0k-succession:v2`; no credential fact decodes as one, and no succession
decodes as a credential fact. A body decodes on its own, by the same reader stopped before the
approval: it is the payload of the request that asks a root key to approve
it, read before any approval exists.

<a name="chunk-encoding"></a><sub>[`src/credential_fact.rs`](../../crates/x0k-identity-types/src/credential_fact.rs) · `#encoding`</sub>

```rust {#encoding}

impl CredentialBody {
    /// The canonical bytes: the domain, the change's tag, the genesis DID as
    /// `did:key` prefixes it, the request id, the acting node, the approver,
    /// the parents and the acts in ascending order, then the change.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = CREDENTIAL_FACT_DOMAIN.to_vec();
        out.push(match self.change {
            CredentialChange::Register(_) => 1,
            CredentialChange::Revoke(_) => 2,
        });
        match self.genesis_did {
            GenesisDid::Ed25519(key) => {
                out.extend_from_slice(&[0xed, 0x01]);
                out.extend_from_slice(&key);
            }
        }
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.acting_node);
        match self.approver {
            Approver::OperatingRoot(key) => {
                out.push(1);
                out.extend_from_slice(&key);
            }
            Approver::Credential(fingerprint) => {
                out.push(2);
                out.extend_from_slice(&fingerprint.0);
            }
        }
        put_count(&mut out, self.parents.len());
        for parent in &self.parents {
            out.extend_from_slice(&parent.0);
        }
        put_count(&mut out, self.acts.len());
        for act in &self.acts {
            out.extend_from_slice(&act.0);
        }
        match &self.change {
            CredentialChange::Register(credential) => put_sized(&mut out, &credential.encode()),
            CredentialChange::Revoke(fingerprint) => out.extend_from_slice(&fingerprint.0),
        }
        out
    }

    /// The fact's id: the SHA-256 of [`CredentialBody::encode`].
    pub fn id(&self) -> CredentialFactId {
        CredentialFactId(Sha256::digest(self.encode()).into())
    }

    /// The root act's challenge the approval signs: the body's bytes as its
    /// payload, so its payload hash is the fact's id.
    pub fn challenge(&self) -> RootActChallenge {
        RootActChallenge::new(&self.encode(), self.request_id, self.change.kind(), self.genesis_did, self.acting_node)
    }

    /// Whether the body names no more parents and acts than a fact may.
    pub fn within_bounds(&self) -> bool {
        self.parents.len() <= MAX_PARENTS && self.acts.len() <= MAX_ACTS
    }

    /// The body whose canonical bytes are `bytes`, and nothing else: a
    /// request's payload, before any approval exists. Decoding does not
    /// verify.
    pub fn decode(bytes: &[u8]) -> Result<Self, CredentialFactError> {
        if bytes.len() > MAX_FACT_LEN {
            return Err(CredentialFactError::TooLong);
        }
        let mut reader = Reader(bytes);
        let body = reader.body()?;
        if !reader.0.is_empty() {
            return Err(CredentialFactError::Trailing);
        }
        if body.encode() != bytes {
            return Err(CredentialFactError::NotCanonical);
        }
        Ok(body)
    }
}

impl CredentialFact {
    /// The operating root approves `body`, which names it as its approver.
    pub fn signed_by_operating_root(body: CredentialBody, operating_root: &SigningKey) -> Self {
        let signature = operating_root.sign(&body.challenge().encode()).to_bytes();
        Self { body, approval: Approval::OperatingRoot(signature) }
    }

    /// A credential's assertion over `body`'s challenge approves it.
    pub fn asserted(body: CredentialBody, assertion: CredentialAssertion) -> Self {
        Self { body, approval: Approval::Credential(assertion) }
    }

    pub fn id(&self) -> CredentialFactId {
        self.body.id()
    }

    /// The payload bytes: the body's, then the approval's tag and fields.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body.encode();
        match &self.approval {
            Approval::OperatingRoot(signature) => {
                out.push(1);
                out.extend_from_slice(signature);
            }
            Approval::Credential(assertion) => {
                out.push(2);
                put_assertion(&mut out, assertion);
            }
        }
        out
    }

    /// The fact whose canonical bytes are `bytes`, and nothing else. Decoding
    /// does not verify; the fold does.
    pub fn decode(bytes: &[u8]) -> Result<Self, CredentialFactError> {
        if bytes.len() > MAX_FACT_LEN {
            return Err(CredentialFactError::TooLong);
        }
        let mut reader = Reader(bytes);
        let fact = reader.fact()?;
        if !reader.0.is_empty() {
            return Err(CredentialFactError::Trailing);
        }
        if fact.encode() != bytes {
            return Err(CredentialFactError::NotCanonical);
        }
        Ok(fact)
    }
}

fn put_count(out: &mut Vec<u8>, length: usize) {
    out.extend_from_slice(&(length as u32).to_be_bytes());
}

fn put_sized(out: &mut Vec<u8>, bytes: &[u8]) {
    put_count(out, bytes.len());
    out.extend_from_slice(bytes);
}

fn put_assertion(out: &mut Vec<u8>, assertion: &CredentialAssertion) {
    match assertion {
        CredentialAssertion::Webauthn { authenticator_data, client_data_json, signature } => {
            out.push(1);
            put_sized(out, authenticator_data);
            put_sized(out, client_data_json);
            put_sized(out, signature);
        }
        CredentialAssertion::Ctap2 { authenticator_data, signature } => {
            out.push(2);
            put_sized(out, authenticator_data);
            put_sized(out, signature);
        }
        CredentialAssertion::P256 { signature } => {
            out.push(3);
            put_sized(out, signature);
        }
        CredentialAssertion::Ed25519 { signature } => {
            out.push(4);
            out.extend_from_slice(signature);
        }
        CredentialAssertion::P384 { signature } => {
            out.push(5);
            put_sized(out, signature);
        }
        CredentialAssertion::MlDsa65 { signature } => {
            out.push(6);
            put_sized(out, signature);
        }
        CredentialAssertion::HybridEd25519MlDsa65 { ed25519_signature, ml_dsa_65_signature } => {
            out.push(7);
            out.extend_from_slice(ed25519_signature);
            put_sized(out, ml_dsa_65_signature);
        }
    }
}

/// Why bytes are not a credential fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialFactError {
    #[error("a credential fact is at most {MAX_FACT_LEN} bytes")]
    TooLong,
    #[error("the bytes do not open with the x0k.credential-fact.v1 domain")]
    Domain,
    #[error("the fact names an unknown change, DID type, approver, approval or assertion format")]
    UnknownTag,
    #[error("the fact names more than {MAX_PARENTS} parents or {MAX_ACTS} acts, or names them out of order")]
    Frontier,
    #[error("the registered credential does not decode")]
    Credential,
    #[error("the approval is not of its approver's kind")]
    ApprovalMismatch,
    #[error("the bytes end inside a field")]
    Truncated,
    #[error("bytes follow the fact")]
    Trailing,
    #[error("the bytes are not the fact's canonical encoding")]
    NotCanonical,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], CredentialFactError> {
        if self.0.len() < length {
            return Err(CredentialFactError::Truncated);
        }
        let (head, rest) = self.0.split_at(length);
        self.0 = rest;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, CredentialFactError> {
        Ok(self.take(1)?[0])
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], CredentialFactError> {
        let mut array = [0u8; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    fn length(&mut self) -> Result<usize, CredentialFactError> {
        Ok(u32::from_be_bytes(self.array()?) as usize)
    }

    fn bytes(&mut self) -> Result<&'a [u8], CredentialFactError> {
        let length = self.length()?;
        self.take(length)
    }

    fn ids(&mut self, most: usize) -> Result<Vec<[u8; 32]>, CredentialFactError> {
        let count = self.length()?;
        if count > most {
            return Err(CredentialFactError::Frontier);
        }
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            ids.push(self.array()?);
        }
        if !ids.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(CredentialFactError::Frontier);
        }
        Ok(ids)
    }

    fn body(&mut self) -> Result<CredentialBody, CredentialFactError> {
        if self.take(CREDENTIAL_FACT_DOMAIN.len())? != CREDENTIAL_FACT_DOMAIN {
            return Err(CredentialFactError::Domain);
        }
        let change_tag = self.byte()?;
        if !matches!(change_tag, 1 | 2) {
            return Err(CredentialFactError::UnknownTag);
        }
        if self.take(2)? != &[0xed_u8, 0x01][..] {
            return Err(CredentialFactError::UnknownTag);
        }
        let genesis_did = GenesisDid::Ed25519(self.array()?);
        let request_id = self.array()?;
        let acting_node = self.array()?;
        let approver = match self.byte()? {
            1 => Approver::OperatingRoot(self.array()?),
            2 => Approver::Credential(KeyFingerprint(self.array()?)),
            _ => return Err(CredentialFactError::UnknownTag),
        };
        let parents = self.ids(MAX_PARENTS)?.into_iter().map(CredentialFactId).collect();
        let acts = self.ids(MAX_ACTS)?.into_iter().map(ActId).collect();
        let change = if change_tag == 1 {
            let credential = UserCredential::decode(self.bytes()?).map_err(|_| CredentialFactError::Credential)?;
            CredentialChange::Register(credential)
        } else {
            CredentialChange::Revoke(KeyFingerprint(self.array()?))
        };
        Ok(CredentialBody { genesis_did, change, approver, request_id, acting_node, parents, acts })
    }

    fn fact(&mut self) -> Result<CredentialFact, CredentialFactError> {
        let body = self.body()?;
        let approval = match (self.byte()?, body.approver) {
            (1, Approver::OperatingRoot(_)) => Approval::OperatingRoot(self.array()?),
            (2, Approver::Credential(_)) => Approval::Credential(self.assertion()?),
            (1 | 2, _) => return Err(CredentialFactError::ApprovalMismatch),
            _ => return Err(CredentialFactError::UnknownTag),
        };
        Ok(CredentialFact { body, approval })
    }

    fn assertion(&mut self) -> Result<CredentialAssertion, CredentialFactError> {
        Ok(match self.byte()? {
            1 => CredentialAssertion::Webauthn {
                authenticator_data: self.bytes()?.to_vec(),
                client_data_json: self.bytes()?.to_vec(),
                signature: self.bytes()?.to_vec(),
            },
            2 => CredentialAssertion::Ctap2 { authenticator_data: self.bytes()?.to_vec(), signature: self.bytes()?.to_vec() },
            3 => CredentialAssertion::P256 { signature: self.bytes()?.to_vec() },
            4 => CredentialAssertion::Ed25519 { signature: self.array()? },
            5 => CredentialAssertion::P384 { signature: self.bytes()?.to_vec() },
            6 => CredentialAssertion::MlDsa65 { signature: self.bytes()?.to_vec() },
            7 => CredentialAssertion::HybridEd25519MlDsa65 {
                ed25519_signature: self.array()?,
                ml_dsa_65_signature: self.bytes()?.to_vec(),
            },
            _ => return Err(CredentialFactError::UnknownTag),
        })
    }
}
```

### Its approval, and user verification

`architecture:identity` §5: registering or revoking a credential takes the
approving credential's user verification, a PIN or a biometric, and a
touch alone is refused. The act carries the requirement:
`RootActKind::needs_user_verification` is true for exactly these two kinds,
so the check below reads it from the challenge it verifies. A FIDO2
assertion shows verification by its flag. A password-wrapped key shows it
by knowledge, because its signature exists only after the person typed the
password to unwrap it. The operating root's Ed25519 signature counts as the
interim root's, as `approver` §8 has it sign every root kind. A raw
platform-bound credential, a key kept on one device, answers no act that
widens what the owner trusts: nothing attests its hardware, which may be a
plain software key (`architecture:service-authorization` §10), and its
signature carries no flag a verifier reads, so it answers everyday acts
only, and the acting node refuses its answer to any act asked now
(`implementation:approver/credential-answer`). A FIDO2 assertion without
its flag, a touch alone, counts for neither act.

The fold judges every fact it holds by today's tier, so the rule reaches
facts made before it, in two directions. A widening a platform key
approved (a credential's registration here, a device's certification in
`implementation:identity/device-acts-by-credential`) does not stand: it is
refused, whenever it was made. A revocation (a credential's here, a
device's there) approved by any credential the owner registered keeps
applying, a platform key's included: a revocation only narrows, and
refusing one would reopen what the owner closed. A platform key the owner
never registered approves nothing, a revocation included. No production
fact was approved by a platform key before this rule: no shipped signer
made a platform key's answer to a root act.

<a name="chunk-approval"></a><sub>[`src/credential_fact.rs`](../../crates/x0k-identity-types/src/credential_fact.rs) · `#approval`</sub>

```rust {#approval}

impl CredentialFact {
    /// Whether the approval is the approver's over this fact's challenge,
    /// with the user verification the challenge's kind needs. `credential`
    /// is the credential the approver's fingerprint names at the fact's
    /// place; the operating root needs none.
    pub fn approval_holds(&self, credential: Option<&UserCredential>) -> bool {
        let challenge = self.body.challenge();
        match (&self.body.approver, &self.approval) {
            (Approver::OperatingRoot(key), Approval::OperatingRoot(signature)) => VerifyingKey::from_bytes(key)
                .is_ok_and(|key| key.verify_strict(&challenge.encode(), &Signature::from_bytes(signature)).is_ok()),
            (Approver::Credential(fingerprint), Approval::Credential(assertion)) => credential
                .filter(|credential| credential.key_fingerprint() == *fingerprint)
                .is_some_and(|credential| {
                    verify_root_act(credential, &challenge, assertion)
                        .is_ok_and(|flags| user_verified_for(challenge.kind, credential, flags))
                }),
            _ => false,
        }
    }
}

/// Whether an assertion by `credential` whose flags were `flags` answers
/// `kind` with the user verification it needs, as the key history judges
/// a fact it holds: a raw platform-bound key answers a revocation, which
/// only narrows, and no widening; a password-wrapped key always shows
/// verification, by knowledge; and a passkey or a security key shows it by
/// the authenticator's user-verification flag where the kind needs it.
pub fn user_verified_for(kind: RootActKind, credential: &UserCredential, flags: AssertionFlags) -> bool {
    match credential.kind() {
        CredentialKind::PlatformBound { .. } => {
            matches!(kind, RootActKind::CredentialRevocation | RootActKind::DeviceRevocation)
        }
        CredentialKind::PasswordWrapped => true,
        CredentialKind::Webauthn { .. } => !kind.needs_user_verification() || flags.user_verified == Some(true),
    }
}
```

## The fold

`KeyHistory::with_credentials` folds the credential facts held into the
history its successions made. It is a pure function of the fact set: the
facts are grouped by id, placed in causal order, and every judgement reads
a fact's causal past or the whole set, never the order the facts arrived
in. No rule reads a clock or a signed time. Two nodes holding the same facts
reach the same history; a node that has not yet seen a fact is behind, and
a fact whose parents it has not seen waits.

A fact's causal past is reached through authorized facts only. A parent
that was never authorized adds nothing to the past of the facts that name
it, so a writer that floods unauthorized facts cannot grow anyone's past.

### At its place

A fact is *authorized* when its approval holds and its approver was a root
key in the history made of its causal past alone. This is the "at the
entry's place in the key history" rule of §3. It is well-founded: a fact's
past is fixed by the ids it names, so nothing that arrives later changes
whether it was authorized. A registration of a key the succession history
names, the rotation root, any operating root or a credential a succession
installed, is never authorized, so the operating root never becomes one
credential among the others. Nor does a credential become an operating
root: an approver names its class, and a fact approved in the operating
root's form counts only when its key is an operating root. An installed or
registered key approves only as a credential, through the assertion its
installed or registered bytes verify, even when it is an Ed25519 key whose
plain signature would verify.

### In the whole set

The whole set is judged in three passes, each over the facts in placement
order. No pass reads a result of a later one, so the judgement has no
circularity and needs no fixpoint.

1. **Registrations.** A registration approved by key A stands when it
   causally precedes every authorized revocation of A, and A's own
   registration stands at the registration's place (or A is an operating
   root or a credential a succession installed). The second clause is the cascade: a key whose registration a
   revocation voided registers nothing that stands, however early its own
   facts were.
2. **Revocations, by the remover rule.** The operator chose it for
   credentials as for group membership:

   > A revoked credential can still sign revocations of your other keys by
   > citing an old point in the history. For group membership you chose "a
   > removed person can only hit their remover". Apply the same rule to
   > credentials? **Same rule.** Revoking a credential voids its concurrent
   > revocations and registrations, except a revocation aimed at the key
   > that revoked it. A thief's credential dies without taking your other
   > keys with it; at most it can hit back at the one key that revoked it.

   A revocation approved by A applies when A's registration stands at its
   place, and it causally precedes every authorized revocation of A whose
   own approver's registration stands, unless its target is the approver of
   one of those revocations. A revocation by a key whose registration fell
   in pass 1 counts for nothing and voids nothing, so a thief cannot
   escape the rule by registering a helper key from an old frontier.
3. **Root keys.** At a place, a credential is a root key when its
   registration stands there and no applied revocation there names it.

Two keys revoking each other both lose: each revocation targets the other's
remover. Three keys revoking each other in a ring all stay, as three members
removing each other in a ring all stay in the membership record: each
revocation is voided by a revocation of its own signer that it does not
target. Pass 1 voids a registration against every authorized revocation of
its approver, applied or not, as the operator's words say, so in a ring the
three keys' concurrent registrations fall although the keys stay.

A key fingerprint is registered once. Among the standing registrations of
one fingerprint at a place, the ones no other follows are its candidates.
When they all register byte-identical credentials, as an honest retry from
two devices does, they are one registration. When two differ, the key is
registered under neither, since choosing would read a field a signer chose.
A void registration contests nothing, so a duplicate a revoked key wrote
does not unregister the owner's key. A later registration of the same
fingerprint is a second registration and is refused. A revocation names a
fingerprint, so it ends the key under every kind and every later
registration of it.

### Retirement

The operator chose two steps: credentials are registered beside the
operating root, and a later succession retires it. Retirement must not void
what the root approved before it, and must stop what a thief holding the
retired key signs after it:

> After a planned succession retires the old operating root, a thief
> holding that old key can still register a credential by simply not citing
> the succession. How should a retired root be cut off? **Cut at first
> notice.** Retirement acts as a revocation at the point where the first
> facts naming the succession appear. Anything the old root signed before
> that stands, so credentials it registered survive ("two steps"), and
> nothing it signs later counts. No format change.

A fact *notices* a succession when its own acts name the succession's id
(`ActId::of_succession`). Noticing succession k notices every earlier one.
An act of an operating root retired by succession k counts only when it
causally precedes every authorized fact that notices k or a later
succession. The rule reaches every act of that root: its registrations, its
revocations, and the other root acts `act_survives` answers for. An
operating root that no authorized fact has noticed is still a root key, so
a writer names every succession it holds. Revocation stays separate: an
applied revocation of an operating root's fingerprint voids its acts
outside the revocation's causal past, exactly as for a credential. A
successor's installation is not tracked causally: a key the rotation root
installed is a root key wherever it signs.

### Root keys a succession installs and retires

A v2 succession (`entry::succession`) names the credentials it installs, by
their canonical bytes, and the root keys it retires, by key fingerprint, as
§3's "naming the root keys it retires and those it installs" has it. The
epoch-1 succession is one: it keeps the operating root and installs the
owner's first credential. The fold reads the installs and retires of the
accepted successions in epoch order, beside the operating roots they keep
or replace.

An installed credential is a root key wherever a root key counts. It
approves a credential fact as a registered credential does, with the user
verification §5 asks; the acting node finds it by its ref; and a chain of
registrations ends at it as at an operating root. Like a successor
operating root, it is not placed causally: it is a root key at every place,
until a revocation of it applies or a notice of its retirement cuts it.
A reader that pins no rotation root folds no v2 at all, so under it no key
is installed or retired (see "What is not here").
The epoch-1 succession carries no assertion from the key it installs: the
rotation root's signature is the owner's own act (§2), and §5's rule of
user verification binds credential facts, not successions.
<!-- inferred: the keeper seat's reading, under the operator's interim rule for decision changes, of §2's "the epoch-1 succession registers the owner's first user credential" with §5's user verification read as binding credential facts only (intent 1e11db29). -->

An install of a key the history already holds installs nothing: the
rotation root, an operating root, or a credential an earlier succession
installed or retired. Nor does an install whose bytes do not decode as a
credential. The succession is accepted and the epoch moves all the same.
An installed key outranks a credential-fact registration of the same key:
it joins the keys no credential fact registers, so such a registration is
not authorized at any place. An install undoes no revocation: an applied
revocation of the key still ends it, because revocation is monotone (§4),
so a revoked key installed again is no root key.
<!-- inferred: the keeper seat's reading, under the operator's interim rule for decision changes, of §3's "a succession naming the root keys it installs" beside §4's "revocation is monotone": a second registration is refused under any kind, at install granularity (intent 1e11db29). -->

An install of a key a credential fact already registered outranks that
registration too. The fold is recomputed from the whole set, so the
registration stops being authorized and the key's facts are judged against
the installed bytes. Byte-identical bytes leave everything the key approved
standing. Different bytes, say the same public key under another kind, void
every fact the key approved with an assertion only its registered bytes
verify, and what follows from them. Only the owner's rotation root can sign
such an install, so no thief can set it off, but it can void the owner's own
facts: the succession writer refuses to install a key a credential fact
registered with different bytes (slice 2).
<!-- inferred: the keeper seat's reading, under the operator's interim rule for decision changes, of §3's "a succession naming the root keys it installs" beside "revocation is monotone": an install re-judges a registered key's facts against its installed bytes, and the writer, not the fold, keeps an owner from voiding their own facts so (intent 1e11db29). -->

A credential a succession retires is cut at first notice, as a retired
operating root is: an act of it counts only when it causally precedes every
authorized fact that notices the retiring succession or a later one, and a
credential no authorized fact has noticed the retirement of is still a root
key. Retirement is not a refusal of the credential's registration, so what
it registered and approved before the first notice stands, as "two steps"
keeps what a retired operating root registered. A retire naming the
rotation root or an operating root retires nothing: retiring the operating
root without a successor is the reserved operation that waits on
`open-question:identity-derivations-without-operating-root`.
<!-- inferred: the keeper seat's reading, under the operator's interim rule for decision changes, of §4's "a retired operating root is cut at first notice" extended to a credential a succession retires, with the operating root's own retirement left to its reserved operation (intent 1e11db29). -->

A retire bites only once a root key writes a fact noticing the succession.
Until then the retired key keeps its authority, as a retired operating root
does. So the writer of credential facts (a later slice) writes a notice as
soon as its node accepts a succession that retires a key, and gives it
parents that exclude the retired key's acts, as `revocation_frontier` does
for a revocation: a notice whose causal past holds a thief's late fact
keeps that fact.
<!-- inferred: the keeper seat's reading, under the operator's interim rule for decision changes, of §4's "cut at first notice" for the writer of the notice: it writes one at once and leaves the retired key's acts out of its parents (intent 1e11db29). -->

A retirement is not undone by a later succession. A v2 never replaces the
operating root with the rotation root that signs it; `entry::succession`
refuses one. A replace whose successor is also among its own installs or
retires is accepted, and here those entries change nothing: the successor
is an operating root, neither installed as a credential nor retired. A
replace whose successor is a key an earlier succession retired makes it the
current key, but its retirement stands, and once a fact notices it the key
is no root key here. `entry::succession` cannot refuse either replace: the
key's fingerprint needs this fold's credential types, and a rule only some
builds apply would split the current key between them.
<!-- inferred: the keeper seat's reading, under the operator's interim rule for decision changes, of §3's succession that names the keys it retires: a retirement is final for the credential fold, and the succession fold, which every build runs, judges no fingerprint (intent 1e11db29). -->

### Bounds

The fold holds at most `MAX_CREDENTIAL_FACTS` (512) distinct facts of one
identity. Over that, it places none and answers every question about the
whole set `Behind`, so a flood fails closed instead of choosing which facts
count. The spine reader counts at most `MAX_CREDENTIAL_FACTS_PER_WRITER`
(128) facts from one writer, the least by id, so one compromised device
cannot fill the identity's bound alone. A causal past is a bitset over
placement order, the standing passes run in placement order, and an act's
place in a revocation's past is read from an index of the facts that name
each act.

<a name="chunk-fold"></a><sub>[`src/credential_fact.rs`](../../crates/x0k-identity-types/src/credential_fact.rs) · `#fold`</sub>

```rust {#fold}

/// The most distinct credential facts of one identity the fold places.
pub const MAX_CREDENTIAL_FACTS: usize = 512;

/// A set of placed facts, by their place in the fold's placement order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Places(Vec<u64>);

impl Places {
    fn insert(&mut self, place: usize) {
        let word = place / 64;
        if self.0.len() <= word {
            self.0.resize(word + 1, 0);
        }
        self.0[word] |= 1u64 << (place % 64);
    }

    fn contains(&self, place: usize) -> bool {
        self.0.get(place / 64).is_some_and(|word| word & (1u64 << (place % 64)) != 0)
    }

    fn union_with(&mut self, other: &Places) {
        if self.0.len() < other.0.len() {
            self.0.resize(other.0.len(), 0);
        }
        for (mine, theirs) in self.0.iter_mut().zip(&other.0) {
            *mine |= *theirs;
        }
    }

    fn intersects(&self, other: &Places) -> bool {
        self.0.iter().zip(&other.0).any(|(mine, theirs)| mine & theirs != 0)
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(word, bits)| {
            let bits = *bits;
            (0..64usize).filter(move |bit| bits & (1u64 << bit) != 0).map(move |bit| word * 64 + bit)
        })
    }
}

/// One placed fact.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Placed {
    id: CredentialFactId,
    body: CredentialBody,
    /// The placed facts before it, reached through authorized facts only.
    past: Places,
    /// Whether its approver was a root key at its place and its approval
    /// holds.
    authorized: bool,
    /// The latest succession epoch its own acts name; 0 for none.
    notices: u64,
}

/// What the passes found over a down-closed set of placed facts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Judgement {
    within: Places,
    /// The registrations that stand.
    registered: Places,
    /// The revocations that apply.
    revoked: Places,
}

/// The credential facts a key history holds, placed in causal order and
/// judged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CredentialFold {
    placed: Vec<Placed>,
    places: BTreeMap<CredentialFactId, usize>,
    /// Facts held whose causal past is not, or every fact over the bound.
    pending: BTreeSet<CredentialFactId>,
    /// The pending facts that could still change an answer, each with the
    /// key it would revoke; a registration revokes none.
    waiting: BTreeMap<CredentialFactId, Option<KeyFingerprint>>,
    /// The authorized registrations and revocations, by the fingerprint each
    /// names.
    registrations: BTreeMap<KeyFingerprint, Vec<usize>>,
    revocations: BTreeMap<KeyFingerprint, Vec<usize>>,
    /// The authorized facts that notice a succession, with the latest epoch
    /// each names.
    notices: Vec<(usize, u64)>,
    /// The authorized facts that name each act.
    namers: BTreeMap<ActId, Places>,
    /// The judgement over every placed fact.
    whole: Judgement,
    /// Whether more facts were held than the fold places.
    over_bound: bool,
    /// What the node that folded it holds beyond the facts it placed.
    traces: CredentialTraces,
    /// Signature suites retired by folded `CryptoUpgradeFact`s: any root key
    /// whose suite is in this set is refused as an active root key while
    /// historical causal chains that already registered successor credentials
    /// remain intact.
    retired_suites: BTreeSet<SignatureSuite>,
}

/// What the node that folded a key history holds of credential facts
/// beyond the facts it handed the fold. The reader marks it, since only the
/// reader sees the entries it could not read and the facts it did not
/// count.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CredentialTraces {
    /// A credential fact naming this identity is held, counted or not: one
    /// whose writer is no writer here, or past its writer's bound, among
    /// them.
    pub held: bool,
    /// An entry under the credential facts' path could not be read: its
    /// payload has not arrived, or does not open as a credential fact. Whose
    /// fact it is cannot be told.
    pub unread: bool,
}

/// The keys the succession history names, as the fold reads them.
struct HistoryKeys {
    /// Every operating root the history has held, by fingerprint, with the
    /// epoch of the succession that moved the current key off it, if one
    /// did. A succession that keeps the operating root retires nothing.
    operating: BTreeMap<KeyFingerprint, ([u8; 32], Option<u64>)>,
    /// The credentials accepted successions installed, by fingerprint.
    installed: BTreeMap<KeyFingerprint, UserCredential>,
    /// The root keys accepted successions retired, by fingerprint, with the
    /// epoch of the succession that retired each first.
    retired: BTreeMap<KeyFingerprint, u64>,
    /// Each accepted succession's id, with its epoch.
    successions: BTreeMap<ActId, u64>,
    /// The rotation root, every operating root and every installed
    /// credential: no credential fact registers one of these.
    reserved: BTreeSet<KeyFingerprint>,
    /// The installs and retires the accepted successions name that change
    /// nothing, kept for the fold to warn of once.
    refused: Vec<RootRefusal>,
}

/// An install or retire of an accepted succession that changes nothing.
enum RootRefusal {
    /// A retire of the rotation root or an operating root.
    Retire { epoch: u64, key: KeyFingerprint },
    /// An install of a key the history already holds.
    Install { epoch: u64, key: KeyFingerprint },
    /// An install whose bytes are no credential.
    Undecodable { epoch: u64 },
}

impl HistoryKeys {
    fn of(history: &KeyHistory) -> Self {
        let anchor = history.anchor();
        let rotation = KeyFingerprint::of_public_key(&anchor.rotation_root);
        let mut keys = Self {
            operating: BTreeMap::new(),
            installed: BTreeMap::new(),
            retired: BTreeMap::new(),
            successions: BTreeMap::new(),
            reserved: BTreeSet::new(),
            refused: Vec::new(),
        };
        keys.operating.insert(KeyFingerprint::of_public_key(&anchor.genesis_operating_root), (anchor.genesis_operating_root, None));
        for fact in history.accepted() {
            keys.successions.insert(ActId::of_succession(fact), fact.epoch);
            if let Some(predecessor) = fact.predecessor.filter(|predecessor| *predecessor != fact.successor) {
                if let Some((_, retired)) = keys.operating.get_mut(&KeyFingerprint::of_public_key(&predecessor)) {
                    *retired = Some(fact.epoch);
                }
                keys.operating.insert(KeyFingerprint::of_public_key(&fact.successor), (fact.successor, None));
            }
            if let Some(roots) = &fact.roots {
                keys.change_roots(fact.epoch, roots, &rotation);
            }
        }
        keys.reserved = keys.operating.keys().chain(keys.installed.keys()).copied().collect();
        keys.reserved.insert(rotation);
        keys
    }

    /// Apply a v2 succession's retires, then its installs. A retire of the
    /// rotation root or an operating root retires nothing; an install of a
    /// key the history already holds, or of bytes that are no credential,
    /// installs nothing. Each such entry is kept in `refused`, so a reading
    /// of the history logs nothing and the fold warns once.
    fn change_roots(&mut self, epoch: u64, roots: &RootChange, rotation: &KeyFingerprint) {
        for retire in &roots.retires {
            let fingerprint = KeyFingerprint(*retire);
            if fingerprint == *rotation || self.operating.contains_key(&fingerprint) {
                self.refused.push(RootRefusal::Retire { epoch, key: fingerprint });
                continue;
            }
            self.retired.entry(fingerprint).or_insert(epoch);
        }
        for bytes in &roots.installs {
            let Ok(credential) = UserCredential::decode(bytes) else {
                self.refused.push(RootRefusal::Undecodable { epoch });
                continue;
            };
            let fingerprint = credential.key_fingerprint();
            let held = fingerprint == *rotation
                || self.operating.contains_key(&fingerprint)
                || self.installed.contains_key(&fingerprint)
                || self.retired.contains_key(&fingerprint);
            if held {
                self.refused.push(RootRefusal::Install { epoch, key: fingerprint });
                continue;
            }
            self.installed.insert(fingerprint, credential);
        }
    }

    /// Warn of each install and retire that changed nothing, once.
    fn warn_refused(&self) {
        for refusal in &self.refused {
            match refusal {
                RootRefusal::Retire { epoch, key } => tracing::warn!(
                    event_type = "identity.succession.retire_refused",
                    epoch,
                    key = %hex::encode(key.0),
                    "a succession retires the rotation root or an operating root; it retires nothing"
                ),
                RootRefusal::Install { epoch, key } => tracing::warn!(
                    event_type = "identity.succession.install_refused",
                    epoch,
                    key = %hex::encode(key.0),
                    "a succession installs a key the history already holds; it installs nothing"
                ),
                RootRefusal::Undecodable { epoch } => tracing::warn!(
                    event_type = "identity.succession.install_refused",
                    epoch,
                    "a succession installs bytes that are no credential; it installs nothing"
                ),
            }
        }
    }

    /// Whether `approver` approves in the class its key holds here: as an
    /// operating root only an operating root does. A credential approver
    /// is judged by the credential installed or registered under its
    /// fingerprint, so its class needs no check of its own.
    fn approves_in_class(&self, approver: &Approver) -> bool {
        match approver {
            Approver::OperatingRoot(_) => self.operating.contains_key(&approver.fingerprint()),
            Approver::Credential(_) => true,
        }
    }

    /// Whether `fingerprint` is a root key no causal place bounds: an
    /// operating root or an installed credential.
    fn is_history_root(&self, fingerprint: &KeyFingerprint) -> bool {
        self.operating.contains_key(fingerprint) || self.installed.contains_key(fingerprint)
    }

    /// The epoch of the succession that retired `fingerprint`, if one did:
    /// retired it as a credential, or moved the current key off it as an
    /// operating root. A retire comes first: a later succession that makes
    /// the retired key its successor does not undo it.
    fn retired_at(&self, fingerprint: &KeyFingerprint) -> Option<u64> {
        self.retired
            .get(fingerprint)
            .copied()
            .or_else(|| self.operating.get(fingerprint).and_then(|(_, retired)| *retired))
    }
}

impl CredentialFold {
    fn fold(keys: &HistoryKeys, genesis_did: GenesisDid, facts: &[CredentialFact]) -> Self {
        let mut copies: BTreeMap<CredentialFactId, (&CredentialBody, Vec<&CredentialFact>)> = BTreeMap::new();
        for fact in facts.iter().filter(|fact| fact.body.genesis_did == genesis_did && fact.body.within_bounds()) {
            copies.entry(fact.id()).or_insert_with(|| (&fact.body, Vec::new())).1.push(fact);
        }
        let mut fold = Self::default();
        if copies.len() > MAX_CREDENTIAL_FACTS {
            tracing::warn!(
                event_type = "identity.credentials.over_bound",
                held = copies.len(),
                bound = MAX_CREDENTIAL_FACTS,
                "more credential facts than the fold places; every answer about the whole set is Behind"
            );
            fold.pending = copies.keys().copied().collect();
            fold.waiting = fold.pending.iter().map(|id| (*id, None)).collect();
            fold.over_bound = true;
            return fold;
        }
        let mut unplaced: BTreeSet<CredentialFactId> = copies.keys().copied().collect();
        loop {
            let ready: Vec<CredentialFactId> = unplaced
                .iter()
                .copied()
                .filter(|id| copies[id].0.parents.iter().all(|parent| fold.places.contains_key(parent)))
                .collect();
            if ready.is_empty() {
                break;
            }
            for id in ready {
                unplaced.remove(&id);
                let (body, held) = &copies[&id];
                fold.place(keys, id, body, held);
            }
        }
        let mut all = Places::default();
        for at in 0..fold.placed.len() {
            all.insert(at);
        }
        fold.whole = fold.judge(keys, &all);
        fold.pending = unplaced;
        fold.waiting = fold.still_waiting(keys, &copies);
        fold
    }

    fn place(&mut self, keys: &HistoryKeys, id: CredentialFactId, body: &CredentialBody, copies: &[&CredentialFact]) {
        let at = self.placed.len();
        let mut past = Places::default();
        for parent in &body.parents {
            let parent = self.places[parent];
            if self.placed[parent].authorized {
                past.insert(parent);
                past.union_with(&self.placed[parent].past);
            }
        }
        let notices = body.acts.iter().filter_map(|act| keys.successions.get(act)).copied().max().unwrap_or(0);
        let authorized = self.authorizes(keys, body, &past, copies);
        self.placed.push(Placed { id, body: body.clone(), past, authorized, notices });
        self.places.insert(id, at);
        if authorized {
            let index = match &body.change {
                CredentialChange::Register(_) => &mut self.registrations,
                CredentialChange::Revoke(_) => &mut self.revocations,
            };
            index.entry(body.change.fingerprint()).or_default().push(at);
            if notices > 0 {
                self.notices.push((at, notices));
            }
            for act in &body.acts {
                self.namers.entry(*act).or_default().insert(at);
            }
        }
    }

    /// Whether a fact about to be placed is authorized: its approver is a
    /// root key in the judgement of its causal past, in its class, and one
    /// of its copies' approvals holds. A credential approver's credential is
    /// the one a succession installed, or else its registration in that
    /// past; an installed or registered key never approves as an operating
    /// root.
    fn authorizes(&self, keys: &HistoryKeys, body: &CredentialBody, past: &Places, copies: &[&CredentialFact]) -> bool {
        if let CredentialChange::Register(credential) = &body.change {
            if keys.reserved.contains(&credential.key_fingerprint()) {
                return false;
            }
        }
        if !keys.approves_in_class(&body.approver) {
            return false;
        }
        let judgement = self.judge(keys, past);
        let approver = body.approver.fingerprint();
        let credential = match body.approver {
            Approver::OperatingRoot(_) => None,
            Approver::Credential(_) => {
                let registered = keys.installed.get(&approver).or_else(|| {
                    self.registration_of(&approver, past, &judgement.registered).and_then(|registration| self.registered(registration))
                });
                let Some(credential) = registered else {
                    return false;
                };
                Some(credential)
            }
        };
        self.is_root_within(keys, &approver, &judgement) && copies.iter().any(|fact| fact.approval_holds(credential))
    }

    /// The credential a registration installs.
    fn registered(&self, at: usize) -> Option<&UserCredential> {
        match &self.placed.get(at)?.body.change {
            CredentialChange::Register(credential) => Some(credential),
            CredentialChange::Revoke(_) => None,
        }
    }

    /// The registration of `key` among the registrations in `scope` that
    /// `standing` holds: the one no other follows, or several that register
    /// byte-identical credentials, as one; none when two such differ.
    fn registration_of(&self, key: &KeyFingerprint, scope: &Places, standing: &Places) -> Option<usize> {
        let candidates: Vec<usize> =
            self.registrations.get(key)?.iter().copied().filter(|at| scope.contains(*at) && standing.contains(*at)).collect();
        let least: Vec<usize> =
            candidates.iter().copied().filter(|at| !candidates.iter().any(|other| self.placed[*at].past.contains(*other))).collect();
        let first = *least.first()?;
        let credential = self.registered(first)?;
        least.iter().all(|at| self.registered(*at) == Some(credential)).then_some(first)
    }

    fn revocations_in<'s>(&'s self, key: &KeyFingerprint, within: &'s Places) -> impl Iterator<Item = usize> + 's {
        self.revocations.get(key).into_iter().flatten().copied().filter(move |at| within.contains(*at))
    }

    fn notices_in<'s>(&'s self, within: &'s Places) -> impl Iterator<Item = (usize, u64)> + 's {
        self.notices.iter().copied().filter(move |(at, _)| within.contains(*at))
    }

    /// Whether the fact at `at` causally precedes every authorized fact in
    /// `within` that notices the succession retiring `approver`; true for a
    /// key no succession retired.
    fn precedes_every_notice(&self, keys: &HistoryKeys, at: usize, approver: &KeyFingerprint, within: &Places) -> bool {
        match keys.retired_at(approver) {
            None => true,
            Some(epoch) => self
                .notices_in(within)
                .filter(|(_, named)| *named >= epoch)
                .all(|(notice, _)| self.placed[notice].past.contains(at)),
        }
    }

    /// Whether the approver of the fact at `at` has a registration standing
    /// at that fact's place in `registered`, or is an operating root or an
    /// installed credential.
    fn approver_stands(&self, keys: &HistoryKeys, at: usize, registered: &Places) -> bool {
        let fact = &self.placed[at];
        let approver = fact.body.approver.fingerprint();
        keys.is_history_root(&approver) || self.registration_of(&approver, &fact.past, registered).is_some()
    }

    /// **The three passes** over the down-closed set `within`, in placement
    /// order.
    fn judge(&self, keys: &HistoryKeys, within: &Places) -> Judgement {
        let mut registered = Places::default();
        for at in within.iter() {
            let fact = &self.placed[at];
            if !fact.authorized || !matches!(fact.body.change, CredentialChange::Register(_)) {
                continue;
            }
            let approver = fact.body.approver.fingerprint();
            let precedes_revocations = self.revocations_in(&approver, within).all(|revocation| self.placed[revocation].past.contains(at));
            if precedes_revocations
                && self.precedes_every_notice(keys, at, &approver, within)
                && self.approver_stands(keys, at, &registered)
            {
                registered.insert(at);
            }
        }
        let mut revoked = Places::default();
        for at in within.iter() {
            let fact = &self.placed[at];
            let CredentialChange::Revoke(target) = &fact.body.change else {
                continue;
            };
            if !fact.authorized || !self.approver_stands(keys, at, &registered) {
                continue;
            }
            let approver = fact.body.approver.fingerprint();
            let voiders: Vec<usize> =
                self.revocations_in(&approver, within).filter(|voider| self.approver_stands(keys, *voider, &registered)).collect();
            let hits_a_remover = voiders.iter().any(|voider| self.placed[*voider].body.approver.fingerprint() == *target);
            let survives = hits_a_remover || voiders.iter().all(|voider| self.placed[*voider].past.contains(at));
            if survives && self.precedes_every_notice(keys, at, &approver, within) {
                revoked.insert(at);
            }
        }
        Judgement { within: within.clone(), registered, revoked }
    }

    /// Whether `key` is a root key after every fact of `judgement`: no
    /// applied revocation names it, no fact there notices a succession that
    /// retired it, and it is an operating root, an installed credential or a
    /// standing registration. It answers for a key; whether a fact's
    /// approver approves in its key's class is `approves_in_class`, which
    /// `authorizes` and `still_waiting` both ask.
    fn is_root_within(&self, keys: &HistoryKeys, key: &KeyFingerprint, judgement: &Judgement) -> bool {
        if self.revocations_in(key, &judgement.within).any(|revocation| judgement.revoked.contains(revocation)) {
            return false;
        }
        if keys.retired_at(key).is_some_and(|epoch| self.notices_in(&judgement.within).any(|(_, named)| named >= epoch)) {
            return false;
        }
        keys.is_history_root(key) || self.registration_of(key, &judgement.within, &judgement.registered).is_some()
    }

    /// The pending facts that could still change an answer. A fact that
    /// cannot be the approver's is not one. Nor is a fact whose approver an
    /// applied revocation or a notice already cut off: a placed fact cannot
    /// follow a pending one, so the pending fact is concurrent with that cut
    /// or after it, and void either way, unless it is a revocation aimed at
    /// one of its approver's removers.
    fn still_waiting(
        &self,
        keys: &HistoryKeys,
        copies: &BTreeMap<CredentialFactId, (&CredentialBody, Vec<&CredentialFact>)>,
    ) -> BTreeMap<CredentialFactId, Option<KeyFingerprint>> {
        let all = &self.whole.within;
        let mut waiting = BTreeMap::new();
        for id in &self.pending {
            let (body, held) = &copies[id];
            let approver = body.approver.fingerprint();
            let authentic = keys.approves_in_class(&body.approver)
                && match body.approver {
                    Approver::OperatingRoot(_) => held.iter().any(|fact| fact.approval_holds(None)),
                    Approver::Credential(_) => {
                        let placed: Vec<&UserCredential> = keys
                            .installed
                            .get(&approver)
                            .into_iter()
                            .chain(self.registrations.get(&approver).into_iter().flatten().filter_map(|at| self.registered(*at)))
                            .collect();
                        let registered_pending = self.pending.iter().any(|other| {
                            matches!(&copies[other].0.change, CredentialChange::Register(credential) if credential.key_fingerprint() == approver)
                        });
                        registered_pending || placed.iter().any(|credential| held.iter().any(|fact| fact.approval_holds(Some(*credential))))
                    }
                };
            if !authentic {
                continue;
            }
            let revocations: Vec<usize> = self.revocations_in(&approver, all).filter(|at| self.whole.revoked.contains(*at)).collect();
            let noticed = keys.retired_at(&approver).is_some_and(|epoch| self.notices_in(all).any(|(_, named)| named >= epoch));
            let target = match &body.change {
                CredentialChange::Revoke(target) => Some(*target),
                CredentialChange::Register(_) => None,
            };
            if !revocations.is_empty() || noticed {
                let hits_a_remover = target.is_some_and(|target| {
                    revocations.iter().any(|at| self.placed[*at].body.approver.fingerprint() == target)
                });
                if !hits_a_remover {
                    continue;
                }
            }
            waiting.insert(*id, target);
        }
        waiting
    }

    /// The keys whose revocation could change whether `key` stands: it, and
    /// each approver up its chain of registrations to an operating root or
    /// an installed credential.
    fn chain(&self, keys: &HistoryKeys, key: &KeyFingerprint) -> BTreeSet<KeyFingerprint> {
        let mut chain = BTreeSet::new();
        let mut next = Some(*key);
        while let Some(key) = next.take() {
            if !chain.insert(key) || keys.is_history_root(&key) {
                break;
            }
            next = self
                .registration_of(&key, &self.whole.within, &self.whole.registered)
                .map(|at| self.placed[at].body.approver.fingerprint());
        }
        chain
    }

    /// Behind, naming the waiting facts that would revoke a key of `chain`.
    fn behind_for(&self, chain: &BTreeSet<KeyFingerprint>) -> Result<(), Behind> {
        let unresolved: BTreeSet<CredentialFactId> = self
            .waiting
            .iter()
            .filter(|(_, target)| target.is_some_and(|target| chain.contains(&target)))
            .map(|(id, _)| *id)
            .collect();
        if unresolved.is_empty() {
            Ok(())
        } else {
            Err(Behind { unresolved })
        }
    }

    /// `frontier` and everything it causally follows, or which of its facts
    /// this fold has not placed.
    fn closure(&self, frontier: &Frontier) -> Result<Places, Behind> {
        let unresolved: BTreeSet<CredentialFactId> = frontier.iter().copied().filter(|id| !self.places.contains_key(id)).collect();
        if !unresolved.is_empty() {
            return Err(Behind { unresolved });
        }
        let mut within = Places::default();
        for id in frontier {
            let at = self.places[id];
            within.insert(at);
            within.union_with(&self.placed[at].past);
        }
        Ok(within)
    }

    /// Whether the act `act` is named in the causal past of the fact at
    /// `at`, that fact included.
    fn names_before(&self, act: &ActId, at: usize) -> bool {
        self.namers.get(act).is_some_and(|namers| {
            let mut upto = self.placed[at].past.clone();
            upto.insert(at);
            namers.intersects(&upto)
        })
    }

    /// The placed facts.
    pub fn settled(&self) -> BTreeSet<CredentialFactId> {
        self.places.keys().copied().collect()
    }

    /// The facts held whose causal past this fold does not hold yet.
    pub fn pending(&self) -> &BTreeSet<CredentialFactId> {
        &self.pending
    }

    /// The pending facts that could still change an answer.
    pub fn waiting(&self) -> BTreeSet<CredentialFactId> {
        self.waiting.keys().copied().collect()
    }

    /// What the node that folded it marked beyond the facts it placed.
    pub fn traces(&self) -> CredentialTraces {
        self.traces
    }
}
```

## What later slices ask

The questions that leave this module are named for what their caller does
with the answer.

- `root_key_at(key, frontier)` and `is_root_key_at`: was this key a root
  key at this place, and, for a credential, under which registration? The
  acting node verifies an assertion against the credential it returns
  (`approver` §8), and a door does the same for a root act whose place is
  `frontier`. `root_keys_at` lists them all.
- `root_keys()`: the root keys after every fact held.
- `act_survives(act, signer, frontier)`: did the act, signed by `signer` at
  `frontier`, survive? The signer must have been a root key at `frontier`,
  its registration must still stand at that place, every authorized
  revocation of it must name the act in its causal past, and so must every
  notice of the succession that retired it. This is what a door asks of a
  device certificate or a grant a root key signed.
- `credential_fact_stands(id)`: does a credential fact stand in the whole
  set.
- `credential_frontier()`: the frontier a new fact names as its parents,
  its authorized facts that no authorized fact follows.
- `revocation_frontier(key)`: the frontier a revocation of `key` names.
  It leaves out the facts `key` approved and everything that follows
  them, so the revocation keeps exactly what came before the compromise.
  The approval card for a revocation lists what it keeps: the credential
  facts of this frontier and the acts it names.

**Fail closed.** A question the fold cannot answer yet is `Behind`, naming
the facts it lacks, and a caller treats it by `degrade-by-kind`, as §4 has
a node refuse a root act until its fold of the key history is current.
`root_keys_at` is `Behind` when the frontier names a fact not placed.
`root_key_at`, `act_survives` and `credential_fact_stands` are `Behind`
when a pending fact that could still change an answer would revoke the key
asked about or a key up its chain of registrations. `root_keys` stays
live: it leaves out every key such a pending revocation targets, so that
key fails closed and counts as no root key until the wait resolves, and it
is `Behind` only when the fold holds more facts than it places.

A pending fact cannot change an answer when its approval does not verify
against any key it could be, or when an applied revocation or a notice
already cut its approver off. A placed fact never follows a pending one, so
such a pending fact is concurrent with the cut or after it, and void either
way. The one exception is a revocation aimed at one of the approver's
removers, which the remover rule lets stand. So a revoked thief that writes
a fact naming a parent nobody holds keeps only its remover's answers
`Behind`, and drops the remover from `root_keys`; every other key stays
answerable. The fold says
which facts wait in a `tracing` event, and records its size in another.

<a name="chunk-queries"></a><sub>[`src/credential_fact.rs`](../../crates/x0k-identity-types/src/credential_fact.rs) · `#queries`</sub>

```rust {#queries}

/// A key the key history holds as a root key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootKey {
    /// An operating root.
    OperatingRoot([u8; 32]),
    /// A registered user credential.
    Credential(UserCredential),
}

impl RootKey {
    pub fn fingerprint(&self) -> KeyFingerprint {
        match self {
            Self::OperatingRoot(key) => KeyFingerprint::of_public_key(key),
            Self::Credential(credential) => credential.key_fingerprint(),
        }
    }
}

/// A question the fold cannot answer yet: the facts it names or waits on
/// that are not placed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the key history waits on {} credential facts to answer", .unresolved.len())]
pub struct Behind {
    pub unresolved: BTreeSet<CredentialFactId>,
}

impl KeyHistory {
    /// This history with `facts` folded into it, replacing any folded
    /// before and keeping the traces marked. Facts of another identity, or
    /// over their bounds, are not read.
    pub fn with_credentials(mut self, facts: &[CredentialFact]) -> Self {
        let keys = HistoryKeys::of(&self);
        keys.warn_refused();
        let traces = self.credentials.traces;
        let retired_suites = std::mem::take(&mut self.credentials.retired_suites);
        self.credentials = CredentialFold::fold(&keys, self.genesis_did(), facts);
        self.credentials.traces = traces;
        self.credentials.retired_suites = retired_suites;
        let fold = &self.credentials;
        tracing::debug!(
            event_type = "identity.credentials.folded",
            placed = fold.placed.len(),
            pending = fold.pending.len(),
            waiting = fold.waiting.len(),
            "folded the owner's credential facts"
        );
        if !fold.waiting.is_empty() {
            let waiting: Vec<String> = fold.waiting.keys().map(|id| hex::encode(id.0)).collect();
            tracing::warn!(
                event_type = "identity.credentials.waiting",
                ?waiting,
                "credential facts wait for parents this node does not hold; the answers they could change are Behind"
            );
        }
        self
    }

    /// The owner's genesis DID: the operating root at epoch 0.
    pub fn genesis_did(&self) -> GenesisDid {
        GenesisDid::Ed25519(self.anchor().genesis_operating_root)
    }

    /// The credential facts folded in.
    pub fn credentials(&self) -> &CredentialFold {
        &self.credentials
    }

    /// This history with `traces` marked beside those marked before.
    pub fn with_credential_traces(mut self, traces: CredentialTraces) -> Self {
        let marked = &mut self.credentials.traces;
        marked.held |= traces.held;
        marked.unread |= traces.unread;
        self
    }

    /// Record retired signature suites so live root-key queries refuse
    /// credentials (and operating roots) whose suite has been retired. Private:
    /// retirements come only from a folded chain
    /// ([`Self::with_upgrade_history`]).
    fn with_retired_suites(mut self, retired_suites: BTreeSet<SignatureSuite>) -> Self {
        self.credentials.retired_suites = retired_suites;
        self
    }

    /// Apply suite retirements from a folded [`UpgradeHistory`], which only
    /// a [`crate::crypto_upgrade::ChainAnchor`] starts and only
    /// [`crate::crypto_upgrade::upgrade_anchor`] constructs. A chain applies
    /// only to the identity it was found for, under the kind of pin it was
    /// found under: its anchor's DID key is this history's genesis operating
    /// root, and a legacy anchor applies only to a legacy history (its
    /// rotation root is its DID key), a pinned one only to a history pinned
    /// to that root. Any other chain applies nothing, said at warn as
    /// `identity.upgrade.chain_not_this_identity`. A bare set of suites
    /// retires nothing:
    ///
    /// ```compile_fail,E0624
    /// use std::collections::BTreeSet;
    /// use x0k_identity_types::succession::KeyHistory;
    /// fn retire(history: KeyHistory) -> KeyHistory {
    ///     history.with_retired_suites(BTreeSet::new())
    /// }
    /// ```
    pub fn with_upgrade_history(self, upgrades: &UpgradeHistory) -> Self {
        use crate::succession::RootPin;
        let (chain, own) = (upgrades.anchor(), self.anchor());
        let same_identity = chain.did_key() == own.genesis_operating_root;
        let same_pin = match chain.pin() {
            RootPin::Legacy => own.rotation_root == own.genesis_operating_root,
            RootPin::Pinned(root) => own.rotation_root == root,
            RootPin::Unpinned => false,
        };
        if !(same_identity && same_pin) {
            tracing::warn!(
                event_type = "identity.upgrade.chain_not_this_identity",
                chain_did_key = %hex::encode(chain.did_key()),
                chain_pin = ?chain.pin(),
                history_did_key = %hex::encode(own.genesis_operating_root),
                history_rotation_root = %hex::encode(own.rotation_root),
                "an upgrade chain found for another identity or another kind of pin applies nothing to this key history"
            );
            return self;
        }
        self.with_retired_suites(upgrades.retired_suites().clone())
    }

    /// The signature suites currently retired on this key history.
    pub fn retired_suites(&self) -> &BTreeSet<SignatureSuite> {
        &self.credentials.retired_suites
    }

    /// Whether this node holds a trace of a credential fact naming this
    /// identity: a fact the fold placed or holds pending, more facts than it
    /// places, or a fact the reader held and did not count. An entry that
    /// could not be read is none, since whose fact it is cannot be told.
    pub fn holds_a_credential_trace(&self) -> bool {
        let fold = &self.credentials;
        fold.traces.held || fold.over_bound || !fold.placed.is_empty() || !fold.pending.is_empty()
    }

    /// The root keys after every fact held: the operating roots first, then
    /// the installed credentials, then the registered ones, each by
    /// fingerprint. A key a waiting revocation
    /// targets is left out until the wait resolves. `Behind` only when the
    /// fold holds more facts than it places.
    pub fn root_keys(&self) -> Result<Vec<RootKey>, Behind> {
        let fold = &self.credentials;
        if fold.over_bound {
            return Err(Behind { unresolved: fold.waiting() });
        }
        let targeted: BTreeSet<KeyFingerprint> = fold.waiting.values().flatten().copied().collect();
        Ok(self.root_keys_judged(&fold.whole).into_iter().filter(|root| !targeted.contains(&root.fingerprint())).collect())
    }

    /// The root keys at `frontier`'s place.
    pub fn root_keys_at(&self, frontier: &Frontier) -> Result<Vec<RootKey>, Behind> {
        let fold = &self.credentials;
        let within = fold.closure(frontier)?;
        Ok(self.root_keys_judged(&fold.judge(&HistoryKeys::of(self), &within)))
    }

    /// The root key `key` names at `frontier`'s place, if it is one;
    /// `Behind` while a waiting fact would revoke it or a key up its chain.
    pub fn root_key_at(&self, key: &KeyFingerprint, frontier: &Frontier) -> Result<Option<RootKey>, Behind> {
        let fold = &self.credentials;
        fold.behind_for(&fold.chain(&HistoryKeys::of(self), key))?;
        Ok(self.root_keys_at(frontier)?.into_iter().find(|root| root.fingerprint() == *key))
    }

    /// Whether `key` is a root key at `frontier`'s place.
    pub fn is_root_key_at(&self, key: &KeyFingerprint, frontier: &Frontier) -> Result<bool, Behind> {
        Ok(self.root_key_at(key, frontier)?.is_some())
    }

    /// Whether `act`, signed by `signer` at `frontier`'s place, survived
    /// every revocation and notice this history holds.
    pub fn act_survives(&self, act: &ActId, signer: &KeyFingerprint, frontier: &Frontier) -> Result<bool, Behind> {
        let keys = HistoryKeys::of(self);
        let fold = &self.credentials;
        fold.behind_for(&fold.chain(&keys, signer))?;
        let place = fold.closure(frontier)?;
        if !fold.is_root_within(&keys, signer, &fold.judge(&keys, &place)) {
            return Ok(false);
        }
        let all = &fold.whole.within;
        let registration_stands =
            keys.is_history_root(signer) || fold.registration_of(signer, &place, &fold.whole.registered).is_some();
        let revocations_keep_it = fold.revocations_in(signer, all).all(|revocation| fold.names_before(act, revocation));
        let notices_keep_it = match keys.retired_at(signer) {
            None => true,
            Some(epoch) => fold.notices_in(all).filter(|(_, named)| *named >= epoch).all(|(notice, _)| fold.names_before(act, notice)),
        };
        Ok(registration_stands && revocations_keep_it && notices_keep_it)
    }

    /// Whether the credential fact `id` stands after every fact held.
    pub fn credential_fact_stands(&self, id: &CredentialFactId) -> Result<bool, Behind> {
        let keys = HistoryKeys::of(self);
        let fold = &self.credentials;
        if fold.pending.contains(id) {
            return Err(Behind { unresolved: [*id].into_iter().collect() });
        }
        let Some(&at) = fold.places.get(id) else {
            return Ok(false);
        };
        fold.behind_for(&fold.chain(&keys, &fold.placed[at].body.approver.fingerprint()))?;
        Ok(match fold.placed[at].body.change {
            CredentialChange::Register(_) => fold.whole.registered.contains(at),
            CredentialChange::Revoke(_) => fold.whole.revoked.contains(at),
        })
    }

    /// The authorized facts no authorized fact follows: the parents a new
    /// fact names.
    pub fn credential_frontier(&self) -> Frontier {
        self.maximal(|_| true)
    }

    /// The parents a revocation of `key` names: the authorized facts that
    /// neither `key` approved nor follow one it approved, and that no other
    /// such fact follows.
    pub fn revocation_frontier(&self, key: &KeyFingerprint) -> Frontier {
        let fold = &self.credentials;
        let approved_by_key = |at: usize| fold.placed[at].body.approver.fingerprint() == *key;
        self.maximal(|at| !approved_by_key(at) && !fold.placed[at].past.iter().any(&approved_by_key))
    }

    /// The authorized facts `keep` admits that no other admitted fact
    /// follows.
    fn maximal(&self, keep: impl Fn(usize) -> bool) -> Frontier {
        let fold = &self.credentials;
        let kept: Vec<usize> = (0..fold.placed.len()).filter(|at| fold.placed[*at].authorized && keep(*at)).collect();
        kept.iter()
            .filter(|at| !kept.iter().any(|other| fold.placed[*other].past.contains(**at)))
            .map(|at| fold.placed[*at].id)
            .collect()
    }

    fn root_keys_judged(&self, judgement: &Judgement) -> Vec<RootKey> {
        let keys = HistoryKeys::of(self);
        let fold = &self.credentials;
        let mut roots = Vec::new();
        if !fold.retired_suites.contains(&SignatureSuite::Ed25519) {
            for (fingerprint, (key, _)) in &keys.operating {
                if fold.is_root_within(&keys, fingerprint, judgement) {
                    roots.push(RootKey::OperatingRoot(*key));
                }
            }
        }
        for (fingerprint, credential) in &keys.installed {
            if !keys.operating.contains_key(fingerprint)
                && fold.is_root_within(&keys, fingerprint, judgement)
                && !fold.retired_suites.contains(&credential_algorithm_suite(credential.algorithm()))
            {
                roots.push(RootKey::Credential(credential.clone()));
            }
        }
        for fingerprint in fold.registrations.keys() {
            if !fold.is_root_within(&keys, fingerprint, judgement) {
                continue;
            }
            let registration = fold.registration_of(fingerprint, &judgement.within, &judgement.registered);
            if let Some(credential) = registration.and_then(|at| fold.registered(at)) {
                if !fold.retired_suites.contains(&credential_algorithm_suite(credential.algorithm())) {
                    roots.push(RootKey::Credential(credential.clone()));
                }
            }
        }
        roots
    }
}
```

## The acting node's question

The acting node asks one question of the key history before it accepts a
credential's answer to a root act: is this credential a root key now?
`x0k-user-credential` names it as the `RootKeys` trait, by the credential's
ref, and states its contract (`implementation:identity/user-credential`).
The key history answers at this node's current credential frontier:

- the credential installed by a succession or registered under that ref,
  while it is a root key there;
- `Stale` while the fold cannot answer for it: a waiting fact would revoke
  its key or a key up its chain (`Behind` for that key), or the fold holds
  more facts than it places;
- `Revoked` when its registration is authorized but its key is no root key
  at the frontier: a revocation applied, or the registration was voided;
- `Unknown` when no install and no authorized registration carries that
  ref, a pending one included, or the key's registration is of another
  credential.

The install or registration is found by the ref it carries, so among
several credentials each answers for its own. An installed credential is
answered through the same frontier question, so a revocation or a noticed
retirement of it answers `Revoked`.

A host's door asks a second question, whether any credential is a root key
now, to know whether a protected act with no credential falls back to the
direct act (`implementation:approver/act-presence`). The fallback is only
for an identity that has never registered a credential, so the answer is
no only when this node holds no trace of a credential registration at all.
The history answers yes when a credential is among the root keys at the
current credential frontier, with no fact waiting and the fold within its
bound; the operating root is none, and a credential installed by a v2 is
one only where v2 is folded (pinned and legacy readers, "What is not here"). It answers no only when the fold holds
no credential fact, placed or pending, and the reader marked no trace
(`CredentialTraces`): no fact naming this identity that it held and did not
count, such as one whose writer is no writer here or one past its writer's
bound, and no entry under the credential facts' path it could not read,
such as one whose payload has not arrived. Every other case is `None`, a
revoked only credential among them: a credential was registered here once,
so a protected act needs a credential's answer from then on. The reader
marks the traces (`implementation:trust-mesh/owner-devices-by-certificate`),
and `with_credentials` keeps them, so the fold may be redone after marking.

<!-- inferred: the keeper seat's reading, under the operator's interim rule for decision changes, of the operator's 11-16 fallback ("With none registered, it falls back to the click and says so") as holding only before any credential has existed for the identity: a revoked only credential, or any trace of a registration, keeps a protected act on a credential's answer (intent bc37b644). -->

<a name="chunk-root-keys"></a><sub>[`src/credential_fact.rs`](../../crates/x0k-identity-types/src/credential_fact.rs) · `#root-keys`</sub>

```rust {#root-keys}

impl x0k_user_credential::RootKeys for KeyHistory {
    fn root_key(
        &self,
        credential: &x0k_user_credential::CredentialRef,
    ) -> Result<UserCredential, x0k_user_credential::NotARootKey> {
        use x0k_user_credential::NotARootKey;
        if self.unanchored_candidate().is_some() {
            return Err(NotARootKey::Stale);
        }
        let fold = &self.credentials;
        if fold.over_bound {
            return Err(NotARootKey::Stale);
        }
        let keys = HistoryKeys::of(self);
        let installed = keys
            .installed
            .iter()
            .find(|(_, held)| held.credential_ref() == *credential)
            .map(|(key, held)| (*key, held.algorithm()));
        let registered = || {
            fold.registrations.iter().find_map(|(key, places)| {
                places
                    .iter()
                    .find_map(|at| fold.registered(*at).filter(|held| held.credential_ref() == *credential))
                    .map(|held| (*key, held.algorithm()))
            })
        };
        let Some((fingerprint, algorithm)) = installed.or_else(registered) else {
            return Err(NotARootKey::Unknown);
        };
        match self.root_key_at(&fingerprint, &self.credential_frontier()) {
            Err(Behind { .. }) => Err(NotARootKey::Stale),
            Ok(Some(RootKey::Credential(root))) if root.credential_ref() == *credential => Ok(root),
            Ok(Some(_)) => Err(NotARootKey::Unknown),
            Ok(None) => {
                if fold.retired_suites.contains(&credential_algorithm_suite(algorithm))
                    && fold.is_root_within(&keys, &fingerprint, &fold.whole)
                {
                    Err(NotARootKey::SuiteRetired)
                } else {
                    Err(NotARootKey::Revoked)
                }
            }
        }
    }

    fn registers_a_credential(&self) -> Option<bool> {
        let fold = &self.credentials;
        if fold.waiting.is_empty() && !fold.over_bound {
            let roots = self.root_keys_at(&self.credential_frontier()).ok()?;
            if roots.iter().any(|root| matches!(root, RootKey::Credential(_))) {
                return Some(true);
            }
        }
        (!self.holds_a_credential_trace() && !fold.traces.unread).then_some(false)
    }
}
```

## What the tests pin

The tests use software authenticators, as `x0k-user-credential`'s do: a
P-256 key answering in WebAuthn client data or raw CTAP2 with the flags it
is given, a P-256 platform-bound key of the laptop signing raw, and an
Ed25519 password-wrapped key. Alice's history is anchored on a genesis fact,
so its operating root is a key the tests hold; the retirement tests add an
epoch-1 succession that replaces it, and the install tests one that keeps
it.

The cases follow the rules above: the epoch-1 succession installs a
credential beside the operating root, which it keeps and does not retire,
and the installed credential answers the acting node's question, verifies
an assertion and registers a second key with user verification; an install
of a key the history holds installs nothing while the epoch moves, an
install undoes no revocation, and a credential-fact registration of an
installed key is not authorized; an install of a registered key judges
its facts against the installed bytes; a credential a succession retires,
registered or installed, is cut at first notice, and a retire of the
rotation root or an operating root retires nothing; a replace whose
successor it also installs and retires only moves the key, and a replace
to a retired key leaves it retired; an installed or registered key never
approves in the operating root's form; the operating root registers a
credential too, and a
stranger's signature registers nothing; a fact approved
by a stranger's root signature, by a credential never registered, or by
one whose registration is outside the fact's causal past is not
authorized, so no new fact names it as a parent; what a retired
root registered before the first notice stands, and what it signs after,
citing an old frontier or not, is void, for credential facts and for other
acts; registering and revoking need user verification, which a password
shows by knowledge and a touch does not, and a raw platform-bound key's
approval holds for a revocation only, and only once the owner registered
the key; a revocation keeps the acts and facts its causal past names
and voids the concurrent ones; a revoked credential's later registration is
void, and so is everything a voided registration's key signed; a revoked
credential reaches only its remover, directly or through a helper key it
registered; mutual revocations both apply and a ring of three leaves all
three; the operating root can be revoked; a second registration of a
fingerprint is refused under any kind, two differing concurrent ones leave
it unregistered, byte-identical ones are one, and a void one contests
nothing; no key the history names registers; a fact waits for a parent it
names, and the answers it could change are `Behind` while the others stay
answerable; the acting node's question is answered as a root key, unknown,
revoked or stale, each in its case, and whether any credential is a root
key as yes, no, or not while a fact waits; another identity's facts decide nothing; a tampered fact
approves nothing; a revocation's frontier leaves out what the revoked key
signed; act ids are tagged by kind; the encoding round-trips and refuses
junk, and a body reads alone, without an approval; and a succession reader drops a credential fact. The property test
states the fold whole: for any scenario of registrations and revocations,
by the current and the retired operating root and five credentials, over
any causal shape, naming or not either succession and an act, every subset
of the facts folds the same in every delivery order and with every fact
delivered twice, over the retired history and over it with an epoch-2 v2
that installs one of the five, which then approves, and retires another.

<a name="chunk-tests"></a><sub>[`src/credential_fact.rs`](../../crates/x0k-identity-types/src/credential_fact.rs) · `#tests`</sub>

```rust {#tests}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::succession::{KeyAnchor, SuccessionFact, SuccessionSigner};
    use base64ct::{Base64UrlUnpadded, Encoding};
    use proptest::prelude::*;
    use crate::Timestamp;

    const RP_ID: &str = "x0k.approval";
    const ORIGIN: &str = "https://x0k.approval";
    const FLAG_UP: u8 = 0x01;
    const FLAG_UV: u8 = 0x04;
    const LAPTOP: [u8; 32] = [0x77; 32];

    fn rotation_root() -> SigningKey {
        SigningKey::from_bytes(&[1; 32])
    }

    fn operating_root() -> SigningKey {
        SigningKey::from_bytes(&[2; 32])
    }

    fn operating_key() -> [u8; 32] {
        operating_root().verifying_key().to_bytes()
    }

    fn operating() -> KeyFingerprint {
        KeyFingerprint::of_public_key(&operating_key())
    }

    fn history() -> KeyHistory {
        let genesis = SuccessionFact::genesis(&rotation_root(), operating_key());
        KeyHistory::genesis(KeyAnchor::from_genesis(&genesis).unwrap())
    }

    /// The operating root the epoch-1 succession installs.
    fn successor() -> SigningKey {
        SigningKey::from_bytes(&[3; 32])
    }

    /// The epoch-1 succession: the rotation root retires the genesis
    /// operating root for [`successor`].
    fn retirement() -> SuccessionFact {
        SuccessionFact::sign(
            &rotation_root(),
            SuccessionSigner::RotationRoot,
            Some(operating_key()),
            successor().verifying_key().to_bytes(),
            1,
            Timestamp::from(1_000),
        )
    }

    fn retired_history() -> KeyHistory {
        let genesis = SuccessionFact::genesis(&rotation_root(), operating_key());
        KeyHistory::fold(KeyAnchor::from_genesis(&genesis).unwrap(), &[retirement()], u64::MAX)
    }

    enum Signer {
        P256(p256::ecdsa::SigningKey),
        Ed25519(SigningKey),
    }

    /// A software authenticator: its signing key and the credential it
    /// registers as.
    struct Authenticator {
        key: Signer,
        credential: UserCredential,
    }

    impl Authenticator {
        fn p256(seed: u8, kind: CredentialKind) -> Self {
            let key = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
            let public = key.verifying_key().to_encoded_point(false).as_bytes().to_vec();
            let credential = UserCredential::new(kind, CredentialAlgorithm::Es256, &public).unwrap();
            Self { key: Signer::P256(key), credential }
        }

        fn webauthn(seed: u8) -> Self {
            Self::p256(seed, CredentialKind::webauthn(RP_ID, vec![seed; 16]))
        }

        /// A platform-bound key of the laptop, the acting node of every fact
        /// here; a plain software key, as the kind allows.
        fn platform(seed: u8) -> Self {
            Self::p256(seed, CredentialKind::PlatformBound { device_key: LAPTOP })
        }

        fn password(seed: u8) -> Self {
            let key = SigningKey::from_bytes(&[seed; 32]);
            let credential =
                UserCredential::new(CredentialKind::PasswordWrapped, CredentialAlgorithm::EdDsa, &key.verifying_key().to_bytes()).unwrap();
            Self { key: Signer::Ed25519(key), credential }
        }

        fn fingerprint(&self) -> KeyFingerprint {
            self.credential.key_fingerprint()
        }

        fn sign(&self, message: &[u8]) -> Vec<u8> {
            match &self.key {
                Signer::P256(key) => {
                    let signature: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(key, message);
                    signature.to_der().as_bytes().to_vec()
                }
                Signer::Ed25519(key) => ed25519_dalek::Signer::sign(key, message).to_bytes().to_vec(),
            }
        }

        fn authenticator_data(flags: u8) -> Vec<u8> {
            let mut data = Sha256::digest(RP_ID.as_bytes()).to_vec();
            data.push(flags);
            data.extend_from_slice(&1u32.to_be_bytes());
            data
        }

        /// The answer its kind gives: WebAuthn client data with `flags` for
        /// a WebAuthn credential, a raw signature otherwise.
        fn assert(&self, challenge: &RootActChallenge, flags: u8) -> CredentialAssertion {
            match self.credential.kind() {
                CredentialKind::Webauthn { .. } => {
                    let authenticator_data = Self::authenticator_data(flags);
                    let client_data_json = format!(
                        r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}","crossOrigin":false}}"#,
                        Base64UrlUnpadded::encode_string(&challenge.hash())
                    )
                    .into_bytes();
                    let mut signed = authenticator_data.clone();
                    signed.extend_from_slice(&Sha256::digest(&client_data_json));
                    CredentialAssertion::Webauthn { signature: self.sign(&signed), authenticator_data, client_data_json }
                }
                CredentialKind::PlatformBound { .. } => CredentialAssertion::P256 { signature: self.sign(&challenge.encode()) },
                CredentialKind::PasswordWrapped => {
                    CredentialAssertion::Ed25519 { signature: self.sign(&challenge.encode()).try_into().unwrap() }
                }
            }
        }

        /// A raw CTAP2 answer with `flags`.
        fn ctap2(&self, challenge: &RootActChallenge, flags: u8) -> CredentialAssertion {
            let authenticator_data = Self::authenticator_data(flags);
            let mut signed = authenticator_data.clone();
            signed.extend_from_slice(&Sha256::digest(challenge.encode()));
            CredentialAssertion::Ctap2 { signature: self.sign(&signed), authenticator_data }
        }
    }

    fn body(change: CredentialChange, approver: Approver, request: u8, parents: &[CredentialFactId], acts: &[ActId]) -> CredentialBody {
        CredentialBody {
            genesis_did: GenesisDid::Ed25519(operating_key()),
            change,
            approver,
            request_id: [request; 32],
            acting_node: LAPTOP,
            parents: parents.iter().copied().collect(),
            acts: acts.iter().copied().collect(),
        }
    }

    /// `root` approves, as an operating root.
    fn by_key(root: &SigningKey, change: CredentialChange, request: u8, parents: &[CredentialFactId], acts: &[ActId]) -> CredentialFact {
        let approver = Approver::OperatingRoot(root.verifying_key().to_bytes());
        CredentialFact::signed_by_operating_root(body(change, approver, request, parents, acts), root)
    }

    fn by_root(change: CredentialChange, request: u8, parents: &[CredentialFactId], acts: &[ActId]) -> CredentialFact {
        by_key(&operating_root(), change, request, parents, acts)
    }

    fn by_with(
        approver: &Authenticator,
        change: CredentialChange,
        request: u8,
        parents: &[CredentialFactId],
        acts: &[ActId],
        answer: impl Fn(&Authenticator, &RootActChallenge) -> CredentialAssertion,
    ) -> CredentialFact {
        let body = body(change, Approver::Credential(approver.fingerprint()), request, parents, acts);
        let assertion = answer(approver, &body.challenge());
        CredentialFact::asserted(body, assertion)
    }

    /// `approver` approves with user verification.
    fn by(approver: &Authenticator, change: CredentialChange, request: u8, parents: &[CredentialFactId]) -> CredentialFact {
        by_acting(approver, change, request, parents, &[])
    }

    fn by_acting(
        approver: &Authenticator,
        change: CredentialChange,
        request: u8,
        parents: &[CredentialFactId],
        acts: &[ActId],
    ) -> CredentialFact {
        by_with(approver, change, request, parents, acts, |key, challenge| key.assert(challenge, FLAG_UP | FLAG_UV))
    }

    fn register(credential: &Authenticator) -> CredentialChange {
        CredentialChange::Register(credential.credential.clone())
    }

    fn revoke(credential: &Authenticator) -> CredentialChange {
        CredentialChange::Revoke(credential.fingerprint())
    }

    fn roots(history: &KeyHistory) -> BTreeSet<KeyFingerprint> {
        history.root_keys().unwrap().iter().map(RootKey::fingerprint).collect()
    }

    fn set(keys: &[KeyFingerprint]) -> BTreeSet<KeyFingerprint> {
        keys.iter().copied().collect()
    }

    fn holds(history: &KeyHistory, credential: &Authenticator) -> bool {
        roots(history).contains(&credential.fingerprint())
    }

    fn at(ids: &[CredentialFactId]) -> Frontier {
        ids.iter().copied().collect()
    }

    fn ids(facts: &[&CredentialFact]) -> Vec<CredentialFactId> {
        facts.iter().map(|fact| fact.id()).collect()
    }

    // ── Who registers ────────────────────────────────────────────

    #[test]
    fn the_operating_root_registers_the_first_credential() {
        let yubikey = Authenticator::webauthn(11);
        assert_eq!(roots(&history()), set(&[operating()]), "before any fact, the operating root alone");
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let registered = history().with_credentials(&[first.clone()]);
        assert_eq!(roots(&registered), set(&[operating(), yubikey.fingerprint()]));
        assert_eq!(registered.credential_fact_stands(&first.id()), Ok(true));
        assert_eq!(
            registered.root_key_at(&yubikey.fingerprint(), &at(&[first.id()])),
            Ok(Some(RootKey::Credential(yubikey.credential.clone()))),
            "the acting node verifies against the credential the history returns"
        );
        assert_eq!(registered.is_root_key_at(&yubikey.fingerprint(), &Frontier::new()), Ok(false), "not before its registration");
        let forged = by_key(&SigningKey::from_bytes(&[42; 32]), register(&yubikey), 1, &[], &[]);
        assert_eq!(roots(&history().with_credentials(&[forged])), set(&[operating()]), "a stranger's root signature registers nothing");
    }

    #[test]
    fn a_fact_no_root_key_approved_is_not_authorized_and_no_new_fact_names_it() {
        let yubikey = Authenticator::webauthn(11);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let forged = by_key(&SigningKey::from_bytes(&[42; 32]), register(&Authenticator::password(21)), 2, &[], &[]);
        let never_registered = by(&Authenticator::webauthn(12), register(&Authenticator::password(22)), 3, &[first.id()]);
        let before_its_registration = by(&yubikey, register(&Authenticator::password(23)), 4, &[]);
        let history = history().with_credentials(&[first.clone(), forged, never_registered, before_its_registration]);
        assert_eq!(
            history.credential_frontier(),
            at(&[first.id()]),
            "a stranger's root signature, a credential never registered and one outside its own causal past authorize nothing a new fact could follow"
        );
        assert_eq!(roots(&history), set(&[operating(), yubikey.fingerprint()]));
    }

    // ── Retirement, cut at first notice ─────────────────────────

    #[test]
    fn a_credential_the_operating_root_registered_stands_after_a_succession_retires_it() {
        let retiring = ActId::of_succession(&retirement());
        let next = KeyFingerprint::of_public_key(&successor().verifying_key().to_bytes());
        let yubikey = Authenticator::webauthn(11);
        let backup = Authenticator::password(21);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        assert_eq!(
            roots(&retired_history().with_credentials(&[first.clone()])),
            set(&[operating(), next, yubikey.fingerprint()]),
            "no fact has noticed the retirement, so the retired root still counts"
        );
        let notice = by_acting(&yubikey, register(&backup), 2, &[first.id()], &[retiring]);
        let noticed = retired_history().with_credentials(&[first.clone(), notice.clone()]);
        assert_eq!(roots(&noticed), set(&[next, yubikey.fingerprint(), backup.fingerprint()]), "noticed: the retired root is cut off");
        assert_eq!(noticed.credential_fact_stands(&first.id()), Ok(true), "what it registered before the notice stands");
        assert_eq!(noticed.is_root_key_at(&operating(), &at(&[first.id()])), Ok(true), "before the notice it was a root key");
        assert_eq!(noticed.is_root_key_at(&operating(), &at(&[notice.id()])), Ok(false));
    }

    #[test]
    fn a_retired_root_is_cut_off_at_the_first_notice_of_its_retirement() {
        let retiring = ActId::of_succession(&retirement());
        let yubikey = Authenticator::webauthn(11);
        let thief = Authenticator::password(66);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let notice = by_acting(&yubikey, register(&Authenticator::password(21)), 2, &[first.id()], &[retiring]);
        let old_frontier = by_root(register(&thief), 3, &[first.id()], &[]);
        let fold = |late: &CredentialFact| retired_history().with_credentials(&[first.clone(), notice.clone(), late.clone()]);
        assert!(!holds(&fold(&old_frontier), &thief), "citing an old frontier and naming nothing, it is void");
        let naming = by_root(register(&thief), 4, &[], &[retiring]);
        assert!(!holds(&fold(&naming), &thief), "naming the retirement, it is void");
        let following = by_root(register(&thief), 5, &[notice.id()], &[]);
        assert!(!holds(&fold(&following), &thief), "following the notice, it is void");
        let unnoticed = retired_history().with_credentials(&[first.clone(), old_frontier.clone()]);
        assert!(holds(&unnoticed, &thief), "with no notice held, nothing cuts the retired root yet");

        let (kept, late) = (ActId([0xa1; 32]), ActId([0xa2; 32]));
        let keeping = by_acting(&yubikey, register(&Authenticator::password(22)), 6, &[first.id()], &[retiring, kept]);
        let history = retired_history().with_credentials(&[first, keeping]);
        assert_eq!(history.act_survives(&kept, &operating(), &Frontier::new()), Ok(true), "an act the notice names stands");
        assert_eq!(history.act_survives(&late, &operating(), &Frontier::new()), Ok(false), "any other act of the retired root is cut");
    }

    /// Noticing a later succession notices every earlier one: a fact that
    /// names only the epoch-2 succession cuts off the root epoch 1 retired.
    #[test]
    fn noticing_a_later_succession_notices_the_earlier_ones() {
        let third = SigningKey::from_bytes(&[4; 32]);
        let second = SuccessionFact::sign(
            &rotation_root(),
            SuccessionSigner::RotationRoot,
            Some(successor().verifying_key().to_bytes()),
            third.verifying_key().to_bytes(),
            2,
            Timestamp::from(2_000),
        );
        let genesis = SuccessionFact::genesis(&rotation_root(), operating_key());
        let twice = KeyHistory::fold(KeyAnchor::from_genesis(&genesis).unwrap(), &[retirement(), second.clone()], u64::MAX);
        let yubikey = Authenticator::webauthn(11);
        let thief = Authenticator::password(66);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let notice = by_acting(&yubikey, register(&Authenticator::password(21)), 2, &[first.id()], &[ActId::of_succession(&second)]);
        let late = by_root(register(&thief), 3, &[first.id()], &[]);
        let history = twice.with_credentials(&[first, notice, late]);
        assert!(holds(&history, &yubikey));
        assert!(!holds(&history, &thief), "the epoch-2 notice cuts the genesis root too");
        assert!(!roots(&history).contains(&operating()));
    }

    // ── Root keys a succession installs and retires ─────────────

    /// A v2 succession at `epoch` that keeps `predecessor`, installs the
    /// credentials of `installs` and retires `retires`.
    fn keeping(epoch: u64, predecessor: [u8; 32], installs: &[&Authenticator], retires: &[KeyFingerprint]) -> SuccessionFact {
        let roots = RootChange {
            installs: installs.iter().map(|key| key.credential.encode()).collect(),
            retires: retires.iter().map(|fingerprint| fingerprint.0).collect(),
        };
        SuccessionFact::sign_v2(&rotation_root(), predecessor, predecessor, roots, epoch, Timestamp::from(1_000 * epoch)).unwrap()
    }

    fn history_of(successions: &[SuccessionFact]) -> KeyHistory {
        let genesis = SuccessionFact::genesis(&rotation_root(), operating_key());
        KeyHistory::fold(KeyAnchor::from_genesis(&genesis).unwrap(), successions, u64::MAX)
    }

    #[test]
    fn the_epoch_1_succession_installs_a_root_key_beside_the_operating_root() {
        use x0k_user_credential::RootKeys;
        let yubikey = Authenticator::webauthn(11);
        let installed = history_of(&[keeping(1, operating_key(), &[&yubikey], &[])]);
        assert_eq!(installed.epoch(), 1);
        assert_eq!(installed.current_key(), operating_key(), "the operating root is kept");
        assert_eq!(roots(&installed), set(&[operating(), yubikey.fingerprint()]));

        let asked = yubikey.credential.credential_ref();
        assert_eq!(installed.root_key(&asked), Ok(yubikey.credential.clone()), "the acting node finds it by its ref");
        assert_eq!(installed.registers_a_credential(), Some(true), "it closes the door's fallback as a registered one does");
        let challenge =
            RootActChallenge::new(b"a device certificate", [5; 32], RootActKind::DeviceCertificate, GenesisDid::Ed25519(operating_key()), LAPTOP);
        let answer = yubikey.ctap2(&challenge, FLAG_UP);
        let root = installed.root_key(&asked).unwrap();
        assert!(verify_root_act(&root, &challenge, &answer).is_ok(), "its answer verifies against the credential the history returns");

        let backup = Authenticator::password(21);
        let second = by(&yubikey, register(&backup), 1, &[]);
        let registered = installed.clone().with_credentials(&[second.clone()]);
        assert!(holds(&registered, &backup), "with user verification it registers a second key");
        assert_eq!(registered.credential_fact_stands(&second.id()), Ok(true));
        let touch = by_with(&yubikey, register(&backup), 2, &[], &[], |key, challenge| key.assert(challenge, FLAG_UP));
        assert!(!holds(&installed.with_credentials(&[touch]), &backup), "a touch alone registers nothing");
    }

    /// A keep retires nothing: a fact noticing it does not cut the operating
    /// root, which is still a root key and still approves.
    #[test]
    fn a_keep_does_not_retire_the_operating_root() {
        let yubikey = Authenticator::webauthn(11);
        let epoch_1 = keeping(1, operating_key(), &[&yubikey], &[]);
        let notice = by_acting(&yubikey, register(&Authenticator::password(21)), 1, &[], &[ActId::of_succession(&epoch_1)]);
        let after = by_root(register(&Authenticator::password(22)), 2, &[notice.id()], &[]);
        let history = history_of(&[epoch_1]).with_credentials(&[notice.clone(), after.clone()]);
        assert!(roots(&history).contains(&operating()), "a notice of a keep cuts nothing");
        assert_eq!(history.credential_fact_stands(&after.id()), Ok(true), "what the kept root approves after the notice stands");
    }

    #[test]
    fn an_install_of_a_key_the_history_holds_installs_nothing_and_the_epoch_moves() {
        use x0k_user_credential::{NotARootKey, RootKeys};
        let yubikey = Authenticator::webauthn(11);
        let as_operating = UserCredential::new(CredentialKind::PasswordWrapped, CredentialAlgorithm::EdDsa, &operating_key()).unwrap();
        let cold =
            UserCredential::new(CredentialKind::PasswordWrapped, CredentialAlgorithm::EdDsa, &rotation_root().verifying_key().to_bytes()).unwrap();
        let again =
            UserCredential::new(CredentialKind::PlatformBound { device_key: LAPTOP }, CredentialAlgorithm::Es256, yubikey.credential.public_key())
                .unwrap();
        let installs = vec![as_operating.encode(), cold.encode(), again.encode(), b"no credential".to_vec()];
        let epoch_2 = SuccessionFact::sign_v2(
            &rotation_root(),
            operating_key(),
            operating_key(),
            RootChange { installs, retires: Vec::new() },
            2,
            Timestamp::from(2_000),
        )
        .unwrap();
        let history = history_of(&[keeping(1, operating_key(), &[&yubikey], &[]), epoch_2]);
        assert_eq!(history.epoch(), 2, "the succession is accepted");
        assert_eq!(
            history.root_keys(),
            Ok(vec![RootKey::OperatingRoot(operating_key()), RootKey::Credential(yubikey.credential.clone())]),
            "the operating root, the rotation root, a key installed already and bytes that are no credential install nothing"
        );

        let backup = Authenticator::password(21);
        let registration = by_root(register(&backup), 1, &[], &[]);
        let revocation = by_root(revoke(&backup), 2, &[registration.id()], &[]);
        let reinstalled = history_of(&[keeping(1, operating_key(), &[&backup], &[])]).with_credentials(&[registration, revocation]);
        assert_eq!(reinstalled.epoch(), 1);
        assert!(!holds(&reinstalled, &backup), "an install undoes no revocation");
        assert_eq!(reinstalled.root_key(&backup.credential.credential_ref()), Err(NotARootKey::Revoked));
    }

    #[test]
    fn a_credential_fact_registration_of_an_installed_key_is_not_authorized() {
        let yubikey = Authenticator::webauthn(11);
        let same_key =
            UserCredential::new(CredentialKind::PlatformBound { device_key: LAPTOP }, CredentialAlgorithm::Es256, yubikey.credential.public_key())
                .unwrap();
        let registration = by_root(CredentialChange::Register(same_key), 1, &[], &[]);
        let history = history_of(&[keeping(1, operating_key(), &[&yubikey], &[])]).with_credentials(&[registration]);
        assert!(history.credential_frontier().is_empty(), "the registration is not authorized");
        assert_eq!(
            history.root_key_at(&yubikey.fingerprint(), &Frontier::new()),
            Ok(Some(RootKey::Credential(yubikey.credential.clone()))),
            "the installed key outranks it, under the kind it was installed as"
        );
    }

    #[test]
    fn a_credential_a_succession_retires_is_cut_at_first_notice() {
        let yubikey = Authenticator::webauthn(11);
        let backup = Authenticator::password(21);
        let thief = Authenticator::password(66);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let kept = by(&yubikey, register(&backup), 2, &[first.id()]);
        let retiring = keeping(1, operating_key(), &[], &[yubikey.fingerprint()]);
        let retired = || history_of(&[retiring.clone()]);
        assert!(holds(&retired().with_credentials(&[first.clone(), kept.clone()]), &yubikey), "no fact has noticed the retirement, so it still counts");

        let notice = by_root(register(&Authenticator::password(22)), 3, &[kept.id()], &[ActId::of_succession(&retiring)]);
        let late = by(&yubikey, register(&thief), 4, &[first.id()]);
        let history = retired().with_credentials(&[first.clone(), kept.clone(), notice.clone(), late]);
        assert!(!holds(&history, &yubikey), "noticed: the retired credential is cut off");
        assert!(holds(&history, &backup), "what it registered before the notice stands");
        assert!(!holds(&history, &thief), "what it signs outside the notice's past is void");
        assert_eq!(history.is_root_key_at(&yubikey.fingerprint(), &at(&[first.id()])), Ok(true), "before the notice it was a root key");
        assert_eq!(history.is_root_key_at(&yubikey.fingerprint(), &at(&[notice.id()])), Ok(false));

        let again = by_root(register(&yubikey), 5, &[notice.id()], &[]);
        assert!(!holds(&retired().with_credentials(&[first, kept, notice, again]), &yubikey), "registering it again does not bring it back");
    }

    #[test]
    fn retiring_an_installed_credential_cuts_it_at_first_notice() {
        let yubikey = Authenticator::webauthn(11);
        let backup = Authenticator::password(21);
        let thief = Authenticator::password(66);
        let epoch_2 = keeping(2, operating_key(), &[], &[yubikey.fingerprint()]);
        let retired = || history_of(&[keeping(1, operating_key(), &[&yubikey], &[]), epoch_2.clone()]);
        let kept = by(&yubikey, register(&backup), 1, &[]);
        assert!(holds(&retired().with_credentials(&[kept.clone()]), &yubikey), "no fact has noticed the retirement, so it still counts");

        let notice = by_root(register(&Authenticator::password(22)), 2, &[kept.id()], &[ActId::of_succession(&epoch_2)]);
        let late = by(&yubikey, register(&thief), 3, &[]);
        let history = retired().with_credentials(&[kept.clone(), notice.clone(), late]);
        assert!(!holds(&history, &yubikey), "noticed: the installed credential is cut off");
        assert!(holds(&history, &backup), "what it approved before the notice stands");
        assert!(!holds(&history, &thief), "what it signs outside the notice's past is void");
        assert_eq!(history.is_root_key_at(&yubikey.fingerprint(), &at(&[kept.id()])), Ok(true), "before the notice it was a root key");
        assert_eq!(history.is_root_key_at(&yubikey.fingerprint(), &at(&[notice.id()])), Ok(false));
    }

    #[test]
    fn a_retire_of_the_rotation_root_or_an_operating_root_retires_nothing() {
        let yubikey = Authenticator::webauthn(11);
        let rotation = KeyFingerprint::of_public_key(&rotation_root().verifying_key().to_bytes());
        let epoch_1 = keeping(1, operating_key(), &[&yubikey], &[rotation, operating()]);
        let notice = by_acting(&yubikey, register(&Authenticator::password(21)), 1, &[], &[ActId::of_succession(&epoch_1)]);
        let after = by_root(register(&Authenticator::password(22)), 2, &[notice.id()], &[]);
        let history = history_of(&[epoch_1]).with_credentials(&[notice, after.clone()]);
        assert_eq!((history.epoch(), history.current_key()), (1, operating_key()), "the succession is accepted");
        assert!(roots(&history).contains(&operating()), "a notice of it cuts nothing");
        assert_eq!(history.credential_fact_stands(&after.id()), Ok(true), "what the operating root approves after the notice stands");
    }

    /// An install of a key a credential fact registered outranks the
    /// registration, so the fold judges the key's facts against the
    /// installed bytes: the same bytes leave what the key approved
    /// standing, and other bytes void what its registered credential's
    /// assertions approved.
    #[test]
    fn an_install_of_a_registered_key_judges_its_facts_against_the_installed_bytes() {
        let yubikey = Authenticator::webauthn(11);
        let backup = Authenticator::password(21);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let kept = by(&yubikey, register(&backup), 2, &[first.id()]);
        let facts = [first.clone(), kept.clone()];
        let same = history_of(&[keeping(1, operating_key(), &[&yubikey], &[])]).with_credentials(&facts);
        assert!(holds(&same, &yubikey) && holds(&same, &backup), "the same bytes: what it approved stands");
        assert_eq!(same.credential_fact_stands(&first.id()), Ok(false), "the registration itself is not authorized");

        let platform =
            UserCredential::new(CredentialKind::PlatformBound { device_key: LAPTOP }, CredentialAlgorithm::Es256, yubikey.credential.public_key())
                .unwrap();
        let other_bytes = SuccessionFact::sign_v2(
            &rotation_root(),
            operating_key(),
            operating_key(),
            RootChange { installs: vec![platform.encode()], retires: Vec::new() },
            1,
            Timestamp::from(1_000),
        )
        .unwrap();
        let rejudged = history_of(&[other_bytes]).with_credentials(&facts);
        assert_eq!(
            rejudged.root_key_at(&yubikey.fingerprint(), &Frontier::new()),
            Ok(Some(RootKey::Credential(platform))),
            "the key stands as installed"
        );
        assert!(!holds(&rejudged, &backup), "its WebAuthn assertion does not verify against the installed bytes");
        assert_eq!(rejudged.credential_fact_stands(&kept.id()), Ok(false));
    }

    /// `key`'s raw Ed25519 signature, approving in the operating root's
    /// form.
    fn as_operating_root(key: &Authenticator, change: CredentialChange, request: u8, parents: &[CredentialFactId]) -> CredentialFact {
        let Signer::Ed25519(signing) = &key.key else { panic!("an Ed25519 key") };
        by_key(signing, change, request, parents, &[])
    }

    /// An installed or registered key approves only as a credential: its
    /// signature in the operating root's form authorizes nothing and holds
    /// no answer while it waits, though the key is Ed25519 and the
    /// signature verifies.
    #[test]
    fn an_installed_or_registered_key_never_approves_as_an_operating_root() {
        use x0k_user_credential::RootKeys;
        let installed = Authenticator::password(21);
        let registered = Authenticator::password(22);
        let backup = Authenticator::webauthn(31);
        let registration = by_root(register(&registered), 1, &[], &[]);
        let history = || history_of(&[keeping(1, operating_key(), &[&installed], &[])]);
        for key in [&installed, &registered] {
            let raw = as_operating_root(key, register(&backup), 2, &[registration.id()]);
            let folded = history().with_credentials(&[registration.clone(), raw.clone()]);
            assert!(holds(&folded, key), "the key is a root key");
            assert!(!holds(&folded, &backup), "in the operating root's form it registers nothing");
            assert_eq!(folded.credential_fact_stands(&raw.id()), Ok(false));
            let asserted = by(key, register(&backup), 3, &[registration.id()]);
            assert!(holds(&history().with_credentials(&[registration.clone(), asserted]), &backup), "as a credential it does");
        }

        let yubikey = Authenticator::webauthn(11);
        let first = by_root(register(&yubikey), 4, &[], &[]);
        let ghost = by_root(register(&Authenticator::password(29)), 5, &[], &[]);
        let pending = as_operating_root(&installed, revoke(&yubikey), 6, &[ghost.id()]);
        let waiting = history().with_credentials(&[first, pending]);
        assert_eq!(waiting.root_key(&yubikey.credential.credential_ref()), Ok(yubikey.credential.clone()), "its waiting revocation holds nothing");
    }

    /// A replace whose successor is also among its own installs and
    /// retires moves the current key, and the successor is an operating
    /// root, neither installed as a credential nor retired.
    #[test]
    fn a_replace_to_a_key_it_also_installs_and_retires_only_moves_the_key() {
        let next = Authenticator::password(23);
        let Signer::Ed25519(next_key) = &next.key else { unreachable!() };
        let next_public = next_key.verifying_key().to_bytes();
        let roots = RootChange { installs: vec![next.credential.encode()], retires: vec![next.fingerprint().0] };
        let replace = SuccessionFact::sign_v2(&rotation_root(), operating_key(), next_public, roots, 1, Timestamp::from(1_000)).unwrap();
        let history = history_of(&[replace.clone()]);
        assert_eq!((history.epoch(), history.current_key()), (1, next_public));
        let yubikey = Authenticator::webauthn(11);
        let notice = by_key(next_key, register(&yubikey), 1, &[], &[ActId::of_succession(&replace)]);
        assert_eq!(
            history.with_credentials(&[notice]).root_keys(),
            Ok(vec![RootKey::OperatingRoot(next_public), RootKey::Credential(yubikey.credential.clone())]),
            "noticed, the replaced root is cut and the successor approves as an operating root"
        );
    }

    /// A key a succession retired stays retired when a later succession
    /// makes it the operating root: it is the current key, but once a fact
    /// notices its retirement it is no root key.
    #[test]
    fn a_replace_to_a_retired_key_does_not_undo_its_retirement() {
        let key = Authenticator::password(23);
        let Signer::Ed25519(signing) = &key.key else { unreachable!() };
        let public = signing.verifying_key().to_bytes();
        let epoch_2 = keeping(2, operating_key(), &[], &[key.fingerprint()]);
        let epoch_3 =
            SuccessionFact::sign_v2(&rotation_root(), operating_key(), public, RootChange::default(), 3, Timestamp::from(3_000)).unwrap();
        let history = history_of(&[keeping(1, operating_key(), &[&key], &[]), epoch_2.clone(), epoch_3]);
        assert_eq!((history.epoch(), history.current_key()), (3, public));
        assert!(holds(&history, &key), "no fact has noticed the retirement, so it still counts");
        let yubikey = Authenticator::webauthn(11);
        let notice = by_root(register(&yubikey), 1, &[], &[ActId::of_succession(&epoch_2)]);
        let noticed = history.with_credentials(&[notice]);
        assert!(!holds(&noticed, &key), "noticed, the retirement holds though the key is the operating root now");
        assert!(holds(&noticed, &yubikey));
    }

    // ── User verification ───────────────────────────────────────

    #[test]
    fn registering_needs_user_verification_and_a_password_shows_it_by_knowledge() {
        let yubikey = Authenticator::webauthn(11);
        let backup = Authenticator::webauthn(12);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let fold = |fact: CredentialFact| history().with_credentials(&[first.clone(), fact]);

        let touch = by_with(&yubikey, register(&backup), 2, &[first.id()], &[], |key, challenge| key.assert(challenge, FLAG_UP));
        assert!(!holds(&fold(touch), &backup), "a touch alone registers nothing");
        assert!(holds(&fold(by(&yubikey, register(&backup), 2, &[first.id()])), &backup), "a PIN or biometric does");

        let ctap_touch = by_with(&yubikey, register(&backup), 3, &[first.id()], &[], |key, challenge| key.ctap2(challenge, FLAG_UP));
        assert!(!holds(&fold(ctap_touch), &backup), "raw CTAP2 without its UV flag registers nothing");
        let ctap_verified =
            by_with(&yubikey, register(&backup), 3, &[first.id()], &[], |key, challenge| key.ctap2(challenge, FLAG_UP | FLAG_UV));
        assert!(holds(&fold(ctap_verified), &backup));

        let password = Authenticator::password(21);
        let wrapped = by_root(register(&password), 4, &[], &[]);
        let by_password = by(&password, register(&backup), 5, &[wrapped.id()]);
        assert!(holds(&history().with_credentials(&[wrapped, by_password]), &backup), "a password shows it by knowledge");

        let device = Authenticator::platform(31);
        let platform = by_root(register(&device), 6, &[], &[]);
        let by_device = by(&device, register(&backup), 7, &[platform.id()]);
        let history = history().with_credentials(&[platform, by_device]);
        assert!(holds(&history, &device), "a platform-bound key is a root key");
        assert!(!holds(&history, &backup), "but a raw platform key answers everyday acts only, so it registers nothing");
    }

    /// A raw platform key's assertion answers no widening, whatever its kind
    /// needs, and a revocation as before; a passkey showing user
    /// verification answers each kind and a password-wrapped key answers as
    /// it always has.
    #[test]
    fn a_raw_platform_key_answers_no_widening_and_a_revocation_as_before() {
        let (device, yubikey, password) = (Authenticator::platform(31), Authenticator::webauthn(11), Authenticator::password(21));
        let verified = AssertionFlags { user_verified: Some(true), backup_eligible: Some(false) };
        let raw = AssertionFlags::NOT_CARRIED;
        for kind in RootActKind::ALL {
            let revokes = matches!(kind, RootActKind::CredentialRevocation | RootActKind::DeviceRevocation);
            assert_eq!(user_verified_for(kind, &device.credential, raw), revokes, "{}: a raw platform key", kind.name());
            assert!(user_verified_for(kind, &yubikey.credential, verified), "{}: a passkey showing user verification", kind.name());
            assert!(user_verified_for(kind, &password.credential, raw), "{}: a password-wrapped key, as before", kind.name());
        }
    }

    /// A revocation a registered platform key approved keeps applying: it
    /// only narrows. One by a platform key the owner never registered
    /// applies nothing.
    #[test]
    fn a_registered_platform_keys_revocation_still_applies_and_a_strangers_does_not() {
        let (yubikey, device, stranger) = (Authenticator::webauthn(11), Authenticator::platform(31), Authenticator::platform(32));
        let one = by_root(register(&yubikey), 1, &[], &[]);
        let two = by_root(register(&device), 2, &[], &[]);
        let revoked = by(&device, revoke(&yubikey), 3, &[one.id(), two.id()]);
        let applied = history().with_credentials(&[one.clone(), two.clone(), revoked]);
        assert!(!holds(&applied, &yubikey), "the registered platform key's revocation applies");
        assert!(holds(&applied, &device));
        let by_stranger = by(&stranger, revoke(&yubikey), 3, &[one.id(), two.id()]);
        assert!(holds(&history().with_credentials(&[one, two, by_stranger]), &yubikey), "a stranger's platform key revokes nothing");
    }

    #[test]
    fn revoking_needs_user_verification() {
        let yubikey = Authenticator::webauthn(11);
        let backup = Authenticator::password(21);
        let one = by_root(register(&yubikey), 1, &[], &[]);
        let two = by_root(register(&backup), 2, &[], &[]);
        let touch = by_with(&yubikey, revoke(&backup), 3, &[one.id(), two.id()], &[], |key, challenge| key.assert(challenge, FLAG_UP));
        assert!(holds(&history().with_credentials(&[one.clone(), two.clone(), touch]), &backup), "a touch revokes nothing");
        let verified = by(&yubikey, revoke(&backup), 3, &[one.id(), two.id()]);
        assert!(!holds(&history().with_credentials(&[one, two, verified]), &backup));
    }

    // ── Revocation by causal order ──────────────────────────────

    #[test]
    fn a_revocation_voids_a_concurrent_act_and_keeps_one_that_precedes_it() {
        let yubikey = Authenticator::webauthn(11);
        let backup = Authenticator::password(21);
        let other = Authenticator::password(22);
        let (kept_act, concurrent_act) = (ActId([0xa1; 32]), ActId([0xa2; 32]));
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let kept = by(&yubikey, register(&backup), 2, &[first.id()]);
        let concurrent = by(&yubikey, register(&other), 3, &[first.id()]);
        let place = at(&[first.id()]);

        let before = history().with_credentials(&[first.clone(), kept.clone(), concurrent.clone()]);
        assert_eq!(before.act_survives(&concurrent_act, &yubikey.fingerprint(), &place), Ok(true), "no revocation yet");
        assert!(holds(&before, &other));

        let revocation = by_root(revoke(&yubikey), 4, &[kept.id()], &[kept_act]);
        let after = history().with_credentials(&[first, kept, concurrent, revocation]);
        assert_eq!(after.act_survives(&kept_act, &yubikey.fingerprint(), &place), Ok(true), "an act the revocation names stands");
        assert_eq!(after.act_survives(&concurrent_act, &yubikey.fingerprint(), &place), Ok(false), "a concurrent one is void");
        assert_eq!(roots(&after), set(&[operating(), backup.fingerprint()]), "a registration before the revocation stands; a concurrent one is void");
    }

    #[test]
    fn a_revoked_credentials_later_registration_is_void_and_so_is_all_its_key_signed() {
        let yubikey = Authenticator::webauthn(11);
        let late = Authenticator::password(21);
        let thief = Authenticator::password(22);
        let thiefs_own = Authenticator::password(23);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let revocation = by_root(revoke(&yubikey), 2, &[first.id()], &[]);
        let after = by(&yubikey, register(&late), 3, &[revocation.id()]);
        assert!(!holds(&history().with_credentials(&[first.clone(), revocation.clone(), after]), &late));

        let stolen = by(&yubikey, register(&thief), 4, &[first.id()]);
        let chained = by(&thief, register(&thiefs_own), 5, &[stolen.id()]);
        let without = history().with_credentials(&[first.clone(), stolen.clone(), chained.clone()]);
        assert!(holds(&without, &thiefs_own), "before the revocation the chain stands");
        let with = history().with_credentials(&[first, revocation, stolen, chained.clone()]);
        assert!(!holds(&with, &thief));
        assert!(!holds(&with, &thiefs_own), "a voided registration's key registers nothing that stands");
        assert_eq!(with.credential_fact_stands(&chained.id()), Ok(false));
    }

    // ── The remover rule ────────────────────────────────────────

    #[test]
    fn a_revoked_credential_reaches_only_its_remover() {
        let (alice, bob, thief, helper) =
            (Authenticator::password(21), Authenticator::password(22), Authenticator::webauthn(11), Authenticator::password(66));
        let regs = [by_root(register(&alice), 1, &[], &[]), by_root(register(&bob), 2, &[], &[]), by_root(register(&thief), 3, &[], &[])];
        let old = ids(&[&regs[0], &regs[1], &regs[2]]);
        let removal = by(&bob, revoke(&thief), 4, &old);
        let fold = |more: &[CredentialFact]| {
            let mut facts: Vec<CredentialFact> = regs.to_vec();
            facts.push(removal.clone());
            facts.extend_from_slice(more);
            history().with_credentials(&facts)
        };
        let at_alice = by(&thief, revoke(&alice), 5, &old);
        assert_eq!(roots(&fold(&[at_alice])), set(&[operating(), alice.fingerprint(), bob.fingerprint()]),
            "citing a frontier before its removal, the thief's revocation of another key is void");
        let at_bob = by(&thief, revoke(&bob), 6, &old);
        assert_eq!(roots(&fold(&[at_bob])), set(&[operating(), alice.fingerprint()]),
            "its revocation of its remover applies, and the removal applies too");
        let helping = by(&thief, register(&helper), 7, &old);
        let helped = by(&helper, revoke(&alice), 8, &[helping.id()]);
        assert_eq!(roots(&fold(&[helping.clone(), helped])), set(&[operating(), alice.fingerprint(), bob.fingerprint()]),
            "a helper key it registered from the old frontier is void, and so is the helper's revocation");
        let at_the_remover = by(&helper, revoke(&bob), 9, &[helping.id()]);
        assert_eq!(roots(&fold(&[helping, at_the_remover])), set(&[operating(), alice.fingerprint(), bob.fingerprint()]),
            "a void helper's revocation of the remover neither applies nor shields the thief from its removal");
    }

    #[test]
    fn mutual_revocations_both_apply_and_a_ring_of_three_leaves_all_three() {
        let (a, b, c) = (Authenticator::password(21), Authenticator::password(22), Authenticator::password(23));
        let regs = [by_root(register(&a), 1, &[], &[]), by_root(register(&b), 2, &[], &[]), by_root(register(&c), 3, &[], &[])];
        let old = ids(&[&regs[0], &regs[1], &regs[2]]);
        let mut mutual = regs.to_vec();
        mutual.extend([by(&a, revoke(&b), 4, &old), by(&b, revoke(&a), 5, &old)]);
        assert_eq!(roots(&history().with_credentials(&mutual)), set(&[operating(), c.fingerprint()]), "two keys revoking each other both lose");
        let mut ring = regs.to_vec();
        ring.extend([by(&a, revoke(&b), 4, &old), by(&b, revoke(&c), 6, &old), by(&c, revoke(&a), 7, &old)]);
        assert_eq!(
            roots(&history().with_credentials(&ring)),
            set(&[operating(), a.fingerprint(), b.fingerprint(), c.fingerprint()]),
            "in a ring each revocation is voided by a revocation of its signer it does not target, so all three stay"
        );
    }

    #[test]
    fn a_revocation_of_the_operating_root_ends_it_and_its_concurrent_acts() {
        let yubikey = Authenticator::webauthn(11);
        let late = Authenticator::password(21);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let concurrent = by_root(register(&late), 2, &[], &[]);
        let revocation = by(&yubikey, CredentialChange::Revoke(operating()), 3, &[first.id()]);
        let history = history().with_credentials(&[first, concurrent, revocation]);
        assert_eq!(roots(&history), set(&[yubikey.fingerprint()]));
        assert_eq!(history.act_survives(&ActId([0xa3; 32]), &operating(), &Frontier::new()), Ok(false));
    }

    // ── One key, one credential ─────────────────────────────────

    #[test]
    fn a_second_registration_of_a_fingerprint_is_refused_under_any_kind() {
        let yubikey = Authenticator::webauthn(11);
        let same_key =
            UserCredential::new(CredentialKind::PlatformBound { device_key: LAPTOP }, CredentialAlgorithm::Es256, yubikey.credential.public_key())
                .unwrap();
        assert_eq!(same_key.key_fingerprint(), yubikey.fingerprint());
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let second = by_root(CredentialChange::Register(same_key.clone()), 2, &[first.id()], &[]);
        let history = history().with_credentials(&[first.clone(), second.clone()]);
        assert_eq!(
            history.root_key_at(&yubikey.fingerprint(), &at(&[second.id()])),
            Ok(Some(RootKey::Credential(yubikey.credential.clone()))),
            "the key stays under the kind it was first registered as"
        );
        let concurrent = by_root(CredentialChange::Register(same_key), 3, &[], &[]);
        assert!(!holds(&history.clone().with_credentials(&[first.clone(), concurrent]), &yubikey),
            "two differing concurrent registrations leave it registered under neither");
        let revoked = by_root(revoke(&yubikey), 4, &[first.id()], &[]);
        let again = by_root(register(&yubikey), 5, &[revoked.id()], &[]);
        assert!(!holds(&history.with_credentials(&[first, revoked, again]), &yubikey), "a revoked key never registers again");
    }

    #[test]
    fn byte_identical_concurrent_registrations_are_one_registration() {
        let yubikey = Authenticator::webauthn(11);
        let from_laptop = by_root(register(&yubikey), 1, &[], &[]);
        let from_phone = by_root(register(&yubikey), 2, &[], &[]);
        assert_ne!(from_laptop.id(), from_phone.id());
        assert!(holds(&history().with_credentials(&[from_laptop, from_phone]), &yubikey), "an honest retry does not brick the key");
    }

    #[test]
    fn a_void_duplicate_registration_does_not_unregister_the_real_one() {
        let yubikey = Authenticator::webauthn(11);
        let thief = Authenticator::password(66);
        let same_key =
            UserCredential::new(CredentialKind::PlatformBound { device_key: LAPTOP }, CredentialAlgorithm::Es256, yubikey.credential.public_key())
                .unwrap();
        let thiefs = by_root(register(&thief), 1, &[], &[]);
        let real = by_root(register(&yubikey), 2, &[], &[]);
        let removal = by_root(revoke(&thief), 3, &[thiefs.id()], &[]);
        let duplicate = by(&thief, CredentialChange::Register(same_key), 4, &[thiefs.id()]);
        let history = history().with_credentials(&[thiefs, real, removal, duplicate]);
        assert_eq!(roots(&history), set(&[operating(), yubikey.fingerprint()]), "the void duplicate contests nothing");
    }

    #[test]
    fn no_key_the_history_names_registers_as_a_credential() {
        let as_password = UserCredential::new(CredentialKind::PasswordWrapped, CredentialAlgorithm::EdDsa, &operating_key()).unwrap();
        let fact = by_root(CredentialChange::Register(as_password), 1, &[], &[]);
        assert_eq!(roots(&history().with_credentials(&[fact])), set(&[operating()]), "the operating root is never a credential");
        let cold =
            UserCredential::new(CredentialKind::PasswordWrapped, CredentialAlgorithm::EdDsa, &rotation_root().verifying_key().to_bytes()).unwrap();
        let fact = by_root(CredentialChange::Register(cold), 1, &[], &[]);
        assert_eq!(roots(&history().with_credentials(&[fact])), set(&[operating()]), "nor the rotation root");
    }

    // ── Places the fold has not reached ─────────────────────────

    #[test]
    fn a_fact_waits_for_a_parent_it_names_and_only_the_answers_it_could_change_are_behind() {
        let yubikey = Authenticator::webauthn(11);
        let backup = Authenticator::password(21);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let second = by_root(register(&backup), 2, &[first.id()], &[]);
        let behind = history().with_credentials(&[second.clone()]);
        assert_eq!(behind.credentials().pending(), &at(&[second.id()]));
        assert_eq!(roots(&behind), set(&[operating()]), "a waiting registration adds no key until it is placed");
        assert_eq!(behind.root_keys_at(&at(&[second.id()])), Err(Behind { unresolved: at(&[second.id()]) }));
        let current = history().with_credentials(&[second.clone(), first.clone()]);
        assert!(current.credentials().pending().is_empty());
        assert!(holds(&current, &backup));
        assert_eq!(current.credential_frontier(), at(&[second.id()]));

        let ghost = by_root(register(&Authenticator::password(29)), 3, &[], &[]);
        let waiting = by_root(revoke(&yubikey), 4, &[ghost.id()], &[]);
        let act = ActId([0xa1; 32]);
        let history = history().with_credentials(&[first.clone(), waiting.clone()]);
        assert_eq!(history.act_survives(&act, &yubikey.fingerprint(), &at(&[first.id()])), Err(Behind { unresolved: at(&[waiting.id()]) }),
            "a waiting revocation of the signer holds its answers");
        assert_eq!(history.root_key_at(&yubikey.fingerprint(), &at(&[first.id()])), Err(Behind { unresolved: at(&[waiting.id()]) }));
        assert_eq!(history.credential_fact_stands(&first.id()), Ok(true), "a fact the waiting one could not void is answered");
        assert_eq!(roots(&history), set(&[operating()]), "the key the waiting revocation targets is left out of the root keys");
    }

    #[test]
    fn a_revoked_keys_pending_fact_holds_only_its_removers_answers() {
        let (alice, bob, thief) = (Authenticator::password(21), Authenticator::password(22), Authenticator::webauthn(11));
        let regs = [by_root(register(&alice), 1, &[], &[]), by_root(register(&bob), 2, &[], &[]), by_root(register(&thief), 3, &[], &[])];
        let old = ids(&[&regs[0], &regs[1], &regs[2]]);
        let removal = by(&bob, revoke(&thief), 4, &old);
        let ghost = by_root(register(&Authenticator::password(29)), 5, &[], &[]);
        let at_alice = by(&thief, revoke(&alice), 6, &[ghost.id()]);
        let at_bob = by(&thief, revoke(&bob), 7, &[ghost.id()]);
        let mut facts = regs.to_vec();
        facts.extend([removal, at_alice, at_bob.clone()]);
        let history = history().with_credentials(&facts);
        assert_eq!(history.credentials().waiting(), at(&[at_bob.id()]), "a revoked key's fact waits only when aimed at its remover");
        assert_eq!(roots(&history), set(&[operating(), alice.fingerprint()]), "the root keys stay live and leave out only the remover");
        let act = ActId([0xa1; 32]);
        assert_eq!(history.act_survives(&act, &alice.fingerprint(), &at(&[regs[0].id()])), Ok(true));
        assert_eq!(history.act_survives(&act, &bob.fingerprint(), &at(&[regs[1].id()])), Err(Behind { unresolved: at(&[at_bob.id()]) }));
    }

    #[test]
    fn another_identitys_facts_decide_nothing() {
        let yubikey = Authenticator::webauthn(11);
        let mut theirs = body(register(&yubikey), Approver::OperatingRoot(operating_key()), 1, &[], &[]);
        theirs.genesis_did = GenesisDid::Ed25519([0x44; 32]);
        let fact = CredentialFact::signed_by_operating_root(theirs, &operating_root());
        let history = history().with_credentials(&[fact]);
        assert_eq!(roots(&history), set(&[operating()]));
        assert!(history.credentials().settled().is_empty());
    }

    #[test]
    fn a_tampered_fact_approves_nothing() {
        let yubikey = Authenticator::webauthn(11);
        let mut fact = by_root(register(&yubikey), 1, &[], &[]);
        fact.body.request_id = [9; 32];
        assert!(!fact.approval_holds(None));
        assert_eq!(roots(&history().with_credentials(&[fact])), set(&[operating()]));
    }

    #[test]
    fn a_revocations_frontier_leaves_out_what_the_revoked_key_signed() {
        let yubikey = Authenticator::webauthn(11);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let by_yubikey = by(&yubikey, register(&Authenticator::password(21)), 2, &[first.id()]);
        let after_it = by_root(register(&Authenticator::password(22)), 3, &[by_yubikey.id()], &[]);
        let beside = by_root(register(&Authenticator::password(23)), 4, &[first.id()], &[]);
        let history = history().with_credentials(&[first, by_yubikey, after_it.clone(), beside.clone()]);
        assert_eq!(history.revocation_frontier(&yubikey.fingerprint()), at(&[beside.id()]));
        assert_eq!(history.credential_frontier(), at(&[after_it.id(), beside.id()]));
    }

    #[test]
    fn act_ids_are_tagged_by_kind() {
        let bytes = retirement().encode();
        assert_eq!(ActId::of_succession(&retirement()), ActId::tagged("succession", &bytes));
        assert_ne!(ActId::tagged("succession", &bytes), ActId::tagged("device-certificate", &bytes));
        assert_ne!(ActId::tagged("ab", b"c"), ActId::tagged("a", b"bc"), "the tag's length is part of the hash");
    }

    // ── Bytes ───────────────────────────────────────────────────

    #[test]
    fn the_encoding_round_trips_every_approval_and_refuses_junk() {
        let yubikey = Authenticator::webauthn(11);
        let password = Authenticator::password(21);
        let device = Authenticator::platform(31);
        let first = by_root(register(&yubikey), 1, &[], &[ActId([3; 32]), ActId([1; 32])]);
        let facts = [
            first.clone(),
            by(&yubikey, register(&password), 2, &[first.id()]),
            by_with(&yubikey, revoke(&password), 3, &[first.id()], &[], |key, challenge| key.ctap2(challenge, FLAG_UP)),
            by(&password, revoke(&yubikey), 4, &[first.id()]),
            by(&device, revoke(&yubikey), 5, &[]),
        ];
        for fact in &facts {
            let bytes = fact.encode();
            assert_eq!(CredentialFact::decode(&bytes).as_ref(), Ok(fact));
            assert_eq!(CredentialFact::decode(&bytes[..bytes.len() - 1]).err(), Some(CredentialFactError::Truncated));
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(CredentialFact::decode(&longer).err(), Some(CredentialFactError::Trailing));
            assert_eq!(CredentialBody::decode(&fact.body.encode()).as_ref(), Ok(&fact.body), "a body reads alone");
            assert_eq!(CredentialBody::decode(&bytes).err(), Some(CredentialFactError::Trailing), "an approval is not a body's");
        }
        let bytes = first.encode();
        let tag_at = CREDENTIAL_FACT_DOMAIN.len();
        let mut other_domain = bytes.clone();
        other_domain[4] ^= 1;
        assert_eq!(CredentialFact::decode(&other_domain).err(), Some(CredentialFactError::Domain));
        let mut later_change = bytes.clone();
        later_change[tag_at] = 3;
        assert_eq!(CredentialFact::decode(&later_change).err(), Some(CredentialFactError::UnknownTag), "a later change is dropped");
        let approver_at = tag_at + 1 + 34 + 32 + 32;
        let mut mismatched = bytes.clone();
        mismatched[approver_at] = 2;
        assert_eq!(CredentialFact::decode(&mismatched).err(), Some(CredentialFactError::ApprovalMismatch));
        let acts_at = approver_at + 33 + 4;
        let mut unordered = bytes.clone();
        unordered[acts_at + 4..acts_at + 36].copy_from_slice(&[3; 32]);
        unordered[acts_at + 36..acts_at + 68].copy_from_slice(&[1; 32]);
        assert_eq!(CredentialFact::decode(&unordered).err(), Some(CredentialFactError::Frontier));
    }

    /// A reader that knows only successions drops a credential fact's bytes
    /// rather than misreading them, and its history is the one it had.
    #[test]
    fn a_succession_reader_drops_a_credential_fact() {
        let fact = by_root(register(&Authenticator::webauthn(11)), 1, &[], &[]);
        assert!(SuccessionFact::decode(&fact.encode()).is_err());
        let read: Vec<SuccessionFact> = [fact.encode()].iter().filter_map(|bytes| SuccessionFact::decode(bytes).ok()).collect();
        let genesis = SuccessionFact::genesis(&rotation_root(), operating_key());
        assert_eq!(KeyHistory::fold(KeyAnchor::from_genesis(&genesis).unwrap(), &read, u64::MAX), history());
        assert!(CredentialFact::decode(&genesis.encode()).is_err(), "and a succession is no credential fact");
    }

    // ── The fold whole ──────────────────────────────────────────

    /// The five credentials the scenarios name; [`installing_retiring`]
    /// installs the fifth and retires the second.
    fn scenario_keys() -> [Authenticator; 5] {
        [
            Authenticator::webauthn(11),
            Authenticator::password(12),
            Authenticator::platform(13),
            Authenticator::password(14),
            Authenticator::webauthn(15),
        ]
    }

    /// A v2 at epoch 2 over the retired history: it keeps the successor,
    /// installs the fifth scenario key and retires the second.
    fn installing_retiring() -> SuccessionFact {
        let keys = scenario_keys();
        keeping(2, successor().verifying_key().to_bytes(), &[&keys[4]], &[keys[1].fingerprint()])
    }

    /// The retired history with [`installing_retiring`] accepted.
    fn installing_history() -> KeyHistory {
        history_of(&[retirement(), installing_retiring()])
    }

    /// Facts from `ops`: each registers or revokes one of the five
    /// scenario credentials, approved by the current operating root, the
    /// retired one or a credential, naming as parents the earlier facts its
    /// mask picks, and naming the retirement, an act or the epoch-2 v2 as
    /// its bits say.
    fn scenario(ops: &[(u8, usize, usize, u16, u8)]) -> Vec<CredentialFact> {
        let keys = scenario_keys();
        let retiring = ActId::of_succession(&retirement());
        let installing = ActId::of_succession(&installing_retiring());
        let mut facts: Vec<CredentialFact> = Vec::new();
        for (index, (op, target, approver, mask, named)) in ops.iter().enumerate() {
            let parents: Vec<CredentialFactId> = facts
                .iter()
                .enumerate()
                .filter(|(earlier, _)| *mask & (1u16 << (earlier % 16)) != 0)
                .map(|(_, fact)| fact.id())
                .collect();
            let mut acts = Vec::new();
            if *named & 1 != 0 {
                acts.push(retiring);
            }
            if *named & 2 != 0 {
                acts.push(ActId([0xa1; 32]));
            }
            if *named & 4 != 0 {
                acts.push(installing);
            }
            let change = if *op == 0 { register(&keys[*target]) } else { revoke(&keys[*target]) };
            let request = index as u8;
            facts.push(match *approver {
                0 => by_key(&successor(), change, request, &parents, &acts),
                1 => by_key(&operating_root(), change, request, &parents, &acts),
                key => by_acting(&keys[key - 2], change, request, &parents, &acts),
            });
        }
        facts
    }

    // ── The acting node's question ──────────────────────────────

    #[test]
    fn the_key_history_answers_the_acting_nodes_question_for_each_case() {
        use x0k_user_credential::{NotARootKey, RootKeys};
        let yubikey = Authenticator::webauthn(11);
        let first = by_root(register(&yubikey), 1, &[], &[]);
        let registered = history().with_credentials(&[first.clone()]);
        let asked = yubikey.credential.credential_ref();
        assert_eq!(registered.root_key(&asked), Ok(yubikey.credential.clone()));
        let never = Authenticator::password(21).credential.credential_ref();
        assert_eq!(registered.root_key(&never), Err(NotARootKey::Unknown), "never registered");
        let same_key_other_id = Authenticator::p256(11, CredentialKind::webauthn(RP_ID, vec![99; 16])).credential.credential_ref();
        assert_eq!(registered.root_key(&same_key_other_id), Err(NotARootKey::Unknown), "its key, another registration");
        let backup = Authenticator::password(24);
        let both = history().with_credentials(&[first.clone(), by_root(register(&backup), 6, &[first.id()], &[])]);
        assert_eq!(both.root_key(&asked), Ok(yubikey.credential.clone()), "found by its own registration among two");
        assert_eq!(both.root_key(&backup.credential.credential_ref()), Ok(backup.credential.clone()), "and so is the other");
        let revocation = by_root(revoke(&yubikey), 2, &[first.id()], &[]);
        let revoked = history().with_credentials(&[first.clone(), revocation]);
        assert_eq!(revoked.root_key(&asked), Err(NotARootKey::Revoked));
        let ghost = by_root(register(&Authenticator::password(29)), 3, &[], &[]);
        let waiting = by_root(revoke(&yubikey), 4, &[ghost.id()], &[]);
        let behind = history().with_credentials(&[first.clone(), waiting]);
        assert_eq!(behind.root_key(&asked), Err(NotARootKey::Stale), "a waiting revocation of its key holds the answer");
        let pending = history().with_credentials(&[by_root(register(&yubikey), 5, &[ghost.id()], &[])]);
        assert_eq!(pending.root_key(&asked), Err(NotARootKey::Unknown), "a waiting registration is no root key yet");

        assert_eq!(history().registers_a_credential(), Some(false), "the operating root alone is no credential");
        assert_eq!(registered.registers_a_credential(), Some(true), "the detector: a registered credential");
        assert_eq!(both.registers_a_credential(), Some(true));
        assert_eq!(revoked.registers_a_credential(), None, "its only credential revoked: one was registered here");
        assert_eq!(behind.registers_a_credential(), None, "a waiting revocation: the fold cannot say");
        assert_eq!(pending.registers_a_credential(), None, "a waiting registration: the fold cannot say");
        let held = CredentialTraces { held: true, unread: false };
        let unread = CredentialTraces { held: false, unread: true };
        assert_eq!(history().with_credential_traces(held).registers_a_credential(), None,
            "a fact naming this identity the reader held and did not count");
        assert_eq!(history().with_credential_traces(unread).registers_a_credential(), None, "an entry the reader could not read");
        assert_eq!(history().with_credential_traces(held).with_credentials(&[]).registers_a_credential(), None,
            "folding again keeps the traces marked");
        assert!(history().with_credential_traces(held).holds_a_credential_trace() && revoked.holds_a_credential_trace());
        assert!(!history().with_credential_traces(unread).holds_a_credential_trace() && !history().holds_a_credential_trace(),
            "an unread entry is no trace of this identity's");
    }

    #[test]
    fn retiring_es256_via_upgrade_history_refuses_es256_while_keeping_ml_dsa_65() {
        use libcrux_ml_dsa::ml_dsa_65;
        use x0k_user_credential::{NotARootKey, RootKeys};

        let yubikey = Authenticator::webauthn(11);
        let pq_kp = ml_dsa_65::generate_key_pair([0x77; 32]);
        let pq_cred = UserCredential::new(
            CredentialKind::PasswordWrapped,
            CredentialAlgorithm::MlDsa65,
            pq_kp.verification_key.as_slice(),
        )
        .unwrap();

        // Epoch-0 operating root registers ES256 YubiKey; ES256 YubiKey registers ML-DSA-65 backup.
        let b1 = body(
            CredentialChange::Register(yubikey.credential.clone()),
            Approver::OperatingRoot(operating_key()),
            1,
            &[],
            &[],
        );
        let reg_es256 = CredentialFact {
            approval: Approval::OperatingRoot(ed25519_dalek::Signer::sign(&operating_root(), &b1.challenge().encode()).to_bytes()),
            body: b1,
        };
        let b2 = body(
            CredentialChange::Register(pq_cred.clone()),
            Approver::Credential(yubikey.fingerprint()),
            2,
            &[reg_es256.id()],
            &[],
        );
        let reg_pq = CredentialFact {
            approval: Approval::Credential(yubikey.assert(&b2.challenge(), FLAG_UP | FLAG_UV)),
            body: b2,
        };
        // Round-trip a fact approved by ML-DSA-65 to verify wire encoding of tag 6.
        let pq_body = body(
            CredentialChange::Revoke(yubikey.fingerprint()),
            Approver::Credential(pq_cred.key_fingerprint()),
            3,
            &[reg_pq.id()],
            &[],
        );
        let pq_sig = ml_dsa_65::sign(&pq_kp.signing_key, &pq_body.challenge().encode(), &[], [0x22; 32]).unwrap().as_slice().to_vec();
        let pq_fact = CredentialFact {
            body: pq_body,
            approval: Approval::Credential(CredentialAssertion::MlDsa65 { signature: pq_sig }),
        };
        assert_eq!(CredentialFact::decode(&pq_fact.encode()).unwrap(), pq_fact);
        assert!(pq_fact.approval_holds(Some(&pq_cred)));

        let before = history().with_credentials(&[reg_es256.clone(), reg_pq.clone()]);
        assert_eq!(before.root_key(&yubikey.credential.credential_ref()), Ok(yubikey.credential.clone()));
        assert_eq!(before.root_key(&pq_cred.credential_ref()), Ok(pq_cred.clone()));

        // Retire ES256: ES256 is refused with SuiteRetired, while ML-DSA-65 remains active.
        let mut retired = BTreeSet::new();
        retired.insert(SignatureSuite::Es256);
        let after = before.with_retired_suites(retired);
        assert_eq!(after.root_key(&yubikey.credential.credential_ref()), Err(NotARootKey::SuiteRetired));
        assert_eq!(after.root_key(&pq_cred.credential_ref()), Ok(pq_cred.clone()));
        assert!(after.root_keys().unwrap().iter().all(|r| match r {
            RootKey::Credential(c) => c.algorithm() != CredentialAlgorithm::Es256,
            RootKey::OperatingRoot(_) => true,
        }));
    }

    /// A chain applies only to the identity and the kind of pin it was
    /// found under: a legacy identity A's chain retiring Ed25519 retires it
    /// in A's legacy history (control), and nothing in B's history, nor in a
    /// history of A's DID key pinned to a separate rotation root.
    #[test]
    fn a_chain_retires_only_in_the_history_it_was_found_for() {
        use crate::crypto_upgrade::{
            upgrade_anchor, CommitmentHash, CryptoUpgradeFact, DefaultSuiteVerifier, RotationCommitment, TaggedPublicKey,
            UpgradeAnchor, UpgradeHistory,
        };
        use crate::succession::{RootPin, RotationAnchorStatement};
        let a = SigningKey::from_bytes(&[0x0A; 32]);
        let a_key = a.verifying_key().to_bytes();
        let b_key = SigningKey::from_bytes(&[0x0B; 32]).verifying_key().to_bytes();
        let cold = SigningKey::from_bytes(&[0x0C; 32]);
        let commitment = |key: [u8; 32]| RotationCommitment::of_key(&TaggedPublicKey::ed25519(key), CommitmentHash::Sha256).unwrap();
        let statement = RotationAnchorStatement::sign_v2(&a, a_key, commitment(cold.verifying_key().to_bytes()));
        let UpgradeAnchor::Anchored(anchor) = upgrade_anchor(a_key, RootPin::Legacy, &[statement], &[], &[]) else { panic!("A's statement anchors") };
        let fact = CryptoUpgradeFact::sign_ed25519(&cold, 1, Timestamp::from(1_000u64), commitment([0x0D; 32]), None, vec![SignatureSuite::Ed25519], None)
            .unwrap();
        let chain = UpgradeHistory::fold(&anchor, &[fact], &DefaultSuiteVerifier);
        assert!(chain.is_suite_retired(SignatureSuite::Ed25519));

        let a_legacy = KeyHistory::genesis(KeyAnchor::legacy(a_key)).with_upgrade_history(&chain);
        assert!(a_legacy.retired_suites().contains(&SignatureSuite::Ed25519), "control: A's chain retires in A's legacy history");
        let b_legacy = KeyHistory::genesis(KeyAnchor::legacy(b_key)).with_upgrade_history(&chain);
        assert!(b_legacy.retired_suites().is_empty(), "A's chain retired a suite in B's history");
        let a_pinned = KeyHistory::genesis(KeyAnchor { rotation_root: cold.verifying_key().to_bytes(), genesis_operating_root: a_key })
            .with_upgrade_history(&chain);
        assert!(a_pinned.retired_suites().is_empty(), "a legacy chain retired a suite in a pinned history");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        #[test]
        fn every_subset_folds_the_same_in_every_delivery_order(
            (facts, kept, order) in proptest::collection::vec((0u8..2, 0usize..5, 0usize..7, any::<u16>(), 0u8..8), 1..10)
                .prop_flat_map(|ops| {
                    let facts = scenario(&ops);
                    let count = facts.len();
                    let order: Vec<usize> = (0..count).collect();
                    (Just(facts), proptest::collection::vec(any::<bool>(), count), Just(order).prop_shuffle())
                })
        ) {
            let subset: Vec<CredentialFact> = facts.iter().zip(&kept).filter(|(_, keep)| **keep).map(|(fact, _)| fact.clone()).collect();
            let delivered: Vec<CredentialFact> = order.iter().filter(|index| kept[**index]).map(|index| facts[*index].clone()).collect();
            let mut twice = delivered.clone();
            twice.extend(subset.iter().cloned());
            for base in [retired_history(), installing_history()] {
                let forward = base.clone().with_credentials(&subset);
                prop_assert_eq!(&base.clone().with_credentials(&delivered), &forward);
                prop_assert_eq!(&base.clone().with_credentials(&twice), &forward);
                prop_assert_eq!(base.with_credentials(&delivered).root_keys(), forward.root_keys());
            }
        }
    }
}
```

## What is not here

Each item below is an open obligation on a later slice.

- **The rotation root's void.** §4 lets the rotation root void a root key's
  fact inside the recovery window, measured from when the owner's nodes
  first observed it, which no fact carries; the slice that writes
  rotation-root facts adds it. `entry::succession` measures no window: a
  rotation-root succession wins its epoch over an operating-root one
  whatever time either states (§4), so a stolen operating root gains
  nothing by backdating. A carried first-observed record stays open.
- **Version skew.** A binary built before v2 cannot decode a v2: its owner
  registry drops it and the chain stops at that gap, and `device_pair_ops`
  fails a pairing whose grant carries one. The writer waits on it (below).
- **Readers that pin no rotation root.** Such a reader, an owner's node
  stored before the pin or a contact with no stored pin whose grants name
  no anchor, cannot rule out a genesis a certified device forged
  (`implementation:trust-mesh/owner-devices-by-certificate`), so it sets
  every v2 aside before the fold and installs and retires nothing; its
  chain stops before the first v2 epoch, as a binary without v2 reads it.
  So a v2 keep or replace wins its epoch over any operating-root succession,
  and an installed credential closes the door's no-credential fallback, at
  pinned and legacy readers only, a contact with a stored pin among them
  (`ContactStanding`). An unpinned reader, like a binary without v2,
  follows a thief's v1 at the epoch of the owner's v2, sees no later v2
  rescue, and after an uncontested epoch-1 v2 follows no later rotation,
  each linking from an epoch it never accepted. Its `registers_a_credential`
  stays `Some(false)` after the first credential arrives by v2, so the
  fallback stays open there.
  <!-- inferred: the keeper seat's reading, under the operator's interim rule for decision changes, of the coordinator's interim rule (mail 1590) that a reader pinning no rotation root folds no v2; since contacts pin the rotation anchor (operator item 44), a contact with a stored pin folds v2 (intent 1e11db29). -->
- **Successions in a membership proof.** `entry::group_membership` frames
  each succession a writer's proof carries at the v1 length and folds them
  under `KeyAnchor::legacy` of the writer, so it can neither carry a v2 nor
  judge one against a genesis anchor. Both are fixed before any writer puts
  successions in a proof.
- **The succession writer.** No code writes a v2 succession yet. The writer
  that installs the owner's credential at epoch 1 reads the phrase from the
  owner's terminal, signs with the rotation root, and sends only the signed
  fact to the node. It writes a v2 only when every one of the owner's own
  nodes reads v2 under a pin; if one is stored before the pin or runs a
  binary without v2, it refuses, naming the node. That precondition keeps
  the two unpinned-reader gaps above from the owner's own nodes. A contact
  that stored no anchor, paired before the contact pin, still sees a split
  history, following a thief's contending v1 the owner's nodes refuse,
  until it re-pins. The writer refuses a keep while the latest accepted
  succession is the operating root's and inside its recovery window: the
  keep would win the epoch the stolen root's replace contends for, and the
  stolen root would stay current. It asks the installed key for a touch
  with user verification over the succession before signing, which proves
  the key answers; the fold does not ask for it.
  <!-- inferred: the keeper seat's reading, under the operator's interim rule for decision changes, of §4's recovery window and §2's "signing the epoch-1 succession is the owner's own act" for the writer of that succession (intent 1e11db29). -->
  <!-- inferred: the keeper seat's reading, under the operator's interim rule for decision changes, of §3's succession for mixed fleets: a v2 is written only when every own node reads v2 under a pin, since an unpinned or pre-v2 reader follows a contending v1 and keeps the no-credential fallback open (intent 1e11db29; review of slice 1). -->
- **A revoked operating root's certificates.** A credential's revocation of
  the operating root ends it as a root key here, but the succession history
  still judges the device certificates it signed, which name no place;
  `implementation:identity/device-acts-by-credential` says what voiding
  them would take.
- **UV by knowledge is a claim.** A password-wrapped key counts as user
  verification because the person types the password to unwrap it, as its
  registrant claims; nothing the fold can check shows how it was kept.
- **Proof of possession.** A registration carries no assertion of the new
  credential, so a root key can register a key nobody holds, which signs
  nothing and which nothing refuses.
- **Contacts.** A contact's node does not receive `identity/credential`
  facts: the identity grants still carry only devices and successions. The
  doors that verify an owner's root act at a contact's node must bring the
  credential facts with them.
- **The succession writers.** `succession_writers` still judges an
  unpinned history's writers by their certificates at the reader's clock;
  the credential writers are judged at their certificates' places
  (`implementation:trust-mesh/owner-devices-by-certificate`).
- **Writers.** No code writes a credential fact yet. The slice that does
  names `credential_frontier`, every succession it holds, and, for a
  revocation, `revocation_frontier` and the acts the card shows it keeps;
  it draws a fresh nonce for the body, files the body as the payload of a
  registration or revocation request, and assembles the fact from the
  body and the answer the approver accepted.
- **A reference model.** The property test checks order-insensitivity over
  subsets, successions and acts; a second, naive implementation to compare
  the fold's answers against is not written yet.
