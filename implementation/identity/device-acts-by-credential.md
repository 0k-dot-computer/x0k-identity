# device acts by credential — a registered user credential certifies and revokes a device, and the act counts at every door

```turtle folio:document
implementation:identity\/device-acts-by-credential a x0k:Implementation ;
    x0k:status "draft" ;
    x0k:summary "A device certificate or revocation a registered user credential signs: the credential by its reference, an assertion over the root act's challenge whose payload hash is the act's canonical bytes, the place in the key history it was made at as a frontier of credential facts, and the acting node's countersignature; versioned so a reader of the operating root's 171-byte form drops it; a certificate for a device's or a window's key may name the node that key serves inside what the credential answers, and binds the key to that node only when it counts; it counts when its credential is a root key at that place, the act survives every revocation of that credential, and the acting node is a certified device, grounded in three strata so devices that countersign each other ground nothing; a revocation counts unless its credential's revocation definitely voids it, so no waiting fact lets its device back in, and keeps the certificates its device countersigned only when it names them." ;
    x0k:concerns "identity", "devices", "revocation", "authorization", "security" ;
    x0k:cites implementation:identity\/key-history-credentials,
        implementation:identity\/user-credential,
        implementation:trust-mesh\/owner-devices-by-certificate ;
    x0k:implements architecture:identity ;
    folio:tangleCrate "crates/x0k-identity-types" ;
    folio:tangleRoot "src/device_cert_credential.rs" .
```

`architecture:identity` §2 makes a person's user credentials the root keys
of their identity, and says device keys are "certified by a root key the key
history holds". Until this chapter only one root key could certify a device:
the operating root, through `DeviceCertificate` and `DeviceRevocation` in
`entry::device_cert`, 171 and 156 fixed bytes with an Ed25519 issuer. A
security key or a password-wrapped key could register and revoke other
credentials (`implementation:identity/key-history-credentials`), but no
door accepted a device certificate it signed.

This chapter is that certificate, and the revocation beside it. The
central idea: a credential-signed device act carries its own place in the
key history, so a door judges it with the same three questions the key
history answers for every root act. Was the credential a root key at that
place? Did the act survive every revocation of the credential since? Did a
certified device of the owner countersign it?

The carried example is Alice. Her MacBook holds a certificate the operating
root signed. She registered a password-wrapped backup key. She pairs a new
phone: the phone's certificate is the backup key's assertion, filed and
countersigned by the MacBook. The phone later admits her tablet. Then she
loses the phone, and revokes it with the backup key.

The module sits behind `x0k-entry-types`' `credentials` feature, for the
reason the key history's credential facts do: it needs `x0k-user-credential`,
and WebAssembly guests that link `x0k-entry-types` must stay free of
`getrandom`. Without the feature, `DeviceFact` has the operating root's two
forms only, and a reader drops the credential form as bytes it does not
read.

## The act

A credential-signed device act has a body, an assertion and a
countersignature. The body is what the credential signs:

- the owner's genesis DID, so the act counts for one identity only;
- the credential, by its `CredentialRef`;
- the acting node's request id and device key, as every root act's
  challenge names them;
- its **frontier**, the credential facts it causally follows: its place in
  the key history;
- the change: certify a device key with its id, class, issue time and
  role, and for a device's or a window's key the node key it serves; or
  revoke a device key from a valid time, naming the device acts of that
  device it keeps.

The role says which of a machine's keys the certificate's key is: a node's,
a device's or a window's (`DeviceRole`, `entry::device_cert`). A certificate
in this chapter's first form names none, and reads as the operating root's
`v1` form does: a device, never a window.

A device's or a window's key serves one machine, whose node key is that
machine's identity in the fleet. A certificate for such a key may name that
node, as the operating root's `v5` form does (`entry::device_cert`, "The
node a device's key serves"). The node is in the body, so the credential's
assertion and the acting node's countersignature both cover it, and the
registry binds the key to the node (`DeviceRegistry::node_of`) only from a
certificate that counts. A certificate that names no node binds its key to
none: no reader takes a node from the acting node that filed it, or from
anything else outside the body the credential answered. A node's own key
names no node, as in the `v5` form, and `DeviceChange::node_key` reads the
node through `node_named_in`, so a change built with a node beside a role
that names none states no node and signs none.

The assertion is the credential's answer to the root act's challenge for
the body. The challenge's payload hash is the SHA-256 of the body's
canonical bytes, its kind is `DeviceCertificate` or `DeviceRevocation`, its
genesis DID is the owner's, and its acting node is the node that issues the
act. The countersignature is the acting node's Ed25519 signature over the
body. An act's id is the act id of its kind and body bytes
(`ActId::tagged`), so it names the request and the credential, never a
signature: a credential fact names a device act among the acts it follows
by this id.

<a name="chunk-act"></a><sub>[`src/device_cert_credential.rs`](../../crates/x0k-identity-types/src/device_cert_credential.rs) · `#act`</sub>

```rust {#act}
//! Device certificates and revocations a registered user credential signs,
//! and the strata that decide which of them count
//! (`implementation/identity/device-acts-by-credential.md`).

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use crate::Timestamp;
pub use x0k_user_credential::CredentialRef;
use x0k_user_credential::verify_root_act;

use super::credential_fact::{
    user_verified_for, ActId, CredentialAssertion, CredentialFactId, Frontier, GenesisDid, RootActChallenge, RootActKind,
    RootKey, UserCredential, MAX_PARENTS,
};
use super::device_cert::{node_named_in, DeviceClassCode, DeviceFact, DeviceRole, DEVICE_ID_LEN};
use super::succession::KeyHistory;

/// The domain a credential-signed certificate that names no role opens
/// with. No reader of the operating root's `x0k-device-cert:v1` form
/// accepts it.
pub const CREDENTIAL_CERTIFICATE_DOMAIN: &[u8] = b"x0k-device-cert:v2\0";

/// The domain a credential-signed certificate that names its key's role
/// opens with. No reader of the `v1` or `v2` forms accepts it.
pub const CREDENTIAL_ROLE_CERTIFICATE_DOMAIN: &[u8] = b"x0k-device-cert:v4\0";

/// The domain a credential-signed certificate that names its key's role and
/// the node key that key serves opens with: a device's or a window's. No
/// reader of the `v2` or `v4` forms accepts it.
pub const CREDENTIAL_NODE_CERTIFICATE_DOMAIN: &[u8] = b"x0k-device-cert:v6\0";

/// The domain a credential-signed revocation's bytes open with.
pub const CREDENTIAL_REVOCATION_DOMAIN: &[u8] = b"x0k-device-revoke:v2\0";

/// The domain the acting node's countersignature opens with.
pub const COUNTERSIGNATURE_DOMAIN: &[u8] = b"x0k-device-act-countersign:v1\0";

/// The most device acts one revocation names as kept.
pub const MAX_KEPT: usize = 4096;

/// The longest encoded credential-signed device act.
pub const MAX_DEVICE_ACT_LEN: usize = 256 * 1024;

/// What a credential-signed device act changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceChange {
    /// Certify `device_key` as the owner's key in `role`, serving the node
    /// `node`; a `role` of `None` is the first form's, which names none. A
    /// node counts only beside a device's or a window's role
    /// ([`DeviceChange::node_key`]).
    Certify {
        device_key: [u8; 32],
        device_id: [u8; DEVICE_ID_LEN],
        class: DeviceClassCode,
        issued_at: Timestamp,
        role: Option<DeviceRole>,
        node: Option<[u8; 32]>,
    },
    /// Revoke `device_key` from `valid_time`, keeping the device acts it
    /// countersigned that `keeps` names.
    Revoke { device_key: [u8; 32], valid_time: Timestamp, keeps: BTreeSet<ActId> },
}

impl DeviceChange {
    /// The root act this change is.
    pub fn kind(&self) -> RootActKind {
        match self {
            Self::Certify { .. } => RootActKind::DeviceCertificate,
            Self::Revoke { .. } => RootActKind::DeviceRevocation,
        }
    }

    /// The device key the change names.
    pub fn device_key(&self) -> [u8; 32] {
        match self {
            Self::Certify { device_key, .. } | Self::Revoke { device_key, .. } => *device_key,
        }
    }

    /// The time the change states: a certificate's issue time, a
    /// revocation's valid time.
    pub fn time(&self) -> Timestamp {
        match self {
            Self::Certify { issued_at, .. } => *issued_at,
            Self::Revoke { valid_time, .. } => *valid_time,
        }
    }

    /// The node key a certificate states its key serves, signed in the `v6`
    /// form: its node beside a device's or a window's role
    /// ([`node_named_in`]). A revocation, a node's own key and a key in no
    /// role state none.
    pub fn node_key(&self) -> Option<[u8; 32]> {
        match self {
            Self::Certify { role, node, .. } => node_named_in(*role, *node),
            Self::Revoke { .. } => None,
        }
    }
}

/// What the credential signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceActBody {
    pub genesis_did: GenesisDid,
    /// The credential that answers, by its reference.
    pub credential: CredentialRef,
    /// The acting node's nonce for this act.
    pub request_id: [u8; 32],
    /// The device key of the node that filed the request, issues the act
    /// and countersigns it.
    pub acting_node: [u8; 32],
    /// The credential facts this act causally follows.
    pub frontier: Frontier,
    pub change: DeviceChange,
}

/// One credential-signed device certificate or revocation, as an entry's
/// payload carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialDeviceAct {
    pub body: DeviceActBody,
    /// The credential's answer to the body's challenge.
    pub assertion: CredentialAssertion,
    /// The acting node's Ed25519 signature over the body.
    pub countersignature: [u8; 64],
}
```

### Its bytes

The encoding is fixed-order, and versioned by its domain. A certificate
that names a role and the node its key serves opens with
`x0k-device-cert:v6\0`, one that names a role alone with
`x0k-device-cert:v4\0`, one that names none with `x0k-device-cert:v2\0`,
and a revocation with `x0k-device-revoke:v2\0`. The certificate forms share
one counter, and no domain is a prefix of another: `v1`, `v3` and `v5` are
the operating root's, `v2`, `v4` and `v6` this chapter's, and
`x0k-device-cert:granted:v1\0` the enrollment grant's. A reader of the
operating root's form decodes by length, 171, 172, 205 or 156 bytes, and
then refuses any payload that does not open with that length's domain. A
credential-signed act of any of those lengths therefore fails that reader's
domain check, and every other length fails its length check: an old reader
drops the act, and never misreads it. A reader of this chapter's earlier
forms claims only bytes that open with their domains, so it hands a newer
certificate to the operating root's reader, which drops it the same way: a
reader that predates `v6` drops a certificate naming a node, and so binds
its key to no node. Readers ship first; a writer issues `v6` only once the
fleet reads it.

After the domain come the genesis DID as `did:key` prefixes it, the
credential reference, the request id, the acting node, and the frontier as
a four-byte count and its ids in ascending order. A certificate then writes
the device key, the device id, the class byte and the issue time. A
certificate that names a role then writes its byte, and one that names a
node then the node key. A revocation writes the device key, the valid time,
and the acts it keeps, counted and ascending like the frontier. The body is
followed by the assertion's own canonical encoding, after its four-byte
length, and the 64-byte countersignature. Decoding refuses ids out of
order, more ids than their bound, trailing bytes, and any bytes that are
not the act's one encoding; a `v6` certificate whose role is a node's is
not, since that body encodes as `v4`. The body alone decodes the same way:
it is what an approval request carries for the credential to answer
(`implementation:approver/credential-answer`), before any assertion
exists.

<a name="chunk-encoding"></a><sub>[`src/device_cert_credential.rs`](../../crates/x0k-identity-types/src/device_cert_credential.rs) · `#encoding`</sub>

```rust {#encoding}

/// The ids' count as a big-endian `u32`, then the ids.
fn put_ids<'a>(out: &mut Vec<u8>, ids: impl ExactSizeIterator<Item = &'a [u8; 32]>) {
    out.extend_from_slice(&(ids.len() as u32).to_be_bytes());
    for id in ids {
        out.extend_from_slice(id);
    }
}

impl DeviceActBody {
    /// The canonical bytes: the change's domain, the genesis DID, the
    /// credential, the request id, the acting node, the frontier, then the
    /// change's fields.
    pub fn encode(&self) -> Vec<u8> {
        let node = self.change.node_key();
        let mut out = match &self.change {
            DeviceChange::Certify { .. } if node.is_some() => CREDENTIAL_NODE_CERTIFICATE_DOMAIN.to_vec(),
            DeviceChange::Certify { role: None, .. } => CREDENTIAL_CERTIFICATE_DOMAIN.to_vec(),
            DeviceChange::Certify { role: Some(_), .. } => CREDENTIAL_ROLE_CERTIFICATE_DOMAIN.to_vec(),
            DeviceChange::Revoke { .. } => CREDENTIAL_REVOCATION_DOMAIN.to_vec(),
        };
        match self.genesis_did {
            GenesisDid::Ed25519(key) => {
                out.extend_from_slice(&[0xed, 0x01]);
                out.extend_from_slice(&key);
            }
        }
        out.extend_from_slice(&self.credential.0);
        out.extend_from_slice(&self.request_id);
        out.extend_from_slice(&self.acting_node);
        put_ids(&mut out, self.frontier.iter().map(|id| &id.0));
        match &self.change {
            DeviceChange::Certify { device_key, device_id, class, issued_at, role, .. } => {
                out.extend_from_slice(device_key);
                out.extend_from_slice(device_id);
                out.push(class.as_byte());
                out.extend_from_slice(&u64::from(*issued_at).to_be_bytes());
                if let Some(role) = role {
                    out.push(role.as_byte());
                }
                if let Some(node) = node {
                    out.extend_from_slice(&node);
                }
            }
            DeviceChange::Revoke { device_key, valid_time, keeps } => {
                out.extend_from_slice(device_key);
                out.extend_from_slice(&u64::from(*valid_time).to_be_bytes());
                put_ids(&mut out, keeps.iter().map(|act| &act.0));
            }
        }
        out
    }

    /// The root act's challenge the credential answers: the body's bytes as
    /// its payload, so its payload hash is their SHA-256.
    pub fn challenge(&self) -> RootActChallenge {
        RootActChallenge::new(&self.encode(), self.request_id, self.change.kind(), self.genesis_did, self.acting_node)
    }

    /// The act's id, as a credential fact names it among the acts it
    /// follows.
    pub fn act_id(&self) -> ActId {
        ActId::tagged(self.change.kind().name(), &self.encode())
    }

    /// Whether the body names no more ids than an act may.
    pub fn within_bounds(&self) -> bool {
        self.frontier.len() <= MAX_PARENTS
            && match &self.change {
                DeviceChange::Certify { .. } => true,
                DeviceChange::Revoke { keeps, .. } => keeps.len() <= MAX_KEPT,
            }
    }

    /// The body whose canonical bytes are `bytes`, and nothing else: what
    /// an approval request carries for a credential to answer. Decoding
    /// does not verify.
    pub fn decode(bytes: &[u8]) -> Result<Self, DeviceActError> {
        if bytes.len() > MAX_DEVICE_ACT_LEN {
            return Err(DeviceActError::TooLong);
        }
        let mut reader = Reader(bytes);
        let body = reader.body()?;
        if !reader.0.is_empty() {
            return Err(DeviceActError::Trailing);
        }
        if body.encode() != bytes {
            return Err(DeviceActError::NotCanonical);
        }
        Ok(body)
    }
}

/// The bytes the acting node countersigns: the domain, then the body.
fn countersigned_bytes(body: &DeviceActBody) -> Vec<u8> {
    let mut bytes = COUNTERSIGNATURE_DOMAIN.to_vec();
    bytes.extend_from_slice(&body.encode());
    bytes
}

impl CredentialDeviceAct {
    /// The act whose body `assertion` answers, countersigned by
    /// `acting_node`, the key the body names as its acting node.
    pub fn countersigned(body: DeviceActBody, assertion: CredentialAssertion, acting_node: &SigningKey) -> Self {
        let countersignature = acting_node.sign(&countersigned_bytes(&body)).to_bytes();
        Self { body, assertion, countersignature }
    }

    /// Whether the countersignature is the body's acting node's.
    pub fn verify_countersignature(&self) -> bool {
        VerifyingKey::from_bytes(&self.body.acting_node).is_ok_and(|key| {
            key.verify_strict(&countersigned_bytes(&self.body), &Signature::from_bytes(&self.countersignature)).is_ok()
        })
    }

    pub fn act_id(&self) -> ActId {
        self.body.act_id()
    }

    /// Whether this is a certificate that names its key a window's presence
    /// key, which is no device.
    pub fn certifies_a_window(&self) -> bool {
        matches!(self.body.change, DeviceChange::Certify { role: Some(DeviceRole::Window), .. })
    }

    /// Whether this is a revocation that keeps the act `act`.
    pub fn keeps(&self, act: &ActId) -> bool {
        matches!(&self.body.change, DeviceChange::Revoke { keeps, .. } if keeps.contains(act))
    }

    /// The payload bytes: the body, the assertion after its length, and the
    /// countersignature.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.body.encode();
        let assertion = self.assertion.encode();
        out.extend_from_slice(&(assertion.len() as u32).to_be_bytes());
        out.extend_from_slice(&assertion);
        out.extend_from_slice(&self.countersignature);
        out
    }

    /// The act whose canonical bytes are `bytes`, and nothing else.
    /// Decoding does not verify; the registry does.
    pub fn decode(bytes: &[u8]) -> Result<Self, DeviceActError> {
        if bytes.len() > MAX_DEVICE_ACT_LEN {
            return Err(DeviceActError::TooLong);
        }
        let mut reader = Reader(bytes);
        let act = reader.act()?;
        if !reader.0.is_empty() {
            return Err(DeviceActError::Trailing);
        }
        if act.encode() != bytes {
            return Err(DeviceActError::NotCanonical);
        }
        Ok(act)
    }
}

/// Whether `bytes` open with a credential-signed device act's domain.
pub fn is_credential_act(bytes: &[u8]) -> bool {
    bytes.starts_with(CREDENTIAL_CERTIFICATE_DOMAIN)
        || bytes.starts_with(CREDENTIAL_ROLE_CERTIFICATE_DOMAIN)
        || bytes.starts_with(CREDENTIAL_NODE_CERTIFICATE_DOMAIN)
        || bytes.starts_with(CREDENTIAL_REVOCATION_DOMAIN)
}

/// Why bytes are not a credential-signed device act.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeviceActError {
    #[error("a credential-signed device act is at most {MAX_DEVICE_ACT_LEN} bytes")]
    TooLong,
    #[error("the bytes do not open with a credential-signed device act's domain")]
    Domain,
    #[error("the act names an unknown DID type, device class or key role")]
    UnknownTag,
    #[error("the act names more ids than its bound, or names them out of order")]
    Ids,
    #[error("the assertion does not decode")]
    Assertion,
    #[error("the bytes end inside a field")]
    Truncated,
    #[error("bytes follow the act")]
    Trailing,
    #[error("the bytes are not the act's canonical encoding")]
    NotCanonical,
}
```

The reader is the encoding read back, field by field.

<a name="chunk-reader"></a><sub>[`src/device_cert_credential.rs`](../../crates/x0k-identity-types/src/device_cert_credential.rs) · `#reader`</sub>

```rust {#reader}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], DeviceActError> {
        if self.0.len() < length {
            return Err(DeviceActError::Truncated);
        }
        let (head, rest) = self.0.split_at(length);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], DeviceActError> {
        let mut array = [0u8; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    fn time(&mut self) -> Result<Timestamp, DeviceActError> {
        Ok(Timestamp::from(u64::from_be_bytes(self.array()?)))
    }

    fn ids(&mut self, most: usize) -> Result<Vec<[u8; 32]>, DeviceActError> {
        let count = u32::from_be_bytes(self.array()?) as usize;
        if count > most {
            return Err(DeviceActError::Ids);
        }
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            ids.push(self.array()?);
        }
        if !ids.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(DeviceActError::Ids);
        }
        Ok(ids)
    }

    fn body(&mut self) -> Result<DeviceActBody, DeviceActError> {
        // `Some((names_role, names_node))` for a certificate, `None` for a
        // revocation.
        let certify = if self.0.starts_with(CREDENTIAL_CERTIFICATE_DOMAIN) {
            self.take(CREDENTIAL_CERTIFICATE_DOMAIN.len())?;
            Some((false, false))
        } else if self.0.starts_with(CREDENTIAL_ROLE_CERTIFICATE_DOMAIN) {
            self.take(CREDENTIAL_ROLE_CERTIFICATE_DOMAIN.len())?;
            Some((true, false))
        } else if self.0.starts_with(CREDENTIAL_NODE_CERTIFICATE_DOMAIN) {
            self.take(CREDENTIAL_NODE_CERTIFICATE_DOMAIN.len())?;
            Some((true, true))
        } else if self.0.starts_with(CREDENTIAL_REVOCATION_DOMAIN) {
            self.take(CREDENTIAL_REVOCATION_DOMAIN.len())?;
            None
        } else {
            return Err(DeviceActError::Domain);
        };
        if self.take(2)? != &[0xed_u8, 0x01][..] {
            return Err(DeviceActError::UnknownTag);
        }
        let genesis_did = GenesisDid::Ed25519(self.array()?);
        let credential = CredentialRef(self.array()?);
        let request_id = self.array()?;
        let acting_node = self.array()?;
        let frontier = self.ids(MAX_PARENTS)?.into_iter().map(CredentialFactId).collect();
        let device_key = self.array()?;
        let change = if let Some((names_role, names_node)) = certify {
            let device_id = self.array()?;
            let class = DeviceClassCode::from_byte(self.take(1)?[0]).ok_or(DeviceActError::UnknownTag)?;
            let issued_at = self.time()?;
            let role = match names_role {
                true => Some(DeviceRole::from_byte(self.take(1)?[0]).ok_or(DeviceActError::UnknownTag)?),
                false => None,
            };
            let node = match names_node {
                true => Some(self.array()?),
                false => None,
            };
            DeviceChange::Certify { device_key, device_id, class, issued_at, role, node }
        } else {
            let valid_time = self.time()?;
            let keeps = self.ids(MAX_KEPT)?.into_iter().map(ActId).collect();
            DeviceChange::Revoke { device_key, valid_time, keeps }
        };
        Ok(DeviceActBody { genesis_did, credential, request_id, acting_node, frontier, change })
    }

    fn act(&mut self) -> Result<CredentialDeviceAct, DeviceActError> {
        let body = self.body()?;
        let length = u32::from_be_bytes(self.array()?) as usize;
        let assertion = CredentialAssertion::decode(self.take(length)?).map_err(|_| DeviceActError::Assertion)?;
        let countersignature = self.array()?;
        Ok(CredentialDeviceAct { body, assertion, countersignature })
    }
}
```

## Where an act counts

An act is **authorized at its place** under a key history when three
things hold, each read from the act and the facts its frontier reaches:

1. **It is this identity's, and the acting node countersigned it.** The
   body names the history's genesis DID, and the countersignature verifies
   under the acting node the body names.
2. **Its credential was a root key at its place.** The root keys at the
   act's frontier (`root_keys_at`) include the credential the body's
   reference names. A frontier naming a fact this node has not placed is
   `Behind`, and the act is not authorized yet. This is §3's "at the
   entry's place in the key history".
3. **The credential answered this act.** The assertion verifies against the
   credential over the body's challenge. A device act needs no user
   verification beyond a touch (`RootActKind::needs_user_verification`),
   and the check reads that from the challenge's kind.

A frontier's facts have fixed causal pasts, so nothing that arrives later
changes whether an act was authorized at its place.

A certificate **stands** when, beyond that, its credential survived:
`root_key_at` for the credential's key at the frontier answers with the
same credential, which is `Behind` while a waiting fact could revoke it or
a key up its chain, and `act_survives` holds for the act's id, the
credential's key and the frontier. Every authorized revocation of the
credential then names the certificate in its causal past, and so does every
notice of a succession that retired it. A certificate concurrent with its
credential's revocation is void, whatever frontier it cites, as §4 has it
for every act of a revoked key.

A revocation is judged in the other failure direction. It applies when it
is authorized at its place and is **not voided**: `act_survives` does not
answer `false`. A definite revocation of its credential that does not name
it voids it, so a credential revoked after theft cannot go on revoking
devices from an old frontier, its owner's re-keyed devices among them. An
answer of `Behind` does not void it. A revocation refused while a fact
waited would let its device back in, and a revoked device could keep that
fact waiting: through a second stolen credential it can file a revocation
of the revoking credential that names a parent nobody holds, and the key
history keeps such a revocation waiting because it aims at its approver's
remover. What remains is recoverable: a thief's credential that revokes the
credential which revoked a device voids that device revocation, until the
owner revokes the thief's credential and the remover rule restores both.

The credential's answer is judged by the tier the key history holds now
(`user_verified_for`, `implementation:identity/key-history-credentials`).
A raw platform key answers everyday acts only, so a certificate it signed
admits no device, whenever it was made, while a revocation it signed, once
the owner registered it, keeps taking its device out: a revocation only
narrows. No production device act was signed by a platform key before this
rule.

<a name="chunk-stands"></a><sub>[`src/device_cert_credential.rs`](../../crates/x0k-identity-types/src/device_cert_credential.rs) · `#stands`</sub>

```rust {#stands}

impl CredentialDeviceAct {
    /// The credential that answered this act, when the act is authorized
    /// at its own place: it names the history's genesis DID, its acting node
    /// countersigned it, the credential its reference names is a root key
    /// at its frontier, and the assertion is that credential's answer.
    pub fn authorized_at_place(&self, history: &KeyHistory) -> Option<UserCredential> {
        let body = &self.body;
        if body.genesis_did != history.genesis_did() || !body.within_bounds() || !self.verify_countersignature() {
            return None;
        }
        let credential = history.root_keys_at(&body.frontier).ok()?.into_iter().find_map(|root| match root {
            RootKey::Credential(credential) if credential.credential_ref() == body.credential => Some(credential),
            _ => None,
        })?;
        let challenge = body.challenge();
        let flags = verify_root_act(&credential, &challenge, &self.assertion).ok()?;
        user_verified_for(challenge.kind, &credential, flags).then_some(credential)
    }

    /// Whether this act is authorized at its place and no revocation or
    /// notice the history holds definitely voids it; `Behind` does not.
    pub fn not_voided(&self, history: &KeyHistory) -> bool {
        self.authorized_at_place(history).is_some_and(|credential| {
            history.act_survives(&self.act_id(), &credential.key_fingerprint(), &self.body.frontier) != Ok(false)
        })
    }

    /// Whether this act stands under `history`: authorized at its place,
    /// its credential's key not `Behind` there, and the act surviving every
    /// revocation and notice the history holds. A certificate counts only
    /// when it stands; a revocation, when it is not voided.
    pub fn stands(&self, history: &KeyHistory) -> bool {
        let Some(credential) = self.authorized_at_place(history) else {
            return false;
        };
        let fingerprint = credential.key_fingerprint();
        let named = matches!(
            history.root_key_at(&fingerprint, &self.body.frontier),
            Ok(Some(RootKey::Credential(ref held))) if *held == credential
        );
        named && history.act_survives(&self.act_id(), &fingerprint, &self.body.frontier) == Ok(true)
    }
}
```

## Which devices may countersign

`x0k-user-credential` states the obligation this section meets: a root
act's record counts only when the acting node it names countersigns it as a
certified device. A credential alone is then not enough to certify a
device. A thief who phished one assertion still needs one of the owner's
devices to file it.

"A certified device" is a question about the same facts the registry is
folding, and a naive reading regresses: the phone countersigns the tablet's
certificate, so the tablet counts only if the phone does, and the phone
counts only if the MacBook does. Two devices could also countersign each
other's certificates, and each would count because the other did. The
registry settles it with a ground and three strata, each reading only what
the strata before it fixed.

- **The grounds.** Two, one per direction. The certificate ground is the
  current operating root and every device a certificate in the operating
  root's form by that root certifies: a superseded root, and a device only
  it certified, do not countersign a certificate, because after a
  succession they re-certify beneath the successor, as their own entries
  must, and so does every device certified through them. The revocation
  ground is wider: every operating root the history has held and every
  device a certificate in that form certifies, since a wide set of
  countersigners only lets more devices be taken out.
- **Stratum one: who was ever certified.** Starting from the revocation
  ground, a credential-signed certificate that is not voided adds its
  device when its acting node is already in the set. This repeats until
  nothing changes. It only adds, so it ends, after at most one round per
  certificate, and it is the least such set: two devices that countersign
  each other, and that nothing in the ground reaches, are never in it. A
  fact that waits cannot shrink it, and a certificate a revoked credential
  signs from an old frontier does not join it.
- **Stratum two: the revocations that apply.** A credential-signed
  revocation that is not voided applies when its acting node is in stratum
  one's set. Revocations do not take part in stratum one, so no revocation
  decides whether another revocation's countersigner counts.
- **Stratum three: who is certified.** From the certificate ground, over the
  certificates that stand, and a certificate counts only while every
  revocation of its countersigner keeps it. A revocation in the operating
  root's form names no act it keeps, so it keeps none; a credential-signed
  revocation keeps the device acts its `keeps` names. When Alice revokes the
  lost phone, the tablet the phone admitted stays certified exactly when her
  revocation names the tablet's certificate. The operating root's own
  countersignature is never cut.

A certificate that names a window's key takes no part in any of it. A
window is no device: it is not certified, it countersigns nothing, and no
revocation it filed applies.

A device's certificate is the one counting certificate for its key with the
latest issue time, then the greatest act id. Two copies with the same `act_id`
carry the same unsigned body and are the same act: `judge` deduplicates them
so no rank, digest, or equality check ever depends on signature bytes. Both forms can certify one key; the device is
certified when either counts. A credential-signed certificate has no
issuer's window: the device is certified at every time asked about until a
revocation dated at or before it, since its credential's revocation already
voided it unless it causally preceded the revocation. Each applied
revocation takes its device out from its valid time, the earliest when
there are several, as the operating root's revocations do.

The node a key serves is read by the same order, from the counting
certificates that name one: a later certificate that names no node, such as
a class reissue in the `v4` form, leaves the node an earlier `v6` one bound,
since naming no node is not a word about the node at all. A later `v6`
certificate naming another node moves the key to it.

<a name="chunk-strata"></a><sub>[`src/device_cert_credential.rs`](../../crates/x0k-identity-types/src/device_cert_credential.rs) · `#strata`</sub>

```rust {#strata}

/// What the credential-signed acts among a registry's facts decide.
#[derive(Debug, Clone, Default)]
pub(crate) struct CredentialActs {
    /// The certificate that counts for each device key.
    pub(crate) certified: BTreeMap<[u8; 32], CredentialDeviceAct>,
    /// The earliest valid time of an applied revocation, per device key.
    pub(crate) revoked: BTreeMap<[u8; 32], Timestamp>,
    /// The counting certificate that names a node, per device key: the
    /// latest of those, by the order `certified` settles by.
    pub(crate) naming_a_node: BTreeMap<[u8; 32], CredentialDeviceAct>,
    /// Every legacy raw-bytes digest (`blake3::hash(&act.encode())`) observed
    /// across all standing copies of each counting `act_id`, so ceilings
    /// issued before signature-invariant digests still bind regardless of
    /// arrival order when a malleated copy is published beside the original.
    pub(crate) legacy_digests: BTreeMap<ActId, BTreeSet<[u8; 32]>>,
}

impl PartialEq for CredentialActs {
    fn eq(&self, other: &Self) -> bool {
        // Two copies with the same `act_id` carry the same unsigned `body` and
        // are the same act; comparing by `body` keeps `DeviceRegistry::fold`
        // order-insensitive without ever ranking on signature bytes.
        self.revoked == other.revoked
            && self.certified.len() == other.certified.len()
            && self.certified.iter().zip(other.certified.iter()).all(|((k1, a1), (k2, a2))| k1 == k2 && a1.body == a2.body)
            && self.naming_a_node.len() == other.naming_a_node.len()
            && self
                .naming_a_node
                .iter()
                .zip(other.naming_a_node.iter())
                .all(|((k1, a1), (k2, a2))| k1 == k2 && a1.body == a2.body)
    }
}

impl Eq for CredentialActs {}

/// `ground` and every device a certificate among `certificates` adds,
/// repeated to a fixpoint: a certificate adds its device when its acting
/// node is in the set and `kept` holds for it.
fn grounded(
    ground: &BTreeSet<[u8; 32]>,
    certificates: &[&CredentialDeviceAct],
    kept: impl Fn(&CredentialDeviceAct) -> bool,
) -> BTreeSet<[u8; 32]> {
    let mut set = ground.clone();
    loop {
        let before = set.len();
        for &certificate in certificates {
            if set.contains(&certificate.body.acting_node) && kept(certificate) {
                set.insert(certificate.body.change.device_key());
            }
        }
        if set.len() == before {
            return set;
        }
    }
}

/// Every operating root `history` has held: its genesis root and each
/// successor.
pub fn operating_roots(history: &KeyHistory) -> BTreeSet<[u8; 32]> {
    std::iter::once(history.anchor().genesis_operating_root)
        .chain(history.accepted().iter().map(|succession| succession.successor))
        .collect()
}

/// The order two counting certificates for one device settle by: issue
/// time, then act id. Two copies with the same `act_id` are the same act
/// (identical unsigned body) and never rank by signature bytes.
fn cert_act_rank(certificate: &CredentialDeviceAct) -> (Timestamp, ActId) {
    (certificate.body.change.time(), certificate.act_id())
}
```

The judgement is the grounds and the three strata in order.
`certified_by_root` is every device key a certificate in the operating
root's form certifies, `certified_by_current` those whose certificate the
current operating root signed, and `revoked_by_root` those an operating
root's revocation names; the registry folds all three before it reaches
this.

<a name="chunk-judge"></a><sub>[`src/device_cert_credential.rs`](../../crates/x0k-identity-types/src/device_cert_credential.rs) · `#judge`</sub>

```rust {#judge}

impl CredentialActs {
    /// The credential-signed acts among `facts` judged under `history`, in
    /// the ground and three strata.
    pub(crate) fn judge(
        history: &KeyHistory,
        certified_by_root: &BTreeSet<[u8; 32]>,
        certified_by_current: &BTreeSet<[u8; 32]>,
        revoked_by_root: &BTreeSet<[u8; 32]>,
        facts: &[DeviceFact],
    ) -> Self {
        let authorized: Vec<&CredentialDeviceAct> = facts
            .iter()
            .filter_map(|fact| match fact {
                DeviceFact::ByCredential(act) => Some(act),
                _ => None,
            })
            .filter(|act| !act.certifies_a_window() && act.not_voided(history))
            .collect();
        let (placed, revocations): (Vec<&CredentialDeviceAct>, Vec<&CredentialDeviceAct>) =
            authorized.into_iter().partition(|act| matches!(act.body.change, DeviceChange::Certify { .. }));
        let standing: Vec<&CredentialDeviceAct> = placed.iter().copied().filter(|certificate| certificate.stands(history)).collect();
        let root = history.current_key();
        let mut ground = certified_by_current.clone();
        ground.insert(root);
        let revocation_ground: BTreeSet<[u8; 32]> = operating_roots(history).union(certified_by_root).copied().collect();
        let ever = grounded(&revocation_ground, &placed, |_| true);
        let applied: Vec<&CredentialDeviceAct> =
            revocations.into_iter().filter(|revocation| ever.contains(&revocation.body.acting_node)).collect();
        let kept = |certificate: &CredentialDeviceAct| {
            let countersigner = certificate.body.acting_node;
            countersigner == root
                || (!revoked_by_root.contains(&countersigner)
                    && applied
                        .iter()
                        .filter(|revocation| revocation.body.change.device_key() == countersigner)
                        .all(|revocation| revocation.keeps(&certificate.act_id())))
        };
        let certified = grounded(&ground, &standing, kept);
        let mut acts = Self::default();
        let mut seen_acts: BTreeSet<ActId> = BTreeSet::new();
        for &certificate in &standing {
            if !certified.contains(&certificate.body.acting_node) || !kept(certificate) {
                continue;
            }
            let act_id = certificate.act_id();
            acts.legacy_digests
                .entry(act_id)
                .or_default()
                .insert(*blake3::hash(&certificate.encode()).as_bytes());
            // Two copies with the same `act_id` are the same act: dedupe after
            // recording the copy's legacy digest so no rank or set ever depends
            // on signature bytes.
            if !seen_acts.insert(act_id) {
                continue;
            }
            let device = certificate.body.change.device_key();
            let better = acts.certified.get(&device).is_none_or(|held| cert_act_rank(certificate) > cert_act_rank(held));
            if better {
                acts.certified.insert(device, certificate.clone());
            }
            let names_a_node = certificate.body.change.node_key().is_some();
            if names_a_node && acts.naming_a_node.get(&device).is_none_or(|held| cert_act_rank(certificate) > cert_act_rank(held)) {
                acts.naming_a_node.insert(device, certificate.clone());
            }
        }
        for revocation in &applied {
            let (device, valid_time) = (revocation.body.change.device_key(), revocation.body.change.time());
            acts.revoked
                .entry(device)
                .and_modify(|held| {
                    if valid_time < *held {
                        *held = valid_time;
                    }
                })
                .or_insert(valid_time);
        }
        acts
    }
}
```

## What the spine reader asks

The spine reader closes a second circle
(`implementation:trust-mesh/owner-devices-by-certificate`). A credential
fact counts only when the acting node it names wrote it as one of the
owner's certified devices. Which devices are certified now depends on
credential facts, because a credential signs certificates; and which
credential facts count depends on which devices are certified.

The reader breaks it by judging a writer at the certificate's own place.
`certified_at_place` names the devices whose credential-signed certificate
is authorized at its frontier and was countersigned by a writer already
counted. That reads only the facts the frontier reaches, so counting more
facts never takes a device back out, and the reader can grow its writers
one round at a time until no round adds one. Whether the certificate
survived is the registry's later verdict on the device's status. It does
not decide whether the device's countersignature on a credential fact
counted, the same stance the reader takes for a device the operating root
certified and later revoked: a writer is judged by the certificate it held
when it wrote. A thief's device certified through a stolen credential gains
little from this: every credential fact it files still needs a root key's
approval, and the stolen credential's facts concurrent with its revocation
are void.

<a name="chunk-at-place"></a><sub>[`src/device_cert_credential.rs`](../../crates/x0k-identity-types/src/device_cert_credential.rs) · `#at-place`</sub>

```rust {#at-place}

/// The devices whose credential-signed certificate among `devices` is
/// authorized at its own place under `history` and was countersigned by
/// one of `writers`.
pub fn certified_at_place(history: &KeyHistory, devices: &[DeviceFact], writers: &BTreeSet<[u8; 32]>) -> BTreeSet<[u8; 32]> {
    devices
        .iter()
        .filter_map(|fact| match fact {
            DeviceFact::ByCredential(act) => Some(act),
            _ => None,
        })
        .filter(|act| matches!(act.body.change, DeviceChange::Certify { .. }) && !act.certifies_a_window() && writers.contains(&act.body.acting_node))
        .filter(|act| act.authorized_at_place(history).is_some())
        .map(|act| act.body.change.device_key())
        .collect()
}
```

## What the tests pin

The tests use a password-wrapped key as Alice's backup credential, a
software Ed25519 key that answers by signing the challenge's encoding.
Alice's history is the legacy one, anchored on her operating root.

The cases follow the rules above: a certificate the backup key signed at a
place where it is a root key, countersigned by the operating-root-certified
MacBook, admits the phone; an unregistered credential, a place before the
registration, a place this node does not hold, and another identity's act
admit nothing; a certificate after its credential's revocation, or
concurrent with it, is void, even where the credential is still a root key
at the certificate's place, and one the revocation names among the acts it
follows stands; a missing or foreign countersignature, an uncertified
acting node and a device certifying itself admit nothing, and the operating
root may countersign; a certificate over a window's key certifies no device,
and a window countersigns no certificate or revocation and names no writer;
a certificate that names no role reads as a device, as does one that names a
node or a device; a reader that predates roles drops one that names a role; the operating root's form keeps working beside the
credential form; a reader of that form drops the credential form at any
length; the encoding round-trips and refuses junk; a tampered body is no
longer what the credential answered; a registered platform key's
certificate admits nothing while its revocation takes a device out, and an
unregistered platform key's revocation takes out nothing; a credential's revocation takes a
device out from its valid time, stays applied while a revocation of its
credential waits, and applies to nothing once that revocation voids it; a
waiting fact does not take away a
revocation's countersigner; a device's revocation keeps the certificates it countersigned only when it
names them, and the operating root's revocation keeps none; devices that
countersign each other ground nothing; the fold is order-insensitive; a
certificate that names its node binds its key to that node, and one whose
node moved after its credential answered, whose assertion does not verify,
whose credential is no root key at its place, or that has no
countersignature binds none; a certificate binds its key to the node it
names and to no other, not the acting node's; a `v2` or `v4` certificate,
and a node's own key, bind none, and a `v6` body naming a node's role is
not canonical; a reader that predates `v6` drops it; a later certificate
naming no node leaves the node bound, and one naming another node moves
it; the current operating root's `v5` certificate names the node before a
credential's `v6`, and a predecessor's after it; and a
certificate is a writer's at its place even while the registry voids it,
and never from a place before its credential's registration.

<a name="chunk-tests"></a><sub>[`src/device_cert_credential.rs`](../../crates/x0k-identity-types/src/device_cert_credential.rs) · `#tests`</sub>

```rust {#tests}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential_fact::{Approver, CredentialAlgorithm, CredentialBody, CredentialChange, CredentialFact, CredentialKind};
    use crate::device_cert::{
        device_id_of, DeviceCertError, DeviceCertificate, DeviceRegistry, DeviceRevocation, DeviceStatus, CERTIFICATE_LEN,
        NODE_NAMING_CERTIFICATE_LEN, REVOCATION_LEN, ROLE_CERTIFICATE_LEN,
    };
    use crate::succession::KeyAnchor;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn pk(key: &SigningKey) -> [u8; 32] {
        key.verifying_key().to_bytes()
    }

    fn ts(micros: u64) -> Timestamp {
        Timestamp::from(micros)
    }

    /// Alice's operating root, whose key her DID names.
    fn root() -> SigningKey {
        key(1)
    }

    /// Her MacBook, which the operating root certified.
    fn macbook() -> SigningKey {
        key(2)
    }

    fn phone() -> SigningKey {
        key(3)
    }

    fn tablet() -> SigningKey {
        key(4)
    }

    /// A credential the tests answer with: its record and its assertion
    /// over a challenge.
    trait Answers {
        fn credential(&self) -> UserCredential;
        fn answer(&self, challenge: &RootActChallenge) -> CredentialAssertion;
    }

    /// A password-wrapped credential: it answers by knowledge, signing the
    /// challenge's encoding.
    struct Wrapped(SigningKey);

    impl Answers for Wrapped {
        fn credential(&self) -> UserCredential {
            UserCredential::new(CredentialKind::PasswordWrapped, CredentialAlgorithm::EdDsa, &pk(&self.0))
                .expect("an Ed25519 key is a password-wrapped credential")
        }

        fn answer(&self, challenge: &RootActChallenge) -> CredentialAssertion {
            CredentialAssertion::Ed25519 { signature: self.0.sign(&challenge.encode()).to_bytes() }
        }
    }

    /// A raw platform key of the MacBook: a P-256 key signing the challenge's
    /// encoding raw.
    struct Platform(p256::ecdsa::SigningKey);

    impl Platform {
        fn new(seed: u8) -> Self {
            Self(p256::ecdsa::SigningKey::from_slice(&[seed; 32]).expect("a P-256 key"))
        }
    }

    impl Answers for Platform {
        fn credential(&self) -> UserCredential {
            let public = self.0.verifying_key().to_encoded_point(false);
            UserCredential::new(CredentialKind::PlatformBound { device_key: pk(&macbook()) }, CredentialAlgorithm::Es256, public.as_bytes())
                .expect("a P-256 key is a platform-bound credential")
        }

        fn answer(&self, challenge: &RootActChallenge) -> CredentialAssertion {
            let signature: p256::ecdsa::Signature = p256::ecdsa::signature::Signer::sign(&self.0, &challenge.encode());
            CredentialAssertion::P256 { signature: signature.to_der().as_bytes().to_vec() }
        }
    }

    /// Alice's backup key, registered by her operating root.
    fn backup() -> Wrapped {
        Wrapped(key(11))
    }

    /// A key the operating root never registered, or registers later.
    fn spare() -> Wrapped {
        Wrapped(key(12))
    }

    fn history() -> KeyHistory {
        KeyHistory::genesis(KeyAnchor::legacy(pk(&root())))
    }

    fn genesis() -> GenesisDid {
        GenesisDid::Ed25519(pk(&root()))
    }

    fn credential_body(change: CredentialChange, approver: Approver, request: u8, parents: &[CredentialFactId], acts: &[ActId]) -> CredentialBody {
        CredentialBody {
            genesis_did: genesis(),
            change,
            approver,
            request_id: [request; 32],
            acting_node: pk(&macbook()),
            parents: parents.iter().copied().collect(),
            acts: acts.iter().copied().collect(),
        }
    }

    /// The operating root's credential fact, filed by the MacBook.
    fn by_root(change: CredentialChange, request: u8, parents: &[CredentialFactId], acts: &[ActId]) -> CredentialFact {
        let body = credential_body(change, Approver::OperatingRoot(pk(&root())), request, parents, acts);
        CredentialFact::signed_by_operating_root(body, &root())
    }

    /// `approver`'s credential fact, filed by the MacBook.
    fn by_credential(approver: &impl Answers, change: CredentialChange, request: u8, parents: &[CredentialFactId], acts: &[ActId]) -> CredentialFact {
        let fingerprint = approver.credential().key_fingerprint();
        let body = credential_body(change, Approver::Credential(fingerprint), request, parents, acts);
        let assertion = approver.answer(&body.challenge());
        CredentialFact::asserted(body, assertion)
    }

    /// `operating`'s credential fact as the operating root, filed by it.
    fn by_root_key(operating: &SigningKey, change: CredentialChange, request: u8) -> CredentialFact {
        let mut body = credential_body(change, Approver::OperatingRoot(pk(operating)), request, &[], &[]);
        body.acting_node = pk(operating);
        CredentialFact::signed_by_operating_root(body, operating)
    }

    /// The operating root registers the backup key.
    fn registration() -> CredentialFact {
        by_root(CredentialChange::Register(backup().credential()), 1, &[], &[])
    }

    fn revoke_credential(credential: &impl Answers) -> CredentialChange {
        CredentialChange::Revoke(credential.credential().key_fingerprint())
    }

    /// The MacBook's certificate, in the operating root's form.
    fn macbook_certificate() -> DeviceFact {
        let macbook = pk(&macbook());
        DeviceFact::Certified(DeviceCertificate::issue(&root(), macbook, device_id_of(&macbook), DeviceClassCode::Workstation, ts(1)))
    }

    fn certify(device: &SigningKey) -> DeviceChange {
        certify_as(device, Some(DeviceRole::Device))
    }

    fn certify_as(device: &SigningKey, role: Option<DeviceRole>) -> DeviceChange {
        DeviceChange::Certify {
            device_key: pk(device),
            device_id: device_id_of(&pk(device)),
            class: DeviceClassCode::Handheld,
            issued_at: ts(2),
            role,
            node: None,
        }
    }

    /// The `v6` form, for tests only: certify `device`'s key in `role` as
    /// serving the node `node`.
    fn certify_serving(device: &SigningKey, role: DeviceRole, node: [u8; 32]) -> DeviceChange {
        DeviceChange::Certify {
            device_key: pk(device),
            device_id: device_id_of(&pk(device)),
            class: DeviceClassCode::Handheld,
            issued_at: ts(2),
            role: Some(role),
            node: Some(node),
        }
    }

    /// The node key of the machine the phone's key serves.
    fn phone_node() -> [u8; 32] {
        pk(&key(20))
    }

    fn revoke(device: &SigningKey, keeps: &[ActId]) -> DeviceChange {
        DeviceChange::Revoke { device_key: pk(device), valid_time: ts(5), keeps: keeps.iter().copied().collect() }
    }

    fn act_body(approver: &impl Answers, acting: &SigningKey, frontier: &[CredentialFactId], change: DeviceChange) -> DeviceActBody {
        DeviceActBody {
            genesis_did: genesis(),
            credential: approver.credential().credential_ref(),
            request_id: [7; 32],
            acting_node: pk(acting),
            frontier: frontier.iter().copied().collect(),
            change,
        }
    }

    /// The act `approver` answers at `frontier`, filed and countersigned by
    /// `acting`.
    fn act(approver: &impl Answers, acting: &SigningKey, frontier: &[CredentialFactId], change: DeviceChange) -> CredentialDeviceAct {
        let body = act_body(approver, acting, frontier, change);
        let assertion = approver.answer(&body.challenge());
        CredentialDeviceAct::countersigned(body, assertion, acting)
    }

    fn place_of(ids: &[CredentialFactId]) -> Frontier {
        ids.iter().copied().collect()
    }

    fn status(history: &KeyHistory, facts: &[DeviceFact], device: &SigningKey) -> DeviceStatus {
        DeviceRegistry::fold(history, facts).status(&pk(device), ts(3))
    }

    // ── Who certifies ────────────────────────────────────────────

    #[test]
    fn a_certificate_a_registered_credential_signed_admits_the_device() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let phone_certificate = act(&backup(), &macbook(), &[registered.id()], certify(&phone()));
        let facts = [macbook_certificate(), DeviceFact::ByCredential(phone_certificate.clone())];
        let registry = DeviceRegistry::fold(&history, &facts);
        assert_eq!(registry.status(&pk(&phone()), ts(3)), DeviceStatus::Certified);
        assert_eq!(registry.credential_certificate(&pk(&phone())), Some(&phone_certificate));
        assert!(registry.certified_keys().any(|key| *key == pk(&phone())), "the phone is among the certified keys");
        assert!(registry.valid_devices_at(ts(3)).contains(&pk(&phone())));
        assert_eq!(registry.certificate(&pk(&phone())), None, "a DeviceCertificate is the operating root's form only");
    }

    #[test]
    fn a_credential_that_is_no_root_key_at_the_acts_place_certifies_nothing() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        let refused = |device_act: CredentialDeviceAct, why: &str| {
            assert_eq!(status(&history, &[macbook_certificate(), DeviceFact::ByCredential(device_act)], &phone()), DeviceStatus::Unknown, "{why}");
        };
        refused(act(&spare(), &macbook(), &at, certify(&phone())), "an unregistered credential");
        refused(act(&backup(), &macbook(), &[], certify(&phone())), "a place before its registration");
        refused(act(&backup(), &macbook(), &[CredentialFactId([9; 32])], certify(&phone())), "a place this node does not hold");
        let mut elsewhere = act_body(&backup(), &macbook(), &at, certify(&phone()));
        elsewhere.genesis_did = GenesisDid::Ed25519([8; 32]);
        let assertion = backup().answer(&elsewhere.challenge());
        refused(CredentialDeviceAct::countersigned(elsewhere, assertion, &macbook()), "another identity's act");
    }

    #[test]
    fn a_revoked_credential_certifies_nothing_after_its_revocation() {
        let registered = registration();
        let revoked = by_root(revoke_credential(&backup()), 2, &[registered.id()], &[]);
        let history = history().with_credentials(&[registered.clone(), revoked.clone()]);
        let after = act(&backup(), &macbook(), &[registered.id(), revoked.id()], certify(&phone()));
        assert_eq!(status(&history, &[macbook_certificate(), DeviceFact::ByCredential(after)], &phone()), DeviceStatus::Unknown);
    }

    /// The remover rule, at a door: the spare key revokes the backup key
    /// without naming the phone's certificate, so the certificate, which
    /// cites a frontier before the revocation, is void; one the revocation
    /// names among the acts it follows stands.
    #[test]
    fn a_certificate_concurrent_with_its_credentials_revocation_is_void() {
        let registered = registration();
        let spare_registered = by_root(CredentialChange::Register(spare().credential()), 2, &[registered.id()], &[]);
        let phone_certificate = act(&backup(), &macbook(), &[registered.id()], certify(&phone()));
        let facts = [macbook_certificate(), DeviceFact::ByCredential(phone_certificate.clone())];
        let parents = [registered.id(), spare_registered.id()];
        let concurrent = by_credential(&spare(), revoke_credential(&backup()), 3, &parents, &[]);
        let voided = history().with_credentials(&[registered.clone(), spare_registered.clone(), concurrent]);
        assert!(
            voided.is_root_key_at(&backup().credential().key_fingerprint(), &place_of(&[registered.id()])) == Ok(true),
            "the backup key is still a root key at the certificate's place"
        );
        assert!(!phone_certificate.stands(&voided), "so only its survival voids the certificate");
        assert_eq!(status(&voided, &facts, &phone()), DeviceStatus::Unknown);
        let keeping = by_credential(&spare(), revoke_credential(&backup()), 4, &parents, &[phone_certificate.act_id()]);
        let kept = history().with_credentials(&[registered, spare_registered, keeping]);
        assert_eq!(status(&kept, &facts, &phone()), DeviceStatus::Certified);
    }

    // ── Who countersigns ─────────────────────────────────────────

    #[test]
    fn a_certificate_counts_only_with_a_certified_acting_nodes_countersignature() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        let with_macbook = |device_act: CredentialDeviceAct| [macbook_certificate(), DeviceFact::ByCredential(device_act)];
        let mut unsigned = act(&backup(), &macbook(), &at, certify(&phone()));
        unsigned.countersignature = [0; 64];
        assert_eq!(status(&history, &with_macbook(unsigned), &phone()), DeviceStatus::Unknown, "a missing countersignature");
        let mut foreign = act(&backup(), &macbook(), &at, certify(&phone()));
        foreign.countersignature = key(9).sign(&countersigned_bytes(&foreign.body)).to_bytes();
        assert_eq!(status(&history, &with_macbook(foreign), &phone()), DeviceStatus::Unknown, "another key's countersignature");
        let uncertified = act(&backup(), &key(9), &at, certify(&phone()));
        assert_eq!(status(&history, &with_macbook(uncertified), &phone()), DeviceStatus::Unknown, "an acting node nothing certifies");
        let itself = act(&backup(), &phone(), &at, certify(&phone()));
        assert_eq!(status(&history, &with_macbook(itself), &phone()), DeviceStatus::Unknown, "a device certifying itself");
        let rooted = act(&backup(), &root(), &at, certify(&phone()));
        assert_eq!(status(&history, &[DeviceFact::ByCredential(rooted)], &phone()), DeviceStatus::Certified, "the operating root may countersign");
        let certified = DeviceFact::ByCredential(act(&backup(), &macbook(), &at, certify(&phone())));
        let stray = DeviceFact::ByCredential(act(&backup(), &key(9), &at, revoke(&phone(), &[])));
        let registry = DeviceRegistry::fold(&history, &[macbook_certificate(), certified, stray]);
        assert_eq!(registry.status(&pk(&phone()), ts(6)), DeviceStatus::Certified, "a revocation an uncertified node filed applies to nothing");
    }

    #[test]
    fn the_operating_roots_form_still_works_beside_the_credential_form() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let tablet_certificate = DeviceCertificate::issue(&root(), pk(&tablet()), device_id_of(&pk(&tablet())), DeviceClassCode::Handheld, ts(1));
        let facts = [
            macbook_certificate(),
            DeviceFact::Certified(tablet_certificate.clone()),
            DeviceFact::ByCredential(act(&backup(), &macbook(), &[registered.id()], certify(&phone()))),
        ];
        let registry = DeviceRegistry::fold(&history, &facts);
        assert_eq!(registry.status(&pk(&tablet()), ts(3)), DeviceStatus::Certified);
        assert_eq!(registry.certificate(&pk(&tablet())), Some(&tablet_certificate));
        assert_eq!(registry.status(&pk(&root()), ts(3)), DeviceStatus::Owner);
        assert_eq!(registry.status(&pk(&phone()), ts(3)), DeviceStatus::Certified);
        let read_back: Vec<DeviceFact> = facts.iter().map(|fact| DeviceFact::decode(&fact.encode()).expect("every fact reads back")).collect();
        assert_eq!(read_back, facts);
    }

    // ── Bytes ────────────────────────────────────────────────────

    #[test]
    fn a_reader_of_the_operating_roots_form_drops_the_credential_form() {
        let registered = registration();
        let certificate = act(&backup(), &macbook(), &[registered.id()], certify(&phone())).encode();
        let revocation = act(&backup(), &macbook(), &[registered.id()], revoke(&phone(), &[])).encode();
        for bytes in [&certificate, &revocation] {
            assert!(DeviceFact::decode_operating_root_form(bytes).is_err());
            assert!(DeviceCertificate::decode(bytes).is_err());
            assert!(DeviceRevocation::decode(bytes).is_err());
            for length in [CERTIFICATE_LEN, ROLE_CERTIFICATE_LEN, REVOCATION_LEN] {
                let mut sized = bytes.to_vec();
                sized.resize(length, 0);
                assert_eq!(
                    DeviceFact::decode_operating_root_form(&sized),
                    Err(DeviceCertError::BadDomain),
                    "an act of the old form's length still fails its domain"
                );
            }
        }
    }

    #[test]
    fn an_act_round_trips_and_refuses_what_is_not_its_one_encoding() {
        let registered = registration();
        let changes = [
            certify(&phone()),
            certify_as(&phone(), None),
            certify_serving(&phone(), DeviceRole::Device, phone_node()),
            certify_serving(&phone(), DeviceRole::Window, phone_node()),
            revoke(&phone(), &[ActId([3; 32])]),
        ];
        for change in changes {
            let device_act = act(&backup(), &macbook(), &[registered.id()], change);
            let bytes = device_act.encode();
            assert_eq!(CredentialDeviceAct::decode(&bytes), Ok(device_act.clone()));
            assert_eq!(DeviceFact::decode(&bytes), Ok(DeviceFact::ByCredential(device_act)));
            let mut trailing = bytes.clone();
            trailing.push(0);
            assert_eq!(CredentialDeviceAct::decode(&trailing), Err(DeviceActError::Trailing));
            assert_eq!(CredentialDeviceAct::decode(&bytes[..bytes.len() - 1]), Err(DeviceActError::Truncated));
        }
        let two = act(&backup(), &macbook(), &[CredentialFactId([1; 32]), CredentialFactId([2; 32])], certify(&phone()));
        let mut swapped = two.encode();
        let at = CREDENTIAL_CERTIFICATE_DOMAIN.len() + 34 + 32 * 3 + 4;
        swapped[at..at + 32].copy_from_slice(&[2; 32]);
        swapped[at + 32..at + 64].copy_from_slice(&[1; 32]);
        assert_eq!(CredentialDeviceAct::decode(&swapped), Err(DeviceActError::Ids), "a frontier out of order");
        assert_eq!(CredentialDeviceAct::decode(b"x0k-device-cert:v1"), Err(DeviceActError::Domain));
    }

    #[test]
    fn a_tampered_act_is_not_what_its_credential_answered() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let honest = act(&backup(), &macbook(), &[registered.id()], certify(&phone()));
        assert!(honest.stands(&history));
        let mut moved = honest.clone();
        moved.body.change = certify(&tablet());
        moved.countersignature = macbook().sign(&countersigned_bytes(&moved.body)).to_bytes();
        assert!(moved.verify_countersignature(), "the MacBook countersigned the moved body");
        assert!(!moved.stands(&history), "but the assertion covers the honest body's hash");
    }

    // ── Revocation ───────────────────────────────────────────────

    #[test]
    fn a_credentials_revocation_takes_a_device_out_from_its_valid_time() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        let facts = [
            macbook_certificate(),
            DeviceFact::ByCredential(act(&backup(), &macbook(), &at, certify(&phone()))),
            DeviceFact::ByCredential(act(&backup(), &macbook(), &at, revoke(&phone(), &[]))),
        ];
        let registry = DeviceRegistry::fold(&history, &facts);
        assert_eq!(registry.status(&pk(&phone()), ts(4)), DeviceStatus::Certified, "before its valid time");
        assert_eq!(registry.status(&pk(&phone()), ts(5)), DeviceStatus::Revoked);
        assert_eq!(registry.revoked_devices_at(ts(5)), vec![pk(&phone())]);
        let macbook_revoked = DeviceRegistry::fold(
            &history,
            &[macbook_certificate(), DeviceFact::ByCredential(act(&backup(), &root(), &at, revoke(&macbook(), &[])))],
        );
        assert_eq!(macbook_revoked.status(&pk(&macbook()), ts(5)), DeviceStatus::Revoked, "a device the operating root certified");
    }

    /// A raw platform key the owner registered certifies no device, and its
    /// revocation still takes one out: a revocation only narrows. One the
    /// owner never registered takes out nothing.
    #[test]
    fn a_registered_platform_keys_revocation_applies_and_its_certificate_admits_nothing() {
        let (device, stranger) = (Platform::new(31), Platform::new(32));
        let registered = by_root(CredentialChange::Register(device.credential()), 1, &[], &[]);
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        let certified = [macbook_certificate(), DeviceFact::ByCredential(act(&device, &macbook(), &at, certify(&phone())))];
        assert_eq!(status(&history, &certified, &phone()), DeviceStatus::Unknown, "a platform key's certificate");
        let phone_certificate = DeviceFact::Certified(DeviceCertificate::issue(&root(), pk(&phone()), device_id_of(&pk(&phone())), DeviceClassCode::Handheld, ts(1)));
        let revoked = |by: &Platform| {
            DeviceRegistry::fold(&history, &[macbook_certificate(), phone_certificate.clone(), DeviceFact::ByCredential(act(by, &macbook(), &at, revoke(&phone(), &[])))])
                .status(&pk(&phone()), ts(5))
        };
        assert_eq!(revoked(&device), DeviceStatus::Revoked, "the registered platform key's revocation applies");
        assert_eq!(revoked(&stranger), DeviceStatus::Certified, "a platform key the owner never registered revokes nothing");
    }

    /// A revocation stays applied while a revocation of its credential waits
    /// on a parent nobody holds; one its credential signs from an old
    /// frontier after that credential's revocation, which does not name it,
    /// applies to nothing; one the revocation names applies.
    #[test]
    fn a_revocation_applies_unless_its_credentials_revocation_voids_it() {
        let registered = registration();
        let at = [registered.id()];
        let tablet_certificate = DeviceCertificate::issue(&root(), pk(&tablet()), device_id_of(&pk(&tablet())), DeviceClassCode::Handheld, ts(1));
        let facts = [
            macbook_certificate(),
            DeviceFact::Certified(tablet_certificate),
            DeviceFact::ByCredential(act(&backup(), &macbook(), &at, revoke(&tablet(), &[]))),
        ];
        let waiting = by_root(revoke_credential(&backup()), 2, &[registered.id(), CredentialFactId([9; 32])], &[]);
        let behind = history().with_credentials(&[registered.clone(), waiting]);
        assert!(behind.root_key_at(&backup().credential().key_fingerprint(), &at.iter().copied().collect::<Frontier>()).is_err(), "the backup key is Behind");
        assert_eq!(DeviceRegistry::fold(&behind, &facts).status(&pk(&tablet()), ts(5)), DeviceStatus::Revoked, "while a revocation of its signer waits");
        let concurrent = by_root(revoke_credential(&backup()), 3, &[registered.id()], &[]);
        let voided = history().with_credentials(&[registered.clone(), concurrent]);
        assert_eq!(
            DeviceRegistry::fold(&voided, &facts).status(&pk(&tablet()), ts(5)),
            DeviceStatus::Certified,
            "a revoked credential revokes nothing from an old frontier"
        );
        let DeviceFact::ByCredential(revocation) = &facts[2] else { unreachable!("the third fact is the credential's revocation") };
        let keeping = by_root(revoke_credential(&backup()), 4, &[registered.id()], &[revocation.act_id()]);
        let kept = history().with_credentials(&[registered, keeping]);
        assert_eq!(DeviceRegistry::fold(&kept, &facts).status(&pk(&tablet()), ts(5)), DeviceStatus::Revoked, "one the revocation names applies");
    }

    /// A revocation's countersigner counts once its certificate was
    /// authorized at its place: the phone countersigns the tablet's
    /// revocation while a revocation of the key that certified the phone
    /// waits, and the revocation applies.
    #[test]
    fn a_waiting_fact_does_not_take_a_revocations_countersigner_away() {
        let registered = registration();
        let at = [registered.id()];
        let tablet_certificate = DeviceCertificate::issue(&root(), pk(&tablet()), device_id_of(&pk(&tablet())), DeviceClassCode::Handheld, ts(1));
        let facts = [
            macbook_certificate(),
            DeviceFact::Certified(tablet_certificate),
            DeviceFact::ByCredential(act(&backup(), &macbook(), &at, certify(&phone()))),
            DeviceFact::ByCredential(act(&backup(), &phone(), &at, revoke(&tablet(), &[]))),
        ];
        let waiting = by_root(revoke_credential(&backup()), 2, &[registered.id(), CredentialFactId([9; 32])], &[]);
        let behind = history().with_credentials(&[registered, waiting]);
        let registry = DeviceRegistry::fold(&behind, &facts);
        assert_eq!(registry.status(&pk(&phone()), ts(3)), DeviceStatus::Unknown, "the phone's own certificate waits");
        assert_eq!(registry.status(&pk(&tablet()), ts(5)), DeviceStatus::Revoked, "but the revocation it countersigned applies");
    }

    /// The phone admits the tablet. Revoking the phone ends the tablet's
    /// certificate unless the revocation names it among the acts it keeps.
    #[test]
    fn revoking_a_countersigner_keeps_only_the_certificates_its_revocation_names() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        let tablet_certificate = act(&backup(), &phone(), &at, certify(&tablet()));
        let admitted = vec![
            macbook_certificate(),
            DeviceFact::ByCredential(act(&backup(), &macbook(), &at, certify(&phone()))),
            DeviceFact::ByCredential(tablet_certificate.clone()),
        ];
        assert_eq!(status(&history, &admitted, &tablet()), DeviceStatus::Certified, "a device a credential-certified device countersigned");
        let root_revocation = DeviceFact::Revoked(DeviceRevocation::issue(&root(), pk(&phone()), ts(5)));
        assert_eq!(
            status(&history, &[admitted.clone(), vec![root_revocation]].concat(), &tablet()),
            DeviceStatus::Unknown,
            "the operating root's revocation names no act it keeps"
        );
        let keeping = DeviceFact::ByCredential(act(&backup(), &macbook(), &at, revoke(&phone(), &[tablet_certificate.act_id()])));
        let registry = DeviceRegistry::fold(&history, &[admitted.clone(), vec![keeping]].concat());
        assert_eq!(registry.status(&pk(&tablet()), ts(6)), DeviceStatus::Certified, "a revocation keeps what it names");
        assert_eq!(registry.status(&pk(&phone()), ts(6)), DeviceStatus::Revoked);
        let dropping = DeviceFact::ByCredential(act(&backup(), &macbook(), &at, revoke(&phone(), &[])));
        assert_eq!(status(&history, &[admitted, vec![dropping]].concat(), &tablet()), DeviceStatus::Unknown, "and nothing it does not");
    }

    #[test]
    fn devices_that_countersign_each_other_ground_nothing() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        let facts = [
            DeviceFact::ByCredential(act(&backup(), &phone(), &at, certify(&tablet()))),
            DeviceFact::ByCredential(act(&backup(), &tablet(), &at, certify(&phone()))),
        ];
        assert_eq!(status(&history, &facts, &phone()), DeviceStatus::Unknown);
        assert_eq!(status(&history, &facts, &tablet()), DeviceStatus::Unknown);
    }

    #[test]
    fn the_fold_is_order_insensitive_with_credential_acts() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        let tablet_certificate = act(&backup(), &phone(), &at, certify(&tablet()));
        let facts = vec![
            macbook_certificate(),
            DeviceFact::ByCredential(act(&backup(), &macbook(), &at, certify(&phone()))),
            DeviceFact::ByCredential(tablet_certificate.clone()),
            DeviceFact::ByCredential(act(&backup(), &macbook(), &at, revoke(&phone(), &[tablet_certificate.act_id()]))),
            DeviceFact::Revoked(DeviceRevocation::issue(&root(), pk(&tablet()), ts(9))),
        ];
        let expected = DeviceRegistry::fold(&history, &facts);
        for rotation in 0..facts.len() {
            let mut permuted = facts.clone();
            permuted.rotate_left(rotation);
            permuted.reverse();
            assert_eq!(DeviceRegistry::fold(&history, &permuted), expected, "rotation {rotation} folds the same");
        }
    }

    // ── Roles ────────────────────────────────────────────────────

    /// A credential-signed certificate over a window's key certifies no
    /// device, and the window countersigns nothing: a certificate it filed
    /// counts for nothing, and neither does a revocation, nor does it name a
    /// writer at its place.
    #[test]
    fn a_window_role_certificate_certifies_no_device_and_countersigns_nothing() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        let window = act(&backup(), &macbook(), &at, certify_as(&phone(), Some(DeviceRole::Window)));
        assert!(window.stands(&history), "the act itself is the credential's");
        assert!(window.certifies_a_window());
        let facts = [macbook_certificate(), DeviceFact::ByCredential(window.clone())];
        let registry = DeviceRegistry::fold(&history, &facts);
        assert_eq!(registry.status(&pk(&phone()), ts(3)), DeviceStatus::Unknown, "a window is no device");
        assert_eq!(registry.credential_certificate(&pk(&phone())), None);
        assert!(!registry.certified_keys().any(|key| *key == pk(&phone())));
        let writers = BTreeSet::from([pk(&macbook())]);
        assert!(certified_at_place(&history, &facts, &writers).is_empty(), "a window names no writer");

        let through_window = act(&backup(), &phone(), &at, certify(&tablet()));
        let with_window = [macbook_certificate(), DeviceFact::ByCredential(window.clone()), DeviceFact::ByCredential(through_window)];
        assert_eq!(status(&history, &with_window, &tablet()), DeviceStatus::Unknown, "a window countersigns no certificate");

        let tablet_by_macbook = act(&backup(), &macbook(), &at, certify(&tablet()));
        let revoked_by_window = act(&backup(), &phone(), &at, revoke(&tablet(), &[]));
        let facts = [
            macbook_certificate(),
            DeviceFact::ByCredential(window),
            DeviceFact::ByCredential(tablet_by_macbook),
            DeviceFact::ByCredential(revoked_by_window),
        ];
        assert_eq!(
            DeviceRegistry::fold(&history, &facts).status(&pk(&tablet()), ts(6)),
            DeviceStatus::Certified,
            "a window countersigns no revocation"
        );
    }

    /// A certificate in the first form names no role, and reads as a
    /// device; a device- or node-role one is a device too.
    #[test]
    fn a_certificate_naming_no_role_reads_as_a_device() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        for role in [None, Some(DeviceRole::Node), Some(DeviceRole::Device)] {
            let certificate = act(&backup(), &macbook(), &at, certify_as(&phone(), role));
            let bytes = certificate.encode();
            let domain = if role.is_some() { CREDENTIAL_ROLE_CERTIFICATE_DOMAIN } else { CREDENTIAL_CERTIFICATE_DOMAIN };
            assert!(bytes.starts_with(domain), "{role:?}");
            assert_eq!(CredentialDeviceAct::decode(&bytes), Ok(certificate.clone()));
            assert!(!certificate.certifies_a_window());
            assert_eq!(
                status(&history, &[macbook_certificate(), DeviceFact::ByCredential(certificate)], &phone()),
                DeviceStatus::Certified,
                "{role:?}"
            );
        }
        let mut unknown = act(&backup(), &macbook(), &at, certify_as(&phone(), Some(DeviceRole::Node))).encode();
        let role_at = act_body(&backup(), &macbook(), &at, certify_as(&phone(), Some(DeviceRole::Node))).encode().len() - 1;
        unknown[role_at] = 7;
        assert_eq!(CredentialDeviceAct::decode(&unknown), Err(DeviceActError::UnknownTag), "an unknown role byte");
    }

    /// A reader that predates roles drops a credential-signed certificate
    /// that names one: its credential reader claims only the `v2` domains,
    /// and the operating root's reader it falls to refuses every length and
    /// domain that is not its own.
    #[test]
    fn a_reader_before_roles_drops_a_role_naming_credential_certificate() {
        let registered = registration();
        let bytes = act(&backup(), &macbook(), &[registered.id()], certify_as(&phone(), Some(DeviceRole::Window))).encode();
        let claimed_by_credential_reader =
            bytes.starts_with(b"x0k-device-cert:v2\0") || bytes.starts_with(b"x0k-device-revoke:v2\0");
        assert!(!claimed_by_credential_reader);
        let operating_root_reader = |bytes: &[u8]| match bytes.len() {
            171 => &bytes[..18] == b"x0k-device-cert:v1",
            156 => &bytes[..20] == b"x0k-device-revoke:v1",
            _ => false,
        };
        assert!(!operating_root_reader(&bytes));
        for length in [171, 156] {
            let mut sized = bytes.clone();
            sized.resize(length, 0);
            assert!(!operating_root_reader(&sized), "an act of the old form's length still fails its domain");
        }
    }

    // ── The node a key serves ────────────────────────────────────

    /// A certificate that names the node its key serves, answered by a
    /// credential that is a root key at its place, binds the key to that
    /// node, in the `v6` form.
    #[test]
    fn a_certificate_naming_its_node_binds_its_key_to_that_node() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let certificate = act(&backup(), &macbook(), &[registered.id()], certify_serving(&phone(), DeviceRole::Device, phone_node()));
        assert!(certificate.encode().starts_with(CREDENTIAL_NODE_CERTIFICATE_DOMAIN));
        assert_eq!(certificate.body.change.node_key(), Some(phone_node()));
        let registry = DeviceRegistry::fold(&history, &[macbook_certificate(), DeviceFact::ByCredential(certificate)]);
        assert_eq!(registry.status(&pk(&phone()), ts(3)), DeviceStatus::Certified);
        assert_eq!(registry.node_of(&pk(&phone())), Some(phone_node()), "the node the credential signed");
        assert_eq!(registry.devices_of(&phone_node()), vec![pk(&phone())]);
    }

    /// Every reader judges the node by the credential's own answer, never
    /// by the acting node's word: a node moved after the credential
    /// answered, a corrupted assertion, a credential that is no root key at
    /// the certificate's place, and a missing countersignature each bind
    /// nothing, and leave the key uncertified.
    #[test]
    fn a_certificate_its_credential_did_not_answer_binds_no_node() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        let elsewhere = pk(&key(21));
        let binds_nothing = |certificate: CredentialDeviceAct, why: &str| {
            let registry = DeviceRegistry::fold(&history, &[macbook_certificate(), DeviceFact::ByCredential(certificate)]);
            assert_eq!(registry.status(&pk(&phone()), ts(3)), DeviceStatus::Unknown, "{why}");
            assert_eq!(registry.node_of(&pk(&phone())), None, "{why}");
            assert!(registry.devices_of(&phone_node()).is_empty() && registry.devices_of(&elsewhere).is_empty(), "{why}");
        };
        let honest = act(&backup(), &macbook(), &at, certify_serving(&phone(), DeviceRole::Device, phone_node()));
        let mut moved = honest.clone();
        moved.body.change = certify_serving(&phone(), DeviceRole::Device, elsewhere);
        moved.countersignature = macbook().sign(&countersigned_bytes(&moved.body)).to_bytes();
        assert!(moved.verify_countersignature(), "the acting node countersigned the moved node");
        binds_nothing(moved, "a node the credential did not answer for");
        let mut corrupted = honest.clone();
        let CredentialAssertion::Ed25519 { signature } = &mut corrupted.assertion else { unreachable!("a wrapped key answers in Ed25519") };
        signature[0] ^= 1;
        binds_nothing(corrupted, "an assertion that does not verify");
        binds_nothing(act(&spare(), &macbook(), &at, certify_serving(&phone(), DeviceRole::Device, phone_node())), "an unregistered credential");
        let mut unsigned = honest;
        unsigned.countersignature = [0; 64];
        binds_nothing(unsigned, "no countersignature");
    }

    /// A certificate binds its key to the node it names and to no other:
    /// not to the node that filed and countersigned it.
    #[test]
    fn a_certificate_naming_another_node_binds_its_key_to_that_node_alone() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let elsewhere = pk(&key(21));
        let certificate = act(&backup(), &macbook(), &[registered.id()], certify_serving(&phone(), DeviceRole::Device, elsewhere));
        let registry = DeviceRegistry::fold(&history, &[macbook_certificate(), DeviceFact::ByCredential(certificate)]);
        assert_eq!(registry.node_of(&pk(&phone())), Some(elsewhere));
        assert!(registry.devices_of(&phone_node()).is_empty(), "not this node");
        assert!(registry.devices_of(&pk(&macbook())).is_empty(), "not the acting node");
    }

    /// A certificate in the `v2` or `v4` form names no node, and binds its
    /// key to none, though it certifies the key: no reader takes a node from
    /// the acting node or the approver. Neither does a node's own key, whose
    /// certificate names no node, nor a `v6` body whose role is a node's.
    #[test]
    fn a_certificate_naming_no_node_binds_its_key_to_none() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        let node_role = DeviceChange::Certify {
            device_key: pk(&phone()),
            device_id: device_id_of(&pk(&phone())),
            class: DeviceClassCode::Handheld,
            issued_at: ts(2),
            role: Some(DeviceRole::Node),
            node: Some(phone_node()),
        };
        for (change, domain) in [
            (certify_as(&phone(), None), CREDENTIAL_CERTIFICATE_DOMAIN),
            (certify(&phone()), CREDENTIAL_ROLE_CERTIFICATE_DOMAIN),
            (node_role, CREDENTIAL_ROLE_CERTIFICATE_DOMAIN),
        ] {
            let certificate = act(&backup(), &macbook(), &at, change);
            assert!(certificate.encode().starts_with(domain));
            assert_eq!(certificate.body.change.node_key(), None);
            let registry = DeviceRegistry::fold(&history, &[macbook_certificate(), DeviceFact::ByCredential(certificate)]);
            assert_eq!(registry.status(&pk(&phone()), ts(3)), DeviceStatus::Certified, "{domain:?}");
            assert_eq!(registry.node_of(&pk(&phone())), None, "{domain:?}");
            assert!(registry.devices_of(&pk(&macbook())).is_empty() && registry.devices_of(&phone_node()).is_empty(), "{domain:?}");
        }
        let body = act_body(&backup(), &macbook(), &at, certify_serving(&phone(), DeviceRole::Device, phone_node()));
        let mut bytes = body.encode();
        let role_at = bytes.len() - 33;
        bytes[role_at] = DeviceRole::Node.as_byte();
        assert_eq!(DeviceActBody::decode(&bytes), Err(DeviceActError::NotCanonical), "a node's key in the v6 form");
    }

    /// A later certificate that names no node, as a class reissue in the
    /// `v4` form does, leaves the node an earlier `v6` certificate bound; a
    /// later `v6` certificate naming another node moves the key to it.
    #[test]
    fn a_later_certificate_naming_no_node_leaves_the_node_bound() {
        let registered = registration();
        let history = history().with_credentials(&[registered.clone()]);
        let at = [registered.id()];
        let reissued = |node: Option<[u8; 32]>| DeviceChange::Certify {
            device_key: pk(&phone()),
            device_id: device_id_of(&pk(&phone())),
            class: DeviceClassCode::Server,
            issued_at: ts(3),
            role: Some(DeviceRole::Device),
            node,
        };
        let serving = DeviceFact::ByCredential(act(&backup(), &macbook(), &at, certify_serving(&phone(), DeviceRole::Device, phone_node())));
        let no_node = DeviceFact::ByCredential(act(&backup(), &macbook(), &at, reissued(None)));
        let registry = DeviceRegistry::fold(&history, &[macbook_certificate(), serving.clone(), no_node]);
        assert_eq!(registry.credential_certificate(&pk(&phone())).map(|held| held.body.change.time()), Some(ts(3)), "the reissue wins");
        assert_eq!(registry.node_of(&pk(&phone())), Some(phone_node()), "and leaves the node bound");
        let elsewhere = pk(&key(21));
        let moved = DeviceFact::ByCredential(act(&backup(), &macbook(), &at, reissued(Some(elsewhere))));
        let registry = DeviceRegistry::fold(&history, &[macbook_certificate(), serving, moved]);
        assert_eq!(registry.node_of(&pk(&phone())), Some(elsewhere), "a later certificate naming another node moves it");
    }

    /// The operating root's certificate names a key's node before a
    /// credential's only while it counts now, its issuer the current
    /// operating root. A predecessor's `v5` certificate gives way to a
    /// credential's `v6`, and still names the node where nothing else does.
    #[test]
    fn a_current_roots_node_comes_before_a_credentials_and_a_predecessors_after() {
        use crate::succession::{SuccessionFact, SuccessionSigner};
        let (root_node, credential_node) = (pk(&key(21)), phone_node());
        let v5 = |issuer: &SigningKey, at: u64| {
            DeviceFact::Certified(DeviceCertificate::issue_in(
                issuer,
                pk(&phone()),
                device_id_of(&pk(&phone())),
                DeviceClassCode::Handheld,
                Some(DeviceRole::Device),
                Some(root_node),
                ts(at),
            ))
        };
        let registered = registration();
        let current = history().with_credentials(&[registered.clone()]);
        let v6 = DeviceFact::ByCredential(act(&backup(), &macbook(), &[registered.id()], certify_serving(&phone(), DeviceRole::Device, credential_node)));
        let registry = DeviceRegistry::fold(&current, &[macbook_certificate(), v5(&root(), 1), v6]);
        assert_eq!(registry.node_of(&pk(&phone())), Some(root_node), "the current root's v5 before the credential's v6");

        let successor = key(30);
        let genesis = SuccessionFact::genesis(&key(31), pk(&root()));
        let anchor = KeyAnchor::from_genesis(&genesis).expect("a genesis anchors");
        let rotation = SuccessionFact::sign(&root(), SuccessionSigner::OperatingRoot, Some(pk(&root())), pk(&successor), 1, ts(10));
        let rotated = KeyHistory::fold(anchor, &[rotation], u64::MAX);
        let by_successor = by_root_key(&successor, CredentialChange::Register(backup().credential()), 1);
        let rotated = rotated.with_credentials(std::slice::from_ref(&by_successor));
        let v6 = DeviceFact::ByCredential(act(&backup(), &successor, &[by_successor.id()], certify_serving(&phone(), DeviceRole::Device, credential_node)));
        let registry = DeviceRegistry::fold(&rotated, &[v5(&root(), 1), v6.clone()]);
        assert_eq!(registry.credential_certificate(&pk(&phone())).map(|_| ()), Some(()), "the credential's v6 counts");
        assert_eq!(registry.node_of(&pk(&phone())), Some(credential_node), "a predecessor's v5 gives way to it");
        let alone = DeviceRegistry::fold(&rotated, &[v5(&root(), 1)]);
        assert_eq!(alone.node_of(&pk(&phone())), Some(root_node), "and names the node where nothing else does");
        let registry = DeviceRegistry::fold(&rotated, &[v5(&successor, 11), v6]);
        assert_eq!(registry.node_of(&pk(&phone())), Some(root_node), "the successor's v5 comes first again");
    }

    /// A reader that predates the `v6` form drops a certificate that names a
    /// node: its credential reader claims only the `v2` and `v4` domains,
    /// and the operating root's reader refuses every length and domain that
    /// is not its own.
    #[test]
    fn a_reader_before_nodes_drops_a_node_naming_credential_certificate() {
        let registered = registration();
        let bytes = act(&backup(), &macbook(), &[registered.id()], certify_serving(&phone(), DeviceRole::Device, phone_node())).encode();
        let claimed_before_nodes = [b"x0k-device-cert:v2\0".as_slice(), b"x0k-device-cert:v4\0", b"x0k-device-revoke:v2\0"]
            .iter()
            .any(|domain| bytes.starts_with(domain));
        assert!(!claimed_before_nodes);
        assert!(DeviceFact::decode_operating_root_form(&bytes).is_err());
        for length in [CERTIFICATE_LEN, ROLE_CERTIFICATE_LEN, NODE_NAMING_CERTIFICATE_LEN, REVOCATION_LEN] {
            let mut sized = bytes.clone();
            sized.resize(length, 0);
            assert_eq!(DeviceFact::decode_operating_root_form(&sized), Err(DeviceCertError::BadDomain), "{length} bytes");
        }
    }

    // ── The spine reader's question ──────────────────────────────

    #[test]
    fn a_certificate_authorized_at_its_place_names_a_writer_while_the_registry_voids_it() {
        let registered = registration();
        let phone_certificate = act(&backup(), &macbook(), &[registered.id()], certify(&phone()));
        let concurrent = by_root(revoke_credential(&backup()), 2, &[registered.id()], &[]);
        let registered_now = history().with_credentials(&[registered.clone()]);
        let history = history().with_credentials(&[registered, concurrent]);
        let facts = [macbook_certificate(), DeviceFact::ByCredential(phone_certificate)];
        let writers = BTreeSet::from([pk(&macbook())]);
        assert_eq!(certified_at_place(&history, &facts, &writers), BTreeSet::from([pk(&phone())]), "judged at its own place");
        assert_eq!(status(&history, &facts, &phone()), DeviceStatus::Unknown, "while the registry voids it");
        assert!(certified_at_place(&history, &facts, &BTreeSet::new()).is_empty(), "only a writer's countersignature names one");
        let before = [DeviceFact::ByCredential(act(&backup(), &macbook(), &[], certify(&phone())))];
        assert!(
            certified_at_place(&registered_now, &before, &writers).is_empty(),
            "a certificate from a place before its credential's registration names no writer, though the credential is registered now"
        );
    }
}
```

## What is not here

Each item below is an open obligation on a later slice.

- **Writers.** The only writer of a credential-signed device act is the
  device-class reissue (`implementation:trust-mesh/device-class-ceiling`),
  which issues the `v4` or `v2` form and names no node. No writer issues the
  `v6` form: a device admitted by a credential's certificate is bound to its
  node only once the admission writes one, after every reader of this
  chapter's `v6` form has shipped, as the role forms waited on
  `device_certificates.issue_roles` (`entry::device_cert`, "Readers first,
  then writers"). That writer names `credential_frontier` as the act's
  frontier, has the acting node countersign once it accepts the answer
  (`approver` §8), and, for a revocation, names the device acts of that
  device it keeps. Revoking a device that countersigned credential-signed
  certificates in the operating root's form drops every one of them.
- **A device revocation's cut of its writer's credential facts.** §4's
  table has a device revocation name "the frontier of its entries the owner
  still accepts", so the revoked device's later credential facts stop
  counting. The act's frontier is not that frontier: it is whatever the
  filing node had synced, so a stale filer would cut honest facts, a
  revocation among them. And a cut changes the very facts revocations and
  certificates are judged on, so the spine reader's cut and the registry a
  door folds could disagree, and cutting is not monotone, so iterating to
  agreement does not settle. The cut needs its own `accepts` frontier,
  shown on the approval card, and a rule under which every applied
  revocation keeps the facts it is judged on. Until then a device
  revocation takes back none of its device's credential facts.
- **Bounds.** One writer can file any number of countersigned device acts,
  and the strata are quadratic in them; a per-writer bound like
  `MAX_CREDENTIAL_FACTS_PER_WRITER` is not set.
- **A touch certifies.** A device act needs a touch, not user
  verification, so a stolen security key without its PIN, filed from one of
  the owner's certified devices, certifies a device. Whether certifying a
  device is the protected tier is `service-authorization` §10's question.
- **A revoked operating root's certificates.** The operating root's form is
  still judged by the succession history alone. A credential's revocation
  of the operating root does not yet void the certificates it signed:
  those certificates name no place in the key history, so voiding them
  would need the revocation to name each one it keeps, and a revocation
  waiting on a parent would leave every legacy device `Behind`.
- **Registries without credential facts.** A registry folded over a
  history without credential facts admits no credential-signed act, and
  binds no key to a node from one. The owner's registry each node reads
  (`owner_key_history_with_credentials`), a contact's, and a joiner's from
  its admitter's standing fold the credential facts they hold.
- **Classes.** `DeviceRegistry::certificate` answers the operating root's
  form only, so a device certified by a credential has no class the class
  ceilings read; `credential_certificate` holds its class.
- **A countersigned revocation's countersigner.** A revocation applies when
  a device that was ever certified countersigned it, revoked or not.
  Revocations only take devices out, and judging their countersigners by
  revocations would let one revocation undo another.
