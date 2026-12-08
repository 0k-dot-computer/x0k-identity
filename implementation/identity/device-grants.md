# device grants — bounded enrollment delegations and verifier checks

```turtle folio:document
implementation:identity\/device-grants a x0k:Implementation ;
    x0k:status "draft" ;
    x0k:summary "Pure-Rust enrollment delegation types (EnrollmentDelegation, GrantTerms, GrantedCertificate, GrantRevocation, GrantedActs) checked by every door without Willow or daemon dependencies." ;
    x0k:concerns "trust", "devices", "admission", "revocation", "delegation" ;
    x0k:cites implementation:identity\/identity-types,
        implementation:identity\/device-certificates,
        implementation:identity\/key-history-succession ;
    x0k:implements architecture:device-pairing ;
    folio:tangleCrate "crates/x0k-identity-types" ;
    folio:tangleRoot "src/device_grant.rs" .
```

Alice's research agents run in a hosted cloud environment. Its sessions
join her fleet as `ephemeral` devices under an enrollment grant
(`implementation:trust-mesh/enrollment-grant`), and the machine that
answers them is an always-on x0kd that holds no root. Before this chapter
that x0kd refused every redemption: a grant admits with no card, and
nothing let a rootless admitter sign a certificate a door would accept.

The operator's ruling of 2026-11-18 is the shape built here. A grant is a
delegation the owner signs to the admitter's key, with the machine cap and
the end as caveats. The admitter certifies under it, and a verifier accepts
a certificate chained through a valid grant.

## The delegation

`device-pairing` §1 lets a machine join with no card only under an
explicit, expiring, bounded delegation the owner makes. The grant's
**record** already is that delegation. It names the owner, the one
admitter, the grant id, the machine cap and the end, among the other terms,
and the owner's operating root signs it in the app after the person's act
and their credential's assertion. The admitter keeps that signature beside
the terms when it mints (`enrollment_grant_ops`).

So the delegation is the record, the key that signed it and the signature.
A door needs no new act from the owner to read it.

Two choices are fixed here.

- **The owner signs with the operating root, as an interim root key.** A
  door folds device facts in `x0k-entry-types`, which links no UCAN verifier
  and runs in WebAssembly guests. A delegation the door reads must
  therefore be one it can check with Ed25519 and the key history alone. A
  credential-signed form, carrying a frontier and an assertion like
  `implementation:identity/device-acts-by-credential`, can sit beside this
  one later. It would need its own root-act kind and its own survival rule,
  and nothing about the slots, the end or the revocation below would
  change.
- **The admitter is named by its node key.** The grant names it so, the
  admission connection authenticates it so, and the key its entries are
  signed with is that key. The operator's words say "the admitter's device
  key". In this codebase a platform credential and a session are named by
  node key, and the node key is the one key the admitter is sure to hold
  for signing, so the node key takes that role. A device key would add a
  second key to tie to the node, for nothing a door checks.

The record names the environment only by a **salted digest**: the BLAKE3
keyed hash of its name under 32 random bytes the app chooses with the
terms. Certificates under a grant sit with the owner's other device facts,
which the owner's contacts read, and the owner's environments are nobody's
business but the owner's. The name stays in the admitter's own record of
the grant, which syncs only to the owner's devices, and on the card.

The record is rendered and read by one type, `GrantTerms`, so the app, the
admitter and every door read the same bytes. `StartEnrollmentGrant::record`
builds its terms and renders them here. Reading a record back succeeds only
when rendering the parsed terms gives back exactly the bytes read, so no
second spelling of a record reads as the same terms.

<a name="chunk-terms"></a><sub>[`src/device_grant.rs`](../../crates/x0k-identity-types/src/device_grant.rs) · `#terms`</sub>

```rust {#terms}
//! Device certificates a rootless admitter signs under the owner's
//! enrollment grant, the owner's revocation of a grant, and the rule that
//! decides which of them count
//! (`corpora/x0k/implementation/trust-mesh/enrollment-delegation.md`).

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use crate::Timestamp;

use super::device_cert::{device_id_of, DeviceClassCode, DeviceFact, DeviceRegistry, DeviceStatus, DEVICE_ID_LEN};
use super::succession::KeyHistory;

/// The first line of every grant record.
pub const GRANT_RECORD_HEADER: &str = "x0k-enrollment-grant 1";

/// The longest record a certificate carries.
pub const MAX_RECORD_LEN: usize = 8 * 1024;

/// An enrollment grant's terms, as the owner's root signs them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantTerms {
    /// The owner's genesis DID, `did:key:` and its key in hex.
    pub owner: String,
    /// The one admitter: its node key, as hex.
    pub admitter: String,
    /// The grant's id, 16 bytes as hex.
    pub grant_id: String,
    /// What the owner calls the environment, by its salted digest in hex
    /// ([`environment_digest`]); never the name.
    pub environment_digest: String,
    /// The environment's profile.
    pub profile: String,
    /// How many machines the grant admits in all.
    pub machines: u32,
    /// How many in any 24 hours; the admitter's bound alone.
    pub per_day: u32,
    /// How long each machine it admits lives, in seconds.
    pub device_lifetime_secs: u64,
    /// When the grant stops admitting, in unix seconds.
    pub not_after: u64,
}

/// What a door reads from a grant's terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantChain {
    /// The key the owner's genesis DID names.
    pub owner_did_key: [u8; 32],
    /// The admitter's node key.
    pub admitter: [u8; 32],
    pub grant_id: [u8; 16],
    pub machines: u32,
    /// The end, in unix microseconds.
    pub not_after_micros: u64,
    /// Each machine's lifetime, in microseconds.
    pub device_lifetime_micros: u64,
}

/// The digest a grant's record names its environment by: the BLAKE3 keyed
/// hash of `name` under `salt`, in hex.
pub fn environment_digest(name: &str, salt: &[u8; 32]) -> String {
    hex::encode(blake3::keyed_hash(salt, name.as_bytes()).as_bytes())
}

/// `text` as exactly `N` bytes of hex.
fn bytes_of_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let mut out = [0u8; N];
    hex::decode_to_slice(text, &mut out).ok()?;
    Some(out)
}

/// The value of the next line of `lines` when it is `name: value`.
fn record_line<'a>(lines: &mut std::str::Split<'a, char>, name: &str) -> Option<&'a str> {
    lines.next()?.strip_prefix(name)?.strip_prefix(": ")
}

impl GrantTerms {
    /// The bytes the owner's root signs: one line per term, the profile as a
    /// JSON string, so no name can forge a line.
    pub fn record(&self) -> Vec<u8> {
        let quoted = |text: &str| serde_json::to_string(text).unwrap_or_default();
        format!(
            "{}\nowner: {}\nadmitter: {}\ngrant: {}\nenvironment-digest: {}\nprofile: {}\n\
             machines: {}\nper-day: {}\ndevice-lifetime-secs: {}\nnot-after: {}\n",
            GRANT_RECORD_HEADER,
            self.owner,
            self.admitter,
            self.grant_id,
            self.environment_digest,
            quoted(&self.profile),
            self.machines,
            self.per_day,
            self.device_lifetime_secs,
            self.not_after,
        )
        .into_bytes()
    }

    /// The terms whose record is exactly `record`, and nothing for any other
    /// bytes.
    pub fn parse(record: &[u8]) -> Option<Self> {
        if record.len() > MAX_RECORD_LEN {
            return None;
        }
        let text = std::str::from_utf8(record).ok()?;
        let mut lines = text.strip_suffix('\n')?.split('\n');
        if lines.next()? != GRANT_RECORD_HEADER {
            return None;
        }
        let owner = record_line(&mut lines, "owner")?.to_string();
        let admitter = record_line(&mut lines, "admitter")?.to_string();
        let grant_id = record_line(&mut lines, "grant")?.to_string();
        let environment_digest = record_line(&mut lines, "environment-digest")?.to_string();
        let profile: String = serde_json::from_str(record_line(&mut lines, "profile")?).ok()?;
        let machines: u32 = record_line(&mut lines, "machines")?.parse().ok()?;
        let per_day: u32 = record_line(&mut lines, "per-day")?.parse().ok()?;
        let device_lifetime_secs: u64 = record_line(&mut lines, "device-lifetime-secs")?.parse().ok()?;
        let not_after: u64 = record_line(&mut lines, "not-after")?.parse().ok()?;
        if lines.next().is_some() {
            return None;
        }
        let terms =
            Self { owner, admitter, grant_id, environment_digest, profile, machines, per_day, device_lifetime_secs, not_after };
        (terms.record() == record).then_some(terms)
    }

    /// What a door reads from these terms, when the owner, the admitter and
    /// the id are well formed.
    pub fn chain(&self) -> Option<GrantChain> {
        Some(GrantChain {
            owner_did_key: bytes_of_hex(self.owner.strip_prefix("did:key:")?)?,
            admitter: bytes_of_hex(&self.admitter)?,
            grant_id: bytes_of_hex(&self.grant_id)?,
            machines: self.machines,
            not_after_micros: self.not_after.checked_mul(1_000_000)?,
            device_lifetime_micros: self.device_lifetime_secs.checked_mul(1_000_000)?,
        })
    }
}
```

A delegation **chains** to an owner's key history when its record names
that history's owner, the key it carries is an operating root the history
has held, and that key's signature over the record verifies. Which root
held authority at the time asked about is a separate question, asked when a
door reads a device's status (below). An admitter that kept a signature but
not the key that made it finds the key among the history's operating roots.

<a name="chunk-delegation"></a><sub>[`src/device_grant.rs`](../../crates/x0k-identity-types/src/device_grant.rs) · `#delegation`</sub>

```rust {#delegation}

/// Every operating root `history` has held: its genesis root and each
/// successor.
fn operating_roots(history: &KeyHistory) -> BTreeSet<[u8; 32]> {
    let mut roots: BTreeSet<[u8; 32]> = history.accepted().iter().map(|succession| succession.successor).collect();
    roots.insert(history.anchor().genesis_operating_root);
    roots
}

/// The owner's delegation to an admitter: a grant's record, the operating
/// root that signed it, and its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentDelegation {
    pub owner_key: [u8; 32],
    pub record: Vec<u8>,
    pub owner_signature: [u8; 64],
}

impl EnrollmentDelegation {
    /// `terms` signed by `owner`.
    pub fn sign(owner: &SigningKey, terms: &GrantTerms) -> Self {
        let record = terms.record();
        let owner_signature = owner.sign(&record).to_bytes();
        Self { owner_key: *owner.verifying_key().as_bytes(), record, owner_signature }
    }

    /// The delegation whose record is `record` and whose signature is
    /// `owner_signature`, by whichever operating root of `history` made it.
    pub fn signed_by_a_root(history: &KeyHistory, record: Vec<u8>, owner_signature: [u8; 64]) -> Option<Self> {
        operating_roots(history)
            .into_iter()
            .map(|owner_key| Self { owner_key, record: record.clone(), owner_signature })
            .find(Self::verify_signature)
    }

    pub fn terms(&self) -> Option<GrantTerms> {
        GrantTerms::parse(&self.record)
    }

    /// Whether `owner_key` signed exactly this record.
    pub fn verify_signature(&self) -> bool {
        VerifyingKey::from_bytes(&self.owner_key).is_ok_and(|key| {
            key.verify_strict(&self.record, &Signature::from_bytes(&self.owner_signature)).is_ok()
        })
    }

    /// What a door reads from this delegation, when it chains to `history`:
    /// its record names the history's owner, an operating root the history
    /// has held carries it, and that root's signature verifies.
    pub fn chain_under(&self, history: &KeyHistory) -> Option<GrantChain> {
        let chain = self.terms()?.chain()?;
        let ours = chain.owner_did_key == history.anchor().genesis_operating_root;
        (ours && operating_roots(history).contains(&self.owner_key) && self.verify_signature()).then_some(chain)
    }
}
```

## The certificate under a grant

The admitter certifies a joiner the way an admission always has: both of
the joiner's keys, its **device key** and its **node key**, the one its
entries are signed with. One certificate under a grant names both, because
one joiner spends one machine of the cap. It carries the owner's whole
delegation, so a door needs nothing but this fact and the key history to
check the chain, and it names a **slot**: a number below the grant's
machine cap that the admitter spends on this joiner and never again.

The admitter signs it with its node key. Its class is `ephemeral`, fixed by
the form rather than written in it, since every machine a grant admits is
ephemeral (`device-pairing` §2). Its issue time is the admitter's record
of when it signed.

The certificate's bytes open with `x0k-device-cert:granted:v1\0`. A reader
of the operating root's form decodes by length, 171 or 156 bytes, and then
by domain. A certificate under a grant is longer than either, since its
record alone is longer, and opens with another domain, so a reader that
predates this form drops it. After the domain come the owner's key and
signature, the record after its four-byte length, the slot, the device key,
the node key, the issue time in microseconds, and the admitter's signature
over everything before it. An owner's revocation of a grant opens with
`x0k-enrollment-revoke:v1\0`, then names the owner's key, the grant id, the
admitter whose certificates it judges, the ids of the certificates it
keeps, counted and ascending, and the owner's signature. Decoding refuses a record past its bound, ids out of order or
past theirs, a truncated field and trailing bytes. A fact's id is the
BLAKE3 key derivation of its bytes under a context of its own.

<a name="chunk-certificate"></a><sub>[`src/device_grant.rs`](../../crates/x0k-identity-types/src/device_grant.rs) · `#certificate`</sub>

```rust {#certificate}

/// The domain a certificate under a grant opens with.
pub const GRANTED_CERTIFICATE_DOMAIN: &[u8] = b"x0k-device-cert:granted:v1\0";

/// The domain an owner's revocation of a grant opens with.
pub const GRANT_REVOCATION_DOMAIN: &[u8] = b"x0k-enrollment-revoke:v1\0";

/// The most certificates one revocation keeps.
pub const MAX_KEPT_CERTIFICATES: usize = 4096;

const CERTIFICATE_ID_CONTEXT: &str = "x0k 2026-11-21 granted device certificate id";
const REVOCATION_ID_CONTEXT: &str = "x0k 2026-11-21 enrollment grant revocation id";

/// A joiner's two keys, certified by a grant's admitter under the owner's
/// delegation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedCertificate {
    pub delegation: EnrollmentDelegation,
    /// The machine of the grant's cap this joiner spends.
    pub slot: u32,
    /// The joiner's device key.
    pub device_key: [u8; 32],
    /// The joiner's node key, the one its entries are signed with.
    pub node_key: [u8; 32],
    /// When the admitter signed, as it recorded it.
    pub issued_at: Timestamp,
    /// The admitter's node key's signature over everything before it.
    pub admitter_signature: [u8; 64],
}

/// Why bytes are not a fact of this chapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GrantFactError {
    #[error("the bytes do not open with a granted certificate's or a grant revocation's domain")]
    Domain,
    #[error("the record is longer than {MAX_RECORD_LEN} bytes")]
    TooLong,
    #[error("the revocation keeps more than {MAX_KEPT_CERTIFICATES} certificates, or names them out of order")]
    Ids,
    #[error("the bytes end inside a field")]
    Truncated,
    #[error("bytes follow the fact")]
    Trailing,
}

/// Bytes read front to back.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn bytes(&mut self, length: usize) -> Result<&'a [u8], GrantFactError> {
        if length > self.0.len() {
            return Err(GrantFactError::Truncated);
        }
        let (head, rest) = self.0.split_at(length);
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], GrantFactError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.bytes(N)?);
        Ok(out)
    }

    fn end(&self) -> Result<(), GrantFactError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(GrantFactError::Trailing)
        }
    }
}

/// The bytes the admitter signs.
fn granted_body(
    delegation: &EnrollmentDelegation,
    slot: u32,
    device_key: &[u8; 32],
    node_key: &[u8; 32],
    issued_at: Timestamp,
) -> Vec<u8> {
    let mut out = GRANTED_CERTIFICATE_DOMAIN.to_vec();
    out.extend_from_slice(&delegation.owner_key);
    out.extend_from_slice(&delegation.owner_signature);
    out.extend_from_slice(&(delegation.record.len() as u32).to_be_bytes());
    out.extend_from_slice(&delegation.record);
    out.extend_from_slice(&slot.to_be_bytes());
    out.extend_from_slice(device_key);
    out.extend_from_slice(node_key);
    out.extend_from_slice(&u64::from(issued_at).to_be_bytes());
    out
}

impl GrantedCertificate {
    /// Certify the joiner's `device_key` and `node_key` in `slot` of the
    /// grant `delegation` carries, signed by the admitter's node key.
    pub fn issue(
        admitter: &SigningKey,
        delegation: EnrollmentDelegation,
        slot: u32,
        device_key: [u8; 32],
        node_key: [u8; 32],
        issued_at: Timestamp,
    ) -> Self {
        let admitter_signature = admitter.sign(&granted_body(&delegation, slot, &device_key, &node_key, issued_at)).to_bytes();
        Self { delegation, slot, device_key, node_key, issued_at, admitter_signature }
    }

    /// Whether `admitter` signed this certificate's fields.
    pub fn verify_signature(&self, admitter: &[u8; 32]) -> bool {
        let body = granted_body(&self.delegation, self.slot, &self.device_key, &self.node_key, self.issued_at);
        VerifyingKey::from_bytes(admitter)
            .is_ok_and(|key| key.verify_strict(&body, &Signature::from_bytes(&self.admitter_signature)).is_ok())
    }

    /// The payload bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = granted_body(&self.delegation, self.slot, &self.device_key, &self.node_key, self.issued_at);
        out.extend_from_slice(&self.admitter_signature);
        out
    }

    /// The certificate whose bytes are exactly `bytes`. Decoding does not
    /// verify; the registry does.
    pub fn decode(bytes: &[u8]) -> Result<Self, GrantFactError> {
        let mut cursor = Cursor(bytes.strip_prefix(GRANTED_CERTIFICATE_DOMAIN).ok_or(GrantFactError::Domain)?);
        let owner_key = cursor.array::<32>()?;
        let owner_signature = cursor.array::<64>()?;
        let length = u32::from_be_bytes(cursor.array::<4>()?) as usize;
        if length > MAX_RECORD_LEN {
            return Err(GrantFactError::TooLong);
        }
        let record = cursor.bytes(length)?.to_vec();
        let slot = u32::from_be_bytes(cursor.array::<4>()?);
        let device_key = cursor.array::<32>()?;
        let node_key = cursor.array::<32>()?;
        let issued_at = Timestamp::from(u64::from_be_bytes(cursor.array::<8>()?));
        let admitter_signature = cursor.array::<64>()?;
        cursor.end()?;
        let delegation = EnrollmentDelegation { owner_key, record, owner_signature };
        Ok(Self { delegation, slot, device_key, node_key, issued_at, admitter_signature })
    }

    /// The certificate's id, as an owner's revocation keeps it.
    pub fn id(&self) -> [u8; 32] {
        blake3::derive_key(CERTIFICATE_ID_CONTEXT, &self.encode())
    }

    /// The class of every machine a grant admits.
    pub fn class(&self) -> DeviceClassCode {
        DeviceClassCode::Ephemeral
    }

    /// The two keys it certifies: the device key, then the node key.
    pub fn keys(&self) -> [[u8; 32]; 2] {
        [self.device_key, self.node_key]
    }

    /// The device id of its device key.
    pub fn device_id(&self) -> [u8; DEVICE_ID_LEN] {
        device_id_of(&self.device_key)
    }
}

/// The owner's revocation of an enrollment grant to one admitter, keeping
/// the certificates under it that it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRevocation {
    pub owner_key: [u8; 32],
    pub grant_id: [u8; 16],
    /// The admitter the revoked grant names.
    pub admitter: [u8; 32],
    /// The ids of the certificates under the grant that stand.
    pub keeps: BTreeSet<[u8; 32]>,
    pub signature: [u8; 64],
}

/// The bytes the owner signs to revoke a grant.
fn revocation_body(owner_key: &[u8; 32], grant_id: &[u8; 16], admitter: &[u8; 32], keeps: &BTreeSet<[u8; 32]>) -> Vec<u8> {
    let mut out = GRANT_REVOCATION_DOMAIN.to_vec();
    out.extend_from_slice(owner_key);
    out.extend_from_slice(grant_id);
    out.extend_from_slice(admitter);
    out.extend_from_slice(&(keeps.len() as u32).to_be_bytes());
    for id in keeps {
        out.extend_from_slice(id);
    }
    out
}

impl GrantRevocation {
    /// Revoke the grant `grant_id` to `admitter`, keeping the certificates
    /// `keeps` names, signed by the operating root `owner`.
    pub fn issue(owner: &SigningKey, grant_id: [u8; 16], admitter: [u8; 32], keeps: BTreeSet<[u8; 32]>) -> Self {
        let owner_key = *owner.verifying_key().as_bytes();
        let signature = owner.sign(&revocation_body(&owner_key, &grant_id, &admitter, &keeps)).to_bytes();
        Self { owner_key, grant_id, admitter, keeps, signature }
    }

    /// Whether `owner_key` signed this revocation, and it keeps no more than
    /// its bound.
    pub fn verify_signature(&self) -> bool {
        let body = revocation_body(&self.owner_key, &self.grant_id, &self.admitter, &self.keeps);
        self.keeps.len() <= MAX_KEPT_CERTIFICATES
            && VerifyingKey::from_bytes(&self.owner_key)
                .is_ok_and(|key| key.verify_strict(&body, &Signature::from_bytes(&self.signature)).is_ok())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = revocation_body(&self.owner_key, &self.grant_id, &self.admitter, &self.keeps);
        out.extend_from_slice(&self.signature);
        out
    }

    /// The revocation whose bytes are exactly `bytes`.
    pub fn decode(bytes: &[u8]) -> Result<Self, GrantFactError> {
        let mut cursor = Cursor(bytes.strip_prefix(GRANT_REVOCATION_DOMAIN).ok_or(GrantFactError::Domain)?);
        let owner_key = cursor.array::<32>()?;
        let grant_id = cursor.array::<16>()?;
        let admitter = cursor.array::<32>()?;
        let count = u32::from_be_bytes(cursor.array::<4>()?) as usize;
        if count > MAX_KEPT_CERTIFICATES {
            return Err(GrantFactError::Ids);
        }
        let mut ids: Vec<[u8; 32]> = Vec::with_capacity(count);
        for _ in 0..count {
            ids.push(cursor.array::<32>()?);
        }
        if !ids.windows(2).all(|pair| pair[0] < pair[1]) {
            return Err(GrantFactError::Ids);
        }
        let signature = cursor.array::<64>()?;
        cursor.end()?;
        Ok(Self { owner_key, grant_id, admitter, keeps: ids.into_iter().collect(), signature })
    }

    pub fn id(&self) -> [u8; 32] {
        blake3::derive_key(REVOCATION_ID_CONTEXT, &self.encode())
    }
}

/// Whether `bytes` open with a domain of this chapter's facts.
pub fn is_grant_fact(bytes: &[u8]) -> bool {
    bytes.starts_with(GRANTED_CERTIFICATE_DOMAIN) || bytes.starts_with(GRANT_REVOCATION_DOMAIN)
}

/// The fact of this chapter `bytes` are.
pub fn decode_grant_fact(bytes: &[u8]) -> Result<DeviceFact, GrantFactError> {
    if bytes.starts_with(GRANTED_CERTIFICATE_DOMAIN) {
        GrantedCertificate::decode(bytes).map(DeviceFact::Granted)
    } else {
        GrantRevocation::decode(bytes).map(DeviceFact::GrantRevoked)
    }
}
```

## Where a certificate under a grant counts

A certificate is **authorized** under a key history when:

1. **Its delegation chains to the history**: the record is this owner's, an
   operating root the history has held signed it, and the record parses.
2. **The admitter the record names signed it.** A certificate signed by any
   other key, the owner's root included, is not this form: the root
   certifies in its own form.
3. **Its slot is under the cap**: below the record's machine count, which
   is itself at most 4096, the most certificates one revocation keeps, so
   the owner can always revoke a grant keeping every machine it admitted.
4. **Its recorded issue is not past the end.** The end is the admitter's
   to check, by its own clock, when it signs (`identity` §4: an expiry
   narrows by the clock of the node that issues, and no verifier reads it
   to place an act). A door reads only what the certificate records, its
   issue time against the record's end, and refuses a certificate that
   says it was signed after the grant ended. A compromised admitter can
   record an earlier time. The cap bounds what that buys it, and the
   owner's revocation ends it.
5. **Its keys are a joiner's**: two distinct keys, neither the admitter's
   nor any operating root the history has held.

A grant is known by its id **and** its admitter: two records that share an
id but name different admitters are two grants, so one admitter's slots
and the owner's revocation of one never reach the other. The admitter, for
its part, refuses to mint a grant whose id its owner's registry already
knows.

An authorized certificate **counts** when, beyond that:

- **Its slot holds one joiner.** Certificates in one slot of one grant that
  certify two different joiners, two different pairs of device and node
  keys, are evidence the admitter spent one slot twice, and none of them
  counts. Several certificates for the same joiner in one slot, a retry or
  a renewal beneath a new root, are one machine and all count. This is how
  "at most N machines" holds with no coordination: only the one admitter
  the grant names can sign under it, each certificate takes one slot below
  N, and each slot counts at most one joiner. Any set of facts, at any
  node, after any sync, counts at most N joiners for the grant. Adding a
  certificate can void a slot, never open a slot past N. The admitter
  never reuses a slot: it records a slot as spent before it signs.
- **Its admitter is not revoked.** A revocation of the admitter's key, in
  the operating root's form or a credential's that applies, voids every
  certificate it signed under any grant, whatever time the revocation
  states. A revocation in either form names no certificate it keeps, so it
  keeps none, as it keeps none of the device acts a revoked device
  countersigned (`implementation:identity/device-acts-by-credential`).
- **Every owner's revocation of its grant keeps it.** An owner's
  revocation names the grant's id and its admitter, and counts when an
  operating root the history has held signed it.
  It voids every certificate under the grant whose id it does not name,
  whatever that certificate states, so a certificate counts only when it
  causally precedes the revocation: the revoking device had seen it. This
  is the remover rule `identity` §4 gives every revoked root key. An honest
  certificate the revoking device had not yet seen is void too, and that
  joiner joins again under a grant that stands.

The certificates that count are kept per key, in id order, so two nodes
holding the same facts fold equal registries in any order. The fold also
keeps, for each grant it has seen, its end and whether a counting
revocation names it: the admitter refuses to sign under a grant the owner
revoked, and a device that holds a root revokes, at its end, a grant
nobody revoked (`device_admission_ops`).

A reader built without the `credentials` feature, a WebAssembly guest
among them, does not see a credential's revocation of an admitter, so it
counts a certificate under a grant whose admitter only a credential
revoked. It is the same reader that misses that revocation for the
admitter's own entries; a revocation in the operating root's form reaches
every reader.

<a name="chunk-judge"></a><sub>[`src/device_grant.rs`](../../crates/x0k-identity-types/src/device_grant.rs) · `#judge`</sub>

```rust {#judge}

impl GrantedCertificate {
    /// What a door reads from this certificate's grant, when the
    /// certificate is authorized under `history`.
    pub fn authorized_under(&self, history: &KeyHistory) -> Option<GrantChain> {
        let chain = self.delegation.chain_under(history)?;
        let roots = operating_roots(history);
        let joiners = self.device_key != self.node_key
            && self.keys().iter().all(|key| *key != chain.admitter && !roots.contains(key));
        let within = self.slot < chain.machines
            && chain.machines as usize <= MAX_KEPT_CERTIFICATES
            && u64::from(self.issued_at) <= chain.not_after_micros;
        (joiners && within && self.verify_signature(&chain.admitter)).then_some(chain)
    }
}

/// A grant as the fold knows it: by its id and its admitter.
pub type GrantKey = ([u8; 16], [u8; 32]);

/// What the certificates under grants among a registry's facts decide: the
/// certificates that count, per key they certify, in id order; each grant
/// seen, with the earliest end a certificate under it states; and the
/// grants a counting revocation names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GrantedActs {
    certified: BTreeMap<[u8; 32], Vec<(GrantChain, GrantedCertificate)>>,
    ends: BTreeMap<GrantKey, u64>,
    revoked: BTreeSet<GrantKey>,
}

/// The slot a certificate takes: its grant, by id and admitter, and its
/// number.
fn slot_of(chain: &GrantChain, certificate: &GrantedCertificate) -> (GrantKey, u32) {
    ((chain.grant_id, chain.admitter), certificate.slot)
}

impl GrantedActs {
    /// The certificates under grants among `facts` judged under `history`,
    /// `revoked` holding every device key a revocation that applies names.
    pub(crate) fn judge<T>(history: &KeyHistory, revoked: &BTreeMap<[u8; 32], T>, facts: &[DeviceFact]) -> Self {
        let roots = operating_roots(history);
        let mut authorized: BTreeMap<[u8; 32], (GrantChain, &GrantedCertificate)> = BTreeMap::new();
        let mut revocations: Vec<&GrantRevocation> = Vec::new();
        for fact in facts {
            match fact {
                DeviceFact::Granted(certificate) => {
                    if let Some(chain) = certificate.authorized_under(history) {
                        authorized.insert(certificate.id(), (chain, certificate));
                    }
                }
                DeviceFact::GrantRevoked(revocation)
                    if roots.contains(&revocation.owner_key) && revocation.verify_signature() =>
                {
                    revocations.push(revocation);
                }
                _ => {}
            }
        }
        let mut joiners_per_slot: BTreeMap<(GrantKey, u32), BTreeSet<[[u8; 32]; 2]>> = BTreeMap::new();
        let mut ends: BTreeMap<GrantKey, u64> = BTreeMap::new();
        for (chain, certificate) in authorized.values() {
            let grant = (chain.grant_id, chain.admitter);
            joiners_per_slot.entry(slot_of(chain, certificate)).or_default().insert(certificate.keys());
            let end = ends.entry(grant).or_insert(chain.not_after_micros);
            *end = (*end).min(chain.not_after_micros);
        }
        let revoked_grants: BTreeSet<GrantKey> =
            revocations.iter().map(|revocation| (revocation.grant_id, revocation.admitter)).collect();
        let mut certified: BTreeMap<[u8; 32], Vec<(GrantChain, GrantedCertificate)>> = BTreeMap::new();
        for (id, (chain, certificate)) in &authorized {
            let grant = (chain.grant_id, chain.admitter);
            let one_joiner = joiners_per_slot.get(&slot_of(chain, certificate)).map(BTreeSet::len) == Some(1);
            let kept = revocations
                .iter()
                .filter(|revocation| (revocation.grant_id, revocation.admitter) == grant)
                .all(|revocation| revocation.keeps.contains(id));
            if one_joiner && kept && !revoked.contains_key(&chain.admitter) {
                for key in certificate.keys() {
                    certified.entry(key).or_default().push((*chain, (*certificate).clone()));
                }
            }
        }
        Self { certified, ends, revoked: revoked_grants }
    }
}
```

## What a door asks at a time

A door asks whether a key was one of the owner's devices at a time: the
entry's own timestamp, as `DeviceRegistry::status` always asks. Two
recorded times answer it for a certificate under a grant.

- **The owner's root held authority then.** A delegation is good while the
  root that signed it was the owner's operating root at the time asked
  about (`KeyHistory::issuer_valid_at`). After a succession, a grant
  re-delegates beneath the successor, as a certificate in the root's form
  re-certifies there: the devices an old grant admitted keep their entries
  from before the succession and are not the owner's after it.
- **The certificate was issued by then.** A time before its recorded issue
  is not one it speaks for.
- **The device has not lapsed.** Each machine a grant admits lives for the
  grant's device lifetime from its recorded issue. At or past that, the key
  reads as revoked: the root-holding admitter revokes a lapsed device with
  a revocation dated at its lifetime's end, and a rootless admitter cannot,
  so the certificate's own record carries the end to every door.

A key some other certificate or a revocation decides is decided there: the
registry asks this form last, after the owner's own key, the revocations
and both other certificate forms.

<a name="chunk-status"></a><sub>[`src/device_grant.rs`](../../crates/x0k-identity-types/src/device_grant.rs) · `#status`</sub>

```rust {#status}

impl GrantedActs {
    /// Whether `key` was certified under a grant at `at`: `Certified` while
    /// a counting certificate's root held authority and its device has not
    /// lapsed, `Revoked` once every such certificate's device has lapsed,
    /// and `Unknown` when none counts at `at`.
    pub(crate) fn status_at(&self, history: &KeyHistory, key: &[u8; 32], at: Timestamp) -> DeviceStatus {
        let Some(held) = self.certified.get(key) else {
            return DeviceStatus::Unknown;
        };
        let mut standing = held
            .iter()
            .filter(|(_, certificate)| u64::from(certificate.issued_at) <= u64::from(at))
            .filter(|(_, certificate)| history.issuer_valid_at(&certificate.delegation.owner_key, at))
            .peekable();
        if standing.peek().is_none() {
            return DeviceStatus::Unknown;
        }
        let live = standing.any(|(chain, certificate)| {
            u64::from(at) < u64::from(certificate.issued_at).saturating_add(chain.device_lifetime_micros)
        });
        if live {
            DeviceStatus::Certified
        } else {
            DeviceStatus::Revoked
        }
    }

    /// Every key a counting certificate certifies.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &[u8; 32]> + '_ {
        self.certified.keys()
    }
}

impl DeviceRegistry {
    /// The certificates under grants that count for `key`, in id order.
    pub fn granted_certificates(&self, key: &[u8; 32]) -> Vec<&GrantedCertificate> {
        self.granted.certified.get(key).map_or_else(Vec::new, |held| held.iter().map(|(_, certificate)| certificate).collect())
    }

    /// The certificates under the grant `grant` that count, each once, in
    /// id order: what an owner's revocation of the grant keeps.
    pub fn granted_under(&self, grant: &GrantKey) -> Vec<&GrantedCertificate> {
        let mut under: BTreeMap<[u8; 32], &GrantedCertificate> = BTreeMap::new();
        for (chain, certificate) in self.granted.certified.values().flatten() {
            if (chain.grant_id, chain.admitter) == *grant {
                under.insert(certificate.id(), certificate);
            }
        }
        under.into_values().collect()
    }

    /// Whether a counting revocation of the owner's names `grant`.
    pub fn grant_revoked(&self, grant: &GrantKey) -> bool {
        self.granted.revoked.contains(grant)
    }

    /// Every grant this registry has seen with the id `grant_id`, whatever
    /// its admitter, in key order.
    pub fn grants_named(&self, grant_id: &[u8; 16]) -> Vec<GrantKey> {
        let named: BTreeSet<GrantKey> =
            self.granted.ends.keys().chain(&self.granted.revoked).filter(|(id, _)| id == grant_id).copied().collect();
        named.into_iter().collect()
    }

    /// The grants whose end is at or before `now_micros` and that no
    /// counting revocation names, in key order.
    pub fn grants_ended_unrevoked(&self, now_micros: u64) -> Vec<GrantKey> {
        self.granted
            .ends
            .iter()
            .filter(|(grant, end)| **end <= now_micros && !self.granted.revoked.contains(*grant))
            .map(|(grant, _)| *grant)
            .collect()
    }

    /// Every key a counting certificate under a grant certifies. They are
    /// not among `certified_keys`, which are the root forms' and a
    /// credential's.
    pub fn granted_keys(&self) -> impl Iterator<Item = &[u8; 32]> + '_ {
        self.granted.keys()
    }
}
```


## Tests

The tests fold facts the way a door does, against an owner who has never
rotated unless a test rotates one. Alice's operating root signs a grant to
the admitter for some machines; each joiner is a pair of keys.

- A certificate under the owner's grant counts at a node that holds it
  alone, and at no time before its recorded issue, and at nodes that hold it beside other facts in other orders, and
  those nodes fold equal registries.
- A slot at the cap counts nothing; certificates for two joiners in one
  slot count neither, in either order, while two for the same joiner count
  as one machine; and five certificates under a grant for two machines
  count two.
- Another admitter's grant under the same id is another grant: its slots
  void nothing of ours, and its revocation leaves ours standing.
- A grant for more machines than a revocation keeps certifies nothing.
- A grant past its end that nobody revoked is listed for a root holder to
  revoke, and is not listed once revoked.
- A certificate that records its issue after the grant's end counts
  nothing, one issued at the end counts, and a device reads as revoked from
  its recorded lifetime's end.
- The owner's revocation keeps the certificates it names and voids the
  rest, in any order; a stranger's revocation or one of another grant
  voids nothing; and every revocation of a grant must keep a certificate.
- A grant signed by a stranger, the owner's signature over other terms, a
  record naming another owner under the owner's key, and another owner's
  grant certify nothing.
- A grant signed by a key no root of the history ever held, a device the
  owner certified or a stranger, takes no slot of the owner's grant.
- A certificate signed by a key the grant does not name, or with a field
  changed after signing, or naming the admitter as a joiner, counts
  nothing.
- Revoking the admitter voids what it certified, and revoking the joiner
  takes it out as it would any device.
- A grant by a root later rotated away covers only what came before the
  rotation; the same terms signed by the successor cover what came after.
- Both facts round-trip through `DeviceFact`, a reader of the operating
  root's form refuses them, and a byte added or taken away is refused.
- A record parses back to its terms, and a record with a line added or a
  number spelled another way does not; it never names the environment,
  and its digest is salted.

<a name="chunk-tests"></a><sub>[`src/device_grant.rs`](../../crates/x0k-identity-types/src/device_grant.rs) · `#tests`</sub>

```rust {#tests}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_cert::{DeviceCertificate, DeviceRevocation};
    use crate::succession::{KeyAnchor, SuccessionFact, SuccessionSigner};

    const MICROS: u64 = 1_000_000;
    const NOT_AFTER: u64 = 2_000;
    const GRANT: [u8; 16] = [0x6a; 16];

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn pk(key: &SigningKey) -> [u8; 32] {
        *key.verifying_key().as_bytes()
    }

    fn secs(at: u64) -> Timestamp {
        Timestamp::from(at * MICROS)
    }

    fn alice() -> SigningKey {
        key(1)
    }

    fn admitter() -> SigningKey {
        key(3)
    }

    fn did_of(key: &SigningKey) -> String {
        format!("did:key:{}", hex::encode(pk(key)))
    }

    fn history() -> KeyHistory {
        KeyHistory::genesis(KeyAnchor::legacy(pk(&alice())))
    }

    /// Alice's terms for the admitter: `machines` machines until
    /// [`NOT_AFTER`], each living 600 seconds.
    fn terms(machines: u32) -> GrantTerms {
        GrantTerms {
            owner: did_of(&alice()),
            admitter: hex::encode(pk(&admitter())),
            grant_id: hex::encode(GRANT),
            environment_digest: environment_digest("cloud sessions", &[0x5a; 32]),
            profile: "research".to_string(),
            machines,
            per_day: 200,
            device_lifetime_secs: 600,
            not_after: NOT_AFTER,
        }
    }

    fn grant(machines: u32) -> EnrollmentDelegation {
        EnrollmentDelegation::sign(&alice(), &terms(machines))
    }

    /// The joiner `seed` names: its device key, then its node key.
    fn joiner(seed: u8) -> ([u8; 32], [u8; 32]) {
        (pk(&key(seed)), pk(&key(seed + 100)))
    }

    fn certificate(delegation: &EnrollmentDelegation, slot: u32, seed: u8, issued: u64) -> GrantedCertificate {
        let (device, node) = joiner(seed);
        GrantedCertificate::issue(&admitter(), delegation.clone(), slot, device, node, secs(issued))
    }

    fn granted(certificate: &GrantedCertificate) -> DeviceFact {
        DeviceFact::Granted(certificate.clone())
    }

    fn status_under(history: &KeyHistory, facts: &[DeviceFact], key: [u8; 32], at: u64) -> DeviceStatus {
        DeviceRegistry::fold(history, facts).status(&key, secs(at))
    }

    fn status(facts: &[DeviceFact], key: [u8; 32], at: u64) -> DeviceStatus {
        status_under(&history(), facts, key, at)
    }

    #[test]
    fn a_certificate_under_the_owners_grant_counts_at_every_node_in_any_order() {
        let delegation = grant(2);
        let first = certificate(&delegation, 0, 10, 1_000);
        let other = granted(&certificate(&delegation, 1, 11, 1_000));
        let laptop = key(40);
        let unrelated = DeviceFact::Certified(DeviceCertificate::issue(
            &alice(),
            pk(&laptop),
            device_id_of(&pk(&laptop)),
            DeviceClassCode::Workstation,
            secs(1),
        ));
        let nodes = [
            vec![granted(&first)],
            vec![unrelated.clone(), granted(&first), other.clone()],
            vec![other, granted(&first), unrelated],
        ];
        let registries: Vec<DeviceRegistry> = nodes.iter().map(|facts| DeviceRegistry::fold(&history(), facts)).collect();
        let (device, node) = joiner(10);
        for registry in &registries {
            for key in [device, node] {
                assert_eq!(registry.status(&key, secs(1_200)), DeviceStatus::Certified, "the joiner is the owner's device");
                assert!(registry.valid_devices_at(secs(1_200)).contains(&key));
            }
            assert_eq!(registry.granted_certificates(&device), vec![&first]);
            assert!(!registry.certified_keys().any(|key| *key == device), "the root forms' keys do not include it");
        }
        assert_eq!(registries[1], registries[2], "the same facts in another order fold the same registry");
        assert_eq!(first.class(), DeviceClassCode::Ephemeral, "a grant admits ephemeral machines");
    }

    #[test]
    fn a_slot_at_the_cap_counts_nothing_and_one_slot_counts_one_certificate() {
        let delegation = grant(2);
        let (device, _) = joiner(12);
        assert_eq!(status(&[granted(&certificate(&delegation, 2, 12, 1_000))], device, 1_200), DeviceStatus::Unknown, "slot 2 of a grant for two machines");
        assert_eq!(status(&[granted(&certificate(&delegation, 1, 12, 1_000))], device, 1_200), DeviceStatus::Certified, "slot 1 counts");

        let (one, two) = (certificate(&delegation, 0, 10, 1_000), certificate(&delegation, 0, 11, 1_000));
        for facts in [vec![granted(&one), granted(&two)], vec![granted(&two), granted(&one)]] {
            for seed in [10, 11] {
                assert_eq!(status(&facts, joiner(seed).0, 1_200), DeviceStatus::Unknown, "two certificates in one slot: neither counts");
            }
        }
        assert_eq!(status(&[granted(&one), granted(&one)], joiner(10).0, 1_200), DeviceStatus::Certified, "one certificate twice is one");
        let renewed = certificate(&delegation, 0, 10, 1_100);
        assert_eq!(
            status(&[granted(&one), granted(&renewed)], joiner(10).0, 1_200),
            DeviceStatus::Certified,
            "two certificates for the same joiner in one slot are one machine"
        );

        let many: Vec<DeviceFact> = (0..5u8).map(|i| granted(&certificate(&delegation, u32::from(i), 20 + i, 1_000))).collect();
        let joiners: Vec<[u8; 32]> = (20..25u8).map(|seed| joiner(seed).0).collect();
        let counted = DeviceRegistry::fold(&history(), &many)
            .valid_devices_at(secs(1_200))
            .into_iter()
            .filter(|key| joiners.contains(key))
            .count();
        assert_eq!(counted, 2, "a grant for two machines counts two joiners however many it signed");
    }

    #[test]
    fn a_certificate_recorded_past_the_end_counts_nothing_and_its_device_lapses() {
        let delegation = grant(2);
        let (device, node) = joiner(10);
        let late = [granted(&certificate(&delegation, 0, 10, NOT_AFTER + 1))];
        assert_eq!(status(&late, device, NOT_AFTER + 2), DeviceStatus::Unknown, "recorded as signed after the end");
        let at_end = [granted(&certificate(&delegation, 0, 10, NOT_AFTER))];
        assert_eq!(status(&at_end, device, NOT_AFTER), DeviceStatus::Certified, "signed at the end counts");

        let facts = [granted(&certificate(&delegation, 0, 10, 1_000))];
        assert_eq!(status(&facts, node, 999), DeviceStatus::Unknown, "before its recorded issue it speaks for nothing");
        assert_eq!(status(&facts, node, 1_599), DeviceStatus::Certified, "within its lifetime");
        assert_eq!(status(&facts, node, 1_600), DeviceStatus::Revoked, "its recorded lifetime ends it");
        assert!(DeviceRegistry::fold(&history(), &facts).revoked_devices_at(secs(1_600)).contains(&node));
    }

    #[test]
    fn the_owners_revocation_voids_every_certificate_under_the_grant_it_does_not_keep() {
        let delegation = grant(3);
        let seen = certificate(&delegation, 0, 10, 1_000);
        let unseen = certificate(&delegation, 1, 11, 1_100);
        let revocation = DeviceFact::GrantRevoked(GrantRevocation::issue(&alice(), GRANT, pk(&admitter()), [seen.id()].into_iter().collect()));
        for facts in [
            vec![granted(&seen), revocation.clone(), granted(&unseen)],
            vec![granted(&unseen), granted(&seen), revocation.clone()],
        ] {
            assert_eq!(status(&facts, joiner(10).0, 1_200), DeviceStatus::Certified, "a certificate the revocation keeps stands");
            assert_eq!(status(&facts, joiner(11).1, 1_200), DeviceStatus::Unknown, "one it does not keep is void");
        }
        let by_stranger = DeviceFact::GrantRevoked(GrantRevocation::issue(&key(40), GRANT, pk(&admitter()), BTreeSet::new()));
        assert_eq!(status(&[granted(&seen), by_stranger], joiner(10).0, 1_200), DeviceStatus::Certified, "a stranger revokes nothing");
        let another = DeviceFact::GrantRevoked(GrantRevocation::issue(&alice(), [0x01; 16], pk(&admitter()), BTreeSet::new()));
        assert_eq!(status(&[granted(&seen), another], joiner(10).0, 1_200), DeviceStatus::Certified, "nor does another grant's revocation");
        let keeping_none = DeviceFact::GrantRevoked(GrantRevocation::issue(&alice(), GRANT, pk(&admitter()), BTreeSet::new()));
        assert_eq!(
            status(&[granted(&seen), revocation, keeping_none], joiner(10).0, 1_200),
            DeviceStatus::Unknown,
            "every revocation of the grant must keep it"
        );
    }

    #[test]
    fn a_grant_not_signed_by_the_owner_certifies_nothing() {
        let stranger = key(40);
        let cases = [
            ("a grant signed by a stranger", EnrollmentDelegation::sign(&stranger, &terms(2))),
            ("the owner's signature over other terms", EnrollmentDelegation { record: terms(3).record(), ..grant(2) }),
            (
                "the owner's key over a record naming another owner",
                EnrollmentDelegation::sign(&alice(), &GrantTerms { owner: did_of(&stranger), ..terms(2) }),
            ),
            ("another owner's grant", EnrollmentDelegation::sign(&stranger, &GrantTerms { owner: did_of(&stranger), ..terms(2) })),
        ];
        for (why, delegation) in cases {
            assert_eq!(status(&[granted(&certificate(&delegation, 0, 10, 1_000))], joiner(10).0, 1_200), DeviceStatus::Unknown, "{why}");
        }
    }

    #[test]
    fn a_delegation_by_a_key_no_root_ever_held_takes_no_slot() {
        let laptop = key(40);
        let laptop_certified = DeviceFact::Certified(DeviceCertificate::issue(
            &alice(),
            pk(&laptop),
            device_id_of(&pk(&laptop)),
            DeviceClassCode::Workstation,
            secs(1),
        ));
        let ours = certificate(&grant(2), 0, 10, 1_000);
        for (why, signer) in [("a device the owner certified", laptop), ("a stranger", key(43))] {
            let usurping = certificate(&EnrollmentDelegation::sign(&signer, &terms(2)), 0, 11, 1_000);
            let facts = [laptop_certified.clone(), granted(&ours), granted(&usurping)];
            assert_eq!(
                status(&facts, joiner(10).0, 1_200),
                DeviceStatus::Certified,
                "a grant signed by {why}, whose key no root of the history ever was, voids no slot of the owner's grant"
            );
            assert!(
                DeviceRegistry::fold(&history(), &facts).grants_ended_unrevoked(NOT_AFTER * MICROS) == vec![(GRANT, pk(&admitter()))],
                "and names no grant of its own beside the owner's"
            );
        }
    }

    #[test]
    fn a_certificate_naming_another_admitter_counts_nothing() {
        let delegation = grant(2);
        let (device, node) = joiner(10);
        let forged = GrantedCertificate::issue(&key(41), delegation.clone(), 0, device, node, secs(1_000));
        assert_eq!(status(&[granted(&forged)], device, 1_200), DeviceStatus::Unknown, "signed by a key the grant does not name");
        let by_root = GrantedCertificate::issue(&alice(), delegation.clone(), 0, device, node, secs(1_000));
        assert_eq!(status(&[granted(&by_root)], device, 1_200), DeviceStatus::Unknown, "the root certifies in its own form");
        let moved = GrantedCertificate { slot: 1, ..certificate(&delegation, 0, 10, 1_000) };
        assert_eq!(status(&[granted(&moved)], device, 1_200), DeviceStatus::Unknown, "a field changed after signing");
        let itself = GrantedCertificate::issue(&admitter(), delegation, 0, device, pk(&admitter()), secs(1_000));
        assert_eq!(status(&[granted(&itself)], device, 1_200), DeviceStatus::Unknown, "the admitter is no joiner");
    }

    #[test]
    fn revoking_the_admitter_voids_what_it_certified_and_revoking_the_joiner_takes_it_out() {
        let issued = certificate(&grant(2), 0, 10, 1_000);
        let (device, _) = joiner(10);
        assert_eq!(status(&[granted(&issued)], device, 1_200), DeviceStatus::Certified);
        let admitter_revoked = DeviceFact::Revoked(DeviceRevocation::issue(&alice(), pk(&admitter()), secs(5_000)));
        assert_eq!(
            status(&[granted(&issued), admitter_revoked], device, 1_200),
            DeviceStatus::Unknown,
            "the admitter's revocation keeps none of its certificates, whatever time it states"
        );
        let joiner_revoked = DeviceFact::Revoked(DeviceRevocation::issue(&alice(), device, secs(1_100)));
        assert_eq!(status(&[granted(&issued), joiner_revoked], device, 1_200), DeviceStatus::Revoked);
    }

    #[test]
    fn a_grant_by_a_rotated_away_root_covers_only_what_came_before_the_rotation() {
        let (rotation, successor) = (key(9), key(4));
        let genesis = SuccessionFact::genesis(&rotation, pk(&alice()));
        let anchor = KeyAnchor::from_genesis(&genesis).expect("genesis is an anchor");
        let succession =
            SuccessionFact::sign(&alice(), SuccessionSigner::OperatingRoot, Some(pk(&alice())), pk(&successor), 1, secs(1_500));
        let rotated = KeyHistory::fold(anchor, &[succession], u64::MAX);
        let (device, _) = joiner(10);
        let old = [granted(&certificate(&grant(2), 0, 10, 1_000))];
        assert_eq!(status_under(&rotated, &old, device, 1_200), DeviceStatus::Certified, "before the succession");
        assert_eq!(status_under(&rotated, &old, device, 1_500), DeviceStatus::Unknown, "after it, the grant re-delegates beneath the successor");
        let renewed = EnrollmentDelegation::sign(&successor, &terms(2));
        let new = [granted(&certificate(&renewed, 0, 10, 1_510))];
        assert_eq!(status_under(&rotated, &new, device, 1_550), DeviceStatus::Certified, "the successor's grant covers what came after");
    }

    #[test]
    fn both_facts_round_trip_and_a_reader_of_the_root_form_refuses_them() {
        let issued = certificate(&grant(2), 0, 10, 1_000);
        let revocation = GrantRevocation::issue(&alice(), GRANT, pk(&admitter()), [issued.id()].into_iter().collect());
        assert_eq!(DeviceFact::decode(&issued.encode()), Ok(DeviceFact::Granted(issued.clone())));
        assert_eq!(DeviceFact::decode(&revocation.encode()), Ok(DeviceFact::GrantRevoked(revocation.clone())));
        assert!(DeviceFact::decode_operating_root_form(&issued.encode()).is_err());
        assert!(DeviceFact::decode_operating_root_form(&revocation.encode()).is_err());
        for bytes in [issued.encode(), revocation.encode()] {
            let mut longer = bytes.clone();
            longer.push(0);
            assert!(DeviceFact::decode(&longer).is_err(), "a byte added");
            assert!(DeviceFact::decode(&bytes[..bytes.len() - 1]).is_err(), "a byte taken away");
        }
        let found = EnrollmentDelegation::signed_by_a_root(&history(), terms(2).record(), grant(2).owner_signature);
        assert_eq!(found, Some(grant(2)), "the root that signed is found among the history's roots");
    }

    #[test]
    fn a_grant_is_known_by_its_id_and_its_admitter() {
        let other_admitter = key(42);
        let ours = certificate(&grant(2), 0, 10, 1_000);
        let theirs_terms = GrantTerms { admitter: hex::encode(pk(&other_admitter)), ..terms(2) };
        let theirs = GrantedCertificate::issue(
            &other_admitter,
            EnrollmentDelegation::sign(&alice(), &theirs_terms),
            0,
            joiner(11).0,
            joiner(11).1,
            secs(1_000),
        );
        let facts = [granted(&ours), granted(&theirs)];
        assert_eq!(status(&facts, joiner(10).0, 1_200), DeviceStatus::Certified, "another admitter's slot 0 under the same id is another grant");
        assert_eq!(status(&facts, joiner(11).0, 1_200), DeviceStatus::Certified);
        let revoking_theirs =
            DeviceFact::GrantRevoked(GrantRevocation::issue(&alice(), GRANT, pk(&other_admitter), BTreeSet::new()));
        let registry = DeviceRegistry::fold(&history(), &[granted(&ours), granted(&theirs), revoking_theirs]);
        assert_eq!(registry.status(&joiner(10).0, secs(1_200)), DeviceStatus::Certified, "revoking their grant leaves ours");
        assert_eq!(registry.status(&joiner(11).0, secs(1_200)), DeviceStatus::Unknown);
        assert!(registry.grant_revoked(&(GRANT, pk(&other_admitter))) && !registry.grant_revoked(&(GRANT, pk(&admitter()))));
        assert_eq!(registry.grants_named(&GRANT), vec![(GRANT, pk(&admitter())), (GRANT, pk(&other_admitter))].into_iter().collect::<BTreeSet<_>>().into_iter().collect::<Vec<_>>());
        assert!(registry.grants_named(&[0x02; 16]).is_empty());
    }

    #[test]
    fn a_grant_for_more_machines_than_a_revocation_keeps_certifies_nothing() {
        let wide = EnrollmentDelegation::sign(&alice(), &terms(MAX_KEPT_CERTIFICATES as u32 + 1));
        assert_eq!(status(&[granted(&certificate(&wide, 0, 10, 1_000))], joiner(10).0, 1_200), DeviceStatus::Unknown);
        let widest = EnrollmentDelegation::sign(&alice(), &terms(MAX_KEPT_CERTIFICATES as u32));
        assert_eq!(status(&[granted(&certificate(&widest, 0, 10, 1_000))], joiner(10).0, 1_200), DeviceStatus::Certified);
    }

    #[test]
    fn a_grant_past_its_end_and_unrevoked_is_one_a_root_holder_revokes() {
        let issued = granted(&certificate(&grant(2), 0, 10, 1_000));
        let grant = (GRANT, pk(&admitter()));
        let registry = DeviceRegistry::fold(&history(), &[issued.clone()]);
        assert!(registry.grants_ended_unrevoked(NOT_AFTER * MICROS - 1).is_empty(), "before its end");
        assert_eq!(registry.grants_ended_unrevoked(NOT_AFTER * MICROS), vec![grant], "at its end");
        let revocation = DeviceFact::GrantRevoked(GrantRevocation::issue(&alice(), GRANT, pk(&admitter()), BTreeSet::new()));
        let revoked = DeviceRegistry::fold(&history(), &[issued, revocation]);
        assert!(revoked.grants_ended_unrevoked(NOT_AFTER * MICROS).is_empty(), "a revoked grant is not revoked again");
    }

    #[test]
    fn a_record_parses_back_to_its_terms_and_no_other_spelling_does() {
        let terms = terms(2);
        assert_eq!(GrantTerms::parse(&terms.record()), Some(terms.clone()));
        let mut longer = terms.record();
        longer.extend_from_slice(b"more: 1\n");
        assert_eq!(GrantTerms::parse(&longer), None, "a line added");
        let padded = String::from_utf8(terms.record()).expect("utf-8").replace("machines: 2\n", "machines: 02\n");
        assert_eq!(GrantTerms::parse(padded.as_bytes()), None, "a number spelled another way");
        assert!(terms.chain().is_some());
        assert_eq!(GrantTerms { admitter: "ab".to_string(), ..terms.clone() }.chain(), None, "an admitter that is not a key");
        let record = String::from_utf8(terms.record()).expect("utf-8");
        assert!(!record.contains("cloud sessions"), "the record never names the environment: {record}");
        assert_ne!(environment_digest("cloud sessions", &[0x5a; 32]), environment_digest("cloud sessions", &[0x5b; 32]), "the digest is salted");
    }
}
```
