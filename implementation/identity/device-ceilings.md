# device ceilings — narrowing device classes and the class-ceiling fold

```turtle folio:document
implementation:identity\/device-ceilings a x0k:Implementation ;
    x0k:status "draft" ;
    x0k:summary "Pure-Rust device class narrowing lattice (at_or_below, narrows_to, meet) and class-ceiling fold (DeviceCeiling) shared by standalone identity consumers and x0k." ;
    x0k:concerns "trust", "devices", "authorization", "security" ;
    x0k:cites implementation:identity\/identity-types,
        implementation:identity\/device-certificates,
        implementation:identity\/device-acts-by-credential ;
    x0k:implements architecture:device-pairing ;
    folio:tangleCrate "crates/x0k-identity-types" ;
    folio:tangleRoot "src/device_ceiling.rs" .
```

`device-pairing` §2 decides how a paired device's class changes, by the
operator's structured choice (`open-question:device-reclass-record`,
resolved): narrowing is an everyday act, the person's direct act at a device
of theirs, and widening is a protected act, a card answered with the owner's
credential. The device keeps its keys either way, and an agent that wants a
class changed asks through the approver's card.

Before this chapter a device's class lived only in its root-signed
certificate. Class at accept took the class of the certificate a peer
presented in its hello, and the fleet-grant reconciler took the class the
admitter recorded beside its admission. Neither could be narrowed without a
root signature, and a reader that held a newer certificate still honoured an
older one a peer chose to present.

What holds now:

- **A ceiling is a signed record naming one certificate.** It carries the
  capped certificate's device key, the certificate's digest (the BLAKE3
  digest of stored bytes for an operating-root certificate, and the
  domain-separated BLAKE3 digest of the unsigned body
  `x0k-credential-cert-digest:v1\0 || body.encode()` for a credential-signed
  certificate — never its ECDSA assertion or countersignature bytes), the
  class it caps the certificate to, when it was signed, and the signer's key
  and signature, under its own domain `x0k-device-ceiling:v1`. It is fixed
  width, 190 bytes, so it is bounded and its encoding is injective.
- **Any of the owner's certified devices may sign one.** A ceiling counts
  when its signature verifies and its signer was one of the owner's devices
  when it signed: a key the owner's root certified and had not revoked then
  (the narrowed device itself included), or the owner's operating root
  then. A ceiling a contact's or a stranger's key signed caps nothing.
- **A ceiling caps only a certificate issued before it.** A ceiling dated
  before the certificate it names caps nothing. So a device revoked at a
  time keeps the caps it signed before then, and a certificate the root
  issues after the revocation escapes every ceiling that device could still
  sign, backdated or not.
- **A ceiling only takes away.** A device stands under the class row of its
  certificate and the class row of every ceiling that counts on it, and it
  reaches only what all of those rows grant. A ceiling adds a row to meet,
  never one to choose, so whatever the rows hold no ceiling gives a power
  the certificate's row lacks, and no record lifts a ceiling. The fold is a
  set of classes, so it is the same in any order.
- **The order classifies; the rows grant.** Workstation is above server,
  handheld and ephemeral; ephemeral is below every class; server and
  handheld are incomparable, so the meet of the two is ephemeral. The meet
  of a device's classes decides whether a further move narrows it, and it
  names the device where one class must. It never selects a row: the
  ephemeral row grants `exec/run`, `repo-sync/push`, `objects/hold` and
  `intent/advance`, which the server's and the handheld's rows do not, and
  a server, a handheld, or a device under both, capped to ephemeral, gains
  none of them.
- **Widening reissues the certificate.** The root certifies the device's
  same keys under the new class, each in the role its certificate names, or
  none where it names none, through the approver's device-certificate root
  kind. The machine's window certificate, which the registry does not hold,
  is not reissued, so it no longer shares an issue with the machine's
  certificates and the window shows no presence until the machine pairs
  again (`implementation:approver/act-presence`, "What is open"). A ceiling caps only the certificate whose digest it names, so
  the reissued certificate stands uncapped.
- **A certificate of either form has a class.** A certificate a
  registered user credential signed (`identity/device-acts-by-credential`)
  stands beside the operating root's. A device's rows are those of the
  newest certificate over its key in either form, the later issued, then
  the greater `certificate_digest`, and a ceiling names a credential's
  certificate by that signature-invariant digest. Already-issued legacy
  ceilings keyed by the older raw-bytes digest still bind via observed
  copy digests and canonical ECDSA low-S/high-S twins (re-issuing a legacy
  ceiling under the signature-invariant digest also closes the residual
  case where a self-acting device overwrites its original copy with a
  non-deterministic Ed25519 countersignature). `OwnerCertificate` is the
  one reader of both forms: the fold, the ceilings, the narrowing and the
  reissue take it.
- **A narrowing reissue keeps the old rows too.** When the card reissues a
  certificate at a class the order puts below the old one, this device,
  the one whose card was answered, also signs a ceiling on the new
  certificate at every class the old one stood under. The device then
  reaches only what the old and the new rows both grant: a handheld
  reissued as ephemeral gains no `exec/run`. A widening reissue writes no
  ceiling.
- **A ceiling caps every elevation.** A timed elevation the owner declared
  for one device joins its commands only while no ceiling counts on it; a
  capped device holds an elevation only as far as its rows already grant
  it, whenever the elevation was declared. The owner lifts a capped device
  by reissuing its certificate through the card.
- **Every reader reads the same thing.** A device's rows are those of the
  newest certificate over its key and of every ceiling on that certificate
  (`ClassStanding`), and class rows become commands in one place,
  `standing_commands` (`trust-mesh/class-at-accept`): a command reaches the
  device when every one of its rows names it or a command prefix of it. At
  accept the certificate a peer presents counts only as one more
  certificate over its key: it decides only when it is the newest this node
  knows of. When the presented key is a device key apart from the node key,
  the node key's rows count at accept too, so a device capped through
  either key is capped at accept.
- **Ceilings travel in the owner's standing.** They sit under
  `identity/device/ceiling/`, inside the owner-devices fold's
  `identity/device` prefix, so the standing an admitter hands a joining
  device carries them, an arrival of one moves the owner-devices view's mark
  and wakes the class-grant watch and the fleet-grant reconciler, and a
  newly paired device holds them from its first fold. Elsewhere a ceiling
  takes effect at a reader once that reader holds it, as a revocation does.
- **A ceiling's path agrees with its payload.** The fold reads a ceiling
  only from an entry whose path names the payload's certificate digest and
  class, so an entry at one ceiling's path cannot carry another class.
- **The entry's author can retract it.** A ceiling lives in its signer's
  subspace, and Willow lets an author prune its own entries with a newer
  entry at a prefix of their path. A device that signs a ceiling on itself
  can therefore lift it again. A narrowing meant to hold against the
  narrowed device is signed at another of the owner's devices, whose
  subspace the narrowed device cannot write.

Every place a class becomes grants reads the device's rows:

- class at accept (`trust-mesh/class-at-accept`), through
  `DeviceStanding::standing_of` and the policy's `standing_commands`;
- the fleet-grant reconciler, whose `standing_now` gives the rows that
  `reconcile_fleet_grants` mints from, through `standing_commands`;
- the seed table before any policy, through `standing_commands`;
- the node reads by class (`sync/reads-across-nodes`), which serve a
  caller only when every one of its rows is a class the node names.

Where one class must name the device, the readers take the meet, the
narrowest name, which only takes away: `owner_device_class` gives a fleet
caller's actor to the intent cell (an ephemeral device is the bounded
orchestrator), and decides whether a device's copies count as held; the
approver's key set leaves out a device the meet names ephemeral. A device's
own view of its class, the class its certificate names when it decides what
it keeps locally and whether it makes an approval key, is the device's own
storage choice and grants nothing to anyone, so it reads the certificate it
holds.

## The order, the record and the fold

The order is `device-pairing` §2's list of narrowing moves. A move not in
the list is a widening, and so the order is a meet-semilattice with
workstation at the top and ephemeral at the bottom.

<a name="chunk-ceiling"></a><sub>[`src/device_ceiling.rs`](../../crates/x0k-identity-types/src/device_ceiling.rs) · `#ceiling`</sub>

```rust {#ceiling}
//! A class ceiling: the owner's narrowing of one device certificate's class,
//! and the fold every reader of a device's class takes.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use crate::Timestamp;

use super::device_cert::{DeviceCertificate, DeviceClassCode, DeviceRegistry, DeviceRole, DEVICE_ID_LEN};
#[cfg(feature = "credentials")]
use super::device_cert_credential::{CredentialDeviceAct, DeviceChange};

impl DeviceClassCode {
    /// Whether `self` is `other` or narrower: ephemeral is below every
    /// class, every class is below workstation, and server and handheld are
    /// below only those two (`device-pairing` §2).
    pub fn at_or_below(self, other: Self) -> bool {
        self == other || self == DeviceClassCode::Ephemeral || other == DeviceClassCode::Workstation
    }

    /// Whether moving a device from `self` to `to` narrows it: workstation to
    /// server, handheld or ephemeral, and any class to ephemeral. Every other
    /// move, server to handheld and back among them, is a widening.
    pub fn narrows_to(self, to: Self) -> bool {
        to != self && to.at_or_below(self)
    }

    /// The widest class at or below both: one of the two when they are
    /// comparable, ephemeral for server and handheld.
    pub fn meet(self, other: Self) -> Self {
        if self.at_or_below(other) {
            self
        } else if other.at_or_below(self) {
            other
        } else {
            DeviceClassCode::Ephemeral
        }
    }
}

/// The class rows one device stands under: its newest certificate's class
/// and the class of every ceiling that counts on it, once each, never none.
/// The device reaches only what every one of these rows grants, so a
/// ceiling only takes powers away, whatever the rows hold. The meet of the
/// classes, [`ClassStanding::class`], decides what a further move is and
/// names the device where one class must; it never selects a row, because
/// the meet of server and handheld is ephemeral, whose row grants what
/// neither of theirs does. A standing a ceiling counts in is capped, and a
/// capped device holds no timed elevation beyond its rows.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClassStanding {
    classes: Vec<DeviceClassCode>,
    capped: bool,
}

impl ClassStanding {
    /// A device under `class`'s row alone: uncapped.
    pub fn of(class: DeviceClassCode) -> Self {
        Self { classes: vec![class], capped: false }
    }

    /// This standing under a ceiling at `class` too: capped, whether or not
    /// `class` is a row it already stands under.
    pub fn capped_by(mut self, class: DeviceClassCode) -> Self {
        if let Err(at) = self.classes.binary_search(&class) {
            self.classes.insert(at, class);
        }
        self.capped = true;
        self
    }

    /// This standing under every row of `other` too: capped when either is,
    /// or when `other` adds a row.
    pub fn and(mut self, other: &Self) -> Self {
        for class in &other.classes {
            if let Err(at) = self.classes.binary_search(class) {
                self.classes.insert(at, *class);
                self.capped = true;
            }
        }
        self.capped |= other.capped;
        self
    }

    /// Whether a ceiling counts in this standing.
    pub fn is_capped(&self) -> bool {
        self.capped
    }

    /// Every class whose row the device stands under, sorted.
    pub fn classes(&self) -> &[DeviceClassCode] {
        &self.classes
    }

    /// The meet of the classes in the narrowing order. Workstation is the
    /// top, so it is where the meet starts.
    pub fn class(&self) -> DeviceClassCode {
        self.classes.iter().copied().fold(DeviceClassCode::Workstation, DeviceClassCode::meet)
    }

    /// Whether `granted` holds of every class's row: a device is granted a
    /// thing by class only when each of its rows grants it.
    pub fn every(&self, granted: impl Fn(DeviceClassCode) -> bool) -> bool {
        self.classes.iter().all(|class| granted(*class))
    }
}

impl From<DeviceClassCode> for ClassStanding {
    fn from(class: DeviceClassCode) -> Self {
        Self::of(class)
    }
}

/// One of the owner's device certificates, in either form: the operating
/// root's, or a certificate a registered user credential signed. A class
/// and a ceiling read the fields both forms share; only the stored bytes
/// differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OwnerCertificate<'a> {
    pub device_key: [u8; 32],
    pub device_id: [u8; DEVICE_ID_LEN],
    pub class: DeviceClassCode,
    pub issued_at: Timestamp,
    pub role: Option<DeviceRole>,
    signed: Signed<'a>,
}

/// Who signed an [`OwnerCertificate`], and so what its stored bytes are.
#[derive(Debug, Clone, Copy, Eq)]
enum Signed<'a> {
    OperatingRoot(&'a DeviceCertificate),
    #[cfg(feature = "credentials")]
    ByCredential(&'a CredentialDeviceAct),
}

impl PartialEq for Signed<'_> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::OperatingRoot(a), Self::OperatingRoot(b)) => a == b,
            #[cfg(feature = "credentials")]
            (Self::ByCredential(a), Self::ByCredential(b)) => a.body == b.body,
            #[cfg(feature = "credentials")]
            _ => false,
        }
    }
}

impl<'a> From<&'a DeviceCertificate> for OwnerCertificate<'a> {
    fn from(certificate: &'a DeviceCertificate) -> Self {
        Self {
            device_key: certificate.device_key,
            device_id: certificate.device_id,
            class: certificate.class,
            issued_at: certificate.issued_at,
            role: certificate.role,
            signed: Signed::OperatingRoot(certificate),
        }
    }
}

impl<'a> OwnerCertificate<'a> {
    /// The certificate `act` is, when it certifies a key; `None` for a
    /// revocation.
    #[cfg(feature = "credentials")]
    pub fn by_credential(act: &'a CredentialDeviceAct) -> Option<Self> {
        match act.body.change {
            DeviceChange::Certify { device_key, device_id, class, issued_at, role, .. } => {
                Some(Self { device_key, device_id, class, issued_at, role, signed: Signed::ByCredential(act) })
            }
            DeviceChange::Revoke { .. } => None,
        }
    }

    /// The certificate in the operating root's form, when it is one.
    pub fn operating_root_form(&self) -> Option<&'a DeviceCertificate> {
        match self.signed {
            Signed::OperatingRoot(certificate) => Some(certificate),
            #[cfg(feature = "credentials")]
            Signed::ByCredential(_) => None,
        }
    }

    /// The bytes the certificate is stored as.
    pub fn encode(&self) -> Vec<u8> {
        match self.signed {
            Signed::OperatingRoot(certificate) => certificate.encode(),
            #[cfg(feature = "credentials")]
            Signed::ByCredential(act) => act.encode(),
        }
    }
}

/// Domain separator for a credential-signed certificate's signature-invariant
/// digest, keeping it distinct from an operating-root `DeviceCertificate`'s
/// digest (`x0k-device-cert:v1`).
#[cfg(feature = "credentials")]
pub const CREDENTIAL_CERT_DIGEST_DOMAIN: &[u8] = b"x0k-credential-cert-digest:v1\0";

/// The name a ceiling gives the certificate it caps:
/// - for an operating-root `DeviceCertificate` (Ed25519), the BLAKE3 hash of
///   its stored bytes;
/// - for a credential-signed `CredentialDeviceAct`, the domain-separated
///   BLAKE3 hash of its unsigned body (`act.body.encode()`), never the ECDSA
///   assertion or countersignature bytes, so a capped device republishing with
///   `s -> n - s` or non-minimal DER cannot change its digest or lift its cap,
///   while a fresh reissue carries a distinct `request_id` / body and digest.
pub fn certificate_digest<'a>(certificate: impl Into<OwnerCertificate<'a>>) -> [u8; 32] {
    let certificate = certificate.into();
    match certificate.signed {
        Signed::OperatingRoot(cert) => *blake3::hash(&cert.encode()).as_bytes(),
        #[cfg(feature = "credentials")]
        Signed::ByCredential(act) => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(CREDENTIAL_CERT_DIGEST_DOMAIN);
            hasher.update(&act.body.encode());
            *hasher.finalize().as_bytes()
        }
    }
}

#[cfg(feature = "credentials")]
fn legacy_credential_certificate_digest(act: &CredentialDeviceAct) -> [u8; 32] {
    *blake3::hash(&act.encode()).as_bytes()
}

/// Domain separator for a ceiling's signed bytes, distinct from a
/// certificate's and a revocation's.
pub const CEILING_DOMAIN: &[u8] = b"x0k-device-ceiling:v1";

/// How many bytes a ceiling is stored as: the domain, the device key, the
/// certificate digest, the class byte, the signing time, the signer's key and
/// the signature.
pub const CEILING_LEN: usize = 21 + 32 + 32 + 1 + 8 + 32 + 64;

/// One ceiling: `signer_key`'s word that the certificate whose digest is
/// `certificate` stands at `class` at most.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCeiling {
    /// The key that signed: one the owner's root certified, or the root.
    pub signer_key: [u8; 32],
    /// Whose certificate it caps, for a reader that does not hold it; the
    /// digest decides which certificate.
    pub device_key: [u8; 32],
    /// The capped certificate's [`certificate_digest`].
    pub certificate: [u8; 32],
    /// The class the certificate stands at most.
    pub class: DeviceClassCode,
    /// When it was signed, in the owner's time scale.
    pub signed_at: Timestamp,
    /// Ed25519 signature over `ceiling_signing_bytes`.
    pub signature: [u8; 64],
}

/// The bytes a ceiling signs: every field fixed width, so no field can absorb
/// another's.
fn ceiling_signing_bytes(device_key: [u8; 32], certificate: [u8; 32], class: DeviceClassCode, signed_at: Timestamp)
    -> Vec<u8> {
    let mut bytes = Vec::with_capacity(CEILING_LEN - 32 - 64);
    bytes.extend_from_slice(CEILING_DOMAIN);
    bytes.extend_from_slice(&device_key);
    bytes.extend_from_slice(&certificate);
    bytes.push(class.as_byte());
    bytes.extend_from_slice(&u64::from(signed_at).to_le_bytes());
    bytes
}

/// Why bytes are not a ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeviceCeilingError {
    #[error("a ceiling is {CEILING_LEN} bytes")]
    Length,
    #[error("the bytes do not begin with `x0k-device-ceiling:v1`")]
    Domain,
    #[error("the class byte names no device class")]
    Class,
}

impl DeviceCeiling {
    /// `signer`'s ceiling on `capped` at `class`.
    pub fn issue<'a>(
        signer: &SigningKey,
        capped: impl Into<OwnerCertificate<'a>>,
        class: DeviceClassCode,
        signed_at: Timestamp,
    ) -> Self {
        let capped = capped.into();
        let certificate = certificate_digest(capped);
        let message = ceiling_signing_bytes(capped.device_key, certificate, class, signed_at);
        Self {
            signer_key: *signer.verifying_key().as_bytes(),
            device_key: capped.device_key,
            certificate,
            class,
            signed_at,
            signature: signer.sign(&message).to_bytes(),
        }
    }

    /// Whether the signature is `signer_key`'s over this ceiling's fields.
    /// Authenticity only: whether the signer is the owner's is the fold's
    /// question ([`signs_for_owner`]).
    pub fn verify_signature(&self) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.signer_key) else {
            return false;
        };
        let message = ceiling_signing_bytes(self.device_key, self.certificate, self.class, self.signed_at);
        key.verify_strict(&message, &Signature::from_bytes(&self.signature)).is_ok()
    }

    /// The payload bytes this ceiling is stored as.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = ceiling_signing_bytes(self.device_key, self.certificate, self.class, self.signed_at);
        bytes.extend_from_slice(&self.signer_key);
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    /// Read a ceiling back from a payload, unverified.
    pub fn decode(bytes: &[u8]) -> Result<Self, DeviceCeilingError> {
        if bytes.len() != CEILING_LEN {
            return Err(DeviceCeilingError::Length);
        }
        let (domain, rest) = bytes.split_at(CEILING_DOMAIN.len());
        if domain != CEILING_DOMAIN {
            return Err(DeviceCeilingError::Domain);
        }
        let class = DeviceClassCode::from_byte(rest[64]).ok_or(DeviceCeilingError::Class)?;
        Ok(Self {
            device_key: rest[0..32].try_into().expect("thirty-two bytes"),
            certificate: rest[32..64].try_into().expect("thirty-two bytes"),
            class,
            signed_at: Timestamp::from(u64::from_le_bytes(rest[65..73].try_into().expect("eight bytes"))),
            signer_key: rest[73..105].try_into().expect("thirty-two bytes"),
            signature: rest[105..169].try_into().expect("sixty-four bytes"),
        })
    }
}

/// Whether `key` may sign a ceiling for the owner whose fleet `registry`
/// folds, at `at`: one of the owner's devices then, by a certificate the
/// root had not revoked, or the owner's operating root then
/// ([`DeviceRegistry::status`]). A device keeps counting for the caps it
/// signed before its revocation, and for none it dates after.
pub fn signs_for_owner(registry: &DeviceRegistry, key: &[u8; 32], at: Timestamp) -> bool {
    registry.status(key, at).is_valid()
}

/// The owner's device classes: the certificate registry, and the owner's
/// ceilings on each certificate, keyed by its digest, each class beside when
/// it was signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceClasses {
    registry: DeviceRegistry,
    caps: BTreeMap<[u8; 32], Vec<(DeviceClassCode, Timestamp)>>,
}

impl DeviceClasses {
    /// Fold `ceilings` over `registry`: a ceiling counts when its signature
    /// verifies and [`signs_for_owner`] holds of its signer when it signed.
    /// Order-insensitive, and adding a ceiling only lowers a class.
    pub fn fold(registry: &DeviceRegistry, ceilings: &[DeviceCeiling]) -> Self {
        let mut caps: BTreeMap<[u8; 32], Vec<(DeviceClassCode, Timestamp)>> = BTreeMap::new();
        for ceiling in ceilings {
            if !ceiling.verify_signature() || !signs_for_owner(registry, &ceiling.signer_key, ceiling.signed_at) {
                continue;
            }
            caps.entry(ceiling.certificate).or_default().push((ceiling.class, ceiling.signed_at));
        }
        Self { registry: registry.clone(), caps }
    }

    /// The registry the classes were folded over.
    pub fn registry(&self) -> &DeviceRegistry {
        &self.registry
    }

    /// The rows `certificate` stands under: its own class's and the class of
    /// every cap on it signed no earlier than it was issued. Either form's
    /// certificate is read the same way.
    pub fn standing<'a>(&self, certificate: impl Into<OwnerCertificate<'a>>) -> ClassStanding {
        let certificate = certificate.into();
        if self.caps.is_empty() {
            return ClassStanding::of(certificate.class);
        }
        let mut digests = std::collections::BTreeSet::new();
        digests.insert(certificate_digest(certificate));
        #[cfg(feature = "credentials")]
        if let Signed::ByCredential(act) = certificate.signed {
            // Bind ceilings already issued under the legacy raw-bytes digest
            // (for this copy, any standing copy of the same `act_id` seen in
            // the registry, and canonical low-S/high-S ECDSA twins in case the
            // original copy was overwritten on the spine).
            digests.insert(legacy_credential_certificate_digest(act));
            if let Some(observed) = self.registry.credential_legacy_digests(&act.act_id()) {
                digests.extend(observed.iter().copied());
            }
            for twin_assertion in act.assertion.ecdsa_canonical_twins() {
                let twin = CredentialDeviceAct {
                    body: act.body.clone(),
                    assertion: twin_assertion,
                    countersignature: act.countersignature,
                };
                digests.insert(legacy_credential_certificate_digest(&twin));
            }
        }
        digests
            .into_iter()
            .filter_map(|digest| self.caps.get(&digest))
            .flatten()
            .filter(|(_, signed_at)| *signed_at >= certificate.issued_at)
            .fold(ClassStanding::of(certificate.class), |standing, (cap, _)| standing.capped_by(*cap))
    }

    /// The class `certificate` stands at in the narrowing order: the meet of
    /// [`Self::standing`]. It decides what a further move is and names the
    /// device; what the device is granted comes from every row of
    /// [`Self::standing`].
    pub fn capped<'a>(&self, certificate: impl Into<OwnerCertificate<'a>>) -> DeviceClassCode {
        self.standing(certificate).class()
    }

    /// The newest certificate over `device_key` the registry holds, in
    /// either form: the later issued, then the greater digest. `None` for a
    /// key no certificate of the owner's stands over.
    pub fn certificate_of(&self, device_key: &[u8; 32]) -> Option<OwnerCertificate<'_>> {
        let operating_root = self.registry.certificate(device_key).map(OwnerCertificate::from);
        newer(operating_root, self.credential_certificate_of(device_key))
    }

    #[cfg(feature = "credentials")]
    fn credential_certificate_of(&self, device_key: &[u8; 32]) -> Option<OwnerCertificate<'_>> {
        self.registry.credential_certificate(device_key).and_then(OwnerCertificate::by_credential)
    }

    #[cfg(not(feature = "credentials"))]
    fn credential_certificate_of(&self, _device_key: &[u8; 32]) -> Option<OwnerCertificate<'_>> {
        None
    }

    /// The class of the device whose key is `device_key`: the newest
    /// certificate over it, capped; `ephemeral` for a key only a
    /// certificate under an enrollment grant stands over. `None` for a key
    /// no certificate of the owner's stands over.
    pub fn class_of(&self, device_key: &[u8; 32]) -> Option<DeviceClassCode> {
        self.standing_of(device_key).map(|standing| standing.class())
    }

    /// The class rows the device whose key is `device_key` stands under: the
    /// newest certificate's [`Self::standing`], in either form; the
    /// `ephemeral` row alone for a key only a certificate under an
    /// enrollment grant stands over
    /// (`implementation:trust-mesh/enrollment-delegation`). `None` for a key
    /// no certificate of the owner's stands over.
    pub fn standing_of(&self, device_key: &[u8; 32]) -> Option<ClassStanding> {
        match self.certificate_of(device_key) {
            Some(certificate) => Some(self.standing(certificate)),
            None if self.registry.granted_keys().any(|key| key == device_key) => {
                Some(ClassStanding::of(DeviceClassCode::Ephemeral))
            }
            None => None,
        }
    }

    /// The newest of `presented`, a certificate a verified proof carries, and
    /// the certificates the registry holds over its key: among the operating
    /// root's form, the registry's own order (latest issue time, then
    /// greatest signature), and against a credential's certificate,
    /// [`Self::certificate_of`]'s. An older certificate a peer presents
    /// never decides.
    fn newest<'a>(&'a self, presented: &'a DeviceCertificate) -> OwnerCertificate<'a> {
        let operating_root = match self.registry.certificate(&presented.device_key) {
            Some(held) if (held.issued_at, held.signature) >= (presented.issued_at, presented.signature) => held,
            _ => presented,
        };
        newer(Some(operating_root.into()), self.credential_certificate_of(&presented.device_key))
            .unwrap_or_else(|| presented.into())
    }

    /// The class of the device that presented `presented`: the newest
    /// certificate over its key, capped.
    pub fn class_presented(&self, presented: &DeviceCertificate) -> DeviceClassCode {
        self.capped(self.newest(presented))
    }

    /// The rows at accept of the device on `node_key` that presented
    /// `presented`: the newest certificate's [`Self::standing`], and where
    /// `presented` is over another key and a certificate stands over the node
    /// key, the node key's rows too, so a device capped through either key
    /// is capped at accept.
    pub fn standing_at_accept(&self, presented: &DeviceCertificate, node_key: &[u8; 32]) -> ClassStanding {
        let standing = self.standing(self.newest(presented));
        if presented.device_key == *node_key {
            return standing;
        }
        match self.standing_of(node_key) {
            Some(node) => standing.and(&node),
            None => standing,
        }
    }

    /// The class at accept in the narrowing order: the meet of
    /// [`Self::standing_at_accept`].
    pub fn class_at_accept(&self, presented: &DeviceCertificate, node_key: &[u8; 32]) -> DeviceClassCode {
        self.standing_at_accept(presented, node_key).class()
    }

    /// Whether `key` may sign a ceiling for this owner at `at`
    /// ([`signs_for_owner`]).
    pub fn signs_for_owner(&self, key: &[u8; 32], at: Timestamp) -> bool {
        signs_for_owner(&self.registry, key, at)
    }
}

/// The later issued of `one` and `other`, then the one with the greater
/// digest, so two forms over one key settle the same at every reader.
fn newer<'a>(one: Option<OwnerCertificate<'a>>, other: Option<OwnerCertificate<'a>>) -> Option<OwnerCertificate<'a>> {
    match (one, other) {
        (Some(one), Some(other)) => {
            Some(if (other.issued_at, certificate_digest(other)) > (one.issued_at, certificate_digest(one)) { other } else { one })
        }
        (one, other) => one.or(other),
    }
}
```

### What the fold must hold

Each claim above is a test of the fold itself, through its public contract:
the order is the one §2 lists; a ceiling narrows without a reissue; a
non-owner's ceiling caps nothing; no ceiling widens; ceilings meet in any
order; the standing names every row and its meet selects none; a reissue
stands uncapped; a presented older certificate decides nothing; a revoked
device caps no certificate issued after its revocation; the class at accept
meets the node key's class. The property test states the fold whole: for
any set of ceilings, signed by the device, another owner device, the root
or a stranger, the rows are the certificate's class and the owner-signed
ones, the class is their meet, in any order, and never above the
certificate's. What the rows grant is the operations' tests below.

<a name="chunk-ceiling-tests"></a><sub>[`src/device_ceiling.rs`](../../crates/x0k-identity-types/src/device_ceiling.rs) · `#ceiling-tests`</sub>

```rust {#ceiling-tests}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device_cert::{device_id_of, DeviceFact, DeviceRevocation};
    use crate::succession::{KeyAnchor, KeyHistory};
    use proptest::prelude::*;
    use crate::device_cert::DeviceClassCode::{Ephemeral, Handheld, Server, Workstation};

    const ROOT: [u8; 32] = [11; 32];
    const DEVICE: [u8; 32] = [12; 32];
    const OTHER: [u8; 32] = [13; 32];
    const STRANGER: [u8; 32] = [14; 32];
    const CLASSES: [DeviceClassCode; 4] = [Workstation, Server, Handheld, Ephemeral];

    fn key(seed: &[u8; 32]) -> SigningKey {
        SigningKey::from_bytes(seed)
    }

    fn public(seed: &[u8; 32]) -> [u8; 32] {
        key(seed).verifying_key().to_bytes()
    }

    /// The root's certificate over `seed`'s key at `class`.
    fn certificate(seed: &[u8; 32], class: DeviceClassCode, issued_at: u64) -> DeviceCertificate {
        let device = public(seed);
        DeviceCertificate::issue(&key(&ROOT), device, device_id_of(&device), class, Timestamp::from(issued_at))
    }

    fn registry(certificates: &[DeviceCertificate]) -> DeviceRegistry {
        let history = KeyHistory::genesis(KeyAnchor::legacy(public(&ROOT)));
        let facts: Vec<DeviceFact> = certificates.iter().cloned().map(DeviceFact::Certified).collect();
        DeviceRegistry::fold(&history, &facts)
    }

    fn ceiling(signer: &[u8; 32], capped: &DeviceCertificate, class: DeviceClassCode) -> DeviceCeiling {
        DeviceCeiling::issue(&key(signer), capped, class, Timestamp::from(5))
    }

    /// The device's workstation certificate and another owner device's.
    fn fleet() -> (DeviceCertificate, DeviceRegistry) {
        let laptop = certificate(&DEVICE, Workstation, 1);
        let fleet = registry(&[laptop.clone(), certificate(&OTHER, Handheld, 1)]);
        (laptop, fleet)
    }

    #[test]
    fn the_narrowing_order_is_the_one_device_pairing_states() {
        let narrowing = [
            (Workstation, Server),
            (Workstation, Handheld),
            (Workstation, Ephemeral),
            (Server, Ephemeral),
            (Handheld, Ephemeral),
        ];
        for from in CLASSES {
            for to in CLASSES {
                assert_eq!(from.narrows_to(to), narrowing.contains(&(from, to)), "{from:?} to {to:?}");
            }
        }
        assert_eq!(Server.meet(Handheld), Ephemeral, "server and handheld are incomparable");
        assert_eq!(Workstation.meet(Server), Server);
    }

    #[test]
    fn a_ceiling_narrows_a_workstation_to_handheld_without_reissuing() {
        let (laptop, fleet) = fleet();
        for signer in [DEVICE, OTHER, ROOT] {
            let classes = DeviceClasses::fold(&fleet, &[ceiling(&signer, &laptop, Handheld)]);
            assert_eq!(classes.class_of(&public(&DEVICE)), Some(Handheld), "a ceiling {signer:?} signed caps the laptop");
            assert_eq!(
                classes.registry().certificate(&public(&DEVICE)),
                Some(&laptop),
                "the certificate is the one issued, still naming workstation"
            );
        }
    }

    #[test]
    fn a_ceiling_signed_by_a_non_owner_device_is_refused() {
        let (laptop, fleet) = fleet();
        let classes = DeviceClasses::fold(&fleet, &[ceiling(&STRANGER, &laptop, Handheld)]);
        assert_eq!(classes.class_of(&public(&DEVICE)), Some(Workstation), "a stranger's ceiling caps nothing");

        let mut forged = ceiling(&DEVICE, &laptop, Server);
        forged.class = Handheld;
        let classes = DeviceClasses::fold(&fleet, &[forged]);
        assert_eq!(classes.class_of(&public(&DEVICE)), Some(Workstation), "a ceiling whose signature fails caps nothing");
    }

    #[test]
    fn a_ceiling_cannot_widen() {
        for held in CLASSES {
            let phone = certificate(&DEVICE, held, 1);
            let fleet = registry(&[phone.clone()]);
            for cap in CLASSES {
                let classes = DeviceClasses::fold(&fleet, &[ceiling(&DEVICE, &phone, cap)]);
                let class = classes.class_of(&public(&DEVICE)).expect("certified");
                assert!(class.at_or_below(held), "a {cap:?} ceiling on a {held:?} certificate gave {class:?}");
            }
        }
        let phone = certificate(&DEVICE, Handheld, 1);
        let classes = DeviceClasses::fold(&registry(&[phone.clone()]), &[ceiling(&DEVICE, &phone, Workstation)]);
        assert_eq!(classes.class_of(&public(&DEVICE)), Some(Handheld), "a workstation ceiling leaves a handheld a handheld");
    }

    #[test]
    fn two_ceilings_take_the_meet() {
        let (laptop, fleet) = fleet();
        let server = ceiling(&DEVICE, &laptop, Server);
        let handheld = ceiling(&OTHER, &laptop, Handheld);
        for ceilings in [[server.clone(), handheld.clone()], [handheld, server]] {
            let classes = DeviceClasses::fold(&fleet, &ceilings);
            assert_eq!(classes.class_of(&public(&DEVICE)), Some(Ephemeral), "server met with handheld, in either order");
        }
        let twice = [ceiling(&DEVICE, &laptop, Handheld), ceiling(&OTHER, &laptop, Handheld)];
        assert_eq!(DeviceClasses::fold(&fleet, &twice).class_of(&public(&DEVICE)), Some(Handheld));
    }

    #[test]
    fn the_standing_names_every_row_and_its_meet_selects_none() {
        let (laptop, fleet) = fleet();
        let ceilings = [ceiling(&DEVICE, &laptop, Server), ceiling(&OTHER, &laptop, Handheld)];
        let standing = DeviceClasses::fold(&fleet, &ceilings).standing_of(&public(&DEVICE)).expect("certified");
        assert_eq!(standing.classes(), &[Workstation, Server, Handheld], "the certificate's row and each cap's");
        assert_eq!(standing.class(), Ephemeral, "the meet names the device ephemeral");
        assert!(standing.every(|class| class != Ephemeral), "and the ephemeral row is not among the rows it stands under");
        assert_eq!(ClassStanding::of(Server).and(&ClassStanding::of(Handheld)), ClassStanding::of(Handheld).capped_by(Server));
        assert!(standing.is_capped(), "a counting ceiling caps the standing");
        assert!(!ClassStanding::of(Workstation).is_capped(), "a class alone is uncapped");
        assert!(
            DeviceClasses::fold(&fleet, &[ceiling(&DEVICE, &laptop, Workstation)])
                .standing_of(&public(&DEVICE))
                .is_some_and(|standing| standing.is_capped() && standing.classes() == [Workstation]),
            "a ceiling at the certificate's own class still caps, so it still holds back elevations"
        );
    }

    #[test]
    fn a_reissued_certificate_stands_uncapped() {
        let first = certificate(&DEVICE, Workstation, 1);
        let reissued = certificate(&DEVICE, Workstation, 2);
        let fleet = registry(&[first.clone(), reissued]);
        let classes = DeviceClasses::fold(&fleet, &[ceiling(&DEVICE, &first, Handheld)]);
        assert_eq!(classes.class_of(&public(&DEVICE)), Some(Workstation), "the ceiling names the first certificate only");
    }

    #[test]
    fn the_certificate_a_peer_presents_does_not_decide_its_class() {
        let held = certificate(&DEVICE, Workstation, 5);
        let classes = DeviceClasses::fold(&registry(&[held.clone()]), &[ceiling(&DEVICE, &held, Handheld)]);
        assert_eq!(classes.class_presented(&held), Handheld, "the held certificate, capped");
        let older = certificate(&DEVICE, Workstation, 1);
        assert_eq!(classes.class_presented(&older), Handheld, "an older certificate presented decides nothing");
        let newer = certificate(&DEVICE, Server, 9);
        assert_eq!(classes.class_presented(&newer), Server, "a newer certificate this node lacks is the newest it knows");
    }

    #[test]
    fn a_revoked_device_signs_no_cap_on_a_certificate_issued_after_its_revocation() {
        let laptop = certificate(&DEVICE, Workstation, 1);
        let other = certificate(&OTHER, Handheld, 1);
        let revocation = DeviceRevocation::issue(&key(&ROOT), public(&OTHER), Timestamp::from(10));
        let facts =
            [DeviceFact::Certified(laptop.clone()), DeviceFact::Certified(other), DeviceFact::Revoked(revocation)];
        let history = KeyHistory::genesis(KeyAnchor::legacy(public(&ROOT)));
        let fleet = DeviceRegistry::fold(&history, &facts);
        let signed = |capped: &DeviceCertificate, at: u64| {
            DeviceCeiling::issue(&key(&OTHER), capped, Server, Timestamp::from(at))
        };

        let before = DeviceClasses::fold(&fleet, &[signed(&laptop, 8)]);
        assert_eq!(before.class_of(&public(&DEVICE)), Some(Server), "a cap signed before the revocation stands");
        let after = DeviceClasses::fold(&fleet, &[signed(&laptop, 20)]);
        assert_eq!(after.class_of(&public(&DEVICE)), Some(Workstation), "a cap signed after it caps nothing");

        let reissued = certificate(&DEVICE, Workstation, 15);
        let mut facts = facts.to_vec();
        facts.push(DeviceFact::Certified(reissued.clone()));
        let fleet = DeviceRegistry::fold(&history, &facts);
        let classes = DeviceClasses::fold(&fleet, &[signed(&reissued, 8), signed(&reissued, 20)]);
        assert_eq!(
            classes.class_of(&public(&DEVICE)),
            Some(Workstation),
            "a reissue after the revocation escapes a backdated cap and a late one"
        );
    }

    #[test]
    fn the_class_at_accept_meets_the_node_keys_class() {
        let node = certificate(&OTHER, Workstation, 1);
        let device = certificate(&DEVICE, Workstation, 1);
        let fleet = registry(&[node.clone(), device.clone()]);
        let classes = DeviceClasses::fold(&fleet, &[ceiling(&OTHER, &node, Handheld)]);
        assert_eq!(classes.class_presented(&device), Workstation, "the device key itself is uncapped");
        assert_eq!(classes.class_at_accept(&device, &public(&OTHER)), Handheld, "the node key's cap holds at accept");
        assert_eq!(classes.class_at_accept(&device, &public(&STRANGER)), Workstation, "a node with no certificate adds nothing");
    }

    #[test]
    fn a_machine_certified_under_a_grant_stands_as_ephemeral() {
        use crate::device_grant::{environment_digest, EnrollmentDelegation, GrantTerms, GrantedCertificate};
        let admitter = key(&OTHER);
        let terms = GrantTerms {
            owner: format!("did:key:{}", hex::encode(public(&ROOT))),
            admitter: hex::encode(public(&OTHER)),
            grant_id: hex::encode([7u8; 16]),
            environment_digest: environment_digest("cloud sessions", &[1; 32]),
            profile: "research".to_string(),
            machines: 1,
            per_day: 200,
            device_lifetime_secs: 600,
            not_after: 100,
        };
        let granted = GrantedCertificate::issue(
            &admitter,
            EnrollmentDelegation::sign(&key(&ROOT), &terms),
            0,
            public(&DEVICE),
            public(&STRANGER),
            Timestamp::from(1),
        );
        let history = KeyHistory::genesis(KeyAnchor::legacy(public(&ROOT)));
        let classes = DeviceClasses::fold(&DeviceRegistry::fold(&history, &[DeviceFact::Granted(granted)]), &[]);
        for joiner in [public(&DEVICE), public(&STRANGER)] {
            assert_eq!(classes.class_of(&joiner), Some(Ephemeral), "a granted machine is ephemeral to every class gate");
            assert_eq!(classes.standing_of(&joiner).map(|standing| standing.class()), Some(Ephemeral));
        }
        assert_eq!(classes.class_of(&public(&OTHER)), None, "and its admitter is no device of the owner's by that alone");
    }

    /// Security 927 HIGH-A (A3 red-first): a capped credential-certified device
    /// republishing its certificate with `s -> n - s` (high-S twin) MUST NOT
    /// lift its DeviceCeiling cap (neither a newly issued ceiling nor an
    /// already-issued legacy raw-bytes ceiling).
    #[cfg(feature = "credentials")]
    #[test]
    fn a_capped_credential_device_cannot_lift_its_ceiling_by_ecdsa_high_s_republication() {
        use crate::credential_fact::{
            Approver, CredentialAlgorithm, CredentialBody, CredentialChange, CredentialFact,
            CredentialKind, UserCredential,
        };
        use crate::device_cert_credential::{CredentialDeviceAct, DeviceActBody, DeviceChange};
        use p256::ecdsa::signature::Signer as _;
        use sha2::{Digest, Sha256};
        use x0k_user_credential::{CredentialAssertion, GenesisDid};

        let root_sk = key(&ROOT);
        let macbook_sk = key(&OTHER);
        let fido_sk = p256::ecdsa::SigningKey::from_slice(&[0x42u8; 32]).unwrap();
        let fido_cred = UserCredential::new(
            CredentialKind::Webauthn { rp_id: "x0k.test".to_string(), credential_id: vec![1, 2, 3, 4], origins: vec!["https://x0k.test".to_string()] },
            CredentialAlgorithm::Es256,
            fido_sk.verifying_key().to_encoded_point(false).as_bytes(),
        )
        .unwrap();

        let genesis = GenesisDid::Ed25519(public(&ROOT));
        let reg_body = CredentialBody {
            genesis_did: genesis,
            change: CredentialChange::Register(fido_cred.clone()),
            approver: Approver::OperatingRoot(public(&ROOT)),
            request_id: [1u8; 32],
            acting_node: public(&OTHER),
            parents: Default::default(),
            acts: Default::default(),
        };
        let reg = CredentialFact::signed_by_operating_root(reg_body, &root_sk);
        let history = KeyHistory::genesis(KeyAnchor::legacy(public(&ROOT))).with_credentials(&[reg.clone()]);
        let macbook_cert = certificate(&OTHER, Workstation, 1);

        let body = DeviceActBody {
            genesis_did: genesis,
            credential: fido_cred.credential_ref(),
            request_id: [2u8; 32],
            acting_node: public(&OTHER),
            frontier: [reg.id()].into_iter().collect(),
            change: DeviceChange::Certify {
                device_key: public(&DEVICE),
                device_id: device_id_of(&public(&DEVICE)),
                class: Workstation,
                issued_at: Timestamp::from(2),
                role: None,
                node: None,
            },
        };
        let mut auth_data = Sha256::digest(b"x0k.test").to_vec();
        auth_data.push(0x05); // UP | UV flags
        auth_data.extend_from_slice(&1u32.to_be_bytes());
        let mut signed_msg = auth_data.clone();
        signed_msg.extend_from_slice(&Sha256::digest(body.challenge().encode()));
        let raw_sig: p256::ecdsa::Signature = fido_sk.sign(&signed_msg);
        let low_sig = raw_sig.normalize_s().unwrap_or(raw_sig);
        let (r, s) = low_sig.split_scalars();
        let high_sig = p256::ecdsa::Signature::from_scalars(*r, -*s).unwrap();
        assert!(low_sig.normalize_s().is_none());
        assert!(high_sig.normalize_s().is_some());

        let cert_low = CredentialDeviceAct::countersigned(
            body.clone(),
            CredentialAssertion::Ctap2 {
                authenticator_data: auth_data.clone(),
                signature: low_sig.to_der().as_bytes().to_vec(),
            },
            &macbook_sk,
        );
        let cert_high = CredentialDeviceAct::countersigned(
            body,
            CredentialAssertion::Ctap2 {
                authenticator_data: auth_data,
                signature: high_sig.to_der().as_bytes().to_vec(),
            },
            &macbook_sk,
        );
        assert_eq!(cert_low.act_id(), cert_high.act_id());
        assert!(cert_high.encode() > cert_low.encode(), "high-S adds 0x00 sign byte and sorts higher");

        let owner_cert_low = OwnerCertificate::by_credential(&cert_low).unwrap();
        let cap = DeviceCeiling::issue(&macbook_sk, owner_cert_low, Handheld, Timestamp::from(5));

        // Positive control: cert_low alone stands as Workstation and is capped to Handheld.
        let reg_only_low = DeviceRegistry::fold(
            &history,
            &[DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_low.clone())],
        );
        assert_eq!(DeviceClasses::fold(&reg_only_low, &[]).class_of(&public(&DEVICE)), Some(Workstation));
        assert_eq!(DeviceClasses::fold(&reg_only_low, &[cap.clone()]).class_of(&public(&DEVICE)), Some(Handheld));

        // 1. Both copies present in either order -> cap MUST still hold!
        for facts in [
            vec![DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_low.clone()), DeviceFact::ByCredential(cert_high.clone())],
            vec![DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_high.clone()), DeviceFact::ByCredential(cert_low.clone())],
            vec![DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_high.clone())],
        ] {
            let reg_folded = DeviceRegistry::fold(&history, &facts);
            let classes = DeviceClasses::fold(&reg_folded, &[cap.clone()]);
            assert_eq!(
                classes.class_of(&public(&DEVICE)),
                Some(Handheld),
                "republishing high-S ECDSA twin MUST NOT lift DeviceCeiling cap"
            );
            assert!(classes.standing_of(&public(&DEVICE)).unwrap().is_capped());
        }

        // 2. Non-minimal DER encodings (both long-form outer SEQUENCE length
        //    `0x30 0x81 <len>` AND redundant leading `0x00` on the `r` INTEGER):
        //    neither passes `stands()` (rejected by strict DER), republishing
        //    either alongside `cert_low` MUST NOT lift the cap, and direct
        //    `standing()`/`certificate_digest()` is invariant to the assertion bytes.
        let low_der = low_sig.to_der().as_bytes().to_vec();
        let mut long_form_der = vec![0x30, 0x81, low_der[1]];
        long_form_der.extend_from_slice(&low_der[2..]);
        let mut extra_zero_der = vec![0x30, low_der[1] + 1, 0x02, low_der[3] + 1, 0x00];
        extra_zero_der.extend_from_slice(&low_der[4..]);
        let auth_bytes = match &cert_low.assertion {
            CredentialAssertion::Ctap2 { authenticator_data, .. } => authenticator_data.clone(),
            _ => unreachable!(),
        };
        let cert_nonmin = CredentialDeviceAct::countersigned(
            cert_low.body.clone(),
            CredentialAssertion::Ctap2 { authenticator_data: auth_bytes.clone(), signature: long_form_der },
            &macbook_sk,
        );
        let cert_extra_zero = CredentialDeviceAct::countersigned(
            cert_low.body.clone(),
            CredentialAssertion::Ctap2 { authenticator_data: auth_bytes, signature: extra_zero_der },
            &macbook_sk,
        );
        for bad_cert in [&cert_nonmin, &cert_extra_zero] {
            assert!(!bad_cert.stands(&history), "non-minimal DER copy must not pass stands()");
            let reg_with_bad = DeviceRegistry::fold(
                &history,
                &[DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_low.clone()), DeviceFact::ByCredential(bad_cert.clone())],
            );
            let classes_bad = DeviceClasses::fold(&reg_with_bad, &[cap.clone()]);
            assert_eq!(classes_bad.class_of(&public(&DEVICE)), Some(Handheld));
            assert_eq!(
                classes_bad.capped(OwnerCertificate::by_credential(bad_cert).unwrap()),
                Handheld,
                "non-minimal DER copy MUST share the same signature-invariant digest and keep the cap"
            );
        }
        // 3. A1 backward-compatibility: a ceiling ALREADY issued under the old
        //    raw-bytes digest (`blake3::hash(&cert_low.encode())`) MUST STILL
        //    bind under cert_low alone, [cert_low, cert_high], [cert_high, cert_low],
        //    [cert_high] alone (even if cert_low was overwritten!), and [cert_low, cert_nonmin].
        let legacy_digest = *blake3::hash(&cert_low.encode()).as_bytes();
        assert_ne!(legacy_digest, certificate_digest(owner_cert_low));
        let legacy_msg = ceiling_signing_bytes(public(&DEVICE), legacy_digest, Handheld, Timestamp::from(5));
        let legacy_cap = DeviceCeiling {
            signer_key: public(&OTHER),
            device_key: public(&DEVICE),
            certificate: legacy_digest,
            class: Handheld,
            signed_at: Timestamp::from(5),
            signature: macbook_sk.sign(&legacy_msg).to_bytes(),
        };
        assert!(legacy_cap.verify_signature());
        for facts in [
            vec![DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_low.clone())],
            vec![DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_low.clone()), DeviceFact::ByCredential(cert_high.clone())],
            vec![DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_high.clone()), DeviceFact::ByCredential(cert_low.clone())],
            vec![DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_high.clone())],
            vec![DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_low.clone()), DeviceFact::ByCredential(cert_nonmin.clone())],
        ] {
            let reg_legacy = DeviceRegistry::fold(&history, &facts);
            let classes_legacy = DeviceClasses::fold(&reg_legacy, &[legacy_cap.clone()]);
            assert_eq!(
                classes_legacy.class_of(&public(&DEVICE)),
                Some(Handheld),
                "already-issued legacy ceiling MUST still bind after high-S or non-minimal DER republication"
            );
        }

        // 3b. Reverse legacy-ceiling direction: hardware token legitimately emitted
        //     high-S (`cert_high`), capped under old raw-bytes digest, then republished
        //     as low-S (`cert_low`) alone -> cap MUST still bind!
        let legacy_high_digest = *blake3::hash(&cert_high.encode()).as_bytes();
        let legacy_high_msg = ceiling_signing_bytes(public(&DEVICE), legacy_high_digest, Handheld, Timestamp::from(5));
        let legacy_high_cap = DeviceCeiling {
            signer_key: public(&OTHER),
            device_key: public(&DEVICE),
            certificate: legacy_high_digest,
            class: Handheld,
            signed_at: Timestamp::from(5),
            signature: macbook_sk.sign(&legacy_high_msg).to_bytes(),
        };
        let classes_rev_legacy = DeviceClasses::fold(&reg_only_low, &[legacy_high_cap]);
        assert_eq!(
            classes_rev_legacy.class_of(&public(&DEVICE)),
            Some(Handheld),
            "legacy ceiling issued on high-S hardware cert MUST still bind when only low-S twin is held"
        );

        // 4. A2 equality and substitutability: [low], [low, high], [high, low],
        //    and [high] all fold to EQUAL registries and EQUAL OwnerCertificates.
        let reg_lh = DeviceRegistry::fold(
            &history,
            &[DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_low.clone()), DeviceFact::ByCredential(cert_high.clone())],
        );
        let reg_hl = DeviceRegistry::fold(
            &history,
            &[DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_high.clone()), DeviceFact::ByCredential(cert_low.clone())],
        );
        let reg_only_high = DeviceRegistry::fold(
            &history,
            &[DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_high.clone())],
        );
        assert_eq!(reg_only_low, reg_lh, "adding high-S copy of same act_id must yield equal registry");
        assert_eq!(reg_lh, reg_hl, "DeviceRegistry::fold must be order-insensitive on malleated copies");
        assert_eq!(reg_only_low, reg_only_high, "low-S and high-S copies of same act_id are the same act");
        let classes_lh = DeviceClasses::fold(&reg_lh, &[cap.clone()]);
        let classes_hl = DeviceClasses::fold(&reg_hl, &[cap.clone()]);
        assert_eq!(classes_lh.certificate_of(&public(&DEVICE)), classes_hl.certificate_of(&public(&DEVICE)));
        assert_eq!(
            certificate_digest(OwnerCertificate::by_credential(&cert_low).unwrap()),
            certificate_digest(OwnerCertificate::by_credential(&cert_high).unwrap()),
        );
        assert_eq!(
            certificate_digest(OwnerCertificate::by_credential(&cert_low).unwrap()),
            certificate_digest(OwnerCertificate::by_credential(&cert_nonmin).unwrap()),
        );
        assert_eq!(
            certificate_digest(OwnerCertificate::by_credential(&cert_low).unwrap()),
            certificate_digest(OwnerCertificate::by_credential(&cert_extra_zero).unwrap()),
        );

        // 4b. standing_at_accept / class_at_accept with a capped credential cert
        //     and an older presented operating-root cert stays capped under both orders.
        let older_presented = certificate(&DEVICE, Workstation, 1);
        assert_eq!(classes_lh.class_at_accept(&older_presented, &public(&DEVICE)), Handheld);
        assert_eq!(classes_hl.class_at_accept(&older_presented, &public(&DEVICE)), Handheld);
        assert!(classes_lh.standing_at_accept(&older_presented, &public(&DEVICE)).is_capped());

        // 4c. WebAuthn (with client_data_json) high-S twin also preserves both new and legacy caps.
        let web_body = DeviceActBody {
            request_id: [3u8; 32],
            ..cert_low.body.clone()
        };
        use base64ct::Encoding as _;
        let web_ch_hash: [u8; 32] = Sha256::digest(web_body.challenge().encode()).into();
        let web_client_data = format!(
            "{{\"type\":\"webauthn.get\",\"challenge\":\"{}\",\"origin\":\"https://x0k.test\"}}",
            base64ct::Base64UrlUnpadded::encode_string(&web_ch_hash)
        )
        .into_bytes();
        let mut web_auth = Sha256::digest(b"x0k.test").to_vec();
        web_auth.push(0x05);
        web_auth.extend_from_slice(&3u32.to_be_bytes());
        let mut web_msg = web_auth.clone();
        web_msg.extend_from_slice(&Sha256::digest(&web_client_data));
        let web_raw: p256::ecdsa::Signature = fido_sk.sign(&web_msg);
        let web_low = web_raw.normalize_s().unwrap_or(web_raw);
        let (wr, ws) = web_low.split_scalars();
        let web_high = p256::ecdsa::Signature::from_scalars(*wr, -*ws).unwrap();
        let cert_web_low = CredentialDeviceAct::countersigned(
            web_body.clone(),
            CredentialAssertion::Webauthn {
                authenticator_data: web_auth.clone(),
                client_data_json: web_client_data.clone(),
                signature: web_low.to_der().as_bytes().to_vec(),
            },
            &macbook_sk,
        );
        let cert_web_high = CredentialDeviceAct::countersigned(
            web_body.clone(),
            CredentialAssertion::Webauthn {
                authenticator_data: web_auth,
                client_data_json: web_client_data.clone(),
                signature: web_high.to_der().as_bytes().to_vec(),
            },
            &macbook_sk,
        );
        // 4d. Two distinct standing assertions for the same act_id (different
        //     sign_count -> distinct valid (r, s), unlinkable by canonical twins):
        //     a legacy ceiling keyed on the second copy still binds when both
        //     copies are on the spine because legacy_digests records every standing copy.
        let mut web_auth_sc4 = Sha256::digest(b"x0k.test").to_vec();
        web_auth_sc4.push(0x05);
        web_auth_sc4.extend_from_slice(&4u32.to_be_bytes());
        let mut web_msg_sc4 = web_auth_sc4.clone();
        web_msg_sc4.extend_from_slice(&Sha256::digest(&web_client_data));
        let web_sig_sc4: p256::ecdsa::Signature = fido_sk.sign(&web_msg_sc4);
        let cert_web_sc4 = CredentialDeviceAct::countersigned(
            web_body,
            CredentialAssertion::Webauthn {
                authenticator_data: web_auth_sc4,
                client_data_json: web_client_data,
                signature: web_sig_sc4.to_der().as_bytes().to_vec(),
            },
            &macbook_sk,
        );
        assert!(cert_web_sc4.stands(&history));
        let sc4_legacy_digest = *blake3::hash(&cert_web_sc4.encode()).as_bytes();
        let sc4_legacy_msg = ceiling_signing_bytes(public(&DEVICE), sc4_legacy_digest, Handheld, Timestamp::from(5));
        let sc4_legacy_cap = DeviceCeiling {
            signer_key: public(&OTHER),
            device_key: public(&DEVICE),
            certificate: sc4_legacy_digest,
            class: Handheld,
            signed_at: Timestamp::from(5),
            signature: macbook_sk.sign(&sc4_legacy_msg).to_bytes(),
        };
        let web_both_reg = DeviceRegistry::fold(
            &history,
            &[DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_web_low.clone()), DeviceFact::ByCredential(cert_web_sc4)],
        );
        assert_eq!(
            DeviceClasses::fold(&web_both_reg, &[sc4_legacy_cap]).class_of(&public(&DEVICE)),
            Some(Handheld),
            "legacy ceiling on a second standing copy of the same act_id MUST bind via legacy_digests"
        );
        let web_cap = DeviceCeiling::issue(&macbook_sk, OwnerCertificate::by_credential(&cert_web_low).unwrap(), Handheld, Timestamp::from(5));
        let web_reg = DeviceRegistry::fold(
            &history,
            &[DeviceFact::Certified(macbook_cert.clone()), DeviceFact::ByCredential(cert_web_high.clone())],
        );
        assert_eq!(DeviceClasses::fold(&web_reg, &[web_cap]).class_of(&public(&DEVICE)), Some(Handheld));
        let web_legacy_digest = *blake3::hash(&cert_web_low.encode()).as_bytes();
        let web_legacy_msg = ceiling_signing_bytes(public(&DEVICE), web_legacy_digest, Handheld, Timestamp::from(5));
        let web_legacy_cap = DeviceCeiling {
            signer_key: public(&OTHER),
            device_key: public(&DEVICE),
            certificate: web_legacy_digest,
            class: Handheld,
            signed_at: Timestamp::from(5),
            signature: macbook_sk.sign(&web_legacy_msg).to_bytes(),
        };
        assert_eq!(DeviceClasses::fold(&web_reg, &[web_legacy_cap]).class_of(&public(&DEVICE)), Some(Handheld));

        // 5. Fresh reissue (distinct request_id & issued_at) gets a distinct digest
        //    and is NOT capped by the old certificate's ceiling.
        let mut reissue_body = cert_low.body.clone();
        reissue_body.request_id = [9u8; 32];
        if let DeviceChange::Certify { ref mut issued_at, .. } = reissue_body.change {
            *issued_at = Timestamp::from(10);
        }
        let mut reissue_auth = Sha256::digest(b"x0k.test").to_vec();
        reissue_auth.push(0x05);
        reissue_auth.extend_from_slice(&2u32.to_be_bytes());
        let mut reissue_msg = reissue_auth.clone();
        reissue_msg.extend_from_slice(&Sha256::digest(reissue_body.challenge().encode()));
        let reissue_sig: p256::ecdsa::Signature = fido_sk.sign(&reissue_msg);
        let cert_reissue = CredentialDeviceAct::countersigned(
            reissue_body,
            CredentialAssertion::Ctap2 {
                authenticator_data: reissue_auth,
                signature: reissue_sig.to_der().as_bytes().to_vec(),
            },
            &macbook_sk,
        );
        assert_ne!(
            certificate_digest(OwnerCertificate::by_credential(&cert_reissue).unwrap()),
            certificate_digest(owner_cert_low),
        );
        let reg_reissue = DeviceRegistry::fold(
            &history,
            &[DeviceFact::Certified(macbook_cert), DeviceFact::ByCredential(cert_low), DeviceFact::ByCredential(cert_reissue)],
        );
        let classes_reissue = DeviceClasses::fold(&reg_reissue, &[legacy_cap]);
        assert_eq!(classes_reissue.class_of(&public(&DEVICE)), Some(Workstation));
    }

    #[test]
    fn a_ceiling_reads_back_and_is_no_other_fact() {
        let (laptop, _) = fleet();
        let written = ceiling(&DEVICE, &laptop, Server);
        let bytes = written.encode();
        assert_eq!(bytes.len(), CEILING_LEN);
        assert_eq!(DeviceCeiling::decode(&bytes), Ok(written));
        assert_eq!(DeviceCeiling::decode(&bytes[1..]), Err(DeviceCeilingError::Length));
        assert!(DeviceFact::decode(&bytes).is_err(), "a ceiling is not a certificate or a revocation");
        assert!(DeviceCeiling::decode(&laptop.encode()).is_err(), "a certificate is not a ceiling");
    }

    proptest! {
        #[test]
        fn the_fold_is_the_meet_of_the_owners_ceilings_in_any_order(
            held in 0usize..4,
            written in prop::collection::vec((0usize..4, 0usize..4), 0..8),
        ) {
            let signers = [DEVICE, OTHER, ROOT, STRANGER];
            let laptop = certificate(&DEVICE, CLASSES[held], 1);
            let fleet = registry(&[laptop.clone(), certificate(&OTHER, Handheld, 1)]);
            let ceilings: Vec<DeviceCeiling> =
                written.iter().map(|(signer, class)| ceiling(&signers[*signer], &laptop, CLASSES[*class])).collect();
            let expected = written
                .iter()
                .filter(|(signer, _)| signers[*signer] != STRANGER)
                .fold(CLASSES[held], |class, (_, cap)| class.meet(CLASSES[*cap]));
            let rows: std::collections::BTreeSet<DeviceClassCode> = written
                .iter()
                .filter(|(signer, _)| signers[*signer] != STRANGER)
                .map(|(_, cap)| CLASSES[*cap])
                .chain([CLASSES[held]])
                .collect();
            let forward = DeviceClasses::fold(&fleet, &ceilings).class_of(&public(&DEVICE));
            let mut reversed = ceilings.clone();
            reversed.reverse();
            let backward = DeviceClasses::fold(&fleet, &reversed).class_of(&public(&DEVICE));
            prop_assert_eq!(forward, Some(expected));
            prop_assert_eq!(backward, forward);
            prop_assert!(expected.at_or_below(CLASSES[held]));
            let standing = DeviceClasses::fold(&fleet, &reversed).standing_of(&public(&DEVICE)).expect("certified");
            prop_assert_eq!(standing.classes().to_vec(), rows.into_iter().collect::<Vec<_>>());
        }
    }
}
```

