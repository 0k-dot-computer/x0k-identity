# device certificates — per-device keys, classes, roles, revocation, and the device registry fold

```turtle folio:document
implementation:identity\/device-certificates a x0k:Implementation ;
    x0k:status "draft" ;
    x0k:summary "Per-device certificates (Ed25519 and suite-agile v2), device classes and key roles, device revocations, and the order-insensitive DeviceRegistry fold answering whether a device key belongs to an owner at a given timestamp." ;
    x0k:concerns "identity", "devices", "revocation", "trust", "security" ;
    x0k:cites implementation:identity\/identity-types,
        implementation:identity\/key-history-succession,
        implementation:identity\/device-acts-by-credential,
        implementation:trust-mesh\/enrollment-delegation ;
    x0k:implements architecture:identity ;
    folio:tangleCrate "crates/x0k-identity-types" ;
    folio:tangleRoot "src/device_cert.rs" .
```

Separates person identity (`Did` / operating root) from per-machine signing
keys (`DeviceCertificate`, `DeviceClassCode`, `DeviceRole`, `DeviceRevocation`,
`SuiteDeviceCertificate`, and `DeviceRegistry`).

<a name="chunk-device-cert"></a><sub>[`src/device_cert.rs`](../../crates/x0k-identity-types/src/device_cert.rs) · `#device-cert`</sub>

```rust {#device-cert file="src/device_cert.rs"}
//! Device certificates — what makes a device's signature the owner's.
//!
//! x0k's trust-mesh-and-membership decision (§4) designs per-device keys
//! under a shared root: "the profile's master
//! verifying key signs each device's verifying key, and remote peers accept
//! any device-key signature backed by a current device certificate. Revoking
//! a device means revoking its certificate in the system journal; remaining
//! devices keep working with no key rotation." x0k's succession model
//! re-parents that derivation to the **operating root**. This module is that
//! certificate.
//!
//! ## The gap it closes, stated as the question a verifier asks
//!
//! `verify_author_signature` already proves *which
//! device* wrote an entry: the subspace id is the author's public key, so a
//! verified signature says "device D wrote this." What no fact answered until
//! now is the next question — **is D one of O's devices?** Without it, a peer
//! learns whose devices are whose out of band, at pairing time, from a list
//! handed to it by whoever paired it. A verifier who has never met the device
//! has nothing to read.
//!
//! A certificate is that reading. It is a fact on the owner's own spine,
//! signed by the operating root, naming a device key, its id, and the class
//! the admitting device assigned it. Peers learn it the way they learn
//! everything else: it replicates.
//!
//! ## Revocation is the same shape as `revocation`, for the same
//! reason
//!
//! Deleting a certificate is not convergent over a grow-only log, so
//! revocation is a *dominating fact* rather than a deletion, and validity is
//! a **derived predicate** over observed facts. [`DeviceRegistry::fold`]
//! computes it, the fold is order-insensitive, and the predicate is
//! monotone-toward-revoked: adding a revocation can only flip a device from
//! valid to revoked, never back. Once a peer has seen a revocation it never again
//! admits that device — which is exactly the bounded guarantee
//! `revocation.rs` states, inherited rather than re-derived.
//!
//! The residual is inherited too: between a device's compromise and the
//! revocation reaching a peer, that peer admits the device's writes. the identity
//! decision's §4 says so in as many words — "writes between compromise and
//! the revocation reaching peers stand".
//!
//! ## Two calls into [`super::succession::KeyHistory`], and why both
//!
//! The operating root is not permanent. The identity decision makes a
//! person's DID a pointer at their *current* key, moved by a succession, and
//! a certificate signed by a key that has since been rotated away has to mean
//! something precise. It means this:
//!
//! - **At fold time**, a certificate's issuer must have been the owner's
//!   operating root *when the certificate says it was issued*
//!   ([`KeyHistory::issuer_valid_at`] at `issued_at`). A certificate cannot
//!   be dated into authority its issuer never held.
//! - **At query time**, the issuer must have been the owner's operating root
//!   *at the moment being asked about*. So an entry a device wrote before its
//!   certifier was rotated away still verifies — history survives a rotation,
//!   which is the predecessor rule's whole purpose — and one it wrote
//!   afterward does not, because the identity decision's §4 says "device keys re-certify
//!   beneath the successor."
//!
//! Production verification calls `issuer_valid_at` in these two places.
//!
//! ## What this module does not decide
//!
//! Where on the spine these facts live and who writes them. They are payload
//! values — the bytes [`DeviceCertificate::encode`] produces are what an
//! entry's payload digest resolves to, in the owner's own subspace — the same
//! division [`super::succession`] draws. The coordinates live in
//! `x0k-operations`'s `auth_ops`, beside `succession_path`.
//!
//! ## The credential form
//!
//! With the `credentials` feature, a registered user credential certifies
//! and revokes devices too: [`DeviceFact::ByCredential`], judged in
//! `entry::device_cert_credential`
//! (`implementation/identity/device-acts-by-credential.md`). Its
//! bytes open with a `v2`, `v4` or `v6` domain, so a reader without the
//! feature drops them ([`DeviceFact::decode_operating_root_form`]).
//!
//! ## The key's role
//!
//! A machine holds three kinds of key the owner certifies: x0kd's node key,
//! its device key, and its app window's presence key. A certificate names
//! which one its key is, as a [`DeviceRole`], so a reader never infers it
//! from where else the key appears. The role is signed with the rest, in
//! the `x0k-device-cert:v3` form; the 171-byte `v1` form names none.
//!
//! ## The node a device's key serves
//!
//! A device's key and a window's key each serve one machine, whose node key
//! is that machine's identity in the fleet. A certificate for a key in the
//! device or window role names that node key, signed with the rest, in the
//! `x0k-device-cert:v5\0` form ([`NODE_NAMING_CERTIFICATE_DOMAIN`]): the
//! `v3` layout under its own domain, then the 32-byte node key. A node's own
//! certificate stays in the `v3` form and names none; a `v5` certificate
//! that names the node role is refused on decode, so each certificate has
//! one encoding. A credential-signed certificate names the node the same
//! way, in its `v6` form, inside the body its credential answers.
//! [`DeviceRegistry::node_of`] answers the node a key serves, from a
//! certificate that counts in either form and from the root's delegations
//! issued on a node's behalf ([`DeviceRegistry::with_delegated_nodes`]), so
//! a reader that counts machines folds a device's key under its node rather
//! than counting it as a machine of its own. A certificate that names no
//! node binds its key to none: no reader takes a node from whoever filed
//! or approved it.
//!
//! A window's key is never a device. The registry drops a certificate that
//! names a window, so no reader of the registry, for grants, sessions or
//! classes, counts a window as one of the owner's devices, and a reader that
//! judges a presented certificate itself asks
//! [`DeviceCertificate::certifies_a_device`]. The only reader that admits a
//! window is the act door, which counts a key as a window only when its
//! certificate says so.
//!
//! A `v1` certificate names no role. It reads as what every `v1` certificate
//! the registry holds was issued as, a node's or a device's key: it stands
//! as a device, and it is never a window. That is fail-closed for presence:
//! a window certified before roles existed shows no presence until its
//! machine pairs again.
//!
//! The certificate forms are versioned by one counter, and no domain is a
//! prefix of another: `v1`, `v3` and `v5` are the operating root's, `v2`,
//! `v4` and `v6` the credential-signed form's (`v4` names a role, `v6` a
//! role and a node). A reader that
//! predates the `v3` form decodes by length, 171 or 156 bytes, so the
//! 172-byte `v3` form and the 205-byte `v5` form fail its length check and
//! are dropped, never misread; a reader that predates `v5` drops it the same
//! way. The operating root's first two domains have no terminator and are
//! told apart by their digit alone; `v5`'s ends in a NUL byte, as the
//! credential-signed forms' do, so no later domain can extend an earlier
//! one. Every form decodes by its length, then its domain.
//!
//! ## Readers first, then writers
//!
//! Every reader of the role forms ships before any writer issues one. A
//! node that issues them while an older peer still runs would hand that
//! peer certificates it drops. So issuing them is a setting,
//! [`ISSUE_ROLES_SETTING`] in the [`ROLE_SETTINGS_CRATE`] config, off by
//! default. While it is off, pairing and certification issue the forms
//! that name no role ([`DeviceCertificate::issue`]), every reader still
//! reads them, and the act door admits no window. The order is: the readers
//! land, every node upgrades, then the setting is turned on.
//! [`DeviceCertificate::issue_in`] takes the form a writer
//! chose; this crate reads no settings.
//!
//! ## The granted form
//!
//! A grant's admitter that holds no root certifies a joiner under the
//! owner's enrollment grant: [`DeviceFact::Granted`], and the owner's
//! revocation of a grant, [`DeviceFact::GrantRevoked`], judged in
//! `entry::device_grant`.

use std::collections::BTreeMap;
#[cfg(feature = "credentials")]
use std::collections::BTreeSet;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use crate::Timestamp;

use crate::device_grant::{decode_grant_fact, is_grant_fact, GrantRevocation, GrantedActs, GrantedCertificate};
use crate::succession::KeyHistory;
#[cfg(feature = "credentials")]
use crate::device_cert_credential::{is_credential_act, CredentialActs, CredentialDeviceAct};

/// Domain separator for a certificate's signed bytes. Versioned and distinct
/// from [`REVOCATION_DOMAIN`], so no signature over one can be replayed as
/// the other.
pub const CERTIFICATE_DOMAIN: &[u8] = b"x0k-device-cert:v1";

/// Domain separator for a certificate that names its key's role. Distinct
/// from [`CERTIFICATE_DOMAIN`] and the credential-signed forms' domains, and
/// no prefix of any of them.
pub const ROLE_CERTIFICATE_DOMAIN: &[u8] = b"x0k-device-cert:v3";

/// Domain separator for a certificate that names its key's role and the node
/// key that key serves: a device's or a window's. Distinct from every other
/// certificate domain and no prefix of any of them.
pub const NODE_NAMING_CERTIFICATE_DOMAIN: &[u8] = b"x0k-device-cert:v5\0";

/// Domain separator for a revocation's signed bytes.
pub const REVOCATION_DOMAIN: &[u8] = b"x0k-device-revoke:v1";

/// The config whose [`ISSUE_ROLES_SETTING`] says whether this node issues
/// certificates that name their key's role.
pub const ROLE_SETTINGS_CRATE: &str = "x0k-network";

/// The setting, in [`ROLE_SETTINGS_CRATE`]'s config, that turns on issuing
/// certificates that name their key's role; off when unset.
pub const ISSUE_ROLES_SETTING: &str = "device_certificates.issue_roles";

/// How many bytes a device id is on the wire.
///
/// Fixed-width because the encoding must be injective and a length-prefixed
/// field is one more thing to get wrong; 16 bytes because that is enough
/// entropy for an admitting device to mint ids that never collide without
/// coordinating with the fleet.
pub const DEVICE_ID_LEN: usize = 16;

/// The class an admitting device assigned to a device it admitted.
///
/// A mirror of `x0k_types::DeviceClass`, which this crate cannot name: the
/// entry substrate is deliberately wasm-clean and `DeviceClass` carries
/// `schemars`, `rkyv` and postcard derives that are not. The mirror is three
/// bytes of vocabulary and a total mapping in both directions, defined in
/// `x0k-types` where both types are visible. Adding an arm there without
/// adding it here is a compile error at that conversion, which is where the
/// mistake should surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DeviceClassCode {
    Workstation,
    Server,
    Handheld,
    Ephemeral,
}

impl DeviceClassCode {
    /// The wire byte. Stable: it is signed over and stored.
    pub fn as_byte(self) -> u8 {
        match self {
            DeviceClassCode::Workstation => 0,
            DeviceClassCode::Server => 1,
            DeviceClassCode::Handheld => 2,
            DeviceClassCode::Ephemeral => 3,
        }
    }

    /// Read a class back off the wire. An unknown byte is refused rather than
    /// defaulted: a certificate written by a newer build names a class this
    /// one cannot enforce, and quietly reading it as `Handheld` would grant
    /// the device whatever `Handheld` happens to permit.
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(DeviceClassCode::Workstation),
            1 => Some(DeviceClassCode::Server),
            2 => Some(DeviceClassCode::Handheld),
            3 => Some(DeviceClassCode::Ephemeral),
            _ => None,
        }
    }
}

/// Which of a machine's keys a certificate's key is.
///
/// Pairing certifies each in one issue: x0kd's node key, which a peer dials
/// and which authors the machine's entries; its device key, which grants
/// are delegated to; and the app window's presence key, which answers for a
/// person at a door. A node's and a device's key are the owner's devices;
/// a window's is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DeviceRole {
    Node,
    Device,
    Window,
}

impl DeviceRole {
    /// The wire byte. Stable: it is signed over and stored.
    pub fn as_byte(self) -> u8 {
        match self {
            DeviceRole::Node => 0,
            DeviceRole::Device => 1,
            DeviceRole::Window => 2,
        }
    }

    /// Read a role back off the wire. An unknown byte is refused rather
    /// than defaulted, for the reason [`DeviceClassCode::from_byte`] gives.
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(DeviceRole::Node),
            1 => Some(DeviceRole::Device),
            2 => Some(DeviceRole::Window),
            _ => None,
        }
    }
}

/// One device certificate, as it would be decoded from an entry's payload.
///
/// `issuer_key` is carried explicitly rather than inferred, for the reason
/// [`super::succession::SuccessionFact`] carries its signer: the fact alone
/// only proves someone holding `issuer_key` wrote it. Whether that key was
/// the owner's operating root is a question about the owner's *history*,
/// answered in [`DeviceRegistry::fold`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceCertificate {
    /// The operating root that signed — the owner's current one, or a
    /// predecessor that was current when this was issued.
    pub issuer_key: [u8; 32],
    /// The device's Ed25519 verifying key. This is what signs the device's
    /// entries, and what a revocation names.
    pub device_key: [u8; 32],
    /// The id of `device_key`: the leading bytes of its hash
    /// (`device_id_of`), or one an earlier admitter minted.
    pub device_id: [u8; DEVICE_ID_LEN],
    /// The class the admitting device assigned (`device-pairing`: class
    /// decides grants).
    pub class: DeviceClassCode,
    /// The key's role, signed with the rest; `None` for the `v1` form,
    /// which names none and reads as a device (the module docs' "The key's
    /// role").
    pub role: Option<DeviceRole>,
    /// The node key a device's or window's key serves, signed with the rest
    /// in the `v5` form; `None` in the `v1` and `v3` forms (the module docs'
    /// "The node a device's key serves").
    pub node_key: Option<[u8; 32]>,
    /// When the certificate was issued. Bounds the issuer's authority: see
    /// the module docs' two `issuer_valid_at` calls.
    pub issued_at: Timestamp,
    /// Ed25519 signature over [`DeviceCertificate::signed_bytes`].
    pub signature: [u8; 64],
}

/// The bytes a `v1` certificate, which names no role, signs over, and the
/// bytes it is stored as.
///
/// Every field is fixed-width, so the encoding is injective: no two distinct
/// certificates produce the same bytes and no field can absorb another's.
/// That is what stops a signature being replayed onto a different
/// certificate — the property a variable-width concatenation would quietly
/// lack, and the same discipline [`super::succession`] applies.
pub fn certificate_signing_bytes(
    device_key: [u8; 32],
    device_id: [u8; DEVICE_ID_LEN],
    class: DeviceClassCode,
    issued_at: Timestamp,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(CERTIFICATE_DOMAIN.len() + DEVICE_ID_LEN + 1 + 8 + 32);
    bytes.extend_from_slice(CERTIFICATE_DOMAIN);
    bytes.extend_from_slice(&device_id);
    bytes.push(class.as_byte());
    bytes.extend_from_slice(&u64::from(issued_at).to_le_bytes());
    bytes.extend_from_slice(&device_key);
    bytes
}

/// The bytes a certificate naming `role` signs over: the `v1` layout under
/// [`ROLE_CERTIFICATE_DOMAIN`], then the role byte. Fixed-width, so
/// injective, for the reasons [`certificate_signing_bytes`] gives.
pub fn role_certificate_signing_bytes(
    device_key: [u8; 32],
    device_id: [u8; DEVICE_ID_LEN],
    class: DeviceClassCode,
    role: DeviceRole,
    issued_at: Timestamp,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(ROLE_CERTIFICATE_DOMAIN.len() + DEVICE_ID_LEN + 1 + 8 + 32 + 1);
    bytes.extend_from_slice(ROLE_CERTIFICATE_DOMAIN);
    bytes.extend_from_slice(&device_id);
    bytes.push(class.as_byte());
    bytes.extend_from_slice(&u64::from(issued_at).to_le_bytes());
    bytes.extend_from_slice(&device_key);
    bytes.push(role.as_byte());
    bytes
}

/// The bytes a certificate naming `role` and the node `node_key` its key
/// serves signs over: the `v3` layout under
/// [`NODE_NAMING_CERTIFICATE_DOMAIN`], then the node key. Fixed-width, so
/// injective, for the reasons [`certificate_signing_bytes`] gives.
pub fn node_naming_certificate_signing_bytes(
    device_key: [u8; 32],
    device_id: [u8; DEVICE_ID_LEN],
    class: DeviceClassCode,
    role: DeviceRole,
    node_key: [u8; 32],
    issued_at: Timestamp,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(NODE_NAMING_CERTIFICATE_DOMAIN.len() + DEVICE_ID_LEN + 1 + 8 + 32 + 1 + 32);
    bytes.extend_from_slice(NODE_NAMING_CERTIFICATE_DOMAIN);
    bytes.extend_from_slice(&device_id);
    bytes.push(class.as_byte());
    bytes.extend_from_slice(&u64::from(issued_at).to_le_bytes());
    bytes.extend_from_slice(&device_key);
    bytes.push(role.as_byte());
    bytes.extend_from_slice(&node_key);
    bytes
}

/// The device id of a key that already exists: the first
/// [`DEVICE_ID_LEN`] bytes of its BLAKE3 hash.
pub fn device_id_of(device_public: &[u8; 32]) -> [u8; DEVICE_ID_LEN] {
    let hash = blake3::hash(device_public);
    let mut id = [0u8; DEVICE_ID_LEN];
    id.copy_from_slice(&hash.as_bytes()[..DEVICE_ID_LEN]);
    id
}

/// What went wrong reading a device fact off the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeviceCertError {
    #[error("device certificate payload is not {CERTIFICATE_LEN} bytes")]
    BadCertificateLength,
    #[error("device revocation payload is not {REVOCATION_LEN} bytes")]
    BadRevocationLength,
    #[error("device fact payload does not carry the expected domain")]
    BadDomain,
    #[error("device certificate names an unknown device class")]
    BadClass,
    #[error("device certificate names an unknown key role")]
    BadRole,
    #[error("credential-signed device act does not decode")]
    BadCredentialAct,
    #[error("certificate under an enrollment grant, or a grant's revocation, does not decode")]
    BadGrantFact,
}

/// Wire length of an encoded `v1` certificate, which names no role: the
/// signed bytes, the issuer key, and the signature.
pub const CERTIFICATE_LEN: usize = 18 + DEVICE_ID_LEN + 1 + 8 + 32 + 32 + 64;

/// Wire length of an encoded certificate that names its key's role: the
/// `v1` length and the role byte.
pub const ROLE_CERTIFICATE_LEN: usize = CERTIFICATE_LEN + 1;

/// Wire length of an encoded certificate that names its key's role and the
/// node it serves: the `v3` length, one more domain byte (its NUL), and the
/// node key.
pub const NODE_NAMING_CERTIFICATE_LEN: usize = ROLE_CERTIFICATE_LEN + 1 + 32;

/// Wire length of an encoded revocation.
pub const REVOCATION_LEN: usize = 20 + 8 + 32 + 32 + 64;

/// The node a certificate in `role` names when its writer says its key
/// serves `node`: a device's or a window's key names it, and a node's own
/// key, or a key in no role, names none. Every writer of a certificate's
/// fields asks this, so each certificate has one form.
pub fn node_named_in(role: Option<DeviceRole>, node: Option<[u8; 32]>) -> Option<[u8; 32]> {
    node.filter(|_| matches!(role, Some(DeviceRole::Device | DeviceRole::Window)))
}

impl DeviceCertificate {
    /// Certify `device_key` as `issuer`'s device, in the `v1` form, which
    /// names no role.
    ///
    /// `issuer` is the operating root, and it is the admitting device that
    /// holds it — which is why certification happens there and not on the
    /// device being admitted. A device cannot certify itself into a fleet.
    /// Until the role forms are turned on (the module docs' "Readers first,
    /// then writers") this is the form every writer issues.
    pub fn issue(
        issuer: &SigningKey,
        device_key: [u8; 32],
        device_id: [u8; DEVICE_ID_LEN],
        class: DeviceClassCode,
        issued_at: Timestamp,
    ) -> Self {
        Self::issue_in(issuer, device_key, device_id, class, None, None, issued_at)
    }

    /// Certify `device_key` as `issuer`'s key in `role`, in the `v3` form,
    /// which names no node.
    pub fn issue_as(
        issuer: &SigningKey,
        device_key: [u8; 32],
        device_id: [u8; DEVICE_ID_LEN],
        class: DeviceClassCode,
        role: DeviceRole,
        issued_at: Timestamp,
    ) -> Self {
        Self::issue_in(issuer, device_key, device_id, class, Some(role), None, issued_at)
    }

    /// Certify `device_key` as `issuer`'s key in the form `role` and `node`
    /// pick: the `v5` form naming both for a device's or a window's key that
    /// serves `node`, the `v3` form naming the role alone, or the `v1` form
    /// for no role.
    ///
    /// `node` is the node key of the machine the key serves. A writer
    /// certifying a machine's keys passes that machine's node key for each;
    /// a node's own certificate, and a certificate that names no role, name
    /// no node, so `node` is not signed into them.
    pub fn issue_in(
        issuer: &SigningKey,
        device_key: [u8; 32],
        device_id: [u8; DEVICE_ID_LEN],
        class: DeviceClassCode,
        role: Option<DeviceRole>,
        node: Option<[u8; 32]>,
        issued_at: Timestamp,
    ) -> Self {
        let unsigned = Self {
            issuer_key: *issuer.verifying_key().as_bytes(),
            device_key,
            device_id,
            class,
            role,
            node_key: node_named_in(role, node),
            issued_at,
            signature: [0; 64],
        };
        Self { signature: issuer.sign(&unsigned.signed_bytes()).to_bytes(), ..unsigned }
    }

    /// The bytes the issuer signs: the `v5` form's when the certificate
    /// names a role and a node, the `v3` form's when it names a role alone,
    /// and the `v1` form's when it names none.
    pub fn signed_bytes(&self) -> Vec<u8> {
        match (self.role, self.node_key) {
            (Some(role), Some(node_key)) => node_naming_certificate_signing_bytes(
                self.device_key,
                self.device_id,
                self.class,
                role,
                node_key,
                self.issued_at,
            ),
            (Some(role), None) => {
                role_certificate_signing_bytes(self.device_key, self.device_id, self.class, role, self.issued_at)
            }
            (None, _) => certificate_signing_bytes(self.device_key, self.device_id, self.class, self.issued_at),
        }
    }

    /// Whether this certificate makes its key one of the owner's devices:
    /// every role but a window's, and a `v1` certificate, which names none.
    pub fn certifies_a_device(&self) -> bool {
        self.role != Some(DeviceRole::Window)
    }

    /// Whether this certificate names its key a window's presence key. A
    /// `v1` certificate never does.
    pub fn certifies_a_window(&self) -> bool {
        self.role == Some(DeviceRole::Window)
    }

    /// Whether the signature is `issuer_key`'s over this certificate's own
    /// fields.
    ///
    /// Authenticity only. Whether that key was the owner's operating root is
    /// [`DeviceRegistry::fold`]'s question, and keeping the two apart is
    /// deliberate: a certificate can be perfectly authentic and still be a
    /// stranger's opinion about whose device this is.
    pub fn verify_signature(&self) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.issuer_key) else {
            return false;
        };
        key.verify_strict(&self.signed_bytes(), &Signature::from_bytes(&self.signature))
            .is_ok()
    }

    /// The payload bytes this certificate is stored as: [`CERTIFICATE_LEN`]
    /// bytes in the `v1` form, [`ROLE_CERTIFICATE_LEN`] when it names a
    /// role, [`NODE_NAMING_CERTIFICATE_LEN`] when it names a role and a
    /// node.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.signed_bytes();
        bytes.extend_from_slice(&self.issuer_key);
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    /// Read a certificate back from an entry payload.
    ///
    /// Decoding does not verify — a caller that decodes and forgets to check
    /// would be holding an unsigned assertion — so [`Self::verify_signature`]
    /// is a separate step, and [`DeviceRegistry::fold`] performs it on
    /// everything it is given.
    ///
    /// The forms are told apart by length, then each must open with its
    /// own domain. After the domain every form lays out the device id, the
    /// class, the issue time and the device key; the role form then carries
    /// the role byte, and the node-naming form the role byte and the node
    /// key. The issuer key and the signature follow the signed bytes. A
    /// node-naming certificate must name a device's or a window's role: a
    /// node's certificate names no node, so one that does is refused rather
    /// than read as a second encoding of the `v3` form.
    pub fn decode(bytes: &[u8]) -> Result<Self, DeviceCertError> {
        let domain = match bytes.len() {
            CERTIFICATE_LEN => CERTIFICATE_DOMAIN,
            ROLE_CERTIFICATE_LEN => ROLE_CERTIFICATE_DOMAIN,
            NODE_NAMING_CERTIFICATE_LEN => NODE_NAMING_CERTIFICATE_DOMAIN,
            _ => return Err(DeviceCertError::BadCertificateLength),
        };
        let signed_len = bytes.len() - 96;
        let Some(fields) = bytes.strip_prefix(domain) else {
            return Err(DeviceCertError::BadDomain);
        };
        let device_id: [u8; DEVICE_ID_LEN] = fields[0..16].try_into().unwrap();
        let class = DeviceClassCode::from_byte(fields[16]).ok_or(DeviceCertError::BadClass)?;
        let issued_at = Timestamp::from(u64::from_le_bytes(fields[17..25].try_into().unwrap()));
        let device_key: [u8; 32] = fields[25..57].try_into().unwrap();
        let role = match bytes.len() {
            CERTIFICATE_LEN => None,
            _ => Some(DeviceRole::from_byte(fields[57]).ok_or(DeviceCertError::BadRole)?),
        };
        let node_key: Option<[u8; 32]> = match bytes.len() {
            NODE_NAMING_CERTIFICATE_LEN => {
                if role == Some(DeviceRole::Node) {
                    return Err(DeviceCertError::BadRole);
                }
                Some(fields[58..90].try_into().unwrap())
            }
            _ => None,
        };
        Ok(Self {
            issuer_key: bytes[signed_len..signed_len + 32].try_into().unwrap(),
            device_key,
            device_id,
            class,
            role,
            node_key,
            issued_at,
            signature: bytes[signed_len + 32..signed_len + 96].try_into().unwrap(),
        })
    }
}

/// One device revocation: the owner saying "not that device any more."
///
/// It names no reason and carries no certificate reference. Naming the device
/// key is enough — a certificate is a claim *about* that key, and every
/// certificate for it, past or future, is dominated at once. A revocation
/// that pointed at one certificate would be defeated by re-issuing another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRevocation {
    /// The operating root that signed.
    pub issuer_key: [u8; 32],
    /// The device key losing its standing.
    pub device_key: [u8; 32],
    /// When the revocation takes effect. Entries the device wrote strictly
    /// before this still verify; the identity decision is explicit that a
    /// revocation does not retract history.
    pub valid_time: Timestamp,
    /// Ed25519 signature over `revocation_signing_bytes`.
    pub signature: [u8; 64],
}

/// The bytes a revocation signs over. Fixed-width and domain-tagged, for the
/// reasons [`certificate_signing_bytes`] gives.
fn revocation_signing_bytes(device_key: [u8; 32], valid_time: Timestamp) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(REVOCATION_DOMAIN.len() + 8 + 32);
    bytes.extend_from_slice(REVOCATION_DOMAIN);
    bytes.extend_from_slice(&u64::from(valid_time).to_le_bytes());
    bytes.extend_from_slice(&device_key);
    bytes
}

impl DeviceRevocation {
    /// Revoke `device_key` as of `valid_time`, signed by the operating root.
    pub fn issue(issuer: &SigningKey, device_key: [u8; 32], valid_time: Timestamp) -> Self {
        let message = revocation_signing_bytes(device_key, valid_time);
        Self {
            issuer_key: *issuer.verifying_key().as_bytes(),
            device_key,
            valid_time,
            signature: issuer.sign(&message).to_bytes(),
        }
    }

    /// Whether the signature is `issuer_key`'s over this revocation's fields.
    pub fn verify_signature(&self) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.issuer_key) else {
            return false;
        };
        let message = revocation_signing_bytes(self.device_key, self.valid_time);
        key.verify_strict(&message, &Signature::from_bytes(&self.signature))
            .is_ok()
    }

    /// The payload bytes this revocation is stored as.
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = revocation_signing_bytes(self.device_key, self.valid_time);
        bytes.extend_from_slice(&self.issuer_key);
        bytes.extend_from_slice(&self.signature);
        bytes
    }

    /// Read a revocation back from an entry payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, DeviceCertError> {
        if bytes.len() != REVOCATION_LEN {
            return Err(DeviceCertError::BadRevocationLength);
        }
        if &bytes[0..20] != REVOCATION_DOMAIN {
            return Err(DeviceCertError::BadDomain);
        }
        Ok(Self {
            issuer_key: bytes[60..92].try_into().unwrap(),
            device_key: bytes[28..60].try_into().unwrap(),
            valid_time: Timestamp::from(u64::from_le_bytes(bytes[20..28].try_into().unwrap())),
            signature: bytes[92..156].try_into().unwrap(),
        })
    }
}

/// One fact about the owner's fleet, certificate or revocation.
///
/// The two travel together into [`DeviceRegistry::fold`] because the fold's
/// convergence argument is about the whole observed set: it is a pure
/// function of the facts a node has seen, and splitting the input would let a
/// caller fold the certificates and forget the revocations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceFact {
    Certified(DeviceCertificate),
    Revoked(DeviceRevocation),
    /// A certificate or revocation a registered user credential signed and
    /// the acting node countersigned.
    #[cfg(feature = "credentials")]
    ByCredential(CredentialDeviceAct),
    /// A joiner's keys a grant's admitter certified under the owner's
    /// enrollment grant.
    Granted(GrantedCertificate),
    /// The owner's revocation of an enrollment grant.
    GrantRevoked(GrantRevocation),
}

impl DeviceFact {
    /// Decode whichever fact `bytes` is: a credential-signed act by its `v2`
    /// domain, with the `credentials` feature, and otherwise the operating
    /// root's form ([`Self::decode_operating_root_form`]).
    pub fn decode(bytes: &[u8]) -> Result<Self, DeviceCertError> {
        if is_grant_fact(bytes) {
            return decode_grant_fact(bytes).map_err(|_| DeviceCertError::BadGrantFact);
        }
        #[cfg(feature = "credentials")]
        {
            if is_credential_act(bytes) {
                return CredentialDeviceAct::decode(bytes)
                    .map(DeviceFact::ByCredential)
                    .map_err(|_| DeviceCertError::BadCredentialAct);
            }
        }
        Self::decode_operating_root_form(bytes)
    }

    /// Decode the operating root's form, by length then domain: what a
    /// reader without the `credentials` feature reads.
    ///
    /// The forms have different lengths *and* different domains, so this is
    /// not a guess: a payload that is none of them is refused rather than
    /// coerced. A credential-signed act of any of their lengths fails the
    /// domain.
    pub fn decode_operating_root_form(bytes: &[u8]) -> Result<Self, DeviceCertError> {
        match bytes.len() {
            CERTIFICATE_LEN | ROLE_CERTIFICATE_LEN | NODE_NAMING_CERTIFICATE_LEN => {
                DeviceCertificate::decode(bytes).map(DeviceFact::Certified)
            }
            REVOCATION_LEN => DeviceRevocation::decode(bytes).map(DeviceFact::Revoked),
            _ => Err(DeviceCertError::BadCertificateLength),
        }
    }

    /// The payload bytes for this fact.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            DeviceFact::Certified(cert) => cert.encode(),
            DeviceFact::Revoked(revocation) => revocation.encode(),
            #[cfg(feature = "credentials")]
            DeviceFact::ByCredential(act) => act.encode(),
            DeviceFact::Granted(certificate) => certificate.encode(),
            DeviceFact::GrantRevoked(revocation) => revocation.encode(),
        }
    }
}

/// What a fleet fold says about one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatus {
    /// The key *is* the owner's operating root — current, or a predecessor
    /// valid at the time asked about.
    ///
    /// This is the migration rule in one arm. Every device paired before
    /// certificates exist holds the operating root itself (pairing copied
    /// it), so under this fold each of them is the owner's device at epoch 0
    /// with nothing to issue and nothing to store. the identity decision is
    /// explicit that such an identity "is asked for no migration"; this is
    /// what that costs to honour, and it is one match arm.
    Owner,
    /// A certificate stands for this key, its issuer was the owner's
    /// operating root both when it was issued and at the time asked about,
    /// and no revocation dominates it yet; or a credential's certificate or
    /// one under an enrollment grant counts for it.
    Certified,
    /// A revocation dated at or before the time asked about names this key.
    /// Revoke wins, permanently: nothing in this fold moves a key back. A
    /// device a grant admitted reads so from its recorded lifetime's end.
    Revoked,
    /// No fact in the observed set makes this key one of the owner's. Not a
    /// denial — a verifier that has not yet synced the certificate says this
    /// too, which is why it is distinct from [`DeviceStatus::Revoked`].
    Unknown,
}

impl DeviceStatus {
    /// Whether a signature by this key counts as the owner's.
    pub fn is_valid(self) -> bool {
        matches!(self, DeviceStatus::Owner | DeviceStatus::Certified)
    }
}

/// The owner's fleet, derived from the facts one node has observed.
///
/// A pure function of `(history, facts)`. Two nodes holding the same facts
/// reach the same registry, and every competition between facts is settled
/// by a total order. Adding a revocation only narrows what the registry
/// admits; adding a certificate admits its device, and adding a second
/// certificate for a grant's slot voids that slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRegistry {
    history: KeyHistory,
    /// The winning certificate per device key.
    certified: BTreeMap<[u8; 32], DeviceCertificate>,
    /// The *earliest* revocation time per device key — the most restrictive
    /// one observed, which is the direction convergence runs in. A
    /// credential-signed revocation that applies is among them.
    revoked: BTreeMap<[u8; 32], Timestamp>,
    /// What the credential-signed acts decide: the certificate that counts
    /// per device key.
    #[cfg(feature = "credentials")]
    by_credential: CredentialActs,
    /// What the certificates under enrollment grants decide.
    pub(crate) granted: GrantedActs,
    /// The node each device key serves by the root's delegation issued on
    /// that node's behalf, as the caller that read them handed them in
    /// ([`Self::with_delegated_nodes`]).
    delegated_nodes: BTreeMap<[u8; 32], [u8; 32]>,
}

impl DeviceRegistry {
    /// Fold observed fleet facts against the owner's key history.
    ///
    /// Three things happen to each fact, in this order:
    ///
    /// 1. **Authenticity.** An unverifiable signature is not a fact, and a
    ///    certificate that names a window's key is no device's
    ///    ([`DeviceCertificate::certifies_a_device`]): the registry never
    ///    holds it.
    /// 2. **Authority.** The issuer must have been the owner's operating root
    ///    at the moment the fact is dated ([`KeyHistory::issuer_valid_at`]).
    ///    Anything else is someone else's opinion about whose device this is
    ///    — including the device's own, which is why a device cannot certify
    ///    itself.
    /// 3. **Competition.** Two certificates for one key settle by latest
    ///    `issued_at`, then by greatest signature bytes — arbitrary but
    ///    *total*, so the fold is order-insensitive. Two revocations settle
    ///    by *earliest* `valid_time`: the more restrictive one wins, because
    ///    that is the only direction in which observing more facts can move a
    ///    verdict.
    ///
    /// The credential-signed acts are judged after the operating root's
    /// form, which grounds the devices allowed to countersign them
    /// (`entry::device_cert_credential`), and the certificates under
    /// enrollment grants last, once every revocation is known
    /// (`entry::device_grant`).
    pub fn fold(history: &KeyHistory, facts: &[DeviceFact]) -> Self {
        let mut certified: BTreeMap<[u8; 32], DeviceCertificate> = BTreeMap::new();
        let mut revoked: BTreeMap<[u8; 32], Timestamp> = BTreeMap::new();

        for fact in facts {
            match fact {
                DeviceFact::Certified(cert) => {
                    if !cert.certifies_a_device()
                        || !cert.verify_signature()
                        || !history.issuer_valid_at(&cert.issuer_key, cert.issued_at)
                    {
                        continue;
                    }
                    let better = match certified.get(&cert.device_key) {
                        None => true,
                        Some(held) => (cert.issued_at, cert.signature)
                            > (held.issued_at, held.signature),
                    };
                    if better {
                        certified.insert(cert.device_key, cert.clone());
                    }
                }
                DeviceFact::Revoked(revocation) => {
                    if !revocation.verify_signature()
                        || !history.issuer_valid_at(&revocation.issuer_key, revocation.valid_time)
                    {
                        continue;
                    }
                    revoked
                        .entry(revocation.device_key)
                        .and_modify(|held| {
                            if revocation.valid_time < *held {
                                *held = revocation.valid_time;
                            }
                        })
                        .or_insert(revocation.valid_time);
                }
                #[cfg(feature = "credentials")]
                DeviceFact::ByCredential(_) => {}
                DeviceFact::Granted(_) | DeviceFact::GrantRevoked(_) => {}
            }
        }

        #[cfg(feature = "credentials")]
        let by_credential = {
            let current = history.current_key();
            let certified_by_root: BTreeSet<[u8; 32]> = certified.keys().copied().collect();
            let certified_by_current: BTreeSet<[u8; 32]> =
                certified.iter().filter(|(_, cert)| cert.issuer_key == current).map(|(key, _)| *key).collect();
            let revoked_by_root: BTreeSet<[u8; 32]> = revoked.keys().copied().collect();
            let acts = CredentialActs::judge(history, &certified_by_root, &certified_by_current, &revoked_by_root, facts);
            for (device_key, valid_time) in &acts.revoked {
                revoked
                    .entry(*device_key)
                    .and_modify(|held| {
                        if *valid_time < *held {
                            *held = *valid_time;
                        }
                    })
                    .or_insert(*valid_time);
            }
            acts
        };
        let granted = GrantedActs::judge(history, &revoked, facts);

        Self {
            history: history.clone(),
            certified,
            revoked,
            #[cfg(feature = "credentials")]
            by_credential,
            granted,
            delegated_nodes: BTreeMap::new(),
        }
    }

    /// This registry, knowing also the node each of `pairs`' device keys
    /// serves, `(device key, node key)`: the pairs the owner's root signed
    /// in a delegation to the device key on the node's behalf. The registry
    /// reads no delegations itself; the caller that reads them checks each
    /// is the root's before handing it in. A pair whose device key is the
    /// node key itself names nothing, and the first pair for a key stands.
    pub fn with_delegated_nodes(mut self, pairs: impl IntoIterator<Item = ([u8; 32], [u8; 32])>) -> Self {
        for (device_key, node_key) in pairs {
            if device_key != node_key {
                self.delegated_nodes.entry(device_key).or_insert(node_key);
            }
        }
        self
    }

    /// The node key the key `device_key` serves, if anything the registry
    /// holds says: the node a certificate of its names
    /// ([`Self::certified_node_of`]), else the node a root's delegation to it
    /// was issued on behalf of ([`Self::with_delegated_nodes`]). `None` for
    /// a node's own key, for a key whose certificates name no node and that
    /// no delegation pairs, and for a key the registry holds nothing about.
    pub fn node_of(&self, device_key: &[u8; 32]) -> Option<[u8; 32]> {
        self.certified_node_of(device_key)
            .map(|(node, _)| node)
            .or_else(|| self.delegated_nodes.get(device_key).copied())
    }

    /// The node a certificate the registry holds for `device_key` names,
    /// beside that certificate's issue time, in this order: the operating
    /// root's standing certificate in the `v5` form while it counts now, its
    /// issuer the current operating root; else the latest counting
    /// credential-signed certificate in the `v6` form, whose node the
    /// credential answered for; else a `v5` certificate a predecessor root
    /// signed, so a key certified before a succession still names the node
    /// it serves. A certificate that names no node, a credential-signed one
    /// in the `v2` or `v4` form among them, binds its key to none, and does
    /// not take back a node an earlier certificate named.
    pub fn certified_node_of(&self, device_key: &[u8; 32]) -> Option<([u8; 32], Timestamp)> {
        let by_root = self.certified.get(device_key).and_then(|certificate| Some((certificate.node_key?, certificate.issued_at, certificate.issuer_key)));
        let current = self.history.current_key();
        by_root
            .filter(|(_, _, issuer)| *issuer == current)
            .or_else(|| self.credential_node_of(device_key).map(|(node, at)| (node, at, current)))
            .or(by_root)
            .map(|(node, at, _)| (node, at))
    }

    /// The role the certificate the registry holds for `device_key` names:
    /// the operating root's standing certificate's when it names one, else
    /// the counting credential-signed certificate's. `None` when neither
    /// names a role, or the registry holds no certificate for the key.
    pub fn role_of(&self, device_key: &[u8; 32]) -> Option<DeviceRole> {
        self.certified.get(device_key).and_then(|certificate| certificate.role).or_else(|| self.credential_role_of(device_key))
    }

    #[cfg(feature = "credentials")]
    fn credential_node_of(&self, device_key: &[u8; 32]) -> Option<([u8; 32], Timestamp)> {
        let change = &self.by_credential.naming_a_node.get(device_key)?.body.change;
        Some((change.node_key()?, change.time()))
    }

    #[cfg(feature = "credentials")]
    fn credential_role_of(&self, device_key: &[u8; 32]) -> Option<DeviceRole> {
        match self.by_credential.certified.get(device_key)?.body.change {
            super::device_cert_credential::DeviceChange::Certify { role, .. } => role,
            super::device_cert_credential::DeviceChange::Revoke { .. } => None,
        }
    }

    #[cfg(not(feature = "credentials"))]
    fn credential_role_of(&self, _device_key: &[u8; 32]) -> Option<DeviceRole> {
        None
    }

    #[cfg(not(feature = "credentials"))]
    fn credential_node_of(&self, _device_key: &[u8; 32]) -> Option<([u8; 32], Timestamp)> {
        None
    }

    /// Every device key [`Self::node_of`] says serves `node_key`, in key
    /// order, whatever its status now.
    pub fn devices_of(&self, node_key: &[u8; 32]) -> Vec<[u8; 32]> {
        self.certified_keys()
            .chain(self.delegated_nodes.keys())
            .filter(|key| self.node_of(key) == Some(*node_key))
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// A registry with no fleet facts: the owner's own key, and nothing else.
    ///
    /// What an identity that has never paired a device looks like, and what
    /// every identity that predates certificates looks like on the wire.
    pub fn genesis(history: &KeyHistory) -> Self {
        Self::fold(history, &[])
    }

    /// Whether `device_key` was one of the owner's devices at `at`, and why.
    ///
    /// The owner's own key is checked **before** revocations, deliberately.
    /// Revoking an operating root is not a certificate revocation — it is a
    /// succession, signed by the cold rotation root, which is what
    /// the identity decision says survives an operating-root
    /// compromise. Letting a certificate revocation void the owner's own key
    /// would put a key that can be stolen in charge of disowning itself.
    pub fn status(&self, device_key: &[u8; 32], at: Timestamp) -> DeviceStatus {
        if self.history.issuer_valid_at(device_key, at) {
            return DeviceStatus::Owner;
        }
        if self
            .revoked
            .get(device_key)
            .is_some_and(|valid_time| *valid_time <= at)
        {
            return DeviceStatus::Revoked;
        }
        match self.certified.get(device_key) {
            // The second `issuer_valid_at` call: a certificate is good for
            // the window in which its issuer was the owner's key. After a
            // succession the device re-certifies beneath the successor
            // (`trust-mesh-and-membership` §4), and until it does
            // its new writes are not the owner's.
            Some(cert) if self.history.issuer_valid_at(&cert.issuer_key, at) => {
                DeviceStatus::Certified
            }
            // A credential-signed certificate that counts has no window of
            // its issuer's: its credential's revocation already voided it
            // at fold time unless it causally preceded the revocation.
            _ if self.certified_by_credential(device_key) => DeviceStatus::Certified,
            _ => self.granted.status_at(&self.history, device_key, at),
        }
    }

    #[cfg(feature = "credentials")]
    fn certified_by_credential(&self, device_key: &[u8; 32]) -> bool {
        self.by_credential.certified.contains_key(device_key)
    }

    #[cfg(not(feature = "credentials"))]
    fn certified_by_credential(&self, _device_key: &[u8; 32]) -> bool {
        false
    }

    /// The certificate in the operating root's form standing for
    /// `device_key`, if one does. A credential-signed one is
    /// `credential_certificate`'s.
    pub fn certificate(&self, device_key: &[u8; 32]) -> Option<&DeviceCertificate> {
        self.certified.get(device_key)
    }

    /// A standing witness of the credential-signed certificate that counts
    /// for `device_key`, if one does. Its logical identity is `act_id()` /
    /// `certificate_digest` (the unsigned body), never its signature bytes.
    #[cfg(feature = "credentials")]
    pub fn credential_certificate(&self, device_key: &[u8; 32]) -> Option<&CredentialDeviceAct> {
        self.by_credential.certified.get(device_key)
    }

    /// Legacy raw-bytes digests observed across all standing copies of
    /// `act_id`, used by `DeviceClasses::standing` so ceilings issued before
    /// signature-invariant digests continue to bind.
    #[cfg(feature = "credentials")]
    pub(crate) fn credential_legacy_digests(&self, act_id: &crate::credential_fact::ActId) -> Option<&BTreeSet<[u8; 32]>> {
        self.by_credential.legacy_digests.get(act_id)
    }

    #[cfg(feature = "credentials")]
    fn credential_certified_keys(&self) -> impl Iterator<Item = &[u8; 32]> + '_ {
        self.by_credential.certified.keys()
    }

    #[cfg(not(feature = "credentials"))]
    fn credential_certified_keys(&self) -> impl Iterator<Item = &[u8; 32]> + '_ {
        std::iter::empty()
    }

    /// Every device key a certificate of either form stands for, whatever
    /// its status now — revoked and superseded ones included — in key
    /// order.
    pub fn certified_keys(&self) -> impl Iterator<Item = &[u8; 32]> {
        let keys: std::collections::BTreeSet<&[u8; 32]> =
            self.certified.keys().chain(self.credential_certified_keys()).collect();
        keys.into_iter()
    }

    /// The key history this registry was folded against.
    pub fn history(&self) -> &KeyHistory {
        &self.history
    }

    /// Every device key a revocation dated at or before `at` names, and
    /// every device a grant admitted whose lifetime ended by `at`, in key
    /// order. The owner's own key is never among them (see [`Self::status`]).
    pub fn revoked_devices_at(&self, at: Timestamp) -> Vec<[u8; 32]> {
        let lapsed = self.granted.keys().copied().filter(|key| self.status(key, at) == DeviceStatus::Revoked);
        self.revoked
            .iter()
            .filter(|(key, valid_time)| **valid_time <= at && !self.history.issuer_valid_at(key, at))
            .map(|(key, _)| *key)
            .chain(lapsed)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    /// Every device key this registry admits at `at`, in key order.
    ///
    /// The owner's own key is included: it is a device, and on every identity
    /// that predates certificates it is the *only* one.
    pub fn valid_devices_at(&self, at: Timestamp) -> Vec<[u8; 32]> {
        let owner = self.history.current_key();
        self.certified_keys()
            .copied()
            .chain(self.granted.keys().copied())
            .chain(std::iter::once(owner))
            .filter(|key| self.status(key, at).is_valid())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}



/// Domain prefix for suite-agile device certificates signed by an upgraded root
/// key (e.g. `ML-DSA-65`, `ES384`, or `HybridEd25519MlDsa65`).
pub const SUITE_DEVICE_CERT_DOMAIN: &[u8] = b"x0k.device-cert.v2\0";

/// Failure decoding a [`SuiteDeviceCertificate`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SuiteDeviceCertError {
    #[error("suite device certificate does not open with x0k.device-cert.v2 domain")]
    BadDomain,
    #[error("suite device certificate bytes are truncated or malformed")]
    Malformed,
    #[error("suite device certificate carries trailing bytes or non-canonical encoding")]
    NotCanonical,
}

/// A suite-agile device certificate issued under an owner's upgraded root key
/// (`architecture:identity` §7). Stays wasm-clean by delegating signature
/// verification to [`super::crypto_upgrade::SuiteVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteDeviceCertificate {
    /// Owner's genesis key (`did:key` 32-byte genesis identifier).
    pub owner_genesis: [u8; 32],
    /// Suite-tagged issuer root public key (e.g. active upgraded `ML-DSA-65` key).
    pub issuer_key: super::crypto_upgrade::TaggedPublicKey,
    /// Certified device key (suite-tagged: Ed25519 today, ML-DSA/Hybrid when upgraded).
    pub device_key: super::crypto_upgrade::TaggedPublicKey,
    /// Stable device identifier.
    pub device_id: [u8; DEVICE_ID_LEN],
    /// Admitted device class.
    pub class: DeviceClassCode,
    /// Issuance timestamp (Unix microseconds).
    pub issued_at: Timestamp,
    /// Suite-tagged issuer signature over [`Self::signing_bytes`].
    pub signature: super::crypto_upgrade::TaggedSignature,
}

impl SuiteDeviceCertificate {
    /// Canonical bytes covered by `self.signature`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            SUITE_DEVICE_CERT_DOMAIN.len()
                + 32
                + self.issuer_key.bytes.len()
                + self.device_key.bytes.len()
                + DEVICE_ID_LEN
                + 1
                + 8
                + 16,
        );
        out.extend_from_slice(SUITE_DEVICE_CERT_DOMAIN);
        out.extend_from_slice(&self.owner_genesis);
        self.issuer_key.encode_into(&mut out);
        self.device_key.encode_into(&mut out);
        out.extend_from_slice(&self.device_id);
        out.push(self.class.as_byte());
        out.extend_from_slice(&u64::from(self.issued_at).to_le_bytes());
        out
    }

    /// Issue a suite-agile device certificate using `signer` for `issuer_key.suite`.
    pub fn issue_with<E>(
        owner_genesis: [u8; 32],
        issuer_key: super::crypto_upgrade::TaggedPublicKey,
        device_key: super::crypto_upgrade::TaggedPublicKey,
        device_id: [u8; DEVICE_ID_LEN],
        class: DeviceClassCode,
        issued_at: Timestamp,
        signer: impl FnOnce(&[u8]) -> Result<Vec<u8>, E>,
    ) -> Result<Self, E> {
        let suite = issuer_key.suite;
        let mut cert = Self {
            owner_genesis,
            issuer_key,
            device_key,
            device_id,
            class,
            issued_at,
            signature: super::crypto_upgrade::TaggedSignature { suite, bytes: Vec::new() },
        };
        let msg = cert.signing_bytes();
        cert.signature.bytes = signer(&msg)?;
        Ok(cert)
    }

    /// Verify this certificate against `owner`, its owner's chain, and
    /// `verifier`:
    /// - refuses unless `owner` is the chain of `expected_owner_genesis`
    ///   (`UpgradeHistory::for_identity` matched it to that key and the
    ///   owner's pin);
    /// - refuses if the issuer's suite has been retired;
    /// - requires `issuer_key` to match the owner's active upgraded operating root;
    /// - verifies `signature` over [`Self::signing_bytes`] through `verifier`.
    pub fn verify_under(
        &self,
        expected_owner_genesis: [u8; 32],
        owner: super::crypto_upgrade::OwnerUpgrades<'_>,
        verifier: &dyn super::crypto_upgrade::SuiteVerifier,
    ) -> bool {
        if self.owner_genesis != expected_owner_genesis {
            return false;
        }
        // A chain matched to another owner says nothing of this owner's
        // operating root.
        if owner.did_key() != expected_owner_genesis {
            return false;
        }
        let upgrades = owner.history();
        if self.issuer_key.suite != self.signature.suite {
            return false;
        }
        if upgrades.is_suite_retired(self.issuer_key.suite) {
            return false;
        }
        if upgrades.active_operating_root() != Some(&self.issuer_key) {
            return false;
        }
        verifier
            .verify(&self.issuer_key, &self.signing_bytes(), &self.signature)
            .unwrap_or(false)
    }

    /// Canonical wire encoding: `signing_bytes() || signature`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signing_bytes();
        self.signature.encode_into(&mut out);
        out
    }

    /// Decode from canonical wire bytes, refusing trailing or non-canonical encodings.
    pub fn decode(bytes: &[u8]) -> Result<Self, SuiteDeviceCertError> {
        let mut rest = bytes;
        if rest.len() < SUITE_DEVICE_CERT_DOMAIN.len()
            || &rest[..SUITE_DEVICE_CERT_DOMAIN.len()] != SUITE_DEVICE_CERT_DOMAIN
        {
            return Err(SuiteDeviceCertError::BadDomain);
        }
        rest = &rest[SUITE_DEVICE_CERT_DOMAIN.len()..];
        if rest.len() < 32 {
            return Err(SuiteDeviceCertError::Malformed);
        }
        let owner_genesis: [u8; 32] = rest[..32].try_into().unwrap();
        rest = &rest[32..];
        let issuer_key = super::crypto_upgrade::TaggedPublicKey::decode_from(&mut rest)
            .map_err(|_| SuiteDeviceCertError::Malformed)?;
        let device_key = super::crypto_upgrade::TaggedPublicKey::decode_from(&mut rest)
            .map_err(|_| SuiteDeviceCertError::Malformed)?;
        if rest.len() < DEVICE_ID_LEN + 1 + 8 {
            return Err(SuiteDeviceCertError::Malformed);
        }
        let device_id: [u8; DEVICE_ID_LEN] = rest[..DEVICE_ID_LEN].try_into().unwrap();
        rest = &rest[DEVICE_ID_LEN..];
        let class = DeviceClassCode::from_byte(rest[0]).ok_or(SuiteDeviceCertError::Malformed)?;
        rest = &rest[1..];
        let issued_at = Timestamp::from(u64::from_le_bytes(rest[..8].try_into().unwrap()));
        rest = &rest[8..];
        let signature = super::crypto_upgrade::TaggedSignature::decode_from(&mut rest)
            .map_err(|_| SuiteDeviceCertError::Malformed)?;
        if !rest.is_empty() {
            return Err(SuiteDeviceCertError::NotCanonical);
        }
        let cert = Self {
            owner_genesis,
            issuer_key,
            device_key,
            device_id,
            class,
            issued_at,
            signature,
        };
        if cert.encode() != bytes {
            return Err(SuiteDeviceCertError::NotCanonical);
        }
        Ok(cert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::succession::{KeyAnchor, SuccessionFact, SuccessionSigner};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn pk(key: &SigningKey) -> [u8; 32] {
        *key.verifying_key().as_bytes()
    }

    fn ts(micros: u64) -> Timestamp {
        Timestamp::from(micros)
    }

    const ID_A: [u8; DEVICE_ID_LEN] = [0xA1; DEVICE_ID_LEN];
    const ID_B: [u8; DEVICE_ID_LEN] = [0xB2; DEVICE_ID_LEN];

    /// An owner who has never rotated: the legacy shape, and the shape of
    /// every identity minted under the original one-key scheme.
    fn legacy_history(operating_root: &SigningKey) -> KeyHistory {
        KeyHistory::genesis(KeyAnchor::legacy(pk(operating_root)))
    }


    // ───────────────────────────────────────────── encoding is injective

    #[test]
    fn certificate_round_trips_through_its_payload() {
        let owner = key(1);
        let device = key(2);
        let cert = DeviceCertificate::issue(
            &owner,
            pk(&device),
            ID_A,
            DeviceClassCode::Workstation,
            ts(1_000),
        );
        let bytes = cert.encode();
        assert_eq!(bytes.len(), CERTIFICATE_LEN);
        assert_eq!(DeviceCertificate::decode(&bytes).unwrap(), cert);
        assert_eq!(cert.role, None, "issue writes the form that names no role");
        assert!(cert.verify_signature());
    }

    /// A `v1` certificate, which names no role, signed by `issuer`: the form
    /// every certificate issued before roles existed has, and the one every
    /// writer issues while the role forms are off.
    fn unstated(issuer: &SigningKey, device: [u8; 32], id: [u8; DEVICE_ID_LEN], at: u64) -> DeviceCertificate {
        DeviceCertificate::issue_in(issuer, device, id, DeviceClassCode::Workstation, None, None, ts(at))
    }

    /// The mixed-version oracle. While the role forms are off a fleet holds
    /// only certificates that name no role, and a reader that knows roles
    /// needs none: its node and device keys stand, revocation works, and
    /// the fold reaches what it reaches over the same machine certified in
    /// the role forms, for every device question. Only presence differs,
    /// which a `v1` certificate never shows.
    #[test]
    fn a_fleet_certified_before_roles_needs_no_role() {
        let owner = key(1);
        let [node, device, revoked] = [key(2), key(3), key(4)];
        let at = ts(2_000);
        let unstated_facts = vec![
            DeviceFact::Certified(unstated(&owner, pk(&node), ID_A, 1_000)),
            DeviceFact::Certified(unstated(&owner, pk(&device), ID_B, 1_000)),
            DeviceFact::Certified(unstated(&owner, pk(&revoked), ID_B, 1_000)),
            DeviceFact::Revoked(DeviceRevocation::issue(&owner, pk(&revoked), ts(1_500))),
        ];
        let issue = |signing: &SigningKey, id, role| {
            DeviceFact::Certified(DeviceCertificate::issue_as(&owner, pk(signing), id, DeviceClassCode::Workstation, role, ts(1_000)))
        };
        let role_facts = vec![
            issue(&node, ID_A, DeviceRole::Node),
            issue(&device, ID_B, DeviceRole::Device),
            issue(&revoked, ID_B, DeviceRole::Device),
            DeviceFact::Revoked(DeviceRevocation::issue(&owner, pk(&revoked), ts(1_500))),
        ];
        let history = legacy_history(&owner);
        let before = DeviceRegistry::fold(&history, &unstated_facts);
        let after = DeviceRegistry::fold(&history, &role_facts);
        for signing in [&node, &device, &revoked, &owner] {
            assert_eq!(before.status(&pk(signing), at), after.status(&pk(signing), at));
        }
        assert_eq!(before.status(&pk(&node), at), DeviceStatus::Certified);
        assert_eq!(before.status(&pk(&revoked), at), DeviceStatus::Revoked);
        assert_eq!(before.valid_devices_at(at), after.valid_devices_at(at));
        for fact in &unstated_facts {
            assert_eq!(&DeviceFact::decode(&fact.encode()).unwrap(), fact, "a new reader reads every old form back");
        }
        assert!(unstated_facts.iter().all(|fact| match fact {
            DeviceFact::Certified(cert) => cert.certifies_a_device() && !cert.certifies_a_window(),
            _ => true,
        }));
    }

    /// The `v1` form still reads, as itself: 171 bytes, no role, a device
    /// and never a window.
    #[test]
    fn a_v1_certificate_reads_with_no_role() {
        let owner = key(1);
        let device = key(2);
        let cert = unstated(&owner, pk(&device), ID_A, 1_000);
        let bytes = cert.encode();
        assert_eq!(bytes.len(), CERTIFICATE_LEN);
        assert_eq!(&bytes[..18], CERTIFICATE_DOMAIN);
        assert_eq!(bytes[..75], certificate_signing_bytes(pk(&device), ID_A, DeviceClassCode::Workstation, ts(1_000))[..]);
        let read = DeviceCertificate::decode(&bytes).unwrap();
        assert_eq!(read, cert);
        assert_eq!(read.role, None);
        assert!(read.verify_signature());
        assert!(read.certifies_a_device(), "a v1 certificate reads as a device");
        assert!(!read.certifies_a_window(), "and never as a window");
    }

    /// Each role round-trips, and the role is signed: changing it, or
    /// dropping it to the `v1` form, breaks the signature.
    #[test]
    fn the_role_is_signed() {
        let owner = key(1);
        let device = key(2);
        for role in [DeviceRole::Node, DeviceRole::Device, DeviceRole::Window] {
            let cert = DeviceCertificate::issue_as(&owner, pk(&device), ID_A, DeviceClassCode::Handheld, role, ts(1_000));
            let bytes = cert.encode();
            assert_eq!(&bytes[..18], ROLE_CERTIFICATE_DOMAIN);
            assert_eq!(bytes[75], role.as_byte());
            assert_eq!(DeviceCertificate::decode(&bytes).unwrap(), cert);
            assert!(cert.verify_signature());
            assert_eq!(cert.certifies_a_window(), role == DeviceRole::Window);
            assert_eq!(cert.certifies_a_device(), role != DeviceRole::Window);
            for other in [Some(DeviceRole::Node), Some(DeviceRole::Device), Some(DeviceRole::Window), None] {
                if other == Some(role) {
                    continue;
                }
                let relabelled = DeviceCertificate { role: other, ..cert.clone() };
                assert!(!relabelled.verify_signature(), "{role:?} relabelled {other:?} must not verify");
            }
        }
    }

    #[test]
    fn an_unknown_role_byte_is_refused() {
        let owner = key(1);
        let device = key(2);
        let mut bytes = DeviceCertificate::issue_as(&owner, pk(&device), ID_A, DeviceClassCode::Workstation, DeviceRole::Node, ts(1))
            .encode();
        bytes[75] = 3;
        assert_eq!(DeviceCertificate::decode(&bytes).unwrap_err(), DeviceCertError::BadRole);
    }

    /// The operating root's reader as it shipped before the role form:
    /// by length, then by domain. A frozen copy, so the test keeps asking
    /// what a reader that predates roles does with the new bytes.
    fn reader_before_roles(bytes: &[u8]) -> Result<(), DeviceCertError> {
        match bytes.len() {
            171 if &bytes[0..18] == b"x0k-device-cert:v1" => Ok(()),
            156 if &bytes[0..20] == b"x0k-device-revoke:v1" => Ok(()),
            171 | 156 => Err(DeviceCertError::BadDomain),
            _ => Err(DeviceCertError::BadCertificateLength),
        }
    }

    /// The credential reader as it shipped before the role form: what opens
    /// with its `v2` domains is its, the rest goes to the operating root's
    /// reader.
    fn credential_reader_before_roles(bytes: &[u8]) -> bool {
        bytes.starts_with(b"x0k-device-cert:v2\0") || bytes.starts_with(b"x0k-device-revoke:v2\0")
    }

    /// A reader that predates roles drops a certificate that names one,
    /// whatever its role: its length is neither form's, and no credential
    /// reader claims it. A `v1` certificate still reads there, so a new
    /// writer's old certificates and an old reader's new ones never meet
    /// as something else.
    #[test]
    fn an_old_reader_drops_the_role_form() {
        let owner = key(1);
        let device = key(2);
        for role in [DeviceRole::Node, DeviceRole::Device, DeviceRole::Window] {
            let bytes = DeviceCertificate::issue_as(&owner, pk(&device), [0; DEVICE_ID_LEN], DeviceClassCode::Server, role, ts(1)).encode();
            assert_eq!(reader_before_roles(&bytes), Err(DeviceCertError::BadCertificateLength), "{role:?}");
            assert!(!credential_reader_before_roles(&bytes), "{role:?}: no credential reader claims it");
        }
        assert_eq!(reader_before_roles(&unstated(&owner, pk(&device), ID_A, 1).encode()), Ok(()));
        assert_eq!(reader_before_roles(&DeviceRevocation::issue(&owner, pk(&device), ts(2)).encode()), Ok(()));
        for (one, other) in [
            (CERTIFICATE_DOMAIN, ROLE_CERTIFICATE_DOMAIN),
            (ROLE_CERTIFICATE_DOMAIN, b"x0k-device-cert:v2\0".as_slice()),
            (ROLE_CERTIFICATE_DOMAIN, b"x0k-device-cert:v4\0".as_slice()),
            (NODE_NAMING_CERTIFICATE_DOMAIN, CERTIFICATE_DOMAIN),
            (NODE_NAMING_CERTIFICATE_DOMAIN, ROLE_CERTIFICATE_DOMAIN),
            (NODE_NAMING_CERTIFICATE_DOMAIN, b"x0k-device-cert:v2\0".as_slice()),
            (NODE_NAMING_CERTIFICATE_DOMAIN, b"x0k-device-cert:v4\0".as_slice()),
        ] {
            assert!(!one.starts_with(other) && !other.starts_with(one), "no domain is another's prefix");
        }
    }

    // ──────────────────────────────── the node a device's key serves

    /// A device's or a window's key certified as serving `node`, in the
    /// form that names it.
    fn serving(issuer: &SigningKey, device: [u8; 32], role: DeviceRole, node: [u8; 32], at: u64) -> DeviceCertificate {
        DeviceCertificate::issue_in(issuer, device, ID_B, DeviceClassCode::Server, Some(role), Some(node), ts(at))
    }

    /// The claim: a device's or a window's certificate that names its node
    /// round-trips in the `v5` form, its node key inside the signed bytes; a
    /// truncated one, and one of the `v5` length under another domain, are
    /// refused; a node's own certificate names no node and stays the `v3`
    /// form, as an existing `v3` node certificate still decodes.
    #[test]
    fn a_certificate_names_the_node_its_key_serves_and_round_trips() {
        let owner = key(1);
        let [node, device] = [key(2), key(3)];
        for role in [DeviceRole::Device, DeviceRole::Window] {
            let cert = serving(&owner, pk(&device), role, pk(&node), 1_000);
            assert_eq!(cert.node_key, Some(pk(&node)), "{role:?}");
            let bytes = cert.encode();
            assert_eq!(bytes.len(), NODE_NAMING_CERTIFICATE_LEN, "{role:?}");
            assert!(bytes.starts_with(NODE_NAMING_CERTIFICATE_DOMAIN), "{role:?}");
            let signed = node_naming_certificate_signing_bytes(pk(&device), ID_B, DeviceClassCode::Server, role, pk(&node), ts(1_000));
            assert_eq!(bytes[..signed.len()], signed[..], "{role:?}: the node key is the signed bytes' last field");
            assert_eq!(&signed[signed.len() - 32..], &pk(&node)[..], "{role:?}");
            assert_eq!(DeviceCertificate::decode(&bytes), Ok(cert.clone()), "{role:?}");
            assert_eq!(DeviceFact::decode(&bytes), Ok(DeviceFact::Certified(cert.clone())), "{role:?}");
            assert!(cert.verify_signature(), "{role:?}");
            for cut in [1, 32, 96] {
                assert_eq!(
                    DeviceCertificate::decode(&bytes[..bytes.len() - cut]),
                    Err(DeviceCertError::BadCertificateLength),
                    "{role:?}: a v5 certificate cut by {cut} bytes is refused"
                );
            }
            for older in [ROLE_CERTIFICATE_LEN, CERTIFICATE_LEN] {
                assert_eq!(
                    DeviceCertificate::decode(&bytes[..older]),
                    Err(DeviceCertError::BadDomain),
                    "{role:?}: a v5 certificate cut to an older form's length is refused by its domain"
                );
            }
            let mut other_domain = bytes.clone();
            other_domain[17] = b'7';
            assert_eq!(DeviceCertificate::decode(&other_domain), Err(DeviceCertError::BadDomain), "{role:?}");
        }

        let node_cert = DeviceCertificate::issue_in(&owner, pk(&node), ID_A, DeviceClassCode::Server, Some(DeviceRole::Node), Some(pk(&node)), ts(1_000));
        assert_eq!(node_cert.node_key, None, "a node's certificate names no node");
        assert_eq!(node_cert.encode().len(), ROLE_CERTIFICATE_LEN, "and stays the v3 form");
        assert_eq!(
            node_cert,
            DeviceCertificate::issue_as(&owner, pk(&node), ID_A, DeviceClassCode::Server, DeviceRole::Node, ts(1_000)),
            "the same certificate issue_as writes"
        );
        let v3_node = DeviceCertificate::issue_as(&owner, pk(&node), ID_A, DeviceClassCode::Server, DeviceRole::Node, ts(7));
        let read = DeviceCertificate::decode(&v3_node.encode()).expect("a v3 node certificate still decodes");
        assert_eq!((read.role, read.node_key), (Some(DeviceRole::Node), None));
        assert!(read.verify_signature());
        let unstated = DeviceCertificate::issue_in(&owner, pk(&device), ID_B, DeviceClassCode::Server, None, Some(pk(&node)), ts(1));
        assert_eq!((unstated.node_key, unstated.encode().len()), (None, CERTIFICATE_LEN), "a key in no role names no node");
    }

    /// The claim: the node key is signed. Altering it, dropping it to the
    /// `v3` form, or naming another node on a certificate of the `v3` form
    /// breaks the signature, so a device cannot claim another node; and a
    /// `v5` certificate that names the node role is refused on decode.
    #[test]
    fn the_node_a_certificate_names_is_signed() {
        let owner = key(1);
        let [node, device, other] = [key(2), key(3), key(4)];
        let cert = serving(&owner, pk(&device), DeviceRole::Device, pk(&node), 1_000);
        assert!(cert.verify_signature());
        let altered = DeviceCertificate { node_key: Some(pk(&other)), ..cert.clone() };
        assert!(!altered.verify_signature(), "a certificate whose node is altered does not verify");
        let mut altered_bytes = cert.encode();
        let node_at = NODE_NAMING_CERTIFICATE_LEN - 96 - 32;
        altered_bytes[node_at] ^= 1;
        let decoded = DeviceCertificate::decode(&altered_bytes).expect("an altered node still decodes");
        assert_ne!(decoded.node_key, cert.node_key);
        assert!(!decoded.verify_signature(), "and its signature is over another node");
        let dropped = DeviceCertificate { node_key: None, ..cert.clone() };
        assert!(!dropped.verify_signature(), "dropping the node to the v3 form breaks the signature");
        let unnamed = DeviceCertificate::issue_as(&owner, pk(&device), ID_B, DeviceClassCode::Server, DeviceRole::Device, ts(1_000));
        let claimed = DeviceCertificate { node_key: Some(pk(&other)), ..unnamed };
        assert!(!claimed.verify_signature(), "a node added to a v3 certificate does not verify");

        let as_node = DeviceCertificate { role: Some(DeviceRole::Node), node_key: Some(pk(&node)), ..cert };
        let as_node = DeviceCertificate { signature: owner.sign(&as_node.signed_bytes()).to_bytes(), ..as_node };
        assert_eq!(as_node.encode().len(), NODE_NAMING_CERTIFICATE_LEN);
        assert_eq!(
            DeviceCertificate::decode(&as_node.encode()),
            Err(DeviceCertError::BadRole),
            "a node's certificate in the v5 form is refused, so each certificate has one encoding"
        );
    }

    /// The claim: a `v5` certificate whose node field is altered on the wire
    /// is folded as no certificate. Its key serves no node the registry
    /// knows, holds no standing by it, and reads under no node; a standing
    /// certificate for the key is not displaced by the later, altered one.
    #[test]
    fn a_certificate_whose_node_is_altered_names_no_node() {
        let owner = key(1);
        let [node, device] = [key(2), key(3)];
        let mut signed_for = pk(&node);
        signed_for[0] ^= 1;
        let mut altered = serving(&owner, pk(&device), DeviceRole::Device, signed_for, 2_000).encode();
        altered[NODE_NAMING_CERTIFICATE_LEN - 96 - 32] ^= 1;
        let Ok(DeviceFact::Certified(tampered)) = DeviceFact::decode(&altered) else {
            panic!("a v5 certificate with one node bit flipped still decodes as a certificate");
        };
        assert_eq!(tampered.node_key, Some(pk(&node)), "the flipped bit makes it claim the owner's node");
        assert!(!tampered.verify_signature());

        let history = legacy_history(&owner);
        let node_cert = DeviceFact::Certified(DeviceCertificate::issue_as(&owner, pk(&node), ID_A, DeviceClassCode::Server, DeviceRole::Node, ts(1_000)));
        let alone = DeviceRegistry::fold(&history, &[node_cert.clone(), DeviceFact::Certified(tampered.clone())]);
        assert_eq!(alone.node_of(&pk(&device)), None, "the altered certificate names no node");
        assert_eq!(alone.certificate(&pk(&device)), None, "the registry holds no certificate for its key");
        assert!(!alone.status(&pk(&device), ts(3_000)).is_valid(), "and its key is not the owner's by it");
        assert!(alone.devices_of(&pk(&node)).is_empty(), "no key reads under the node it claims");

        let standing = unstated(&owner, pk(&device), ID_B, 1_000);
        let beside = DeviceRegistry::fold(&history, &[node_cert, DeviceFact::Certified(standing.clone()), DeviceFact::Certified(tampered)]);
        assert_eq!(beside.certificate(&pk(&device)), Some(&standing), "the later, altered certificate does not displace the standing one");
        assert_eq!(beside.node_of(&pk(&device)), None);
        assert!(beside.devices_of(&pk(&node)).is_empty());
    }

    /// The claim: the registry answers the node a key serves, from the
    /// certificate that names it and from a delegated pair, the certificate
    /// first; a node's own key, a key in no role and a window's key, which
    /// the registry never holds, serve none it knows of; and every device of
    /// a node reads under it.
    #[test]
    fn the_registry_answers_the_node_a_key_serves() {
        let owner = key(1);
        let [node, device, delegated, unstated_key, window, other] = [key(2), key(3), key(4), key(5), key(6), key(7)];
        let facts = vec![
            DeviceFact::Certified(DeviceCertificate::issue_as(&owner, pk(&node), ID_A, DeviceClassCode::Server, DeviceRole::Node, ts(1_000))),
            DeviceFact::Certified(serving(&owner, pk(&device), DeviceRole::Device, pk(&node), 1_000)),
            DeviceFact::Certified(unstated(&owner, pk(&delegated), ID_B, 1_000)),
            DeviceFact::Certified(unstated(&owner, pk(&unstated_key), ID_B, 1_000)),
            DeviceFact::Certified(serving(&owner, pk(&window), DeviceRole::Window, pk(&node), 1_000)),
        ];
        let registry = DeviceRegistry::fold(&legacy_history(&owner), &facts)
            .with_delegated_nodes([(pk(&delegated), pk(&node)), (pk(&device), pk(&other)), (pk(&node), pk(&node))]);
        assert_eq!(registry.node_of(&pk(&device)), Some(pk(&node)), "the certificate's node, over a delegated pair");
        assert_eq!(registry.node_of(&pk(&delegated)), Some(pk(&node)), "a delegated pair's node");
        assert_eq!(registry.node_of(&pk(&node)), None, "a node serves none");
        assert_eq!(registry.node_of(&pk(&unstated_key)), None, "a key in no role that nothing pairs");
        assert_eq!(registry.node_of(&pk(&window)), None, "a window's key is no device the registry holds");
        assert_eq!(registry.devices_of(&pk(&node)), {
            let mut keys = vec![pk(&device), pk(&delegated)];
            keys.sort();
            keys
        });
        assert!(registry.devices_of(&pk(&other)).is_empty());
    }

    #[test]
    fn revocation_round_trips_through_its_payload() {
        let owner = key(1);
        let device = key(2);
        let revocation = DeviceRevocation::issue(&owner, pk(&device), ts(5_000));
        let bytes = revocation.encode();
        assert_eq!(bytes.len(), REVOCATION_LEN);
        assert_eq!(DeviceRevocation::decode(&bytes).unwrap(), revocation);
        assert!(revocation.verify_signature());
    }

    /// The two facts are distinguishable without a tag byte outside them,
    /// which is what lets one `DeviceFact::decode` serve both payload paths.
    #[test]
    fn a_fact_decodes_as_what_it_is() {
        let owner = key(1);
        let device = key(2);
        let cert = DeviceCertificate::issue(
            &owner,
            pk(&device),
            ID_A,
            DeviceClassCode::Handheld,
            ts(1),
        );
        let revocation = DeviceRevocation::issue(&owner, pk(&device), ts(2));
        assert_ne!(CERTIFICATE_LEN, REVOCATION_LEN);
        assert_eq!(
            DeviceFact::decode(&cert.encode()).unwrap(),
            DeviceFact::Certified(cert)
        );
        assert_eq!(
            DeviceFact::decode(&revocation.encode()).unwrap(),
            DeviceFact::Revoked(revocation)
        );
        assert_eq!(
            DeviceFact::decode(&[0u8; 3]).unwrap_err(),
            DeviceCertError::BadCertificateLength
        );
    }

    /// Mutating any signed field breaks the signature. The fields are
    /// fixed-width precisely so no two of them can trade bytes and leave the
    /// signature standing.
    #[test]
    fn a_tampered_certificate_does_not_verify() {
        let owner = key(1);
        let device = key(2);
        let cert = DeviceCertificate::issue(
            &owner,
            pk(&device),
            ID_A,
            DeviceClassCode::Handheld,
            ts(1_000),
        );
        assert!(cert.verify_signature());
        for mutate in [
            (|c: &mut DeviceCertificate| c.device_key = pk(&key(9))) as fn(&mut DeviceCertificate),
            |c: &mut DeviceCertificate| c.device_id = ID_B,
            |c: &mut DeviceCertificate| c.class = DeviceClassCode::Server,
            |c: &mut DeviceCertificate| c.role = Some(DeviceRole::Window),
            |c: &mut DeviceCertificate| c.issued_at = ts(2_000),
        ] {
            let mut tampered = cert.clone();
            mutate(&mut tampered);
            assert!(
                !tampered.verify_signature(),
                "a mutated certificate field must break the signature"
            );
        }
    }

    /// A class byte this build cannot enforce is refused, not defaulted. A
    /// certificate read as `Handheld` when it says something else would grant
    /// the device whatever `Handheld` happens to permit.
    #[test]
    fn an_unknown_class_byte_is_refused() {
        let owner = key(1);
        let device = key(2);
        let mut bytes = DeviceCertificate::issue(
            &owner,
            pk(&device),
            ID_A,
            DeviceClassCode::Workstation,
            ts(1),
        )
        .encode();
        bytes[34] = 7;
        assert_eq!(
            DeviceCertificate::decode(&bytes).unwrap_err(),
            DeviceCertError::BadClass
        );
    }

    // ─────────────────────────────────────────────────────── the fold

    /// A window's key is never one of the owner's devices: the registry
    /// drops its certificate, so it has no status, no class, no place among
    /// the valid devices, and its entries are not the owner's. A node's and
    /// a device's key, and a `v1` certificate's, stand.
    #[test]
    fn a_window_role_key_is_never_a_device() {
        let owner = key(1);
        let [node, device, window, old] = [key(2), key(3), key(4), key(5)];
        let issue = |signing: &SigningKey, role| {
            DeviceFact::Certified(DeviceCertificate::issue_as(&owner, pk(signing), ID_A, DeviceClassCode::Workstation, role, ts(1_000)))
        };
        let facts = vec![
            issue(&node, DeviceRole::Node),
            issue(&device, DeviceRole::Device),
            issue(&window, DeviceRole::Window),
            DeviceFact::Certified(unstated(&owner, pk(&old), ID_B, 1_000)),
        ];
        let registry = DeviceRegistry::fold(&legacy_history(&owner), &facts);
        let at = ts(2_000);
        for standing in [&node, &device, &old] {
            assert_eq!(registry.status(&pk(standing), at), DeviceStatus::Certified);
        }
        assert_eq!(registry.status(&pk(&window), at), DeviceStatus::Unknown);
        assert_eq!(registry.certificate(&pk(&window)), None, "the registry does not hold it");
        assert!(!registry.certified_keys().any(|key| *key == pk(&window)));
        assert!(!registry.valid_devices_at(at).contains(&pk(&window)));
        // A window certificate beside a device certificate over the same key
        // does not displace it, however late it is issued.
        let later_window = DeviceFact::Certified(DeviceCertificate::issue_as(
            &owner, pk(&device), ID_A, DeviceClassCode::Workstation, DeviceRole::Window, ts(1_500),
        ));
        let both = DeviceRegistry::fold(&legacy_history(&owner), &[facts[1].clone(), later_window]);
        assert_eq!(both.certificate(&pk(&device)).and_then(|cert| cert.role), Some(DeviceRole::Device));
    }

    #[test]
    fn a_certified_device_is_the_owners() {
        let owner = key(1);
        let device = key(2);
        let history = legacy_history(&owner);
        let cert = DeviceCertificate::issue(
            &owner,
            pk(&device),
            ID_A,
            DeviceClassCode::Workstation,
            ts(1_000),
        );
        let registry = DeviceRegistry::fold(&history, &[DeviceFact::Certified(cert)]);
        assert_eq!(
            registry.status(&pk(&device), ts(2_000)),
            DeviceStatus::Certified
        );
    }

    /// The migration rule, as a test. A device that holds the operating root
    /// — which is every device paired before device keys were split off — needs no
    /// certificate and no fact at all.
    #[test]
    fn a_device_holding_the_operating_root_needs_no_certificate() {
        let owner = key(1);
        let registry = DeviceRegistry::genesis(&legacy_history(&owner));
        assert_eq!(registry.certificate(&pk(&owner)), None, "no certificate stands for it");
        assert_eq!(registry.certified_keys().count(), 0, "no certificate stands for any key");
        for at in [ts(0), ts(1_000), ts(u64::MAX)] {
            assert_eq!(registry.status(&pk(&owner), at), DeviceStatus::Owner, "it is the owner's at {at:?}");
            assert!(registry.status(&pk(&owner), at).is_valid(), "its signature counts at {at:?}");
            assert_eq!(registry.valid_devices_at(at), vec![pk(&owner)], "it is the one device at {at:?}");
        }
    }

    /// A stranger's certificate over a device key is a stranger's opinion.
    /// This is the check that makes a certificate mean anything: without the
    /// authority filter, anyone could certify anyone into anyone's fleet.
    #[test]
    fn a_certificate_from_a_stranger_confers_nothing() {
        let owner = key(1);
        let stranger = key(3);
        let device = key(2);
        let cert = DeviceCertificate::issue(
            &stranger,
            pk(&device),
            ID_A,
            DeviceClassCode::Workstation,
            ts(1_000),
        );
        assert!(cert.verify_signature(), "it is authentically the stranger's");
        let registry = DeviceRegistry::fold(&legacy_history(&owner), &[DeviceFact::Certified(cert)]);
        assert_eq!(
            registry.status(&pk(&device), ts(2_000)),
            DeviceStatus::Unknown
        );
    }

    /// A device cannot certify itself into a fleet.
    #[test]
    fn a_device_cannot_certify_itself() {
        let owner = key(1);
        let device = key(2);
        let cert = DeviceCertificate::issue(
            &device,
            pk(&device),
            ID_A,
            DeviceClassCode::Workstation,
            ts(1_000),
        );
        let registry = DeviceRegistry::fold(&legacy_history(&owner), &[DeviceFact::Certified(cert)]);
        assert_eq!(
            registry.status(&pk(&device), ts(2_000)),
            DeviceStatus::Unknown
        );
    }

    /// Revocation: the second device stops being the owner's, the first is
    /// untouched, and the DID does not move. §4's "remaining devices keep
    /// working with no key rotation," in one assertion.
    #[test]
    fn revoking_one_device_leaves_the_rest_alone() {
        let owner = key(1);
        let first = key(2);
        let second = key(3);
        let history = legacy_history(&owner);
        let did_before = history.current_key();

        let facts = vec![
            DeviceFact::Certified(DeviceCertificate::issue(
                &owner,
                pk(&first),
                ID_A,
                DeviceClassCode::Workstation,
                ts(1_000),
            )),
            DeviceFact::Certified(DeviceCertificate::issue(
                &owner,
                pk(&second),
                ID_B,
                DeviceClassCode::Handheld,
                ts(1_100),
            )),
            DeviceFact::Revoked(DeviceRevocation::issue(&owner, pk(&second), ts(3_000))),
        ];
        let registry = DeviceRegistry::fold(&history, &facts);

        assert_eq!(
            registry.status(&pk(&first), ts(4_000)),
            DeviceStatus::Certified
        );
        assert_eq!(
            registry.status(&pk(&second), ts(4_000)),
            DeviceStatus::Revoked
        );
        assert_eq!(
            registry.history().current_key(),
            did_before,
            "revoking a device must not move the owner's key"
        );
        assert_eq!(registry.valid_devices_at(ts(4_000)).len(), 2);
    }

    /// A revocation does not retract history: what the device wrote before
    /// the revocation's valid time still verifies, and what it writes after
    /// does not. The identity decision says so in prose; this is the code.
    #[test]
    fn a_revocation_does_not_retract_what_came_before_it() {
        let owner = key(1);
        let device = key(2);
        let facts = vec![
            DeviceFact::Certified(DeviceCertificate::issue(
                &owner,
                pk(&device),
                ID_A,
                DeviceClassCode::Handheld,
                ts(1_000),
            )),
            DeviceFact::Revoked(DeviceRevocation::issue(&owner, pk(&device), ts(3_000))),
        ];
        let registry = DeviceRegistry::fold(&legacy_history(&owner), &facts);
        // Every write is judged against the registry that holds the
        // revocation: whether it verifies is whether its writer was the
        // owner's device at the write's time.
        for before in [2_000, 2_999] {
            let status = registry.status(&pk(&device), ts(before));
            assert_eq!(status, DeviceStatus::Certified, "a write at {before} is the owner's");
            assert!(status.is_valid(), "a write at {before} verifies");
        }
        for after in [3_000, 4_000] {
            let status = registry.status(&pk(&device), ts(after));
            assert_eq!(status, DeviceStatus::Revoked, "a write at {after} is not the owner's");
            assert!(!status.is_valid(), "a write at {after} does not verify");
        }
    }

    /// The claim: a revocation is matched by the key it names, never by the
    /// device id its certificate carries. A certificate whose id is not the
    /// key's own ([`device_id_of`]), as an earlier admitter minted one, is
    /// revoked by its key's revocation.
    #[test]
    fn a_certificate_at_a_minted_id_is_revoked_by_its_keys_revocation() {
        let owner = key(1);
        let device = key(2);
        assert_ne!(ID_A, device_id_of(&pk(&device)), "the certificate's id is not the key's own");
        let facts = vec![
            DeviceFact::Certified(DeviceCertificate::issue(&owner, pk(&device), ID_A, DeviceClassCode::Workstation, ts(1_000))),
            DeviceFact::Revoked(DeviceRevocation::issue(&owner, pk(&device), ts(3_000))),
        ];
        let registry = DeviceRegistry::fold(&legacy_history(&owner), &facts);
        assert_eq!(registry.certificate(&pk(&device)).map(|cert| cert.device_id), Some(ID_A), "the certificate at the minted id stands");
        assert_eq!(registry.status(&pk(&device), ts(2_999)), DeviceStatus::Certified, "the key is the owner's before its revocation");
        assert_eq!(registry.status(&pk(&device), ts(3_000)), DeviceStatus::Revoked, "and revoked from it");
        assert!(registry.revoked_devices_at(ts(3_000)).contains(&pk(&device)));
        assert!(!registry.valid_devices_at(ts(3_000)).contains(&pk(&device)));
    }

    /// The convergence property, tested the only way it can be: the fold is a
    /// pure function of the observed *set*, so every permutation of that set
    /// reaches the same registry.
    #[test]
    fn the_fold_is_order_insensitive() {
        let owner = key(1);
        let first = key(2);
        let second = key(3);
        let facts = vec![
            DeviceFact::Certified(DeviceCertificate::issue(
                &owner,
                pk(&first),
                ID_A,
                DeviceClassCode::Workstation,
                ts(1_000),
            )),
            DeviceFact::Certified(DeviceCertificate::issue(
                &owner,
                pk(&second),
                ID_B,
                DeviceClassCode::Handheld,
                ts(1_100),
            )),
            DeviceFact::Revoked(DeviceRevocation::issue(&owner, pk(&second), ts(3_000))),
        ];
        let history = legacy_history(&owner);
        let expected = DeviceRegistry::fold(&history, &facts);
        for rotation in 0..facts.len() {
            let mut permuted = facts.clone();
            permuted.rotate_left(rotation);
            permuted.reverse();
            assert_eq!(
                DeviceRegistry::fold(&history, &permuted),
                expected,
                "rotation {rotation} must fold identically"
            );
        }
    }

    /// Monotone-toward-revoked: observing more facts can only narrow the
    /// fleet. A peer that is behind is behind, never divergent.
    #[test]
    fn observing_more_facts_only_narrows_the_fleet() {
        let owner = key(1);
        let device = key(2);
        let cert = DeviceFact::Certified(DeviceCertificate::issue(
            &owner,
            pk(&device),
            ID_A,
            DeviceClassCode::Handheld,
            ts(1_000),
        ));
        let revocation =
            DeviceFact::Revoked(DeviceRevocation::issue(&owner, pk(&device), ts(3_000)));
        let history = legacy_history(&owner);
        let at = ts(4_000);

        assert_eq!(
            DeviceRegistry::fold(&history, std::slice::from_ref(&cert)).status(&pk(&device), at),
            DeviceStatus::Certified
        );
        assert_eq!(
            DeviceRegistry::fold(&history, &[cert.clone(), revocation.clone()])
                .status(&pk(&device), at),
            DeviceStatus::Revoked
        );
        // And once seen, never unseen: a second certificate issued *after*
        // the revocation does not resurrect the device.
        let reissued = DeviceFact::Certified(DeviceCertificate::issue(
            &owner,
            pk(&device),
            ID_A,
            DeviceClassCode::Handheld,
            ts(5_000),
        ));
        assert_eq!(
            DeviceRegistry::fold(&history, &[cert, revocation, reissued]).status(&pk(&device), at),
            DeviceStatus::Revoked
        );
    }

    /// Two certificates for one key settle by latest issue, so a
    /// re-certification beneath a successor supersedes the old one rather
    /// than racing it.
    #[test]
    fn the_latest_certificate_for_a_key_wins() {
        let owner = key(1);
        let device = key(2);
        let old = DeviceCertificate::issue(
            &owner,
            pk(&device),
            ID_A,
            DeviceClassCode::Handheld,
            ts(1_000),
        );
        let new = DeviceCertificate::issue(
            &owner,
            pk(&device),
            ID_A,
            DeviceClassCode::Workstation,
            ts(2_000),
        );
        let registry = DeviceRegistry::fold(
            &legacy_history(&owner),
            &[
                DeviceFact::Certified(new.clone()),
                DeviceFact::Certified(old),
            ],
        );
        assert_eq!(
            registry.certificate(&pk(&device)).unwrap().class,
            DeviceClassCode::Workstation
        );
        assert_eq!(registry.certificate(&pk(&device)), Some(&new));
    }

    // ────────────────────────────────────────── the predecessor rule

    /// Build an owner who rotated at `rotated_at`: genesis under the rotation
    /// root, then an operating-root succession to the successor.
    fn rotated_history(
        rotation: &SigningKey,
        old_operating: &SigningKey,
        new_operating: &SigningKey,
        rotated_at: u64,
    ) -> KeyHistory {
        let genesis = SuccessionFact::genesis(rotation, pk(old_operating));
        let anchor = KeyAnchor::from_genesis(&genesis).expect("genesis is an anchor");
        let succession = SuccessionFact::sign(
            old_operating,
            SuccessionSigner::OperatingRoot,
            Some(pk(old_operating)),
            pk(new_operating),
            1,
            ts(rotated_at),
        );
        KeyHistory::fold(anchor, &[succession], u64::MAX)
    }

    /// History survives a rotation. A certificate issued by the predecessor
    /// still makes the device's *earlier* entries the owner's — which is the
    /// predecessor rule doing for certificates exactly what it does for
    /// entries.
    #[test]
    fn a_predecessors_certificate_still_covers_what_came_before_the_rotation() {
        let rotation = key(9);
        let old = key(1);
        let new = key(4);
        let device = key(2);
        let history = rotated_history(&rotation, &old, &new, 5_000);
        assert_eq!(history.current_key(), pk(&new));

        let cert = DeviceCertificate::issue(
            &old,
            pk(&device),
            ID_A,
            DeviceClassCode::Workstation,
            ts(1_000),
        );
        let registry = DeviceRegistry::fold(&history, &[DeviceFact::Certified(cert)]);

        assert_eq!(
            registry.status(&pk(&device), ts(4_999)),
            DeviceStatus::Certified,
            "before the succession, the predecessor's certificate stands"
        );
        assert_eq!(
            registry.status(&pk(&device), ts(5_000)),
            DeviceStatus::Unknown,
            "after it, the device re-certifies beneath the successor or is not the owner's"
        );
    }

    /// And a certificate the predecessor issued *after* it was rotated away
    /// never had authority at all — it is not merely expired, it is refused
    /// at fold time.
    #[test]
    fn a_certificate_issued_by_a_rotated_away_key_is_refused() {
        let rotation = key(9);
        let old = key(1);
        let new = key(4);
        let device = key(2);
        let history = rotated_history(&rotation, &old, &new, 5_000);

        let cert = DeviceCertificate::issue(
            &old,
            pk(&device),
            ID_A,
            DeviceClassCode::Workstation,
            ts(6_000),
        );
        let registry = DeviceRegistry::fold(&history, &[DeviceFact::Certified(cert)]);
        assert!(
            registry.certificate(&pk(&device)).is_none(),
            "the fold must not even retain it"
        );
        assert_eq!(
            registry.status(&pk(&device), ts(4_000)),
            DeviceStatus::Unknown,
            "and backdating the question does not resurrect it"
        );
    }

    /// Re-certification beneath the successor restores the device.
    #[test]
    fn re_certifying_beneath_a_successor_restores_a_device() {
        let rotation = key(9);
        let old = key(1);
        let new = key(4);
        let device = key(2);
        let history = rotated_history(&rotation, &old, &new, 5_000);
        let registry = DeviceRegistry::fold(
            &history,
            &[
                DeviceFact::Certified(DeviceCertificate::issue(
                    &old,
                    pk(&device),
                    ID_A,
                    DeviceClassCode::Workstation,
                    ts(1_000),
                )),
                DeviceFact::Certified(DeviceCertificate::issue(
                    &new,
                    pk(&device),
                    ID_A,
                    DeviceClassCode::Workstation,
                    ts(6_000),
                )),
            ],
        );
        assert_eq!(
            registry.status(&pk(&device), ts(7_000)),
            DeviceStatus::Certified
        );
    }

    // ───────────────────────────────────────────────── the entry seam

    /// A suite certificate verifies only under its owner's own chain: the
    /// operating root another identity's chain installs is no root of this
    /// owner's, while under the owner's own chain the same certificate
    /// verifies (control).
    #[test]
    fn verify_under_takes_no_operating_root_from_another_identitys_chain() {
        use crate::crypto_upgrade::{
            upgrade_anchor, CommitmentHash, CryptoUpgradeFact, DefaultSuiteVerifier, RotationCommitment, TaggedPublicKey,
            UpgradeAnchor, UpgradeHistory,
        };
        use crate::succession::{RootPin, RotationAnchorStatement};
        let chain_of = |legacy: &SigningKey, cold: &SigningKey, operating: &SigningKey| {
            let commitment = |key: [u8; 32]| RotationCommitment::of_key(&TaggedPublicKey::ed25519(key), CommitmentHash::Sha256).unwrap();
            let statement = RotationAnchorStatement::sign_v2(legacy, pk(legacy), commitment(pk(cold)));
            let UpgradeAnchor::Anchored(anchor) = upgrade_anchor(pk(legacy), RootPin::Legacy, &[statement], &[], &[]) else { panic!("anchored") };
            let fact = CryptoUpgradeFact::sign_ed25519(cold, 1, ts(1_000), commitment([0x5E; 32]), Some(TaggedPublicKey::ed25519(pk(operating))), vec![], None)
                .unwrap();
            UpgradeHistory::fold(&anchor, &[fact], &DefaultSuiteVerifier)
        };
        let (owner, stranger, operating) = (key(0x61), key(0x62), key(0x63));
        let strangers_chain = chain_of(&stranger, &key(0x64), &operating);
        let owners_chain = chain_of(&owner, &key(0x65), &operating);
        let certificate = SuiteDeviceCertificate::issue_with(
            pk(&owner),
            TaggedPublicKey::ed25519(pk(&operating)),
            TaggedPublicKey::ed25519(pk(&key(0x66))),
            [0x67; DEVICE_ID_LEN],
            DeviceClassCode::Server,
            ts(2_000),
            |message| Ok::<Vec<u8>, ()>(operating.sign(message).to_bytes().to_vec()),
        )
        .unwrap();
        let owners = owners_chain.for_identity(pk(&owner), RootPin::Legacy).expect("the owner's chain");
        assert!(certificate.verify_under(pk(&owner), owners, &DefaultSuiteVerifier), "control: the owner's own chain");
        assert!(strangers_chain.for_identity(pk(&owner), RootPin::Legacy).is_none(), "another identity's chain matched the owner");
        let strangers = strangers_chain.for_identity(pk(&stranger), RootPin::Legacy).expect("the stranger's chain");
        assert!(
            !certificate.verify_under(pk(&owner), strangers, &DefaultSuiteVerifier),
            "another identity's chain made its operating root the owner's"
        );
    }
}
```
