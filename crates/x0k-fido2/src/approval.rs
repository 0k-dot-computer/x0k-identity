//! FIDO2 approval credential: proof of owner presence for a challenge
//!
//! A plain FIDO2 credential, separate from the hmac-secret enrollment in
//! `enrollment.rs`. It derives no key and encrypts nothing; its only job is
//! to prove "the owner was physically present and consented to this
//! challenge" — a touch no agent or stray local process can supply.
//!
//! # Flow
//!
//! 1. [`register`] (once): makeCredential under [`APPROVAL_RP_ID`] with user
//!    presence; the credential's public key is persisted non-secret at
//!    `dir/fido2-approval.json`. [`enroll`] writes the same record from a
//!    [`make_user_credential`] whose proof verified, and hands the user
//!    credential back for the key history.
//! 2. [`approve`] (per decision, e.g. minting a pairing ticket):
//!    getAssertion over the domain-separated challenge; the returned
//!    signature is verified against the stored key before an [`Approval`]
//!    is handed back.
//! 3. [`verify`] (pure): the check `approve` runs, reusable by anything that
//!    receives an [`Approval`] later.
//!
//! # What is signed
//!
//! CTAP2 authenticators sign `authData || clientDataHash`. Here
//! `clientDataHash = SHA-256(ADMISSION_DOMAIN || challenge)`, so an approval
//! credential signature can never be replayed as a WebAuthn login, and a
//! different consumer must pick its own domain.
//!
//! # Root acts
//!
//! The same plumbing makes a user credential (`x0k_user_credential`) for the
//! key history and answers a root act with it. [`make_user_credential`] makes
//! a non-resident credential under [`APPROVAL_RP_ID`], asks credProtect
//! level 2, sends the credential ids the key history already holds as the
//! excludeList, and returns it with its credential id, so any device the key
//! is plugged into can ask it. Before it returns, the new credential answers
//! one assertion over a fresh nonce under [`CREDENTIAL_PROOF_DOMAIN`], and
//! that [`CredentialProof`] travels with it, so a credential that cannot
//! answer never reaches the key history. That is two touches;
//! [`make_user_credential_announcing`] calls back between them, so a caller
//! can say what the second one signs before the key asks for it. Its one origin is
//! [`CTAP_ONLY_ORIGIN`], which no web server can hold, so no browser's
//! WebAuthn assertion verifies for it.
//!
//! [`assert_root_act`] asks the key for that id alone (the CTAP2 allowList)
//! over `SHA-256(RootActChallenge::encode())` as the clientDataHash, sends the
//! PIN only when the act needs user verification, and hands back the raw
//! CTAP2 assertion once `verify_root_act` accepts it. [`assert_act_key`]
//! asks the same over an act key's challenge, for a capability grant a
//! per-act key issues. The root-act, act-key, protected-act and
//! credential-proof domains are closed ([`CLOSED_DOMAINS`]): [`approve_with_in`]
//! and [`verify_in`] refuse a domain that is empty, a prefix of one of them or
//! begins with one, before the key is asked, so no approval reads as a root
//! act's, an act key's or a protected act's answer, nor as a credential's
//! proof, and none of those reads as an approval.
//!
//! A touch shows the person nothing about what it approves, so a process
//! with HID access to the key can ask a known credential id for a touch-only
//! act. Registering or revoking a credential therefore takes the PIN.
//!
//! # PIN
//!
//! The PIN is never retried by this crate: a wrong PIN is
//! `Fido2Error::InvalidPin`, and the caller reads
//! [`ApprovalAuthenticator::pin_retries`] and asks the person again. A key
//! whose retries run out is `Fido2Error::PinBlocked`, which only a reset
//! clears, and a reset destroys every credential on the key. ctap-hid-fido2
//! speaks PIN protocol one: its pinAuth is the first 16 bytes of the HMAC,
//! which protocol two does not accept, so the USB seam refuses to send a PIN
//! from a device set to any other protocol.
//!
//! # Trust anchor
//!
//! `fido2-approval.json` IS the trust anchor: whoever can rewrite it can swap
//! in a software key and sign anything. Its integrity is assumed, like the
//! identity directory it lives beside.
//!
//! # Hardware access
//!
//! Hardware calls go through the narrow [`ApprovalAuthenticator`] trait rather
//! than `SecurityKeyBackend`, which is hmac-secret shaped. Desktop implements
//! it for `ctap_hid_fido2::FidoKeyHid` (USB HID); `register`/`approve` are the
//! USB conveniences that open the first device. All calls block until the
//! user touches the key — run them on a blocking thread.
//!
//! # A key two programs share
//!
//! Every program that opens a USB security key reads every report it sends,
//! so the served approver and `x0k auth add-root-key` can hold one key at
//! once. ctap-hid-fido2 (patched, `third-party/patches/ctap-hid-fido2`)
//! reads only its own CTAPHID channel, skipping the other program's
//! reports, and a request the key answers busy, because the other
//! program's transaction holds it, is sent again for
//! `ctap_hid_fido2::CHANNEL_BUSY_RETRY_FOR` (5 s) and then fails as
//! `Fido2Error::KeyBusy`: "another program is using the security key; try
//! again". Whatever the transport takes, an assertion is used only once it
//! verifies over this request's own clientDataHash, rpId hash and
//! credential key: an approval through [`verify_in`], a root act's or act
//! key's answer in [`assert_root_act`] and [`assert_act_key`], and a new
//! credential's proof through [`CredentialProof::verify`]. So another
//! program's assertion can only fail a request, never stand in for its own.
//! A makeCredential answer is taken as the key reports it: its attestation
//! signature over the request is not checked, so the channel check alone
//! keeps another program's new credential from being taken.

use crate::error::Fido2Error;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};
use x0k_user_credential::{
    verify_authenticator_assertion, AdmissionChallenge, AssertionFlags, ActKeyChallenge, CredentialAssertion, CredentialKind, Refusal,
    RootActChallenge, RootActKind, UserCredential, ACT_KEY_DOMAIN, ADMISSION_CHALLENGE_DOMAIN, PROTECTED_ACT_DOMAIN,
    ROOT_ACT_DOMAIN,
};

/// Relying party ID for approval credentials.
///
/// Distinct from `enrollment::RPID` so the two credentials never collide.
/// **Post-ship, do not rename** — the RP id is baked into the credential on
/// the key; changing it orphans every registration.
pub const APPROVAL_RP_ID: &str = "x0k.approval";

/// Domain separation prefix hashed ahead of every approval challenge.
pub const ADMISSION_DOMAIN: &[u8] = b"x0k.admission.v1\0";

/// On-disk format version of `fido2-approval.json`.
pub const APPROVAL_FORMAT_VERSION: u32 = 1;

/// File name of the persisted approval key within its directory.
pub const APPROVAL_FILE: &str = "fido2-approval.json";

/// authenticatorData flag bit: User Present. The check reads it in
/// `x0k_user_credential`; the software authenticator sets it.
#[cfg(any(test, feature = "test-utils"))]
const FLAG_UP: u8 = 0x01;
/// authenticatorData flag bit: User Verified (PIN / biometric).
const FLAG_UV: u8 = 0x04;

/// Preferred COSE algorithm order for new WebAuthn/CTAP2 credential
/// enrollment: ES384 (-35, P-384 interim quantum resistance), EdDSA (-8),
/// ES256 (-7, universal fallback).
pub const PREFERRED_COSE_ALGS: &[i32] = &[-35, -8, -7];

/// Signature algorithm of an approval credential: a user credential's
/// (`x0k_user_credential`), with WebAuthn/COSE serde names.
pub use x0k_user_credential::CredentialAlgorithm as ApprovalAlgorithm;

/// A registered approval credential (non-secret), as persisted on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalKey {
    /// Format version ([`APPROVAL_FORMAT_VERSION`])
    pub version: u32,
    /// Relying party ID the credential is scoped to
    pub rp_id: String,
    /// Credential ID from makeCredential (hex)
    pub credential_id: String,
    /// Credential public key (hex; form per [`ApprovalAlgorithm`])
    pub public_key: String,
    /// Signature algorithm
    pub algorithm: ApprovalAlgorithm,
    /// AAGUID of the authenticator (hex), if it reported one
    #[serde(default)]
    pub aaguid: Option<String>,
    /// When the credential was registered (RFC 3339)
    pub registered_at: String,
}

impl ApprovalKey {
    /// Decoded credential ID bytes.
    pub fn credential_id_bytes(&self) -> Result<Vec<u8>, Fido2Error> {
        hex::decode(&self.credential_id)
            .map_err(|e| Fido2Error::InvalidApprovalKey(format!("credential_id: {}", e)))
    }

    fn public_key_bytes(&self) -> Result<Vec<u8>, Fido2Error> {
        hex::decode(&self.public_key)
            .map_err(|e| Fido2Error::InvalidApprovalKey(format!("public_key: {}", e)))
    }

    /// Check the record is well-formed: known version, decodable credential
    /// ID, and a public key that parses for its algorithm.
    pub fn validate(&self) -> Result<(), Fido2Error> {
        if self.version != APPROVAL_FORMAT_VERSION {
            return Err(Fido2Error::InvalidApprovalKey(format!(
                "unsupported version {}",
                self.version
            )));
        }
        if self.credential_id_bytes()?.is_empty() {
            return Err(Fido2Error::InvalidApprovalKey(
                "empty credential_id".to_string(),
            ));
        }
        let pk = self.public_key_bytes()?;
        let canonical = self
            .algorithm
            .canonical_public_key(&pk)
            .map_err(|e| Fido2Error::InvalidApprovalKey(e.to_string()))?;
        if canonical != pk {
            return Err(Fido2Error::InvalidApprovalKey(
                "public key is not in canonical form".to_string(),
            ));
        }
        Ok(())
    }
}

/// Proof that the owner touched the key for a specific challenge.
///
/// Only ever constructed by [`approve_with`] after [`verify`] succeeded;
/// anyone holding it later can re-check it with [`verify`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    /// Raw authenticatorData returned by getAssertion
    #[serde(with = "hex_bytes")]
    pub authenticator_data: Vec<u8>,
    /// Assertion signature over `authenticator_data || clientDataHash`
    #[serde(with = "hex_bytes")]
    pub signature: Vec<u8>,
    /// The challenge this approval covers (before domain separation)
    #[serde(with = "hex_bytes")]
    pub challenge: Vec<u8>,
}

impl Approval {
    /// The authenticator's signature counter, if authData is well-formed.
    pub fn sign_count(&self) -> Option<u32> {
        let bytes = self.authenticator_data.get(33..37)?;
        Some(u32::from_be_bytes(bytes.try_into().ok()?))
    }

    /// Whether the authenticator also verified the user (PIN / biometric).
    pub fn user_verified(&self) -> bool {
        self.authenticator_data
            .get(32)
            .is_some_and(|f| f & FLAG_UV != 0)
    }
}

/// A freshly created credential, as reported by an authenticator.
#[derive(Debug, Clone)]
pub struct NewCredential {
    /// Raw credential ID
    pub credential_id: Vec<u8>,
    /// Public key bytes (form per `algorithm`)
    pub public_key: Vec<u8>,
    /// Signature algorithm of the credential
    pub algorithm: ApprovalAlgorithm,
    /// AAGUID, if reported
    pub aaguid: Option<Vec<u8>>,
    /// The credProtect level the authenticator reported; `None` when it
    /// reported none, as a key without the extension does.
    pub cred_protect: Option<u8>,
}

/// What a makeCredential asks of the key. Its Debug prints whether a PIN
/// was given, never the PIN.
#[derive(Clone, Copy)]
pub struct CredentialRequest<'a> {
    pub rp_id: &'a str,
    /// The bytes whose SHA-256 is the clientDataHash.
    pub client_data: &'a [u8],
    /// The user entity id: random per credential, so no two share one.
    pub user_id: &'a [u8],
    /// Credential ids the key must not already hold (the excludeList).
    pub exclude: &'a [Vec<u8>],
    pub pin: Option<&'a str>,
}

impl std::fmt::Debug for CredentialRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialRequest")
            .field("rp_id", &self.rp_id)
            .field("client_data", &self.client_data)
            .field("user_id", &self.user_id)
            .field("exclude", &self.exclude)
            .field("pin", &self.pin.map(Pin))
            .finish()
    }
}

/// A raw assertion, as reported by an authenticator.
#[derive(Debug, Clone)]
pub struct AssertionData {
    /// Raw authenticatorData
    pub authenticator_data: Vec<u8>,
    /// Signature over `authenticator_data || SHA-256(client_data)`
    pub signature: Vec<u8>,
}

/// The CTAP2 operations an approval credential needs.
///
/// `client_data` is the byte string whose SHA-256 is the CTAP2
/// clientDataHash (ctap-hid-fido2 hashes it; a software authenticator must
/// too). Both credential calls require user presence and block until the
/// touch.
pub trait ApprovalAuthenticator {
    /// makeCredential with user presence: non-resident, asking credProtect
    /// level 2 (user verification optional with a credential id list).
    fn make_credential(&self, request: &CredentialRequest<'_>) -> Result<NewCredential, Fido2Error>;

    /// getAssertion for `credential_id` under `rp_id` with user presence.
    fn get_assertion(
        &self,
        rp_id: &str,
        client_data: &[u8],
        credential_id: &[u8],
        pin: Option<&str>,
    ) -> Result<AssertionData, Fido2Error>;

    /// The wrong PINs the key still accepts before it blocks. Read it before
    /// an act that sends the PIN, to show the person; nothing here retries a
    /// PIN on its own.
    fn pin_retries(&self) -> Result<u32, Fido2Error>;
}

/// Path of the approval key file within `dir`.
pub fn approval_path(dir: &Path) -> PathBuf {
    dir.join(APPROVAL_FILE)
}

/// Whether an approval key is registered in `dir`.
pub fn is_registered(dir: &Path) -> bool {
    approval_path(dir).exists()
}

/// Load and validate the approval key registered in `dir`.
pub fn load(dir: &Path) -> Result<ApprovalKey, Fido2Error> {
    let path = approval_path(dir);
    let json = match std::fs::read_to_string(&path) {
        Ok(json) => json,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(Fido2Error::NotRegistered)
        }
        Err(e) => return Err(e.into()),
    };
    let key: ApprovalKey =
        serde_json::from_str(&json).map_err(|e| Fido2Error::InvalidApprovalKey(e.to_string()))?;
    key.validate()?;
    debug!(path = %path.display(), algorithm = ?key.algorithm, "fido2.approval.loaded");
    Ok(key)
}

/// Write `key` to `dir` under a file name of this write's own (the process
/// id and a random number), then publish it. With `replace` it is renamed
/// over the record. Without, it is linked in only where no record is, so of
/// two writers racing, in this process or another, the second is refused
/// (`Fido2Error::AlreadyRegistered`) and the first record stands. Either
/// way a reader sees a whole record or none.
fn save(dir: &Path, key: &ApprovalKey, replace: bool) -> Result<(), Fido2Error> {
    std::fs::create_dir_all(dir)?;
    let json = serde_json::to_string_pretty(key)
        .map_err(|e| Fido2Error::InvalidApprovalKey(format!("serialization failed: {}", e)))?;
    let path = approval_path(dir);
    let tmp = dir.join(format!("{APPROVAL_FILE}.{}.{:016x}.tmp", std::process::id(), rand::random::<u64>()));
    let published = std::fs::write(&tmp, json).and_then(|()| {
        if replace {
            std::fs::rename(&tmp, &path)
        } else {
            std::fs::hard_link(&tmp, &path)
        }
    });
    if !replace || published.is_err() {
        match std::fs::remove_file(&tmp) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                warn!(path = %tmp.display(), %error, "fido2.approval.write_file_left");
            }
            _ => {}
        }
    }
    match published {
        Err(error) if !replace && error.kind() == std::io::ErrorKind::AlreadyExists => {
            Err(Fido2Error::AlreadyRegistered(path))
        }
        Err(error) => Err(error.into()),
        Ok(()) => Ok(()),
    }
}

/// The domain the approver's presence-key registration is touched under,
/// apart from [`ADMISSION_DOMAIN`], so a registration's assertion never
/// reads as an admission's, nor an admission's as a registration's.
pub const PRESENCE_KEY_DOMAIN: &[u8] = b"x0k.approver-presence-key.v1\0";

/// The domain the app that holds the root asks the owner's assertion under
/// to certify a paired machine (`x0k_computer::pair`), apart from every
/// other approval, so no other approval's assertion reads as one that
/// certifies a machine, nor that one's as any other.
pub const PAIRING_DOMAIN: &[u8] = b"x0k.pair-certify.v1\0";

/// The domain the person's touch is asked under where x0kd holds the
/// operating root and signs a root act's exact bytes itself, once the touch
/// verifies against the approval credential registered beside its identity
/// (`implementation:approver/root-kinds`, "Where x0kd holds the root"). No
/// other approval's assertion reads as one, nor one as any other.
pub const ROOT_SIGN_DOMAIN: &[u8] = b"x0k.root-sign.v1\0";

/// The challenge the touch under [`ROOT_SIGN_DOMAIN`] covers:
/// SHA-256(`bytes` ‖ `request_id`), where `bytes` are exactly the bytes the
/// operating root will sign and `request_id` is the id of the request the
/// touch answers. The approver asks it, and x0kd recomputes it from the
/// bytes it is about to sign, so a touch for one act signs no other.
pub fn root_sign_challenge(bytes: &[u8], request_id: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.update(request_id);
    hasher.finalize().into()
}

/// The bytes whose SHA-256 is the clientDataHash for `challenge`.
pub fn client_data(challenge: &[u8]) -> Vec<u8> {
    client_data_in(ADMISSION_DOMAIN, challenge)
}

/// The bytes whose SHA-256 is the clientDataHash for `challenge` under `domain`.
pub fn client_data_in(domain: &[u8], challenge: &[u8]) -> Vec<u8> {
    let mut data = Vec::with_capacity(domain.len() + challenge.len());
    data.extend_from_slice(domain);
    data.extend_from_slice(challenge);
    data
}

/// Register a new approval credential on `auth` and persist it in `dir`.
///
/// Refuses to overwrite an existing registration unless `replace` — checked
/// before the authenticator is touched, and again as the record is written,
/// which without `replace` links it in only where none is. With `replace`
/// one touch of the new key replaces the record. `pin` is needed only if the key
/// demands one (`Fido2Error::PinRequired` otherwise).
pub fn register_with(
    auth: &dyn ApprovalAuthenticator,
    dir: &Path,
    pin: Option<&str>,
    replace: bool,
) -> Result<ApprovalKey, Fido2Error> {
    let path = approval_path(dir);
    if path.exists() && !replace {
        return Err(Fido2Error::AlreadyRegistered(path));
    }

    info!(rp_id = APPROVAL_RP_ID, replace, "fido2.approval.register_started");
    let cred = make_fresh(auth, &[], pin)?;

    let key = ApprovalKey {
        version: APPROVAL_FORMAT_VERSION,
        rp_id: APPROVAL_RP_ID.to_string(),
        credential_id: hex::encode(&cred.credential_id),
        public_key: hex::encode(&cred.public_key),
        algorithm: cred.algorithm,
        aaguid: cred.aaguid.as_deref().map(hex::encode),
        registered_at: chrono::Utc::now().to_rfc3339(),
    };
    key.validate()?;
    save(dir, &key, replace)?;

    info!(
        path = %path.display(),
        algorithm = ?key.algorithm,
        aaguid = key.aaguid.as_deref().unwrap_or(""),
        "fido2.approval.registered"
    );
    Ok(key)
}

/// Ask the owner to approve `challenge` on `auth`, verifying the result.
///
/// Returns an [`Approval`] only if its signature verifies against the key
/// registered in `dir`; a non-verifying assertion is
/// `Fido2Error::VerificationFailed`, never an approval.
pub fn approve_with(
    auth: &dyn ApprovalAuthenticator,
    dir: &Path,
    challenge: &[u8],
    pin: Option<&str>,
) -> Result<Approval, Fido2Error> {
    approve_with_in(auth, dir, ADMISSION_DOMAIN, challenge, pin)
}

/// [`approve_with`] under `domain` in place of [`ADMISSION_DOMAIN`]. Refuses
/// a closed domain ([`CLOSED_DOMAINS`]) before the key is asked.
pub fn approve_with_in(
    auth: &dyn ApprovalAuthenticator,
    dir: &Path,
    domain: &[u8],
    challenge: &[u8],
    pin: Option<&str>,
) -> Result<Approval, Fido2Error> {
    open_domain(domain)?;
    let key = load(dir)?;
    let credential_id = key.credential_id_bytes()?;

    info!(
        rp_id = %key.rp_id,
        challenge_len = challenge.len(),
        "fido2.approval.requested"
    );
    let assertion = auth.get_assertion(&key.rp_id, &client_data_in(domain, challenge), &credential_id, pin)?;

    let approval = Approval {
        authenticator_data: assertion.authenticator_data,
        signature: assertion.signature,
        challenge: challenge.to_vec(),
    };
    if let Err(e) = verify_in(&key, domain, challenge, &approval) {
        warn!(error = %e, "fido2.approval.verification_failed");
        return Err(e);
    }

    info!(
        sign_count = approval.sign_count().unwrap_or(0),
        user_verified = approval.user_verified(),
        "fido2.approval.granted"
    );
    Ok(approval)
}

/// Verify that `approval` is the registered key's user-present signature
/// over `challenge`.
///
/// Checks, in order: the approval names this challenge; authData is
/// well-formed, scoped to `key.rp_id`, and has the User Present flag; the
/// signature verifies over `authData || SHA-256(ADMISSION_DOMAIN || challenge)`.
/// All but the first are `x0k_user_credential::verify_authenticator_assertion`,
/// the check a root act's raw CTAP2 assertion also runs.
pub fn verify(key: &ApprovalKey, challenge: &[u8], approval: &Approval) -> Result<(), Fido2Error> {
    verify_in(key, ADMISSION_DOMAIN, challenge, approval)
}

/// [`verify`] under `domain` in place of [`ADMISSION_DOMAIN`]; a closed
/// domain never verifies.
pub fn verify_in(key: &ApprovalKey, domain: &[u8], challenge: &[u8], approval: &Approval) -> Result<(), Fido2Error> {
    open_domain(domain)?;
    if approval.challenge != challenge {
        return Err(Fido2Error::VerificationFailed("approval covers a different challenge".to_string()));
    }
    let pk = key.public_key_bytes()?;
    let client_data_hash: [u8; 32] = Sha256::digest(client_data_in(domain, challenge)).into();
    verify_authenticator_assertion(
        &key.rp_id,
        key.algorithm,
        &pk,
        &client_data_hash,
        &approval.authenticator_data,
        &approval.signature,
    )
    .map(|_flags| ())
    .map_err(|refusal| match refusal {
        Refusal::PublicKey => Fido2Error::InvalidApprovalKey(format!("{:?} key: {}", key.algorithm, refusal)),
        other => Fido2Error::VerificationFailed(other.to_string()),
    })
}

/// makeCredential under [`APPROVAL_RP_ID`] over a fresh nonce, with a fresh
/// random user entity id. Registration is trust-on-first-use, so the
/// makeCredential challenge only needs to be fresh. The credential is
/// non-resident: the key keeps nothing, and answers only a request that
/// names its credential id.
fn make_fresh(auth: &dyn ApprovalAuthenticator, exclude: &[Vec<u8>], pin: Option<&str>) -> Result<NewCredential, Fido2Error> {
    let nonce: [u8; 32] = rand::random();
    let user_id: [u8; USER_ID_LEN] = rand::random();
    auth.make_credential(&CredentialRequest { rp_id: APPROVAL_RP_ID, client_data: &nonce, user_id: &user_id, exclude, pin })
}

/// The length of the random user entity id each makeCredential sends.
pub const USER_ID_LEN: usize = 32;

/// The credProtect level asked of every credential made here: user
/// verification optional with a credential id list.
pub const CRED_PROTECT_LEVEL: u8 = 2;

/// The one origin a user credential made here lists. It is no web origin, so
/// no browser's WebAuthn client data names it.
pub const CTAP_ONLY_ORIGIN: &str = "urn:x0k:ctap-only";

/// The domain a new credential's proof assertion is signed under.
pub const CREDENTIAL_PROOF_DOMAIN: &[u8] = b"x0k.credential-proof.v1\0";

/// A new credential's assertion over a fresh nonce, under
/// [`CREDENTIAL_PROOF_DOMAIN`]: it shows the key holds the credential's
/// private key and answers for its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialProof {
    pub nonce: [u8; 32],
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

impl CredentialProof {
    /// Whether this is `credential`'s user-present assertion over the nonce.
    pub fn verify(&self, credential: &UserCredential) -> Result<AssertionFlags, Refusal> {
        let CredentialKind::Webauthn { rp_id, .. } = credential.kind() else {
            return Err(Refusal::Format { kind: credential.kind().name(), algorithm: credential.algorithm(), format: "ctap2" });
        };
        let client_data_hash: [u8; 32] = Sha256::digest(client_data_in(CREDENTIAL_PROOF_DOMAIN, &self.nonce)).into();
        verify_authenticator_assertion(
            rp_id,
            credential.algorithm(),
            credential.public_key(),
            &client_data_hash,
            &self.authenticator_data,
            &self.signature,
        )
    }
}

/// A user credential a security key made, with the proof that it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MadeCredential {
    pub credential: UserCredential,
    pub proof: CredentialProof,
    /// The credProtect level the key reported: [`CRED_PROTECT_LEVEL`], or
    /// `None` for a key without the extension.
    pub cred_protect: Option<u8>,
}

/// Make a user credential on `auth` for the key history to register: a
/// WebAuthn credential under [`APPROVAL_RP_ID`] with its credential id and
/// the one origin [`CTAP_ONLY_ORIGIN`], ES256 or EdDSA as the key offers.
///
/// `held` are the credential ids the key history already holds, sent as the
/// excludeList: a key that holds one answers `Fido2Error::CredentialExcluded`.
/// A key that reports a credProtect level other than [`CRED_PROTECT_LEVEL`]
/// is refused; one that reports none is taken, and says so in the result.
/// The new credential then answers one touch over a fresh nonce, and is
/// returned only if that [`CredentialProof`] verifies. Writes nothing to
/// disk; the key history carries it to every device. `pin` is needed only if
/// the key demands one. A key with no PIN yet still answers acts that need
/// user verification once its PIN is set.
pub fn make_user_credential(
    auth: &dyn ApprovalAuthenticator,
    held: &[Vec<u8>],
    pin: Option<&str>,
) -> Result<MadeCredential, Fido2Error> {
    make_user_credential_announcing(auth, held, pin, &mut || Ok(()))
}

/// [`make_user_credential`], calling `before_proof` once the credential is
/// made and before the key is asked for the proof touch, so the caller can
/// tell the person what that touch signs. The key is not asked when
/// `before_proof` fails.
pub fn make_user_credential_announcing(
    auth: &dyn ApprovalAuthenticator,
    held: &[Vec<u8>],
    pin: Option<&str>,
    before_proof: &mut dyn FnMut() -> std::io::Result<()>,
) -> Result<MadeCredential, Fido2Error> {
    info!(rp_id = APPROVAL_RP_ID, held = held.len(), "fido2.user_credential.make_started");
    let cred = make_fresh(auth, held, pin)?;
    if let Some(level) = cred.cred_protect.filter(|level| *level != CRED_PROTECT_LEVEL) {
        return Err(Fido2Error::CredProtect(level));
    }
    let kind = CredentialKind::Webauthn {
        rp_id: APPROVAL_RP_ID.to_string(),
        credential_id: cred.credential_id.clone(),
        origins: vec![CTAP_ONLY_ORIGIN.to_string()],
    };
    let credential = UserCredential::new(kind, cred.algorithm, &cred.public_key)?;

    before_proof()?;
    let nonce: [u8; 32] = rand::random();
    let signed = auth.get_assertion(APPROVAL_RP_ID, &client_data_in(CREDENTIAL_PROOF_DOMAIN, &nonce), &cred.credential_id, None)?;
    let proof = CredentialProof { nonce, authenticator_data: signed.authenticator_data, signature: signed.signature };
    proof.verify(&credential).inspect_err(|refusal| {
        warn!(error = %refusal, "fido2.user_credential.proof_failed");
    })?;
    info!(algorithm = ?credential.algorithm(), cred_protect = ?cred.cred_protect, "fido2.user_credential.made");
    Ok(MadeCredential { credential, proof, cred_protect: cred.cred_protect })
}

/// Enroll the owner's approval credential on `auth` in `dir`: one
/// [`make_user_credential`], whose makeCredential and proof touch must both
/// succeed, and only then the record [`load`] reads, the one
/// [`register_with`] writes, naming that credential. So the approval record
/// and the user credential the key history registers are one credential.
///
/// Refused before the key is asked when `dir` holds a registration, and
/// refused unwritten when one appeared while the key waited for its
/// touches: the record is linked in only where none is, never over one. `pin` is needed only if the key demands one
/// (`Fido2Error::PinRequired` otherwise). The record names no AAGUID.
pub fn enroll_with(auth: &dyn ApprovalAuthenticator, dir: &Path, pin: Option<&str>) -> Result<MadeCredential, Fido2Error> {
    let path = approval_path(dir);
    if path.exists() {
        return Err(Fido2Error::AlreadyRegistered(path));
    }
    info!(rp_id = APPROVAL_RP_ID, "fido2.approval.enroll_started");
    let made = make_user_credential(auth, &[], pin)?;
    let CredentialKind::Webauthn { rp_id, credential_id, .. } = made.credential.kind() else {
        return Err(Fido2Error::NotSecurityKey(made.credential.kind().name()));
    };
    let key = ApprovalKey {
        version: APPROVAL_FORMAT_VERSION,
        rp_id: rp_id.clone(),
        credential_id: hex::encode(credential_id),
        public_key: hex::encode(made.credential.public_key()),
        algorithm: made.credential.algorithm(),
        aaguid: None,
        registered_at: chrono::Utc::now().to_rfc3339(),
    };
    key.validate()?;
    if let Err(error) = save(dir, &key, false) {
        if matches!(error, Fido2Error::AlreadyRegistered(_)) {
            warn!(path = %path.display(), "fido2.approval.enroll_raced");
        }
        return Err(error);
    }
    info!(path = %path.display(), algorithm = ?key.algorithm, "fido2.approval.enrolled");
    Ok(made)
}

/// The key's PIN, as the person typed it for one act. Its Debug prints no
/// digits, so no log line or error carries it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Pin<'a>(&'a str);

impl<'a> Pin<'a> {
    pub fn new(pin: &'a str) -> Self {
        Self(pin)
    }
}

impl std::fmt::Debug for Pin<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Pin(..)")
    }
}

/// A security key's answer to one root act, already checked against the
/// credential, and what its flags said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootActAssertion {
    /// The raw CTAP2 assertion, as `verify_root_act` reads it.
    pub assertion: CredentialAssertion,
    pub flags: AssertionFlags,
    /// The signature counter the authenticator data reports. Nothing
    /// compares it yet.
    pub sign_count: u32,
}

/// Ask the security key behind `credential` to answer `challenge`.
///
/// Names only the credential's id (an allowList of one), so a key that does
/// not hold it answers `Fido2Error::NoCredential`. The clientDataHash is the
/// SHA-256 of the challenge's encoding, as the raw CTAP2 format signs.
///
/// The challenge's kind says whether the act needs user verification
/// (`architecture:identity` §5): registering or revoking a credential does,
/// so the key is asked with `pin` once and the answer counts only with its
/// user-verified flag set; with no `pin` it is `Fido2Error::ActNeedsPin`
/// before the key is asked. Any other act takes a touch: no PIN is sent,
/// and a `pin` supplied is not used. A wrong PIN is not retried. The answer
/// is returned only once `verify_root_act` accepts it.
pub fn assert_root_act(
    auth: &dyn ApprovalAuthenticator,
    credential: &UserCredential,
    challenge: &RootActChallenge,
    pin: Option<Pin<'_>>,
) -> Result<RootActAssertion, Fido2Error> {
    assert_encoded(auth, credential, challenge.kind, &challenge.encode(), pin)
}

/// Ask the security key behind `credential` to certify the act key
/// `challenge` names, as [`assert_root_act`] asks for a root act: the same
/// allowList of one, the SHA-256 of the act-key challenge's encoding as the
/// clientDataHash, and the PIN only when the act's kind needs user
/// verification. The answer is returned only once it verifies over that
/// encoding.
pub fn assert_act_key(
    auth: &dyn ApprovalAuthenticator,
    credential: &UserCredential,
    challenge: &ActKeyChallenge,
    pin: Option<Pin<'_>>,
) -> Result<RootActAssertion, Fido2Error> {
    assert_encoded(auth, credential, challenge.act.kind, &challenge.encode(), pin)
}

/// Ask the security key behind `credential` to answer the admission
/// `challenge` names, as [`assert_root_act`] asks for a root act: the
/// SHA-256 of the admission challenge's encoding as the clientDataHash, a
/// touch and no PIN, since an admission is device certification. The answer
/// is returned only once it verifies over that encoding.
pub fn assert_admission(
    auth: &dyn ApprovalAuthenticator,
    credential: &UserCredential,
    challenge: &AdmissionChallenge,
    pin: Option<Pin<'_>>,
) -> Result<RootActAssertion, Fido2Error> {
    assert_encoded(auth, credential, RootActKind::DeviceCertificate, &challenge.encode(), pin)
}

/// The security key's answer to the challenge whose encoding is `encoded`,
/// for an act of `kind`: asked with `pin` only when `kind` needs user
/// verification, and returned only once it verifies against `credential`
/// and shows user verification where `kind` needs it.
fn assert_encoded(
    auth: &dyn ApprovalAuthenticator,
    credential: &UserCredential,
    kind: RootActKind,
    encoded: &[u8],
    pin: Option<Pin<'_>>,
) -> Result<RootActAssertion, Fido2Error> {
    let CredentialKind::Webauthn { rp_id, credential_id, .. } = credential.kind() else {
        return Err(Fido2Error::NotSecurityKey(credential.kind().name()));
    };
    let needs_verification = kind.needs_user_verification();
    let pin = match (needs_verification, pin) {
        (true, Some(pin)) => Some(pin.0),
        (true, None) => return Err(Fido2Error::ActNeedsPin(kind.name())),
        (false, _) => None,
    };
    info!(rp_id = %rp_id, kind = kind.name(), needs_verification, "fido2.root_act.requested");
    let signed = auth.get_assertion(rp_id, encoded, credential_id, pin)?;
    let sign_count = sign_count_of(&signed.authenticator_data);
    let client_data_hash: [u8; 32] = Sha256::digest(encoded).into();
    let flags = verify_authenticator_assertion(
        rp_id,
        credential.algorithm(),
        credential.public_key(),
        &client_data_hash,
        &signed.authenticator_data,
        &signed.signature,
    )
    .inspect_err(|refusal| {
        warn!(error = %refusal, "fido2.root_act.verification_failed");
    })?;
    if needs_verification && flags.user_verified != Some(true) {
        warn!("fido2.root_act.user_not_verified");
        return Err(Fido2Error::UserNotVerified);
    }
    info!(user_verified = ?flags.user_verified, sign_count, "fido2.root_act.answered");
    let assertion = CredentialAssertion::Ctap2 { authenticator_data: signed.authenticator_data, signature: signed.signature };
    Ok(RootActAssertion { assertion, flags, sign_count })
}

/// The signature counter in authenticator data (bytes 33..37, big-endian);
/// 0 for data too short to hold one, which the verifier refuses anyway.
fn sign_count_of(authenticator_data: &[u8]) -> u32 {
    authenticator_data.get(33..37).and_then(|bytes| bytes.try_into().ok()).map_or(0, u32::from_be_bytes)
}

/// The domains no approval may sign under: every domain a verifier takes a
/// user credential's CTAP2 assertion under, other than an approval's own —
/// a root act's, an act key's, a protected act's, an admission's and a new
/// credential's proof. The census (`approval/census.rs`) holds every domain
/// constant of the credential, ucan and approver crates to this list or to a
/// named open one, and every verifier of a credential's assertion to a
/// domain on it.
pub const CLOSED_DOMAINS: [&[u8]; 5] =
    [ROOT_ACT_DOMAIN, ACT_KEY_DOMAIN, PROTECTED_ACT_DOMAIN, ADMISSION_CHALLENGE_DOMAIN, CREDENTIAL_PROOF_DOMAIN];

/// Refuse an approval domain that is empty, a prefix of a closed domain, or
/// begins with one.
fn open_domain(domain: &[u8]) -> Result<(), Fido2Error> {
    let closed = CLOSED_DOMAINS.iter().any(|closed| closed.starts_with(domain) || domain.starts_with(closed));
    if domain.is_empty() || closed {
        return Err(Fido2Error::ClosedDomain);
    }
    Ok(())
}

/// Map a ctap-hid-fido2 error onto the crate's busy, PIN and credential
/// variants where possible.
#[cfg(not(target_os = "ios"))]
fn map_ctap_error(op: &str, e: anyhow::Error) -> Fido2Error {
    let msg = format!("{:#}", e);
    if crate::error::is_key_busy(&e) {
        Fido2Error::KeyBusy
    } else if msg.contains("CTAP2_ERR_PIN_REQUIRED") || msg.contains("CTAP2_ERR_PUAT_REQUIRED") {
        Fido2Error::PinRequired
    } else if msg.contains("CTAP2_ERR_PIN_INVALID") {
        Fido2Error::InvalidPin
    } else if msg.contains("CTAP2_ERR_PIN_NOT_SET") {
        Fido2Error::PinNotSet
    } else if msg.contains("CTAP2_ERR_PIN_BLOCKED") {
        Fido2Error::PinBlocked
    } else if msg.contains("CTAP2_ERR_PIN_AUTH_BLOCKED") {
        Fido2Error::PinAuthBlocked
    } else if msg.contains("CTAP2_ERR_NO_CREDENTIALS") {
        Fido2Error::NoCredential
    } else if msg.contains("CTAP2_ERR_CREDENTIAL_EXCLUDED") {
        Fido2Error::CredentialExcluded
    } else {
        Fido2Error::from_ctap(op, &e)
    }
}

/// Refuse to send a PIN from a device set to a PIN protocol other than one:
/// ctap-hid-fido2's pinAuth is the first 16 bytes of the HMAC, protocol
/// one's, and protocol two needs all 32.
#[cfg(not(target_os = "ios"))]
fn pin_protocol_one(device: &ctap_hid_fido2::FidoKeyHid, pin: Option<&str>) -> Result<(), Fido2Error> {
    if pin.is_some() && device.pin_protocol_version != 1 {
        return Err(Fido2Error::PinProtocol(device.pin_protocol_version));
    }
    Ok(())
}

#[cfg(not(target_os = "ios"))]
impl ApprovalAuthenticator for ctap_hid_fido2::FidoKeyHid {
    fn make_credential(&self, request: &CredentialRequest<'_>) -> Result<NewCredential, Fido2Error> {
        use ctap_hid_fido2::fidokey::credential_management::credential_management_params::CredentialProtectionPolicy;
        use ctap_hid_fido2::fidokey::make_credential::{
            CredentialSupportedKeyType, Extension as Mext, MakeCredentialArgsBuilder,
        };
        use ctap_hid_fido2::public_key::PublicKeyType;
        use ctap_hid_fido2::public_key_credential_user_entity::PublicKeyCredentialUserEntity;

        let CredentialRequest { rp_id, client_data, user_id, exclude, pin } = *request;
        pin_protocol_one(self, pin)?;
        let user = PublicKeyCredentialUserEntity::new(Some(user_id), None, None);
        let cred_protect = Mext::CredProtect(Some(CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList));
        // Preference order: Ed25519 (-8) ahead of ES256 (-7); ctap-hid-fido2 3.5
        // does not yet expose ES384 (-35), which sits first in PREFERRED_COSE_ALGS
        // for WebAuthn/platform callers.
        let mut builder = MakeCredentialArgsBuilder::new(rp_id, client_data)
            .key_type(CredentialSupportedKeyType::Ed25519)
            .key_type(CredentialSupportedKeyType::Ecdsa256)
            .user_entity(&user)
            .extensions(&[cred_protect]);
        for credential_id in exclude {
            builder = builder.exclude_authenticator(credential_id);
        }
        builder = match pin {
            Some(p) => builder.pin(p),
            None => builder.without_pin_and_uv(),
        };

        debug!(rp_id, with_pin = pin.is_some(), excluded = exclude.len(), "fido2.approval.make_credential");
        let att = self
            .make_credential_with_args(&builder.build())
            .map_err(|e| map_ctap_error("make_credential", e))?;

        if !att.flags.user_present_result {
            return Err(Fido2Error::Ctap2(
                "make_credential returned without user presence".to_string(),
            ));
        }
        let algorithm = match att.credential_publickey.key_type {
            PublicKeyType::Ecdsa256 => ApprovalAlgorithm::Es256,
            PublicKeyType::Ed25519 => ApprovalAlgorithm::EdDsa,
            PublicKeyType::Unknown => {
                return Err(Fido2Error::UnsupportedAlgorithm(
                    "authenticator returned an unknown credential key type".to_string(),
                ))
            }
        };

        let cred_protect = att.extensions.iter().find_map(|extension| match extension {
            Mext::CredProtect(Some(policy)) => Some(*policy as u8),
            _ => None,
        });

        Ok(NewCredential {
            credential_id: att.credential_descriptor.id.clone(),
            public_key: att.credential_publickey.der.clone(),
            algorithm,
            aaguid: Some(att.aaguid.clone()).filter(|a| !a.is_empty()),
            cred_protect,
        })
    }

    fn get_assertion(
        &self,
        rp_id: &str,
        client_data: &[u8],
        credential_id: &[u8],
        pin: Option<&str>,
    ) -> Result<AssertionData, Fido2Error> {
        use ctap_hid_fido2::fidokey::get_assertion::GetAssertionArgsBuilder;

        pin_protocol_one(self, pin)?;
        // ctap-hid-fido2 always sends up=true for getAssertion.
        let mut builder =
            GetAssertionArgsBuilder::new(rp_id, client_data).credential_id(credential_id);
        builder = match pin {
            Some(p) => builder.pin(p),
            None => builder.without_pin_and_uv(),
        };

        debug!(rp_id, with_pin = pin.is_some(), "fido2.approval.get_assertion");
        let assertions = self
            .get_assertion_with_args(&builder.build())
            .map_err(|e| map_ctap_error("get_assertion", e))?;
        let assertion = assertions
            .into_iter()
            .next()
            .ok_or_else(|| Fido2Error::Ctap2("No assertion returned".to_string()))?;

        Ok(AssertionData {
            authenticator_data: assertion.auth_data,
            signature: assertion.signature,
        })
    }

    fn pin_retries(&self) -> Result<u32, Fido2Error> {
        let retries = self.get_pin_retries().map_err(|e| map_ctap_error("pin_retries", e))?;
        Ok(u32::try_from(retries).unwrap_or(0))
    }
}

/// Register an approval credential on the first connected USB FIDO2 key.
///
/// Blocks until the key is touched. See [`register_with`].
#[cfg(not(target_os = "ios"))]
pub fn register(dir: &Path, pin: Option<&str>, replace: bool) -> Result<ApprovalKey, Fido2Error> {
    if approval_path(dir).exists() && !replace {
        return Err(Fido2Error::AlreadyRegistered(approval_path(dir)));
    }
    let device = crate::device::open_device()?;
    register_with(&device, dir, pin, replace)
}

/// Enroll an approval credential from the first connected USB FIDO2 key.
///
/// Blocks until the key is touched, twice. See [`enroll_with`].
#[cfg(not(target_os = "ios"))]
pub fn enroll(dir: &Path, pin: Option<&str>) -> Result<MadeCredential, Fido2Error> {
    if approval_path(dir).exists() {
        return Err(Fido2Error::AlreadyRegistered(approval_path(dir)));
    }
    let device = crate::device::open_device()?;
    enroll_with(&device, dir, pin)
}

/// Ask the owner to approve `challenge` on the first connected USB FIDO2 key.
///
/// Blocks until the key is touched. See [`approve_with`].
#[cfg(not(target_os = "ios"))]
pub fn approve(dir: &Path, challenge: &[u8], pin: Option<&str>) -> Result<Approval, Fido2Error> {
    approve_in(dir, ADMISSION_DOMAIN, challenge, pin)
}

/// [`approve`] under `domain` in place of [`ADMISSION_DOMAIN`].
#[cfg(not(target_os = "ios"))]
pub fn approve_in(dir: &Path, domain: &[u8], challenge: &[u8], pin: Option<&str>) -> Result<Approval, Fido2Error> {
    // Fail on a closed domain or a missing registration before opening the
    // device.
    open_domain(domain)?;
    load(dir)?;
    let device = crate::device::open_device()?;
    approve_with_in(&device, dir, domain, challenge, pin)
}

#[cfg(any(test, feature = "test-utils"))]
pub mod soft;

#[cfg(all(test, feature = "x0k-integration"))]
mod census;

/// Hex (de)serialization for byte fields.
mod hex_bytes {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::soft::{assertion, auth_data, SoftAuthenticator, SoftKey};
    use super::*;
    use x0k_user_credential::{verify_protected_act, ProtectedActChallenge, ProtectedActKind};

    fn approval_over(key: &SoftKey, flags: u8, challenge: &[u8]) -> Approval {
        let a = assertion(key, auth_data(APPROVAL_RP_ID, flags, 1), &client_data(challenge));
        Approval {
            authenticator_data: a.authenticator_data,
            signature: a.signature,
            challenge: challenge.to_vec(),
        }
    }

    fn assert_verification_failed(result: Result<(), Fido2Error>) {
        match result {
            Err(Fido2Error::VerificationFailed(_)) => {}
            other => panic!("expected VerificationFailed, got {:?}", other),
        }
    }

    #[test]
    fn es256_valid_signature_verifies() {
        let key = SoftKey::es256();
        let approval = approval_over(&key, FLAG_UP, b"ticket-1");
        verify(&key.approval_key(), b"ticket-1", &approval).unwrap();
    }

    #[test]
    fn eddsa_valid_signature_verifies() {
        let key = SoftKey::eddsa();
        let approval = approval_over(&key, FLAG_UP | FLAG_UV, b"ticket-1");
        verify(&key.approval_key(), b"ticket-1", &approval).unwrap();
        assert!(approval.user_verified());
        assert_eq!(approval.sign_count(), Some(1));
    }

    #[test]
    fn signature_over_different_challenge_fails() {
        for key in [SoftKey::es256(), SoftKey::eddsa()] {
            let mut approval = approval_over(&key, FLAG_UP, b"ticket-1");
            // Relabelled to the challenge the verifier expects.
            approval.challenge = b"ticket-2".to_vec();
            assert_verification_failed(verify(&key.approval_key(), b"ticket-2", &approval));
        }
    }

    #[test]
    fn approval_for_other_challenge_is_rejected() {
        let key = SoftKey::es256();
        let approval = approval_over(&key, FLAG_UP, b"ticket-1");
        assert_verification_failed(verify(&key.approval_key(), b"ticket-2", &approval));
    }

    #[test]
    fn an_assertion_under_the_presence_key_domain_is_no_admission_and_back() {
        for key in [SoftKey::es256(), SoftKey::eddsa()] {
            let a = assertion(&key, auth_data(APPROVAL_RP_ID, FLAG_UP, 1), &client_data_in(PRESENCE_KEY_DOMAIN, b"key-1"));
            let presence = Approval { authenticator_data: a.authenticator_data, signature: a.signature, challenge: b"key-1".to_vec() };
            verify_in(&key.approval_key(), PRESENCE_KEY_DOMAIN, b"key-1", &presence).unwrap();
            assert_verification_failed(verify(&key.approval_key(), b"key-1", &presence));
            let admission = approval_over(&key, FLAG_UP, b"key-1");
            assert_verification_failed(verify_in(&key.approval_key(), PRESENCE_KEY_DOMAIN, b"key-1", &admission));
        }
    }

    #[test]
    fn signature_without_domain_separation_fails() {
        let key = SoftKey::es256();
        let a = assertion(&key, auth_data(APPROVAL_RP_ID, FLAG_UP, 1), b"ticket-1");
        let approval = Approval {
            authenticator_data: a.authenticator_data,
            signature: a.signature,
            challenge: b"ticket-1".to_vec(),
        };
        assert_verification_failed(verify(&key.approval_key(), b"ticket-1", &approval));
    }

    #[test]
    fn signature_by_different_key_fails() {
        for (signer, registered) in [
            (SoftKey::es256(), SoftKey::es256()),
            (SoftKey::eddsa(), SoftKey::eddsa()),
        ] {
            let approval = approval_over(&signer, FLAG_UP, b"ticket-1");
            assert_verification_failed(verify(&registered.approval_key(), b"ticket-1", &approval));
        }
    }

    #[test]
    fn tampered_auth_data_fails() {
        let key = SoftKey::es256();
        let mut approval = approval_over(&key, FLAG_UP, b"ticket-1");
        // Bump the signature counter; flags and rpIdHash stay valid.
        approval.authenticator_data[36] ^= 0x01;
        assert_verification_failed(verify(&key.approval_key(), b"ticket-1", &approval));
    }

    #[test]
    fn user_presence_unset_fails() {
        for key in [SoftKey::es256(), SoftKey::eddsa()] {
            // Correctly signed, but the authenticator reports no touch.
            let approval = approval_over(&key, FLAG_UV, b"ticket-1");
            assert_verification_failed(verify(&key.approval_key(), b"ticket-1", &approval));
        }
    }

    #[test]
    fn other_relying_party_fails() {
        let key = SoftKey::es256();
        let challenge = b"ticket-1";
        let a = assertion(&key, auth_data("x0k.local", FLAG_UP, 1), &client_data(challenge));
        let approval = Approval {
            authenticator_data: a.authenticator_data,
            signature: a.signature,
            challenge: challenge.to_vec(),
        };
        assert_verification_failed(verify(&key.approval_key(), challenge, &approval));
    }

    #[test]
    fn short_auth_data_fails() {
        let key = SoftKey::es256();
        let mut approval = approval_over(&key, FLAG_UP, b"ticket-1");
        approval.authenticator_data.truncate(20);
        assert_verification_failed(verify(&key.approval_key(), b"ticket-1", &approval));
    }

    #[test]
    fn approval_round_trips_through_json() {
        let key = SoftKey::es256();
        let approval = approval_over(&key, FLAG_UP, b"ticket-1");
        let json = serde_json::to_string(&approval).unwrap();
        let back: Approval = serde_json::from_str(&json).unwrap();
        assert_eq!(back, approval);
        verify(&key.approval_key(), b"ticket-1", &back).unwrap();
    }

    #[test]
    fn register_persists_and_loads() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!is_registered(dir.path()));
        assert!(matches!(load(dir.path()), Err(Fido2Error::NotRegistered)));

        let auth = SoftAuthenticator::new(SoftKey::es256());
        let key = register_with(&auth, dir.path(), None, false).unwrap();
        assert!(is_registered(dir.path()));
        assert_eq!(load(dir.path()).unwrap(), key);
        assert_eq!(key.rp_id, APPROVAL_RP_ID);
        assert_eq!(key.algorithm, ApprovalAlgorithm::Es256);
        assert_eq!(key.aaguid.as_deref(), Some("aa".repeat(16).as_str()));

        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(approval_path(dir.path())).unwrap())
                .unwrap();
        assert_eq!(raw["algorithm"], "ES256");
        assert_eq!(raw["version"], 1);
    }

    #[test]
    fn register_refuses_overwrite_unless_replace() {
        let dir = tempfile::tempdir().unwrap();
        let first = register_with(&SoftAuthenticator::new(SoftKey::es256()), dir.path(), None, false)
            .unwrap();

        let second = SoftAuthenticator::new(SoftKey::eddsa());
        assert!(matches!(
            register_with(&second, dir.path(), None, false),
            Err(Fido2Error::AlreadyRegistered(_))
        ));
        assert_eq!(load(dir.path()).unwrap(), first);

        let replaced = register_with(&second, dir.path(), None, true).unwrap();
        assert_eq!(replaced.algorithm, ApprovalAlgorithm::EdDsa);
        assert_eq!(load(dir.path()).unwrap(), replaced);
    }

    #[test]
    fn approve_verifies_and_returns_approval() {
        for key in [SoftKey::es256(), SoftKey::eddsa()] {
            let dir = tempfile::tempdir().unwrap();
            let auth = SoftAuthenticator::new(key);
            let registered = register_with(&auth, dir.path(), None, false).unwrap();

            let approval = approve_with(&auth, dir.path(), b"ticket-1", None).unwrap();
            assert_eq!(approval.challenge, b"ticket-1");
            verify(&registered, b"ticket-1", &approval).unwrap();
        }
    }

    #[test]
    fn approve_without_registration_fails() {
        let dir = tempfile::tempdir().unwrap();
        let auth = SoftAuthenticator::new(SoftKey::es256());
        assert!(matches!(
            approve_with(&auth, dir.path(), b"ticket-1", None),
            Err(Fido2Error::NotRegistered)
        ));
    }

    #[test]
    fn approve_rejects_non_verifying_assertion() {
        let dir = tempfile::tempdir().unwrap();
        register_with(&SoftAuthenticator::new(SoftKey::es256()), dir.path(), None, false).unwrap();

        // A different key answering for the registered credential.
        let impostor = SoftAuthenticator::new(SoftKey::es256());
        assert!(matches!(
            approve_with(&impostor, dir.path(), b"ticket-1", None),
            Err(Fido2Error::VerificationFailed(_))
        ));

        // The right key, but no touch.
        let dir = tempfile::tempdir().unwrap();
        let mut untouched = SoftAuthenticator::new(SoftKey::es256());
        register_with(&untouched, dir.path(), None, false).unwrap();
        untouched.flags = 0;
        assert!(matches!(
            approve_with(&untouched, dir.path(), b"ticket-1", None),
            Err(Fido2Error::VerificationFailed(_))
        ));
    }

    #[test]
    fn load_rejects_malformed_key() {
        let dir = tempfile::tempdir().unwrap();
        let mut key = SoftKey::es256().approval_key();
        key.public_key = hex::encode([1u8; 65]);
        save(dir.path(), &key, false).unwrap();
        assert!(matches!(
            load(dir.path()),
            Err(Fido2Error::InvalidApprovalKey(_))
        ));
    }

    #[test]
    fn a_write_that_does_not_replace_is_refused_where_a_record_stands_and_leaves_no_file_of_its_own() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second) = (SoftKey::es256().approval_key(), SoftKey::eddsa().approval_key());
        save(dir.path(), &first, false).unwrap();
        assert!(matches!(save(dir.path(), &second, false), Err(Fido2Error::AlreadyRegistered(_))));
        assert_eq!(load(dir.path()).unwrap(), first, "the first record stands");
        save(dir.path(), &second, true).unwrap();
        assert_eq!(load(dir.path()).unwrap(), second, "a write that replaces renames over it");
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        assert_eq!(names, [std::ffi::OsString::from(APPROVAL_FILE)], "no write leaves its own file behind");
    }

    use std::cell::RefCell;
    use x0k_user_credential::{verify_root_act, ActKeyCertificate, GenesisDid};

    use super::soft::{SOFT_CREDENTIAL_ID, SOFT_PIN_RETRIES};

    const PIN: &str = "1234";

    fn root_act(request_id: u8) -> RootActChallenge {
        act_of(RootActKind::DeviceCertificate, request_id)
    }

    fn registration(request_id: u8) -> RootActChallenge {
        act_of(RootActKind::CredentialRegistration, request_id)
    }

    fn act_of(kind: RootActKind, request_id: u8) -> RootActChallenge {
        RootActChallenge::new(b"root act bytes", [request_id; 32], kind, GenesisDid::Ed25519([2; 32]), [3; 32])
    }

    fn pin(pin: &str) -> Option<Pin<'_>> {
        Some(Pin::new(pin))
    }

    fn made(auth: &dyn ApprovalAuthenticator) -> UserCredential {
        make_user_credential(auth, &[], None).unwrap().credential
    }

    /// A security key that records what each call was asked with, and, when
    /// `drops_pin`, answers an assertion as if no PIN had been sent.
    struct Recording {
        key: SoftAuthenticator,
        drops_pin: bool,
        pins: RefCell<Vec<Option<String>>>,
        user_ids: RefCell<Vec<Vec<u8>>>,
    }

    impl Recording {
        fn new(key: SoftKey) -> Self {
            let key = SoftAuthenticator::new(key).with_pin(PIN);
            Self { key, drops_pin: false, pins: RefCell::new(Vec::new()), user_ids: RefCell::new(Vec::new()) }
        }
    }

    impl ApprovalAuthenticator for Recording {
        fn make_credential(&self, request: &CredentialRequest<'_>) -> Result<NewCredential, Fido2Error> {
            self.user_ids.borrow_mut().push(request.user_id.to_vec());
            self.key.make_credential(&CredentialRequest { pin: Some(PIN), ..*request })
        }

        fn get_assertion(&self, rp_id: &str, client_data: &[u8], credential_id: &[u8], pin: Option<&str>) -> Result<AssertionData, Fido2Error> {
            self.pins.borrow_mut().push(pin.map(str::to_string));
            let pin = if self.drops_pin { None } else { pin };
            self.key.get_assertion(rp_id, client_data, credential_id, pin)
        }

        fn pin_retries(&self) -> Result<u32, Fido2Error> {
            self.key.pin_retries()
        }
    }

    /// A key that makes a credential with one key and signs with another.
    struct Swapped {
        maker: SoftAuthenticator,
        signer: SoftAuthenticator,
    }

    impl ApprovalAuthenticator for Swapped {
        fn make_credential(&self, request: &CredentialRequest<'_>) -> Result<NewCredential, Fido2Error> {
            self.maker.make_credential(request)
        }

        fn get_assertion(&self, rp_id: &str, client_data: &[u8], credential_id: &[u8], pin: Option<&str>) -> Result<AssertionData, Fido2Error> {
            self.signer.get_assertion(rp_id, client_data, credential_id, pin)
        }

        fn pin_retries(&self) -> Result<u32, Fido2Error> {
            self.signer.pin_retries()
        }
    }

    /// A capability grant's act-key challenge over `payload`.
    fn act_key_over(payload: &[u8]) -> ActKeyChallenge {
        let act = RootActChallenge::new(payload, [9; 32], RootActKind::CapabilityGrant, GenesisDid::Ed25519([2; 32]), [3; 32]);
        ActKeyChallenge { act, act_key: [4; 32], expires_at: 1_800_000_900 }
    }

    /// The act-key certificate a security key gives verifies as the acting
    /// node checks it, under a touch alone; a key signing with another key
    /// than the credential's is refused before its answer is returned.
    #[test]
    fn a_security_key_certifies_an_act_key_that_the_acting_node_verifies() {
        let auth = SoftAuthenticator::new(SoftKey::es256());
        let credential = made(&auth);
        let challenge = act_key_over(b"a delegation");
        let answered = assert_act_key(&auth, &credential, &challenge, None).unwrap();
        let certificate = ActKeyCertificate { challenge: challenge.clone(), assertion: answered.assertion };
        let genesis = GenesisDid::Ed25519([2; 32]);
        let checked = certificate.check_issue(&credential, RootActKind::CapabilityGrant, &genesis, b"a delegation", 1_800_000_000);
        assert_eq!(checked, Ok(answered.flags), "the acting node's check accepts the certificate");
        assert_eq!(answered.flags.user_verified, Some(false), "a capability grant takes a touch, so no PIN is sent");

        let other_key = SoftAuthenticator::new(SoftKey::es256());
        assert!(matches!(assert_act_key(&other_key, &credential, &challenge, None), Err(Fido2Error::AssertionRefused(_))));
    }

    #[test]
    fn a_made_credential_answers_a_root_act_from_its_key_history_record() {
        for key in [SoftKey::es256(), SoftKey::eddsa()] {
            let auth = SoftAuthenticator::new(key);
            let made = make_user_credential(&auth, &[], None).unwrap();
            assert_eq!(
                made.credential.kind(),
                &CredentialKind::Webauthn {
                    rp_id: APPROVAL_RP_ID.to_string(),
                    credential_id: SOFT_CREDENTIAL_ID.to_vec(),
                    origins: vec![CTAP_ONLY_ORIGIN.to_string()],
                }
            );
            assert_eq!(made.credential.algorithm(), auth.key.algorithm());
            assert_eq!(made.cred_protect, Some(CRED_PROTECT_LEVEL));
            // Any device reads the credential from the key history's bytes,
            // and asks the key with nothing on disk.
            let credential = UserCredential::decode(&made.credential.encode()).unwrap();
            made.proof.verify(&credential).unwrap();
            let challenge = root_act(1);
            let answer = assert_root_act(&auth, &credential, &challenge, None).unwrap();
            assert!(matches!(answer.assertion, CredentialAssertion::Ctap2 { .. }));
            assert_eq!(verify_root_act(&credential, &challenge, &answer.assertion), Ok(answer.flags));
        }
    }

    #[test]
    fn a_made_credential_proves_it_answers_before_it_is_returned() {
        let swapped = Swapped { maker: SoftAuthenticator::new(SoftKey::es256()), signer: SoftAuthenticator::new(SoftKey::es256()) };
        let result = make_user_credential(&swapped, &[], None);
        assert!(matches!(result, Err(Fido2Error::AssertionRefused(Refusal::Signature))), "{result:?}");

        let auth = SoftAuthenticator::new(SoftKey::eddsa());
        let made = make_user_credential(&auth, &[], None).unwrap();
        let other = made_credential_of(SoftKey::eddsa());
        assert_eq!(made.proof.verify(&other), Err(Refusal::Signature));
        let renonced = CredentialProof { nonce: [9; 32], ..made.proof.clone() };
        assert_eq!(renonced.verify(&made.credential), Err(Refusal::Signature));
    }

    #[test]
    fn the_proof_touch_is_announced_after_the_credential_is_made_and_not_asked_when_the_announcement_fails() {
        let auth = Recording::new(SoftKey::es256());
        let mut seen = Vec::new();
        let mut announce = || -> std::io::Result<()> {
            seen.push((auth.user_ids.borrow().len(), auth.pins.borrow().len()));
            Ok(())
        };
        make_user_credential_announcing(&auth, &[], Some(PIN), &mut announce).unwrap();
        assert_eq!(seen, [(1, 0)], "announced once, after makeCredential and before the proof's getAssertion");
        assert_eq!(auth.pins.borrow().len(), 1);

        let auth = Recording::new(SoftKey::es256());
        let mut failing = || -> std::io::Result<()> { Err(std::io::Error::other("stdout closed")) };
        let result = make_user_credential_announcing(&auth, &[], Some(PIN), &mut failing);
        assert!(matches!(result, Err(Fido2Error::Io(_))), "{result:?}");
        assert!(auth.pins.borrow().is_empty(), "the key is not asked for a touch nobody was told about");
    }

    #[test]
    fn an_enrolled_credential_is_the_approval_record_and_nothing_is_written_unless_its_proof_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let swapped = Swapped { maker: SoftAuthenticator::new(SoftKey::es256()), signer: SoftAuthenticator::new(SoftKey::es256()) };
        assert!(matches!(enroll_with(&swapped, dir.path(), None), Err(Fido2Error::AssertionRefused(_))));
        assert!(!is_registered(dir.path()), "a credential whose proof fails is not recorded");

        let auth = SoftAuthenticator::new(SoftKey::eddsa());
        let made = enroll_with(&auth, dir.path(), None).unwrap();
        let key = load(dir.path()).unwrap();
        assert_eq!((key.public_key.as_str(), key.algorithm), (hex::encode(made.credential.public_key()).as_str(), made.credential.algorithm()));
        approve_with_in(&auth, dir.path(), PRESENCE_KEY_DOMAIN, b"a presence key", None).unwrap();

        let recorded = std::fs::read(approval_path(dir.path())).unwrap();
        let other = SoftAuthenticator::new(SoftKey::es256());
        assert!(matches!(enroll_with(&other, dir.path(), None), Err(Fido2Error::AlreadyRegistered(_))));
        assert_eq!(std::fs::read(approval_path(dir.path())).unwrap(), recorded, "an enrolled record is never replaced");
    }

    fn made_credential_of(key: SoftKey) -> UserCredential {
        made(&SoftAuthenticator::new(key))
    }

    #[test]
    fn a_key_that_protects_the_credential_at_another_level_is_refused_and_one_without_the_extension_is_named() {
        let mut auth = SoftAuthenticator::new(SoftKey::es256());
        auth.cred_protect = Some(3);
        let result = make_user_credential(&auth, &[], None);
        assert!(matches!(result, Err(Fido2Error::CredProtect(3))), "{result:?}");

        auth.cred_protect = None;
        assert_eq!(make_user_credential(&auth, &[], None).unwrap().cred_protect, None);
    }

    #[test]
    fn the_credential_ids_the_key_history_holds_go_out_as_the_exclude_list() {
        let auth = SoftAuthenticator::new(SoftKey::es256());
        let first = made(&auth);
        let CredentialKind::Webauthn { credential_id, .. } = first.kind() else { unreachable!() };
        let result = make_user_credential(&auth, &[vec![8u8; 16], credential_id.clone()], None);
        assert!(matches!(result, Err(Fido2Error::CredentialExcluded)), "{result:?}");
        make_user_credential(&auth, &[vec![8u8; 16]], None).unwrap();
    }

    #[test]
    fn each_credential_is_made_for_a_fresh_random_user_id() {
        let auth = Recording::new(SoftKey::es256());
        made(&auth);
        made(&auth);
        let user_ids = auth.user_ids.borrow();
        assert_eq!(user_ids.len(), 2);
        assert!(user_ids.iter().all(|id| id.len() == USER_ID_LEN && id.iter().any(|byte| *byte != 0)));
        assert_ne!(user_ids[0], user_ids[1]);
    }

    #[test]
    fn a_browsers_webauthn_assertion_never_verifies_for_a_ctap_only_credential() {
        use base64::Engine as _;
        let auth = SoftAuthenticator::new(SoftKey::es256());
        let credential = made(&auth);
        let challenge = root_act(1);
        let encoded_hash = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge.hash());
        for origin in [format!("https://{APPROVAL_RP_ID}"), "https://x0k.computer".to_string()] {
            let client_data_json =
                format!(r#"{{"type":"webauthn.get","challenge":"{encoded_hash}","origin":"{origin}","crossOrigin":false}}"#).into_bytes();
            let signed = assertion(&auth.key, auth_data(APPROVAL_RP_ID, FLAG_UP | FLAG_UV, 1), &client_data_json);
            let browser = CredentialAssertion::Webauthn {
                authenticator_data: signed.authenticator_data,
                client_data_json,
                signature: signed.signature,
            };
            assert_eq!(verify_root_act(&credential, &challenge, &browser), Err(Refusal::Origin));
        }
    }

    #[test]
    fn a_registration_with_the_pin_shows_user_verification() {
        for key in [SoftKey::es256(), SoftKey::eddsa()] {
            let auth = Recording::new(key);
            let credential = made(&auth);
            auth.pins.borrow_mut().clear();
            for kind in [RootActKind::CredentialRegistration, RootActKind::CredentialRevocation] {
                let challenge = act_of(kind, 1);
                let verified = assert_root_act(&auth, &credential, &challenge, pin(PIN)).unwrap();
                assert_eq!(verified.flags.user_verified, Some(true));
                assert_eq!(verify_root_act(&credential, &challenge, &verified.assertion).unwrap().user_verified, Some(true));
            }
            assert_eq!(*auth.pins.borrow(), vec![Some(PIN.to_string()), Some(PIN.to_string())]);
        }
    }

    #[test]
    fn a_registration_without_a_pin_is_refused_before_the_key_is_asked() {
        let auth = Recording::new(SoftKey::es256());
        let credential = made(&auth);
        auth.pins.borrow_mut().clear();
        for kind in [RootActKind::CredentialRegistration, RootActKind::CredentialRevocation] {
            let result = assert_root_act(&auth, &credential, &act_of(kind, 1), None);
            assert!(matches!(result, Err(Fido2Error::ActNeedsPin(name)) if name == kind.name()), "{result:?}");
        }
        assert!(auth.pins.borrow().is_empty());
    }

    #[test]
    fn an_act_that_takes_a_touch_sends_no_pin_even_when_one_is_supplied() {
        let auth = Recording::new(SoftKey::es256());
        let credential = made(&auth);
        auth.pins.borrow_mut().clear();
        for kind in [RootActKind::DeviceCertificate, RootActKind::DeviceRevocation, RootActKind::CapabilityGrant, RootActKind::ClassPolicy] {
            let touched = assert_root_act(&auth, &credential, &act_of(kind, 1), pin(PIN)).unwrap();
            assert_eq!(touched.flags.user_verified, Some(false));
            assert_root_act(&auth, &credential, &act_of(kind, 2), None).unwrap();
        }
        assert!(auth.pins.borrow().iter().all(Option::is_none));
        assert_eq!(auth.pins.borrow().len(), 8);
    }

    #[test]
    fn an_act_that_needs_user_verification_refuses_an_assertion_that_does_not_show_it() {
        let mut auth = Recording::new(SoftKey::es256());
        auth.drops_pin = true;
        let credential = made(&auth);
        let result = assert_root_act(&auth, &credential, &registration(1), pin(PIN));
        assert!(matches!(result, Err(Fido2Error::UserNotVerified)), "{result:?}");
        // The same touch counts for an act that takes a touch.
        assert_root_act(&auth, &credential, &root_act(1), None).unwrap();
    }

    #[test]
    fn a_wrong_pin_is_refused_once_and_counts_a_retry_down_until_the_key_blocks() {
        let auth = Recording::new(SoftKey::es256());
        let credential = made(&auth);
        auth.pins.borrow_mut().clear();
        assert_eq!(auth.pin_retries().unwrap(), SOFT_PIN_RETRIES);
        let result = assert_root_act(&auth, &credential, &registration(1), pin("0000"));
        assert!(matches!(result, Err(Fido2Error::InvalidPin)), "{result:?}");
        // Asked once: nothing retried the PIN.
        assert_eq!(auth.pins.borrow().len(), 1);
        assert_eq!(auth.pin_retries().unwrap(), SOFT_PIN_RETRIES - 1);

        for _ in 1..SOFT_PIN_RETRIES {
            let _ = assert_root_act(&auth, &credential, &registration(1), pin("0000"));
        }
        let result = assert_root_act(&auth, &credential, &registration(1), pin(PIN));
        assert!(matches!(result, Err(Fido2Error::PinBlocked)), "{result:?}");
    }

    #[test]
    fn a_key_with_no_pin_set_says_so_when_user_verification_is_asked() {
        let auth = SoftAuthenticator::new(SoftKey::es256());
        let credential = made(&auth);
        assert!(matches!(auth.pin_retries(), Err(Fido2Error::PinNotSet)));
        let result = assert_root_act(&auth, &credential, &registration(1), pin(PIN));
        assert!(matches!(result, Err(Fido2Error::PinNotSet)), "{result:?}");
    }

    #[test]
    fn a_pin_prints_no_digits() {
        assert_eq!(format!("{:?}", Pin::new("1234")), "Pin(..)");
    }

    #[test]
    fn an_assertion_without_user_presence_is_refused_end_to_end() {
        let mut auth = SoftAuthenticator::new(SoftKey::es256());
        let credential = made(&auth);
        auth.flags = 0;
        let result = assert_root_act(&auth, &credential, &root_act(1), None);
        assert!(matches!(result, Err(Fido2Error::AssertionRefused(Refusal::UserPresence))), "{result:?}");
    }

    #[test]
    fn a_root_act_answer_reports_the_sign_count() {
        let auth = SoftAuthenticator::new(SoftKey::es256());
        let credential = made(&auth);
        auth.report_counter(41);
        let answer = assert_root_act(&auth, &credential, &root_act(1), None).unwrap();
        assert_eq!(answer.sign_count, 41);
    }

    #[test]
    fn a_credential_id_the_key_does_not_hold_is_refused() {
        for key in [SoftKey::es256(), SoftKey::eddsa()] {
            let auth = SoftAuthenticator::new(key);
            let held = made(&auth);
            let other_id = CredentialKind::webauthn(APPROVAL_RP_ID, vec![8u8; 16]);
            let unheld = UserCredential::new(other_id, held.algorithm(), held.public_key()).unwrap();
            let result = assert_root_act(&auth, &unheld, &root_act(1), None);
            assert!(matches!(result, Err(Fido2Error::NoCredential)), "{result:?}");
        }
    }

    #[test]
    fn a_held_credential_id_under_another_relying_party_is_refused() {
        let auth = SoftAuthenticator::new(SoftKey::es256());
        let held = made(&auth);
        let elsewhere = CredentialKind::webauthn("x0k.local", SOFT_CREDENTIAL_ID.to_vec());
        let credential = UserCredential::new(elsewhere, held.algorithm(), held.public_key()).unwrap();
        let result = assert_root_act(&auth, &credential, &root_act(1), None);
        assert!(matches!(result, Err(Fido2Error::NoCredential)), "{result:?}");
    }

    #[test]
    fn an_assertion_over_one_root_act_answers_no_other() {
        for key in [SoftKey::es256(), SoftKey::eddsa()] {
            let auth = SoftAuthenticator::new(key);
            let credential = made(&auth);
            let answer = assert_root_act(&auth, &credential, &root_act(1), None).unwrap();
            let others = [
                root_act(2),
                RootActChallenge { kind: RootActKind::CapabilityGrant, ..root_act(1) },
                RootActChallenge { acting_node: [4; 32], ..root_act(1) },
                RootActChallenge { payload_hash: [5; 32], ..root_act(1) },
            ];
            for other in others {
                assert_eq!(verify_root_act(&credential, &other, &answer.assertion), Err(Refusal::Signature));
            }
        }
    }

    #[test]
    fn another_key_answering_for_the_credential_is_refused() {
        let credential = made(&SoftAuthenticator::new(SoftKey::es256()));
        let impostor = SoftAuthenticator::new(SoftKey::es256());
        let result = assert_root_act(&impostor, &credential, &root_act(1), None);
        assert!(matches!(result, Err(Fido2Error::AssertionRefused(Refusal::Signature))), "{result:?}");
    }

    /// The key this process asks, answering every assertion with its own
    /// credential's signature over another program's request: what a read
    /// takes when two programs share the key and a report from the other's
    /// transaction reaches this one.
    struct Crossed {
        key: SoftAuthenticator,
        theirs: Vec<u8>,
    }

    impl ApprovalAuthenticator for Crossed {
        fn make_credential(&self, request: &CredentialRequest<'_>) -> Result<NewCredential, Fido2Error> {
            self.key.make_credential(request)
        }

        fn get_assertion(&self, rp_id: &str, _client_data: &[u8], credential_id: &[u8], pin: Option<&str>) -> Result<AssertionData, Fido2Error> {
            self.key.get_assertion(rp_id, &self.theirs, credential_id, pin)
        }

        fn pin_retries(&self) -> Result<u32, Fido2Error> {
            self.key.pin_retries()
        }
    }

    /// Security 244, term 1: a valid answer to another program's request, by
    /// the right key and credential under the right relying party, is refused
    /// by every flow before anything uses it: an approval, a root act, an act
    /// key's certificate and a new credential's proof, which then writes no
    /// approval record.
    #[test]
    fn a_valid_answer_to_another_programs_request_is_refused_before_it_is_used() {
        for key in [SoftKey::es256(), SoftKey::eddsa()] {
            let honest = SoftAuthenticator::new(key);
            let credential = made(&honest);
            let crossed = Crossed { key: honest, theirs: client_data_in(ADMISSION_DOMAIN, b"the other program's ticket") };

            let dir = tempfile::tempdir().unwrap();
            register_with(&crossed, dir.path(), None, false).unwrap();
            let approval = approve_with(&crossed, dir.path(), b"this program's ticket", None);
            assert!(matches!(approval, Err(Fido2Error::VerificationFailed(_))), "an approval: {approval:?}");

            let crossed = Crossed { theirs: root_act(2).encode(), ..crossed };
            let answer = assert_root_act(&crossed, &credential, &root_act(1), None);
            assert!(matches!(answer, Err(Fido2Error::AssertionRefused(Refusal::Signature))), "a root act: {answer:?}");
            let certificate = assert_act_key(&crossed, &credential, &act_key_over(b"a delegation"), None);
            assert!(matches!(certificate, Err(Fido2Error::AssertionRefused(Refusal::Signature))), "an act key: {certificate:?}");

            let crossed = Crossed { theirs: client_data_in(CREDENTIAL_PROOF_DOMAIN, &[7; 32]), ..crossed };
            let proven = make_user_credential(&crossed, &[], None);
            assert!(matches!(proven, Err(Fido2Error::AssertionRefused(Refusal::Signature))), "a credential's proof: {proven:?}");
            let dir = tempfile::tempdir().unwrap();
            let enrolled = enroll_with(&crossed, dir.path(), None);
            assert!(matches!(enrolled, Err(Fido2Error::AssertionRefused(_))), "an enrollment: {enrolled:?}");
            assert!(!is_registered(dir.path()), "a crossed proof writes no approval record");
        }
    }

    #[test]
    fn an_approval_or_a_proof_is_no_root_act_answer_and_back() {
        for key in [SoftKey::es256(), SoftKey::eddsa()] {
            let auth = SoftAuthenticator::new(key);
            let made = make_user_credential(&auth, &[], None).unwrap();
            let credential = made.credential;
            let challenge = root_act(1);
            let encoded = challenge.encode();
            for domain in [ADMISSION_DOMAIN, PAIRING_DOMAIN, PRESENCE_KEY_DOMAIN, CREDENTIAL_PROOF_DOMAIN] {
                let approved = assertion(&auth.key, auth_data(APPROVAL_RP_ID, FLAG_UP, 1), &client_data_in(domain, &encoded));
                let as_root_act = CredentialAssertion::Ctap2 { authenticator_data: approved.authenticator_data, signature: approved.signature };
                assert_eq!(verify_root_act(&credential, &challenge, &as_root_act), Err(Refusal::Signature));
            }
            let proof = CredentialAssertion::Ctap2 { authenticator_data: made.proof.authenticator_data, signature: made.proof.signature };
            assert_eq!(verify_root_act(&credential, &challenge, &proof), Err(Refusal::Signature));

            let answer = assert_root_act(&auth, &credential, &challenge, None).unwrap();
            let CredentialAssertion::Ctap2 { authenticator_data, signature } = answer.assertion else { unreachable!() };
            let as_approval = Approval { authenticator_data, signature, challenge: encoded.clone() };
            assert_verification_failed(verify(&auth.key.approval_key(), &encoded, &as_approval));
        }
    }

    #[test]
    fn approvals_refuse_a_closed_domain_before_the_key_is_asked() {
        let closed: [&[u8]; 12] = [
            b"",
            ROOT_ACT_DOMAIN,
            b"x0k.root-act",
            b"x0k.root-act.v1\0and more",
            ACT_KEY_DOMAIN,
            b"x0k.act-key.v1\0x",
            PROTECTED_ACT_DOMAIN,
            b"x0k.protected-act.v1\0x",
            ADMISSION_CHALLENGE_DOMAIN,
            b"x0k.admission-challenge.v1\0bundle",
            CREDENTIAL_PROOF_DOMAIN,
            b"x0k.cred",
        ];
        let dir = tempfile::tempdir().unwrap();
        let auth = Recording::new(SoftKey::es256());
        register_with(&auth, dir.path(), Some(PIN), false).unwrap();
        let key = load(dir.path()).unwrap();
        for domain in closed {
            let result = approve_with_in(&auth, dir.path(), domain, b"ticket-1", None);
            assert!(matches!(result, Err(Fido2Error::ClosedDomain)), "{domain:?}: {result:?}");
            let signed = assertion(&auth.key.key, auth_data(APPROVAL_RP_ID, FLAG_UP, 1), &client_data_in(domain, b"ticket-1"));
            let approval = Approval { authenticator_data: signed.authenticator_data, signature: signed.signature, challenge: b"ticket-1".to_vec() };
            assert!(matches!(verify_in(&key, domain, b"ticket-1", &approval), Err(Fido2Error::ClosedDomain)), "{domain:?}");
        }
        assert!(auth.pins.borrow().is_empty());
        for open in [ADMISSION_DOMAIN, PAIRING_DOMAIN, PRESENCE_KEY_DOMAIN] {
            approve_with_in(&auth, dir.path(), open, b"ticket-1", None).unwrap();
        }
    }

    /// An approval's assertion signs `authData || SHA-256(domain || challenge)`
    /// under [`APPROVAL_RP_ID`], and a protected act's CTAP2 answer signs
    /// `authData || SHA-256(ProtectedActChallenge::encode())` under the
    /// credential's RP id, which for an enrolled approval credential is the
    /// same one. So an approval whose domain and challenge spell a protected
    /// act's encoding would be that act's answer from a root key; only the
    /// closed domain stands between them.
    #[test]
    fn an_approval_over_a_protected_act_is_refused_before_the_key_is_asked() {
        for key in [SoftKey::es256(), SoftKey::eddsa()] {
            let dir = tempfile::tempdir().unwrap();
            let auth = Recording::new(key);
            let credential = enroll_with(&auth, dir.path(), None).unwrap().credential;
            let challenge = ProtectedActChallenge {
                kind: ProtectedActKind::CellDispatch,
                act: [4; 32],
                door: "a door".to_string(),
                acting_node: [5; 32],
            };
            let encoded = challenge.encode();
            let signed = assertion(&auth.key.key, auth_data(APPROVAL_RP_ID, FLAG_UP, 1), &encoded);
            let answer = CredentialAssertion::Ctap2 { authenticator_data: signed.authenticator_data, signature: signed.signature };
            assert!(verify_protected_act(&credential, &challenge, &answer).is_ok(), "the shape an approval over these bytes would have");

            let asked = auth.pins.borrow().len();
            for split in [PROTECTED_ACT_DOMAIN.len(), "x0k.p".len(), encoded.len()] {
                let (domain, rest) = encoded.split_at(split);
                match approve_with_in(&auth, dir.path(), domain, rest, None) {
                    Err(Fido2Error::ClosedDomain) => {}
                    Ok(approval) => {
                        let answer = CredentialAssertion::Ctap2 { authenticator_data: approval.authenticator_data, signature: approval.signature };
                        panic!(
                            "an approval under {:?} signed, and verify_protected_act says {:?}",
                            String::from_utf8_lossy(domain),
                            verify_protected_act(&credential, &challenge, &answer)
                        );
                    }
                    Err(other) => panic!("{other:?}"),
                }
            }
            assert_eq!(auth.pins.borrow().len(), asked, "the key is never asked for a protected act's bytes");
        }
    }

    #[test]
    fn a_credential_that_is_not_a_security_key_is_not_asked() {
        let soft = SoftKey::eddsa();
        let wrapped = UserCredential::new(CredentialKind::PasswordWrapped, ApprovalAlgorithm::EdDsa, &soft.public_key()).unwrap();
        let auth = Recording::new(soft);
        let result = assert_root_act(&auth, &wrapped, &root_act(1), None);
        assert!(matches!(result, Err(Fido2Error::NotSecurityKey("password-wrapped"))), "{result:?}");
        assert!(auth.pins.borrow().is_empty());
    }

    #[test]
    fn approval_key_validate_refuses_non_canonical_compressed_sec1_public_key() {
        let sk = p256::ecdsa::SigningKey::from_slice(&[0x55u8; 32]).unwrap();
        let vk = *sk.verifying_key();
        let uncomp = vk.to_encoded_point(false).as_bytes().to_vec();
        let comp = vk.to_encoded_point(true).as_bytes().to_vec();
        let good = ApprovalKey {
            version: APPROVAL_FORMAT_VERSION,
            rp_id: APPROVAL_RP_ID.to_string(),
            credential_id: hex::encode([0x11u8; 16]),
            public_key: hex::encode(&uncomp),
            algorithm: ApprovalAlgorithm::Es256,
            aaguid: None,
            registered_at: "2026-01-01T00:00:00Z".to_string(),
        };
        assert!(good.validate().is_ok(), "uncompressed P-256 ApprovalKey must validate");
        let bad = ApprovalKey {
            public_key: hex::encode(&comp),
            ..good
        };
        assert!(
            matches!(bad.validate(), Err(Fido2Error::InvalidApprovalKey(_))),
            "compressed P-256 ApprovalKey must be refused by validate()"
        );
    }

    /// Manual hardware check: makes a user credential on a plugged-in key and
    /// answers a root act with it twice, once with the PIN and once without.
    ///
    /// Needs a FIDO2 key with a PIN set and four touches (make, proof, two
    /// acts). Run: `X0K_FIDO2_PIN=<pin> cargo test -p x0k-fido2
    /// approval::tests::hardware_root_act -- --ignored --nocapture`.
    #[cfg(not(target_os = "ios"))]
    #[test]
    #[ignore = "requires a physical FIDO2 key with a PIN and four touches"]
    fn hardware_root_act() {
        let pin = std::env::var("X0K_FIDO2_PIN").expect("X0K_FIDO2_PIN names the key's PIN");
        let device = crate::device::open_device().unwrap();
        let made = make_user_credential(&device, &[], Some(pin.as_str())).unwrap();
        tracing::info!(cred_protect = ?made.cred_protect, retries = ?device.pin_retries(), "hardware_root_act.made");
        let credential = made.credential;
        let verified = assert_root_act(&device, &credential, &registration(1), Some(Pin::new(&pin))).unwrap();
        assert_eq!(verified.flags.user_verified, Some(true));
        let challenge = root_act(1);
        let touched = assert_root_act(&device, &credential, &challenge, None).unwrap();
        assert_eq!(verify_root_act(&credential, &challenge, &touched.assertion), Ok(touched.flags));
    }

    /// Manual hardware check: registers into a temp dir and approves once.
    ///
    /// Needs a FIDO2 key plugged in and two touches (register, approve). Run:
    /// `cargo test -p x0k-fido2 approval::tests::hardware_register_and_approve
    /// -- --ignored --nocapture`, with `X0K_FIDO2_PIN` set if the key has a PIN.
    #[cfg(not(target_os = "ios"))]
    #[test]
    #[ignore = "requires a physical FIDO2 key and two touches"]
    fn hardware_register_and_approve() {
        let pin = std::env::var("X0K_FIDO2_PIN").ok();
        let dir = tempfile::tempdir().unwrap();
        let key = register(dir.path(), pin.as_deref(), false).unwrap();
        let approval = approve(dir.path(), b"manual-hardware-check", pin.as_deref()).unwrap();
        verify(&key, b"manual-hardware-check", &approval).unwrap();
    }
}
