//! A software approval credential standing in for the USB key: this crate's
//! tests, and a test elsewhere that needs a real assertion with no hardware,
//! through the `test-utils` feature. Nothing a release build ships.
//!
//! A verifier must never treat a soft assertion as a hardware touch. This
//! crate does not decide that; the tier and attestation rules do.

use std::cell::{Cell, RefCell};

use sha2::{Digest, Sha256};

use super::{
    client_data, Approval, ApprovalAlgorithm, ApprovalAuthenticator, ApprovalKey, AssertionData,
    CredentialRequest, NewCredential, CRED_PROTECT_LEVEL, APPROVAL_FORMAT_VERSION, APPROVAL_RP_ID, FLAG_UP, FLAG_UV,
};
use crate::error::Fido2Error;

/// Signing half of a software approval credential.
pub enum SoftKey {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
}

impl SoftKey {
    pub fn es256() -> Self {
        Self::Es256(p256::ecdsa::SigningKey::random(&mut rand::thread_rng()))
    }

    pub fn eddsa() -> Self {
        Self::EdDsa(ed25519_dalek::SigningKey::from_bytes(&rand::random()))
    }

    pub fn algorithm(&self) -> ApprovalAlgorithm {
        match self {
            Self::Es256(_) => ApprovalAlgorithm::Es256,
            Self::EdDsa(_) => ApprovalAlgorithm::EdDsa,
        }
    }

    pub fn public_key(&self) -> Vec<u8> {
        match self {
            Self::Es256(sk) => sk.verifying_key().to_encoded_point(false).as_bytes().to_vec(),
            Self::EdDsa(sk) => sk.verifying_key().to_bytes().to_vec(),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Es256(sk) => {
                use p256::ecdsa::signature::Signer;
                let sig: p256::ecdsa::Signature = sk.sign(message);
                sig.to_der().as_bytes().to_vec()
            }
            Self::EdDsa(sk) => {
                use ed25519_dalek::Signer;
                sk.sign(message).to_bytes().to_vec()
            }
        }
    }

    /// The record `register_with` would persist for this key.
    pub fn approval_key(&self) -> ApprovalKey {
        ApprovalKey {
            version: APPROVAL_FORMAT_VERSION,
            rp_id: APPROVAL_RP_ID.to_string(),
            credential_id: hex::encode(SOFT_CREDENTIAL_ID),
            public_key: hex::encode(self.public_key()),
            algorithm: self.algorithm(),
            aaguid: None,
            registered_at: "2026-09-25T00:00:00Z".to_string(),
        }
    }
}

/// The credential id a [`SoftAuthenticator`] makes and answers for.
pub const SOFT_CREDENTIAL_ID: [u8; 16] = [7u8; 16];

/// authenticatorData for `rp_id`: its hash, `flags`, and `counter`.
pub fn auth_data(rp_id: &str, flags: u8, counter: u32) -> Vec<u8> {
    let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
    data.push(flags);
    data.extend_from_slice(&counter.to_be_bytes());
    data
}

/// What a CTAP2 authenticator signs: authData || SHA-256(client_data).
pub fn assertion(key: &SoftKey, auth_data: Vec<u8>, client_data: &[u8]) -> AssertionData {
    let mut message = auth_data.clone();
    message.extend_from_slice(&Sha256::digest(client_data));
    AssertionData { signature: key.sign(&message), authenticator_data: auth_data }
}

/// The PIN retries a [`SoftAuthenticator`] starts with, as CTAP2 keys do.
pub const SOFT_PIN_RETRIES: u32 = 8;

/// A software authenticator holding one [`SoftKey`] under the credential id
/// [`SOFT_CREDENTIAL_ID`], bound to one relying party: [`APPROVAL_RP_ID`]
/// until a makeCredential names another. Each assertion reports the counter
/// it holds and then counts on; one holding 0 reports 0 every time, as an
/// authenticator that keeps no counter does.
///
/// It answers as a CTAP2.0 key does: another credential id or relying party
/// is `NoCredential`; a held id in the excludeList is `CredentialExcluded`.
/// A PIN sent to a key with none is `PinNotSet`; a wrong one is `InvalidPin`
/// and counts a retry down, and with none left the key is `PinBlocked`; a
/// right one resets the retries and sets the user-verified flag beside
/// `flags`. A makeCredential without a PIN on a key with one is
/// `PinRequired`.
pub struct SoftAuthenticator {
    pub key: SoftKey,
    pub flags: u8,
    /// The credProtect level makeCredential reports; `None` as a key
    /// without the extension.
    pub cred_protect: Option<u8>,
    pin: Option<String>,
    retries: Cell<u32>,
    rp_id: RefCell<String>,
    counter: Cell<u32>,
}

impl SoftAuthenticator {
    pub fn new(key: SoftKey) -> Self {
        Self {
            key,
            flags: FLAG_UP,
            cred_protect: Some(CRED_PROTECT_LEVEL),
            pin: None,
            retries: Cell::new(SOFT_PIN_RETRIES),
            rp_id: RefCell::new(APPROVAL_RP_ID.to_string()),
            counter: Cell::new(1),
        }
    }

    /// The same authenticator with `pin` set.
    pub fn with_pin(mut self, pin: &str) -> Self {
        self.pin = Some(pin.to_string());
        self
    }

    /// Whether `pin` verifies the user: `Ok(false)` when none is sent.
    fn verify_pin(&self, pin: Option<&str>) -> Result<bool, Fido2Error> {
        let Some(given) = pin else { return Ok(false) };
        let Some(set) = self.pin.as_deref() else { return Err(Fido2Error::PinNotSet) };
        if self.retries.get() == 0 {
            return Err(Fido2Error::PinBlocked);
        }
        if given != set {
            self.retries.set(self.retries.get() - 1);
            return Err(Fido2Error::InvalidPin);
        }
        self.retries.set(SOFT_PIN_RETRIES);
        Ok(true)
    }

    /// The next assertion reports `counter`.
    pub fn report_counter(&self, counter: u32) {
        self.counter.set(counter);
    }

    fn next_counter(&self) -> u32 {
        let counter = self.counter.get();
        if counter != 0 {
            self.counter.set(counter.saturating_add(1));
        }
        counter
    }

    /// The owner's touch over `challenge`, under [`APPROVAL_RP_ID`], with no
    /// registration on disk: what `approve_with` returns for this key.
    pub fn approve(&self, challenge: &[u8]) -> Approval {
        let signed = assertion(&self.key, auth_data(APPROVAL_RP_ID, self.flags, self.next_counter()), &client_data(challenge));
        Approval { authenticator_data: signed.authenticator_data, signature: signed.signature, challenge: challenge.to_vec() }
    }
}

impl ApprovalAuthenticator for SoftAuthenticator {
    fn make_credential(&self, request: &CredentialRequest<'_>) -> Result<NewCredential, Fido2Error> {
        if request.pin.is_none() && self.pin.is_some() {
            return Err(Fido2Error::PinRequired);
        }
        self.verify_pin(request.pin)?;
        let holds_excluded = *self.rp_id.borrow() == request.rp_id
            && request.exclude.iter().any(|credential_id| credential_id[..] == SOFT_CREDENTIAL_ID);
        if holds_excluded {
            return Err(Fido2Error::CredentialExcluded);
        }
        *self.rp_id.borrow_mut() = request.rp_id.to_string();
        Ok(NewCredential {
            credential_id: SOFT_CREDENTIAL_ID.to_vec(),
            public_key: self.key.public_key(),
            algorithm: self.key.algorithm(),
            aaguid: Some(vec![0xAA; 16]),
            cred_protect: self.cred_protect,
        })
    }

    fn get_assertion(
        &self,
        rp_id: &str,
        client_data: &[u8],
        credential_id: &[u8],
        pin: Option<&str>,
    ) -> Result<AssertionData, Fido2Error> {
        if credential_id != SOFT_CREDENTIAL_ID || *self.rp_id.borrow() != rp_id {
            return Err(Fido2Error::NoCredential);
        }
        let flags = if self.verify_pin(pin)? { self.flags | FLAG_UV } else { self.flags };
        Ok(assertion(&self.key, auth_data(rp_id, flags, self.next_counter()), client_data))
    }

    fn pin_retries(&self) -> Result<u32, Fido2Error> {
        match self.pin {
            Some(_) => Ok(self.retries.get()),
            None => Err(Fido2Error::PinNotSet),
        }
    }
}
