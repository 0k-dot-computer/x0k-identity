//! Error types for FIDO2 operations

use std::path::PathBuf;
use thiserror::Error;

/// Errors that can occur during FIDO2 operations
#[derive(Debug, Error)]
pub enum Fido2Error {
    /// No FIDO2 device found
    #[error("No FIDO2 device found")]
    NoDeviceFound,

    /// Device does not support hmac-secret extension
    #[error("Device does not support hmac-secret extension")]
    HmacSecretNotSupported,

    /// Device does not support credBlob extension
    #[error("Device does not support credBlob extension")]
    CredBlobNotSupported,

    /// credBlob data exceeds device maximum
    #[error("credBlob size {size} exceeds device maximum {max}")]
    CredBlobTooLarge { size: u32, max: u32 },

    /// CTAP2 protocol error
    #[error("CTAP2 error: {0}")]
    Ctap2(String),

    /// Another program's transaction held the security key for as long as a
    /// request waits on a busy key (`ctap_hid_fido2::CHANNEL_BUSY_RETRY_FOR`)
    #[error("another program is using the security key; try again")]
    KeyBusy,

    /// User interaction required (touch the key)
    #[error("User presence required: touch your security key")]
    UserPresenceRequired,

    /// PIN is required but not provided
    #[error("PIN is required for this operation")]
    PinRequired,

    /// Invalid PIN (CTAP2_ERR_PIN_INVALID); the key counted one retry down
    #[error("Invalid PIN")]
    InvalidPin,

    /// The key has no PIN, so it cannot verify the user (CTAP2_ERR_PIN_NOT_SET)
    #[error("the security key has no PIN set, so it cannot verify you")]
    PinNotSet,

    /// The key's PIN retries ran out (CTAP2_ERR_PIN_BLOCKED)
    #[error("the security key's PIN is blocked: only a reset clears it, and a reset destroys every credential on the key")]
    PinBlocked,

    /// Too many wrong PINs since the key was plugged in (CTAP2_ERR_PIN_AUTH_BLOCKED)
    #[error("too many wrong PINs since the security key was plugged in: unplug it and plug it back in")]
    PinAuthBlocked,

    /// A PIN would be sent from a device set to a PIN protocol this crate cannot speak
    #[error("PIN protocol {0} is not supported: ctap-hid-fido2 speaks PIN protocol 1 only")]
    PinProtocol(u8),

    /// No FIDO2 enrollment found on disk
    #[error("No FIDO2 enrollment found")]
    NoEnrollment,

    /// Enrollment file is corrupted or invalid
    #[error("Invalid enrollment data: {0}")]
    InvalidEnrollment(String),

    /// Encryption/decryption failure
    #[error("Crypto error: {0}")]
    CryptoError(String),

    /// IO error
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    /// Key derivation failure
    #[error("Key derivation failed: {0}")]
    KeyDerivation(String),

    /// No approval credential registered
    #[error("No FIDO2 approval key registered")]
    NotRegistered,

    /// An approval credential is already registered (pass `replace` to overwrite)
    #[error("A FIDO2 approval key is already registered at {0}")]
    AlreadyRegistered(PathBuf),

    /// Approval key file is corrupted or invalid
    #[error("Invalid approval key: {0}")]
    InvalidApprovalKey(String),

    /// Authenticator produced a credential with an algorithm we cannot verify
    #[error("Unsupported credential algorithm: {0}")]
    UnsupportedAlgorithm(String),

    /// An approval assertion did not verify against the registered key
    #[error("Approval verification failed: {0}")]
    VerificationFailed(String),

    /// A credential that is not a security key's was asked for a CTAP2 assertion
    #[error("a {0} credential is not a security key's")]
    NotSecurityKey(&'static str),

    /// The security key holds no credential with the id asked for (CTAP2_ERR_NO_CREDENTIALS)
    #[error("the security key holds no credential with this id, or the key was reset")]
    NoCredential,

    /// The security key already holds a credential the key history names (CTAP2_ERR_CREDENTIAL_EXCLUDED)
    #[error("the security key already holds a credential of this identity")]
    CredentialExcluded,

    /// The security key reported a credProtect level other than 2
    #[error("the security key protected the credential at credProtect level {0}, not 2")]
    CredProtect(u8),

    /// An approval asked to sign under a domain closed to approvals
    #[error("approvals may not sign under an empty domain or one that overlaps a root act's, an act key's, a protected act's or a credential proof's")]
    ClosedDomain,

    /// The act needs user verification and no PIN was given, so the key was not asked
    #[error("a {0} act needs the security key's PIN, and none was given")]
    ActNeedsPin(&'static str),

    /// The act needs user verification and the assertion does not show it
    #[error("the act needs the key's PIN, and the assertion does not show user verification")]
    UserNotVerified,

    /// The security key made a credential the key history cannot register
    #[error("the security key made an invalid user credential: {0}")]
    InvalidCredential(#[from] x0k_user_credential::InvalidCredential),

    /// A root act's assertion, or a new credential's proof, did not verify against the credential
    #[error("the assertion does not verify: {0}")]
    AssertionRefused(#[from] x0k_user_credential::Refusal),
}

#[cfg(not(target_os = "ios"))]
impl Fido2Error {
    /// A ctap-hid-fido2 failure of `op`: [`Fido2Error::KeyBusy`] when the key
    /// stayed busy with another program's transaction, else
    /// [`Fido2Error::Ctap2`] naming `op` and the library's words.
    pub fn from_ctap(op: &str, error: &anyhow::Error) -> Self {
        if is_key_busy(error) {
            Fido2Error::KeyBusy
        } else {
            Fido2Error::Ctap2(format!("{op} failed: {error:#}"))
        }
    }
}

/// Whether a ctap-hid-fido2 failure is the key staying busy with another
/// program's transaction.
#[cfg(not(target_os = "ios"))]
pub fn is_key_busy(error: &anyhow::Error) -> bool {
    #[cfg(feature = "x0k-integration")]
    {
        error.chain().any(|cause| cause.is::<ctap_hid_fido2::ChannelBusy>())
    }
    #[cfg(not(feature = "x0k-integration"))]
    {
        error.chain().any(|cause| {
            let msg = cause.to_string();
            msg.contains("CHANNEL_BUSY") || msg.contains("ERR_CHANNEL_BUSY")
        })
    }
}

#[cfg(all(test, not(target_os = "ios")))]
mod tests {
    use super::*;

    #[test]
    fn a_key_busy_past_the_wait_says_so_in_plain_words() {
        #[cfg(feature = "x0k-integration")]
        let busy = anyhow::Error::new(ctap_hid_fido2::ChannelBusy).context("get_assertion");
        #[cfg(not(feature = "x0k-integration"))]
        let busy = anyhow::anyhow!("CTAPHID_ERR_CHANNEL_BUSY").context("get_assertion");
        let error = Fido2Error::from_ctap("get_assertion", &busy);
        assert!(matches!(error, Fido2Error::KeyBusy), "{error:?}");
        assert_eq!(error.to_string(), "another program is using the security key; try again");

        let other = anyhow::anyhow!("response_status err = 0x2E CTAP2_ERR_NO_CREDENTIALS");
        assert!(matches!(Fido2Error::from_ctap("get_assertion", &other), Fido2Error::Ctap2(_)));
    }
}
