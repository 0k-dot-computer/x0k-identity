//! Platform-agnostic FIDO2 security key backend trait
//!
//! Abstracts over device discovery and CTAP2 operations so that
//! different transports (USB HID, iOS ASAuthorization, Android FIDO2 API)
//! can be used interchangeably.

use crate::error::Fido2Error;
use crate::storage::Fido2DerivedKey;

/// What a platform backend supports
#[derive(Debug, Clone)]
pub struct BackendCapabilities {
    /// Whether hmac-secret (or PRF equivalent) is supported
    pub hmac_secret: bool,
    /// Whether credBlob storage is supported
    pub cred_blob: bool,
    /// Maximum credBlob size (if supported)
    pub max_cred_blob_length: Option<u32>,
    /// AAGUID of the connected authenticator
    pub aaguid: Option<Vec<u8>>,
    /// Backend identifier for enrollment metadata
    pub backend_name: &'static str,
}

/// Result from credential creation (platform-agnostic)
#[derive(Debug, Clone)]
pub struct CredentialCreationResult {
    /// Raw credential ID bytes
    pub credential_id: Vec<u8>,
    /// Authenticator Attestation GUID
    pub aaguid: Vec<u8>,
    /// Whether credBlob was successfully stored
    pub cred_blob_stored: bool,
}

/// Platform-specific FIDO2 security key operations.
///
/// All methods are blocking/synchronous. Call sites in x0k-core wrap
/// these in `tokio::task::spawn_blocking`. iOS implementations use
/// `DispatchSemaphore` to block until the system UI completes.
pub trait SecurityKeyBackend: Send {
    /// Query device capabilities
    fn capabilities(&self) -> Result<BackendCapabilities, Fido2Error>;

    /// Create a new FIDO2 credential with hmac-secret/PRF extension.
    ///
    /// Optionally stores `seed_entropy` in the credential's credBlob
    /// (not supported on all platforms — check capabilities first).
    fn create_credential(
        &self,
        pin: Option<&str>,
        seed_entropy: Option<&[u8]>,
    ) -> Result<CredentialCreationResult, Fido2Error>;

    /// Perform assertion to derive a 32-byte key from hmac-secret/PRF.
    fn perform_assertion(
        &self,
        pin: Option<&str>,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Result<Fido2DerivedKey, Fido2Error>;

    /// Perform assertion that also retrieves stored credBlob data.
    ///
    /// Returns `Fido2Error::CredBlobNotSupported` on platforms that
    /// don't support credBlob (e.g., iOS via ASAuthorization).
    fn retrieve_with_cred_blob(
        &self,
        pin: Option<&str>,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Result<(Fido2DerivedKey, Vec<u8>), Fido2Error>;
}

/// Discover and open a suitable security key backend for this platform.
///
/// On desktop: opens the first USB HID FIDO2 device with hmac-secret support.
/// On iOS: returns an ASAuthorization-based backend (NFC/USB-C transport).
#[cfg(not(target_os = "ios"))]
pub fn discover_backend() -> Result<Box<dyn SecurityKeyBackend>, Fido2Error> {
    crate::backend_usb::UsbHidBackend::discover()
}

#[cfg(target_os = "ios")]
pub fn discover_backend() -> Result<Box<dyn SecurityKeyBackend>, Fido2Error> {
    crate::backend_ios::IosSecurityKeyBackend::discover()
}

/// Check if any security key backend is available without opening it.
#[cfg(not(target_os = "ios"))]
pub fn is_backend_available() -> bool {
    crate::device::is_device_present()
}

#[cfg(target_os = "ios")]
pub fn is_backend_available() -> bool {
    // iOS always reports available — the system NFC/USB-C dialog handles
    // device discovery at interaction time, not ahead of time
    true
}
