//! iOS security key backend via ASAuthorization framework
//!
//! Uses ASAuthorizationSecurityKeyPublicKeyCredentialProvider for
//! NFC and USB-C security key communication on iOS 16+. Derives
//! keys via the PRF (Pseudo-Random Function) extension (iOS 17+),
//! which is the WebAuthn wrapper around CTAP2 hmac-secret.
//!
//! Swift FFI functions are defined in Fido2Bridge.swift and linked
//! at build time (same pattern as SecurityBridge.swift).

use crate::backend::{BackendCapabilities, CredentialCreationResult, SecurityKeyBackend};
use crate::error::Fido2Error;
use crate::storage::Fido2DerivedKey;
use tracing::debug;

use crate::enrollment::RPID;

// Each is an `@_cdecl` function in Fido2Bridge.swift taking
// `UnsafePointer<UInt8>` / `Int` pairs, which `*const u8` / `usize` match in
// size and ABI. Each copies its inputs into Swift `String` / `Data` values
// before presenting any UI, blocks until the authorization finishes, writes
// output only through its `out_*` pointers and within their lengths, and keeps
// no pointer after it returns.
unsafe extern "C" {
    /// Create a FIDO2 credential via ASAuthorization (NFC/USB-C).
    /// Returns credential_id length on success, negative on error.
    fn ios_fido2_create_credential(
        rpid_ptr: *const u8,
        rpid_len: usize,
        challenge_ptr: *const u8,
        challenge_len: usize,
        out_credential_id: *mut u8,
        out_cred_id_len: usize,
        out_aaguid: *mut u8,
        out_aaguid_len: usize,
    ) -> i32;

    /// Perform a FIDO2 assertion with PRF extension via ASAuthorization.
    /// Writes 32-byte PRF output to out_secret. Returns 32 on success, negative on error.
    fn ios_fido2_perform_assertion(
        rpid_ptr: *const u8,
        rpid_len: usize,
        challenge_ptr: *const u8,
        challenge_len: usize,
        credential_id_ptr: *const u8,
        credential_id_len: usize,
        salt_ptr: *const u8,
        salt_len: usize,
        out_secret: *mut u8,
        out_secret_len: usize,
    ) -> i32;

    /// Check if security key APIs are available (iOS 16+ with ASAuthorization).
    /// Returns 1 if available, 0 if not.
    fn ios_fido2_is_available() -> i32;
}

/// iOS ASAuthorization-based FIDO2 backend
pub struct IosSecurityKeyBackend;

impl IosSecurityKeyBackend {
    /// Create an iOS backend instance.
    /// Always succeeds — actual device interaction happens at operation time
    /// when the system presents the NFC/USB-C dialog.
    pub fn discover() -> Result<Box<dyn SecurityKeyBackend>, Fido2Error> {
        // SAFETY: no arguments and no pointers; the bridge only checks the OS version.
        let available = unsafe { ios_fido2_is_available() };
        if available != 1 {
            return Err(Fido2Error::NoDeviceFound);
        }
        Ok(Box::new(Self))
    }
}

impl SecurityKeyBackend for IosSecurityKeyBackend {
    fn capabilities(&self) -> Result<BackendCapabilities, Fido2Error> {
        Ok(BackendCapabilities {
            hmac_secret: true, // via PRF extension
            cred_blob: false,  // not exposed by ASAuthorization
            max_cred_blob_length: None,
            aaguid: None, // discovered at credential creation time
            backend_name: "ios-asauth",
        })
    }

    fn create_credential(
        &self,
        _pin: Option<&str>, // iOS handles PIN via system UI
        seed_entropy: Option<&[u8]>,
    ) -> Result<CredentialCreationResult, Fido2Error> {
        if seed_entropy.is_some() {
            // credBlob not available via ASAuthorization
            return Err(Fido2Error::CredBlobNotSupported);
        }

        let challenge: [u8; 32] = rand::random();
        let rpid_bytes = RPID.as_bytes();

        let mut credential_id_buf = [0u8; 256];
        let mut aaguid_buf = [0u8; 16];

        debug!("Creating FIDO2 credential via iOS ASAuthorization");
        // SAFETY: the inputs are borrowed and both buffers owned for the call. The bridge writes at
        // most each buffer's length into it and returns -1 rather than overrun, so a non-negative
        // result is at most `credential_id_buf.len()` and the slice below stays in bounds.
        let result = unsafe {
            ios_fido2_create_credential(
                rpid_bytes.as_ptr(),
                rpid_bytes.len(),
                challenge.as_ptr(),
                challenge.len(),
                credential_id_buf.as_mut_ptr(),
                credential_id_buf.len(),
                aaguid_buf.as_mut_ptr(),
                aaguid_buf.len(),
            )
        };

        if result < 0 {
            return Err(Fido2Error::Ctap2(format!(
                "iOS credential creation failed with code {}",
                result
            )));
        }

        let cred_id_len = result as usize;
        debug!("iOS credential created: {} bytes", cred_id_len);

        Ok(CredentialCreationResult {
            credential_id: credential_id_buf[..cred_id_len].to_vec(),
            aaguid: aaguid_buf.to_vec(),
            cred_blob_stored: false,
        })
    }

    fn perform_assertion(
        &self,
        _pin: Option<&str>, // iOS handles PIN via system UI
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Result<Fido2DerivedKey, Fido2Error> {
        let challenge: [u8; 32] = rand::random();
        let rpid_bytes = RPID.as_bytes();

        let mut secret_buf = [0u8; 32];

        debug!("Performing iOS FIDO2 assertion with PRF extension");
        // SAFETY: the four inputs are borrowed and `secret_buf` owned for the call. The bridge
        // refuses an `out_secret_len` under 32 and writes exactly 32 bytes into `secret_buf`.
        let result = unsafe {
            ios_fido2_perform_assertion(
                rpid_bytes.as_ptr(),
                rpid_bytes.len(),
                challenge.as_ptr(),
                challenge.len(),
                credential_id.as_ptr(),
                credential_id.len(),
                salt.as_ptr(),
                salt.len(),
                secret_buf.as_mut_ptr(),
                secret_buf.len(),
            )
        };

        if result < 0 {
            return Err(Fido2Error::Ctap2(format!(
                "iOS assertion failed with code {}",
                result
            )));
        }

        if result != 32 {
            return Err(Fido2Error::Ctap2(format!(
                "iOS PRF returned {} bytes, expected 32",
                result
            )));
        }

        debug!("Got 32-byte PRF output from iOS security key");
        Ok(Fido2DerivedKey::from_hmac_secret(secret_buf))
    }

    fn retrieve_with_cred_blob(
        &self,
        _pin: Option<&str>,
        _credential_id: &[u8],
        _salt: &[u8; 32],
    ) -> Result<(Fido2DerivedKey, Vec<u8>), Fido2Error> {
        Err(Fido2Error::CredBlobNotSupported)
    }
}
