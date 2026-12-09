//! FIDO2 hardware security key integration for x0k-daemon identity unlock
//!
//! Uses a platform-abstracted backend (`SecurityKeyBackend` trait) to
//! derive a hardware-bound decryption key from a Token2 (or any FIDO2)
//! security key. Desktop uses USB HID via `ctap-hid-fido2`; iOS uses
//! ASAuthorization with the PRF extension for NFC/USB-C transport.
//!
//! # Security Model
//!
//! - The token stores an internal HMAC key that never leaves the hardware
//! - Given a salt (stored on disk, non-secret), the token computes
//!   `HMAC-SHA256(internal_key, salt)` → 32-byte secret
//! - This secret is run through HKDF-SHA256 to produce an AES-256-GCM key
//! - That key encrypts/decrypts the identity secrets (seed phrase, iroh key)
//! - An attacker with disk access alone cannot derive the key
//!
//! Separately, [`approval`] registers a plain signing credential used only to
//! prove the owner's physical presence for a challenge (owner consent at
//! pairing-ticket mint time); it derives no key. The same plumbing makes a
//! security key a user credential and answers a root act's challenge with
//! it, from any device the key is plugged into.
//!
//! # Usage
//!
//! ```rust,no_run
//! use x0k_fido2::{backend, enrollment};
//!
//! // One-time enrollment (requires current password to access identity)
//! let backend = backend::discover_backend().unwrap();
//! let (enrollment_data, derived_key) = enrollment::enroll(backend.as_ref(), Some("1234"), None).unwrap();
//!
//! // Auto-unlock at daemon startup
//! // let result = unlock::unlock(identity_path, Some("1234")).await;
//! ```

pub mod approval;
pub mod backend;
#[cfg(target_os = "ios")]
pub mod backend_ios;
#[cfg(not(target_os = "ios"))]
pub mod backend_usb;
#[cfg(test)]
mod debug_leaks;
#[cfg(not(target_os = "ios"))]
pub mod device;
pub mod enrollment;
pub mod error;
#[cfg(not(target_os = "ios"))]
pub mod monitor;
pub mod storage;
pub mod unlock;

pub use error::Fido2Error;
pub use storage::Fido2DerivedKey;
