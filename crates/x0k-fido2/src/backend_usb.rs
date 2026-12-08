//! USB HID backend for desktop platforms
//!
//! Wraps the existing `ctap-hid-fido2` crate to implement
//! `SecurityKeyBackend`. This is the default on Linux/macOS/Windows.

use crate::backend::{BackendCapabilities, CredentialCreationResult, SecurityKeyBackend};
use crate::device;
use crate::error::Fido2Error;
use crate::storage::Fido2DerivedKey;
use ctap_hid_fido2::fidokey::get_assertion::Extension as Gext;
use ctap_hid_fido2::fidokey::get_assertion::GetAssertionArgsBuilder;
use ctap_hid_fido2::fidokey::make_credential::Extension as Mext;
use ctap_hid_fido2::fidokey::make_credential::MakeCredentialArgsBuilder;
use ctap_hid_fido2::FidoKeyHid;
use tracing::debug;

use crate::enrollment::RPID;

/// USB HID FIDO2 backend holding an opened device
pub struct UsbHidBackend {
    device: FidoKeyHid,
}

impl UsbHidBackend {
    /// Discover and open the first suitable USB HID FIDO2 device
    pub fn discover() -> Result<Box<dyn SecurityKeyBackend>, Fido2Error> {
        let device = device::find_suitable_device()?;
        Ok(Box::new(Self { device }))
    }
}

impl SecurityKeyBackend for UsbHidBackend {
    fn capabilities(&self) -> Result<BackendCapabilities, Fido2Error> {
        let hmac_secret = device::supports_hmac_secret(&self.device)?;
        let cred_blob = device::supports_cred_blob(&self.device).unwrap_or(false);
        let max_cred_blob_length = if cred_blob {
            device::max_cred_blob_length(&self.device).ok()
        } else {
            None
        };
        let aaguid = device::get_aaguid(&self.device).ok();

        Ok(BackendCapabilities {
            hmac_secret,
            cred_blob,
            max_cred_blob_length,
            aaguid,
            backend_name: "usb-hid",
        })
    }

    fn create_credential(
        &self,
        pin: Option<&str>,
        seed_entropy: Option<&[u8]>,
    ) -> Result<CredentialCreationResult, Fido2Error> {
        let store_cred_blob = seed_entropy.is_some();

        if store_cred_blob {
            if !device::supports_cred_blob(&self.device)? {
                return Err(Fido2Error::CredBlobNotSupported);
            }
            let max_len = device::max_cred_blob_length(&self.device)?;
            let entropy_len = seed_entropy.unwrap().len() as u32;
            if entropy_len > max_len {
                return Err(Fido2Error::CredBlobTooLarge {
                    size: entropy_len,
                    max: max_len,
                });
            }
        }

        let challenge: [u8; 32] = rand::random();
        let mut builder = MakeCredentialArgsBuilder::new(RPID, &challenge);

        if let Some(p) = pin {
            builder = builder.pin(p);
        } else {
            builder = builder.without_pin_and_uv();
        }

        let mut extensions: Vec<Mext> = vec![Mext::HmacSecret(Some(true))];
        if let Some(entropy) = seed_entropy {
            extensions.push(Mext::CredBlob((Some(entropy.to_vec()), None)));
        }
        builder = builder.extensions(&extensions);

        let args = builder.build();

        debug!(
            "Creating FIDO2 credential via USB HID with hmac-secret{}",
            if store_cred_blob { " + credBlob" } else { "" }
        );
        let attestation = self
            .device
            .make_credential_with_args(&args)
            .map_err(|e| Fido2Error::from_ctap("make_credential", &e))?;

        let cred_blob_stored = if store_cred_blob {
            let stored = attestation
                .extensions
                .iter()
                .any(|ext| matches!(ext, Mext::CredBlob((_, Some(true)))));
            if !stored {
                return Err(Fido2Error::Ctap2(
                    "Authenticator did not confirm credBlob storage".to_string(),
                ));
            }
            true
        } else {
            false
        };

        Ok(CredentialCreationResult {
            credential_id: attestation.credential_descriptor.id.clone(),
            aaguid: attestation.aaguid.clone(),
            cred_blob_stored,
        })
    }

    fn perform_assertion(
        &self,
        pin: Option<&str>,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Result<Fido2DerivedKey, Fido2Error> {
        let challenge: [u8; 32] = rand::random();

        let mut builder = GetAssertionArgsBuilder::new(RPID, &challenge)
            .credential_id(credential_id)
            .extensions(&[Gext::HmacSecret(Some(*salt))]);

        if let Some(p) = pin {
            builder = builder.pin(p);
        } else {
            builder = builder.without_pin_and_uv();
        }

        let args = builder.build();

        debug!("Performing USB HID FIDO2 assertion with hmac-secret");
        let assertions = self
            .device
            .get_assertion_with_args(&args)
            .map_err(|e| Fido2Error::from_ctap("get_assertion", &e))?;

        let assertion = assertions
            .first()
            .ok_or_else(|| Fido2Error::Ctap2("No assertion returned".to_string()))?;

        for ext in &assertion.extensions {
            if let Gext::HmacSecret(Some(secret)) = ext {
                debug!("Got 32-byte hmac-secret from USB HID token");
                return Ok(Fido2DerivedKey::from_hmac_secret(*secret));
            }
        }

        Err(Fido2Error::Ctap2(
            "No hmac-secret in assertion response".to_string(),
        ))
    }

    fn retrieve_with_cred_blob(
        &self,
        pin: Option<&str>,
        credential_id: &[u8],
        salt: &[u8; 32],
    ) -> Result<(Fido2DerivedKey, Vec<u8>), Fido2Error> {
        let challenge: [u8; 32] = rand::random();

        let mut builder = GetAssertionArgsBuilder::new(RPID, &challenge)
            .credential_id(credential_id)
            .extensions(&[
                Gext::HmacSecret(Some(*salt)),
                Gext::CredBlob((Some(true), None)),
            ]);

        if let Some(p) = pin {
            builder = builder.pin(p);
        } else {
            builder = builder.without_pin_and_uv();
        }

        let args = builder.build();

        debug!("Performing USB HID FIDO2 assertion with hmac-secret + credBlob retrieval");
        let assertions = self
            .device
            .get_assertion_with_args(&args)
            .map_err(|e| Fido2Error::from_ctap("get_assertion", &e))?;

        let assertion = assertions
            .first()
            .ok_or_else(|| Fido2Error::Ctap2("No assertion returned".to_string()))?;

        let mut hmac_key: Option<Fido2DerivedKey> = None;
        let mut cred_blob: Option<Vec<u8>> = None;

        for ext in &assertion.extensions {
            match ext {
                Gext::HmacSecret(Some(secret)) => {
                    debug!("Got 32-byte hmac-secret from USB HID token");
                    hmac_key = Some(Fido2DerivedKey::from_hmac_secret(*secret));
                }
                Gext::CredBlob((_, Some(blob))) => {
                    debug!("Got {}-byte credBlob from USB HID token", blob.len());
                    cred_blob = Some(blob.clone());
                }
                _ => {}
            }
        }

        let key = hmac_key
            .ok_or_else(|| Fido2Error::Ctap2("No hmac-secret in assertion response".to_string()))?;
        let entropy = cred_blob
            .ok_or_else(|| Fido2Error::Ctap2("No credBlob in assertion response".to_string()))?;

        Ok((key, entropy))
    }
}
