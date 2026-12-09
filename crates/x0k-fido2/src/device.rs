//! FIDO2 device enumeration and capability detection
//!
//! Discovers connected FIDO2 USB HID devices and checks for
//! hmac-secret extension support.

use crate::error::Fido2Error;
use ctap_hid_fido2::{Cfg, FidoKeyHid, FidoKeyHidFactory, HidInfo};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::{debug, info};

/// Default freshness window for coarse device-presence checks.
///
/// A HID enumeration walks sysfs/udev and can be expensive on Linux. Presence
/// checks drive background auto-unlock and status affordances, so they should
/// not rescan the USB device tree on every caller.
pub const DEFAULT_PRESENCE_CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy)]
struct CachedPresence {
    checked_at: Instant,
    present: bool,
}

static PRESENCE_CACHE: OnceLock<Mutex<Option<CachedPresence>>> = OnceLock::new();

fn presence_cache() -> &'static Mutex<Option<CachedPresence>> {
    PRESENCE_CACHE.get_or_init(|| Mutex::new(None))
}

fn lock_presence_cache() -> std::sync::MutexGuard<'static, Option<CachedPresence>> {
    presence_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn update_presence_cache(present: bool) {
    *lock_presence_cache() = Some(CachedPresence {
        checked_at: Instant::now(),
        present,
    });
}

/// Information about a discovered FIDO2 device
#[derive(Debug, Clone)]
pub struct Fido2DeviceInfo {
    /// Vendor ID
    pub vendor_id: u16,
    /// Product ID
    pub product_id: u16,
    /// Product name (if available)
    pub product_name: String,
    /// Whether the device supports hmac-secret
    pub hmac_secret_supported: bool,
    /// AAGUID (Authenticator Attestation GUID)
    pub aaguid: Option<Vec<u8>>,
}

/// Enumerate all connected FIDO2 devices
pub fn enumerate_devices() -> Vec<HidInfo> {
    let devices = ctap_hid_fido2::get_fidokey_devices();
    update_presence_cache(!devices.is_empty());
    debug!("Found {} FIDO2 device(s)", devices.len());
    devices
}

/// Check if any FIDO2 device is currently connected
pub fn is_device_present() -> bool {
    is_device_present_with_cache(DEFAULT_PRESENCE_CACHE_TTL)
}

/// Check if any FIDO2 device is currently connected, reusing recent results.
pub fn is_device_present_with_cache(ttl: Duration) -> bool {
    if let Some(cached) = *lock_presence_cache() {
        if cached.checked_at.elapsed() <= ttl {
            return cached.present;
        }
    }

    is_device_present_uncached()
}

/// Check if any FIDO2 device is currently connected by forcing HID enumeration.
pub fn is_device_present_uncached() -> bool {
    !enumerate_devices().is_empty()
}

/// The library configuration every device is opened with.
///
/// The library prints its keep-alive prompt to stdout while it waits for a
/// touch. A daemon's stdout can be a pipe nobody reads, where that print
/// panics, so the prompt is empty; callers tell the user to touch the key.
fn device_cfg() -> Cfg {
    let mut cfg = Cfg::init();
    cfg.keep_alive_msg = String::new();
    cfg
}

/// Open the first available FIDO2 device
pub fn open_device() -> Result<FidoKeyHid, Fido2Error> {
    let devices = enumerate_devices();
    if devices.is_empty() {
        return Err(Fido2Error::NoDeviceFound);
    }

    let device = FidoKeyHidFactory::create(&device_cfg())
        .map_err(|e| Fido2Error::Ctap2(format!("Failed to open device: {}", e)))?;

    info!("Opened FIDO2 device");
    Ok(device)
}

/// Open a specific FIDO2 device by HID params
pub fn open_device_by_info(info: &HidInfo) -> Result<FidoKeyHid, Fido2Error> {
    let cfg = device_cfg();
    let device = FidoKeyHidFactory::create_by_params(std::slice::from_ref(&info.param), &cfg)
        .map_err(|e| Fido2Error::Ctap2(format!("Failed to open device: {}", e)))?;

    info!("Opened FIDO2 device: {}", info.product_string);
    Ok(device)
}

/// Check if a device supports the hmac-secret extension
pub fn supports_hmac_secret(device: &FidoKeyHid) -> Result<bool, Fido2Error> {
    use ctap_hid_fido2::fidokey::get_info::InfoParam;

    let supported = device
        .enable_info_param(&InfoParam::ExtensionsHmacSecret)
        .map_err(|e| Fido2Error::from_ctap("query device info", &e))?;

    debug!("hmac-secret supported: {}", supported);
    Ok(supported)
}

/// Get AAGUID from device info
pub fn get_aaguid(device: &FidoKeyHid) -> Result<Vec<u8>, Fido2Error> {
    let info = device
        .get_info()
        .map_err(|e| Fido2Error::from_ctap("get device info", &e))?;

    Ok(info.aaguid.clone())
}

/// Check if a device supports the credBlob extension
pub fn supports_cred_blob(device: &FidoKeyHid) -> Result<bool, Fido2Error> {
    use ctap_hid_fido2::fidokey::get_info::InfoParam;

    let supported = device
        .enable_info_param(&InfoParam::ExtensionsCredBlob)
        .map_err(|e| Fido2Error::from_ctap("query device info", &e))?;

    debug!("credBlob supported: {}", supported);
    Ok(supported)
}

/// Get the maximum credBlob length supported by the device
pub fn max_cred_blob_length(device: &FidoKeyHid) -> Result<u32, Fido2Error> {
    let info = device
        .get_info()
        .map_err(|e| Fido2Error::from_ctap("get device info", &e))?;

    debug!("max_cred_blob_length: {}", info.max_cred_blob_length);
    Ok(info.max_cred_blob_length)
}

/// Discover and return info about the first suitable FIDO2 device
/// (one that supports hmac-secret)
pub fn find_suitable_device() -> Result<FidoKeyHid, Fido2Error> {
    let device = open_device()?;

    if !supports_hmac_secret(&device)? {
        return Err(Fido2Error::HmacSecretNotSupported);
    }

    Ok(device)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_is_opened_with_no_keep_alive_prompt() {
        assert!(device_cfg().keep_alive_msg.is_empty());
    }
}
