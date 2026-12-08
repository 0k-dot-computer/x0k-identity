//! iOS Keychain-backed secure storage for trusted device session keys.
//!
//! Calls into Swift via C FFI — symbols provided by the iOS host app at link time.

use anyhow::Result;
use async_trait::async_trait;
use tracing::debug;

// FFI declarations — symbols provided by Swift SecurityBridge.swift
unsafe extern "C" {
    fn ios_keychain_store(
        key_ptr: *const u8,
        key_len: usize,
        val_ptr: *const u8,
        val_len: usize,
    ) -> i32;
    fn ios_keychain_load(
        key_ptr: *const u8,
        key_len: usize,
        out_ptr: *mut u8,
        out_len: usize,
    ) -> i32;
    fn ios_keychain_delete(key_ptr: *const u8, key_len: usize) -> i32;
    fn ios_keychain_exists(key_ptr: *const u8, key_len: usize) -> i32;
}

/// iOS Keychain-backed storage. Stateless — service name is hardcoded in Swift.
/// Keys are protected by `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
#[derive(Debug)]
pub struct KeychainSecureStorage;

#[async_trait]
impl super::SecureStorage for KeychainSecureStorage {
    async fn store_secure(&self, key: &str, data: &[u8]) -> Result<()> {
        let result =
            unsafe { ios_keychain_store(key.as_ptr(), key.len(), data.as_ptr(), data.len()) };
        if result == 0 {
            debug!("Stored {} bytes in Keychain for key: {}", data.len(), key);
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "Keychain store failed for key '{}': code {}",
                key,
                result
            ))
        }
    }

    async fn retrieve_secure(&self, key: &str) -> Result<Option<Vec<u8>>> {
        // Allocate buffer — session keys are 32 bytes, but allow up to 256
        let mut buf = vec![0u8; 256];
        let result =
            unsafe { ios_keychain_load(key.as_ptr(), key.len(), buf.as_mut_ptr(), buf.len()) };
        if result > 0 {
            buf.truncate(result as usize);
            debug!(
                "Retrieved {} bytes from Keychain for key: {}",
                buf.len(),
                key
            );
            Ok(Some(buf))
        } else if result == 0 {
            Ok(None)
        } else {
            Err(anyhow::anyhow!(
                "Keychain load failed for key '{}': code {}",
                key,
                result
            ))
        }
    }

    async fn delete_secure(&self, key: &str) -> Result<()> {
        let result = unsafe { ios_keychain_delete(key.as_ptr(), key.len()) };
        if result == 0 {
            debug!("Deleted Keychain item for key: {}", key);
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "Keychain delete failed for key '{}': code {}",
                key,
                result
            ))
        }
    }

    async fn exists_secure(&self, key: &str) -> Result<bool> {
        let result = unsafe { ios_keychain_exists(key.as_ptr(), key.len()) };
        match result {
            1 => Ok(true),
            0 => Ok(false),
            _ => Err(anyhow::anyhow!(
                "Keychain exists check failed for key '{}': code {}",
                key,
                result
            )),
        }
    }
}
