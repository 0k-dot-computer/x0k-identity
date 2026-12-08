//! Background monitor for FIDO2 device insertion
//!
//! Polls for USB device presence at a configurable interval and
//! notifies when a FIDO2 token becomes available.

use crate::device;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tracing::{debug, info, trace};

/// Default polling interval for device detection
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(30);

/// Monitor for FIDO2 device insertion events
pub struct Fido2DeviceMonitor {
    /// Notified when a device is detected
    device_detected: Arc<Notify>,
    /// Polling interval
    poll_interval: Duration,
}

impl Fido2DeviceMonitor {
    /// Create a new monitor with default polling interval
    pub fn new() -> Self {
        Self {
            device_detected: Arc::new(Notify::new()),
            poll_interval: DEFAULT_POLL_INTERVAL,
        }
    }

    /// Create with a custom polling interval
    pub fn with_interval(interval: Duration) -> Self {
        Self {
            device_detected: Arc::new(Notify::new()),
            poll_interval: interval,
        }
    }

    /// Get a notifier that fires when a FIDO2 device is detected
    pub fn notifier(&self) -> Arc<Notify> {
        self.device_detected.clone()
    }

    /// Run the polling loop until shutdown is signaled
    ///
    /// This should be spawned as a background task. It polls for FIDO2 devices
    /// and notifies waiters when one appears.
    pub async fn run(&self, shutdown: Arc<Notify>) {
        info!(
            "FIDO2 device monitor started (polling every {:?})",
            self.poll_interval
        );

        let mut device_was_present = false;

        loop {
            tokio::select! {
                _ = shutdown.notified() => {
                    info!("FIDO2 device monitor shutting down");
                    return;
                }
                _ = tokio::time::sleep(self.poll_interval) => {
                    let device_present = device::is_device_present_uncached();

                    if device_present && !device_was_present {
                        info!("FIDO2 device detected");
                        self.device_detected.notify_waiters();
                    } else if !device_present && device_was_present {
                        debug!("FIDO2 device removed");
                    } else {
                        trace!("FIDO2 device poll: present={}", device_present);
                    }

                    device_was_present = device_present;
                }
            }
        }
    }
}

impl Default for Fido2DeviceMonitor {
    fn default() -> Self {
        Self::new()
    }
}
