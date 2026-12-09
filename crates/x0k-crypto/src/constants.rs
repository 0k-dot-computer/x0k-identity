//! Application constants
//!
//! This module provides compile-time constants and runtime configuration
//! values for the x0k system. Values are loaded from config files via x0k-env
//! with fallback to sensible defaults.

#[cfg(feature = "x0k-integration")]
use x0k_env::tunable_const;

#[cfg(not(feature = "x0k-integration"))]
macro_rules! tunable_const {
    ("x0k-core", "buffers.event_channel_capacity", usize) => { EVENT_CHANNEL_CAPACITY };
    ("x0k-core", "buffers.default_buffer_size", usize) => { DEFAULT_BUFFER_SIZE };
    ("x0k-core", "buffers.default_events_per_chunk", usize) => { DEFAULT_EVENTS_PER_CHUNK };
    ("x0k-core", "buffers.default_max_chunk_size", usize) => { DEFAULT_MAX_CHUNK_SIZE };
    ("x0k-core", "buffers.default_compaction_threshold", usize) => { DEFAULT_COMPACTION_THRESHOLD };
    ("x0k-core", "buffers.default_recent_window", usize) => { DEFAULT_RECENT_WINDOW };
    ("x0k-core", "buffers.default_max_seen_hashes", usize) => { DEFAULT_MAX_SEEN_HASHES };
    ("x0k-core", "buffers.default_flush_interval_ms", u64) => { DEFAULT_FLUSH_INTERVAL_MS };
    ("x0k-core", "buffers.persist_quiesce_ms", u64) => { PERSIST_QUIESCE_MS };
    ("x0k-core", "buffers.persist_max_staleness_ms", u64) => { PERSIST_MAX_STALENESS_MS };
    ("x0k-core", "memory.high_memory_threshold", usize) => { HIGH_MEMORY_THRESHOLD };
    ("x0k-core", "memory.high_avg_event_size", f64) => { HIGH_AVG_EVENT_SIZE };
    ("x0k-core", "memory.high_event_count", usize) => { HIGH_EVENT_COUNT };
    ("x0k-core", "memory.min_events_for_size_check", usize) => { MIN_EVENTS_FOR_SIZE_CHECK };
    ("x0k-core", "display.max_recent_searches", usize) => { MAX_RECENT_SEARCHES };
    ("x0k-core", "display.max_recent_documents", usize) => { MAX_RECENT_DOCUMENTS };
    ("x0k-core", "search.title_field_weight", f32) => { TITLE_FIELD_WEIGHT };
    ("x0k-core", "search.content_field_weight", f32) => { CONTENT_FIELD_WEIGHT };
    ("x0k-core", "search.default_field_weight", f32) => { DEFAULT_FIELD_WEIGHT };
    ("x0k-core", "search.exact_match_score", f32) => { EXACT_MATCH_SCORE };
    ("x0k-core", "search.partial_match_score", f32) => { PARTIAL_MATCH_SCORE };
    ("x0k-core", "search.snippet_context_size", usize) => { SNIPPET_CONTEXT_SIZE };
    ("x0k-core", "search.max_snippet_length", usize) => { MAX_SNIPPET_LENGTH };
    ("x0k-core", "network.event_journal_sync_batch_size", usize) => { EVENT_JOURNAL_SYNC_BATCH_SIZE };
}

/// Helper to get config value with fallback for always-runtime-configurable values
fn get_config_u64(_path: &str, default: u64) -> u64 {
    #[cfg(feature = "x0k-integration")]
    {
        x0k_env::get_config_u64("x0k-core", _path, default)
    }
    #[cfg(not(feature = "x0k-integration"))]
    {
        default
    }
}

fn get_config_u32(_path: &str, default: u32) -> u32 {
    #[cfg(feature = "x0k-integration")]
    {
        x0k_env::get_config_u32("x0k-core", _path, default)
    }
    #[cfg(not(feature = "x0k-integration"))]
    {
        default
    }
}

/// Timeout and duration constants
/// These are always runtime configurable as they may need production tuning
pub mod timeouts {
    use super::*;

    /// QR code expiration time for device pairing (10 minutes)
    pub fn pairing_expiry_secs() -> u64 {
        get_config_u64("timeouts.pairing_expiry_secs", 600)
    }

    /// Recent device threshold for QR code generation (24 hours)
    pub fn recent_device_threshold_secs() -> u64 {
        get_config_u64("timeouts.recent_device_threshold_secs", 86400)
    }

    /// Session shutdown grace period (100ms)
    pub fn shutdown_grace_period_ms() -> u64 {
        get_config_u64("timeouts.shutdown_grace_period_ms", 100)
    }
}

/// Buffer size and capacity constants
/// These are tunable in development, compiled in release
pub mod buffers {
    #[cfg(feature = "x0k-integration")]
    use super::*;

    /// Default capacity for event broadcast channels
    pub const EVENT_CHANNEL_CAPACITY: usize = 1000;

    pub fn event_channel_capacity() -> usize {
        tunable_const!("x0k-core", "buffers.event_channel_capacity", usize)
    }

    /// Default buffer size for event journal operations
    pub const DEFAULT_BUFFER_SIZE: usize = 100;

    pub fn default_buffer_size() -> usize {
        tunable_const!("x0k-core", "buffers.default_buffer_size", usize)
    }

    /// Default events per chunk in event journals
    pub const DEFAULT_EVENTS_PER_CHUNK: usize = 1000;

    pub fn default_events_per_chunk() -> usize {
        tunable_const!("x0k-core", "buffers.default_events_per_chunk", usize)
    }

    /// Default maximum chunk size (1MB)
    pub const DEFAULT_MAX_CHUNK_SIZE: usize = 1024 * 1024;

    pub fn default_max_chunk_size() -> usize {
        tunable_const!("x0k-core", "buffers.default_max_chunk_size", usize)
    }

    /// Default compaction threshold
    pub const DEFAULT_COMPACTION_THRESHOLD: usize = 1000;

    pub fn default_compaction_threshold() -> usize {
        tunable_const!("x0k-core", "buffers.default_compaction_threshold", usize)
    }

    /// Default recent window size
    pub const DEFAULT_RECENT_WINDOW: usize = 100;

    pub fn default_recent_window() -> usize {
        tunable_const!("x0k-core", "buffers.default_recent_window", usize)
    }

    /// Default maximum seen hashes
    pub const DEFAULT_MAX_SEEN_HASHES: usize = 10000;

    pub fn default_max_seen_hashes() -> usize {
        tunable_const!("x0k-core", "buffers.default_max_seen_hashes", usize)
    }

    /// Default flush interval in milliseconds
    pub const DEFAULT_FLUSH_INTERVAL_MS: u64 = 1000;

    pub fn default_flush_interval_ms() -> u64 {
        tunable_const!("x0k-core", "buffers.default_flush_interval_ms", u64)
    }

    /// Persistence quiescence threshold in milliseconds.
    /// A dirty document is only persisted after it stops changing for this long.
    pub const PERSIST_QUIESCE_MS: u64 = 2000;

    pub fn persist_quiesce_ms() -> u64 {
        tunable_const!("x0k-core", "buffers.persist_quiesce_ms", u64)
    }

    /// Maximum staleness in milliseconds before a continuously-dirty document
    /// is persisted regardless of ongoing changes.
    pub const PERSIST_MAX_STALENESS_MS: u64 = 30000;

    pub fn persist_max_staleness_ms() -> u64 {
        tunable_const!("x0k-core", "buffers.persist_max_staleness_ms", u64)
    }
}

/// Memory usage thresholds
/// These are tunable in development, compiled in release
pub mod memory {
    #[cfg(feature = "x0k-integration")]
    use super::*;

    /// High memory threshold (50MB)
    pub const HIGH_MEMORY_THRESHOLD: usize = 50 * 1024 * 1024;

    pub fn high_memory_threshold() -> usize {
        tunable_const!("x0k-core", "memory.high_memory_threshold", usize)
    }

    /// High average event size threshold (100KB)
    pub const HIGH_AVG_EVENT_SIZE: f64 = 100.0 * 1024.0;

    pub fn high_avg_event_size() -> f64 {
        tunable_const!("x0k-core", "memory.high_avg_event_size", f64)
    }

    /// High event count threshold
    pub const HIGH_EVENT_COUNT: usize = 10_000;

    pub fn high_event_count() -> usize {
        tunable_const!("x0k-core", "memory.high_event_count", usize)
    }

    /// Minimum events required for size checking
    pub const MIN_EVENTS_FOR_SIZE_CHECK: usize = 100;

    pub fn min_events_for_size_check() -> usize {
        tunable_const!("x0k-core", "memory.min_events_for_size_check", usize)
    }
}

/// Resource and format constants
/// These are true constants - part of the protocol
pub mod resources {
    /// Prefix for document resource identifiers
    pub const DOCUMENT_RESOURCE_PREFIX: &str = "document:";
}

/// Display and UI constants
/// These are tunable in development, compiled in release
pub mod display {
    #[cfg(feature = "x0k-integration")]
    use super::*;

    /// Maximum number of recent searches to keep
    pub const MAX_RECENT_SEARCHES: usize = 20;

    pub fn max_recent_searches() -> usize {
        tunable_const!("x0k-core", "display.max_recent_searches", usize)
    }

    /// Maximum number of recent documents to track
    pub const MAX_RECENT_DOCUMENTS: usize = 100;

    pub fn max_recent_documents() -> usize {
        tunable_const!("x0k-core", "display.max_recent_documents", usize)
    }
}

/// Common error messages
/// These are true constants - no need to configure
pub mod errors {
    /// Error when resource field is empty
    pub const ERR_EMPTY_RESOURCE: &str = "Resource cannot be empty";

    /// Error when to_did field is empty
    pub const ERR_EMPTY_TO_DID: &str = "to_did cannot be empty";

    /// Error when from_did field is empty
    pub const ERR_EMPTY_FROM_DID: &str = "from_did cannot be empty";

    /// Error when granted_by field is empty
    pub const ERR_EMPTY_GRANTED_BY: &str = "granted_by cannot be empty";

    /// Error when revoked_by field is empty
    pub const ERR_EMPTY_REVOKED_BY: &str = "revoked_by cannot be empty";

    /// Error when expiration time is in the past
    pub const ERR_PAST_EXPIRATION: &str = "Expiration time cannot be in the past";

    /// Error when session is already running
    pub const ERR_SESSION_RUNNING: &str = "Session is already running";

    /// Error when password setup is required before starting session
    pub const ERR_PASSWORD_REQUIRED: &str =
        "Session has temporary seed phrase. Call setup_password() before start().";

    /// Error when no identity is found
    pub const ERR_NO_IDENTITY_FOUND: &str = "No identity found. Use new_with_new_identity() + setup_password() or new_with_identity_recovery() to set up identity first.";
}

/// Search scoring constants
/// These are tunable in development for algorithm tuning
pub mod search {
    #[cfg(feature = "x0k-integration")]
    use super::*;

    /// Weight for title field matches
    pub const TITLE_FIELD_WEIGHT: f32 = 2.0;

    pub fn title_field_weight() -> f32 {
        tunable_const!("x0k-core", "search.title_field_weight", f32)
    }

    /// Weight for content field matches
    pub const CONTENT_FIELD_WEIGHT: f32 = 1.0;

    pub fn content_field_weight() -> f32 {
        tunable_const!("x0k-core", "search.content_field_weight", f32)
    }

    /// Weight for other field matches
    pub const DEFAULT_FIELD_WEIGHT: f32 = 0.5;

    pub fn default_field_weight() -> f32 {
        tunable_const!("x0k-core", "search.default_field_weight", f32)
    }

    /// Score for exact word matches
    pub const EXACT_MATCH_SCORE: f32 = 1.0;

    pub fn exact_match_score() -> f32 {
        tunable_const!("x0k-core", "search.exact_match_score", f32)
    }

    /// Score for partial word matches
    pub const PARTIAL_MATCH_SCORE: f32 = 0.5;

    pub fn partial_match_score() -> f32 {
        tunable_const!("x0k-core", "search.partial_match_score", f32)
    }

    /// Snippet context size (characters before/after match)
    pub const SNIPPET_CONTEXT_SIZE: usize = 50;

    pub fn snippet_context_size() -> usize {
        tunable_const!("x0k-core", "search.snippet_context_size", usize)
    }

    /// Maximum snippet length
    pub const MAX_SNIPPET_LENGTH: usize = 200;

    pub fn max_snippet_length() -> usize {
        tunable_const!("x0k-core", "search.max_snippet_length", usize)
    }
}

/// DID Authentication constants
/// These are always runtime configurable for security tuning
pub mod did_auth {
    use super::*;

    /// Challenge timeout in seconds
    pub fn challenge_timeout_secs() -> u64 {
        get_config_u64("did_auth.challenge_timeout_secs", 30)
    }

    /// Maximum age for challenges in seconds (prevents replay attacks)
    pub fn max_challenge_age_secs() -> u64 {
        get_config_u64("did_auth.max_challenge_age_secs", 60)
    }

    /// Rate limiting: Maximum challenges per peer per hour
    pub fn max_challenges_per_peer_per_hour() -> u32 {
        get_config_u32("did_auth.max_challenges_per_peer_per_hour", 10)
    }

    /// Rate limiting: Authentication failure backoff time in seconds
    pub fn auth_failure_backoff_secs() -> u64 {
        get_config_u64("did_auth.auth_failure_backoff_secs", 60)
    }

    /// Rate limiting: Maximum consecutive failures before blocking peer
    pub fn max_consecutive_failures() -> u32 {
        get_config_u32("did_auth.max_consecutive_failures", 5)
    }
}

/// Backpressure and channel capacity constants
/// These define bounded channel sizes for the IPC/event pipeline
pub mod backpressure {
    /// Capacity for the EventEmitter → SystemEventJournal channel
    pub const EVENT_EMITTER_CAPACITY: usize = 1024;

    /// Capacity for SystemStateStore subscriber channels
    pub const SYSTEM_JOURNAL_SUBSCRIBER_CAPACITY: usize = 256;

    /// Capacity for DocumentChangeRegistry subscriber channels
    pub const DOCUMENT_SUBSCRIBER_CAPACITY: usize = 128;

    /// Capacity for daemon IPC writer channels (per connection)
    pub const DAEMON_WRITER_CAPACITY: usize = 256;

    /// Capacity for daemon subscription event forwarding channels
    pub const DAEMON_SUBSCRIPTION_EVENT_CAPACITY: usize = 256;

    /// Maximum number of active subscriptions across all daemon connections
    pub const MAX_SUBSCRIPTIONS: usize = 512;
}

/// Network and synchronization constants
pub mod network {
    #[cfg(feature = "x0k-integration")]
    use super::*;

    /// Default batch size for event journal sync operations
    /// Smaller values reduce latency but increase overhead
    /// Larger values improve throughput but increase latency
    pub const EVENT_JOURNAL_SYNC_BATCH_SIZE: usize = 100;

    pub fn event_journal_sync_batch_size() -> usize {
        tunable_const!("x0k-core", "network.event_journal_sync_batch_size", usize)
    }
}
