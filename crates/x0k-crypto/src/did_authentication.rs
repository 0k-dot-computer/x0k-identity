//! DID Authentication Protocol
//!
//! Provides cryptographic proof of DID ownership to prevent identity theft.
//!
//! This module addresses CRITICAL security vulnerabilities by implementing
//! a challenge-response protocol that verifies a peer actually controls
//! the private key corresponding to their claimed DID.

use crate::constants::did_auth;
use crate::{CryptoSignature, Did};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;
use tracing::{debug, warn};
use x0k_identity_types::NodeId;

/// Current Unix timestamp in seconds; 0 if the clock is before UNIX_EPOCH.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Cryptographically verifiable binding between NodeId and DID
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityAttestation {
    /// The network identity (iroh NodeId)
    pub node_id: NodeId,
    /// The application identity (DID)
    pub did: Did,
    /// When this attestation was created
    pub timestamp: u64,
    /// Signature over (node_id + did + timestamp) by DID private key
    pub signature: CryptoSignature,
}

impl IdentityAttestation {
    /// Create a new identity attestation
    pub fn new(node_id: NodeId, did: Did, timestamp: u64, signature: CryptoSignature) -> Self {
        Self {
            node_id,
            did,
            timestamp,
            signature,
        }
    }

    /// Create the data that should be signed for this attestation
    pub fn signature_data(&self) -> Vec<u8> {
        format!("{}:{}:{}", self.node_id, self.did.as_str(), self.timestamp).into_bytes()
    }

    /// Verify this attestation is valid
    pub fn verify(&self) -> Result<bool> {
        // Check timestamp is not too old
        let now = now();
        if now.saturating_sub(self.timestamp) > did_auth::max_challenge_age_secs() {
            bail!("Identity attestation timestamp too old");
        }

        // Verify signature
        let signature_data = self.signature_data();
        Ok(self
            .did
            .verify_signature(&signature_data, &self.signature)?)
    }
}

/// Challenge sent to peer to prove DID ownership
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DidOwnershipChallenge {
    /// Random challenge nonce
    pub challenge_nonce: [u8; 32],
    /// When this challenge was created
    pub timestamp: u64,
    /// The DID the peer claims to own
    pub claimed_did: Did,
}

/// Response to DID ownership challenge
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DidOwnershipResponse {
    /// The challenge being responded to
    pub challenge_nonce: [u8; 32],
    /// Signature over (challenge_nonce + timestamp + did) by DID private key
    pub signature: CryptoSignature,
    /// When this response was created
    pub timestamp: u64,
}

/// Active challenge tracking
#[derive(Debug, Clone)]
struct ActiveChallenge {
    challenge: DidOwnershipChallenge,
    created_at: std::time::Instant,
}

/// Rate limiting and failure tracking for a peer
#[derive(Debug, Clone)]
pub struct PeerAuthState {
    /// Challenge attempts in the last hour
    recent_challenges: Vec<std::time::Instant>,
    /// Consecutive authentication failures
    pub consecutive_failures: u32,
    /// Time when peer was blocked due to failures
    blocked_until: Option<std::time::Instant>,
}

impl Default for PeerAuthState {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerAuthState {
    pub fn new() -> Self {
        Self {
            recent_challenges: Vec::new(),
            consecutive_failures: 0,
            blocked_until: None,
        }
    }

    /// Check if peer is currently blocked
    pub fn is_blocked(&self) -> bool {
        if let Some(blocked_until) = self.blocked_until {
            std::time::Instant::now() < blocked_until
        } else {
            false
        }
    }

    /// Check if peer has exceeded challenge rate limit
    pub fn exceeds_rate_limit(&mut self) -> bool {
        let now = std::time::Instant::now();
        let one_hour_duration = std::time::Duration::from_secs(3600);

        // Remove old challenges (older than 1 hour)
        self.recent_challenges.retain(|&time| {
            if let Some(elapsed) = now.checked_duration_since(time) {
                elapsed < one_hour_duration
            } else {
                false // If duration calculation fails, consider it old
            }
        });

        // Check rate limit
        self.recent_challenges.len() >= did_auth::max_challenges_per_peer_per_hour() as usize
    }

    /// Record a new challenge attempt
    pub fn record_challenge(&mut self) {
        self.recent_challenges.push(std::time::Instant::now());
    }

    /// Record authentication failure
    pub fn record_failure(&mut self) {
        self.consecutive_failures += 1;

        if self.consecutive_failures >= did_auth::max_consecutive_failures() {
            // Block peer for backoff period
            self.blocked_until = Some(
                std::time::Instant::now()
                    + std::time::Duration::from_secs(did_auth::auth_failure_backoff_secs()),
            );
            debug!(
                "Peer blocked for {} consecutive authentication failures",
                self.consecutive_failures
            );
        }
    }

    /// Record successful authentication (resets failure count)
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.blocked_until = None;
    }
}

/// DID Authentication Manager
///
/// Manages challenge-response authentication to prevent identity spoofing
/// and provides DoS protection through rate limiting and failure tracking.
#[derive(Debug, Clone)]
pub struct DidAuthenticator {
    /// Active challenges by peer ID
    active_challenges: Arc<RwLock<HashMap<NodeId, ActiveChallenge>>>,
    /// Verified peer DID mappings
    verified_mappings: Arc<RwLock<HashMap<NodeId, Did>>>,
    /// Rate limiting and failure tracking by peer ID
    pub peer_auth_states: Arc<RwLock<HashMap<NodeId, PeerAuthState>>>,
}

impl Default for DidAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl DidAuthenticator {
    /// Create a new DID authenticator
    pub fn new() -> Self {
        Self {
            active_challenges: Arc::new(RwLock::new(HashMap::new())),
            verified_mappings: Arc::new(RwLock::new(HashMap::new())),
            peer_auth_states: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Generate a challenge for DID ownership proof with rate limiting
    ///
    /// SECURITY: Implements rate limiting to prevent DoS attacks through
    /// repeated challenge requests. This addresses HIGH-3 vulnerability.
    pub async fn create_challenge(
        &self,
        peer_id: NodeId,
        claimed_did: Did,
    ) -> Result<DidOwnershipChallenge> {
        // SECURITY: Check rate limiting and blocking
        {
            let mut auth_states = self.peer_auth_states.write().await;
            let auth_state = auth_states
                .entry(peer_id)
                .or_insert_with(PeerAuthState::new);

            // Check if peer is currently blocked
            if auth_state.is_blocked() {
                warn!("Rejecting challenge request from blocked peer {}", peer_id);
                bail!("Peer is temporarily blocked due to authentication failures");
            }

            // Check rate limiting
            if auth_state.exceeds_rate_limit() {
                warn!(
                    "Rejecting challenge request from peer {} - rate limit exceeded",
                    peer_id
                );
                bail!("Too many authentication attempts - rate limit exceeded");
            }

            // Record this challenge attempt
            auth_state.record_challenge();
        }
        // Generate random challenge
        let mut challenge_nonce = [0u8; 32];
        use rand::RngCore;
        rand::rng().fill_bytes(&mut challenge_nonce);

        let challenge = DidOwnershipChallenge {
            challenge_nonce,
            timestamp: now(),
            claimed_did,
        };

        // Store active challenge
        let active = ActiveChallenge {
            challenge: challenge.clone(),
            created_at: std::time::Instant::now(),
        };

        self.active_challenges.write().await.insert(peer_id, active);

        debug!(
            "Created DID ownership challenge for peer {} claiming DID {}",
            peer_id,
            challenge.claimed_did.as_str()
        );

        Ok(challenge)
    }

    /// Verify a response to a DID ownership challenge
    pub async fn verify_response(
        &self,
        peer_id: NodeId,
        response: DidOwnershipResponse,
    ) -> Result<bool> {
        // Get the active challenge
        let active_challenge = {
            let challenges = self.active_challenges.read().await;
            challenges.get(&peer_id).cloned()
        };

        let active = match active_challenge {
            Some(challenge) => challenge,
            None => {
                debug!("No active challenge found for peer {}", peer_id);
                return Ok(false);
            }
        };

        // Check if challenge has timed out
        if active.created_at.elapsed().as_secs() > did_auth::challenge_timeout_secs() {
            warn!("Challenge timed out for peer {}", peer_id);
            self.active_challenges.write().await.remove(&peer_id);
            return Ok(false);
        }

        // Verify the challenge nonce matches
        if response.challenge_nonce != active.challenge.challenge_nonce {
            debug!("Challenge nonce mismatch for peer {}", peer_id);
            return Ok(false);
        }

        // Verify the response signature
        let signature_data = format!(
            "{}:{}:{}",
            hex::encode(response.challenge_nonce),
            response.timestamp,
            active.challenge.claimed_did.as_str()
        );

        let signature_valid = active
            .challenge
            .claimed_did
            .verify_signature(signature_data.as_bytes(), &response.signature)?;

        if signature_valid {
            debug!(
                "DID ownership verified for peer {} with DID {}",
                peer_id,
                active.challenge.claimed_did.as_str()
            );

            // Store verified mapping
            self.verified_mappings
                .write()
                .await
                .insert(peer_id, active.challenge.claimed_did.clone());

            // Clean up challenge
            self.active_challenges.write().await.remove(&peer_id);

            // SECURITY: Record successful authentication (resets failure count)
            {
                let mut auth_states = self.peer_auth_states.write().await;
                if let Some(auth_state) = auth_states.get_mut(&peer_id) {
                    auth_state.record_success();
                }
            }

            Ok(true)
        } else {
            debug!(
                "Invalid signature in DID ownership response from peer {}",
                peer_id
            );

            // SECURITY: Record authentication failure for rate limiting
            {
                let mut auth_states = self.peer_auth_states.write().await;
                let auth_state = auth_states
                    .entry(peer_id)
                    .or_insert_with(PeerAuthState::new);
                auth_state.record_failure();

                if auth_state.is_blocked() {
                    warn!(
                        "Peer {} blocked due to {} consecutive authentication failures",
                        peer_id, auth_state.consecutive_failures
                    );
                }
            }

            Ok(false)
        }
    }

    /// Get verified DID for a peer (returns None if not verified)
    pub async fn get_verified_did(&self, peer_id: NodeId) -> Option<Did> {
        self.verified_mappings.read().await.get(&peer_id).cloned()
    }

    /// Remove verified mapping when peer disconnects
    pub async fn remove_peer(&self, peer_id: NodeId) {
        self.verified_mappings.write().await.remove(&peer_id);
        self.active_challenges.write().await.remove(&peer_id);
        self.peer_auth_states.write().await.remove(&peer_id);
        debug!("Removed peer {} from DID authentication tracking", peer_id);
    }

    /// Clean up expired challenges and rate limiting data
    pub async fn cleanup_expired_challenges(&self) {
        // Clean up expired challenges
        let mut challenges = self.active_challenges.write().await;
        challenges.retain(|peer_id, active| {
            let expired =
                active.created_at.elapsed().as_secs() > did_auth::challenge_timeout_secs();
            if expired {
                debug!("Cleaning up expired challenge for peer {}", peer_id);
            }
            !expired
        });
        drop(challenges);

        // Clean up expired rate limiting data
        let mut auth_states = self.peer_auth_states.write().await;
        auth_states.retain(|peer_id, auth_state| {
            // Remove unblocked peers with no recent activity
            let is_active = !auth_state.recent_challenges.is_empty()
                || auth_state.consecutive_failures > 0
                || auth_state.is_blocked();

            if !is_active {
                debug!("Cleaning up inactive auth state for peer {}", peer_id);
            }
            is_active
        });
    }

    /// Get authentication statistics for monitoring
    ///
    /// Returns information about rate limiting and authentication attempts
    /// for security monitoring purposes.
    pub async fn get_auth_stats(&self) -> HashMap<NodeId, (u32, u32)> {
        let auth_states = self.peer_auth_states.read().await;
        let mut stats = HashMap::new();

        for (peer_id, auth_state) in auth_states.iter() {
            // Return (recent_challenges_count, consecutive_failures)
            stats.insert(
                *peer_id,
                (
                    auth_state.recent_challenges.len() as u32,
                    auth_state.consecutive_failures,
                ),
            );
        }

        stats
    }

    /// Check if a peer has been verified to own a specific DID
    pub async fn is_did_verified(&self, peer_id: NodeId, did: &Did) -> bool {
        if let Some(verified_did) = self.get_verified_did(peer_id).await {
            &verified_did == did
        } else {
            false
        }
    }
}

/// Authenticate that a peer owns the DID they claim
///
/// This function implements a challenge-response protocol to cryptographically
/// verify that the peer actually controls the private key for their claimed DID.
/// This prevents CRITICAL identity theft attacks.
///
/// # Security
///
/// This is the core security primitive that prevents identity spoofing attacks.
/// It MUST be called before storing any NodeId→DID mappings.
///
/// # Arguments
///
/// * `authenticator` - The DID authenticator to use
/// * `peer_id` - The NodeId of the peer to authenticate
/// * `claimed_did` - The DID the peer claims to own
/// * `send_challenge_fn` - Function to send the challenge to the peer
/// * `receive_response_fn` - Function to receive the response from the peer
///
/// # Returns
///
/// * `Ok(true)` - Authentication successful, peer owns the DID
/// * `Ok(false)` - Authentication failed, peer does not own the DID  
/// * `Err(_)` - Network or other error during authentication
pub async fn authenticate_peer_did<F, G>(
    authenticator: &DidAuthenticator,
    peer_id: NodeId,
    claimed_did: Did,
    send_challenge_fn: F,
    receive_response_fn: G,
) -> Result<bool>
where
    F: FnOnce(DidOwnershipChallenge) -> Result<()>,
    G: FnOnce() -> Result<DidOwnershipResponse>,
{
    debug!(
        "Authenticating peer {} claiming DID {}",
        peer_id,
        claimed_did.as_str()
    );

    // Create and send challenge
    let challenge = authenticator.create_challenge(peer_id, claimed_did).await?;
    send_challenge_fn(challenge)?;

    // Receive response
    let response = receive_response_fn()?;

    // Verify response
    let verified = authenticator.verify_response(peer_id, response).await?;

    if verified {
        debug!(
            "Successfully authenticated peer {} with DID {}",
            peer_id,
            authenticator
                .get_verified_did(peer_id)
                .await
                .unwrap()
                .as_str()
        );
    } else {
        warn!("Failed to authenticate peer {} claiming DID", peer_id);
    }

    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_basic_authenticator_creation() {
        // Basic test that the authenticator can be created
        let authenticator = DidAuthenticator::new();

        // Test that we can clone it
        let _cloned = authenticator.clone();

        // Test basic operations don't panic
        let peer_id = NodeId::from_bytes([1u8; 32]);
        let result = authenticator.get_verified_did(peer_id).await;
        assert_eq!(result, None); // Should be None for unverified peer
    }

    #[test]
    fn test_identity_attestation_signature_data() {
        let node_id = NodeId::from_bytes([1u8; 32]);
        let did = x0k_identity_types::Did::new("did:key:abc123").unwrap();
        let timestamp = 1234567890u64;

        let attestation = IdentityAttestation::new(
            node_id,
            did.clone(),
            timestamp,
            crate::CryptoSignature::ed25519(vec![0u8; 64]).unwrap(),
        );

        let signature_data = attestation.signature_data();
        let expected = format!("{}:{}:{}", node_id, did.as_str(), timestamp);
        assert_eq!(String::from_utf8(signature_data).unwrap(), expected);
    }
}
