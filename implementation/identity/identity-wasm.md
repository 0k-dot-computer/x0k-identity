# x0k-identity-wasm: public-verb WebAssembly bindings for x0k-identity

```turtle folio:document
implementation:identity\/identity-wasm a x0k:Implementation ;
    x0k:status "draft" ;
    x0k:summary "Thin MIT wasm-bindgen crate exposing x0k-identity's public verification, DID, commitment, hybrid KEM seal, W3 WebCrypto domain-prefix, and explicit-anchor DeviceRegistry fold verbs for browser and Bun runtimes with zero secret-handling or root-signing exports." ;
    x0k:concerns "identity", "wasm", "crypto", "devices", "publication" ;
    x0k:cites implementation:identity\/identity-types,
        implementation:identity\/crypto-upgrade,
        implementation:identity\/key-history-succession,
        implementation:identity\/device-certificates ;
    x0k:implements architecture:identity-public-surface ;
    folio:tangleCrate "crates/x0k-identity-wasm" ;
    folio:tangleRoot "src/lib.rs" .
```

`x0k-identity-wasm` is the WebAssembly face of `publication:x0k-identity` for
browser and Bun callers (`Pipez26-main#487` MM browser desks and `sci-ops`).
It builds against `x0k-identity` with `default-features = false` (zero `tokio`,
`mio`, filesystem, or networking dependencies) and exposes **public verbs
only**.

## Security invariants

Every export here upholds the merged `security 823/824` and `keeper 1384`
contract:

- **No secret keys or phrases cross the WASM boundary.** No export mints a
  phrase, derives secrets from a phrase, returns `seed64`, `entropy`, a
  rotation seed, an upgrade root seed, or an operating-root seed, or accepts a
  root/upgrade/rotation signing key. Plaintext passed to `kem_seal_envelope`
  is taken by value (`Vec<u8>`) and wrapped in `zeroize::Zeroizing` so the
  WASM linear-memory buffer is scrubbed on drop.
- **Strict Ed25519 verification.** `verify_ed25519_did` and
  `verify_wasm_signature_json` reject weak/small-order keys (`vk.is_weak()`)
  and enforce `vk.verify_strict(...)`.
- **No raw signing oracle.** Browser desks sign with a non-extractable
  WebCrypto Ed25519 device key over bytes framed by `wasm_sign_payload`:
  `"x0k-identity.wasm-sign.v1\0" || context || "\0" || message`, where
  `context` comes from a closed set (`desk-session`, `peer-challenge`,
  `attestation-request`). A signature over `wasm_sign_payload` never verifies
  as a `DeviceCertificate`, `DeviceRevocation`, `SuccessionFact`,
  `RotationAnchorStatement`, `CryptoUpgradeFact`, or `GrantRevocation`.
- **Explicit anchor, never assumed legacy, fail-closed upgrades.**
  `fold_device_registry_json` requires an explicit `anchor` (`hkdf-v1` with
  non-weak `genesisDid` and distinct non-weak `rotationRootPubHex`, or
  `legacy` with non-weak `genesisDid`). Missing or unknown anchor shapes are
  refused. `anchorStatementsHex` is always validated against the anchor,
  `upgradeSuccessions` carries explicit writer keys (never fabricated from
  `fact.signer_key`), and any refusal in `UpgradeHistory::fold` (including
  `UnsupportedSuite` / `UnsupportedHash`) fails closed instead of falling back
  to pre-upgrade state.
- **Fail closed, zero input echo in errors.** Unknown suite codes, commitment
  hashes (on both encode and decode), anchor kinds, JSON fields, and W3
  contexts are refused with fixed diagnostic strings that never echo caller
  input bytes.
- **Exact `wasm-bindgen` pin and isolated `getrandom` JS features.** Only this
  crate enables `getrandom`'s `js` / `wasm_js` features on `wasm32`, failing
  closed when `crypto.getRandomValues` is unavailable.

## Crate manifest

<a name="chunk-manifest"></a><sub>[`Cargo.toml`](../../crates/x0k-identity-wasm/Cargo.toml) · `#manifest`</sub>

```toml {#manifest file="Cargo.toml"}
[package]
name = "x0k-identity-wasm"
version = "0.2.1"
edition = { workspace = true }
license = "MIT"
description = "Public-verb WebAssembly (wasm-bindgen) bindings for x0k-identity: DIDs, PQ signature verification, KERI commitments, hybrid KEM sealing, and explicit-anchor device registry folds"
repository = "https://github.com/0k-dot-computer/x0k-identity"
readme = "../../README.md"
keywords = ["identity", "did-key", "post-quantum", "fido2", "webauthn"]

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
x0k-identity = { path = "../x0k-identity", default-features = false , version = "0.2.1" }
base64 = "0.22"
ed25519-dalek = "2"
hex = "0.4"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
wasm-bindgen = "=0.2.117"
zeroize = "1"

[target.'cfg(target_arch = "wasm32")'.dependencies]
getrandom_02 = { package = "getrandom", version = "0.2", features = ["js"] }
getrandom_03 = { package = "getrandom", version = "0.3", features = ["wasm_js"] }
```

## Public API and `wasm-bindgen` shims

The pure-Rust `api` module implements every operation with a closed,
input-free error enum (`WasmApiError`) so native `cargo test` exercises the
entire contract without a JS runtime, while the top-level `#[wasm_bindgen]`
functions forward directly to `api`.

<a name="chunk-root"></a><sub>[`src/lib.rs`](../../crates/x0k-identity-wasm/src/lib.rs) · `#root`</sub>

```rust {#root}
//! Public-verb WebAssembly (`wasm-bindgen`) face of `x0k-identity`.
//!
//! No secret keys, recovery phrases, or raw root-signing oracles cross this
//! boundary: every export operates on public keys, signatures, commitments,
//! public-key KEM sealing, W3 domain-framed payloads for non-extractable
//! WebCrypto device keys, or explicit-anchor `DeviceRegistry` folds.

use wasm_bindgen::prelude::*;

/// Closed, static error categories that never echo caller input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmApiError {
    InvalidEd25519PublicKeyLength,
    WeakOrInvalidEd25519PublicKey,
    InvalidDid,
    UnsupportedSignatureSuite,
    InvalidTaggedPublicKey,
    TrailingBytesInTaggedPublicKey,
    InvalidTaggedSignature,
    TrailingBytesInTaggedSignature,
    UnsupportedCommitmentHash,
    InvalidRotationCommitment,
    TrailingBytesInRotationCommitment,
    InvalidCommitmentDigestLength,
    InvalidKemPublicKey,
    KemSealFailed,
    InvalidRequestJson,
    InvalidAnchor,
    HkdfAnchorRequiresDistinctRotationRoot,
    InvalidHex,
    InvalidDeviceKeyLength,
    InvalidRotationRootLength,
    InvalidWriterKeyLength,
    InvalidSuccessionFact,
    InvalidAnchorStatement,
    InvalidUpgradeFact,
    UnanchoredUpgradeHistory,
    UpgradeChainRefused,
    InvalidDeviceFact,
    UnsupportedWasmSignContext,
    SerializationError,
}

impl WasmApiError {
    /// Fixed static error text — carries zero caller input bytes.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidEd25519PublicKeyLength => "ed25519 public key must be 32 bytes",
            Self::WeakOrInvalidEd25519PublicKey => "invalid or weak ed25519 public key",
            Self::InvalidDid => "invalid did:key identifier",
            Self::UnsupportedSignatureSuite => "unsupported signature suite",
            Self::InvalidTaggedPublicKey => "invalid tagged public key",
            Self::TrailingBytesInTaggedPublicKey => "trailing bytes after tagged public key",
            Self::InvalidTaggedSignature => "invalid tagged signature",
            Self::TrailingBytesInTaggedSignature => "trailing bytes after tagged signature",
            Self::UnsupportedCommitmentHash => "unsupported commitment hash algorithm",
            Self::InvalidRotationCommitment => "invalid rotation commitment",
            Self::TrailingBytesInRotationCommitment => "trailing bytes after rotation commitment",
            Self::InvalidCommitmentDigestLength => "commitment digest length must be 32 bytes",
            Self::InvalidKemPublicKey => "invalid tagged KEM public key",
            Self::KemSealFailed => "hybrid KEM seal failed",
            Self::InvalidRequestJson => "invalid request JSON",
            Self::InvalidAnchor => "explicit anchor required (hkdf-v1 or legacy)",
            Self::HkdfAnchorRequiresDistinctRotationRoot => {
                "hkdf-v1 anchor rotation root must differ from genesis operating root"
            }
            Self::InvalidHex => "invalid hex encoding",
            Self::InvalidDeviceKeyLength => "device public key must be 32 bytes",
            Self::InvalidRotationRootLength => "rotation root public key must be 32 bytes",
            Self::InvalidWriterKeyLength => "writer public key must be 32 bytes",
            Self::InvalidSuccessionFact => "invalid succession fact encoding",
            Self::InvalidAnchorStatement => "invalid or mismatched rotation anchor statement",
            Self::InvalidUpgradeFact => "invalid crypto upgrade fact encoding",
            Self::UnanchoredUpgradeHistory => {
                "upgrade facts supplied without a verified upgrade anchor"
            }
            Self::UpgradeChainRefused => "crypto upgrade history refused",
            Self::InvalidDeviceFact => "invalid device fact encoding",
            Self::UnsupportedWasmSignContext => {
                "unsupported wasm sign context (allowed: desk-session, peer-challenge, attestation-request)"
            }
            Self::SerializationError => "json serialization failed",
        }
    }
}

impl core::fmt::Display for WasmApiError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for WasmApiError {}

fn to_js_err(err: WasmApiError) -> JsValue {
    JsValue::from_str(err.as_str())
}

/// Domain prefix for W3 browser device-key signing payloads.
pub const WASM_SIGN_DOMAIN_PREFIX: &[u8] = b"x0k-identity.wasm-sign.v1\0";

/// Closed set of allowed caller contexts for W3 browser device-key signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WasmSignContext {
    DeskSession,
    PeerChallenge,
    AttestationRequest,
}

impl WasmSignContext {
    pub fn parse(raw: &str) -> Result<Self, WasmApiError> {
        match raw {
            "desk-session" => Ok(Self::DeskSession),
            "peer-challenge" => Ok(Self::PeerChallenge),
            "attestation-request" => Ok(Self::AttestationRequest),
            _ => Err(WasmApiError::UnsupportedWasmSignContext),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeskSession => "desk-session",
            Self::PeerChallenge => "peer-challenge",
            Self::AttestationRequest => "attestation-request",
        }
    }
}

/// Pure-Rust implementation of every exported WASM verb.
pub mod api {
    use super::{WasmApiError, WasmSignContext, WASM_SIGN_DOMAIN_PREFIX};
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    use ed25519_dalek::{Signature, VerifyingKey};
    use serde::{Deserialize, Serialize};
    use x0k_identity::x0k_crypto::hybrid_kem::SealedKeyEnvelope;
    use x0k_identity::x0k_crypto::{CompositeSuiteVerifier, Did};
    use x0k_identity::x0k_identity_types::crypto_upgrade::{
        upgrade_anchor, CommitmentHash, CryptoUpgradeFact, RotationCommitment, SignatureSuite,
        SuiteVerifier, TaggedKemPublicKey, TaggedPublicKey, TaggedSignature, UpgradeAnchor,
        UpgradeHistory, UpgradeRefusal,
    };
    use x0k_identity::x0k_identity_types::device_cert::{DeviceFact, DeviceRegistry, DeviceStatus};
    use x0k_identity::x0k_identity_types::succession::{
        KeyAnchor, KeyHistory, RootPin, RotationAnchorStatement, SuccessionFact,
        DEFAULT_RECOVERY_WINDOW_MICROS,
    };
    use x0k_identity::x0k_identity_types::Timestamp;
    use zeroize::Zeroizing;

    fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, WasmApiError> {
        hex::decode(s.trim()).map_err(|_| WasmApiError::InvalidHex)
    }

    fn parse_hex_32(s: &str, len_err: WasmApiError) -> Result<[u8; 32], WasmApiError> {
        let raw = parse_hex_bytes(s)?;
        raw.try_into().map_err(|_| len_err)
    }

    fn validate_ed25519_pk(bytes: &[u8; 32]) -> Result<VerifyingKey, WasmApiError> {
        let vk = VerifyingKey::from_bytes(bytes)
            .map_err(|_| WasmApiError::WeakOrInvalidEd25519PublicKey)?;
        if vk.is_weak() {
            return Err(WasmApiError::WeakOrInvalidEd25519PublicKey);
        }
        Ok(vk)
    }

    fn require_known_suite(suite: SignatureSuite) -> Result<&'static str, WasmApiError> {
        match suite {
            SignatureSuite::Ed25519 => Ok("Ed25519"),
            SignatureSuite::Es256 => Ok("ES256"),
            SignatureSuite::Es384 => Ok("ES384"),
            SignatureSuite::MlDsa65 => Ok("ML-DSA-65"),
            SignatureSuite::SlhDsaSha2_128s => Ok("SLH-DSA-SHA2-128s"),
            SignatureSuite::HybridEd25519MlDsa65 => Ok("Ed25519+ML-DSA-65"),
            SignatureSuite::Unknown(_) => Err(WasmApiError::UnsupportedSignatureSuite),
        }
    }

    fn parse_hash(name: &str) -> Result<CommitmentHash, WasmApiError> {
        match name {
            "sha256" => Ok(CommitmentHash::Sha256),
            "blake3" => Ok(CommitmentHash::Blake3),
            _ => Err(WasmApiError::UnsupportedCommitmentHash),
        }
    }

    fn require_known_hash(h: CommitmentHash) -> Result<&'static str, WasmApiError> {
        match h {
            CommitmentHash::Sha256 => Ok("sha256"),
            CommitmentHash::Blake3 => Ok("blake3"),
            CommitmentHash::Unknown(_) => Err(WasmApiError::UnsupportedCommitmentHash),
        }
    }

    fn device_status_name(status: DeviceStatus) -> &'static str {
        match status {
            DeviceStatus::Owner => "Owner",
            DeviceStatus::Certified => "Certified",
            DeviceStatus::Revoked => "Revoked",
            DeviceStatus::Unknown => "Unknown",
        }
    }

    pub fn wasm_version() -> String {
        format!("x0k-identity-wasm-{}", env!("CARGO_PKG_VERSION"))
    }

    pub fn encode_ed25519_did(public_key_raw32: &[u8]) -> Result<String, WasmApiError> {
        let arr: [u8; 32] = public_key_raw32
            .try_into()
            .map_err(|_| WasmApiError::InvalidEd25519PublicKeyLength)?;
        validate_ed25519_pk(&arr)?;
        Ok(Did::from_ed25519_public_key(&arr).as_str().to_string())
    }

    pub fn decode_ed25519_did(did_str: &str) -> Result<Vec<u8>, WasmApiError> {
        let did = Did::new(did_str.trim()).map_err(|_| WasmApiError::InvalidDid)?;
        let pk = did.ed25519_public_key().map_err(|_| WasmApiError::InvalidDid)?;
        Ok(pk.to_vec())
    }

    pub fn canonicalize_ed25519_did(did_str: &str) -> Result<String, WasmApiError> {
        let did = Did::new(did_str.trim()).map_err(|_| WasmApiError::InvalidDid)?;
        let canon = did.canonical().map_err(|_| WasmApiError::InvalidDid)?;
        Ok(canon.as_str().to_string())
    }

    /// Strict Ed25519 verification against a `did:key`: rejects weak/small-order
    /// keys and enforces `verify_strict`.
    pub fn verify_ed25519_did(did_str: &str, message: &[u8], signature_b64: &str) -> bool {
        let Ok(did) = Did::new(did_str.trim()) else {
            return false;
        };
        let Ok(sig_bytes) = B64.decode(signature_b64.trim()) else {
            return false;
        };
        let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let Ok(pk_bytes) = did.ed25519_public_key() else {
            return false;
        };
        let Ok(vk) = validate_ed25519_pk(&pk_bytes) else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(message, &sig).is_ok()
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct DecodedTaggedJson {
        pub suite_code: u16,
        pub suite_name: String,
        pub bytes_b64: String,
    }

    pub fn encode_tagged_public_key(
        suite_code: u16,
        key_bytes: &[u8],
    ) -> Result<Vec<u8>, WasmApiError> {
        let suite = SignatureSuite::from_code(suite_code);
        require_known_suite(suite)?;
        let pk = TaggedPublicKey::new(suite, key_bytes.to_vec())
            .map_err(|_| WasmApiError::InvalidTaggedPublicKey)?;
        Ok(pk.encode())
    }

    pub fn decode_tagged_public_key_json(raw: &[u8]) -> Result<String, WasmApiError> {
        let mut rest = raw;
        let pk = TaggedPublicKey::decode_from(&mut rest)
            .map_err(|_| WasmApiError::InvalidTaggedPublicKey)?;
        if !rest.is_empty() {
            return Err(WasmApiError::TrailingBytesInTaggedPublicKey);
        }
        let name = require_known_suite(pk.suite)?;
        let out = DecodedTaggedJson {
            suite_code: pk.suite.code(),
            suite_name: name.to_string(),
            bytes_b64: B64.encode(&pk.bytes),
        };
        serde_json::to_string(&out).map_err(|_| WasmApiError::SerializationError)
    }

    pub fn encode_tagged_signature(
        suite_code: u16,
        sig_bytes: &[u8],
    ) -> Result<Vec<u8>, WasmApiError> {
        let suite = SignatureSuite::from_code(suite_code);
        require_known_suite(suite)?;
        let sig = TaggedSignature::new(suite, sig_bytes.to_vec())
            .map_err(|_| WasmApiError::InvalidTaggedSignature)?;
        let mut out = Vec::new();
        sig.encode_into(&mut out);
        Ok(out)
    }

    pub fn decode_tagged_signature_json(raw: &[u8]) -> Result<String, WasmApiError> {
        let mut rest = raw;
        let sig = TaggedSignature::decode_from(&mut rest)
            .map_err(|_| WasmApiError::InvalidTaggedSignature)?;
        if !rest.is_empty() {
            return Err(WasmApiError::TrailingBytesInTaggedSignature);
        }
        let name = require_known_suite(sig.suite)?;
        let out = DecodedTaggedJson {
            suite_code: sig.suite.code(),
            suite_name: name.to_string(),
            bytes_b64: B64.encode(&sig.bytes),
        };
        serde_json::to_string(&out).map_err(|_| WasmApiError::SerializationError)
    }

    pub fn verify_tagged_signature_bool(
        tagged_pub_bytes: &[u8],
        tagged_sig_bytes: &[u8],
        message: &[u8],
    ) -> bool {
        let mut pk_rest = tagged_pub_bytes;
        let Ok(pk) = TaggedPublicKey::decode_from(&mut pk_rest) else {
            return false;
        };
        if !pk_rest.is_empty() || require_known_suite(pk.suite).is_err() {
            return false;
        }
        let mut sig_rest = tagged_sig_bytes;
        let Ok(sig) = TaggedSignature::decode_from(&mut sig_rest) else {
            return false;
        };
        if !sig_rest.is_empty() || require_known_suite(sig.suite).is_err() {
            return false;
        }
        matches!(CompositeSuiteVerifier.verify(&pk, message, &sig), Ok(true))
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct VerifyResultJson {
        pub ok: bool,
        pub reason: Option<String>,
    }

    pub fn verify_tagged_signature_json(
        tagged_pub_bytes: &[u8],
        tagged_sig_bytes: &[u8],
        message: &[u8],
    ) -> String {
        let fail = |msg: &'static str| {
            serde_json::to_string(&VerifyResultJson {
                ok: false,
                reason: Some(msg.to_string()),
            })
            .unwrap_or_else(|_| r#"{"ok":false,"reason":"serialization error"}"#.to_string())
        };
        let mut pk_rest = tagged_pub_bytes;
        let pk = match TaggedPublicKey::decode_from(&mut pk_rest) {
            Ok(v) if pk_rest.is_empty() => v,
            Ok(_) => return fail(WasmApiError::TrailingBytesInTaggedPublicKey.as_str()),
            Err(_) => return fail(WasmApiError::InvalidTaggedPublicKey.as_str()),
        };
        if require_known_suite(pk.suite).is_err() {
            return fail(WasmApiError::UnsupportedSignatureSuite.as_str());
        }
        let mut sig_rest = tagged_sig_bytes;
        let sig = match TaggedSignature::decode_from(&mut sig_rest) {
            Ok(v) if sig_rest.is_empty() => v,
            Ok(_) => return fail(WasmApiError::TrailingBytesInTaggedSignature.as_str()),
            Err(_) => return fail(WasmApiError::InvalidTaggedSignature.as_str()),
        };
        if require_known_suite(sig.suite).is_err() {
            return fail(WasmApiError::UnsupportedSignatureSuite.as_str());
        }
        match CompositeSuiteVerifier.verify(&pk, message, &sig) {
            Ok(true) => serde_json::to_string(&VerifyResultJson {
                ok: true,
                reason: None,
            })
            .unwrap_or_else(|_| r#"{"ok":true,"reason":null}"#.to_string()),
            Ok(false) => fail("signature verification failed"),
            Err(_) => fail("signature verification refused"),
        }
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct DecodedCommitmentJson {
        pub hash_code: u8,
        pub hash_name: String,
        pub digest_hex: String,
        pub encoded_b64: String,
    }

    pub fn compute_rotation_commitment(
        suite_code: u16,
        key_bytes: &[u8],
        hash_alg: &str,
    ) -> Result<String, WasmApiError> {
        let suite = SignatureSuite::from_code(suite_code);
        require_known_suite(suite)?;
        let pk = TaggedPublicKey::new(suite, key_bytes.to_vec())
            .map_err(|_| WasmApiError::InvalidTaggedPublicKey)?;
        let h = parse_hash(hash_alg)?;
        let c = RotationCommitment::of_key(&pk, h)
            .map_err(|_| WasmApiError::InvalidRotationCommitment)?;
        c.to_prefixed_string()
            .ok_or(WasmApiError::InvalidRotationCommitment)
    }

    pub fn parse_rotation_commitment_json(s: &str) -> Result<String, WasmApiError> {
        let c = RotationCommitment::from_prefixed_string(s.trim())
            .map_err(|_| WasmApiError::InvalidRotationCommitment)?;
        let name = require_known_hash(c.hash)?;
        if c.digest.len() != 32 {
            return Err(WasmApiError::InvalidCommitmentDigestLength);
        }
        let out = DecodedCommitmentJson {
            hash_code: c.hash.code(),
            hash_name: name.to_string(),
            digest_hex: hex::encode(&c.digest),
            encoded_b64: B64.encode(c.encode()),
        };
        serde_json::to_string(&out).map_err(|_| WasmApiError::SerializationError)
    }

    pub fn encode_rotation_commitment(
        hash_code: u8,
        digest: &[u8],
    ) -> Result<Vec<u8>, WasmApiError> {
        let hash = CommitmentHash::from_code(hash_code);
        require_known_hash(hash)?;
        if digest.len() != 32 {
            return Err(WasmApiError::InvalidCommitmentDigestLength);
        }
        let c = RotationCommitment {
            hash,
            digest: digest.to_vec(),
        };
        Ok(c.encode())
    }

    pub fn decode_rotation_commitment_json(raw: &[u8]) -> Result<String, WasmApiError> {
        let mut rest = raw;
        let c = RotationCommitment::decode_from(&mut rest)
            .map_err(|_| WasmApiError::InvalidRotationCommitment)?;
        if !rest.is_empty() {
            return Err(WasmApiError::TrailingBytesInRotationCommitment);
        }
        let name = require_known_hash(c.hash)?;
        if c.digest.len() != 32 {
            return Err(WasmApiError::InvalidCommitmentDigestLength);
        }
        let out = DecodedCommitmentJson {
            hash_code: c.hash.code(),
            hash_name: name.to_string(),
            digest_hex: hex::encode(&c.digest),
            encoded_b64: B64.encode(c.encode()),
        };
        serde_json::to_string(&out).map_err(|_| WasmApiError::SerializationError)
    }

    /// Seal `plaintext` to a recipient's encoded `TaggedKemPublicKey`
    /// (`X25519 + ML-KEM-768` or `X25519`). Takes ownership of `plaintext` and
    /// wraps it in `Zeroizing` so the WASM linear-memory buffer is zeroed on drop.
    pub fn kem_seal_envelope(
        recipient_kem_pub_bytes: &[u8],
        plaintext: Vec<u8>,
        context_aad: &[u8],
    ) -> Result<Vec<u8>, WasmApiError> {
        let plaintext = Zeroizing::new(plaintext);
        let recipient = TaggedKemPublicKey::decode(recipient_kem_pub_bytes)
            .ok_or(WasmApiError::InvalidKemPublicKey)?;
        let envelope = SealedKeyEnvelope::seal(&recipient, &plaintext, context_aad)
            .map_err(|_| WasmApiError::KemSealFailed)?;
        Ok(envelope.to_bytes())
    }

    /// Build the W3 domain-separated byte payload for a browser desk's
    /// non-extractable WebCrypto Ed25519 device key.
    pub fn wasm_sign_payload(context: &str, message: &[u8]) -> Result<Vec<u8>, WasmApiError> {
        let ctx = WasmSignContext::parse(context)?;
        let ctx_bytes = ctx.as_str().as_bytes();
        let mut out =
            Vec::with_capacity(WASM_SIGN_DOMAIN_PREFIX.len() + ctx_bytes.len() + 1 + message.len());
        out.extend_from_slice(WASM_SIGN_DOMAIN_PREFIX);
        out.extend_from_slice(ctx_bytes);
        out.push(0);
        out.extend_from_slice(message);
        Ok(out)
    }

    /// Verify a W3 domain-separated Ed25519 signature made by a device DID.
    pub fn verify_wasm_signature_json(
        did_str: &str,
        context: &str,
        message: &[u8],
        signature_b64: &str,
    ) -> String {
        let payload = match wasm_sign_payload(context, message) {
            Ok(p) => p,
            Err(e) => {
                return serde_json::to_string(&VerifyResultJson {
                    ok: false,
                    reason: Some(e.as_str().to_string()),
                })
                .unwrap_or_else(|_| r#"{"ok":false,"reason":"serialization error"}"#.to_string());
            }
        };
        let ok = verify_ed25519_did(did_str, &payload, signature_b64);
        serde_json::to_string(&VerifyResultJson {
            ok,
            reason: if ok {
                None
            } else {
                Some("signature verification failed".to_string())
            },
        })
        .unwrap_or_else(|_| r#"{"ok":false,"reason":"serialization error"}"#.to_string())
    }

    /// Explicit anchor required by [`fold_device_registry_json`].
    /// Never defaults to legacy when omitted or unrecognized.
    #[derive(Deserialize)]
    #[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
    pub enum AnchorInput {
        #[serde(rename = "hkdf-v1")]
        HkdfV1 {
            #[serde(rename = "genesisDid")]
            genesis_did: String,
            #[serde(rename = "rotationRootPubHex")]
            rotation_root_pub_hex: String,
        },
        Legacy {
            #[serde(rename = "genesisDid")]
            genesis_did: String,
        },
    }

    /// Authenticated `(writerKeyHex, factHex)` pair passed to `upgrade_anchor`.
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct UpgradeSuccessionInput {
        pub writer_key_hex: String,
        pub fact_hex: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct FoldDeviceRegistryRequest {
        #[serde(default)]
        pub anchor: Option<serde_json::Value>,
        #[serde(default)]
        pub succession_facts_hex: Vec<String>,
        #[serde(default)]
        pub upgrade_successions: Vec<UpgradeSuccessionInput>,
        #[serde(default)]
        pub upgrade_facts_hex: Vec<String>,
        #[serde(default)]
        pub anchor_statements_hex: Vec<String>,
        #[serde(default)]
        pub device_facts_hex: Vec<String>,
        pub device_key_hex: String,
        pub at_us: u64,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct DeviceStatusJson {
        pub owner_did: String,
        pub anchor_kind: String,
        pub device_key_hex: String,
        pub status: String,
        pub is_valid: bool,
        pub valid_devices: Vec<String>,
        pub revoked_devices: Vec<String>,
    }

    pub fn fold_device_registry_json(request_json: &str) -> Result<String, WasmApiError> {
        let req: FoldDeviceRegistryRequest =
            serde_json::from_str(request_json).map_err(|_| WasmApiError::InvalidRequestJson)?;

        let anchor_val = req.anchor.ok_or(WasmApiError::InvalidAnchor)?;
        let anchor: AnchorInput =
            serde_json::from_value(anchor_val).map_err(|_| WasmApiError::InvalidAnchor)?;

        let (owner_did, key_anchor, pin, anchor_kind) = match &anchor {
            AnchorInput::HkdfV1 {
                genesis_did,
                rotation_root_pub_hex,
            } => {
                let did = Did::new(genesis_did.trim()).map_err(|_| WasmApiError::InvalidDid)?;
                let genesis_pk = did
                    .ed25519_public_key()
                    .map_err(|_| WasmApiError::InvalidDid)?;
                validate_ed25519_pk(&genesis_pk)?;
                let rot_pk = parse_hex_32(
                    rotation_root_pub_hex,
                    WasmApiError::InvalidRotationRootLength,
                )?;
                validate_ed25519_pk(&rot_pk)?;
                if rot_pk == genesis_pk {
                    return Err(WasmApiError::HkdfAnchorRequiresDistinctRotationRoot);
                }
                let canon = did.canonical().map_err(|_| WasmApiError::InvalidDid)?;
                (
                    canon,
                    KeyAnchor {
                        rotation_root: rot_pk,
                        genesis_operating_root: genesis_pk,
                    },
                    RootPin::Pinned(rot_pk),
                    "hkdf-v1",
                )
            }
            AnchorInput::Legacy { genesis_did } => {
                let did = Did::new(genesis_did.trim()).map_err(|_| WasmApiError::InvalidDid)?;
                let genesis_pk = did
                    .ed25519_public_key()
                    .map_err(|_| WasmApiError::InvalidDid)?;
                validate_ed25519_pk(&genesis_pk)?;
                let canon = did.canonical().map_err(|_| WasmApiError::InvalidDid)?;
                (canon, KeyAnchor::legacy(genesis_pk), RootPin::Legacy, "legacy")
            }
        };

        let dev_pk = parse_hex_32(&req.device_key_hex, WasmApiError::InvalidDeviceKeyLength)?;

        let mut successions = Vec::with_capacity(req.succession_facts_hex.len());
        for hex_str in &req.succession_facts_hex {
            let bytes = parse_hex_bytes(hex_str)?;
            let fact = SuccessionFact::decode(&bytes)
                .map_err(|_| WasmApiError::InvalidSuccessionFact)?;
            successions.push(fact);
        }

        // Always validate anchor statements (never silently ignore them when upgradeFactsHex is empty).
        let mut statements = Vec::with_capacity(req.anchor_statements_hex.len());
        for hex_str in &req.anchor_statements_hex {
            let bytes = parse_hex_bytes(hex_str)?;
            let stmt = RotationAnchorStatement::decode(&bytes)
                .map_err(|_| WasmApiError::InvalidAnchorStatement)?;
            if !stmt.verify(key_anchor.genesis_operating_root)
                || stmt.rotation_root != key_anchor.rotation_root
            {
                return Err(WasmApiError::InvalidAnchorStatement);
            }
            statements.push(stmt);
        }

        let mut anchored_successions = Vec::with_capacity(req.upgrade_successions.len());
        for entry in &req.upgrade_successions {
            let writer_pk =
                parse_hex_32(&entry.writer_key_hex, WasmApiError::InvalidWriterKeyLength)?;
            let bytes = parse_hex_bytes(&entry.fact_hex)?;
            let fact = SuccessionFact::decode(&bytes)
                .map_err(|_| WasmApiError::InvalidSuccessionFact)?;
            anchored_successions.push((writer_pk, fact));
        }

        let mut device_facts = Vec::with_capacity(req.device_facts_hex.len());
        for hex_str in &req.device_facts_hex {
            let bytes = parse_hex_bytes(hex_str)?;
            let fact =
                DeviceFact::decode(&bytes).map_err(|_| WasmApiError::InvalidDeviceFact)?;
            device_facts.push(fact);
        }

        let mut history = KeyHistory::fold(key_anchor, &successions, DEFAULT_RECOVERY_WINDOW_MICROS);

        if !req.upgrade_facts_hex.is_empty() {
            let mut upgrade_facts = Vec::with_capacity(req.upgrade_facts_hex.len());
            for hex_str in &req.upgrade_facts_hex {
                let bytes = parse_hex_bytes(hex_str)?;
                let fact = CryptoUpgradeFact::decode(&bytes)
                    .map_err(|_| WasmApiError::InvalidUpgradeFact)?;
                upgrade_facts.push(fact);
            }
            let resolved = upgrade_anchor(
                key_anchor.genesis_operating_root,
                pin,
                &statements,
                &anchored_successions,
                &device_facts,
            );
            let UpgradeAnchor::Anchored(chain_anchor) = resolved else {
                return Err(WasmApiError::UnanchoredUpgradeHistory);
            };
            let upgrades =
                UpgradeHistory::fold(&chain_anchor, &upgrade_facts, &CompositeSuiteVerifier);
            if let Some((_, first_refusal)) = upgrades.refusals().first() {
                return Err(match first_refusal {
                    UpgradeRefusal::UnsupportedSuite(_) => WasmApiError::UnsupportedSignatureSuite,
                    UpgradeRefusal::UnsupportedHash(_) => WasmApiError::UnsupportedCommitmentHash,
                    _ => WasmApiError::UpgradeChainRefused,
                });
            }
            let max_gen = upgrade_facts.iter().map(|f| f.generation).max().unwrap_or(0);
            if upgrades.generation() < max_gen {
                return Err(WasmApiError::UpgradeChainRefused);
            }
            history = history.with_upgrade_history(&upgrades);
        }

        let registry = DeviceRegistry::fold(&history, &device_facts);
        let ts = Timestamp::from(req.at_us);
        let status = registry.status(&dev_pk, ts);

        let out = DeviceStatusJson {
            owner_did: owner_did.as_str().to_string(),
            anchor_kind: anchor_kind.to_string(),
            device_key_hex: hex::encode(dev_pk),
            status: device_status_name(status).to_string(),
            is_valid: status.is_valid(),
            valid_devices: registry
                .valid_devices_at(ts)
                .into_iter()
                .map(hex::encode)
                .collect(),
            revoked_devices: registry
                .revoked_devices_at(ts)
                .into_iter()
                .map(hex::encode)
                .collect(),
        };
        serde_json::to_string(&out).map_err(|_| WasmApiError::SerializationError)
    }
}

#[wasm_bindgen]
pub fn wasm_version() -> String {
    api::wasm_version()
}

#[wasm_bindgen]
pub fn encode_ed25519_did(public_key_raw32: &[u8]) -> Result<String, JsValue> {
    api::encode_ed25519_did(public_key_raw32).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn decode_ed25519_did(did_str: &str) -> Result<Vec<u8>, JsValue> {
    api::decode_ed25519_did(did_str).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn canonicalize_ed25519_did(did_str: &str) -> Result<String, JsValue> {
    api::canonicalize_ed25519_did(did_str).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn verify_ed25519_did(did_str: &str, message: &[u8], signature_b64: &str) -> bool {
    api::verify_ed25519_did(did_str, message, signature_b64)
}

#[wasm_bindgen]
pub fn encode_tagged_public_key(suite_code: u16, key_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    api::encode_tagged_public_key(suite_code, key_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn decode_tagged_public_key_json(raw: &[u8]) -> Result<String, JsValue> {
    api::decode_tagged_public_key_json(raw).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn encode_tagged_signature(suite_code: u16, sig_bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    api::encode_tagged_signature(suite_code, sig_bytes).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn decode_tagged_signature_json(raw: &[u8]) -> Result<String, JsValue> {
    api::decode_tagged_signature_json(raw).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn verify_tagged_signature_bool(
    tagged_pub_bytes: &[u8],
    tagged_sig_bytes: &[u8],
    message: &[u8],
) -> bool {
    api::verify_tagged_signature_bool(tagged_pub_bytes, tagged_sig_bytes, message)
}

#[wasm_bindgen]
pub fn verify_tagged_signature_json(
    tagged_pub_bytes: &[u8],
    tagged_sig_bytes: &[u8],
    message: &[u8],
) -> String {
    api::verify_tagged_signature_json(tagged_pub_bytes, tagged_sig_bytes, message)
}

#[wasm_bindgen]
pub fn compute_rotation_commitment(
    suite_code: u16,
    key_bytes: &[u8],
    hash_alg: &str,
) -> Result<String, JsValue> {
    api::compute_rotation_commitment(suite_code, key_bytes, hash_alg).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn parse_rotation_commitment_json(s: &str) -> Result<String, JsValue> {
    api::parse_rotation_commitment_json(s).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn encode_rotation_commitment(hash_code: u8, digest: &[u8]) -> Result<Vec<u8>, JsValue> {
    api::encode_rotation_commitment(hash_code, digest).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn decode_rotation_commitment_json(raw: &[u8]) -> Result<String, JsValue> {
    api::decode_rotation_commitment_json(raw).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn kem_seal_envelope(
    recipient_kem_pub_bytes: &[u8],
    plaintext: Vec<u8>,
    context_aad: &[u8],
) -> Result<Vec<u8>, JsValue> {
    api::kem_seal_envelope(recipient_kem_pub_bytes, plaintext, context_aad).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn wasm_sign_payload(context: &str, message: &[u8]) -> Result<Vec<u8>, JsValue> {
    api::wasm_sign_payload(context, message).map_err(to_js_err)
}

#[wasm_bindgen]
pub fn verify_wasm_signature_json(
    did_str: &str,
    context: &str,
    message: &[u8],
    signature_b64: &str,
) -> String {
    api::verify_wasm_signature_json(did_str, context, message, signature_b64)
}

#[wasm_bindgen]
pub fn fold_device_registry_json(request_json: &str) -> Result<String, JsValue> {
    api::fold_device_registry_json(request_json).map_err(to_js_err)
}
```

## Security & Contract Tests

<a name="chunk-contract-tests"></a><sub>[`tests/wasm_contract.rs`](../../crates/x0k-identity-wasm/tests/wasm_contract.rs) · `#contract-tests`</sub>

```rust {#contract-tests file="tests/wasm_contract.rs"}
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use x0k_identity::x0k_crypto::hybrid_kem::{HybridReceiveKeypair, SealedKeyEnvelope};
use x0k_identity::x0k_crypto::{
    derive_operating_root, derive_upgrade_key, rotation_root, SeedPhrase,
};
use x0k_identity::x0k_identity_types::crypto_upgrade::{
    CommitmentHash, CryptoUpgradeFact, RotationCommitment, SignatureSuite, TaggedPublicKey,
    TaggedSignature,
};
use x0k_identity::x0k_identity_types::device_cert::{
    DeviceCertificate, DeviceClassCode, DeviceFact, DeviceRevocation,
};
use x0k_identity::x0k_identity_types::device_grant::GrantRevocation;
use x0k_identity::x0k_identity_types::succession::{
    RotationAnchorStatement, SuccessionFact, SuccessionSigner,
};
use x0k_identity::x0k_identity_types::Timestamp;
use x0k_identity_wasm::{api, WasmApiError};

fn collect_rs_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Security 823 §2(c) red check (hardened): scans EVERY `src/**/*.rs` file,
/// asserts exact positive allowlist equality on all `#[wasm_bindgen...]`
/// exports (across multi-line signatures and intervening attributes), and
/// verifies no serialized struct field (pub or private), `#[serde(rename)]`,
/// or `serde_json::json!` key carries a forbidden secret/seed/mint term.
#[test]
fn exported_surface_matches_public_allowlist_and_exposes_no_secrets() {
    let manifest_dir = std::path::PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let mut rs_files = Vec::new();
    collect_rs_files(&manifest_dir.join("src"), &mut rs_files);
    assert!(!rs_files.is_empty(), "must find at least src/lib.rs");

    let expected_exports: BTreeSet<&str> = [
        "wasm_version",
        "encode_ed25519_did",
        "decode_ed25519_did",
        "canonicalize_ed25519_did",
        "verify_ed25519_did",
        "encode_tagged_public_key",
        "decode_tagged_public_key_json",
        "encode_tagged_signature",
        "decode_tagged_signature_json",
        "verify_tagged_signature_bool",
        "verify_tagged_signature_json",
        "compute_rotation_commitment",
        "parse_rotation_commitment_json",
        "encode_rotation_commitment",
        "decode_rotation_commitment_json",
        "kem_seal_envelope",
        "wasm_sign_payload",
        "verify_wasm_signature_json",
        "fold_device_registry_json",
    ]
    .into_iter()
    .collect();

    let forbidden = [
        "seed",
        "mnemonic",
        "phrase",
        "passphrase",
        "entropy",
        "secret",
        "private",
        "password",
        "pin",
        "mint",
        "reveal",
        "derive",
        "keypair",
        "signing_key",
        "raw_sign",
        "sign_raw",
        "sign_fact",
        "sign_with_",
        "sign_ed25519",
    ];

    let mut actual_exports: BTreeSet<String> = BTreeSet::new();

    for path in &rs_files {
        let src = std::fs::read_to_string(path).unwrap();
        assert!(
            !src.contains("serde_json::json!"),
            "{}: untyped serde_json::json! macro is disallowed in src/ (use typed Serialize structs)",
            path.display()
        );
        let lines: Vec<&str> = src.lines().collect();
        let mut i = 0;
        while i < lines.len() {
            let trimmed = lines[i].trim();
            if trimmed.starts_with("#[wasm_bindgen") {
                assert_eq!(
                    trimmed,
                    "#[wasm_bindgen]",
                    "{}: bare #[wasm_bindgen] required so js_name cannot bypass the export allowlist: {trimmed}",
                    path.display()
                );
                // Advance past attribute / doc-comment lines to the item signature,
                // scanning attributes against forbidden terms, then accumulate the full
                // multi-line signature up to `{` or `;`.
                let mut j = i + 1;
                while j < lines.len() {
                    let t = lines[j].trim();
                    if t.is_empty() || t.starts_with('#') || t.starts_with("//") {
                        if t.starts_with('#') {
                            let attr_lower = t.to_ascii_lowercase();
                            for word in forbidden {
                                assert!(
                                    !attr_lower.contains(word),
                                    "{}: attribute on wasm_bindgen export carries forbidden term '{word}': {t}",
                                    path.display()
                                );
                            }
                        }
                        j += 1;
                    } else {
                        break;
                    }
                }
                let mut sig = String::new();
                while j < lines.len() {
                    sig.push_str(lines[j].trim());
                    sig.push(' ');
                    if lines[j].contains('{') || lines[j].contains(';') {
                        break;
                    }
                    j += 1;
                }
                let sig_lower = sig.to_ascii_lowercase();
                for word in forbidden {
                    assert!(
                        !sig_lower.contains(word),
                        "{}: wasm_bindgen signature carries forbidden term '{word}': {sig}",
                        path.display()
                    );
                }
                let fn_pos = sig
                    .find("fn ")
                    .unwrap_or_else(|| panic!("expected fn after #[wasm_bindgen]: {sig}"));
                let after_fn = &sig[fn_pos + 3..];
                let name_end = after_fn
                    .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .unwrap_or(after_fn.len());
                actual_exports.insert(after_fn[..name_end].to_string());
                i = j + 1;
                continue;
            }

            if trimmed.starts_with("#[derive(") && trimmed.contains("Serialize") {
                let mut j = i + 1;
                while j < lines.len() {
                    let t = lines[j].trim();
                    if t == "}" {
                        break;
                    }
                    let lower = t.to_ascii_lowercase();
                    for word in forbidden {
                        assert!(
                            !lower.contains(word),
                            "{}: Serialize struct carries forbidden term '{word}': {t}",
                            path.display()
                        );
                    }
                    j += 1;
                }
            }
            i += 1;
        }
    }

    let expected_owned: BTreeSet<String> =
        expected_exports.into_iter().map(str::to_string).collect();
    assert_eq!(
        actual_exports, expected_owned,
        "wasm_bindgen export set drifted from audited public allowlist"
    );
}

/// Security 823 §4 manifest check: `wasm-bindgen` is pinned exactly and
/// `getrandom` JS features live only under `cfg(target_arch = "wasm32")`.
#[test]
fn manifest_pins_wasm_bindgen_exactly_and_isolates_getrandom_to_wasm32() {
    let manifest = include_str!("../Cargo.toml");
    assert!(
        manifest.contains(r#"wasm-bindgen = "=0.2.117""#),
        "wasm-bindgen must be pinned exactly to =0.2.117"
    );
    let wasm_section_pos = manifest
        .find(r#"[target.'cfg(target_arch = "wasm32")'.dependencies]"#)
        .expect("wasm32 target dependencies section must exist");
    let before_wasm = &manifest[..wasm_section_pos];
    assert!(
        !before_wasm.contains("getrandom"),
        "getrandom must not appear outside wasm32 target dependencies"
    );
    let after_wasm = &manifest[wasm_section_pos..];
    assert!(after_wasm.contains(r#"features = ["js"]"#));
    assert!(after_wasm.contains(r#"features = ["wasm_js"]"#));
}

/// H1 red check: small-order / identity-point Ed25519 DID with trivial
/// `(R = identity, S = 0)` signature MUST be rejected by both
/// `verify_ed25519_did` and `verify_wasm_signature_json`, and weak keys are
/// rejected by `encode_ed25519_did`.
#[test]
fn strict_ed25519_verification_rejects_weak_and_small_order_keys() {
    let mut identity_point = [0u8; 32];
    identity_point[0] = 1; // Ed25519 identity point (small order 1)

    assert_eq!(
        api::encode_ed25519_did(&identity_point),
        Err(WasmApiError::WeakOrInvalidEd25519PublicKey)
    );

    // Construct legacy hex DID for the identity point + trivial (R = id, S = 0) signature.
    let weak_did = format!("did:key:{}", hex::encode(identity_point));
    let mut trivial_sig = [0u8; 64];
    trivial_sig[0] = 1; // R = identity point, S = 0
    let trivial_sig_b64 = B64.encode(trivial_sig);

    assert!(
        !api::verify_ed25519_did(&weak_did, b"any message", &trivial_sig_b64),
        "weak identity-point key must NEVER verify"
    );

    let w3_res: Value = serde_json::from_str(&api::verify_wasm_signature_json(
        &weak_did,
        "desk-session",
        b"any message",
        &trivial_sig_b64,
    ))
    .unwrap();
    assert_eq!(
        w3_res["ok"], false,
        "verify_wasm_signature_json must reject weak identity-point keys"
    );
}

/// H3 red check: decode verbs fail closed on unknown SignatureSuite and
/// CommitmentHash codes (never returning Ok with suiteName/hashName = null).
#[test]
fn decode_verbs_fail_closed_on_unknown_suite_and_hash_codes() {
    // Unknown SignatureSuite 0xFFFF in TaggedPublicKey & TaggedSignature wire bytes.
    let unknown_pk = TaggedPublicKey {
        suite: SignatureSuite::Unknown(0xFFFF),
        bytes: vec![0xAA; 32],
    }
    .encode();
    assert_eq!(
        api::decode_tagged_public_key_json(&unknown_pk),
        Err(WasmApiError::UnsupportedSignatureSuite)
    );

    let mut unknown_sig = Vec::new();
    TaggedSignature {
        suite: SignatureSuite::Unknown(0xFFFF),
        bytes: vec![0xBB; 64],
    }
    .encode_into(&mut unknown_sig);
    assert_eq!(
        api::decode_tagged_signature_json(&unknown_sig),
        Err(WasmApiError::UnsupportedSignatureSuite)
    );

    assert!(!api::verify_tagged_signature_bool(&unknown_pk, &unknown_sig, b"msg"));
    let vj: Value = serde_json::from_str(&api::verify_tagged_signature_json(
        &unknown_pk,
        &unknown_sig,
        b"msg",
    ))
    .unwrap();
    assert_eq!(vj["ok"], false);
    assert_eq!(vj["reason"], "unsupported signature suite");

    // Unknown CommitmentHash 0xFF in RotationCommitment wire bytes.
    let unknown_commit = RotationCommitment {
        hash: CommitmentHash::Unknown(0xFF),
        digest: vec![0xCC; 32],
    }
    .encode();
    assert_eq!(
        api::decode_rotation_commitment_json(&unknown_commit),
        Err(WasmApiError::UnsupportedCommitmentHash)
    );

    // Non-32-byte digest refused for Sha256/Blake3.
    assert_eq!(
        api::encode_rotation_commitment(CommitmentHash::Sha256.code(), &[0u8; 16]),
        Err(WasmApiError::InvalidCommitmentDigestLength)
    );
}

/// Security 823 §3 + H2 + M2 + M3 red check: explicit anchor required (never
/// defaulted to legacy), weak rotation root refused, succession rotation
/// enforced at `atUs`, `anchorStatementsHex` validated even when
/// `upgradeFactsHex` is empty, unanchored upgrades refused, anchored legacy
/// upgrades accepted, and unsupported-suite upgrades fail closed.
#[test]
fn fold_anchor_successions_and_upgrade_history_fail_closed() {
    let phrase = SeedPhrase::generate_24_words().unwrap();
    let seed = phrase.to_seed("");
    let rot = rotation_root(&seed);
    let op = derive_operating_root(&seed);
    let genesis_did = api::encode_ed25519_did(&op.verifying_key().to_bytes()).unwrap();

    let dev_sk = SigningKey::from_bytes(&[7u8; 32]);
    let dev_pk = dev_sk.verifying_key().to_bytes();
    let issued_at = Timestamp::from(1_000_000);
    let cert = DeviceCertificate::issue(
        &op,
        dev_pk,
        [1u8; 16],
        DeviceClassCode::Workstation,
        issued_at,
    );
    let cert_hex = hex::encode(DeviceFact::Certified(cert).encode());

    // Missing anchor -> InvalidAnchor.
    let no_anchor = serde_json::json!({
        "deviceFactsHex": [cert_hex],
        "deviceKeyHex": hex::encode(dev_pk),
        "atUs": 1_000_001u64
    })
    .to_string();
    assert_eq!(
        api::fold_device_registry_json(&no_anchor),
        Err(WasmApiError::InvalidAnchor)
    );

    // Unknown anchor kind -> InvalidAnchor (no fallback to legacy).
    let bad_kind = serde_json::json!({
        "anchor": { "kind": "unknown-scheme", "genesisDid": genesis_did },
        "deviceFactsHex": [cert_hex],
        "deviceKeyHex": hex::encode(dev_pk),
        "atUs": 1_000_001u64
    })
    .to_string();
    assert_eq!(
        api::fold_device_registry_json(&bad_kind),
        Err(WasmApiError::InvalidAnchor)
    );

    // Weak all-zero rotationRootPubHex -> WeakOrInvalidEd25519PublicKey.
    let weak_rot = serde_json::json!({
        "anchor": {
            "kind": "hkdf-v1",
            "genesisDid": genesis_did,
            "rotationRootPubHex": hex::encode([0u8; 32]),
        },
        "deviceFactsHex": [cert_hex],
        "deviceKeyHex": hex::encode(dev_pk),
        "atUs": 1_000_001u64
    })
    .to_string();
    assert_eq!(
        api::fold_device_registry_json(&weak_rot),
        Err(WasmApiError::WeakOrInvalidEd25519PublicKey)
    );

    // hkdf-v1 anchor with rotationRoot == genesis operating root -> refused.
    let same_root = serde_json::json!({
        "anchor": {
            "kind": "hkdf-v1",
            "genesisDid": genesis_did,
            "rotationRootPubHex": hex::encode(op.verifying_key().to_bytes()),
        },
        "deviceFactsHex": [cert_hex],
        "deviceKeyHex": hex::encode(dev_pk),
        "atUs": 1_000_001u64
    })
    .to_string();
    assert_eq!(
        api::fold_device_registry_json(&same_root),
        Err(WasmApiError::HkdfAnchorRequiresDistinctRotationRoot)
    );

    // M3: malformed/wrong-root anchorStatementsHex refused even with empty upgradeFactsHex.
    let wrong_stmt = RotationAnchorStatement::sign(&op, [9u8; 32]);
    let bad_stmt_req = serde_json::json!({
        "anchor": {
            "kind": "hkdf-v1",
            "genesisDid": genesis_did,
            "rotationRootPubHex": hex::encode(rot.verifying_key().to_bytes()),
        },
        "anchorStatementsHex": [hex::encode(wrong_stmt.encode())],
        "deviceFactsHex": [cert_hex],
        "deviceKeyHex": hex::encode(dev_pk),
        "atUs": 1_000_001u64
    })
    .to_string();
    assert_eq!(
        api::fold_device_registry_json(&bad_stmt_req),
        Err(WasmApiError::InvalidAnchorStatement)
    );

    // Explicit hkdf-v1 anchor + succession rotating operating root at t=2_000_000.
    let new_op = SigningKey::from_bytes(&[42u8; 32]);
    let succ = SuccessionFact::sign(
        &rot,
        SuccessionSigner::RotationRoot,
        Some(op.verifying_key().to_bytes()),
        new_op.verifying_key().to_bytes(),
        1,
        Timestamp::from(2_000_000),
    );
    let succ_hex = hex::encode(succ.encode());
    let cert_after_rot = DeviceCertificate::issue(
        &op, // rotated-away predecessor
        [99u8; 32],
        [3u8; 16],
        DeviceClassCode::Handheld,
        Timestamp::from(2_500_000),
    );
    let cert_after_rot_hex = hex::encode(DeviceFact::Certified(cert_after_rot).encode());

    let before_rot_req = serde_json::json!({
        "anchor": {
            "kind": "hkdf-v1",
            "genesisDid": genesis_did,
            "rotationRootPubHex": hex::encode(rot.verifying_key().to_bytes()),
        },
        "successionFactsHex": [succ_hex],
        "deviceFactsHex": [cert_hex, cert_after_rot_hex],
        "deviceKeyHex": hex::encode(dev_pk),
        "atUs": 1_500_000u64
    })
    .to_string();
    let res_before: Value =
        serde_json::from_str(&api::fold_device_registry_json(&before_rot_req).unwrap()).unwrap();
    assert_eq!(res_before["isValid"], true);
    assert_eq!(res_before["status"], "Certified");

    // Device certified by rotated-away predecessor AFTER succession -> Unknown (invalid).
    let after_rot_req = serde_json::json!({
        "anchor": {
            "kind": "hkdf-v1",
            "genesisDid": genesis_did,
            "rotationRootPubHex": hex::encode(rot.verifying_key().to_bytes()),
        },
        "successionFactsHex": [succ_hex],
        "deviceFactsHex": [cert_hex, cert_after_rot_hex],
        "deviceKeyHex": hex::encode([99u8; 32]),
        "atUs": 2_600_000u64
    })
    .to_string();
    let res_after: Value =
        serde_json::from_str(&api::fold_device_registry_json(&after_rot_req).unwrap()).unwrap();
    assert_eq!(res_after["isValid"], false);
    assert_eq!(res_after["status"], "Unknown");

    // Revoking dev_pk flips status to Revoked.
    let rev = DeviceRevocation::issue(&new_op, dev_pk, Timestamp::from(3_000_000));
    let rev_hex = hex::encode(DeviceFact::Revoked(rev).encode());
    let revoked_req = serde_json::json!({
        "anchor": {
            "kind": "hkdf-v1",
            "genesisDid": genesis_did,
            "rotationRootPubHex": hex::encode(rot.verifying_key().to_bytes()),
        },
        "successionFactsHex": [succ_hex],
        "deviceFactsHex": [cert_hex, rev_hex],
        "deviceKeyHex": hex::encode(dev_pk),
        "atUs": 3_000_001u64
    })
    .to_string();
    let res_rev: Value =
        serde_json::from_str(&api::fold_device_registry_json(&revoked_req).unwrap()).unwrap();
    assert_eq!(res_rev["isValid"], false);
    assert_eq!(res_rev["status"], "Revoked");

    // Explicit legacy anchor + anchored upgrade history + unsupported-suite fail-closed.
    let legacy_sk = SigningKey::from_bytes(&[55u8; 32]);
    let legacy_pk = legacy_sk.verifying_key().to_bytes();
    let legacy_did = api::encode_ed25519_did(&legacy_pk).unwrap();
    let legacy_cert = DeviceCertificate::issue(
        &legacy_sk,
        dev_pk,
        [4u8; 16],
        DeviceClassCode::Workstation,
        Timestamp::from(100),
    );
    let legacy_cert_hex = hex::encode(DeviceFact::Certified(legacy_cert).encode());

    let gen1_key = SigningKey::from_bytes(&[56u8; 32]);
    let gen1_commit = RotationCommitment::of_key(
        &TaggedPublicKey::ed25519(gen1_key.verifying_key().to_bytes()),
        CommitmentHash::Sha256,
    )
    .unwrap();
    let gen2_commit = RotationCommitment::of_key(
        &TaggedPublicKey::ed25519([57u8; 32]),
        CommitmentHash::Sha256,
    )
    .unwrap();
    let stmt_v2 = RotationAnchorStatement::sign_v2(&legacy_sk, legacy_pk, gen1_commit.clone());
    let upg_ok = CryptoUpgradeFact::sign_ed25519(
        &gen1_key,
        1,
        Timestamp::from(500),
        gen2_commit.clone(),
        None,
        vec![],
        None,
    )
    .unwrap();

    // Unanchored upgrade (missing anchorStatementsHex) -> UnanchoredUpgradeHistory.
    let unanchored_upg = serde_json::json!({
        "anchor": { "kind": "legacy", "genesisDid": legacy_did },
        "upgradeFactsHex": [hex::encode(upg_ok.encode())],
        "deviceFactsHex": [legacy_cert_hex],
        "deviceKeyHex": hex::encode(dev_pk),
        "atUs": 600u64
    })
    .to_string();
    assert_eq!(
        api::fold_device_registry_json(&unanchored_upg),
        Err(WasmApiError::UnanchoredUpgradeHistory)
    );

    // Valid anchored legacy upgrade -> succeeds.
    let anchored_upg = serde_json::json!({
        "anchor": { "kind": "legacy", "genesisDid": legacy_did },
        "anchorStatementsHex": [hex::encode(stmt_v2.encode())],
        "upgradeFactsHex": [hex::encode(upg_ok.encode())],
        "deviceFactsHex": [legacy_cert_hex],
        "deviceKeyHex": hex::encode(dev_pk),
        "atUs": 600u64
    })
    .to_string();
    let res_upg: Value =
        serde_json::from_str(&api::fold_device_registry_json(&anchored_upg).unwrap()).unwrap();
    assert_eq!(res_upg["isValid"], true);
    assert_eq!(res_upg["anchorKind"], "legacy");

    // Missing-generation gap in upgradeFactsHex (gen 2 without gen 1) must fail closed.
    let mut upg_gap = upg_ok.clone();
    upg_gap.generation = 2;
    let gap_upg = serde_json::json!({
        "anchor": { "kind": "legacy", "genesisDid": legacy_did },
        "anchorStatementsHex": [hex::encode(stmt_v2.encode())],
        "upgradeFactsHex": [hex::encode(upg_gap.encode())],
        "deviceFactsHex": [legacy_cert_hex],
        "deviceKeyHex": hex::encode(dev_pk),
        "atUs": 600u64
    })
    .to_string();
    assert_eq!(
        api::fold_device_registry_json(&gap_upg),
        Err(WasmApiError::UpgradeChainRefused)
    );

    // H2: Upgrade fact with an unsupported suite MUST fail closed (never return isValid: true).
    let unknown_upg_pk = TaggedPublicKey {
        suite: SignatureSuite::Unknown(0x9999),
        bytes: vec![0x77; 32],
    };
    let unknown_commit =
        RotationCommitment::of_key(&unknown_upg_pk, CommitmentHash::Sha256).unwrap();
    let stmt_unknown =
        RotationAnchorStatement::sign_v2(&legacy_sk, legacy_pk, unknown_commit.clone());
    let upg_unknown = CryptoUpgradeFact {
        generation: 1,
        valid_time: Timestamp::from(500),
        revealed_rotation_key: unknown_upg_pk,
        next_rotation_commitment: gen2_commit,
        new_operating_root: None,
        retire_suites: vec![SignatureSuite::Ed25519],
        frontier_digest: None,
        signature: TaggedSignature {
            suite: SignatureSuite::Unknown(0x9999),
            bytes: vec![0x88; 64],
        },
    };
    let fail_closed_upg = serde_json::json!({
        "anchor": { "kind": "legacy", "genesisDid": legacy_did },
        "anchorStatementsHex": [hex::encode(stmt_unknown.encode())],
        "upgradeFactsHex": [hex::encode(upg_unknown.encode())],
        "deviceFactsHex": [legacy_cert_hex],
        "deviceKeyHex": hex::encode(dev_pk),
        "atUs": 600u64
    })
    .to_string();
    assert_eq!(
        api::fold_device_registry_json(&fail_closed_upg),
        Err(WasmApiError::UnsupportedSignatureSuite)
    );
}

/// Security 823 W3 + M4 red check: signing the exact adversarial `signed_bytes()`
/// of `DeviceCertificate`, `SuccessionFact`, `RotationAnchorStatement`,
/// `CryptoUpgradeFact`, `DeviceRevocation`, and `GrantRevocation` under W3's
/// `wasm_sign_payload` NEVER verifies as any of those identity facts/grants,
/// and unknown contexts (including whitespace-padded ones) are refused.
#[test]
fn w3_wasm_sign_payload_is_domain_separated_across_all_identity_objects() {
    assert_eq!(
        api::wasm_sign_payload("arbitrary-context", b"hello"),
        Err(WasmApiError::UnsupportedWasmSignContext)
    );
    assert_eq!(
        api::wasm_sign_payload(" desk-session ", b"hello"),
        Err(WasmApiError::UnsupportedWasmSignContext)
    );

    let key = SigningKey::from_bytes(&[11u8; 32]);
    let did = api::encode_ed25519_did(&key.verifying_key().to_bytes()).unwrap();
    let dev_pk = [22u8; 32];

    let sign_w3 = |preimage: &[u8]| -> [u8; 64] {
        let payload = api::wasm_sign_payload("desk-session", preimage).unwrap();
        key.sign(&payload).to_bytes()
    };

    // 1. DeviceCertificate (signed_bytes())
    let mut cert = DeviceCertificate::issue(
        &key,
        dev_pk,
        [2u8; 16],
        DeviceClassCode::Handheld,
        Timestamp::from(5_000),
    );
    let cert_preimage = cert.signed_bytes();
    let cert_w3_sig = sign_w3(&cert_preimage);
    cert.signature = cert_w3_sig;
    assert!(!cert.verify_signature(), "W3 sig must not verify as DeviceCertificate");

    // Verify W3 signature verifies under matching context and fails under another context.
    let ok: Value = serde_json::from_str(&api::verify_wasm_signature_json(
        &did,
        "desk-session",
        &cert_preimage,
        &B64.encode(cert_w3_sig),
    ))
    .unwrap();
    assert_eq!(ok["ok"], true);
    let wrong_ctx: Value = serde_json::from_str(&api::verify_wasm_signature_json(
        &did,
        "peer-challenge",
        &cert_preimage,
        &B64.encode(cert_w3_sig),
    ))
    .unwrap();
    assert_eq!(wrong_ctx["ok"], false);

    // 2. DeviceRevocation (encoded body minus trailing 32-byte issuer key + 64-byte signature)
    let mut rev = DeviceRevocation::issue(&key, dev_pk, Timestamp::from(6_000));
    let rev_raw = rev.encode();
    let rev_preimage = &rev_raw[..rev_raw.len() - 96];
    rev.signature = sign_w3(rev_preimage);
    assert!(!rev.verify_signature(), "W3 sig must not verify as DeviceRevocation");

    // 3. SuccessionFact (signed_bytes())
    let mut succ = SuccessionFact::sign(
        &key,
        SuccessionSigner::OperatingRoot,
        Some(key.verifying_key().to_bytes()),
        dev_pk,
        1,
        Timestamp::from(7_000),
    );
    succ.signature = sign_w3(&succ.signed_bytes());
    assert!(!succ.verify_signature(), "W3 sig must not verify as SuccessionFact");

    // 4. RotationAnchorStatement (v2 signed_bytes())
    let c = RotationCommitment::of_key(
        &TaggedPublicKey::ed25519(dev_pk),
        CommitmentHash::Sha256,
    )
    .unwrap();
    let mut stmt = RotationAnchorStatement::sign_v2(&key, dev_pk, c.clone());
    stmt.signature = sign_w3(&stmt.signed_bytes());
    assert!(
        !stmt.verify(key.verifying_key().to_bytes()),
        "W3 sig must not verify as RotationAnchorStatement"
    );

    // 5. CryptoUpgradeFact (signed_bytes())
    let mut upg =
        CryptoUpgradeFact::sign_ed25519(&key, 1, Timestamp::from(8_000), c, None, vec![], None)
            .unwrap();
    upg.signature = TaggedSignature::ed25519(sign_w3(&upg.signed_bytes()));
    assert!(
        !api::verify_tagged_signature_bool(
            &upg.revealed_rotation_key.encode(),
            &{
                let mut b = Vec::new();
                upg.signature.encode_into(&mut b);
                b
            },
            &upg.signed_bytes()
        ),
        "W3 sig must not verify as CryptoUpgradeFact"
    );

    // 6. GrantRevocation (encoded body minus trailing 64-byte signature)
    let mut grev = GrantRevocation::issue(&key, [3u8; 16], dev_pk, BTreeSet::new());
    let grev_raw = grev.encode();
    let grev_preimage = &grev_raw[..grev_raw.len() - 64];
    grev.signature = sign_w3(grev_preimage);
    assert!(!grev.verify_signature(), "W3 sig must not verify as GrantRevocation");
}

/// Security 823 §2(a) & §4 red check: unknown suites/hashes/fields are refused
/// and no error or refusal string echoes caller input bytes.
#[test]
fn unknown_suites_and_hashes_refused_without_echoing_input() {
    let sentinel = "SENTINEL_SECRET_9f8e7d6c5b4a";
    let key = SigningKey::from_bytes(&[12u8; 32]);
    let valid_did = api::encode_ed25519_did(&key.verifying_key().to_bytes()).unwrap();

    let fold_bad_did = serde_json::json!({
        "anchor": { "kind": "legacy", "genesisDid": sentinel },
        "deviceKeyHex": hex::encode([1u8; 32]),
        "atUs": 1u64
    })
    .to_string();
    let fold_bad_rot = serde_json::json!({
        "anchor": { "kind": "hkdf-v1", "genesisDid": valid_did, "rotationRootPubHex": sentinel },
        "deviceKeyHex": hex::encode([1u8; 32]),
        "atUs": 1u64
    })
    .to_string();
    let fold_bad_dev = serde_json::json!({
        "anchor": { "kind": "legacy", "genesisDid": valid_did },
        "deviceKeyHex": sentinel,
        "atUs": 1u64
    })
    .to_string();
    let fold_bad_fact = serde_json::json!({
        "anchor": { "kind": "legacy", "genesisDid": valid_did },
        "deviceFactsHex": [sentinel],
        "deviceKeyHex": hex::encode([1u8; 32]),
        "atUs": 1u64
    })
    .to_string();

    let verify_tagged_err = api::verify_tagged_signature_json(
        sentinel.as_bytes(),
        sentinel.as_bytes(),
        sentinel.as_bytes(),
    );
    let verify_wasm_err =
        api::verify_wasm_signature_json(sentinel, sentinel, sentinel.as_bytes(), sentinel);

    let errors: Vec<String> = vec![
        api::decode_ed25519_did(sentinel).unwrap_err().to_string(),
        api::canonicalize_ed25519_did(sentinel).unwrap_err().to_string(),
        api::parse_rotation_commitment_json(sentinel).unwrap_err().to_string(),
        api::compute_rotation_commitment(SignatureSuite::Ed25519.code(), &[1u8; 32], sentinel)
            .unwrap_err()
            .to_string(),
        api::compute_rotation_commitment(SignatureSuite::Ed25519.code(), &[1u8; 32], " sha256 ")
            .unwrap_err()
            .to_string(),
        api::compute_rotation_commitment(0xFFFF, &[1u8; 32], "sha256")
            .unwrap_err()
            .to_string(),
        api::encode_tagged_public_key(0xFFFF, &[1u8; 32]).unwrap_err().to_string(),
        api::encode_tagged_signature(0xFFFF, &[1u8; 64]).unwrap_err().to_string(),
        api::encode_rotation_commitment(0xFF, &[1u8; 32]).unwrap_err().to_string(),
        api::wasm_sign_payload(sentinel, b"msg").unwrap_err().to_string(),
        api::fold_device_registry_json(sentinel).unwrap_err().to_string(),
        api::fold_device_registry_json(&fold_bad_did).unwrap_err().to_string(),
        api::fold_device_registry_json(&fold_bad_rot).unwrap_err().to_string(),
        api::fold_device_registry_json(&fold_bad_dev).unwrap_err().to_string(),
        api::fold_device_registry_json(&fold_bad_fact).unwrap_err().to_string(),
        api::kem_seal_envelope(sentinel.as_bytes(), b"pt".to_vec(), b"aad")
            .unwrap_err()
            .to_string(),
        verify_tagged_err,
        verify_wasm_err,
    ];

    for err in errors {
        assert!(
            !err.contains("SENTINEL") && !err.contains("9f8e7d6c"),
            "error text echoed caller input: {err}"
        );
    }
}

/// Public verbs end-to-end: DID canonicalization, PQ hybrid signature
/// verification, rotation commitments, and X25519 + ML-KEM-768 seal round-trip.
#[test]
fn public_verbs_pq_verify_commitment_and_hybrid_kem_seal_round_trip() {
    assert!(api::wasm_version().starts_with("x0k-identity-wasm-"));

    // DID round-trip + legacy hex canonicalization.
    let key = SigningKey::from_bytes(&[33u8; 32]);
    let pk = key.verifying_key().to_bytes();
    let canon = api::encode_ed25519_did(&pk).unwrap();
    let legacy = format!("did:key:{}", hex::encode(pk));
    assert_eq!(api::canonicalize_ed25519_did(&legacy).unwrap(), canon);
    assert_eq!(api::decode_ed25519_did(&canon).unwrap(), pk);

    // Hybrid Ed25519 + ML-DSA-65 signature verification + commitment.
    let phrase = SeedPhrase::generate_24_words().unwrap();
    let seed = phrase.to_seed("");
    let pq_key = derive_upgrade_key(&seed, 1, SignatureSuite::HybridEd25519MlDsa65).unwrap();
    let tpk = pq_key.public_key();
    let tsig = pq_key.sign(b"post-quantum hello").unwrap();
    let mut tsig_bytes = Vec::new();
    tsig.encode_into(&mut tsig_bytes);

    assert!(api::verify_tagged_signature_bool(
        &tpk.encode(),
        &tsig_bytes,
        b"post-quantum hello"
    ));
    assert!(!api::verify_tagged_signature_bool(
        &tpk.encode(),
        &tsig_bytes,
        b"tampered"
    ));

    let commitment =
        api::compute_rotation_commitment(tpk.suite.code(), &tpk.bytes, "sha256").unwrap();
    let parsed_c: Value =
        serde_json::from_str(&api::parse_rotation_commitment_json(&commitment).unwrap()).unwrap();
    assert_eq!(parsed_c["hashName"], "sha256");

    // Hybrid X25519 + ML-KEM-768 public-key seal round-trip (owned Vec<u8> zeroized on drop).
    let receiver = HybridReceiveKeypair::generate().unwrap();
    let kem_pub = receiver.public_key().encode();
    let sealed_bytes = api::kem_seal_envelope(
        &kem_pub,
        b"desk session secret".to_vec(),
        b"pipez-mm-desk-v1",
    )
    .unwrap();
    let envelope = SealedKeyEnvelope::from_bytes(&sealed_bytes).unwrap();
    let opened = envelope.open(&receiver, b"pipez-mm-desk-v1").unwrap();
    assert_eq!(opened.as_slice(), b"desk session secret");

    // Trailing byte on an otherwise valid TaggedKemPublicKey must fail closed.
    let mut kem_pub_trailing = kem_pub.clone();
    kem_pub_trailing.push(0x00);
    assert_eq!(
        api::kem_seal_envelope(&kem_pub_trailing, b"pt".to_vec(), b"aad"),
        Err(WasmApiError::InvalidKemPublicKey)
    );
}
```
