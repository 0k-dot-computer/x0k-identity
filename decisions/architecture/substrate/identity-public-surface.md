# The identity substrate's public surface

```turtle folio:document
architecture:identity-public-surface a x0k:Architecture ;
    x0k:status "proposed" ;
    x0k:summary "The published identity stack (x0k-identity, x0k-crypto, x0k-identity-types, x0k-user-credential, and x0k-fido2) promises 24-word 0x0c0-tagged hkdf-v1 BIP39 key derivation, canonical multibase did:key:z6Mk... person identities with separate per-device keys and DeviceCertificate/DeviceRegistry revocation folds, Clause 7 KERI-style chained hash pre-rotation with suite-tagged post-quantum signatures (Ed25519, ES256, ES384, ML-DSA-65, SLH-DSA, HybridEd25519MlDsa65) and X25519+ML-KEM-768 hybrid KEM, WebAuthn/passkey/FIDO2 user credentials, and the standalone x0k-identity CLI. x0k's Willow entry paths, rkyv/postcard-serializable derives, x0k-env config, and daemon test-process guards sit behind optional features severed at publication." ;
    x0k:concerns "identity", "keys", "crypto", "post-quantum", "devices", "publication" ;
    x0k:motivatedBy architecture:publication-is-the-shipping-unit,
        architecture:identity,
        design:publish-a-region-as-a-repository,
        intent:52f0991e-6701-190a-c8bc-927302d557c5 ;
    x0k:mentions architecture:object-store-public-surface,
        architecture:timeline-public-surface,
        architecture:plan-vm-public-surface .
```

## Brief

The identity substrate is published on its own as `x0k-identity` under the MIT license across five crates (`x0k-user-credential`, `x0k-identity-types`, `x0k-crypto`, `x0k-fido2`, and `x0k-identity`) plus the standalone `x0k-identity` CLI. Outside applications — including `sci-ops`, multi-device personal tools, and independent local-first projects — can adopt person-vs-device identity, post-quantum upgradeable cryptography, device certification and revocation, and passkey/FIDO2 user credentials without depending on x0k's sync engine, Willow entry store, or resident daemon.

x0k is one user behind this surface. Where x0k adds private workspace integrations — `willow25::Timestamp` aliasing, `rkyv`/`postcard-serializable` wire derives, `x0k-env` profile/config discovery, `x0k-test-process` guards, and `x0k-operations` succession RPC types — those sit behind optional Cargo features severed when the standalone repository is projected.

## Context

External and sibling integrations (`sci-ops`, independent local-first tooling) need the same authentication and cryptographic identity foundation that x0k uses:

- one person identity (`did:key:z6Mk…`) rooted in a cold 24-word seed phrase plus passkeys or hardware security keys,
- one keypair per device, certified at pairing with explicit device classes (`workstation`, `server`, `handheld`, `ephemeral`) and single-step revocation,
- in-protocol cryptographic suite upgrades (KERI-style chained hash pre-rotation, `ML-DSA-65`, `SLH-DSA`, `HybridEd25519MlDsa65`, `X25519 + ML-KEM-768`) with monotone suite retirement.

Previously these primitives were split across `LicenseRef-Proprietary` crates (`x0k-crypto`, `x0k-identity`, `x0k-fido2`) and unconditionally linked `x0k-types`, `x0k-entry-types` (`willow25`), `x0k-env`, and `x0k-test-process`, forcing outside adopters either to wait or to hand-reimplement subsets in other languages.

This decision follows `object-store-public-surface`, `timeline-public-surface`, and `plan-vm-public-surface`: promise only the identity stack's own formats, verification rules, and CLI verbs, and sever x0k-specific wiring at publication.

## Decision

### 1. Person identity (`did:key`) and 24-word `hkdf-v1` key hierarchy

**Decides:** how a person's genesis DID, rotation anchor, and upgrade seeds are derived from a recovery phrase.
**Invariants:** new identities mint 24-word BIP39 phrases whose 256-bit entropy carries the 12-bit `0x0c0` scheme tag (`HMAC-SHA256("x0k-seed-scheme:v1", entropy)`); `rotation_root` is derived from `seed[0..32]`; `operating_root` is derived via `HKDF-SHA256(seed, "", "x0k-operating-root:v1")` and determines `genesis_did` (`did:key:z6Mk…`); `upgrade_root_seed(g)` is derived via `HKDF-SHA256(seed, "", "x0k-upgrade-root-seed:v1:<g>")`. `Did` dual-accepts canonical multibase `did:key:z6Mk…` and legacy `did:key:<64-hex>` and canonicalizes to `did:key:z6Mk…`.
**On failure:** malformed multicodec prefixes, wrong key lengths, or invalid mnemonics return typed errors and never silently fall back.
**Checked by:** `key_hierarchy::tests` in `x0k-crypto`, `did::did_tests` in `x0k-identity-types`, and `cli_smoke` in `x0k-identity`.

### 2. In-protocol suite upgrades and hybrid post-quantum primitives (`architecture:identity` §7)

**Decides:** how identities rotate across signature suites and seal secrets with post-quantum confidentiality.
**Invariants:** signatures and public keys carry explicit `SignatureSuite` tags (`Ed25519`, `Es256`, `Es384`, `MlDsa65`, `SlhDsaSha2_128s`, `HybridEd25519MlDsa65`); pre-rotation commitments (`RotationCommitment`) bind the next key via domain-separated `SHA-256` or `BLAKE3` (`x0k.rotation-commitment.v1\0`); `UpgradeHistory` folds `CryptoUpgradeFact` records order-insensitively with monotone `retire_suites`; `SealedKeyEnvelope` seals secrets with `X25519 + ML-KEM-768` (`KemSuite::X25519MlKem768`).
**On failure:** unknown suites, retired suites, wrong lengths, or broken pre-rotation commitments fail closed.
**Checked by:** `crypto_upgrade::tests` in `x0k-identity-types` and `upgrade_keys::tests` / `hybrid_kem::tests` in `x0k-crypto`.

### 3. Per-device keys, classes, roles, and revocation (`DeviceCertificate`, `DeviceRegistry`)

**Decides:** how machines prove membership in a person's fleet and how a lost or compromised machine is cut off.
**Invariants:** a paired device generates its own keypair and never receives the seed phrase or operating root; an operating root or registered user credential issues a signed `DeviceCertificate` naming the device key, `DeviceClassCode` (`workstation`, `server`, `handheld`, `ephemeral`), optional `DeviceRole` (`device`, `node`, `window`), and optional served node key; `DeviceRegistry::fold` is order-insensitive and permanently marks a revoked key `DeviceStatus::Revoked` at and after its revocation timestamp while preserving valid history prior to revocation.
**On failure:** self-signed certificates, stranger-issued certificates, unknown class/role bytes, and certificates from rotated-away issuers are refused.
**Checked by:** `device_cert::tests`, `device_ceiling::tests`, `device_grant::tests`, and `device_cert_credential::tests` in `x0k-identity-types`.

### 4. User credentials and FIDO2 hardware keys (`x0k-user-credential`, `x0k-fido2`)

**Decides:** how WebAuthn passkeys, platform-bound keys, password-wrapped keys, and USB CTAP2 security keys approve root acts and protected acts.
**Invariants:** every credential assertion signs a domain-separated challenge naming the payload hash, request id, act kind, namespace, owner genesis DID, and acting node; `x0k-user-credential` verifies ES256, ES384, EdDSA, and ML-DSA-65 assertions in pure Rust with zero OS/USB dependencies; `x0k-fido2` provides desktop CTAP2 USB HID enrollment and assertion signing behind the optional `fido2` feature.
**On failure:** origin mismatch, RP ID mismatch, domain confusion, retired suite, or missing user-verification/presence flags return a typed `Refusal`.
**Checked by:** `x0k-user-credential` tests and `x0k-fido2` tests.

### 5. Standalone `x0k-identity` CLI surface

**Decides:** the JSON-in/JSON-out command-line verbs shipped with `x0k-identity` (`cli` feature).
**Invariants:** the `x0k-identity` binary runs with zero daemon and zero network access, and exposes `mint`, `derive`, `did canonicalize`, `sign`, `verify`, `device certify|revoke|status`, `upgrade commit`, and `kem public-key|seal|open`.
**On failure:** invalid signatures, retired suites, malformed hex/DIDs, or corrupted envelopes return a non-zero exit code.
**Checked by:** `cli_smoke` in `x0k-identity`.

### 6. x0k sits behind optional features severed at publication

**Decides:** what the standalone publication does not depend on and how the boundary is enforced.
**Invariants:** all five published crates (`x0k-user-credential`, `x0k-identity-types`, `x0k-crypto`, `x0k-fido2`, `x0k-identity`) built with standalone features have zero private `x0k-*` crate dependencies and zero `willow25`, `postcard-serializable`, or `rkyv` dependencies in their normal dependency closures; workspace builds retain full integration behind `x0k-integration` and `willow-timestamp`.
**On failure:** `standalone_dep_gate` fails `cargo test` if any forbidden crate enters the standalone dependency tree, and its non-vacuity probe (`gate_catches_workspace_integration_dependencies`) proves the detector fires when `x0k-integration` is enabled.
**Checked by:** `standalone_dep_gate` in `x0k-identity` and `x0k-tangle publish-repo` clean-clone CI.

## Rationale

Extracting `x0k-identity-types` as a pure-Rust leaf crate re-exported by `x0k-types` and `x0k-entry-types` avoids forking a second identity library while keeping `x0k-identity-types` and `x0k-user-credential` free of async runtimes and OS dependencies (`principle:lasting-shape`, `principle:one-home-per-mechanism`). Keeping `fido2` optional on `x0k-identity` lets the standalone CLI cross-compile cleanly to static musl targets while still shipping `x0k-fido2` in the same repository and on `crates.io` for desktop hardware-key adopters.

## Related Decisions

- `architecture:identity` — the full identity architecture including §7 cryptographic upgrade rules.
- `architecture:publication-is-the-shipping-unit` — governs how a region projects into a standalone repository with severed features.
- `architecture:object-store-public-surface`, `architecture:timeline-public-surface`, and `architecture:plan-vm-public-surface` — sibling public-surface decisions establishing the same boundary pattern.
