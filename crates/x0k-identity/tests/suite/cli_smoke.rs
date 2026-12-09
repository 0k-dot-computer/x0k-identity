//! End-to-end smoke tests for the standalone `x0k-identity` CLI covering
//! minting, derivation, DID canonicalization, Ed25519 + PQ + hybrid signing
//! and verification, device certification/revocation/status folding, and
//! X25519 + ML-KEM-768 hybrid KEM seal/open. Every phrase and secret goes in
//! on stdin or out to a file, as a person runs it.

use crate::cli_support::Scratch;
use serde::Deserialize;

#[derive(Deserialize)]
struct DerivedJson {
    key_scheme: String,
    genesis_did: String,
    rotation_anchor: String,
    operating_public_key_hex: String,
    next_rotation_commitment: String,
}

#[derive(Deserialize)]
struct SignJson {
    suite: String,
    public_key_hex: String,
    signature_hex: String,
    signature_b64: String,
}

#[derive(Deserialize)]
struct VerifyJson {
    valid: bool,
}

#[derive(Deserialize)]
struct DeviceCertJson {
    certificate_hex: String,
    class: String,
}

#[derive(Deserialize)]
struct DeviceRevokeJson {
    revocation_hex: String,
}

#[derive(Deserialize)]
struct DeviceStatusJson {
    status: String,
    valid: bool,
    class: Option<String>,
}

#[derive(Deserialize)]
struct KemPkJson {
    encoded_public_key_hex: String,
}

#[derive(Deserialize)]
struct KemSealJson {
    envelope_hex: String,
}

#[derive(Deserialize)]
struct KemOpenJson {
    secret_file: String,
}

#[test]
fn mint_derive_sign_verify_device_and_kem_roundtrip() {
    let scratch = Scratch::new();

    // 1. Mint a fresh 24-word 0x0c0-tagged hkdf-v1 identity; the phrase goes to its file
    let phrase_file = scratch.path("phrase.txt");
    let minted: DerivedJson =
        serde_json::from_str(&scratch.ok(&["mint", "--phrase-out", phrase_file.to_str().unwrap()], None)).unwrap();
    let phrase = std::fs::read_to_string(&phrase_file).unwrap();
    let phrase = phrase.trim();
    assert_eq!(phrase.split_whitespace().count(), 24);
    assert_eq!(minted.key_scheme, "hkdf-v1");
    assert!(minted.genesis_did.starts_with("did:key:z6Mk"));
    assert_ne!(minted.genesis_did, minted.rotation_anchor);
    assert!(minted.next_rotation_commitment.starts_with("sha256:"));

    // 2. Re-derive deterministically from the phrase on stdin
    let derived: DerivedJson =
        serde_json::from_str(&scratch.ok(&["derive", "--phrase-stdin"], Some(phrase))).unwrap();
    assert_eq!(derived.genesis_did, minted.genesis_did);
    assert_eq!(derived.rotation_anchor, minted.rotation_anchor);
    assert_eq!(derived.next_rotation_commitment, minted.next_rotation_commitment);

    // 3. Canonicalize legacy 64-hex DID to multibase base58btc
    let legacy_did = format!("did:key:{}", minted.operating_public_key_hex);
    let canon_raw = scratch.ok(&["did", "canonicalize", &legacy_did], None);
    assert!(canon_raw.contains(&minted.genesis_did));

    // 4. Sign & verify across Ed25519, ML-DSA-65, and HybridEd25519MlDsa65
    for suite in ["ed25519", "ml-dsa-65", "hybrid-ed25519-ml-dsa-65"] {
        let signed: SignJson = serde_json::from_str(&scratch.ok(
            &["sign", "--suite", suite, "--phrase-stdin", "--message", "x0k standalone auth test"],
            Some(phrase),
        ))
        .unwrap();
        let verified: VerifyJson = serde_json::from_str(&scratch.ok(
            &[
                "verify",
                "--suite",
                suite,
                "--public-key-hex",
                &signed.public_key_hex,
                "--message",
                "x0k standalone auth test",
                "--signature-b64",
                &signed.signature_b64,
            ],
            None,
        ))
        .unwrap();
        assert!(verified.valid, "suite {suite} must verify");
        assert!(!signed.signature_hex.is_empty());
        assert!(!signed.suite.is_empty());

        // Fail-closed when suite is retired
        let retired = scratch.run(
            &[
                "verify",
                "--suite",
                suite,
                "--public-key-hex",
                &signed.public_key_hex,
                "--message",
                "x0k standalone auth test",
                "--signature-hex",
                &signed.signature_hex,
                "--retired-suites",
                suite,
            ],
            None,
        );
        assert!(!retired.status.success(), "retired suite {suite} must fail closed");
    }

    // 5. Device certification, registry status fold, and revocation, signed by the phrase's operating root
    let device_key_hex = hex::encode(ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]).verifying_key().to_bytes());
    let cert: DeviceCertJson = serde_json::from_str(&scratch.ok(
        &[
            "device",
            "certify",
            "--phrase-stdin",
            "--device-key-hex",
            &device_key_hex,
            "--class",
            "handheld",
            "--issued-at",
            "1000",
            "--confirm-device-key",
            &device_key_hex,
        ],
        Some(phrase),
    ))
    .unwrap();
    assert_eq!(cert.class, "handheld");

    let active: DeviceStatusJson = serde_json::from_str(&scratch.ok(
        &[
            "device",
            "status",
            "--owner-did",
            &minted.genesis_did,
            "--device-key-hex",
            &device_key_hex,
            "--fact-hex",
            &cert.certificate_hex,
            "--at",
            "2000",
        ],
        None,
    ))
    .unwrap();
    assert_eq!(active.status, "certified");
    assert!(active.valid);
    assert_eq!(active.class.as_deref(), Some("handheld"));

    let rev: DeviceRevokeJson = serde_json::from_str(&scratch.ok(
        &[
            "device",
            "revoke",
            "--phrase-stdin",
            "--device-key-hex",
            &device_key_hex,
            "--fact-hex",
            &cert.certificate_hex,
            "--confirm-device-key",
            &device_key_hex,
            "--valid-time",
            "3000",
            "--backdate",
        ],
        Some(phrase),
    ))
    .unwrap();

    let revoked: DeviceStatusJson = serde_json::from_str(&scratch.ok(
        &[
            "device",
            "status",
            "--owner-did",
            &minted.genesis_did,
            "--device-key-hex",
            &device_key_hex,
            "--fact-hex",
            &cert.certificate_hex,
            "--fact-hex",
            &rev.revocation_hex,
            "--at",
            "3500",
        ],
        None,
    ))
    .unwrap();
    assert_eq!(revoked.status, "revoked");
    assert!(!revoked.valid);

    // 6. Hybrid X25519 + ML-KEM-768 KEM seal & open
    let kem_pk: KemPkJson =
        serde_json::from_str(&scratch.ok(&["kem", "public-key", "--phrase-stdin"], Some(phrase))).unwrap();
    let secret_hex = "deadbeefcafebabe0123456789abcdef";
    let sealed: KemSealJson = serde_json::from_str(&scratch.ok(
        &[
            "kem",
            "seal",
            "--recipient-key-hex",
            &kem_pk.encoded_public_key_hex,
            "--secret-stdin",
            "--aad",
            "sci-ops-escrow",
        ],
        Some(secret_hex),
    ))
    .unwrap();
    let opened_file = scratch.path("opened.hex");
    let opened: KemOpenJson = serde_json::from_str(&scratch.ok(
        &[
            "kem",
            "open",
            "--phrase-stdin",
            "--envelope-hex",
            &sealed.envelope_hex,
            "--aad",
            "sci-ops-escrow",
            "--out",
            opened_file.to_str().unwrap(),
        ],
        Some(phrase),
    ))
    .unwrap();
    assert_eq!(opened.secret_file, opened_file.display().to_string());
    assert_eq!(std::fs::read_to_string(&opened_file).unwrap(), secret_hex);
}
