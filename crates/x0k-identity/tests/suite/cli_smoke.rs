//! End-to-end smoke tests for the standalone `x0k-identity` CLI covering
//! minting, derivation, DID canonicalization, Ed25519 + PQ + hybrid signing
//! and verification, device certification/revocation/status folding, KERI
//! pre-rotation commitments, and X25519 + ML-KEM-768 hybrid KEM seal/open.

use serde::Deserialize;
use std::process::Command;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_x0k-identity")
}

fn run_ok(args: &[&str]) -> String {
    let out = Command::new(bin()).args(args).output().expect("spawn cli");
    assert!(
        out.status.success(),
        "cli {:?} failed (exit {:?}):\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[derive(Deserialize)]
struct DerivedJson {
    mnemonic24: Option<String>,
    key_scheme: String,
    genesis_did: String,
    rotation_anchor: String,
    operating_seed_hex: String,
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
    secret_hex: String,
}

#[test]
fn mint_derive_sign_verify_device_and_kem_roundtrip() {
    // 1. Mint a fresh 24-word 0x0c0-tagged hkdf-v1 identity
    let minted: DerivedJson = serde_json::from_str(&run_ok(&["mint"])).unwrap();
    let phrase = minted.mnemonic24.as_deref().unwrap();
    assert_eq!(phrase.split_whitespace().count(), 24);
    assert_eq!(minted.key_scheme, "hkdf-v1");
    assert!(minted.genesis_did.starts_with("did:key:z6Mk"));
    assert_ne!(minted.genesis_did, minted.rotation_anchor);
    assert!(minted.next_rotation_commitment.starts_with("sha256:"));

    // 2. Re-derive deterministically from phrase
    let derived: DerivedJson =
        serde_json::from_str(&run_ok(&["derive", "--phrase", phrase])).unwrap();
    assert_eq!(derived.genesis_did, minted.genesis_did);
    assert_eq!(derived.rotation_anchor, minted.rotation_anchor);
    assert_eq!(
        derived.next_rotation_commitment,
        minted.next_rotation_commitment
    );

    // 3. Canonicalize legacy 64-hex DID to multibase base58btc
    let legacy_did = format!("did:key:{}", minted.operating_public_key_hex);
    let canon_raw = run_ok(&["did", "canonicalize", &legacy_did]);
    assert!(canon_raw.contains(&minted.genesis_did));

    // 4. Sign & verify across Ed25519, ML-DSA-65, and HybridEd25519MlDsa65
    for suite in ["ed25519", "ml-dsa-65", "hybrid-ed25519-ml-dsa-65"] {
        let signed: SignJson = serde_json::from_str(&run_ok(&[
            "sign",
            "--suite",
            suite,
            "--phrase",
            phrase,
            "--generation",
            "0",
            "--message",
            "x0k standalone auth test",
        ]))
        .unwrap();
        let verified: VerifyJson = serde_json::from_str(&run_ok(&[
            "verify",
            "--suite",
            suite,
            "--public-key-hex",
            &signed.public_key_hex,
            "--message",
            "x0k standalone auth test",
            "--signature-b64",
            &signed.signature_b64,
        ]))
        .unwrap();
        assert!(verified.valid, "suite {suite} must verify");
        assert!(!signed.signature_hex.is_empty());
        assert!(!signed.suite.is_empty());

        // Fail-closed when suite is retired
        let retired = Command::new(bin())
            .args([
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
            ])
            .output()
            .unwrap();
        assert!(!retired.status.success(), "retired suite {suite} must fail closed");
    }

    // 5. Device certification, registry status fold, and revocation
    let device_key_hex = hex::encode(
        ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32])
            .verifying_key()
            .to_bytes(),
    );
    let cert: DeviceCertJson = serde_json::from_str(&run_ok(&[
        "device",
        "certify",
        "--issuer-seed-hex",
        &minted.operating_seed_hex,
        "--device-key-hex",
        &device_key_hex,
        "--class",
        "handheld",
        "--issued-at",
        "1000",
    ]))
    .unwrap();
    assert_eq!(cert.class, "handheld");

    let active: DeviceStatusJson = serde_json::from_str(&run_ok(&[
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
    ]))
    .unwrap();
    assert_eq!(active.status, "certified");
    assert!(active.valid);
    assert_eq!(active.class.as_deref(), Some("handheld"));

    let rev: DeviceRevokeJson = serde_json::from_str(&run_ok(&[
        "device",
        "revoke",
        "--issuer-seed-hex",
        &minted.operating_seed_hex,
        "--device-key-hex",
        &device_key_hex,
        "--valid-time",
        "3000",
    ]))
    .unwrap();

    let revoked: DeviceStatusJson = serde_json::from_str(&run_ok(&[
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
    ]))
    .unwrap();
    assert_eq!(revoked.status, "revoked");
    assert!(!revoked.valid);

    // 6. KERI pre-rotation commitment
    let commit_raw = run_ok(&[
        "upgrade",
        "commit",
        "--suite",
        "ed25519",
        "--public-key-hex",
        &device_key_hex,
        "--hash",
        "blake3",
    ]);
    assert!(commit_raw.contains("blake3:"));

    // 7. Hybrid X25519 + ML-KEM-768 KEM seal & open
    let kem_pk: KemPkJson =
        serde_json::from_str(&run_ok(&["kem", "public-key", "--phrase", phrase])).unwrap();
    let secret_hex = "deadbeefcafebabe0123456789abcdef";
    let sealed: KemSealJson = serde_json::from_str(&run_ok(&[
        "kem",
        "seal",
        "--recipient-key-hex",
        &kem_pk.encoded_public_key_hex,
        "--secret-hex",
        secret_hex,
        "--aad",
        "sci-ops-escrow",
    ]))
    .unwrap();
    let opened: KemOpenJson = serde_json::from_str(&run_ok(&[
        "kem",
        "open",
        "--phrase",
        phrase,
        "--envelope-hex",
        &sealed.envelope_hex,
        "--aad",
        "sci-ops-escrow",
    ]))
    .unwrap();
    assert_eq!(opened.secret_hex, secret_hex);
}
