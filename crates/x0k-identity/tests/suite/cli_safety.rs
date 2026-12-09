//! The standalone CLI is safe to run with a real phrase. Each test proves one
//! claim the binary's module docs make, at the face a person meets: the
//! command line, stdin, stdout, stderr and the files it writes.

use crate::cli_support::{entries, status_naming, test_phrase, write_daemon_status, Scratch};
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use serde_json::Value;
use sha2::Sha256;
use tempfile::TempDir;
use x0k_crypto::key_hierarchy::{carries_scheme_tag, derive_upgrade_root_seed, rotation_root, RootScheme};
use x0k_crypto::upgrade_keys::{
    default_genesis_commitment, derive_upgrade_key, CompositeSuiteVerifier, UpgradeSigningKey,
};
use x0k_crypto::SeedPhrase;
use x0k_identity_types::crypto_upgrade::{CryptoUpgradeFact, SignatureSuite, SuiteVerifier, TaggedSignature};
use x0k_identity_types::device_cert::{
    device_id_of, DeviceCertificate, DeviceClassCode, DeviceRevocation, CERTIFICATE_DOMAIN,
    NODE_NAMING_CERTIFICATE_DOMAIN, REVOCATION_DOMAIN, ROLE_CERTIFICATE_DOMAIN, SUITE_DEVICE_CERT_DOMAIN,
};
use x0k_identity_types::succession::{RootChange, RotationAnchorStatement, SuccessionFact, SuccessionSigner};
use x0k_identity_types::Timestamp;

/// The domain the CLI's `sign` opens its signed bytes with.
const CLI_SIGN_DOMAIN: &[u8] = b"x0k-identity.cli-sign.v1\0";

/// The label the CLI's own signing seed is expanded under.
const CLI_SIGN_KEY_LABEL: &[u8] = b"x0k-cli-sign-key:v1";

fn json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or_else(|e| panic!("not JSON ({e}): {text}"))
}

fn hex_field(value: &Value, field: &str) -> Vec<u8> {
    hex::decode(value[field].as_str().unwrap_or_else(|| panic!("no {field} in {value}"))).unwrap()
}

fn seed_of(phrase: &str) -> [u8; 64] {
    SeedPhrase::from_phrase(phrase).unwrap().to_seed("")
}

/// The key `sign` holds for `suite`, by its documented derivation.
fn cli_key(seed: &[u8; 64], suite: SignatureSuite) -> UpgradeSigningKey {
    let mut cli_seed = [0u8; 64];
    Hkdf::<Sha256>::new(None, seed).expand(CLI_SIGN_KEY_LABEL, &mut cli_seed).unwrap();
    derive_upgrade_key(&cli_seed, 0, suite).unwrap()
}

fn device_key() -> String {
    hex::encode(SigningKey::from_bytes(&[0x42; 32]).verifying_key().to_bytes())
}

// ───────────────────────────── term 1: upgrade commit is gated

/// `upgrade commit` refuses by name, with the units it waits for, prints
/// nothing and writes nothing.
#[test]
fn upgrade_commit_refuses_until_the_registry_folds_the_chain() {
    let scratch = Scratch::new();
    let key = device_key();
    for args in [
        vec!["upgrade", "commit"],
        vec!["upgrade", "commit", "--suite", "ed25519", "--public-key-hex", &key, "--hash", "blake3"],
    ] {
        let stderr = scratch.refused(&args, None);
        assert!(
            stderr.contains(
                "upgrade commit is not enabled until the spine registry folds the upgrade chain and the \
                 commitment is part of the pin (units spine-registry-folds-the-pinned-upgrade-chain, \
                 commitment-is-part-of-the-pin)"
            ),
            "{stderr}"
        );
    }
    assert!(entries(scratch.home.path()).is_empty(), "upgrade commit wrote nothing");
}

// ───────────────────────────── term 2: sign is no oracle

/// What the CLI signs over `preimage` with the phrase's `suite` key: its
/// public key and signature bytes.
fn cli_sign(scratch: &Scratch, phrase: &str, suite: &str, preimage: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let out = json(&scratch.ok(
        &["sign", "--suite", suite, "--phrase-stdin", "--message-hex", &hex::encode(preimage)],
        Some(phrase),
    ));
    (hex_field(&out, "public_key_hex"), hex_field(&out, "signature_hex"))
}

fn sig64(bytes: &[u8]) -> [u8; 64] {
    bytes.try_into().expect("an Ed25519 signature is 64 bytes")
}

/// A `sign` output over an identity fact's own signed bytes never verifies
/// as that fact: a device certificate, a device revocation, a rotation
/// anchor statement, a succession, or a crypto-upgrade fact. Each fact is
/// set up so the CLI's key is the one it must be signed by, and the same
/// key's signature over the fact's bytes is shown to verify, so only the
/// CLI's domain keeps its output from being the fact.
#[test]
fn a_cli_signature_never_verifies_as_an_identity_fact() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let seed = seed_of(&phrase);
    let key = cli_key(&seed, SignatureSuite::Ed25519);
    let real = |bytes: &[u8]| sig64(&key.sign(bytes).unwrap().bytes);
    let stranger = SigningKey::from_bytes(&[0x11; 32]);
    let device = SigningKey::from_bytes(&[0x42; 32]).verifying_key().to_bytes();
    let at = Timestamp::from(1_000);

    let (cli_pk, _) = cli_sign(&scratch, &phrase, "ed25519", b"which key");
    let signer: [u8; 32] = cli_pk.as_slice().try_into().unwrap();
    assert_eq!(cli_pk, key.public_key().bytes, "sign holds the phrase's CLI signing key");

    let mut cert =
        DeviceCertificate::issue_in(&stranger, device, device_id_of(&device), DeviceClassCode::Handheld, None, None, at);
    cert.issuer_key = signer;
    cert.signature = real(&cert.signed_bytes());
    assert!(cert.verify_signature(), "the key's own signature makes the certificate");
    cert.signature = sig64(&cli_sign(&scratch, &phrase, "ed25519", &cert.signed_bytes()).1);
    assert!(!cert.verify_signature(), "a CLI signature is no device certificate");

    let mut revocation = DeviceRevocation::issue(&stranger, device, at);
    let encoded = revocation.encode();
    let preimage = &encoded[..encoded.len() - 96];
    revocation.issuer_key = signer;
    revocation.signature = real(preimage);
    assert!(revocation.verify_signature(), "the key's own signature makes the revocation");
    revocation.signature = sig64(&cli_sign(&scratch, &phrase, "ed25519", preimage).1);
    assert!(!revocation.verify_signature(), "a CLI signature is no device revocation");

    let mut anchor = RotationAnchorStatement::sign(&stranger, [0x33; 32]);
    anchor.genesis_operating_root = signer;
    anchor.signature = real(&anchor.signed_bytes());
    assert!(anchor.verify(signer), "the key's own signature makes the anchor statement");
    anchor.signature = sig64(&cli_sign(&scratch, &phrase, "ed25519", &anchor.signed_bytes()).1);
    assert!(!anchor.verify(signer), "a CLI signature is no rotation anchor statement");

    let mut succession =
        SuccessionFact::sign(&stranger, SuccessionSigner::RotationRoot, Some([0x44; 32]), [0x55; 32], 1, at);
    succession.signer_key = signer;
    succession.signature = real(&succession.signed_bytes());
    assert!(succession.verify_signature(), "the key's own signature makes the succession");
    succession.signature = sig64(&cli_sign(&scratch, &phrase, "ed25519", &succession.signed_bytes()).1);
    assert!(!succession.verify_signature(), "a CLI signature is no succession");

    for (suite, name) in
        [(SignatureSuite::Ed25519, "ed25519"), (SignatureSuite::HybridEd25519MlDsa65, "hybrid-ed25519-ml-dsa-65")]
    {
        let signing_key = cli_key(&seed, suite);
        let fact = CryptoUpgradeFact::sign_with(
            1,
            at,
            signing_key.public_key(),
            default_genesis_commitment(&seed),
            None,
            vec![],
            None,
            |bytes| Ok(signing_key.sign(bytes).unwrap()),
        )
        .unwrap();
        let verify = |signature: &TaggedSignature| {
            CompositeSuiteVerifier.verify(&fact.revealed_rotation_key, &fact.signed_bytes(), signature).unwrap()
        };
        assert!(verify(&fact.signature), "{name}: the revealed key's own signature makes the upgrade fact");
        let (pk, cli_sig) = cli_sign(&scratch, &phrase, name, &fact.signed_bytes());
        assert_eq!(pk, fact.revealed_rotation_key.bytes, "{name}: sign holds the revealed key");
        assert!(!verify(&TaggedSignature::new(suite, cli_sig).unwrap()), "{name}: a CLI signature is no upgrade fact");
    }
}

/// `sign` holds a key of its own: not the identity's operating or rotation
/// root, and not any of its upgrade keys, which become the operating root
/// after an upgrade.
#[test]
fn sign_holds_no_key_of_the_identity() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let seed = seed_of(&phrase);
    let parsed = SeedPhrase::from_phrase(&phrase).unwrap();
    let operating = RootScheme::of_phrase(&parsed).operating_root(&seed).verifying_key().to_bytes().to_vec();
    let rotation = rotation_root(&seed).verifying_key().to_bytes().to_vec();
    for (suite, name) in [
        (SignatureSuite::Ed25519, "ed25519"),
        (SignatureSuite::MlDsa65, "ml-dsa-65"),
        (SignatureSuite::HybridEd25519MlDsa65, "hybrid-ed25519-ml-dsa-65"),
    ] {
        let (pk, _) = cli_sign(&scratch, &phrase, name, b"which key");
        assert_eq!(pk, cli_key(&seed, suite).public_key().bytes, "{name}: the CLI signing key");
        assert!(pk != operating && pk != rotation, "{name}: not a root of the identity");
        for generation in 0..4 {
            assert_ne!(pk, derive_upgrade_key(&seed, generation, suite).unwrap().public_key().bytes, "{name}: g{generation}");
        }
    }
}

/// `sign` signs `CLI_SIGN_DOMAIN || message` and `verify` checks that
/// domain: a signature over the bare message, by the same key, fails with
/// a reason naming the domain, and the CLI's own verifies, both at
/// `verify` and by hand.
#[test]
fn sign_and_verify_hold_the_cli_domain() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let key = cli_key(&seed_of(&phrase), SignatureSuite::Ed25519);
    let message = b"x0k standalone auth test";
    let (pk, sig) = cli_sign(&scratch, &phrase, "ed25519", message);
    let tagged = TaggedSignature::new(SignatureSuite::Ed25519, sig.clone()).unwrap();
    let domained = [CLI_SIGN_DOMAIN, message.as_slice()].concat();
    assert!(CompositeSuiteVerifier.verify(&key.public_key(), &domained, &tagged).unwrap(), "signed under the domain");

    let verify = |signature: &[u8]| {
        scratch.run(
            &[
                "verify",
                "--public-key-hex",
                &hex::encode(&pk),
                "--message-hex",
                &hex::encode(message),
                "--signature-hex",
                &hex::encode(signature),
            ],
            None,
        )
    };
    let accepted = verify(&sig);
    assert!(accepted.status.success(), "verify takes the CLI's signature");
    assert_eq!(json(&String::from_utf8(accepted.stdout).unwrap())["domain"], "x0k-identity.cli-sign.v1");
    let bare = key.sign(message).unwrap().bytes;
    let refused = verify(&bare);
    assert!(!refused.status.success(), "verify refuses a signature over the bare message");
    let refused = json(&String::from_utf8(refused.stdout).unwrap());
    assert_eq!(refused["valid"], false);
    assert!(
        refused["reason"].as_str().unwrap().contains("not a signature under x0k-identity.cli-sign.v1"),
        "{refused}"
    );
}

/// Neither the CLI's domain nor any identity fact's is a prefix of the
/// other: the public domain constants, x0k-ucan's suite delegation domain,
/// and the succession and rotation anchor domains in both versions, read
/// off the bytes each signs.
#[test]
fn the_cli_domain_is_no_fact_domains_prefix() {
    let stranger = SigningKey::from_bytes(&[0x11; 32]);
    let at = Timestamp::from(1_000);
    let succession_v1 =
        SuccessionFact::sign(&stranger, SuccessionSigner::RotationRoot, Some([0x44; 32]), [0x55; 32], 1, at);
    let succession_v2 =
        SuccessionFact::sign_v2(&stranger, [0x44; 32], [0x55; 32], RootChange::default(), 1, at).unwrap();
    let commitment = default_genesis_commitment(&[0x22; 64]);
    let anchor_v1 = RotationAnchorStatement::sign(&stranger, [0x33; 32]);
    let anchor_v2 = RotationAnchorStatement::sign_v2(&stranger, [0x33; 32], commitment);
    let signed_domains = [
        (succession_v1.signed_bytes(), b"x0k-succession:v1".len()),
        (succession_v2.signed_bytes(), b"x0k-succession:v2".len()),
        (anchor_v1.signed_bytes(), b"x0k.rotation-anchor.v1\0".len()),
        (anchor_v2.signed_bytes(), b"x0k.rotation-anchor.v2\0".len()),
    ];
    let mut domains: Vec<Vec<u8>> = signed_domains.iter().map(|(bytes, len)| bytes[..*len].to_vec()).collect();
    domains.extend(
        [
            CERTIFICATE_DOMAIN,
            ROLE_CERTIFICATE_DOMAIN,
            NODE_NAMING_CERTIFICATE_DOMAIN,
            REVOCATION_DOMAIN,
            SUITE_DEVICE_CERT_DOMAIN,
            x0k_identity_types::crypto_upgrade::CRYPTO_UPGRADE_DOMAIN,
            x0k_identity_types::crypto_upgrade::ROTATION_COMMITMENT_DOMAIN,
            x0k_identity_types::device_grant::GRANTED_CERTIFICATE_DOMAIN,
            x0k_identity_types::device_grant::GRANT_REVOCATION_DOMAIN,
            x0k_identity_types::device_ceiling::CEILING_DOMAIN,
            x0k_identity_types::credential_fact::CREDENTIAL_FACT_DOMAIN,
            x0k_identity_types::device_cert_credential::CREDENTIAL_CERTIFICATE_DOMAIN,
            x0k_identity_types::device_cert_credential::CREDENTIAL_REVOCATION_DOMAIN,
            x0k_identity_types::device_cert_credential::COUNTERSIGNATURE_DOMAIN,
            // x0k-ucan's SUITE_DELEGATION_DOMAIN, a crate this one may not depend on.
            b"x0k.suite-delegation.v1\0",
        ]
        .map(<[u8]>::to_vec),
    );
    for domain in &domains {
        assert!(domain.starts_with(b"x0k"), "{:?} is read where its domain is", String::from_utf8_lossy(domain));
        assert!(
            !domain.starts_with(CLI_SIGN_DOMAIN) && !CLI_SIGN_DOMAIN.starts_with(domain),
            "{:?} and the CLI's domain overlap",
            String::from_utf8_lossy(domain)
        );
    }
    for (bytes, _) in &signed_domains {
        assert!(!bytes.starts_with(CLI_SIGN_DOMAIN), "no fact's signed bytes open with the CLI's domain");
    }
}

// ───────────────────────────── term 3: no secret on argv

/// Every command that once took a secret on the command line refuses it by
/// the flag's name, prints nothing, and writes nothing.
#[test]
fn every_secret_flag_on_the_command_line_is_refused_by_name() {
    let scratch = Scratch::new();
    let seed = "11".repeat(32);
    let device = device_key();
    let cases: Vec<(&str, Vec<&str>)> = vec![
        ("--phrase", vec!["derive", "--phrase", "x"]),
        ("--phrase", vec!["derive", "--phrase=x"]),
        ("--phrase", vec!["sign", "--phrase", "x", "--message", "m"]),
        ("--seed-hex", vec!["sign", "--seed-hex", &seed, "--message", "m"]),
        ("--issuer-seed-hex", vec!["device", "certify", "--issuer-seed-hex", &seed, "--device-key-hex", &device]),
        ("--issuer-seed-hex", vec!["device", "revoke", "--issuer-seed-hex", &seed, "--device-key-hex", &device]),
        ("--phrase", vec!["kem", "public-key", "--phrase", "x"]),
        ("--secret-hex", vec!["kem", "seal", "--recipient-key-hex", "00", "--secret-hex", "deadbeef"]),
        ("--phrase", vec!["kem", "open", "--phrase", "x", "--envelope-hex", "00"]),
    ];
    for (flag, args) in cases {
        let stderr = scratch.refused(&args, None);
        assert!(
            stderr.contains(&format!("{flag} is refused: a secret on the command line")),
            "{args:?} must name {flag}: {stderr}"
        );
    }
    assert!(entries(scratch.home.path()).is_empty(), "a refused command wrote nothing");
}

/// An argument holding a phrase's worth of wordlist words, wherever it
/// sits, is refused by its position and never echoed.
#[test]
fn a_phrase_anywhere_on_the_command_line_is_refused_unechoed() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let eq = format!("--message={phrase}");
    for (position, args) in [
        (1, vec!["derive", "x"]),
        (2, vec!["derive", "x"]),
        (5, vec!["sign", "--suite", "ed25519", "--message", "x"]),
        (2, vec!["sign", "x"]),
    ] {
        let args: Vec<&str> =
            args.iter().enumerate().map(|(i, a)| if i + 1 == position { phrase.as_str() } else { a }).collect();
        let stderr = scratch.refused(&args, None);
        assert!(stderr.contains(&format!("argument {position} is refused, unechoed")), "{args:?}: {stderr}");
        let words: Vec<&str> = phrase.split_whitespace().collect();
        assert!(!stderr.contains(&words[..3].join(" ")), "the phrase is not echoed: {stderr}");
    }
    let stderr = scratch.refused(&["sign", &eq], None);
    assert!(stderr.contains("argument 2 is refused, unechoed") && !stderr.contains(&phrase), "{stderr}");
}

/// An argument that is not UTF-8 is read without a panic.
#[cfg(unix)]
#[test]
fn an_argument_that_is_not_utf8_is_refused_without_a_panic() {
    use std::os::unix::ffi::OsStringExt as _;
    let scratch = Scratch::new();
    let odd = std::ffi::OsString::from_vec(vec![b'w', 0xff, b'x']);
    let out = scratch.run_env(&[std::ffi::OsString::from("derive"), odd], None, &[]);
    let stderr = Scratch::expect_refused(out, "derive <non-UTF-8>");
    assert!(!stderr.contains("panicked"), "{stderr}");
}

// ───────────────────────────── term 4: no secret on stdout by default

/// The keys `derive` prints without `--reveal-secret`: public keys, DIDs
/// and the commitment, nothing else.
const PUBLIC_DERIVE_FIELDS: [&str; 6] = [
    "key_scheme",
    "genesis_did",
    "rotation_anchor",
    "operating_public_key_hex",
    "rotation_public_key_hex",
    "next_rotation_commitment",
];

fn field_names(value: &Value) -> Vec<String> {
    let mut names: Vec<String> = value.as_object().unwrap().keys().cloned().collect();
    names.sort();
    names
}

/// `derive` prints public keys and DIDs only; `--reveal-secret` warns on
/// stderr and adds the operating seed alone. No cold seed appears under
/// either: not the rotation root's, not any upgrade root seed; nor the
/// phrase.
#[test]
fn derive_prints_no_secret_by_default_and_never_a_cold_seed() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let seed = seed_of(&phrase);
    let operating_seed =
        hex::encode(RootScheme::of_phrase(&SeedPhrase::from_phrase(&phrase).unwrap()).operating_root(&seed).to_bytes());
    let mut cold = vec![hex::encode(rotation_root(&seed).to_bytes())];
    cold.extend((0..4).map(|g| hex::encode(*derive_upgrade_root_seed(&seed, g))));

    let out = scratch.run(&["derive", "--phrase-stdin"], Some(&phrase));
    assert!(out.status.success());
    let (stdout, stderr) = (String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap());
    let mut public: Vec<String> = PUBLIC_DERIVE_FIELDS.iter().map(|s| s.to_string()).collect();
    public.sort();
    assert_eq!(field_names(&json(&stdout)), public, "public fields only");
    for secret in cold.iter().chain([&operating_seed, &phrase]) {
        assert!(!stdout.contains(secret.as_str()) && !stderr.contains(secret.as_str()), "no secret by default");
    }

    let out = scratch.run(&["derive", "--phrase-stdin", "--reveal-secret"], Some(&phrase));
    assert!(out.status.success());
    let (stdout, stderr) = (String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap());
    assert!(stderr.contains("warning: --reveal-secret prints secret key material"), "{stderr}");
    let revealed = json(&stdout);
    assert_eq!(revealed["operating_seed_hex"], operating_seed.as_str());
    let mut fields = public.clone();
    fields.push("operating_seed_hex".into());
    fields.sort();
    assert_eq!(field_names(&revealed), fields, "the operating seed is the one secret it adds");
    for secret in &cold {
        assert!(!stdout.contains(secret.as_str()) && !stderr.contains(secret.as_str()), "never a cold seed");
    }
    assert!(!stdout.contains(&phrase), "never the phrase");
}

/// `derive --suite` shows a committed upgrade key's public half only when
/// `--reveal-committed-key` names it, with a note on stderr.
#[test]
fn a_committed_upgrade_key_is_shown_only_when_named() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let stderr = scratch.refused(&["derive", "--phrase-stdin", "--suite", "ed25519"], Some(&phrase));
    assert!(stderr.contains("--reveal-committed-key"), "{stderr}");

    let out =
        scratch.run(&["derive", "--phrase-stdin", "--suite", "ed25519", "--reveal-committed-key"], Some(&phrase));
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("meant to stay behind its published pre-rotation commitment"));
    let shown = json(&String::from_utf8(out.stdout).unwrap());
    let expected = derive_upgrade_key(&seed_of(&phrase), 0, SignatureSuite::Ed25519).unwrap().public_key().bytes;
    assert_eq!(hex_field(&shown["upgrade_key"], "public_key_hex"), expected);
}

/// A legacy phrase's operating root is its rotation root, so
/// `--reveal-secret` withholds its seed too. The phrase is generated
/// untagged, which makes it legacy.
#[test]
fn a_legacy_phrase_never_reveals_its_rotation_seed() {
    let scratch = Scratch::new();
    let entropy = std::iter::repeat_with(rand::random::<[u8; 32]>)
        .find(|entropy| !carries_scheme_tag(entropy))
        .unwrap();
    let phrase = SeedPhrase::from_entropy(&entropy).unwrap().as_phrase();
    let rotation_seed = hex::encode(rotation_root(&seed_of(&phrase)).to_bytes());
    let out = scratch.run(&["derive", "--phrase-stdin", "--reveal-secret"], Some(&phrase));
    assert!(out.status.success());
    let (stdout, stderr) = (String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap());
    assert_eq!(json(&stdout)["key_scheme"], "legacy");
    assert!(json(&stdout).get("operating_seed_hex").is_none(), "{stdout}");
    assert!(!stdout.contains(&rotation_seed) && !stderr.contains(&rotation_seed), "never the rotation seed");
}

#[cfg(unix)]
fn mode_of(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// `mint` prints public keys only and writes the phrase to the file it is
/// named: created new, owner-only, never over an existing file or through
/// a symlink.
#[test]
fn mint_writes_the_phrase_to_a_new_owner_only_file_and_prints_none() {
    let scratch = Scratch::new();
    let phrase_file = scratch.path("phrase.txt");
    let stdout = scratch.ok(&["mint", "--phrase-out", phrase_file.to_str().unwrap()], None);
    let phrase = std::fs::read_to_string(&phrase_file).unwrap();
    let phrase = phrase.trim();
    assert_eq!(phrase.split_whitespace().count(), 24);
    let seed = seed_of(phrase);
    let minted = json(&stdout);
    assert_eq!(minted["key_scheme"], "hkdf-v1");
    assert!(minted.get("mnemonic24").is_none() && !stdout.contains(phrase), "the phrase is not printed");
    assert!(!stdout.contains(&hex::encode(rotation_root(&seed).to_bytes())), "nor the rotation seed");
    #[cfg(unix)]
    assert_eq!(mode_of(&phrase_file), 0o600, "the phrase file is owner-only");

    let stderr = scratch.refused(&["mint", "--phrase-out", phrase_file.to_str().unwrap()], None);
    assert!(stderr.contains("as a new owner-only file"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&phrase_file).unwrap().trim(), phrase, "an existing file is kept");

    #[cfg(unix)]
    {
        let target = scratch.path("elsewhere");
        let link = scratch.path("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        scratch.refused(&["mint", "--phrase-out", link.to_str().unwrap()], None);
        assert!(!target.exists(), "nothing is written through a symlink");
    }
}

/// `kem open` writes what it opens to a new owner-only file, or to stdout
/// only with `--reveal-secret` and its warning; with neither it refuses.
#[test]
fn kem_open_shows_the_secret_only_when_asked() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let recipient = json(&scratch.ok(&["kem", "public-key", "--phrase-stdin"], Some(&phrase)));
    let secret = "deadbeefcafebabe0123456789abcdef";
    let sealed = json(&scratch.ok(
        &[
            "kem",
            "seal",
            "--recipient-key-hex",
            recipient["encoded_public_key_hex"].as_str().unwrap(),
            "--secret-stdin",
            "--aad",
            "ctx",
        ],
        Some(secret),
    ));
    let envelope = sealed["envelope_hex"].as_str().unwrap();

    let stderr = scratch.refused(
        &["kem", "seal", "--recipient-key-hex", recipient["encoded_public_key_hex"].as_str().unwrap(), "--secret-stdin"],
        Some("deadq7"),
    );
    assert!(stderr.contains("the secret is not hex; its characters are not shown"), "{stderr}");
    assert!(!stderr.contains("'q'") && !stderr.contains("Invalid character"), "no character of the secret: {stderr}");
    let open = ["kem", "open", "--phrase-stdin", "--envelope-hex", envelope, "--aad", "ctx"];

    let stderr = scratch.refused(&open, Some(&phrase));
    assert!(stderr.contains("exactly one of --out <file> or --reveal-secret"), "{stderr}");

    let out_file = scratch.path("opened.hex");
    let to_file = [open.as_slice(), &["--out", out_file.to_str().unwrap()]].concat();
    let stdout = scratch.ok(&to_file, Some(&phrase));
    assert!(!stdout.contains(secret), "--out keeps the secret off stdout");
    assert_eq!(std::fs::read_to_string(&out_file).unwrap(), secret);
    #[cfg(unix)]
    assert_eq!(mode_of(&out_file), 0o600, "the opened secret's file is owner-only");

    let out = scratch.run(&[open.as_slice(), &["--reveal-secret"]].concat(), Some(&phrase));
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("warning: --reveal-secret"));
    assert_eq!(json(&String::from_utf8(out.stdout).unwrap())["secret_hex"], secret);
}

// ───────────────────────────── term 5: certify and revoke

fn as_strs(args: &[String]) -> Vec<&str> {
    args.iter().map(String::as_str).collect()
}

/// `device certify` and `device revoke` refuse while a local x0kd's
/// `daemon.status` names a socket that answers, before reading the phrase
/// (stdin here is no phrase at all); a socket that exists but does not
/// answer is refused in its own words; a socket that is gone is no daemon.
#[cfg(unix)]
#[test]
fn certify_and_revoke_refuse_beside_a_local_x0kd() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let device = device_key();
    let socket = scratch.path("x0kd.sock");
    let status = write_daemon_status(scratch.home.path(), &status_naming(&socket));
    let certify = ["device", "certify", "--phrase-stdin", "--device-key-hex", &device, "--confirm-device-key", &device];
    let revoke = ["device", "revoke", "--phrase-stdin", "--device-key-hex", &device, "--revoke-unidentified"];

    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    for args in [certify.as_slice(), revoke.as_slice()] {
        let stderr = scratch.refused(args, Some("not a phrase at all"));
        assert!(stderr.contains("a local x0kd is running") && stderr.contains("which answers"), "{stderr}");
        assert!(stderr.contains(&status.display().to_string()), "names the status file: {stderr}");
    }
    drop(listener);

    let stderr = scratch.refused(&certify, Some(&phrase));
    assert!(stderr.contains("which exists but does not answer"), "a socket nobody accepts on: {stderr}");

    std::fs::remove_file(&socket).unwrap();
    scratch.ok(&certify, Some(&phrase));
}

/// A status file the check cannot read, cannot parse, or that names no
/// socket, and a profiles directory it cannot list, each refuse: the check
/// cannot tell that no x0kd is running.
#[test]
fn an_unreadable_daemon_status_refuses() {
    let phrase = test_phrase();
    let device = device_key();
    let certify = ["device", "certify", "--phrase-stdin", "--device-key-hex", &device, "--confirm-device-key", &device];
    for body in ["not json", r#"{"local_socket": null}"#, "{}"] {
        let scratch = Scratch::new();
        write_daemon_status(scratch.home.path(), body);
        let stderr = scratch.refused(&certify, Some(&phrase));
        assert!(stderr.contains("cannot tell whether a local x0kd is running"), "{body}: {stderr}");
    }

    let scratch = Scratch::new();
    std::fs::create_dir_all(scratch.path("profiles/main/daemon.status")).unwrap();
    let stderr = scratch.refused(&certify, Some(&phrase));
    assert!(stderr.contains("cannot tell whether a local x0kd is running"), "a status that cannot be read: {stderr}");

    let scratch = Scratch::new();
    std::fs::write(scratch.path("profiles"), b"").unwrap();
    let stderr = scratch.refused(&certify, Some(&phrase));
    assert!(stderr.contains("cannot tell whether a local x0kd is running"), "profiles cannot be listed: {stderr}");
}

/// The check reads every data root an x0kd may run under, not only the one
/// `$X0K_HOME` names: an x0kd under `$C0K_HOME`, or under `~/.0k`, refuses
/// as well.
#[cfg(unix)]
#[test]
fn the_check_covers_every_data_root() {
    let phrase = test_phrase();
    let device = device_key();
    let certify = ["device", "certify", "--phrase-stdin", "--device-key-hex", &device, "--confirm-device-key", &device];
    let elsewhere = TempDir::new().unwrap();
    let socket = elsewhere.path().join("x0kd.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();

    let legacy_root = elsewhere.path().join("c0k");
    write_daemon_status(&legacy_root, &status_naming(&socket));
    let scratch = Scratch::new();
    let out = scratch.run_env(&certify, Some(&phrase), &[("C0K_HOME", legacy_root.as_path())]);
    assert!(Scratch::expect_refused(out, "certify beside a $C0K_HOME x0kd").contains("a local x0kd is running"));

    let home = elsewhere.path().join("home");
    write_daemon_status(&home.join(".0k"), &status_naming(&socket));
    let out = scratch.run_env(&certify, Some(&phrase), &[("HOME", home.as_path())]);
    assert!(Scratch::expect_refused(out, "certify beside a ~/.0k x0kd").contains("a local x0kd is running"));
}

/// `device certify` names what it is about to sign on stderr and signs only
/// once confirmed: with no terminal and no `--confirm-device-key` it
/// refuses, printing nothing.
#[test]
fn certify_names_the_certificate_and_waits_for_confirmation() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let device = device_key();
    let node = hex::encode([0x77; 32]);
    let args = [
        "device", "certify", "--phrase-stdin", "--device-key-hex", &device, "--class", "handheld", "--role", "Device",
        "--node-key-hex", &node, "--issued-at", "1000",
    ];
    let did = json(&scratch.ok(&["derive", "--phrase-stdin"], Some(&phrase)))["genesis_did"].as_str().unwrap().to_owned();
    let stderr = scratch.refused(&args, Some(&phrase));
    assert!(stderr.contains(&format!("{did} certifying device key {device}")), "names the signing identity: {stderr}");
    assert!(
        stderr.contains(&format!("class handheld, role device, serving node {node}, issued at 1000")),
        "{stderr}"
    );
    assert!(stderr.contains("no terminal to read the confirmation"), "{stderr}");

    let confirmed = [args.as_slice(), &["--confirm-device-key", &device]].concat();
    assert_eq!(json(&scratch.ok(&confirmed, Some(&phrase)))["role"], "device");
}

/// `device revoke` names the key's node, current status and valid time from
/// the registry it is given; refuses a key that registry does not certify
/// unless the override is named, a valid time in the past unless
/// `--backdate` is, and signs nothing unconfirmed or confirmed for another
/// key.
#[test]
fn revoke_identifies_the_key_before_it_signs() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let device = device_key();
    let node = hex::encode([0x77; 32]);
    let revoke = |extra: &[&str]| {
        let mut args = vec!["device", "revoke", "--phrase-stdin", "--device-key-hex", &device];
        args.extend_from_slice(extra);
        args.into_iter().map(str::to_owned).collect::<Vec<_>>()
    };

    let stderr = scratch.refused(&as_strs(&revoke(&["--confirm-device-key", &device])), Some(&phrase));
    assert!(stderr.contains("is not certified in the registry given with --fact-hex"), "{stderr}");
    assert!(stderr.contains("--revoke-unidentified"), "names the override: {stderr}");

    let unidentified =
        json(&scratch.ok(&as_strs(&revoke(&["--revoke-unidentified", "--confirm-device-key", &device])), Some(&phrase)));
    assert!(unidentified["identified_as"].is_null());

    let stderr = scratch.refused(
        &as_strs(&revoke(&["--revoke-unidentified", "--confirm-device-key", &device, "--valid-time", "3000"])),
        Some(&phrase),
    );
    assert!(stderr.contains("--valid-time 3000 is in the past") && stderr.contains("--backdate"), "{stderr}");

    let cert = json(&scratch.ok(
        &[
            "device",
            "certify",
            "--phrase-stdin",
            "--device-key-hex",
            &device,
            "--class",
            "handheld",
            "--role",
            "device",
            "--node-key-hex",
            &node,
            "--issued-at",
            "1000",
            "--confirm-device-key",
            &device,
        ],
        Some(&phrase),
    ));
    let cert_hex = cert["certificate_hex"].as_str().unwrap();
    let backdated = ["--fact-hex", cert_hex, "--valid-time", "3000", "--backdate"];

    let stderr = scratch.refused(&as_strs(&revoke(&backdated)), Some(&phrase));
    assert!(stderr.contains("no terminal to read the confirmation"), "unconfirmed, nothing signed: {stderr}");

    let other = hex::encode([0x01; 32]);
    let stderr =
        scratch.refused(&as_strs(&revoke(&[backdated.as_slice(), &["--confirm-device-key", &other]].concat())), Some(&phrase));
    assert!(stderr.contains("is not the key being acted on"), "{stderr}");

    let out = scratch.run(&as_strs(&revoke(&[backdated.as_slice(), &["--confirm-device-key", &device]].concat())), Some(&phrase));
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("(currently certified) from valid time 3000"), "{stderr}");
    assert!(stderr.contains(&format!("serving node {node}")), "{stderr}");
    let revoked = json(&String::from_utf8(out.stdout).unwrap());
    assert_eq!(revoked["identified_as"]["node_key_hex"], node.as_str());
    assert_eq!(revoked["identified_as"]["class"], "handheld");
}

/// A phrase split across arguments, as `derive w1 … w24` or `sign --message
/// w1 w2 …` would give it, is refused before clap parses anything, so no
/// word reaches stderr in an "unexpected argument" line.
#[test]
fn a_phrase_split_across_arguments_is_refused_unechoed() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let words: Vec<&str> = phrase.split_whitespace().collect();
    let derive: Vec<&str> = std::iter::once("derive").chain(words.iter().copied()).collect();
    let sign: Vec<&str> = ["sign", "--message"].into_iter().chain(words[..12].iter().copied()).collect();
    for args in [derive, sign] {
        let stderr = scratch.refused(&args, None);
        assert!(stderr.contains("the command line is refused, unechoed"), "{stderr}");
        assert!(!stderr.contains("unexpected argument"), "clap echoed an argument: {stderr}");
        assert!(words.iter().all(|word| !stderr.contains(&format!("'{word}'"))), "a word is echoed: {stderr}");
    }
}

/// A file in `profiles/` that is not a directory, as a Finder `.DS_Store`
/// is, is no profile and blocks nothing.
#[test]
fn a_stray_file_in_profiles_blocks_nothing() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let device = device_key();
    std::fs::create_dir_all(scratch.path("profiles")).unwrap();
    std::fs::write(scratch.path("profiles/.DS_Store"), b"\0\0\0\x01Bud1").unwrap();
    scratch.ok(&["device", "certify", "--phrase-stdin", "--device-key-hex", &device, "--confirm-device-key", &device], Some(&phrase));
}

/// A status file another user owns is ignored, so no other user can block
/// the check or name a socket for it; the same unreadable status, owned by
/// this user, refuses. Another user's file is a link to `/etc/passwd`;
/// run as its owner, there is no other user to show and the test says so.
#[cfg(unix)]
#[test]
fn a_status_file_another_user_owns_is_ignored() {
    use std::os::unix::fs::MetadataExt as _;
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let device = device_key();
    let certify = ["device", "certify", "--phrase-stdin", "--device-key-hex", &device, "--confirm-device-key", &device];
    let foreign = std::path::Path::new("/etc/passwd");
    std::fs::write(scratch.path("mine"), b"").unwrap();
    let my_uid = std::fs::metadata(scratch.path("mine")).unwrap().uid();
    assert_ne!(std::fs::metadata(foreign).unwrap().uid(), my_uid, "run as /etc/passwd's owner: no other user to show");

    let profile = scratch.path("profiles/main");
    std::fs::create_dir_all(&profile).unwrap();
    std::os::unix::fs::symlink(foreign, profile.join("daemon.status")).unwrap();
    scratch.ok(&certify, Some(&phrase));

    std::fs::remove_file(profile.join("daemon.status")).unwrap();
    std::fs::copy(foreign, profile.join("daemon.status")).unwrap();
    let stderr = scratch.refused(&certify, Some(&phrase));
    assert!(stderr.contains("cannot tell whether a local x0kd is running"), "{stderr}");
}

/// The fallback data root x0k uses without a home directory is checked too
/// (a scratch path stands in for `/tmp/.0k` in the debug build).
#[cfg(unix)]
#[test]
fn the_fallback_root_is_checked() {
    let scratch = Scratch::new();
    let phrase = test_phrase();
    let device = device_key();
    let socket = scratch.path("x0kd.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    write_daemon_status(&scratch.fallback_root(), &status_naming(&socket));
    let stderr = scratch.refused(
        &["device", "certify", "--phrase-stdin", "--device-key-hex", &device, "--confirm-device-key", &device],
        Some(&phrase),
    );
    assert!(stderr.contains("a local x0kd is running"), "{stderr}");
}

/// A write that fails part way leaves no partial file behind: with files
/// capped at 16 bytes, `mint` refuses and its phrase file is gone.
#[cfg(unix)]
#[test]
fn a_failed_write_leaves_no_partial_file() {
    let scratch = Scratch::new();
    let phrase_file = scratch.path("phrase.txt");
    let out = scratch.run_with_file_size_limit(&["mint", "--phrase-out", phrase_file.to_str().unwrap()], 16);
    let stderr = Scratch::expect_refused(out, "mint over a 16-byte file cap");
    assert!(stderr.contains("writing"), "{stderr}");
    assert!(!phrase_file.exists(), "the partial phrase file is removed");
}
