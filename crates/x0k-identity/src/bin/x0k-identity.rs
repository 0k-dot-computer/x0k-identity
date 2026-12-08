//! Standalone `x0k-identity` CLI: JSON-in / JSON-out interface to x0k's
//! person/device identity, 24-word BIP39 key hierarchy, Clause 7 post-quantum
//! signature & KEM suites, KERI pre-rotation commitments, and device
//! certificates/revocations.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use clap::{Parser, Subcommand};
use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use std::io::Read;
use x0k_crypto::hybrid_kem::{HybridReceiveKeypair, SealedKeyEnvelope};
use x0k_crypto::key_hierarchy::{
    derive_upgrade_root_seed, rotation_root, RootScheme,
};
use x0k_crypto::upgrade_keys::{
    default_genesis_commitment, derive_upgrade_key, CompositeSuiteVerifier,
};
use x0k_crypto::SeedPhrase;
use x0k_identity_types::crypto_upgrade::{
    CommitmentHash, RotationCommitment, SignatureSuite, SuiteVerifier, TaggedKemPublicKey,
    TaggedPublicKey, TaggedSignature,
};
use x0k_identity_types::device_cert::{
    device_id_of, DeviceCertificate, DeviceClassCode, DeviceFact, DeviceRegistry, DeviceRevocation,
    DeviceRole, DeviceStatus,
};
use x0k_identity_types::succession::{KeyAnchor, KeyHistory};
use x0k_identity_types::{Did, Timestamp};

#[derive(Parser)]
#[command(
    name = "x0k-identity",
    version,
    about = "Standalone x0k identity, post-quantum crypto-upgrade, and device-certificate CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Mint a fresh 24-word 0x0c0-tagged hkdf-v1 identity and print JSON key material.
    Mint,

    /// Derive identity keys, DIDs, and optional Clause 7 upgrade keys from a BIP39 seed phrase.
    Derive {
        /// BIP39 mnemonic phrase (12 or 24 words). Omit and pass --phrase-stdin to read from stdin.
        #[arg(long)]
        phrase: Option<String>,
        /// Read the BIP39 mnemonic phrase from stdin.
        #[arg(long)]
        phrase_stdin: bool,
        /// Optional Clause 7 signature suite to derive an upgrade key for.
        #[arg(long)]
        suite: Option<String>,
        /// Upgrade generation index (default 0) when --suite is passed.
        #[arg(long, default_value_t = 0)]
        generation: u64,
    },

    /// Decentralized identifier (`did:key`) utilities.
    Did {
        #[command(subcommand)]
        action: DidCommand,
    },

    /// Sign a message with a Clause 7 signature suite derived from a BIP39 phrase or raw Ed25519 seed.
    Sign {
        /// Signature suite: ed25519 | es384 | ml-dsa-65 | slh-dsa | hybrid-ed25519-ml-dsa-65
        #[arg(long, default_value = "ed25519")]
        suite: String,
        /// Raw 32-byte Ed25519 seed hex (for suite=ed25519).
        #[arg(long)]
        seed_hex: Option<String>,
        /// BIP39 phrase to derive the Clause 7 upgrade signing key from.
        #[arg(long)]
        phrase: Option<String>,
        /// Upgrade generation index (default 0) when deriving from --phrase.
        #[arg(long, default_value_t = 0)]
        generation: u64,
        /// UTF-8 message string to sign.
        #[arg(long)]
        message: Option<String>,
        /// Hex-encoded message bytes to sign.
        #[arg(long)]
        message_hex: Option<String>,
    },

    /// Verify a suite-tagged signature (fail-closed on unknown or retired suites).
    Verify {
        /// Signature suite: ed25519 | es256 | es384 | ml-dsa-65 | slh-dsa | hybrid-ed25519-ml-dsa-65
        #[arg(long, default_value = "ed25519")]
        suite: String,
        /// Raw public key bytes as hex.
        #[arg(long)]
        public_key_hex: Option<String>,
        /// Ed25519 did:key (canonical z6Mk... or legacy 64-hex) when suite=ed25519.
        #[arg(long)]
        did: Option<String>,
        /// UTF-8 message string.
        #[arg(long)]
        message: Option<String>,
        /// Hex-encoded message bytes.
        #[arg(long)]
        message_hex: Option<String>,
        /// Signature bytes as hex.
        #[arg(long)]
        signature_hex: Option<String>,
        /// Signature bytes as standard base64.
        #[arg(long)]
        signature_b64: Option<String>,
        /// Comma-separated retired suites; verification fails closed if --suite is retired.
        #[arg(long)]
        retired_suites: Option<String>,
    },

    /// Issue, revoke, and fold per-device certificates (`DeviceCertificate`, `DeviceRegistry`).
    Device {
        #[command(subcommand)]
        action: DeviceCommand,
    },

    /// Clause 7 KERI chained pre-rotation commitment utilities.
    Upgrade {
        #[command(subcommand)]
        action: UpgradeCommand,
    },

    /// Clause 7 hybrid post-quantum KEM (`X25519 + ML-KEM-768`) envelope operations.
    Kem {
        #[command(subcommand)]
        action: KemCommand,
    },
}

#[derive(Subcommand)]
enum DidCommand {
    /// Canonicalize a `did:key:z6Mk...` or legacy `did:key:<64-hex>` to multibase base58btc.
    Canonicalize {
        /// DID string to parse and canonicalize.
        did: String,
    },
}

#[derive(Subcommand)]
enum DeviceCommand {
    /// Certify a device public key under an operating root seed.
    Certify {
        /// 32-byte Ed25519 operating-root seed hex.
        #[arg(long)]
        issuer_seed_hex: String,
        /// 32-byte Ed25519 device public key hex.
        #[arg(long)]
        device_key_hex: String,
        /// Device class: workstation | server | handheld | ephemeral
        #[arg(long, default_value = "workstation")]
        class: String,
        /// Optional key role: device | node | window
        #[arg(long)]
        role: Option<String>,
        /// Optional 32-byte node public key hex served by a device/window key.
        #[arg(long)]
        node_key_hex: Option<String>,
        /// Issued-at timestamp in Unix microseconds (default: now).
        #[arg(long)]
        issued_at: Option<u64>,
    },

    /// Revoke a device public key under an operating root seed.
    Revoke {
        /// 32-byte Ed25519 operating-root seed hex.
        #[arg(long)]
        issuer_seed_hex: String,
        /// 32-byte Ed25519 device public key hex.
        #[arg(long)]
        device_key_hex: String,
        /// Revocation valid-time in Unix microseconds (default: now).
        #[arg(long)]
        valid_time: Option<u64>,
    },

    /// Fold DeviceRegistry over encoded device facts and report a device key's status.
    Status {
        /// Owner genesis DID (`did:key:z6Mk...` or legacy 64-hex).
        #[arg(long)]
        owner_did: String,
        /// 32-byte Ed25519 device public key hex to query.
        #[arg(long)]
        device_key_hex: String,
        /// Encoded DeviceCertificate or DeviceRevocation hex (repeatable).
        #[arg(long = "fact-hex")]
        facts_hex: Vec<String>,
        /// Timestamp in Unix microseconds to evaluate status at (default: now).
        #[arg(long)]
        at: Option<u64>,
    },
}

#[derive(Subcommand)]
enum UpgradeCommand {
    /// Compute a KERI chained pre-rotation commitment (`sha256:<hex>` or `blake3:<hex>`).
    Commit {
        /// Signature suite: ed25519 | es256 | es384 | ml-dsa-65 | slh-dsa | hybrid-ed25519-ml-dsa-65
        #[arg(long)]
        suite: String,
        /// Raw public key bytes as hex.
        #[arg(long)]
        public_key_hex: String,
        /// Commitment hash algorithm: sha256 | blake3
        #[arg(long, default_value = "sha256")]
        hash: String,
    },
}

#[derive(Subcommand)]
enum KemCommand {
    /// Derive a deterministic `X25519 + ML-KEM-768` hybrid receive public key from a BIP39 phrase.
    PublicKey {
        /// BIP39 mnemonic phrase.
        #[arg(long)]
        phrase: String,
    },

    /// Seal a hex payload to a recipient's encoded `TaggedKemPublicKey` hex.
    Seal {
        /// Encoded TaggedKemPublicKey hex.
        #[arg(long)]
        recipient_key_hex: String,
        /// Plaintext secret bytes as hex.
        #[arg(long)]
        secret_hex: String,
        /// Context AAD UTF-8 string.
        #[arg(long, default_value = "")]
        aad: String,
    },

    /// Open a sealed `0KKE` envelope hex using the recipient's BIP39 phrase.
    Open {
        /// Recipient BIP39 mnemonic phrase.
        #[arg(long)]
        phrase: String,
        /// Encoded SealedKeyEnvelope hex.
        #[arg(long)]
        envelope_hex: String,
        /// Context AAD UTF-8 string.
        #[arg(long, default_value = "")]
        aad: String,
    },
}

#[derive(Serialize)]
struct DerivedOutput {
    mnemonic24: Option<String>,
    key_scheme: &'static str,
    genesis_did: String,
    rotation_anchor: String,
    operating_seed_hex: String,
    operating_public_key_hex: String,
    rotation_seed_hex: String,
    rotation_public_key_hex: String,
    upgrade_root_seed_0_hex: String,
    next_rotation_commitment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    upgrade_key: Option<UpgradeKeyOutput>,
}

#[derive(Serialize)]
struct UpgradeKeyOutput {
    suite: String,
    generation: u64,
    public_key_hex: String,
    commitment_sha256: String,
    commitment_blake3: String,
}

#[derive(Serialize)]
struct DidCanonicalOutput {
    canonical_did: String,
    public_key_hex: String,
}

#[derive(Serialize)]
struct SignOutput {
    suite: String,
    public_key_hex: String,
    signature_hex: String,
    signature_b64: String,
}

#[derive(Serialize)]
struct VerifyOutput {
    valid: bool,
    suite: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Serialize)]
struct DeviceCertOutput {
    device_id_hex: String,
    certificate_hex: String,
    issuer_key_hex: String,
    device_key_hex: String,
    class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<String>,
    issued_at: u64,
}

#[derive(Serialize)]
struct DeviceRevokeOutput {
    revocation_hex: String,
    issuer_key_hex: String,
    device_key_hex: String,
    valid_time: u64,
}

#[derive(Serialize)]
struct DeviceStatusOutput {
    status: &'static str,
    valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    class: Option<String>,
    at: u64,
}

#[derive(Serialize)]
struct CommitmentOutput {
    suite: String,
    hash: String,
    commitment: String,
}

#[derive(Serialize)]
struct KemPublicKeyOutput {
    suite: &'static str,
    encoded_public_key_hex: String,
    x25519_public_key_hex: String,
}

#[derive(Serialize)]
struct KemSealOutput {
    suite: &'static str,
    envelope_hex: String,
}

#[derive(Serialize)]
struct KemOpenOutput {
    secret_hex: String,
}

fn now_unix_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as u64
}

fn parse_suite(s: &str) -> Result<SignatureSuite> {
    match s.trim().to_ascii_lowercase().as_str() {
        "ed25519" => Ok(SignatureSuite::Ed25519),
        "es256" => Ok(SignatureSuite::Es256),
        "es384" => Ok(SignatureSuite::Es384),
        "ml-dsa-65" | "mldsa65" => Ok(SignatureSuite::MlDsa65),
        "slh-dsa" | "slh-dsa-sha2-128s" | "slhdsasha2_128s" => Ok(SignatureSuite::SlhDsaSha2_128s),
        "hybrid-ed25519-ml-dsa-65" | "hybrid" | "hybrided25519mldsa65" => {
            Ok(SignatureSuite::HybridEd25519MlDsa65)
        }
        other => bail!("unsupported signature suite '{other}'"),
    }
}

fn suite_label(suite: SignatureSuite) -> &'static str {
    match suite {
        SignatureSuite::Ed25519 => "Ed25519",
        SignatureSuite::Es256 => "Es256",
        SignatureSuite::Es384 => "Es384",
        SignatureSuite::MlDsa65 => "MlDsa65",
        SignatureSuite::SlhDsaSha2_128s => "SlhDsaSha2_128s",
        SignatureSuite::HybridEd25519MlDsa65 => "HybridEd25519MlDsa65",
        SignatureSuite::Unknown(_) => "Unknown",
    }
}

fn parse_hash(s: &str) -> Result<CommitmentHash> {
    match s.trim().to_ascii_lowercase().as_str() {
        "sha256" | "sha-256" => Ok(CommitmentHash::Sha256),
        "blake3" => Ok(CommitmentHash::Blake3),
        other => bail!("unsupported commitment hash '{other}'"),
    }
}

fn parse_device_class(s: &str) -> Result<DeviceClassCode> {
    match s.trim().to_ascii_lowercase().as_str() {
        "workstation" | "desktop" => Ok(DeviceClassCode::Workstation),
        "server" | "infrastructure" => Ok(DeviceClassCode::Server),
        "handheld" | "phone" => Ok(DeviceClassCode::Handheld),
        "ephemeral" => Ok(DeviceClassCode::Ephemeral),
        other => bail!("unsupported device class '{other}'"),
    }
}

fn device_class_name(c: DeviceClassCode) -> &'static str {
    match c {
        DeviceClassCode::Workstation => "workstation",
        DeviceClassCode::Server => "server",
        DeviceClassCode::Handheld => "handheld",
        DeviceClassCode::Ephemeral => "ephemeral",
    }
}

fn parse_role(s: &str) -> Result<DeviceRole> {
    match s.trim().to_ascii_lowercase().as_str() {
        "device" => Ok(DeviceRole::Device),
        "node" => Ok(DeviceRole::Node),
        "window" => Ok(DeviceRole::Window),
        other => bail!("unsupported device role '{other}'"),
    }
}

fn parse_hex32(label: &str, s: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(s.trim()).with_context(|| format!("invalid hex for {label}"))?;
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| anyhow!("{label} must be 32 bytes, got {}", v.len()))
}

fn read_signing_payload(message: Option<String>, message_hex: Option<String>) -> Result<Vec<u8>> {
    match (message, message_hex) {
        (Some(m), None) => Ok(m.into_bytes()),
        (None, Some(h)) => hex::decode(h.trim()).context("invalid --message-hex"),
        _ => bail!("provide exactly one of --message or --message-hex"),
    }
}

fn derive_output(
    phrase: &SeedPhrase,
    include_mnemonic: bool,
    upgrade_suite: Option<SignatureSuite>,
    generation: u64,
) -> Result<DerivedOutput> {
    let scheme = RootScheme::of_phrase(phrase);
    let seed64 = phrase.to_seed("");
    let rot_key = rotation_root(&seed64);
    let op_key = scheme.operating_root(&seed64);
    let op_pk = op_key.verifying_key().to_bytes();
    let rot_pk = rot_key.verifying_key().to_bytes();
    let genesis_did = Did::from_ed25519_public_key(&op_pk).to_string();
    let rotation_anchor = Did::from_ed25519_public_key(&rot_pk).to_string();
    let upgrade_seed_0 = derive_upgrade_root_seed(&seed64, 0);
    let commitment = default_genesis_commitment(&seed64)
        .to_prefixed_string()
        .ok_or_else(|| anyhow!("failed to format genesis commitment"))?;

    let upgrade_key = match upgrade_suite {
        Some(suite) => {
            let key = derive_upgrade_key(&seed64, generation, suite)?;
            let pk = key.public_key();
            let c_sha = key
                .commitment(CommitmentHash::Sha256)
                .map_err(|e| anyhow!("sha256 commitment failed: {e:?}"))?
                .to_prefixed_string()
                .ok_or_else(|| anyhow!("sha256 commitment formatting failed"))?;
            let c_b3 = key
                .commitment(CommitmentHash::Blake3)
                .map_err(|e| anyhow!("blake3 commitment failed: {e:?}"))?
                .to_prefixed_string()
                .ok_or_else(|| anyhow!("blake3 commitment formatting failed"))?;
            Some(UpgradeKeyOutput {
                suite: suite_label(suite).to_string(),
                generation,
                public_key_hex: hex::encode(&pk.bytes),
                commitment_sha256: c_sha,
                commitment_blake3: c_b3,
            })
        }
        None => None,
    };

    Ok(DerivedOutput {
        mnemonic24: include_mnemonic.then(|| phrase.as_phrase()),
        key_scheme: scheme.as_str(),
        genesis_did,
        rotation_anchor,
        operating_seed_hex: hex::encode(op_key.to_bytes()),
        operating_public_key_hex: hex::encode(op_pk),
        rotation_seed_hex: hex::encode(rot_key.to_bytes()),
        rotation_public_key_hex: hex::encode(rot_pk),
        upgrade_root_seed_0_hex: hex::encode(*upgrade_seed_0),
        next_rotation_commitment: commitment,
        upgrade_key,
    })
}

fn print_json<T: Serialize>(value: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Mint => {
            let phrase = SeedPhrase::generate()?;
            let out = derive_output(&phrase, true, None, 0)?;
            print_json(&out)
        }
        Command::Derive {
            phrase,
            phrase_stdin,
            suite,
            generation,
        } => {
            let text = if phrase_stdin {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            } else {
                phrase.ok_or_else(|| anyhow!("provide --phrase or --phrase-stdin"))?
            };
            let parsed = SeedPhrase::from_phrase(text.trim())?;
            let parsed_suite = suite.as_deref().map(parse_suite).transpose()?;
            let out = derive_output(&parsed, false, parsed_suite, generation)?;
            print_json(&out)
        }
        Command::Did {
            action: DidCommand::Canonicalize { did },
        } => {
            let parsed = Did::new(did.trim())?;
            let pk = parsed.ed25519_public_key()?;
            let canonical = parsed.canonical()?;
            print_json(&DidCanonicalOutput {
                canonical_did: canonical.to_string(),
                public_key_hex: hex::encode(pk),
            })
        }
        Command::Sign {
            suite,
            seed_hex,
            phrase,
            generation,
            message,
            message_hex,
        } => {
            let suite_enum = parse_suite(&suite)?;
            let msg = read_signing_payload(message, message_hex)?;
            let (pk_bytes, sig_bytes) = match (seed_hex, phrase) {
                (Some(seed_s), None) => {
                    if suite_enum != SignatureSuite::Ed25519 {
                        bail!("--seed-hex is only supported for --suite ed25519; use --phrase for PQ/hybrid suites");
                    }
                    let seed = parse_hex32("seed_hex", &seed_s)?;
                    let sk = SigningKey::from_bytes(&seed);
                    let sig = sk.sign(&msg).to_bytes().to_vec();
                    (sk.verifying_key().to_bytes().to_vec(), sig)
                }
                (None, Some(phrase_s)) => {
                    let parsed = SeedPhrase::from_phrase(phrase_s.trim())?;
                    let seed64 = parsed.to_seed("");
                    let key = derive_upgrade_key(&seed64, generation, suite_enum)?;
                    let pk = key.public_key();
                    let sig = key.sign(&msg)?;
                    (pk.bytes, sig.bytes)
                }
                _ => bail!("provide exactly one of --seed-hex or --phrase"),
            };
            let b64 = base64::engine::general_purpose::STANDARD.encode(&sig_bytes);
            print_json(&SignOutput {
                suite: suite_label(suite_enum).to_string(),
                public_key_hex: hex::encode(&pk_bytes),
                signature_hex: hex::encode(&sig_bytes),
                signature_b64: b64,
            })
        }
        Command::Verify {
            suite,
            public_key_hex,
            did,
            message,
            message_hex,
            signature_hex,
            signature_b64,
            retired_suites,
        } => {
            let suite_enum = parse_suite(&suite)?;
            if let Some(retired) = retired_suites {
                for item in retired.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    if parse_suite(item)? == suite_enum {
                        print_json(&VerifyOutput {
                            valid: false,
                            suite: suite_label(suite_enum).to_string(),
                            reason: Some(format!("suite {} is retired", suite_label(suite_enum))),
                        })?;
                        std::process::exit(1);
                    }
                }
            }
            let pk_bytes = match (public_key_hex, did) {
                (Some(h), None) => hex::decode(h.trim()).context("invalid --public-key-hex")?,
                (None, Some(d)) => {
                    if suite_enum != SignatureSuite::Ed25519 {
                        bail!("--did is only supported for --suite ed25519; pass --public-key-hex for other suites");
                    }
                    Did::new(d.trim())?.ed25519_public_key()?.to_vec()
                }
                _ => bail!("provide exactly one of --public-key-hex or --did"),
            };
            let sig_bytes = match (signature_hex, signature_b64) {
                (Some(h), None) => hex::decode(h.trim()).context("invalid --signature-hex")?,
                (None, Some(b)) => base64::engine::general_purpose::STANDARD
                    .decode(b.trim())
                    .context("invalid --signature-b64")?,
                _ => bail!("provide exactly one of --signature-hex or --signature-b64"),
            };
            let msg = read_signing_payload(message, message_hex)?;
            let pk = TaggedPublicKey::new(suite_enum, pk_bytes)
                .map_err(|e| anyhow!("invalid public key for suite: {e:?}"))?;
            let sig = TaggedSignature::new(suite_enum, sig_bytes)
                .map_err(|e| anyhow!("invalid signature length for suite: {e:?}"))?;
            let verifier = CompositeSuiteVerifier;
            let valid = verifier.verify(&pk, &msg, &sig).unwrap_or(false);
            print_json(&VerifyOutput {
                valid,
                suite: suite_label(suite_enum).to_string(),
                reason: (!valid).then(|| "signature verification failed".to_string()),
            })?;
            if !valid {
                std::process::exit(1);
            }
            Ok(())
        }
        Command::Device { action } => match action {
            DeviceCommand::Certify {
                issuer_seed_hex,
                device_key_hex,
                class,
                role,
                node_key_hex,
                issued_at,
            } => {
                let issuer = SigningKey::from_bytes(&parse_hex32("issuer_seed_hex", &issuer_seed_hex)?);
                let device_key = parse_hex32("device_key_hex", &device_key_hex)?;
                let class_code = parse_device_class(&class)?;
                let role_opt = role.as_deref().map(parse_role).transpose()?;
                let node_opt = node_key_hex
                    .as_deref()
                    .map(|s| parse_hex32("node_key_hex", s))
                    .transpose()?;
                let ts = Timestamp::from(issued_at.unwrap_or_else(now_unix_micros));
                let device_id = device_id_of(&device_key);
                let cert = DeviceCertificate::issue_in(
                    &issuer,
                    device_key,
                    device_id,
                    class_code,
                    role_opt,
                    node_opt,
                    ts,
                );
                print_json(&DeviceCertOutput {
                    device_id_hex: hex::encode(device_id),
                    certificate_hex: hex::encode(cert.encode()),
                    issuer_key_hex: hex::encode(issuer.verifying_key().to_bytes()),
                    device_key_hex: hex::encode(device_key),
                    class: device_class_name(class_code).to_string(),
                    role,
                    issued_at: u64::from(ts),
                })
            }
            DeviceCommand::Revoke {
                issuer_seed_hex,
                device_key_hex,
                valid_time,
            } => {
                let issuer = SigningKey::from_bytes(&parse_hex32("issuer_seed_hex", &issuer_seed_hex)?);
                let device_key = parse_hex32("device_key_hex", &device_key_hex)?;
                let ts = Timestamp::from(valid_time.unwrap_or_else(now_unix_micros));
                let rev = DeviceRevocation::issue(&issuer, device_key, ts);
                print_json(&DeviceRevokeOutput {
                    revocation_hex: hex::encode(rev.encode()),
                    issuer_key_hex: hex::encode(issuer.verifying_key().to_bytes()),
                    device_key_hex: hex::encode(device_key),
                    valid_time: u64::from(ts),
                })
            }
            DeviceCommand::Status {
                owner_did,
                device_key_hex,
                facts_hex,
                at,
            } => {
                let owner_pk = Did::new(owner_did.trim())?.ed25519_public_key()?;
                let device_key = parse_hex32("device_key_hex", &device_key_hex)?;
                let mut facts = Vec::with_capacity(facts_hex.len());
                for f_hex in &facts_hex {
                    let bytes = hex::decode(f_hex.trim()).context("invalid --fact-hex")?;
                    let fact = DeviceFact::decode(&bytes)
                        .map_err(|e| anyhow!("invalid device fact encoding: {e:?}"))?;
                    facts.push(fact);
                }
                let history = KeyHistory::genesis(KeyAnchor::legacy(owner_pk));
                let registry = DeviceRegistry::fold(&history, &facts);
                let ts = Timestamp::from(at.unwrap_or_else(now_unix_micros));
                let status = registry.status(&device_key, ts);
                let status_str = match status {
                    DeviceStatus::Owner => "owner",
                    DeviceStatus::Certified => "certified",
                    DeviceStatus::Revoked => "revoked",
                    DeviceStatus::Unknown => "unknown",
                };
                let class = registry.certificate(&device_key).map(|c| device_class_name(c.class).to_string());
                print_json(&DeviceStatusOutput {
                    status: status_str,
                    valid: status.is_valid(),
                    class,
                    at: u64::from(ts),
                })
            }
        },
        Command::Upgrade {
            action:
                UpgradeCommand::Commit {
                    suite,
                    public_key_hex,
                    hash,
                },
        } => {
            let suite_enum = parse_suite(&suite)?;
            let hash_enum = parse_hash(&hash)?;
            let pk_bytes = hex::decode(public_key_hex.trim()).context("invalid --public-key-hex")?;
            let pk = TaggedPublicKey::new(suite_enum, pk_bytes)
                .map_err(|e| anyhow!("invalid public key for suite: {e:?}"))?;
            let commitment = RotationCommitment::of_key(&pk, hash_enum)
                .map_err(|e| anyhow!("commitment failed: {e:?}"))?;
            let formatted = commitment
                .to_prefixed_string()
                .ok_or_else(|| anyhow!("failed to format commitment"))?;
            print_json(&CommitmentOutput {
                suite: suite_label(suite_enum).to_string(),
                hash: hash.to_ascii_lowercase(),
                commitment: formatted,
            })
        }
        Command::Kem { action } => match action {
            KemCommand::PublicKey { phrase } => {
                let parsed = SeedPhrase::from_phrase(phrase.trim())?;
                let seed64 = parsed.to_seed("");
                let kp = HybridReceiveKeypair::derive_from_seed(&seed64);
                let pk = kp.public_key();
                print_json(&KemPublicKeyOutput {
                    suite: "X25519MlKem768",
                    encoded_public_key_hex: hex::encode(pk.encode()),
                    x25519_public_key_hex: hex::encode(kp.x25519_public_bytes()),
                })
            }
            KemCommand::Seal {
                recipient_key_hex,
                secret_hex,
                aad,
            } => {
                let pk_bytes =
                    hex::decode(recipient_key_hex.trim()).context("invalid --recipient-key-hex")?;
                let recipient = TaggedKemPublicKey::decode(&pk_bytes)
                    .ok_or_else(|| anyhow!("invalid TaggedKemPublicKey bytes"))?;
                let secret = hex::decode(secret_hex.trim()).context("invalid --secret-hex")?;
                let env = SealedKeyEnvelope::seal(&recipient, &secret, aad.as_bytes())?;
                print_json(&KemSealOutput {
                    suite: "X25519MlKem768",
                    envelope_hex: hex::encode(env.to_bytes()),
                })
            }
            KemCommand::Open {
                phrase,
                envelope_hex,
                aad,
            } => {
                let parsed = SeedPhrase::from_phrase(phrase.trim())?;
                let seed64 = parsed.to_seed("");
                let kp = HybridReceiveKeypair::derive_from_seed(&seed64);
                let env_bytes =
                    hex::decode(envelope_hex.trim()).context("invalid --envelope-hex")?;
                let env = SealedKeyEnvelope::from_bytes(&env_bytes)?;
                let plain = env.open(&kp, aad.as_bytes())?;
                print_json(&KemOpenOutput {
                    secret_hex: hex::encode(&*plain),
                })
            }
        },
    }
}
