//! Standalone `x0k-identity` CLI, printing JSON: x0k's person/device
//! identity, 24-word BIP39 key hierarchy, Clause 7 post-quantum signature &
//! KEM suites, and device certificates/revocations.
//!
//! # What it holds, and what it does not claim
//!
//! - **No secret on the command line.** A recovery phrase is read from the
//!   terminal without echo, or from stdin with `--phrase-stdin`; a secret to
//!   seal is read the same way (`--secret-stdin`). `--phrase`, `--seed-hex`,
//!   `--issuer-seed-hex` and `--secret-hex` take no secret: each is refused
//!   by name. A command line holding 12 or more BIP39 wordlist words, in one
//!   argument or across several, is refused without being echoed, before
//!   anything parses it ([`refuse_secrets_in_argv`]).
//! - **No secret on stdout by default, and no cold seed ever.** `mint` and
//!   `derive` print public keys and DIDs. `mint` writes the new phrase only to
//!   the file `--phrase-out` names, created new, owner-only (0600 on Unix) and
//!   never through a symlink. `derive --reveal-secret` adds the operating
//!   root's seed, with a warning on stderr. No seed whose key is cold is
//!   printed under any flag: not the rotation root's, not any upgrade root
//!   seed (its keys sit behind the published pre-rotation commitment and sign
//!   the upgrade that names the next operating root), and not a legacy
//!   phrase's operating root, which is its rotation root. `derive --suite`
//!   shows a committed upgrade key's public half only under
//!   `--reveal-committed-key`, with a note that it uncovers what the
//!   commitment hides. `kem open` writes what it opens to `--out` or, with
//!   `--reveal-secret`, to stdout with the warning.
//! - **`sign` is no oracle.** It signs only [`CLI_SIGN_DOMAIN`]` || message`,
//!   with a key used by `sign` alone ([`cli_sign_key`]): no operating,
//!   rotation or upgrade key of the identity. `verify` checks that domain.
//!   No identity fact's signed bytes open with it, so nothing `sign` prints
//!   verifies as a device certificate, a device revocation, a rotation anchor
//!   statement, a succession or a crypto-upgrade fact.
//! - **`upgrade commit` is gated.** It refuses until the spine registry folds
//!   the upgrade chain and the commitment is part of the pin.
//! - **`device certify` and `device revoke` are root acts.** They sign with
//!   the operating root derived straight from the phrase and print the fact;
//!   they write to no store, so the owner's x0kd takes the fact through its
//!   own door and verifies it there. Each names what it is about to sign on
//!   stderr and asks for confirmation at the terminal (or the device key named
//!   again with `--confirm-device-key`). `revoke` names the key's node and
//!   current status from the registry the person supplies (`--fact-hex`),
//!   refuses a key that registry does not certify unless
//!   `--revoke-unidentified` is given, and a valid time in the past unless
//!   `--backdate` is.
//! - **The local-x0kd check is advisory.** Neither root act runs while a
//!   same-user local x0kd may hold the identity: a `daemon.status` under
//!   `profiles/*/` of any data root x0kd may use (`$X0K_HOME`, `$C0K_HOME`,
//!   `~/.0k`, `/tmp/.0k`) naming a socket that exists. A socket that answers
//!   is a running x0kd; one that exists but does not answer may be starting
//!   or hung; a status that cannot be read is no answer. Each refuses. A
//!   root or status file another user owns is ignored, so no other user can
//!   block the check or name a socket for it; an entry of `profiles/` that is
//!   not a directory is no profile. It cannot see another user's x0kd, or one
//!   on another machine.
//! - **The hybrid KEM is not wired into x0k itself.** `kem` seals and opens
//!   `X25519 + ML-KEM-768` envelopes for callers of this crate; no x0k
//!   transport or store uses it yet.

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use clap::{Parser, Subcommand};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use x0k_crypto::hybrid_kem::{HybridReceiveKeypair, SealedKeyEnvelope};
use x0k_crypto::key_hierarchy::{rotation_root, RootScheme};
use x0k_crypto::upgrade_keys::{
    default_genesis_commitment, derive_upgrade_key, CompositeSuiteVerifier, UpgradeSigningKey,
};
use x0k_crypto::SeedPhrase;
use x0k_identity_types::crypto_upgrade::{
    CommitmentHash, SignatureSuite, SuiteVerifier, TaggedKemPublicKey, TaggedPublicKey, TaggedSignature,
};
use x0k_identity_types::device_cert::{
    device_id_of, DeviceCertificate, DeviceClassCode, DeviceFact, DeviceRegistry, DeviceRevocation, DeviceRole,
    DeviceStatus,
};
use x0k_identity_types::succession::{KeyAnchor, KeyHistory};
use x0k_identity_types::{Did, Timestamp};
use zeroize::Zeroizing;

/// The domain every `sign` output opens its signed bytes with. No identity
/// fact's signed bytes open with it, nor it with theirs, so a CLI signature
/// never verifies as a fact.
const CLI_SIGN_DOMAIN: &[u8] = b"x0k-identity.cli-sign.v1\0";

/// [`CLI_SIGN_DOMAIN`] as `verify` and `sign` name it.
const CLI_SIGN_DOMAIN_NAME: &str = "x0k-identity.cli-sign.v1";

/// The HKDF label the CLI's own signing seed is expanded under from the
/// phrase's seed. Nothing else in the key hierarchy uses it, so the keys
/// `sign` holds are none of the identity's.
const CLI_SIGN_KEY_LABEL: &[u8] = b"x0k-cli-sign-key:v1";

/// Flags that would name a secret on the command line, each refused by name.
const ARGV_SECRET_FLAGS: [&str; 4] = ["--phrase", "--seed-hex", "--issuer-seed-hex", "--secret-hex"];

/// The longest recovery phrase read from stdin, in bytes: far past 24 of
/// the longest wordlist words.
const PHRASE_LIMIT: usize = 1024;

/// The longest secret `kem seal` reads from stdin, as hex.
const SEAL_SECRET_LIMIT: usize = 64 * 1024;

/// How many BIP39 wordlist words make an argument look like a phrase: the
/// shortest phrase's length.
const PHRASE_LIKE_WORDS: usize = 12;

/// What `--reveal-secret` says on stderr before any secret reaches stdout.
const REVEAL_WARNING: &str = "warning: --reveal-secret prints secret key material to stdout; whoever reads this \
terminal's scrollback or the captured output can act with it. No cold seed (rotation or upgrade root) is ever printed.";

/// What `--reveal-committed-key` says on stderr.
const COMMITTED_KEY_NOTE: &str = "note: --reveal-committed-key prints the public half of an upgrade key that is \
meant to stay behind its published pre-rotation commitment until the upgrade that reveals it.";

#[derive(Parser)]
#[command(
    name = "x0k-identity",
    version,
    about = "Standalone x0k identity, post-quantum crypto-upgrade, and device-certificate CLI",
    long_about = "Standalone x0k identity, post-quantum crypto-upgrade, and device-certificate CLI.\n\n\
No secret is taken on the command line: a recovery phrase is typed at the terminal (not echoed) or \
piped on stdin with --phrase-stdin. Nothing secret is printed unless --reveal-secret asks, and no cold \
seed (rotation or upgrade root) ever is."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Mint a fresh 24-word 0x0c0-tagged hkdf-v1 identity: the phrase goes to --phrase-out, the public keys to stdout.
    Mint {
        /// New file to write the 24-word phrase to: created new, owner-only (0600), never through a symlink.
        #[arg(long)]
        phrase_out: PathBuf,
    },

    /// Derive the public keys, DIDs and pre-rotation commitment a recovery phrase names.
    Derive {
        /// Read the phrase from stdin instead of the terminal.
        #[arg(long)]
        phrase_stdin: bool,
        /// Clause 7 signature suite of a committed upgrade key to show the public half of (needs --reveal-committed-key).
        #[arg(long)]
        suite: Option<String>,
        /// Upgrade generation index (default 0) when --suite is passed.
        #[arg(long, default_value_t = 0)]
        generation: u64,
        /// Show the committed upgrade key --suite names, which the published commitment hides until its upgrade.
        #[arg(long)]
        reveal_committed_key: bool,
        /// Also print the operating root's seed (never the rotation root's or any upgrade root seed).
        #[arg(long)]
        reveal_secret: bool,
    },

    /// Decentralized identifier (`did:key`) utilities.
    Did {
        #[command(subcommand)]
        action: DidCommand,
    },

    /// Sign `x0k-identity.cli-sign.v1\0 || message` with the phrase's CLI signing key, used for nothing else.
    ///
    /// The signed bytes always open with the CLI's own domain, and the key is
    /// derived under its own label, so a signature from here never verifies
    /// as a device certificate, revocation, rotation anchor, succession or
    /// upgrade fact, and no key of the identity signs it.
    Sign {
        /// Signature suite: ed25519 | es384 | ml-dsa-65 | slh-dsa | hybrid-ed25519-ml-dsa-65
        #[arg(long, default_value = "ed25519")]
        suite: String,
        /// Read the phrase from stdin instead of the terminal.
        #[arg(long)]
        phrase_stdin: bool,
        /// UTF-8 message string to sign.
        #[arg(long)]
        message: Option<String>,
        /// Hex-encoded message bytes to sign.
        #[arg(long)]
        message_hex: Option<String>,
    },

    /// Verify a `sign` signature: over `x0k-identity.cli-sign.v1\0 || message`, fail-closed on unknown or retired suites.
    Verify {
        /// Signature suite: ed25519 | es256 | es384 | ml-dsa-65 | slh-dsa | hybrid-ed25519-ml-dsa-65
        #[arg(long, default_value = "ed25519")]
        suite: String,
        /// Raw public key bytes as hex.
        #[arg(long)]
        public_key_hex: String,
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

    /// Clause 7 hybrid post-quantum KEM (`X25519 + ML-KEM-768`) envelope operations; not wired into x0k itself.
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
    /// Root act: certify a device key, signed by the operating root derived straight from the phrase.
    ///
    /// Names the certificate on stderr and asks for confirmation at the
    /// terminal before signing. Prints the certificate; writes to no store.
    /// The owner's x0kd takes it through its own door. Refuses while a local
    /// x0kd may be running, since that x0kd holds the identity and signs its
    /// own root acts.
    Certify {
        /// Read the phrase from stdin instead of the terminal.
        #[arg(long)]
        phrase_stdin: bool,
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
        /// Confirm without the terminal prompt by naming the device key again.
        #[arg(long)]
        confirm_device_key: Option<String>,
    },

    /// Root act: revoke a device key, signed by the operating root derived straight from the phrase.
    ///
    /// Names the key's node and current status from the registry given with
    /// --fact-hex, and the valid time, then asks for confirmation at the
    /// terminal before signing. A key that registry does not certify is
    /// refused unless --revoke-unidentified is given; a valid time in the
    /// past unless --backdate is. Prints the revocation; writes to no store.
    /// Refuses while a local x0kd may be running.
    Revoke {
        /// Read the phrase from stdin instead of the terminal.
        #[arg(long)]
        phrase_stdin: bool,
        /// 32-byte Ed25519 device public key hex.
        #[arg(long)]
        device_key_hex: String,
        /// Encoded DeviceCertificate or DeviceRevocation hex of the owner's registry (repeatable).
        #[arg(long = "fact-hex")]
        facts_hex: Vec<String>,
        /// Revoke a key the supplied registry does not certify.
        #[arg(long)]
        revoke_unidentified: bool,
        /// Confirm without the terminal prompt by naming the device key again.
        #[arg(long)]
        confirm_device_key: Option<String>,
        /// Revocation valid-time in Unix microseconds (default: now).
        #[arg(long)]
        valid_time: Option<u64>,
        /// Allow a --valid-time in the past, which voids what the key wrote since then.
        #[arg(long)]
        backdate: bool,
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
    /// Not enabled until the spine registry folds the upgrade chain and the commitment is part of the pin.
    Commit {
        /// Whatever is passed; refused with the command.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, hide = true)]
        _args: Vec<String>,
    },
}

#[derive(Subcommand)]
enum KemCommand {
    /// Derive a deterministic `X25519 + ML-KEM-768` hybrid receive public key from a phrase.
    PublicKey {
        /// Read the phrase from stdin instead of the terminal.
        #[arg(long)]
        phrase_stdin: bool,
    },

    /// Seal a secret, given as hex on stdin or at the terminal, to a recipient's encoded `TaggedKemPublicKey`.
    Seal {
        /// Encoded TaggedKemPublicKey hex.
        #[arg(long)]
        recipient_key_hex: String,
        /// Read the secret's hex from stdin instead of the terminal.
        #[arg(long)]
        secret_stdin: bool,
        /// Context AAD UTF-8 string.
        #[arg(long, default_value = "")]
        aad: String,
    },

    /// Open a sealed `0KKE` envelope with the recipient's phrase; the secret goes to --out, or to stdout with --reveal-secret.
    Open {
        /// Read the phrase from stdin instead of the terminal.
        #[arg(long)]
        phrase_stdin: bool,
        /// Encoded SealedKeyEnvelope hex.
        #[arg(long)]
        envelope_hex: String,
        /// Context AAD UTF-8 string.
        #[arg(long, default_value = "")]
        aad: String,
        /// New file to write the opened secret's hex to: created new, owner-only (0600), never through a symlink.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Print the opened secret to stdout instead, with a warning on stderr.
        #[arg(long)]
        reveal_secret: bool,
    },
}

/// Why the CLI declined to act. Each refusal happens before anything is
/// signed or written.
#[derive(Debug, thiserror::Error)]
enum Refusal {
    #[error(
        "{flag} is refused: a secret on the command line is readable by other processes and kept in shell \
         history. Nothing was done. Type it at the prompt, or pipe it on stdin (--phrase-stdin, --secret-stdin)"
    )]
    SecretOnArgv { flag: &'static str },
    #[error(
        "argument {position} is refused, unechoed: it holds {words} recovery-phrase wordlist words, and a phrase \
         on the command line is readable by other processes and kept in shell history. Nothing was done. Type \
         the phrase at the prompt, or pipe it on stdin with --phrase-stdin"
    )]
    PhraseOnArgv { position: usize, words: usize },
    #[error(
        "the command line is refused, unechoed: its arguments hold {words} recovery-phrase wordlist words in \
         all, and a phrase on the command line is readable by other processes and kept in shell history. \
         Nothing was done. Type the phrase at the prompt, or pipe it on stdin with --phrase-stdin; give a \
         message of many words with --message-hex"
    )]
    PhraseAcrossArgv { words: usize },
    #[error("the secret is not hex; its characters are not shown")]
    SecretNotHex,
    #[error("the {what} on stdin is over {limit} bytes")]
    StdinTooLong { what: &'static str, limit: usize },
    #[error(
        "upgrade commit is not enabled until the spine registry folds the upgrade chain and the commitment is \
         part of the pin (units spine-registry-folds-the-pinned-upgrade-chain, commitment-is-part-of-the-pin)"
    )]
    UpgradeCommitGated,
    #[error(
        "--suite names a committed upgrade key, whose public half the published pre-rotation commitment hides \
         until its upgrade; name --reveal-committed-key to show it anyway"
    )]
    CommittedKey,
    #[error(
        "a local x0kd is running ({status_file} names socket {socket}, which answers): it holds the identity and \
         signs its own root acts, so this CLI signs none beside it. Act through that x0kd, or stop it first"
    )]
    LocalDaemon { status_file: String, socket: String },
    #[error(
        "a local x0kd's status file {status_file} names socket {socket}, which exists but does not answer \
         ({why}): it may be starting or hung, so this CLI signs nothing beside it. Stop it cleanly (x0kd \
         removes its status file on exit), or act through it once it answers"
    )]
    SilentDaemon { status_file: String, socket: String, why: String },
    #[error(
        "cannot tell whether a local x0kd is running ({path}: {why}), so this CLI signs nothing. Make it \
         readable, or remove a status file no x0kd owns"
    )]
    DaemonUnknown { path: String, why: String },
    #[error(
        "device key {device_key} is not certified in the registry given with --fact-hex, so whose key it is \
         is unknown. Identify it before revoking: pass the facts that certify it, or name the override \
         --revoke-unidentified"
    )]
    UnidentifiedKey { device_key: String },
    #[error(
        "--valid-time {valid_time} is in the past (now {now}): a backdated revocation voids what the key wrote \
         since then. Name --backdate to sign it anyway"
    )]
    PastValidTime { valid_time: u64, now: u64 },
    #[error("--confirm-device-key {given} is not the key being acted on ({device_key}); nothing was signed")]
    ConfirmationMismatch { given: String, device_key: String },
    #[error("{act} not confirmed; nothing was signed")]
    NotConfirmed { act: &'static str },
    #[error("no terminal to read the {what} from; {remedy}")]
    NoTerminal { what: &'static str, remedy: &'static str },
    #[error("kem open needs exactly one of --out <file> or --reveal-secret")]
    OpenedSecretHasNowhere,
}

#[derive(Serialize)]
struct PublicIdentityOutput {
    key_scheme: &'static str,
    genesis_did: String,
    rotation_anchor: String,
    operating_public_key_hex: String,
    rotation_public_key_hex: String,
    next_rotation_commitment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    upgrade_key: Option<UpgradeKeyOutput>,
}

#[derive(Serialize)]
struct MintOutput {
    #[serde(flatten)]
    identity: PublicIdentityOutput,
    phrase_file: String,
}

#[derive(Serialize)]
struct RevealedDeriveOutput<'a> {
    #[serde(flatten)]
    identity: PublicIdentityOutput,
    #[serde(skip_serializing_if = "Option::is_none")]
    operating_seed_hex: Option<&'a str>,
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
    domain: &'static str,
    public_key_hex: String,
    signature_hex: String,
    signature_b64: String,
}

#[derive(Serialize)]
struct VerifyOutput {
    valid: bool,
    suite: String,
    domain: &'static str,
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
    role: Option<&'static str>,
    issued_at: u64,
}

#[derive(Serialize)]
struct DeviceRevokeOutput {
    revocation_hex: String,
    issuer_key_hex: String,
    device_key_hex: String,
    valid_time: u64,
    /// The certificate the supplied registry holds for the key; `None` only
    /// under `--revoke-unidentified`.
    identified_as: Option<IdentifiedDevice>,
}

#[derive(Serialize)]
struct IdentifiedDevice {
    device_id_hex: String,
    class: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    node_key_hex: Option<String>,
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
struct KemOpenOutput<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_hex: Option<&'a str>,
}

/// The part of x0kd's `daemon.status` that says where it listens.
#[derive(Deserialize)]
struct DaemonStatusFile {
    local_socket: Option<DaemonSocket>,
}

#[derive(Deserialize)]
struct DaemonSocket {
    path: String,
}

/// What connecting to the socket a status file names says.
enum SocketState {
    /// No such socket: the x0kd that wrote the status is gone.
    Gone,
    /// It accepted a connection.
    Answers,
    /// It exists but did not accept one, for this reason.
    Silent(String),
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

fn role_name(role: DeviceRole) -> &'static str {
    match role {
        DeviceRole::Device => "device",
        DeviceRole::Node => "node",
        DeviceRole::Window => "window",
    }
}

fn status_name(status: DeviceStatus) -> &'static str {
    match status {
        DeviceStatus::Owner => "owner",
        DeviceStatus::Certified => "certified",
        DeviceStatus::Revoked => "revoked",
        DeviceStatus::Unknown => "unknown",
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

/// The bytes `sign` signs and `verify` checks: the CLI's domain, then the
/// message.
fn cli_signed_bytes(message: &[u8]) -> Vec<u8> {
    [CLI_SIGN_DOMAIN, message].concat()
}

/// The key `sign` holds for `suite`: the suite's key over a 64-byte seed
/// HKDF-SHA256 expands from the phrase's seed under [`CLI_SIGN_KEY_LABEL`].
/// The identity's operating root, rotation root and upgrade keys all come
/// from the phrase's seed itself, so none of them is this key.
fn cli_sign_key(seed: &[u8; 64], suite: SignatureSuite) -> Result<UpgradeSigningKey> {
    let mut cli_seed = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(None, seed)
        .expand(CLI_SIGN_KEY_LABEL, &mut *cli_seed)
        .map_err(|_| anyhow!("HKDF-SHA256 cannot expand 64 bytes"))?;
    Ok(derive_upgrade_key(&cli_seed, 0, suite)?)
}

/// How many of `text`'s words are BIP39 English wordlist words.
fn wordlist_words(text: &str) -> usize {
    text.split(|c: char| c.is_whitespace() || c == '=' || c == ',')
        .filter(|word| {
            let lower = Zeroizing::new(word.to_ascii_lowercase());
            bip39::Language::English.find_word(&lower).is_some()
        })
        .count()
}

/// Refuse a secret-taking flag by name; an argument holding a phrase's
/// worth of wordlist words by its position; and a command line whose
/// arguments hold that many in all, as a phrase split across them would.
/// Nothing is echoed, and clap parses nothing until this passes. Reads the
/// arguments as the OS gave them, so one that is not UTF-8 is checked too.
fn refuse_secrets_in_argv() -> Result<(), Refusal> {
    let mut total = 0;
    for (position, arg) in std::env::args_os().enumerate().skip(1) {
        let arg = Zeroizing::new(arg.to_string_lossy().into_owned());
        if let Some(flag) = ARGV_SECRET_FLAGS
            .into_iter()
            .find(|flag| *arg == *flag || arg.strip_prefix(flag).is_some_and(|rest| rest.starts_with('=')))
        {
            return Err(Refusal::SecretOnArgv { flag });
        }
        let words = wordlist_words(&arg);
        if words >= PHRASE_LIKE_WORDS {
            return Err(Refusal::PhraseOnArgv { position, words });
        }
        total += words;
    }
    if total >= PHRASE_LIKE_WORDS {
        return Err(Refusal::PhraseAcrossArgv { words: total });
    }
    Ok(())
}

/// A secret read from stdin when `from_stdin`, else typed at the terminal
/// without echo.
fn read_secret_text(
    from_stdin: bool,
    what: &'static str,
    remedy: &'static str,
    limit: usize,
) -> Result<Zeroizing<String>> {
    if from_stdin {
        // Room for one byte past the limit, so reading never grows the
        // buffer and leaves an unwiped copy behind.
        let mut text = Zeroizing::new(String::with_capacity(limit + 2));
        std::io::stdin()
            .take(limit as u64 + 1)
            .read_to_string(&mut text)
            .with_context(|| format!("reading the {what} from stdin"))?;
        if text.len() > limit {
            return Err(Refusal::StdinTooLong { what, limit }.into());
        }
        return Ok(text);
    }
    rpassword::prompt_password(format!("{what} (not echoed): "))
        .map(Zeroizing::new)
        .map_err(|_| Refusal::NoTerminal { what, remedy }.into())
}

fn read_phrase(from_stdin: bool) -> Result<SeedPhrase> {
    let text = read_secret_text(from_stdin, "recovery phrase", "pipe it on stdin with --phrase-stdin", PHRASE_LIMIT)?;
    Ok(SeedPhrase::from_phrase(text.trim())?)
}

/// Write `contents` to a new file at `path`, owner-only on Unix, and sync it
/// and its directory. Creating new refuses an existing path, a symlink's
/// included, so a secret is never written through a link or over another
/// file; a write that fails removes what it created.
fn write_new_owner_only(path: &Path, contents: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {} as a new owner-only file", path.display()))?;
    if let Err(error) = file.write_all(contents).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(error).with_context(|| format!("writing {}", path.display()));
    }
    #[cfg(unix)]
    {
        let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        if let Err(error) = std::fs::File::open(parent).and_then(|dir| dir.sync_all()) {
            eprintln!(
                "x0k-identity: {} is written in full, but syncing its directory {} failed ({error}); \
                 the file may not survive a crash until it is synced",
                path.display(),
                parent.display()
            );
        }
    }
    Ok(())
}

/// The data root x0k falls back to without a home directory.
const FALLBACK_ROOT: &str = "/tmp/.0k";

/// Where a debug build reads the fallback root from instead of
/// [`FALLBACK_ROOT`], so the CLI's tests point every root at scratch and
/// never reach a real x0kd's socket. A release build ignores it.
#[cfg(debug_assertions)]
const TEST_FALLBACK_ROOT_ENV: &str = "X0K_IDENTITY_TEST_FALLBACK_ROOT";

fn fallback_root() -> PathBuf {
    #[cfg(debug_assertions)]
    if let Some(root) = std::env::var_os(TEST_FALLBACK_ROOT_ENV).filter(|value| !value.is_empty()) {
        return PathBuf::from(root);
    }
    PathBuf::from(FALLBACK_ROOT)
}

/// Every data root a local x0kd may run under: `$X0K_HOME`, `$C0K_HOME`,
/// `~/.0k` and the fallback x0k uses without a home directory.
fn x0kd_candidate_roots() -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = ["X0K_HOME", "C0K_HOME"]
        .into_iter()
        .filter_map(std::env::var_os)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .collect();
    roots.extend(dirs::home_dir().map(|home| home.join(".0k")));
    roots.push(fallback_root());
    roots.sort();
    roots.dedup();
    roots
}

/// The user this process runs as, whose x0kd the check looks for.
#[cfg(unix)]
fn current_uid() -> u32 {
    // SAFETY: getuid takes no arguments, touches no memory and cannot fail.
    unsafe { libc::getuid() }
}

/// Whether `path` exists and another user than `uid` owns it. Such a root
/// or status file is not this user's x0kd's, and another user must not be
/// able to block the check or name a socket for it.
#[cfg(unix)]
fn owned_by_another(path: &Path, uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).is_ok_and(|meta| meta.uid() != uid)
}

fn daemon_status_unknown(path: &Path, why: impl std::fmt::Display) -> Refusal {
    Refusal::DaemonUnknown { path: path.display().to_string(), why: why.to_string() }
}

/// What connecting to `socket` says about the x0kd that named it.
fn socket_state(socket: &Path) -> SocketState {
    match std::fs::symlink_metadata(socket) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return SocketState::Gone,
        Err(error) => return SocketState::Silent(error.to_string()),
        Ok(_) => {}
    }
    #[cfg(unix)]
    {
        match std::os::unix::net::UnixStream::connect(socket) {
            Ok(_) => SocketState::Answers,
            Err(error) => SocketState::Silent(error.to_string()),
        }
    }
    #[cfg(not(unix))]
    {
        SocketState::Silent("no Unix socket to connect to on this platform".into())
    }
}

/// Refuse while any profile of `root` has a status file naming a socket
/// that still exists, or holds anything this cannot read. A root or status
/// file another user than `uid` owns is skipped, and an entry of
/// `profiles/` that is not a directory is no profile.
fn refuse_beside_x0kd_under(root: &Path, #[cfg_attr(not(unix), allow(unused))] uid: u32) -> Result<(), Refusal> {
    #[cfg(unix)]
    if owned_by_another(root, uid) {
        return Ok(());
    }
    let profiles_dir = root.join("profiles");
    let profiles = match std::fs::read_dir(&profiles_dir) {
        Ok(profiles) => profiles,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(daemon_status_unknown(&profiles_dir, error)),
    };
    for profile in profiles {
        let profile = profile.map_err(|error| daemon_status_unknown(&profiles_dir, error))?;
        if !profile.path().is_dir() {
            continue;
        }
        let status_file = profile.path().join("daemon.status");
        #[cfg(unix)]
        if owned_by_another(&status_file, uid) {
            continue;
        }
        let raw = match std::fs::read_to_string(&status_file) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(daemon_status_unknown(&status_file, error)),
        };
        let socket = match serde_json::from_str::<DaemonStatusFile>(&raw) {
            Ok(DaemonStatusFile { local_socket: Some(socket) }) => socket.path,
            Ok(DaemonStatusFile { local_socket: None }) => {
                return Err(daemon_status_unknown(&status_file, "it names no local_socket.path"))
            }
            Err(error) => return Err(daemon_status_unknown(&status_file, error)),
        };
        let status_file = status_file.display().to_string();
        match socket_state(Path::new(&socket)) {
            SocketState::Gone => continue,
            SocketState::Answers => return Err(Refusal::LocalDaemon { status_file, socket }),
            SocketState::Silent(why) => return Err(Refusal::SilentDaemon { status_file, socket, why }),
        }
    }
    Ok(())
}

/// Refuse while a same-user local x0kd may hold the identity, under any data
/// root it may use. Advisory: another user's x0kd, or one on another
/// machine, is not seen.
fn refuse_beside_local_x0kd() -> Result<(), Refusal> {
    #[cfg(unix)]
    let uid = current_uid();
    #[cfg(not(unix))]
    let uid = 0;
    x0kd_candidate_roots().iter().try_for_each(|root| refuse_beside_x0kd_under(root, uid))
}

/// A line typed at the terminal, echoed.
fn read_terminal_line(prompt: &str) -> Result<String> {
    #[cfg(unix)]
    const TERMINAL: &str = "/dev/tty";
    #[cfg(not(unix))]
    const TERMINAL: &str = "CONIN$";
    let terminal = std::fs::File::open(TERMINAL).map_err(|_| Refusal::NoTerminal {
        what: "confirmation",
        remedy: "name the device key again with --confirm-device-key",
    })?;
    eprint!("{prompt}");
    let mut line = String::new();
    std::io::BufReader::new(terminal).read_line(&mut line)?;
    Ok(line.trim().to_string())
}

/// Confirm a root act on `device_key`: by `--confirm-device-key` naming it
/// again, or by `act` typed at the terminal.
fn confirm_root_act(act: &'static str, device_key: &[u8; 32], given: Option<String>) -> Result<()> {
    match given {
        Some(given) if parse_hex32("confirm_device_key", &given).ok().as_ref() == Some(device_key) => Ok(()),
        Some(given) => {
            Err(Refusal::ConfirmationMismatch { given, device_key: hex::encode(device_key) }.into())
        }
        None => {
            let typed = read_terminal_line(&format!("type '{act}' to sign this: "))?;
            if typed == act {
                Ok(())
            } else {
                Err(Refusal::NotConfirmed { act }.into())
            }
        }
    }
}

fn public_identity(
    phrase: &SeedPhrase,
    upgrade_suite: Option<SignatureSuite>,
    generation: u64,
) -> Result<PublicIdentityOutput> {
    let scheme = RootScheme::of_phrase(phrase);
    let seed64 = Zeroizing::new(phrase.to_seed(""));
    let op_pk = scheme.operating_root(&seed64).verifying_key().to_bytes();
    let rot_pk = rotation_root(&seed64).verifying_key().to_bytes();
    let next_rotation_commitment = default_genesis_commitment(&seed64)
        .to_prefixed_string()
        .ok_or_else(|| anyhow!("failed to format genesis commitment"))?;
    let upgrade_key = match upgrade_suite {
        Some(suite) => {
            let key = derive_upgrade_key(&seed64, generation, suite)?;
            let commitment = |hash: CommitmentHash| {
                key.commitment(hash)
                    .map_err(|e| anyhow!("{hash:?} commitment failed: {e:?}"))?
                    .to_prefixed_string()
                    .ok_or_else(|| anyhow!("{hash:?} commitment formatting failed"))
            };
            Some(UpgradeKeyOutput {
                suite: suite_label(suite).to_string(),
                generation,
                public_key_hex: hex::encode(key.public_key().bytes),
                commitment_sha256: commitment(CommitmentHash::Sha256)?,
                commitment_blake3: commitment(CommitmentHash::Blake3)?,
            })
        }
        None => None,
    };
    Ok(PublicIdentityOutput {
        key_scheme: scheme.as_str(),
        genesis_did: Did::from_ed25519_public_key(&op_pk).to_string(),
        rotation_anchor: Did::from_ed25519_public_key(&rot_pk).to_string(),
        operating_public_key_hex: hex::encode(op_pk),
        rotation_public_key_hex: hex::encode(rot_pk),
        next_rotation_commitment,
        upgrade_key,
    })
}

/// The one secret `--reveal-secret` may show: the operating root's seed,
/// withheld when the scheme makes it the rotation root's.
fn revealed_operating_seed(phrase: &SeedPhrase) -> Option<Zeroizing<String>> {
    let scheme = RootScheme::of_phrase(phrase);
    let seed64 = Zeroizing::new(phrase.to_seed(""));
    match scheme {
        RootScheme::Legacy => {
            eprintln!(
                "x0k-identity: a legacy phrase's operating root is its rotation root, so its seed is not printed"
            );
            None
        }
        RootScheme::HkdfV1 => {
            let seed = Zeroizing::new(scheme.operating_root(&seed64).to_bytes());
            Some(Zeroizing::new(hex::encode(*seed)))
        }
    }
}

/// Print `value` as JSON; the rendered text is wiped once printed, since it
/// may hold a secret the caller asked to reveal.
fn print_json<T: Serialize>(value: &T) -> Result<()> {
    let text = Zeroizing::new(serde_json::to_string_pretty(value)?);
    println!("{}", *text);
    Ok(())
}

/// The device registry `facts_hex` fold to under the owner whose genesis
/// operating root is `owner_pk`.
fn fold_registry(owner_pk: [u8; 32], facts_hex: &[String]) -> Result<DeviceRegistry> {
    let mut facts = Vec::with_capacity(facts_hex.len());
    for f_hex in facts_hex {
        let bytes = hex::decode(f_hex.trim()).context("invalid --fact-hex")?;
        let fact = DeviceFact::decode(&bytes).map_err(|e| anyhow!("invalid device fact encoding: {e:?}"))?;
        facts.push(fact);
    }
    let history = KeyHistory::genesis(KeyAnchor::legacy(owner_pk));
    Ok(DeviceRegistry::fold(&history, &facts))
}

fn identify(cert: &DeviceCertificate) -> IdentifiedDevice {
    IdentifiedDevice {
        device_id_hex: hex::encode(cert.device_id),
        class: device_class_name(cert.class).to_string(),
        role: cert.role.map(role_name),
        node_key_hex: cert.node_key.map(hex::encode),
    }
}

fn main() -> Result<()> {
    refuse_secrets_in_argv()?;
    let cli = Cli::parse();
    match cli.command {
        Command::Mint { phrase_out } => {
            let phrase = SeedPhrase::generate()?;
            let identity = public_identity(&phrase, None, 0)?;
            let words = Zeroizing::new(phrase.as_phrase());
            let text = Zeroizing::new(format!("{}\n", *words));
            write_new_owner_only(&phrase_out, text.as_bytes())?;
            print_json(&MintOutput {
                identity,
                phrase_file: phrase_out.display().to_string(),
            })
        }
        Command::Derive {
            phrase_stdin,
            suite,
            generation,
            reveal_committed_key,
            reveal_secret,
        } => {
            let parsed_suite = suite.as_deref().map(parse_suite).transpose()?;
            if parsed_suite.is_some() {
                if !reveal_committed_key {
                    return Err(Refusal::CommittedKey.into());
                }
                eprintln!("{COMMITTED_KEY_NOTE}");
            }
            let phrase = read_phrase(phrase_stdin)?;
            if reveal_secret {
                eprintln!("{REVEAL_WARNING}");
                let operating_seed_hex = revealed_operating_seed(&phrase);
                print_json(&RevealedDeriveOutput {
                    identity: public_identity(&phrase, parsed_suite, generation)?,
                    operating_seed_hex: operating_seed_hex.as_deref().map(String::as_str),
                })
            } else {
                print_json(&public_identity(&phrase, parsed_suite, generation)?)
            }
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
            phrase_stdin,
            message,
            message_hex,
        } => {
            let suite_enum = parse_suite(&suite)?;
            let msg = read_signing_payload(message, message_hex)?;
            let phrase = read_phrase(phrase_stdin)?;
            let seed64 = Zeroizing::new(phrase.to_seed(""));
            let key = cli_sign_key(&seed64, suite_enum)?;
            let sig = key.sign(&cli_signed_bytes(&msg))?;
            print_json(&SignOutput {
                suite: suite_label(suite_enum).to_string(),
                domain: CLI_SIGN_DOMAIN_NAME,
                public_key_hex: hex::encode(key.public_key().bytes),
                signature_hex: hex::encode(&sig.bytes),
                signature_b64: base64::engine::general_purpose::STANDARD.encode(&sig.bytes),
            })
        }
        Command::Verify {
            suite,
            public_key_hex,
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
                            domain: CLI_SIGN_DOMAIN_NAME,
                            reason: Some(format!("suite {} is retired", suite_label(suite_enum))),
                        })?;
                        std::process::exit(1);
                    }
                }
            }
            let pk_bytes = hex::decode(public_key_hex.trim()).context("invalid --public-key-hex")?;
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
            let valid = CompositeSuiteVerifier.verify(&pk, &cli_signed_bytes(&msg), &sig).unwrap_or(false);
            print_json(&VerifyOutput {
                valid,
                suite: suite_label(suite_enum).to_string(),
                domain: CLI_SIGN_DOMAIN_NAME,
                reason: (!valid)
                    .then(|| format!("not a signature under {CLI_SIGN_DOMAIN_NAME} by this key over this message")),
            })?;
            if !valid {
                std::process::exit(1);
            }
            Ok(())
        }
        Command::Device { action } => match action {
            DeviceCommand::Certify {
                phrase_stdin,
                device_key_hex,
                class,
                role,
                node_key_hex,
                issued_at,
                confirm_device_key,
            } => {
                refuse_beside_local_x0kd()?;
                let device_key = parse_hex32("device_key_hex", &device_key_hex)?;
                let class_code = parse_device_class(&class)?;
                let role_opt = role.as_deref().map(parse_role).transpose()?;
                let node_opt = node_key_hex
                    .as_deref()
                    .map(|s| parse_hex32("node_key_hex", s))
                    .transpose()?;
                let phrase = read_phrase(phrase_stdin)?;
                let seed64 = Zeroizing::new(phrase.to_seed(""));
                let issuer = RootScheme::of_phrase(&phrase).operating_root(&seed64);
                let ts = Timestamp::from(issued_at.unwrap_or_else(now_unix_micros));
                let device_id = device_id_of(&device_key);
                let issuer_did = Did::from_ed25519_public_key(&issuer.verifying_key().to_bytes());
                let named_node = x0k_identity_types::device_cert::node_named_in(role_opt, node_opt);
                eprintln!(
                    "{issuer_did} certifying device key {}: device id {}, class {}, role {}, serving node {}, \
                     issued at {}",
                    hex::encode(device_key),
                    hex::encode(device_id),
                    device_class_name(class_code),
                    role_opt.map(role_name).unwrap_or("(none named)"),
                    named_node.map(hex::encode).as_deref().unwrap_or("(none named)"),
                    u64::from(ts),
                );
                confirm_root_act("certify", &device_key, confirm_device_key)?;
                let cert =
                    DeviceCertificate::issue_in(&issuer, device_key, device_id, class_code, role_opt, node_opt, ts);
                print_json(&DeviceCertOutput {
                    device_id_hex: hex::encode(device_id),
                    certificate_hex: hex::encode(cert.encode()),
                    issuer_key_hex: hex::encode(issuer.verifying_key().to_bytes()),
                    device_key_hex: hex::encode(device_key),
                    class: device_class_name(class_code).to_string(),
                    role: role_opt.map(role_name),
                    issued_at: u64::from(ts),
                })
            }
            DeviceCommand::Revoke {
                phrase_stdin,
                device_key_hex,
                facts_hex,
                revoke_unidentified,
                confirm_device_key,
                valid_time,
                backdate,
            } => {
                refuse_beside_local_x0kd()?;
                let device_key = parse_hex32("device_key_hex", &device_key_hex)?;
                let now = now_unix_micros();
                let valid_time = valid_time.unwrap_or(now);
                if valid_time < now && !backdate {
                    return Err(Refusal::PastValidTime { valid_time, now }.into());
                }
                let phrase = read_phrase(phrase_stdin)?;
                let seed64 = Zeroizing::new(phrase.to_seed(""));
                let issuer = RootScheme::of_phrase(&phrase).operating_root(&seed64);
                let registry = fold_registry(issuer.verifying_key().to_bytes(), &facts_hex)?;
                let identified_as = registry.certificate(&device_key).map(identify);
                let current = status_name(registry.status(&device_key, Timestamp::from(now)));
                let issuer_did = Did::from_ed25519_public_key(&issuer.verifying_key().to_bytes());
                let device_key_hex = hex::encode(device_key);
                match &identified_as {
                    Some(device) => eprintln!(
                        "{issuer_did} revoking device key {device_key_hex} (currently {current}) from valid time \
                         {valid_time}: \
                         device id {}, class {}, role {}, serving node {}",
                        device.device_id_hex,
                        device.class,
                        device.role.unwrap_or("(none named)"),
                        device.node_key_hex.as_deref().unwrap_or("(none named)"),
                    ),
                    None if revoke_unidentified => eprintln!(
                        "{issuer_did} revoking device key {device_key_hex} (currently {current}) from valid time \
                         {valid_time}, \
                         which the supplied registry does not certify (--revoke-unidentified)"
                    ),
                    None => return Err(Refusal::UnidentifiedKey { device_key: device_key_hex }.into()),
                }
                confirm_root_act("revoke", &device_key, confirm_device_key)?;
                let rev = DeviceRevocation::issue(&issuer, device_key, Timestamp::from(valid_time));
                print_json(&DeviceRevokeOutput {
                    revocation_hex: hex::encode(rev.encode()),
                    issuer_key_hex: hex::encode(issuer.verifying_key().to_bytes()),
                    device_key_hex,
                    valid_time,
                    identified_as,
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
                let registry = fold_registry(owner_pk, &facts_hex)?;
                let ts = Timestamp::from(at.unwrap_or_else(now_unix_micros));
                let status = registry.status(&device_key, ts);
                let class = registry.certificate(&device_key).map(|c| device_class_name(c.class).to_string());
                print_json(&DeviceStatusOutput {
                    status: status_name(status),
                    valid: status.is_valid(),
                    class,
                    at: u64::from(ts),
                })
            }
        },
        Command::Upgrade {
            action: UpgradeCommand::Commit { .. },
        } => Err(Refusal::UpgradeCommitGated.into()),
        Command::Kem { action } => match action {
            KemCommand::PublicKey { phrase_stdin } => {
                let phrase = read_phrase(phrase_stdin)?;
                let seed64 = Zeroizing::new(phrase.to_seed(""));
                let kp = HybridReceiveKeypair::derive_from_seed(&seed64);
                print_json(&KemPublicKeyOutput {
                    suite: "X25519MlKem768",
                    encoded_public_key_hex: hex::encode(kp.public_key().encode()),
                    x25519_public_key_hex: hex::encode(kp.x25519_public_bytes()),
                })
            }
            KemCommand::Seal {
                recipient_key_hex,
                secret_stdin,
                aad,
            } => {
                let pk_bytes = hex::decode(recipient_key_hex.trim()).context("invalid --recipient-key-hex")?;
                let recipient =
                    TaggedKemPublicKey::decode(&pk_bytes).ok_or_else(|| anyhow!("invalid TaggedKemPublicKey bytes"))?;
                let secret_text = read_secret_text(
                    secret_stdin,
                    "secret hex",
                    "pipe it on stdin with --secret-stdin",
                    SEAL_SECRET_LIMIT,
                )?;
                let secret = Zeroizing::new(hex::decode(secret_text.trim()).map_err(|_| Refusal::SecretNotHex)?);
                let env = SealedKeyEnvelope::seal(&recipient, &secret, aad.as_bytes())?;
                print_json(&KemSealOutput {
                    suite: "X25519MlKem768",
                    envelope_hex: hex::encode(env.to_bytes()),
                })
            }
            KemCommand::Open {
                phrase_stdin,
                envelope_hex,
                aad,
                out,
                reveal_secret,
            } => {
                if out.is_some() == reveal_secret {
                    return Err(Refusal::OpenedSecretHasNowhere.into());
                }
                let phrase = read_phrase(phrase_stdin)?;
                let seed64 = Zeroizing::new(phrase.to_seed(""));
                let kp = HybridReceiveKeypair::derive_from_seed(&seed64);
                let env_bytes = hex::decode(envelope_hex.trim()).context("invalid --envelope-hex")?;
                let env = SealedKeyEnvelope::from_bytes(&env_bytes)?;
                let plain = env.open(&kp, aad.as_bytes())?;
                let secret_hex = Zeroizing::new(hex::encode(&*plain));
                match out {
                    Some(path) => {
                        write_new_owner_only(&path, secret_hex.as_bytes())?;
                        print_json(&KemOpenOutput {
                            secret_file: Some(path.display().to_string()),
                            secret_hex: None,
                        })
                    }
                    None => {
                        eprintln!("{REVEAL_WARNING}");
                        print_json(&KemOpenOutput {
                            secret_file: None,
                            secret_hex: Some(secret_hex.as_str()),
                        })
                    }
                }
            }
        },
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A data root another user owns is skipped, so no other user can block
    /// the check or name a socket for it: the root that refuses its owner
    /// refuses nothing for a uid that does not own it. Its `profiles` is a
    /// file, which cannot be listed, so the refusal comes from the root
    /// itself, before any status file's owner is asked.
    #[test]
    fn a_root_another_user_owns_is_skipped() {
        let root = tempfile::TempDir::new().unwrap();
        std::fs::write(root.path().join("profiles"), b"").unwrap();
        let owner = current_uid();
        assert!(matches!(refuse_beside_x0kd_under(root.path(), owner), Err(Refusal::DaemonUnknown { .. })));
        assert!(refuse_beside_x0kd_under(root.path(), owner.wrapping_add(1)).is_ok());
    }
}
