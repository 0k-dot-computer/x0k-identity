//! The census behind [`CLOSED_DOMAINS`]: every domain constant of the
//! credential, ucan and approver crates is closed or named open with why, and
//! every verifier of a user credential's assertion anywhere in the workspace
//! names the domain its preimage opens with, which is closed.
//!
//! A domain constant has one recognised form, on one line:
//! `[pub] const NAME: &[u8] = b"…";`. In the census crates a byte string
//! opening with `x0k` anywhere else, a raw byte string opening with it, a str
//! literal opening with it on a line that turns it to bytes (`as_bytes`,
//! `concat!`), and a `const` or `static` named `…_DOMAIN…` outside that form
//! each fail the census, so a domain spelled another way is not missed.

use super::{open_domain, CLOSED_DOMAINS, CREDENTIAL_PROOF_DOMAIN};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use x0k_user_credential::{ACT_KEY_DOMAIN, ADMISSION_CHALLENGE_DOMAIN, PROTECTED_ACT_DOMAIN, ROOT_ACT_DOMAIN};

/// The crates whose domain strings name what an owner's credential, a node
/// or a window signs, under `substrate/crates/substrate/`.
const CENSUS_CRATES: [&str; 5] = ["x0k-user-credential", "x0k-ucan", "x0k-approver", "x0k-approver-wire", "x0k-fido2"];

/// The domain constants closed to approvals, by crate and name: every
/// domain a verifier takes a user credential's assertion under, other than
/// an approval's own.
const CLOSED_CENSUS: [(&str, &str); 5] = [
    ("x0k-user-credential", "ROOT_ACT_DOMAIN"),
    ("x0k-user-credential", "ACT_KEY_DOMAIN"),
    ("x0k-user-credential", "PROTECTED_ACT_DOMAIN"),
    ("x0k-user-credential", "ADMISSION_CHALLENGE_DOMAIN"),
    ("x0k-fido2", "CREDENTIAL_PROOF_DOMAIN"),
];

/// The domain constants left open, by crate and name, each with why no
/// approval that spells it is taken as anything but an approval.
const OPEN_CENSUS: [(&str, &str, &str); 29] = [
    ("x0k-user-credential", "CREDENTIAL_DOMAIN", "a credential's canonical encoding: stored and compared, never signed"),
    ("x0k-user-credential", "CREDENTIAL_DOMAIN_V2", "a v2 length-prefixed credential's canonical encoding: stored and compared, never signed"),
    ("x0k-user-credential", "KEY_DOMAIN", "hashed into a key's fingerprint, never signed"),
    ("x0k-ucan", "ADMISSION_BUNDLE_DOMAIN", "an admission bundle's canonical bytes: carried, each member hashed into its manifest, never signed"),
    ("x0k-ucan", "ADMISSION_MANIFEST_DOMAIN", "hashed into the admission challenge, never signed"),
    ("x0k-ucan", "ACT_KEY_SET_DOMAIN", "hashed into the act-key challenge's payload hash, never signed"),
    ("x0k-ucan", "ACT_KEY_SET_REQUEST_DOMAIN", "frames the set the acting node files: read and hashed, never signed"),
    ("x0k-ucan", "ACT_KEY_ROOT_DOMAIN", "frames what travels beside an act-key grant: read, never signed"),
    ("x0k-ucan", "ACT_KEY_ROOT_UNSIGNED_DOMAIN", "hashed into SetCompleteness signature-invariant root key, never signed"),
    ("x0k-ucan", "ACT_KEY_GRANT_DOMAIN", "frames an act-key grant record: read, never signed"),
    ("x0k-ucan", "DOC_SUBJECT_DOMAIN", "hashed into the seed of a document's subject key, an Ed25519 key anyone can derive, never a user credential"),
    ("x0k-ucan", "SUITE_DELEGATION_DOMAIN", "a suite-agile capability delegation's signed payload: verified by x0k-ucan, never a user credential approval"),
    ("x0k-approver", "REPEAT_DOMAIN", "hashed into the inbox's repeat key, never signed"),
    ("x0k-approver", "ENVELOPE_DOMAIN", "signed by a node's key, never a user credential"),
    ("x0k-approver", "REQUEST_DOMAIN", "signed by the requesting node's key, never a user credential"),
    ("x0k-approver", "ENROLL_DOMAIN", "hashed into the enroll card's id, never signed"),
    ("x0k-approver-wire", "CREDENTIAL_ANSWER_DOMAIN", "frames an answer on the wire; the assertion inside signs a root act's encoding"),
    ("x0k-approver-wire", "CREDENTIAL_ANSWER_V2_DOMAIN", "frames an answer on the wire; the assertion inside signs a root act's encoding"),
    ("x0k-approver-wire", "APPROVAL_ASSERTION_DOMAIN", "frames an approval on the wire; the approval inside signs under its own domain"),
    ("x0k-approver-wire", "PRESENCE_ANSWER_DOMAIN", "signed by a window's Ed25519 presence key, never a user credential"),
    ("x0k-approver-wire", "PRESENCE_ANSWER_DOMAIN_V3", "the last version's presence answer: named, never admitted"),
    ("x0k-approver-wire", "PRESENCE_KEY_DOMAIN", "signed by a presence key; the approval credential touches it under x0k-fido2's PRESENCE_KEY_DOMAIN"),
    ("x0k-approver-wire", "PRESENCE_REVOKE_DOMAIN", "signed by a registered presence key, never a user credential"),
    ("x0k-approver-wire", "PRESENCE_ACT_DOMAIN", "signed by a window's Ed25519 key, never a user credential"),
    ("x0k-fido2", "ADMISSION_DOMAIN", "an approval's own domain"),
    ("x0k-fido2", "PRESENCE_KEY_DOMAIN", "an approval's own domain"),
    ("x0k-fido2", "PAIRING_DOMAIN", "an approval's own domain"),
    ("x0k-fido2", "ROOT_SIGN_DOMAIN", "an approval's own domain: x0kd verifies the touch, then signs the root act with its own key"),
    ("x0k-fido2", "HKDF_INFO", "the hmac-secret key derivation's HKDF info, never signed"),
];

/// Byte strings opening with `x0k` that a test spells to show a closed
/// domain refused, not domains of their own.
const TEST_SPELLINGS: [&[u8]; 8] = [
    b"x0k.root-act",
    b"x0k.root-act.v1\0and more",
    b"x0k.act-key.v1\0x",
    b"x0k.protected-act.v1\0x",
    b"x0k.admission-challenge.v1\0bundle",
    b"x0k.cred",
    b"x0k-ucan bridge test",
    b"x0k-ucan bridge test!",
];

/// The domain a verifier's preimage opens with.
enum Preimage {
    /// One of these, each closed to approvals.
    Closed(&'static [&'static [u8]]),
    /// An approval's own domain, which [`open_domain`] admits: the approval
    /// verifier itself.
    Approval,
}

/// The checks of a user credential's CTAP2 or WebAuthn assertion over a
/// caller's preimage. Every other verifier (`verify_root_act`,
/// `verify_act_key`, `verify_protected_act`, `CredentialProof::verify`)
/// reaches one of these.
const VERIFIER_PRIMITIVES: [&str; 2] = [ASSERTION, ENCODED];
const ASSERTION: &str = "verify_authenticator_assertion";
const ENCODED: &str = "verify_encoded";
const APPROVAL_RS: &str = "substrate/crates/substrate/x0k-fido2/src/approval.rs";
const ASSERTION_RS: &str = "substrate/crates/substrate/x0k-user-credential/src/assertion.rs";

/// Every call of a verifier primitive in the workspace: its file from the
/// repository root, the fn it is in, the primitive, how many calls there,
/// and the domain the preimage it checks opens with.
const VERIFIER_CENSUS: [(&str, &str, &str, usize, Preimage); 8] = [
    (APPROVAL_RS, "verify_in", ASSERTION, 1, Preimage::Approval),
    (APPROVAL_RS, "verify", ASSERTION, 1, Preimage::Closed(&[CREDENTIAL_PROOF_DOMAIN])),
    (APPROVAL_RS, "assert_encoded", ASSERTION, 1, Preimage::Closed(&[ROOT_ACT_DOMAIN, ACT_KEY_DOMAIN, ADMISSION_CHALLENGE_DOMAIN])),
    (
        ASSERTION_RS,
        "verify_encoded",
        ASSERTION,
        2,
        Preimage::Closed(&[ROOT_ACT_DOMAIN, ACT_KEY_DOMAIN, PROTECTED_ACT_DOMAIN, ADMISSION_CHALLENGE_DOMAIN]),
    ),
    (ASSERTION_RS, "verify_root_act", ENCODED, 1, Preimage::Closed(&[ROOT_ACT_DOMAIN])),
    (
        "substrate/crates/substrate/x0k-user-credential/src/act_key.rs",
        "verify_certified",
        ENCODED,
        1,
        Preimage::Closed(&[ACT_KEY_DOMAIN]),
    ),
    (
        "substrate/crates/substrate/x0k-user-credential/src/admission.rs",
        "verify_admission",
        ENCODED,
        1,
        Preimage::Closed(&[ADMISSION_CHALLENGE_DOMAIN]),
    ),
    (
        "substrate/crates/substrate/x0k-user-credential/src/protected_act.rs",
        "verify_protected_act",
        ENCODED,
        1,
        Preimage::Closed(&[PROTECTED_ACT_DOMAIN]),
    ),
];

/// Every `.rs` file under `dir`, past build output, hidden and vendored
/// directories.
fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut dirs = vec![dir.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
            let path = entry.unwrap().path();
            let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
            if path.is_dir() {
                if !(name.starts_with('.') || ["target", "vendor", "node_modules"].contains(&name)) {
                    dirs.push(path);
                }
            } else if name.ends_with(".rs") {
                files.push(path);
            }
        }
    }
    files
}

/// The bytes of a Rust byte-string literal's body up to its closing quote,
/// and the text after that quote.
fn byte_string(body: &str) -> (Vec<u8>, &str) {
    let mut out = Vec::new();
    let mut chars = body.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return (out, &body[at + 1..]),
            '\\' => match chars.next().map(|(_, c)| c) {
                Some('0') => out.push(0),
                Some('n') => out.push(b'\n'),
                Some('\\') => out.push(b'\\'),
                Some('"') => out.push(b'"'),
                Some('x') => {
                    let hex: String = chars.by_ref().take(2).map(|(_, c)| c).collect();
                    out.push(u8::from_str_radix(&hex, 16).expect("a \\x escape has two hex digits"));
                }
                other => panic!("an escape the census does not read: {other:?}"),
            },
            c => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    panic!("a byte string with no closing quote: {body}")
}

fn opens_with_x0k(bytes: &[u8]) -> bool {
    bytes.starts_with(&[b'x', b'0', b'k'])
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// `line` after a visibility, if it has one.
fn past_visibility(line: &str) -> &str {
    ["pub(crate) ", "pub(super) ", "pub "].iter().find_map(|vis| line.strip_prefix(vis)).unwrap_or(line)
}

/// The name of the `const` or `static` item `line` opens, if it opens one.
fn item_name(line: &str) -> Option<String> {
    let line = past_visibility(line);
    let rest = line.strip_prefix("const ").or_else(|| line.strip_prefix("static mut ")).or_else(|| line.strip_prefix("static "))?;
    let name: String = rest.chars().take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_').collect();
    (!name.is_empty()).then_some(name)
}

fn is_domain_name(name: &str) -> bool {
    name.split('_').any(|word| word == "DOMAIN")
}

/// The name and bytes of a domain constant in the recognised form.
fn domain_declaration(line: &str) -> Option<(String, Vec<u8>)> {
    let rest = past_visibility(line).strip_prefix("const ")?;
    let name = item_name(line)?;
    let body = rest[name.len()..].strip_prefix(": &[u8] = b\"")?;
    let (bytes, after) = byte_string(body);
    (after == ";" && (is_domain_name(&name) || opens_with_x0k(&bytes))).then_some((name, bytes))
}

/// What one line of a census crate holds.
enum Read {
    Declared(String, Vec<u8>),
    /// A domain spelled outside the recognised form.
    Stray,
    Other,
}

fn read_census_line(line: &str) -> Read {
    let line = line.trim_start();
    if line.starts_with("//") {
        return Read::Other;
    }
    if let Some((name, bytes)) = domain_declaration(line) {
        return Read::Declared(name, bytes);
    }
    let quote = '"';
    let raw = line.contains(&format!("br{quote}x0k")) || line.contains(&format!("br#{quote}x0k"));
    let str_to_bytes = line.contains(&format!("{quote}x0k")) && (line.contains("as_bytes") || line.contains("concat"));
    let named = item_name(line).is_some_and(|name| is_domain_name(&name));
    let needle = format!("b{quote}x0k");
    let spelled = line.match_indices(&needle).map(|(at, _)| byte_string(&line[at + 2..]).0);
    let unknown_spelling = spelled.into_iter().any(|bytes| !TEST_SPELLINGS.contains(&bytes.as_slice()));
    if raw || str_to_bytes || named || unknown_spelling {
        Read::Stray
    } else {
        Read::Other
    }
}

#[test]
fn every_domain_constant_is_closed_to_approvals_or_named_open_with_a_reason() {
    let root = x0k_env::repo_root!();
    let mut declared: Vec<(&str, String, Vec<u8>)> = Vec::new();
    let mut stray = Vec::new();
    for krate in CENSUS_CRATES {
        for path in rust_files(&root.join("substrate/crates/substrate").join(krate).join("src")) {
            for (at, line) in std::fs::read_to_string(&path).unwrap().lines().enumerate() {
                match read_census_line(line) {
                    Read::Declared(name, bytes) => declared.push((krate, name, bytes)),
                    Read::Stray => stray.push(format!("{}:{}: {}", path.display(), at + 1, line.trim())),
                    Read::Other => {}
                }
            }
        }
    }
    let classified = |krate: &str, name: &str| {
        CLOSED_CENSUS.iter().any(|(k, n)| (*k, *n) == (krate, name)) || OPEN_CENSUS.iter().any(|(k, n, _)| (*k, *n) == (krate, name))
    };
    let unclassified: Vec<String> =
        declared.iter().filter(|(krate, name, _)| !classified(krate, name)).map(|(krate, name, _)| format!("{krate}::{name}")).collect();
    assert!(
        stray.is_empty() && unclassified.is_empty(),
        "declare each domain as `const NAME: &[u8] = b\"…\";` on one line: {stray:#?}\n\
         classify each in CLOSED_CENSUS (and CLOSED_DOMAINS) or OPEN_CENSUS with a reason: {unclassified:?}"
    );

    let bytes_of = |krate: &str, name: &str| {
        let found: Vec<&Vec<u8>> = declared.iter().filter(|(k, n, _)| (*k, n.as_str()) == (krate, name)).map(|(_, _, bytes)| bytes).collect();
        assert_eq!(found.len(), 1, "{krate}::{name} is declared once in its crate's sources");
        found[0].clone()
    };
    let mut closed: Vec<Vec<u8>> = CLOSED_CENSUS.iter().map(|(k, n)| bytes_of(k, n)).collect();
    let mut in_force: Vec<Vec<u8>> = CLOSED_DOMAINS.iter().map(|domain| domain.to_vec()).collect();
    closed.sort();
    in_force.sort();
    assert_eq!(closed, in_force, "CLOSED_DOMAINS holds exactly the closed census's bytes");
    for (krate, name, why) in OPEN_CENSUS {
        assert!(!why.is_empty());
        assert!(open_domain(&bytes_of(krate, name)).is_ok(), "{krate}::{name} is named open and overlaps a closed domain");
    }
}

/// Every call of a verifier primitive in `text`, by the fn it is in and the
/// primitive, and every other mention of one outside an import, a
/// definition, a comment or a string.
fn verifier_calls(text: &str) -> (BTreeMap<(String, &'static str), usize>, Vec<String>) {
    let (mut calls, mut stray) = (BTreeMap::new(), Vec::new());
    let (mut current_fn, mut in_use) = (String::new(), false);
    for (at, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some(start) = line.find("fn ").filter(|start| *start == 0 || !is_ident(line[..*start].chars().last().unwrap())) {
            let name: String = line[start + 3..].chars().take_while(|c| is_ident(*c)).collect();
            if !name.is_empty() {
                current_fn = name;
            }
        }
        in_use |= past_visibility(trimmed).starts_with("use ");
        for primitive in VERIFIER_PRIMITIVES {
            for (start, _) in line.match_indices(primitive) {
                let (before, after) = (&line[..start], &line[start + primitive.len()..]);
                if before.chars().last().is_some_and(|c| is_ident(c) || c == '"') || after.chars().next().is_some_and(is_ident) {
                    continue;
                }
                if in_use {
                    if after.starts_with(" as ") {
                        stray.push(format!("{}: {}", at + 1, line.trim()));
                    }
                } else if before.ends_with("fn ") {
                } else if after.starts_with('(') {
                    *calls.entry((current_fn.clone(), primitive)).or_insert(0) += 1;
                } else {
                    stray.push(format!("{}: {}", at + 1, line.trim()));
                }
            }
        }
        if line.contains(';') {
            in_use = false;
        }
    }
    (calls, stray)
}

#[test]
fn every_verifier_of_a_credential_assertion_checks_a_closed_domain() {
    let root = x0k_env::repo_root!();
    let mut found: BTreeMap<(String, String, &str), usize> = BTreeMap::new();
    let mut stray = Vec::new();
    for top in ["substrate", "proof"] {
        for path in rust_files(&root.join(top)) {
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            if !VERIFIER_PRIMITIVES.iter().any(|primitive| text.contains(primitive)) {
                continue;
            }
            let file = path.strip_prefix(&root).unwrap().to_string_lossy().into_owned();
            let (calls, strays) = verifier_calls(&text);
            for ((function, primitive), count) in calls {
                found.insert((file.clone(), function, primitive), count);
            }
            stray.extend(strays.into_iter().map(|line| format!("{file}:{line}")));
        }
    }
    let listed: BTreeMap<(String, String, &str), usize> = VERIFIER_CENSUS
        .iter()
        .map(|(file, function, primitive, count, _)| ((file.to_string(), function.to_string(), *primitive), *count))
        .collect();
    assert!(stray.is_empty(), "call a verifier primitive by name, never aliased or passed as a value: {stray:#?}");
    assert_eq!(found, listed, "name each verifier call in VERIFIER_CENSUS with the domain its preimage opens with, and close that domain");

    let mut approvals = 0;
    for (file, function, _, _, preimage) in &VERIFIER_CENSUS {
        match preimage {
            Preimage::Closed(domains) => {
                for domain in *domains {
                    assert!(CLOSED_DOMAINS.contains(domain), "{file} {function} checks a preimage under a domain approvals may sign");
                }
            }
            Preimage::Approval => {
                approvals += 1;
                assert_eq!((*file, *function), (APPROVAL_RS, "verify_in"), "only the approval verifier checks an approval's domain");
            }
        }
    }
    assert_eq!(approvals, 1);
}
