//! Corpus root keys — the keypair a corpus namespace *is*.
//!
//! `corpora/x0k/decisions/architecture/production/corpus-boundaries.md`
//! § "Amendment — 2026-09-21: a corpus is an owned namespace, rooted in its
//! owner" decides two things this module realizes.
//!
//! **A corpus namespace is willow's *owned* form.** Willow distinguishes a
//! *communal* namespace, where each subspace's authority is its own device key
//! and no one speaks for the whole, from an *owned* one, whose keypair is the
//! root that delegates into it. A corpus is a set of people, and a set of
//! people has someone who admits the next member — so a corpus is owned, and
//! the owner is the person who minted it.
//!
//! **The root is derived, not held.** The corpus root keypair comes out of the
//! owner's signing key, labelled by corpus id, with the same HKDF discipline
//! [`crate::class_key::derive_class_key`] uses for data-class keys. There is no
//! new key to mint, back up, or lose: whatever restores the owner's identity
//! restores every corpus they own.
//!
//! ## Why the derivation counts
//!
//! Willow reads ownedness off the namespace id's **last byte**: even is
//! communal, odd is owned (`willow25::entry::NamespaceId::is_communal`). The
//! namespace id *is* an ed25519 verifying key, so ownedness is a property of
//! the key itself and not of an encoding we could apply afterwards. willow25's
//! own minting helper (`randomly_generate_owned_namespace`) handles this by
//! **rejection sampling** — generate, check the parity, generate again.
//!
//! A derived root cannot sample randomly and stay derived, so it samples
//! deterministically: HKDF-expand under an info string that carries an
//! attempt counter, and take the first attempt whose verifying key lands in
//! the owned half. Half the keys qualify, so the expected cost is two
//! expansions and the tail is geometric; [`MAX_DERIVATION_ATTEMPTS`] bounds it
//! at a point no honest derivation reaches (probability 2⁻⁶⁴).
//!
//! The result is a pure function of (owner key, corpus id): the same owner
//! asking for the same corpus gets the same root on every device, forever,
//! which is what makes the namespace id a stable name for the corpus rather
//! than a value someone has to replicate.
//!
//! ## The node-local root
//!
//! A node's derived data lives in a namespace of its own that sync never
//! serves ([`derive_node_local_root`]). Its root comes out of the **device**
//! signing key, not the owner's, through the same sampler under its own info
//! label, so it is a different namespace on every device by construction and
//! no other key can derive it. A device-key succession therefore names a new
//! node-local namespace and orphans the old one; its contents are derived, so
//! the new namespace is rebuilt rather than read across.

use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// How many counter values a derivation will try before giving up.
///
/// Each attempt has probability ½ of landing in willow's owned half, so
/// reaching 64 has probability 2⁻⁶⁴. Exhausting it does not mean "this corpus
/// has no root"; it means the hash function stopped behaving like one.
pub const MAX_DERIVATION_ATTEMPTS: u16 = 64;

/// What can go wrong deriving a corpus root. No variant carries key material.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CorpusRootError {
    #[error("corpus id must be 1..=255 bytes of [A-Za-z0-9._-]")]
    InvalidCorpusId,
    #[error("key derivation failed")]
    Derivation,
    #[error("no owned-form key in {MAX_DERIVATION_ATTEMPTS} attempts")]
    Exhausted,
}

/// Corpus ids are constrained so [`derivation_info`] can join them with `:`
/// unambiguously — the same rule, and the same reason, as
/// `class_key::validate_class_label`: a label that could contain `:` would
/// make the info string non-injective, and injectivity is the whole safety
/// property of an info string.
fn validate_corpus_id(corpus_id: &str) -> Result<(), CorpusRootError> {
    if corpus_id.is_empty() || corpus_id.len() > 255 {
        return Err(CorpusRootError::InvalidCorpusId);
    }
    if corpus_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        Ok(())
    } else {
        Err(CorpusRootError::InvalidCorpusId)
    }
}

/// HKDF info for one derivation attempt: `x0k-corpus-root:v1:<corpus>:<n>`.
///
/// The corpus id comes before the counter and the counter is decimal, so the
/// joined string is injective over (corpus id, attempt): the corpus charset
/// excludes `:`, so the final `:` is unambiguous and the two fields cannot
/// trade characters. Versioned like the class-key label, so a later derivation
/// parent (the key hierarchy this decision defers) can mint `v2` roots without
/// colliding with these.
fn derivation_info(corpus_id: &str, attempt: u16) -> String {
    format!("x0k-corpus-root:v1:{corpus_id}:{attempt}")
}

/// Derive the root keypair of `corpus_id` under `owner`.
///
/// Deterministic: the same owner and corpus id always yield the same root, on
/// every device that can reconstruct the owner's signing key. The returned key
/// is guaranteed to be in willow's **owned** form — its verifying key's last
/// byte is odd — so `NamespaceId::from_ed25519_verifying_key` of its public
/// half is an owned namespace id and not a communal one.
///
/// The input keying material is the owner's *secret* scalar bytes, so a
/// holder of the owner's public key cannot derive the root: knowing which
/// namespace a corpus has is public, being able to sign for it is not.
pub fn derive_corpus_root(
    owner: &SigningKey,
    corpus_id: &str,
) -> Result<SigningKey, CorpusRootError> {
    validate_corpus_id(corpus_id)?;
    derive_owned_root(owner, |attempt| derivation_info(corpus_id, attempt))
}

/// HKDF info for one node-local derivation attempt: `x0k-node-local-root:v1:<n>`.
fn node_local_info(attempt: u16) -> String {
    format!("x0k-node-local-root:v1:{attempt}")
}

/// Derive the root keypair of this device's node-local namespace from its
/// signing key. Deterministic per device key, in willow's owned form; see the
/// module docs for why a succession orphans the previous one.
pub fn derive_node_local_root(device: &SigningKey) -> Result<SigningKey, CorpusRootError> {
    derive_owned_root(device, node_local_info)
}

/// The 32 public bytes of the node-local root under `device`: the namespace
/// id, for a caller that records or compares it without signing.
pub fn node_local_namespace_bytes(device: &SigningKey) -> Result<[u8; 32], CorpusRootError> {
    Ok(derive_node_local_root(device)?.verifying_key().to_bytes())
}

/// The first owned-form key HKDF-expanded from `parent` under `info(attempt)`.
fn derive_owned_root(
    parent: &SigningKey,
    info: impl Fn(u16) -> String,
) -> Result<SigningKey, CorpusRootError> {
    let ikm = Zeroizing::new(parent.to_bytes());
    let hk = Hkdf::<Sha256>::new(None, &*ikm);
    for attempt in 0..MAX_DERIVATION_ATTEMPTS {
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(info(attempt).as_bytes(), &mut *okm)
            .map_err(|_| CorpusRootError::Derivation)?;
        let candidate = SigningKey::from_bytes(&okm);
        // Willow's test, verbatim: the LAST byte's parity, odd meaning owned
        // (`willow25::entry::NamespaceId::is_communal`). Reject and re-expand
        // under the next counter, exactly as willow25's own
        // `randomly_generate_owned_namespace` rejects and re-generates.
        if candidate.verifying_key().to_bytes()[31] % 2 == 1 {
            return Ok(candidate);
        }
    }
    Err(CorpusRootError::Exhausted)
}

/// The 32 public bytes of `corpus_id`'s root under `owner` — the corpus's
/// namespace id, for a caller that wants the name without the authority.
///
/// `x0k-entry-types::entry::namespace_id_for_corpus` lifts these bytes into
/// the willow type; the split keeps the entry types wasm-clean and free of a
/// dependency on the identity floor.
pub fn corpus_namespace_bytes(
    owner: &SigningKey,
    corpus_id: &str,
) -> Result<[u8; 32], CorpusRootError> {
    Ok(derive_corpus_root(owner, corpus_id)?
        .verifying_key()
        .to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed owner so every vector below is reproducible from the file.
    fn owner() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    #[test]
    fn derivation_is_deterministic() {
        let a = derive_corpus_root(&owner(), "x0k").unwrap();
        let b = derive_corpus_root(&owner(), "x0k").unwrap();
        assert_eq!(a.to_bytes(), b.to_bytes());
    }

    /// The fixed vector. These bytes pin the derivation: changing the info
    /// string, the hash, the IKM, or the rejection rule re-roots every corpus,
    /// which `corpus-boundaries` says is a migration and never a silent edit.
    #[test]
    fn fixed_vector_for_x0k_and_sci() {
        let x0k = corpus_namespace_bytes(&owner(), "x0k").unwrap();
        let sci = corpus_namespace_bytes(&owner(), "sci").unwrap();
        assert_eq!(
            hex::encode(x0k),
            "9ec2beb486009eb30bd7ea7bb55f705bdf8d98c82d82bad012a70ae61f19901d",
        );
        assert_eq!(
            hex::encode(sci),
            "dfdb6dd5635991c92b2b9dbdb9210324f58df22c5134595309de314223989f91",
        );
    }

    /// Ownedness is the property the whole amendment rests on: willow reads
    /// the last byte's parity, odd = owned. Every corpus root must land there.
    #[test]
    fn every_root_is_owned_form() {
        for corpus in ["x0k", "sci", "a", "some.long-corpus_id", "0"] {
            let bytes = corpus_namespace_bytes(&owner(), corpus).unwrap();
            assert_eq!(bytes[31] % 2, 1, "corpus {corpus} minted a communal id");
        }
    }

    #[test]
    fn distinct_corpora_get_distinct_roots() {
        assert_ne!(
            corpus_namespace_bytes(&owner(), "x0k").unwrap(),
            corpus_namespace_bytes(&owner(), "sci").unwrap(),
        );
    }

    /// A device's node-local root is owned-form, stable for that device key,
    /// distinct across devices, and never any corpus root of the same key.
    #[test]
    fn a_node_local_root_is_owned_stable_per_device_and_no_corpus_root() {
        let device = owner();
        let root = node_local_namespace_bytes(&device).unwrap();
        assert_eq!(root[31] % 2, 1, "the node-local root must be an owned namespace");
        assert_eq!(root, node_local_namespace_bytes(&device).unwrap());
        let other = SigningKey::from_bytes(&[8u8; 32]);
        assert_ne!(root, node_local_namespace_bytes(&other).unwrap());
        for corpus in ["x0k", "sci", "node-local"] {
            assert_ne!(root, corpus_namespace_bytes(&device, corpus).unwrap());
        }
    }

    #[test]
    fn distinct_owners_get_distinct_roots() {
        let other = SigningKey::from_bytes(&[9u8; 32]);
        assert_ne!(
            corpus_namespace_bytes(&owner(), "x0k").unwrap(),
            corpus_namespace_bytes(&other, "x0k").unwrap(),
        );
    }

    #[test]
    fn a_corpus_id_that_could_break_the_info_string_is_refused() {
        for bad in ["", "has:colon", "has/slash", "has space"] {
            assert_eq!(
                derive_corpus_root(&owner(), bad).unwrap_err(),
                CorpusRootError::InvalidCorpusId,
            );
        }
    }
}
