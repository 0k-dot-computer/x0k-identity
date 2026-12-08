//! Rung-1 oracle for the operating root at epoch 0
//! (`x0k:architecture/identity`, amendment of 2026-09-22 — "an identity is a
//! succession of keys under a cold root").
//!
//! The amendment puts a key between the seed phrase and everything a device
//! does with it. The phrase becomes the *rotation root*, cold, signing
//! successions and nothing else; the *operating root* is derived from it and
//! is what the DID names. New identities are built that way.
//!
//! The half that has to be proved rather than asserted is the other one.
//! Every identity that exists at this commit was created before the
//! amendment, with the seed's own key as its signing key, and the amendment
//! says those keys *are* the operating root at epoch 0 — no migration, no new
//! fact, nothing asked of the owner until they rotate. An identity is a thing
//! people cannot re-create; "it still loads" is not a claim to take on faith.
//!
//! So the legacy fixture here is not a construction in memory. It is an
//! `identity.json` with the lineage keys physically removed — the bytes a
//! pre-amendment build wrote — loaded by the current one.
//!
//! One process, a temp dir per test, no daemon (`docs/agent/validation-rungs.md`
//! rung 1). Nothing reads the operator's store: every path below is rooted in
//! a `TempDir`.

use std::path::Path;

use tempfile::TempDir;
use x0k_crypto::{derive_operating_root, rotation_root, DerivedKeys, Did, RootScheme, SeedPhrase};
use x0k_identity::{Identity, IdentityConfig, IdentityStorage};

/// Read `identity.json` as loose JSON, so a test can edit fields the typed
/// struct would insist on.
fn read_identity_json(root: &Path) -> serde_json::Value {
    let raw = std::fs::read_to_string(root.join("identity.json")).expect("identity.json");
    serde_json::from_str(&raw).expect("identity.json parses")
}

fn write_identity_json(root: &Path, value: &serde_json::Value) {
    std::fs::write(
        root.join("identity.json"),
        serde_json::to_string_pretty(value).unwrap(),
    )
    .expect("rewrite identity.json");
}

/// A new identity operates under a key the seed phrase does not directly
/// derive, and survives a round-trip through storage as that key.
#[tokio::test]
async fn new_identity_operates_under_the_derived_root() -> anyhow::Result<()> {
    let root = TempDir::new()?;
    let config = IdentityConfig {
        storage_path: root.path().to_path_buf(),
    };

    let (identity, phrase) = Identity::create_new(config.clone()).await?;
    let seed = phrase.to_seed("");

    // The amendment's central separation: what the device holds is not what
    // signs successions. If these two were ever equal again, a compromised
    // daemon would hold the rotation root and nothing could recover from it.
    assert_eq!(identity.root_scheme(), RootScheme::HkdfV1);
    assert_eq!(identity.epoch(), 0, "a fresh identity is at genesis");
    assert_eq!(
        identity
            .operating_root()
            .expect("a fresh identity holds its own operating root")
            .verifying_key()
            .as_bytes(),
        derive_operating_root(&seed).verifying_key().as_bytes(),
        "the identity does not operate under the derived root"
    );
    assert_ne!(
        identity
            .operating_root()
            .expect("a fresh identity holds its own operating root")
            .verifying_key()
            .as_bytes(),
        rotation_root(&seed).verifying_key().as_bytes(),
        "the operating root is the seed's own key — the hierarchy is flat"
    );

    // …and comes back the same across a save/load cycle, which is where a
    // scheme that failed to persist would show up.
    let storage = IdentityStorage::new(root.path()).await?;
    let loaded = storage.load_identity().await?.expect("identity loads");
    assert_eq!(loaded.did(), identity.did());
    assert_eq!(loaded.root_scheme(), RootScheme::HkdfV1);
    assert_eq!(loaded.epoch(), 0);
    assert_eq!(loaded.device_public_key(), identity.device_public_key());

    Ok(())
}

/// The no-migration guarantee, over bytes a pre-amendment build would have
/// written: same DID, same public key, epoch 0, nothing asked of the owner.
#[tokio::test]
async fn a_pre_amendment_identity_loads_unchanged() -> anyhow::Result<()> {
    let root = TempDir::new()?;
    let storage = IdentityStorage::new(root.path()).await?;

    // Build the identity the old code built: the seed's own key, verbatim.
    let phrase = SeedPhrase::from_phrase(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )?;
    let seed = phrase.to_seed("");
    let keys = DerivedKeys::from_seed(&seed)?;
    let legacy_public_key = hex::encode(keys.signing_public_key());
    let legacy_did = Did::from_public_key_hex(&legacy_public_key)?;
    let legacy = Identity::from_components(
        legacy_did.clone(),
        keys,
        x0k_crypto::KeyLineage::legacy(),
        iroh_base::SecretKey::generate(),
        root.path().to_path_buf(),
    );
    storage.save_identity(&legacy, &phrase).await?;

    // Now make the store literally pre-amendment: strip the fields no build
    // before 2026-09-22 ever wrote. This is the fixture — absence, not
    // `"legacy"`.
    let mut json = read_identity_json(root.path());
    let object = json.as_object_mut().unwrap();
    object.remove("root_scheme");
    object.remove("key_epoch");
    assert!(!json.to_string().contains("root_scheme"));
    write_identity_json(root.path(), &json);

    let loaded = storage
        .load_identity()
        .await?
        .expect("a pre-amendment identity still loads");

    assert_eq!(
        loaded.did(),
        &legacy_did,
        "a pre-amendment identity changed DID — every signature it ever made \
         stops verifying and its owner is not told"
    );
    assert_eq!(loaded.did_public_key_hex(), legacy_public_key);
    assert_eq!(loaded.root_scheme(), RootScheme::Legacy);
    assert_eq!(loaded.epoch(), 0, "a legacy identity is at epoch 0");

    // And it signs as it always did — the DID matching is necessary but the
    // key actually working is the claim an owner cares about.
    let message = b"a message signed before and after the amendment";
    let signature = loaded.sign(message);
    assert!(legacy_did.verify_signature(message, &signature)?);

    Ok(())
}

/// Falsification of the guard, not of the property: reading a store under the
/// wrong scheme is refused loudly rather than silently producing a stranger.
///
/// Without the public-key check in `reconstruct_identity` this test would
/// pass with a *different* DID and no error, which is exactly the failure the
/// two tests above are meant to be able to detect.
#[tokio::test]
async fn loading_under_the_wrong_scheme_is_refused() -> anyhow::Result<()> {
    let root = TempDir::new()?;
    let config = IdentityConfig {
        storage_path: root.path().to_path_buf(),
    };
    let (identity, _phrase) = Identity::create_new(config).await?;

    // Claim this hkdf-v1 store is legacy. The seed on disk is unchanged, so
    // the derivation now reaches a different key than the one recorded.
    let mut json = read_identity_json(root.path());
    json.as_object_mut()
        .unwrap()
        .insert("root_scheme".into(), serde_json::json!("legacy"));
    write_identity_json(root.path(), &json);

    let storage = IdentityStorage::new(root.path()).await?;
    let outcome = storage.load_identity().await;
    match outcome {
        Err(e) => {
            let message = e.to_string();
            assert!(
                message.contains("records"),
                "refused, but not for the derivation mismatch: {message}"
            );
        }
        Ok(Some(other)) => panic!(
            "loading under the wrong scheme silently produced {} instead of {}",
            other.did(),
            identity.did()
        ),
        Ok(None) => panic!("loading under the wrong scheme reported no identity at all"),
    }

    Ok(())
}

/// An unrecognized scheme is refused rather than guessed at: a store written
/// by a newer build is not one this build may reinterpret.
#[tokio::test]
async fn an_unknown_scheme_is_refused() -> anyhow::Result<()> {
    let root = TempDir::new()?;
    let config = IdentityConfig {
        storage_path: root.path().to_path_buf(),
    };
    Identity::create_new(config).await?;

    let mut json = read_identity_json(root.path());
    json.as_object_mut()
        .unwrap()
        .insert("root_scheme".into(), serde_json::json!("hkdf-v99"));
    write_identity_json(root.path(), &json);

    let storage = IdentityStorage::new(root.path()).await?;
    assert!(storage.load_identity().await.is_err());

    Ok(())
}

/// The words alone recover the identity they created: a minted phrase names
/// HkdfV1, and an untagged one names Legacy, with no DID to pick between them.
#[tokio::test]
async fn the_phrase_alone_recovers_its_own_did() -> anyhow::Result<()> {
    let created_root = TempDir::new()?;
    let (created, phrase) = Identity::create_new(IdentityConfig {
        storage_path: created_root.path().to_path_buf(),
    })
    .await?;

    let recovered_root = TempDir::new()?;
    let recovered = Identity::recover_from_seed(
        IdentityConfig {
            storage_path: recovered_root.path().to_path_buf(),
        },
        &phrase,
        None,
    )
    .await?;
    assert_eq!(recovered.did(), created.did(), "the phrase recovered a stranger");
    assert_eq!(recovered.root_scheme(), RootScheme::HkdfV1);

    let legacy_root = TempDir::new()?;
    let legacy_phrase = SeedPhrase::from_phrase(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )?;
    let legacy = Identity::recover_from_seed(
        IdentityConfig {
            storage_path: legacy_root.path().to_path_buf(),
        },
        &legacy_phrase,
        None,
    )
    .await?;
    let legacy_key = rotation_root(&legacy_phrase.to_seed(""));
    assert_eq!(
        legacy.did(),
        &Did::from_public_key_hex(&hex::encode(legacy_key.verifying_key().as_bytes()))?
    );
    assert_eq!(legacy.root_scheme(), RootScheme::Legacy);

    Ok(())
}

/// A corpus root hangs off the operating root, and nothing else.
///
/// `corpus-boundaries` (2026-09-21) makes a corpus namespace the public half
/// of a key derived from the owner's key, and `identity` (2026-09-22) fixes
/// *which* owner key: the operating root, which is "the parent of every other
/// derivation this corpus already specifies … corpus roots". The daemon-facing
/// consequence is the reason this is worth a test rather than a read: the
/// wrong parent is silent. A corpus root derived from a DEVICE key names a
/// different namespace on every device an owner holds, so two of their
/// machines would stop replicating one corpus and start holding two, with
/// nothing to notice it — which is the exact failure per-corpus namespaces
/// exist to prevent.
///
/// Rung 1: one process, a temp dir, no daemon.
#[tokio::test]
async fn a_corpus_root_hangs_off_the_operating_root() -> anyhow::Result<()> {
    let root = TempDir::new()?;
    let config = IdentityConfig {
        storage_path: root.path().to_path_buf(),
    };
    let (identity, phrase) = Identity::create_new(config).await?;
    let seed = phrase.to_seed("");

    // The claim, said as an equality against the derivation run on the key
    // the amendment names.
    let expected = x0k_crypto::derive_corpus_root(&derive_operating_root(&seed), "x0k")?;
    let actual = identity.corpus_root("x0k")?;
    assert_eq!(
        actual.to_bytes(),
        expected.to_bytes(),
        "the corpus root is not the one the operating root derives"
    );

    // And the falsifying alternative, stated rather than assumed absent: the
    // ROTATION root derives a different corpus root, so an implementation that
    // reached for the seed's own key would be caught here.
    let from_rotation = x0k_crypto::derive_corpus_root(&rotation_root(&seed), "x0k")?;
    assert_ne!(
        actual.to_bytes(),
        from_rotation.to_bytes(),
        "the corpus root is derivable from the cold rotation root — the \
         hierarchy is flat and a leaked phrase reaches every corpus directly"
    );

    // Two corpora of one owner are two namespaces, both in willow's owned
    // form. Owned is the point: a communal id would mean nobody speaks for
    // the corpus, which is the state the amendment exists to leave.
    let x0k = identity.corpus_namespace_bytes("x0k")?;
    let sci = identity.corpus_namespace_bytes("sci")?;
    assert_ne!(x0k, sci, "two corpora of one owner collided on a namespace");
    for (id, bytes) in [("x0k", x0k), ("sci", sci)] {
        assert_eq!(
            bytes[31] % 2,
            1,
            "corpus `{id}`'s namespace is in willow's COMMUNAL half"
        );
    }

    // Deterministic across a reload, which is what makes a namespace a stable
    // name for a corpus rather than a value that has to be replicated.
    let storage = IdentityStorage::new(root.path()).await?;
    let loaded = storage.load_identity().await?.expect("identity loads");
    assert_eq!(loaded.corpus_namespace_bytes("x0k")?, x0k);

    Ok(())
}

/// The half that lets the operator's own daemon frame anything today: a
/// LEGACY identity — every identity that exists — derives corpus roots from
/// the key it has always had, because at epoch 0 that key *is* the operating
/// root. No migration, nothing asked of the owner.
#[tokio::test]
async fn a_legacy_identity_derives_corpus_roots_from_the_key_it_has() -> anyhow::Result<()> {
    let root = TempDir::new()?;
    let phrase = SeedPhrase::from_phrase(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )?;
    let seed = phrase.to_seed("");
    let keys = DerivedKeys::from_seed(&seed)?;
    let did = Did::from_public_key_hex(&hex::encode(keys.signing_public_key()))?;
    let legacy = Identity::from_components(
        did,
        keys,
        x0k_crypto::KeyLineage::legacy(),
        iroh_base::SecretKey::generate(),
        root.path().to_path_buf(),
    );

    assert_eq!(legacy.root_scheme(), RootScheme::Legacy);
    assert_eq!(
        legacy.corpus_root("x0k")?.to_bytes(),
        x0k_crypto::derive_corpus_root(&rotation_root(&seed), "x0k")?.to_bytes(),
        "a legacy identity's corpus root moved — every fact its node framed \
         would land in a namespace its peers do not hold"
    );
    Ok(())
}

/// A new identity pins its phrase's rotation root, and a daemon that reopens
/// it without the phrase (trusted-device unlock) reads the same pin back.
#[tokio::test]
async fn a_new_identity_pins_its_rotation_root_through_a_reload() -> anyhow::Result<()> {
    use x0k_identity_types::succession::RootPin;
    let root = TempDir::new()?;
    let config = IdentityConfig { storage_path: root.path().to_path_buf() };
    let (identity, phrase) = Identity::create_new(config.clone()).await?;
    let pin = rotation_root(&phrase.to_seed("")).verifying_key().to_bytes();
    assert_eq!(identity.root_pin(), RootPin::Pinned(pin), "created where the seed is present, it pins the seed's rotation root");

    let storage = IdentityStorage::new(root.path()).await?;
    storage.save_identity_trusted(&identity, "never".to_string()).await?;
    let reopened = storage.load_identity_trusted().await?.expect("the trusted copy opens");
    assert_eq!(reopened.root_pin(), RootPin::Pinned(pin), "a reload without the phrase keeps the pin");

    let recovered_root = TempDir::new()?;
    let recovered = Identity::recover_from_seed(IdentityConfig { storage_path: recovered_root.path().to_path_buf() }, &phrase, None).await?;
    assert_eq!(recovered.root_pin(), RootPin::Pinned(pin), "recovery pins it too");
    Ok(())
}

/// An identity stored before the pin existed reads back unpinned when no
/// phrase is at hand; unlocked by its phrase, it pins the phrase's root and
/// keeps it, so the node's pin never goes back to none.
#[tokio::test]
async fn an_identity_stored_without_a_pin_reads_back_unpinned() -> anyhow::Result<()> {
    use x0k_identity_types::succession::RootPin;
    let root = TempDir::new()?;
    let config = IdentityConfig { storage_path: root.path().to_path_buf() };
    let (identity, phrase) = Identity::create_new(config).await?;
    let storage = IdentityStorage::new(root.path()).await?;
    storage.save_identity_trusted(&identity, "never".to_string()).await?;

    let mut json = read_identity_json(root.path());
    assert!(json.as_object_mut().unwrap().remove("rotation_root").is_some(), "a new store records the pin");
    write_identity_json(root.path(), &json);

    let reopened = storage.load_identity_trusted().await?.expect("the trusted copy opens");
    assert_eq!(reopened.lineage().rotation_root, None);
    assert_eq!(reopened.root_pin(), RootPin::Unpinned, "no pin stored, none read");

    let unlocked = storage.load_identity().await?.expect("the phrase opens it");
    let pin = rotation_root(&phrase.to_seed("")).verifying_key().to_bytes();
    assert_eq!(unlocked.root_pin(), RootPin::Pinned(pin), "with the phrase present, its rotation root is pinned");
    let after = storage.load_identity_trusted().await?.expect("the trusted copy opens");
    assert_eq!(after.root_pin(), RootPin::Pinned(pin), "and kept, so a reload without the phrase stays pinned");
    Ok(())
}
