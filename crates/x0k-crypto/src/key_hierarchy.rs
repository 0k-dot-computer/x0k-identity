//! The operating root — the key a person's DID currently names.
//!
//! `corpora/x0k/decisions/architecture/substrate/identity.md`
//! § "Amendment — 2026-09-22: an identity is a succession of keys under a cold
//! root" puts three keys in order of precedence, and this module is the line
//! between the first two.
//!
//! The **rotation root** is the seed phrase, and it is cold: it signs
//! succession facts and nothing else, and a daemon never needs it. The
//! **operating root** is derived from it and is what everything else hangs
//! off — device keys, data-class keys, corpus roots — and what a person's
//! devices actually hold. The separation is the whole point: an operating
//! root can be compromised and replaced, because something above it can say
//! "not that one any more." A single key cannot answer its own compromise.
//!
//! ## The two schemes, and why both are permanent
//!
//! Before the amendment there was one key. `DerivedKeys::from_seed` took the
//! first 32 bytes of the BIP39 seed verbatim, and that key was the DID, the
//! signing key, the pairing payload, and — read back through the amendment —
//! the operating root too. Every identity that exists today is that shape.
//!
//! So [`RootScheme`] has two arms and keeps both forever:
//!
//! - [`RootScheme::Legacy`] — the operating root *is* the seed-derived key.
//!   An identity created before 2026-09-22 reads this way, its DID is
//!   unchanged, its signatures verify as they always did, and its owner is
//!   asked for no migration. The amendment is explicit that a rotation is the
//!   owner's move to make, not something a software update performs on their
//!   behalf.
//! - [`RootScheme::HkdfV1`] — the operating root is HKDF-expanded from the
//!   seed under [`OPERATING_ROOT_LABEL`]. Identities created from now on are
//!   this shape, and the seed phrase goes cold the moment it has been used.
//!
//! This is not a migration with a deprecated half. It is two derivations that
//! coexist, and which one an identity uses is a fact recorded about it, the
//! way [`crate::corpus_root`]'s `v1` label leaves room for a `v2` without
//! colliding.
//!
//! ## The phrase names its scheme
//!
//! Both derivations are defined for every seed, so the scheme has to be
//! carried by the phrase itself or recovery from the words alone would have
//! to guess. It is carried the way Electrum carries its seed version: a phrase
//! minted for [`RootScheme::HkdfV1`] is drawn again and again until a keyed
//! hash of its entropy begins with [`SCHEME_TAG`], and a phrase that does not
//! is [`RootScheme::Legacy`]. [`RootScheme::of_phrase`] reads it back. The
//! words stay ordinary BIP39 — any wallet still parses them — and the tag
//! costs 12 of a 12-word phrase's 128 bits.
//!
//! Legacy phrases were drawn without the tag, so about one in 4096 carries it
//! by chance and would read as HkdfV1. No legacy phrase in use does, and no
//! legacy phrase is minted any more, so that set cannot grow.
//!
//! A phrase names only where an identity *began*. After a succession, the
//! person's current key is decided by facts on the spine, which the phrase
//! anchors but cannot replace.

use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// HKDF info for the operating root.
///
/// Versioned and purpose-naming, matching the labelling discipline of
/// [`crate::class_key`] (`x0k-class-key:v1:…`) and [`crate::corpus_root`]
/// (`x0k-corpus-root:v1:…`). It takes no parameters because there is exactly
/// one operating root per rotation root: the epoch that distinguishes
/// successive operating roots is carried by succession facts on the spine,
/// not by re-expanding this label under a counter. An operating root minted
/// by rotation is a *new* key, not a further derivation from the same seed —
/// otherwise the rotation root's compromise would hand an attacker every
/// future operating root at once.
pub const OPERATING_ROOT_LABEL: &str = "x0k-operating-root:v1";

/// HKDF info prefix for per-generation upgrade-root seeds (`architecture:identity` §7).
///
/// Combined with `:{generation}` so each cryptographic upgrade generation derives
/// an independent 32-byte seed for pre-rotation key material from the same
/// 24-word BIP39 seed phrase without exposing earlier or later generations.
pub const UPGRADE_ROOT_SEED_LABEL: &str = "x0k-upgrade-root-seed:v1";

/// HMAC key for the scheme tag a phrase carries.
pub const SCHEME_TAG_LABEL: &str = "x0k-seed-scheme:v1";

/// The leading 12 bits of `HMAC-SHA256(SCHEME_TAG_LABEL, entropy)` that mark
/// a phrase as [`RootScheme::HkdfV1`].
pub const SCHEME_TAG: u16 = 0x0c0;

/// Whether BIP39 `entropy` carries [`SCHEME_TAG`].
pub fn carries_scheme_tag(entropy: &[u8]) -> bool {
    let mut mac = Hmac::<Sha256>::new_from_slice(SCHEME_TAG_LABEL.as_bytes())
        .expect("HMAC takes a key of any length");
    mac.update(entropy);
    let digest = mac.finalize().into_bytes();
    (u16::from(digest[0]) << 4 | u16::from(digest[1]) >> 4) == SCHEME_TAG
}

/// Which derivation takes a seed to the operating root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RootScheme {
    /// The operating root is the seed-derived signing key itself —
    /// `seed[0..32]`, exactly what `DerivedKeys::from_seed` has always
    /// produced. Every identity created before the 2026-09-22 amendment.
    Legacy,
    /// The operating root is HKDF-SHA256 expanded from the 64-byte seed under
    /// [`OPERATING_ROOT_LABEL`]. Every identity created after it.
    HkdfV1,
}

impl RootScheme {
    /// The scheme `phrase` names: [`RootScheme::HkdfV1`] when it carries
    /// [`SCHEME_TAG`], [`RootScheme::Legacy`] otherwise.
    pub fn of_phrase(phrase: &crate::SeedPhrase) -> RootScheme {
        if carries_scheme_tag(&phrase.to_entropy()) {
            RootScheme::HkdfV1
        } else {
            RootScheme::Legacy
        }
    }

    /// The wire and on-disk spelling. Stable: it is written into
    /// `identity.json` and read back by every later load.
    pub fn as_str(&self) -> &'static str {
        match self {
            RootScheme::Legacy => "legacy",
            RootScheme::HkdfV1 => "hkdf-v1",
        }
    }

    /// Read a scheme back from storage.
    ///
    /// An absent field means [`RootScheme::Legacy`] — that is the no-migration
    /// guarantee in one line. Every `identity.json` written before this change
    /// has no such field, and every one of them is a legacy identity.
    pub fn from_stored(value: Option<&str>) -> Option<RootScheme> {
        match value {
            None => Some(RootScheme::Legacy),
            Some("legacy") => Some(RootScheme::Legacy),
            Some("hkdf-v1") => Some(RootScheme::HkdfV1),
            Some(_) => None,
        }
    }

    /// Take `seed` to the operating root under this scheme.
    pub fn operating_root(&self, seed: &[u8; 64]) -> SigningKey {
        match self {
            RootScheme::Legacy => rotation_root(seed),
            RootScheme::HkdfV1 => derive_operating_root(seed),
        }
    }

}

/// Which key an identity is currently operating under, and how far along its
/// succession it is.
///
/// The amendment moves a person's current key by a *succession fact* rather
/// than by re-deriving: the [`RootScheme`] says how the seed reached this
/// operating root, and `epoch` counts the successions that have moved it.
/// Both start at genesis — epoch 0, predecessor none — and an identity that
/// has never rotated stays there. `rotation_root` pins the cold key allowed
/// to move it, so the owner's key history anchors on this identity's word
/// and not on whichever genesis fact a spine holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyLineage {
    /// How the seed reaches this identity's operating root.
    pub scheme: RootScheme,
    /// Successions applied. 0 is genesis: the operating root is the one the
    /// seed derived, and no succession fact is required for it to be valid.
    pub epoch: u64,
    /// The rotation root's public key ([`rotation_root`]), pinned where the
    /// seed was present and carried to every device the owner admits. `None`
    /// is unpinned: an identity stored before the pin existed.
    pub rotation_root: Option<[u8; 32]>,
}

impl KeyLineage {
    /// Genesis under `scheme`, unpinned: epoch 0, no predecessor.
    pub fn genesis(scheme: RootScheme) -> Self {
        Self { scheme, epoch: 0, rotation_root: None }
    }

    /// Genesis under `scheme` for an identity whose seed is `seed`, pinning
    /// that seed's rotation root.
    pub fn of_seed(scheme: RootScheme, seed: &[u8; 64]) -> Self {
        Self { rotation_root: Some(rotation_root(seed).verifying_key().to_bytes()), ..Self::genesis(scheme) }
    }

    /// What this lineage says of the owner's rotation root: a legacy
    /// identity's is its DID key, and an `HkdfV1` one's is its pin, if held.
    pub fn root_pin(&self) -> x0k_identity_types::succession::RootPin {
        use x0k_identity_types::succession::RootPin;
        match (self.scheme, self.rotation_root) {
            (RootScheme::Legacy, _) => RootPin::Legacy,
            (RootScheme::HkdfV1, Some(root)) => RootPin::Pinned(root),
            (RootScheme::HkdfV1, None) => RootPin::Unpinned,
        }
    }

    /// What every identity created before the 2026-09-22 amendment is.
    ///
    /// Named rather than spelled out at each call site, because "the signing
    /// key IS the operating root, and no succession fact exists or is owed"
    /// is a claim about those identities, not an arbitrary default.
    pub fn legacy() -> Self {
        Self::genesis(RootScheme::Legacy)
    }
}
/// The rotation root: `seed[0..32]`, the cold key at the top of precedence.
///
/// This is byte-for-byte what `DerivedKeys::from_seed` has always returned,
/// and saying so is the point. The amendment does not change what the seed
/// phrase derives; it changes what that key is *for*. Under
/// [`RootScheme::Legacy`] it is still the operating key as well, because
/// that is what those identities were built as.
pub fn rotation_root(seed: &[u8; 64]) -> SigningKey {
    let mut key_bytes = Zeroizing::new([0u8; 32]);
    key_bytes.copy_from_slice(&seed[0..32]);
    SigningKey::from_bytes(&key_bytes)
}

/// The operating root under [`RootScheme::HkdfV1`].
///
/// HKDF-extract over the whole 64-byte seed rather than the rotation root's
/// 32: the extract step is where entropy is gathered, and the seed carries
/// twice as much of it. Expanding under a labelled info string is the same
/// discipline as every other derivation in this crate, and it is one-way —
/// holding the operating root tells you nothing about the phrase.
pub fn derive_operating_root(seed: &[u8; 64]) -> SigningKey {
    let hk = Hkdf::<Sha256>::new(None, seed);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(OPERATING_ROOT_LABEL.as_bytes(), &mut *okm)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    SigningKey::from_bytes(&okm)
}

/// Derive the 32-byte upgrade-root seed for cryptographic upgrade `generation`
/// from the full 64-byte BIP39 seed (`architecture:identity` §7).
///
/// The info string is `x0k-upgrade-root-seed:v1:<generation>`. Each generation
/// produces independent key material suitable for seeding a suite-specific cold
/// rotation key (e.g., ES384, ML-DSA-65, SLH-DSA-SHA2-128s, or future suites)
/// whose public key stays hidden behind a hash commitment until rotation.
pub fn derive_upgrade_root_seed(seed: &[u8; 64], generation: u64) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, seed);
    let info = format!("{UPGRADE_ROOT_SEED_LABEL}:{generation}");
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), &mut *okm)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    okm
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::SeedPhrase;

    /// A fixed phrase, so every vector below is reproducible from this file.
    fn seed() -> [u8; 64] {
        SeedPhrase::from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap()
        .to_seed("")
    }

    /// The load-bearing compatibility claim: the rotation root is the key
    /// legacy identities already have. If this ever drifts, every identity
    /// created before 2026-09-22 changes DID silently.
    #[test]
    fn rotation_root_is_the_first_32_seed_bytes() {
        let seed = seed();
        assert_eq!(rotation_root(&seed).to_bytes(), seed[0..32]);
    }

    /// A lineage made from a seed pins that seed's rotation root, and says
    /// so as the owner's root pin; a legacy identity's pin is its DID key
    /// whatever it stores, and an `HkdfV1` one stored without a pin is
    /// unpinned.
    #[test]
    fn a_lineage_from_a_seed_pins_its_rotation_root() {
        use x0k_identity_types::succession::RootPin;
        let seed = seed();
        let root = rotation_root(&seed).verifying_key().to_bytes();
        assert_eq!(KeyLineage::of_seed(RootScheme::HkdfV1, &seed).rotation_root, Some(root));
        assert_eq!(KeyLineage::of_seed(RootScheme::HkdfV1, &seed).root_pin(), RootPin::Pinned(root));
        assert_eq!(KeyLineage::genesis(RootScheme::HkdfV1).root_pin(), RootPin::Unpinned);
        assert_eq!(KeyLineage::of_seed(RootScheme::Legacy, &seed).root_pin(), RootPin::Legacy);
    }

    #[test]
    fn legacy_operating_root_is_the_rotation_root() {
        let seed = seed();
        assert_eq!(
            RootScheme::Legacy.operating_root(&seed).to_bytes(),
            rotation_root(&seed).to_bytes()
        );
    }

    /// The separation the amendment exists for: holding what a device holds
    /// is not holding what signs successions.
    #[test]
    fn hkdf_operating_root_is_not_the_rotation_root() {
        let seed = seed();
        assert_ne!(
            RootScheme::HkdfV1.operating_root(&seed).to_bytes(),
            rotation_root(&seed).to_bytes()
        );
    }

    #[test]
    fn operating_root_derivation_is_deterministic() {
        let seed = seed();
        assert_eq!(
            derive_operating_root(&seed).to_bytes(),
            derive_operating_root(&seed).to_bytes()
        );
    }

    /// Upgrade-root seeds are deterministic, distinct per generation, and
    /// independent of both the rotation root and the operating root.
    #[test]
    fn upgrade_root_seed_is_deterministic_and_independent_per_generation() {
        let seed = seed();
        let gen0 = derive_upgrade_root_seed(&seed, 0);
        let gen0_again = derive_upgrade_root_seed(&seed, 0);
        let gen1 = derive_upgrade_root_seed(&seed, 1);
        let gen2 = derive_upgrade_root_seed(&seed, 2);

        assert_eq!(*gen0, *gen0_again);
        assert_ne!(*gen0, *gen1);
        assert_ne!(*gen1, *gen2);
        assert_ne!(*gen0, *gen2);
        assert_ne!(*gen0, rotation_root(&seed).to_bytes());
        assert_ne!(*gen0, derive_operating_root(&seed).to_bytes());
    }

    /// The fixture phrase is the shape of every legacy phrase: untagged.
    #[test]
    fn the_legacy_fixture_phrase_names_legacy() {
        let phrase = SeedPhrase::from_phrase(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        assert_eq!(RootScheme::of_phrase(&phrase), RootScheme::Legacy);
    }

    /// Every phrase minted now names HkdfV1, at both lengths.
    #[test]
    fn a_minted_phrase_names_hkdf_v1() {
        for _ in 0..16 {
            assert_eq!(
                RootScheme::of_phrase(&SeedPhrase::generate().unwrap()),
                RootScheme::HkdfV1
            );
            assert_eq!(
                RootScheme::of_phrase(&SeedPhrase::generate_24_words().unwrap()),
                RootScheme::HkdfV1
            );
        }
    }

    /// The tag is rare in unmarked entropy: about one draw in 4096 carries it.
    #[test]
    fn the_tag_is_rare_in_unmarked_entropy() {
        let hits = (0u32..1 << 16)
            .filter(|i| carries_scheme_tag(&[i.to_be_bytes(), [0; 4], [0; 4], [0; 4]].concat()))
            .count();
        assert!((4..=40).contains(&hits), "{hits} of 65536 carry the tag");
    }

    /// An `identity.json` with no scheme field is a legacy identity, and an
    /// unknown scheme is refused rather than guessed at.
    #[test]
    fn absent_stored_scheme_reads_as_legacy() {
        assert_eq!(RootScheme::from_stored(None), Some(RootScheme::Legacy));
        assert_eq!(
            RootScheme::from_stored(Some("legacy")),
            Some(RootScheme::Legacy)
        );
        assert_eq!(
            RootScheme::from_stored(Some("hkdf-v1")),
            Some(RootScheme::HkdfV1)
        );
        assert_eq!(RootScheme::from_stored(Some("hkdf-v2")), None);
    }
}
