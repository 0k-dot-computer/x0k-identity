//! Byte-for-byte compatibility, NIST ACVP KAT, Wycheproof strict-verification,
//! pre-swap stored-format/fact K1 fixtures, and redacted-Debug tests for the
//! Cryspen `libcrux-ml-kem` (`=0.0.13`) and `libcrux-ml-dsa` (`=0.0.13`) backends.

use libcrux_ml_dsa::ml_dsa_65;
use libcrux_ml_kem::mlkem768;
use sha2::{Digest, Sha256};
use crate::hybrid_kem::{HybridKemError, HybridReceiveKeypair, SealedKeyEnvelope};
use crate::upgrade_keys::{
    derive_operating_upgrade_key, derive_upgrade_key, CompositeSuiteVerifier,
};
use crate::wrapped_key::WrappedSigningKey;
use x0k_identity_types::crypto_upgrade::{
    CryptoUpgradeFact, KemSuite, SignatureSuite, SuiteVerifier, TaggedKemPublicKey,
    TaggedPublicKey, TaggedSignature,
};
use x0k_identity_types::device_cert::SuiteDeviceCertificate;

const FIXTURES_JSON: &str = include_str!("../tests/fixtures/libcrux_pq_vectors.json");

fn load_fixtures() -> serde_json::Value {
    serde_json::from_str(FIXTURES_JSON).expect("valid libcrux_pq_vectors.json")
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex fixture")
}

#[test]
fn pre_swap_fips203_fips204_stored_formats_and_k1_facts_verify_and_decrypt() {
    let f = load_fixtures();
    let k1 = &f["k1_pre_swap"];
    let master_seed: [u8; 64] = unhex(k1["master_seed_hex"].as_str().unwrap())
        .try_into()
        .unwrap();

    // 1. WrappedSigningKey v2 (0KWK v2) minted by fips204: decode, unwrap, verify pre-swap sig, and re-sign
    let wk_mldsa = WrappedSigningKey::from_bytes(&unhex(
        k1["wrapped_mldsa_bytes_hex"].as_str().unwrap(),
    ))
    .expect("decode pre-swap WrappedSigningKey v2 MlDsa65");
    assert_eq!(wk_mldsa.suite(), SignatureSuite::MlDsa65);
    assert_eq!(wk_mldsa.public_key(), unhex(k1["wrapped_mldsa_pk_hex"].as_str().unwrap()).as_slice());
    let unwrapped_mldsa = wk_mldsa.unwrap("pq-fixture-pass").expect("unwrap MlDsa65");
    assert_eq!(unwrapped_mldsa.public_key(), wk_mldsa.public_key());
    let pre_sig = TaggedSignature {
        suite: SignatureSuite::MlDsa65,
        bytes: unhex(k1["wrapped_mldsa_sig_hex"].as_str().unwrap()),
    };
    let wk_pk = TaggedPublicKey {
        suite: SignatureSuite::MlDsa65,
        bytes: wk_mldsa.public_key().to_vec(),
    };
    assert!(CompositeSuiteVerifier
        .verify(&wk_pk, b"wrapped-mldsa-msg", &pre_sig)
        .unwrap());
    let fresh_sig = TaggedSignature {
        suite: SignatureSuite::MlDsa65,
        bytes: unwrapped_mldsa.sign(b"wrapped-mldsa-msg").unwrap(),
    };
    assert!(CompositeSuiteVerifier
        .verify(&wk_pk, b"wrapped-mldsa-msg", &fresh_sig)
        .unwrap());

    let wk_hybrid = WrappedSigningKey::from_bytes(&unhex(
        k1["wrapped_hybrid_bytes_hex"].as_str().unwrap(),
    ))
    .expect("decode pre-swap WrappedSigningKey v2 Hybrid");
    assert_eq!(wk_hybrid.suite(), SignatureSuite::HybridEd25519MlDsa65);
    let unwrapped_hybrid = wk_hybrid.unwrap("pq-fixture-pass").expect("unwrap Hybrid");
    assert_eq!(unwrapped_hybrid.public_key(), unhex(k1["wrapped_hybrid_pk_hex"].as_str().unwrap()).as_slice());
    let wk_hpk = TaggedPublicKey {
        suite: SignatureSuite::HybridEd25519MlDsa65,
        bytes: wk_hybrid.public_key().to_vec(),
    };
    let pre_hsig = TaggedSignature {
        suite: SignatureSuite::HybridEd25519MlDsa65,
        bytes: unhex(k1["wrapped_hybrid_sig_hex"].as_str().unwrap()),
    };
    assert!(CompositeSuiteVerifier
        .verify(&wk_hpk, b"wrapped-hybrid-msg", &pre_hsig)
        .unwrap());

    // 2. HybridReceiveKeypair + 0KKE v1 SealedKeyEnvelope sealed by fips203
    let kem_kp = HybridReceiveKeypair::derive_from_seed(&master_seed);
    assert_eq!(
        kem_kp.public_key().encode(),
        unhex(k1["kem_pk_encoded_hex"].as_str().unwrap()),
        "derived hybrid KEM public key must match fips203 byte-for-byte"
    );
    let env = SealedKeyEnvelope::from_bytes(&unhex(k1["kem_envelope_bytes_hex"].as_str().unwrap()))
        .expect("decode pre-swap 0KKE v1 envelope");
    let opened = env
        .open(&kem_kp, b"conv:fixture-v1")
        .expect("open pre-swap fips203 hybrid envelope under libcrux");
    assert_eq!(opened.as_slice(), b"epoch-secret-32-bytes-0123456789");

    // 3. UpgradeSigningKey + CryptoUpgradeFact signed by fips204
    let rot_mldsa = derive_upgrade_key(&master_seed, 1, SignatureSuite::MlDsa65).unwrap();
    let new_op =
        derive_operating_upgrade_key(&master_seed, 1, SignatureSuite::HybridEd25519MlDsa65)
            .unwrap();
    assert_eq!(
        rot_mldsa.public_key().encode(),
        unhex(k1["rot_mldsa_pk_hex"].as_str().unwrap()),
        "derived ML-DSA-65 rotation key must match fips204 byte-for-byte"
    );
    assert_eq!(
        new_op.public_key().encode(),
        unhex(k1["new_op_hybrid_pk_hex"].as_str().unwrap()),
        "derived Hybrid operating key must match fips204 byte-for-byte"
    );
    let upgrade_fact = CryptoUpgradeFact::decode(&unhex(
        k1["upgrade_fact_bytes_hex"].as_str().unwrap(),
    ))
    .expect("decode pre-swap CryptoUpgradeFact");
    assert!(CompositeSuiteVerifier
        .verify(
            &upgrade_fact.revealed_rotation_key,
            &upgrade_fact.signed_bytes(),
            &upgrade_fact.signature,
        )
        .unwrap());

    // 4. SuiteDeviceCertificate signed under HybridEd25519MlDsa65 by fips204
    let suite_cert = SuiteDeviceCertificate::decode(&unhex(
        k1["suite_cert_bytes_hex"].as_str().unwrap(),
    ))
    .expect("decode pre-swap SuiteDeviceCertificate");
    assert!(CompositeSuiteVerifier
        .verify(
            &suite_cert.issuer_key,
            &suite_cert.signing_bytes(),
            &suite_cert.signature,
        )
        .unwrap());
}

#[test]
fn nist_acvp_ml_kem_768_kats_and_invalid_ek_refusal() {
    let f = load_fixtures();

    // ACVP ML-KEM-768 keyGen tcId 26
    let kg = &f["acvp_ml_kem_768_keygen"];
    let mut dz = [0u8; 64];
    dz[..32].copy_from_slice(&unhex(kg["d"].as_str().unwrap()));
    dz[32..].copy_from_slice(&unhex(kg["z"].as_str().unwrap()));
    let kp = mlkem768::generate_key_pair(dz);
    assert_eq!(kp.pk().as_slice(), unhex(kg["ek"].as_str().unwrap()).as_slice());
    assert_eq!(kp.sk().as_slice(), unhex(kg["dk"].as_str().unwrap()).as_slice());

    // ACVP ML-KEM-768 encapsulation tcId 26
    let enc = &f["acvp_ml_kem_768_encap"];
    let ek_arr: [u8; 1184] = unhex(enc["ek"].as_str().unwrap()).try_into().unwrap();
    let m: [u8; 32] = unhex(enc["m"].as_str().unwrap()).try_into().unwrap();
    let pk = mlkem768::MlKem768PublicKey::from(ek_arr);
    assert!(mlkem768::validate_public_key(&pk));
    let (ct, k) = mlkem768::encapsulate(&pk, m);
    assert_eq!(ct.as_ref(), unhex(enc["c"].as_str().unwrap()).as_slice());
    assert_eq!(k.as_slice(), unhex(enc["k"].as_str().unwrap()).as_slice());

    // ACVP ML-KEM-768 encapsulationKeyCheck invalid-modulus ek tcId 136 (PQ2 red)
    let bad_ek = unhex(f["acvp_ml_kem_768_invalid_ek"]["ek"].as_str().unwrap());
    let mut bad_hybrid_pk = Vec::with_capacity(32 + 1184);
    bad_hybrid_pk.extend_from_slice(&[0x09u8; 32]); // valid X25519 basepoint
    bad_hybrid_pk.extend_from_slice(&bad_ek);
    let tagged_bad = TaggedKemPublicKey {
        suite: KemSuite::X25519MlKem768,
        bytes: bad_hybrid_pk,
    };
    assert!(
        matches!(
            SealedKeyEnvelope::seal(&tagged_bad, b"secret", b"aad"),
            Err(HybridKemError::MalformedKey)
        ),
        "invalid ML-KEM-768 modulus key MUST be refused with HybridKemError::MalformedKey"
    );

    // FIPS 203 implicit rejection matches fips203 byte-for-byte (PQ2)
    let rej = &f["fips203_implicit_rejection_seed42"];
    let mut dz42 = [0u8; 64];
    dz42[..32].copy_from_slice(&unhex(rej["d_hex"].as_str().unwrap()));
    dz42[32..].copy_from_slice(&unhex(rej["z_hex"].as_str().unwrap()));
    let kp42 = mlkem768::generate_key_pair(dz42);
    assert_eq!(
        hex::encode(Sha256::digest(kp42.pk())),
        rej["ek_sha256"].as_str().unwrap()
    );
    let m42: [u8; 32] = unhex(rej["m_hex"].as_str().unwrap()).try_into().unwrap();
    let (ct42, ss42) = mlkem768::encapsulate(kp42.public_key(), m42);
    assert_eq!(
        hex::encode(Sha256::digest(ct42.as_ref())),
        rej["ct_sha256"].as_str().unwrap()
    );
    assert_eq!(hex::encode(ss42), rej["ss_hex"].as_str().unwrap());

    let mut tampered: [u8; 1088] = ct42.as_ref().try_into().unwrap();
    tampered[0] ^= 0x80;
    tampered[500] ^= 0x01;
    let rej_ss = mlkem768::decapsulate(
        kp42.private_key(),
        &mlkem768::MlKem768Ciphertext::from(tampered),
    );
    assert_eq!(
        hex::encode(rej_ss),
        rej["tampered_rej_ss_hex"].as_str().unwrap(),
        "implicit rejection secret must match fips203 byte-for-byte"
    );
    assert_ne!(rej_ss, ss42);
}

#[test]
fn nist_acvp_and_wycheproof_ml_dsa_65_strict_verification() {
    let f = load_fixtures();

    // ACVP ML-DSA-65 keyGen tcId 26
    let kg = &f["acvp_ml_dsa_65_keygen"];
    let seed: [u8; 32] = unhex(kg["seed"].as_str().unwrap()).try_into().unwrap();
    let kp = ml_dsa_65::generate_key_pair(seed);
    assert_eq!(
        kp.verification_key.as_slice(),
        unhex(kg["pk"].as_str().unwrap()).as_slice()
    );
    assert_eq!(
        kp.signing_key.as_slice(),
        unhex(kg["sk"].as_str().unwrap()).as_slice()
    );

    // Golden deterministic fips204 cross-check vector (seed 0x45, rnd 0x11, context &[])
    let g = &f["fips204_golden_seed45"];
    let g_seed: [u8; 32] = unhex(g["seed_hex"].as_str().unwrap()).try_into().unwrap();
    let g_rnd: [u8; 32] = unhex(g["rnd_hex"].as_str().unwrap()).try_into().unwrap();
    let g_msg = g["msg"].as_str().unwrap().as_bytes();
    let g_kp = ml_dsa_65::generate_key_pair(g_seed);
    assert_eq!(
        hex::encode(Sha256::digest(g_kp.verification_key.as_slice())),
        g["vk_sha256"].as_str().unwrap()
    );
    let g_sig = ml_dsa_65::sign(&g_kp.signing_key, g_msg, &[], g_rnd).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(g_sig.as_slice())),
        g["sig_sha256"].as_str().unwrap()
    );

    // Wycheproof ML-DSA-65 vectors through CompositeSuiteVerifier (PQ5)
    let wp = f["wycheproof_ml_dsa_65"].as_object().unwrap();
    for (name, v) in wp {
        let pk = TaggedPublicKey {
            suite: SignatureSuite::MlDsa65,
            bytes: unhex(v["pk"].as_str().unwrap()),
        };
        let msg = unhex(v["msg"].as_str().unwrap());
        let sig = TaggedSignature {
            suite: SignatureSuite::MlDsa65,
            bytes: unhex(v["sig"].as_str().unwrap()),
        };
        let want = v["result"].as_str().unwrap() == "valid";
        let got = CompositeSuiteVerifier.verify(&pk, &msg, &sig).unwrap();
        assert_eq!(got, want, "Wycheproof vector {name}: got {got}, want {want}");
    }

    // Explicit malformed hint encodings (overflow > omega=55 & non-monotonic, RUSTSEC-2026-0076)
    let g_pk = TaggedPublicKey {
        suite: SignatureSuite::MlDsa65,
        bytes: g_kp.verification_key.as_slice().to_vec(),
    };
    let mut bad_hint_overflow = g_sig.as_slice().to_vec();
    let sig_len = ml_dsa_65::MLDSA65Signature::len();
    bad_hint_overflow[sig_len - 1] = 200;
    assert!(!CompositeSuiteVerifier
        .verify(
            &g_pk,
            g_msg,
            &TaggedSignature { suite: SignatureSuite::MlDsa65, bytes: bad_hint_overflow },
        )
        .unwrap());

    let mut bad_hint_non_monotonic = g_sig.as_slice().to_vec();
    let h_start = sig_len - (55 + 6);
    bad_hint_non_monotonic[h_start] = 5;
    bad_hint_non_monotonic[h_start + 1] = 3;
    bad_hint_non_monotonic[sig_len - 6] = 2;
    assert!(!CompositeSuiteVerifier
        .verify(
            &g_pk,
            g_msg,
            &TaggedSignature { suite: SignatureSuite::MlDsa65, bytes: bad_hint_non_monotonic },
        )
        .unwrap());
}

#[test]
fn secret_types_redact_debug_output_and_drop_zeroize() {
    // PQ6/PQ7: verify MlKem768PrivateKey has an active Drop impl under default-features = false.
    assert!(
        core::mem::needs_drop::<mlkem768::MlKem768PrivateKey>(),
        "libcrux MlKem768PrivateKey must implement Drop zeroization under default-features = false"
    );

    let seed = [0xA5u8; 64];
    let kem_kp = HybridReceiveKeypair::derive_from_seed(&seed);
    let kem_dbg = format!("{kem_kp:?}");
    assert_eq!(
        kem_dbg.matches("<redacted>").count(),
        3,
        "HybridReceiveKeypair Debug must redact all 3 secret fields: {kem_dbg}"
    );
    assert!(kem_dbg.contains(r#"x25519_secret: "<redacted>""#));
    assert!(kem_dbg.contains(r#"ml_kem_d: "<redacted>""#));
    assert!(kem_dbg.contains(r#"ml_kem_z: "<redacted>""#));

    let up_mldsa = derive_upgrade_key(&seed, 1, SignatureSuite::MlDsa65).unwrap();
    assert_eq!(format!("{up_mldsa:?}"), "UpgradeSigningKey { suite: MlDsa65, .. }");

    let up_hybrid = derive_upgrade_key(&seed, 1, SignatureSuite::HybridEd25519MlDsa65).unwrap();
    assert_eq!(format!("{up_hybrid:?}"), "UpgradeSigningKey { suite: HybridEd25519MlDsa65, .. }");

    let wk_mldsa = WrappedSigningKey::wrap_seed(SignatureSuite::MlDsa65, &[0x5Au8; 32], "pw").unwrap();
    let uw_mldsa = wk_mldsa.unwrap("pw").unwrap();
    let uw_mldsa_dbg = format!("{uw_mldsa:?}");
    assert!(uw_mldsa_dbg.contains(r#"secret_seed: "<redacted>""#), "got: {uw_mldsa_dbg}");
    assert!(!uw_mldsa_dbg.contains("90, 90, 90"));

    let wk_hybrid = WrappedSigningKey::wrap_seed(SignatureSuite::HybridEd25519MlDsa65, &[0x5Au8; 64], "pw").unwrap();
    let uw_hybrid = wk_hybrid.unwrap("pw").unwrap();
    let uw_hybrid_dbg = format!("{uw_hybrid:?}");
    assert!(uw_hybrid_dbg.contains(r#"secret_seed: "<redacted>""#), "got: {uw_hybrid_dbg}");
    assert!(!uw_hybrid_dbg.contains("90, 90, 90"));
}
