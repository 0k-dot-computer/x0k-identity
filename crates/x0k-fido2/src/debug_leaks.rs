//! The Debug of every type here that holds a secret prints no byte of it.

use crate::approval::CredentialRequest;
use crate::unlock::Fido2UnlockResult;

/// Every rendering of `secret` a Debug impl could leak, whole or in part:
/// the raw text, upper and lower hex, base64, and the decimal byte list a
/// derived `Debug` prints for a `Vec<u8>` (compact or `{:#?}`), over the
/// whole secret and every four-byte window of it.
fn leaked_renderings(rendered: &str, secret: &[u8]) -> Vec<String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let unspaced: String = rendered.chars().filter(|c| !c.is_whitespace()).collect();
    let decimal = |bytes: &[u8]| bytes.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    let mut text_probes = vec![
        String::from_utf8_lossy(secret).into_owned(),
        hex::encode(secret),
        hex::encode_upper(secret),
        STANDARD.encode(secret),
    ];
    let mut decimal_probes = vec![decimal(secret)];
    for window in secret.windows(4) {
        text_probes.push(String::from_utf8_lossy(window).into_owned());
        text_probes.push(hex::encode(window));
        text_probes.push(hex::encode_upper(window));
        decimal_probes.push(decimal(window));
    }
    let text_leaks = text_probes.into_iter().filter(|probe| rendered.contains(probe.as_str()));
    let decimal_leaks = decimal_probes.into_iter().filter(|probe| unspaced.contains(probe.as_str()));
    text_leaks.chain(decimal_leaks).collect()
}

/// `CredentialRequest`'s Debug says a PIN was given and prints no digit of
/// it, in any encoding.
#[test]
fn credential_request_debug_prints_no_pin_byte() {
    let pin = "73915824";
    let request = CredentialRequest {
        rp_id: "x0k.approval",
        client_data: b"challenge",
        user_id: &[9; 16],
        exclude: &[],
        pin: Some(pin),
    };
    for rendered in [format!("{request:?}"), format!("{request:#?}")] {
        let leaks = leaked_renderings(&rendered, pin.as_bytes());
        assert!(leaks.is_empty(), "Debug leaked {leaks:?} in {rendered}");
        assert!(rendered.contains("Pin(..)"), "{rendered}");
        assert!(rendered.contains("x0k.approval"), "{rendered}");
    }
}

/// `Fido2UnlockResult`'s Debug names the type and no byte of the seed phrase
/// or the iroh secret key, in any encoding.
#[test]
fn unlock_result_debug_prints_no_secret_byte() {
    let seed_phrase = "zebra quarry violin harbor mosquito lantern";
    let iroh_secret_key = b"Heron-7?kd2-iroh-secret-no-logs!".to_vec();
    let result = Fido2UnlockResult { seed_phrase: seed_phrase.to_string(), iroh_secret_key: iroh_secret_key.clone() };
    let mut leaked = Vec::new();
    for rendered in [format!("{result:?}"), format!("{result:#?}")] {
        for secret in [seed_phrase.as_bytes(), &iroh_secret_key] {
            let leaks = leaked_renderings(&rendered, secret);
            if !leaks.is_empty() {
                leaked.push(format!("leaked {leaks:?} in {rendered}"));
            }
        }
        assert!(rendered.contains("Fido2UnlockResult"), "{rendered}");
    }
    assert!(leaked.is_empty(), "{leaked:#?}");
}
