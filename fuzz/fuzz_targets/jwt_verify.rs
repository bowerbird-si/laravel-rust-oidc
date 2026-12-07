//! Arbitrary compact JWS bytes against fixed RSA, EC (P-256, P-384) and Ed25519 keys.
//!
//! Invariants: never panics; never accepts a token unless it has exactly three non-empty
//! segments and a header `alg` that is pinned and not `none`/`HS*`; never accepts a token whose
//! header is replaced by `{"alg":"none"}`.

#![no_main]

use std::sync::OnceLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel_rust_oidc_core::{
    SigningAlgorithm, ValidationOptions, VerificationKey, verify_id_token, verify_jws_signature,
};
use libfuzzer_sys::fuzz_target;

const ALL: [SigningAlgorithm; 9] = [
    SigningAlgorithm::Rs256,
    SigningAlgorithm::Rs384,
    SigningAlgorithm::Rs512,
    SigningAlgorithm::Ps256,
    SigningAlgorithm::Ps384,
    SigningAlgorithm::Ps512,
    SigningAlgorithm::Es256,
    SigningAlgorithm::Es384,
    SigningAlgorithm::EdDsa,
];

fn keys() -> &'static [VerificationKey] {
    static KEYS: OnceLock<Vec<VerificationKey>> = OnceLock::new();
    KEYS.get_or_init(|| {
        let vectors: serde_json::Value = serde_json::from_str(include_str!(
            "../../crates/core/tests/fixtures/rsa_public_vectors.json"
        ))
        .unwrap_or_default();
        let mut keys = Vec::new();
        if let Some(pem) = vectors.get("spki_pem").and_then(serde_json::Value::as_str)
            && let Ok(key) = VerificationKey::from_pem(pem)
        {
            keys.push(key.with_kid("rsa-k1"));
        }
        // P-256 and P-384 base points and the RFC 8032 §7.1 test 1 Ed25519 key: valid public
        // keys whose private halves are irrelevant to a fuzzer.
        for jwk in [
            r#"{"kty":"EC","crv":"P-256","kid":"ec-256","x":"axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY","y":"T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}"#,
            r#"{"kty":"EC","crv":"P-384","kid":"ec-384","x":"qofKIr6LBTeOscce8yCtdG4dO2KLp5uYWfdB4IJUKjhVAvJdv1UpbDpUXjhydgq3","y":"NhfeSpYmLG9dnpi_kpLcKfj0Hb0omhR86doxE7XwuMAKYLHOHX6BnXpDHXyQ6g5f"}"#,
            r#"{"kty":"OKP","crv":"Ed25519","kid":"ed-1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
        ] {
            if let Ok(key) = VerificationKey::from_jwk_json(jwk) {
                keys.push(key);
            }
        }
        keys
    })
}

fn accepted_shape_is_sound(token: &str, allowed: &[SigningAlgorithm]) {
    let segments: Vec<&str> = token.split('.').collect();
    assert_eq!(segments.len(), 3, "accepted token must have three segments");
    assert!(
        segments.iter().all(|s| !s.is_empty()),
        "accepted token has an empty segment"
    );
    let header = URL_SAFE_NO_PAD.decode(segments[0]).unwrap_or_default();
    let header: serde_json::Value = serde_json::from_slice(&header).unwrap_or_default();
    let alg = header
        .get("alg")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    assert!(
        allowed.iter().any(|a| a.as_str() == alg),
        "accepted token with unpinned alg {alg:?}"
    );
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 16 * 1024 {
        return;
    }
    let (selector, rest) = data.split_first().map_or((0, data), |(s, r)| (*s, r));
    let allowed: Vec<SigningAlgorithm> = ALL
        .iter()
        .enumerate()
        .filter(|(i, _)| selector & (1 << (i % 8)) != 0)
        .map(|(_, a)| *a)
        .collect();
    let allowed = if allowed.is_empty() {
        vec![SigningAlgorithm::Rs256]
    } else {
        allowed
    };

    let token = String::from_utf8_lossy(rest);
    let _ = SigningAlgorithm::parse_jws_alg(&token);

    if verify_jws_signature(&token, keys(), &allowed, 64 * 1024).is_ok() {
        accepted_shape_is_sound(&token, &allowed);
    }

    let mut options = ValidationOptions::new("https://idp.example.com", "client-app");
    options.allowed_algorithms = allowed.clone();
    options.expected_nonce = Some("n".to_owned());
    options.access_token = Some("access".to_owned());
    options.now_unix_secs = Some(1_700_000_000);
    if verify_id_token(&token, keys(), &options).is_ok() {
        accepted_shape_is_sound(&token, &allowed);
    }

    // Wrap the input as payload and signature under an `alg: none` header: always rejected.
    let half = rest.len() / 2;
    for header in [
        r#"{"alg":"none"}"#,
        r#"{"alg":"NONE","kid":"ed-1"}"#,
        r#"{"alg":"HS256"}"#,
    ] {
        let forged = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(&rest[..half]),
            URL_SAFE_NO_PAD.encode(&rest[half..])
        );
        assert!(verify_jws_signature(&forged, keys(), &ALL, 64 * 1024).is_err());
        let mut all_options = options.clone();
        all_options.allowed_algorithms = ALL.to_vec();
        assert!(verify_id_token(&forged, keys(), &all_options).is_err());
    }
});
