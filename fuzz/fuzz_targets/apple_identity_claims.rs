//! Sign each mutated payload with a synthetic RS256 fixture to reach claim validation.

#![no_main]

use std::sync::LazyLock;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel_rust_oidc_core::apple::{AppleIdentityPolicy, AppleJwks, NonceCheck};
use libfuzzer_sys::fuzz_target;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde_json::Value;

const AUD: &str = "com.example.ios";
const NONCE: &str = "synthetic-challenge";

static KEY: LazyLock<RsaKeyPair> = LazyLock::new(|| {
    RsaKeyPair::from_der(include_bytes!(
        "../../crates/core/tests/fixtures/apple_test_rsa.der"
    ))
    .expect("synthetic RSA signing fixture")
});
static JWKS: LazyLock<AppleJwks> = LazyLock::new(|| {
    AppleJwks::from_json_bytes(include_bytes!(
        "../../crates/core/tests/fixtures/apple_test_jwks.json"
    ))
    .expect("synthetic RSA JWKS fixture")
});
static POLICY: LazyLock<AppleIdentityPolicy> =
    LazyLock::new(|| AppleIdentityPolicy::new([AUD]).expect("test audience is valid"));

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 4096 {
        return;
    }
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","kid":"synthetic-rsa"}"#),
        URL_SAFE_NO_PAD.encode(data),
    );
    let mut signature = vec![0; KEY.public().modulus_len()];
    KEY.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .expect("sign fuzzed claims with synthetic RSA key");
    let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature));

    if let Ok(identity) = JWKS.verify_at(&token, &POLICY, Some(NonceCheck::Exact(NONCE)), 1200) {
        let claims: Value = serde_json::from_slice(data).expect("accepted claims must be JSON");
        assert_eq!(claims["iss"], "https://appleid.apple.com");
        assert_eq!(claims["nonce"], NONCE);
        match &claims["aud"] {
            Value::String(aud) => assert_eq!(aud, AUD),
            Value::Array(audiences) => {
                assert!(!audiences.is_empty());
                assert!(audiences.iter().all(|aud| aud.as_str() == Some(AUD)));
            }
            _ => panic!("accepted an invalid audience type"),
        }
        assert_eq!(identity.aud, AUD);
        assert!(!identity.sub.trim().is_empty());
    }
});
