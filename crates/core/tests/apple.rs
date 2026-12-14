//! Sign in with Apple verification over offline vectors and the HTTP transport boundary.
#![cfg(feature = "apple")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel_rust_oidc_core::apple::{
    AppleIdentity, AppleIdentityPolicy, AppleIdentityVerifier, NonceCheck, verify_identity_token,
};
use laravel_rust_oidc_core::{
    HttpFuture, HttpMethod, HttpRequest, HttpResponse, HttpTransport, JwkSet, OidcError,
};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};

const NOW: u64 = 1200;
const AUD: &str = "com.example.ios";
const ISSUER: &str = "https://appleid.apple.com";
const SHA256_HEX_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn good<T, E: std::fmt::Debug>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|err| panic!("test setup or verification failed: {err:?}"))
}

fn policy() -> AppleIdentityPolicy {
    good(AppleIdentityPolicy::new(["com.example.web", AUD]))
}

fn claims() -> Value {
    json!({"iss": ISSUER, "aud": AUD, "sub": "synthetic-subject", "iat": 1000, "exp": 1500})
}

struct TestKey(EcdsaKeyPair);

impl TestKey {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let der = good(EcdsaKeyPair::generate_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &rng,
        ));
        Self(good(EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            der.as_ref(),
            &rng,
        )))
    }

    fn set(&self) -> JwkSet {
        let point = self.0.public_key().as_ref();
        good(JwkSet::from_json_bytes(&good(serde_json::to_vec(
            &json!({"keys": [{
                "kty": "EC", "crv": "P-256", "kid": "ec-test", "use": "sig", "alg": "ES256",
                "x": URL_SAFE_NO_PAD.encode(&point[1..33]), "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
            }]}),
        ))))
    }

    fn sign(&self, claims: &Value) -> String {
        self.sign_raw(
            r#"{"alg":"ES256","kid":"ec-test","typ":"JWT"}"#,
            &claims.to_string(),
        )
    }

    fn sign_raw(&self, header: &str, body: &str) -> String {
        let message = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(body)
        );
        let sig = good(self.0.sign(&SystemRandom::new(), message.as_bytes()));
        format!("{message}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }
}

fn rsa_vector() -> (String, JwkSet) {
    // Synthetic token signed with OpenSSL using a throwaway RSA-2048 key.
    let doc: Value = good(serde_json::from_str(include_str!(
        "fixtures/apple_rsa_vector.json"
    )));
    let jwks = good(serde_json::from_value(doc["jwks"].clone()));
    (doc["token"].as_str().unwrap_or_default().to_owned(), jwks)
}

#[test]
fn verifies_rs256_string_booleans_and_es256_native_booleans() {
    let (token, set) = rsa_vector();
    let identity = good(verify_identity_token(&token, &set, &policy(), None, NOW));
    assert_eq!(identity.email_verified, Some(true));
    assert_eq!(identity.is_private_email, Some(false));
    assert_eq!(identity.email, None);
    assert_eq!(identity.nonce_supported, None);

    let ec = TestKey::new();
    let mut claims = claims();
    claims["email_verified"] = json!(false);
    claims["is_private_email"] = json!(true);
    claims["email"] = json!("synthetic@example.com");
    claims["real_user_status"] = json!(2);
    claims["auth_time"] = json!(990);
    claims["nonce_supported"] = json!(true);
    let identity = good(verify_identity_token(
        &ec.sign(&claims),
        &ec.set(),
        &policy(),
        None,
        NOW,
    ));
    assert_eq!(identity.sub, "synthetic-subject");
    assert_eq!(identity.aud, AUD);
    assert_eq!(identity.iat, 1000);
    assert_eq!(identity.exp, 1500);
    assert_eq!(identity.email.as_deref(), Some("synthetic@example.com"));
    assert_eq!(identity.email_verified, Some(false));
    assert_eq!(identity.is_private_email, Some(true));
    assert_eq!(identity.real_user_status, Some(2));
    assert_eq!(identity.auth_time, Some(990));
    assert_eq!(identity.nonce_supported, Some(true));
}

#[test]
fn rejects_bad_issuer_audience_subject_and_optional_claim_types() {
    let key = TestKey::new();
    let jwks = key.set();
    for (field, invalid) in [
        ("iss", json!("https://appleid.apple.com/")),
        ("aud", json!("Com.example.ios")),
        ("aud", json!([AUD, "untrusted"])),
        ("sub", json!("")),
        ("sub", json!(1)),
        ("email", json!(false)),
        ("email_verified", json!("TRUE")),
        ("email_verified", Value::Null),
        ("is_private_email", json!(1)),
        ("real_user_status", json!(3)),
        ("real_user_status", json!(-1)),
        ("auth_time", json!(-1)),
        ("nonce_supported", json!("false")),
    ] {
        let mut claims = claims();
        claims[field] = invalid;
        assert!(
            matches!(
                verify_identity_token(&key.sign(&claims), &jwks, &policy(), None, NOW),
                Err(OidcError::InvalidClaims(_))
            ),
            "accepted invalid {field}"
        );
    }
    assert!(AppleIdentityPolicy::new(Vec::<String>::new()).is_err());
    assert!(AppleIdentityPolicy::new([AUD, ""]).is_err());
    assert!(policy().with_clock_skew(Duration::from_secs(300)).is_ok());
    assert!(policy().with_clock_skew(Duration::from_secs(301)).is_err());
}

#[test]
fn requires_timestamps_and_checks_clock_boundaries() {
    let key = TestKey::new();
    let jwks = key.set();
    let verify = |claims: &Value| verify_identity_token(&key.sign(claims), &jwks, &policy(), None, NOW);
    let mut token_claims = claims();
    token_claims["exp"] = json!(NOW - 60);
    assert!(matches!(verify(&token_claims), Err(OidcError::TokenExpired)));
    token_claims["exp"] = json!(NOW - 59);
    assert!(verify(&token_claims).is_ok());

    token_claims = claims();
    token_claims["iat"] = json!(NOW + 61);
    assert!(matches!(
        verify(&token_claims),
        Err(OidcError::InvalidIssuedAt(_))
    ));
    token_claims["iat"] = json!(NOW + 60);
    assert!(verify(&token_claims).is_ok());

    token_claims["nbf"] = json!(NOW + 61);
    assert!(matches!(verify(&token_claims), Err(OidcError::TokenNotYetValid)));
    for field in ["exp", "iat"] {
        let mut token_claims = claims();
        let Value::Object(ref mut fields) = token_claims else {
            panic!("test claims");
        };
        fields.remove(field);
        assert!(matches!(verify(&token_claims), Err(OidcError::InvalidClaims(_))));
    }
    token_claims = claims();
    token_claims["exp"] = json!(NOW);
    let no_skew = good(policy().with_clock_skew(Duration::ZERO));
    assert!(matches!(
        verify_identity_token(&key.sign(&token_claims), &jwks, &no_skew, None, NOW),
        Err(OidcError::TokenExpired)
    ));
}

#[test]
fn verifies_exact_and_hashed_nonces_and_requires_claim_even_when_nonce_unsupported() {
    let key = TestKey::new();
    let jwks = key.set();
    let verify =
        |claims: &Value, nonce| verify_identity_token(&key.sign(claims), &jwks, &policy(), Some(nonce), NOW);
    let mut claims = claims();
    claims["nonce_supported"] = json!(false);
    for nonce in [NonceCheck::Exact("abc"), NonceCheck::Sha256Hex("abc")] {
        assert!(matches!(verify(&claims, nonce), Err(OidcError::InvalidNonce)));
    }
    claims["nonce"] = json!("abc");
    assert!(verify(&claims, NonceCheck::Exact("abc")).is_ok());
    assert!(matches!(
        verify(&claims, NonceCheck::Exact("abd")),
        Err(OidcError::InvalidNonce)
    ));
    assert!(matches!(
        verify(&claims, NonceCheck::Sha256Hex("abc")),
        Err(OidcError::InvalidNonce)
    ));
    claims["nonce"] = json!(SHA256_HEX_ABC);
    assert!(verify(&claims, NonceCheck::Sha256Hex("abc")).is_ok());
    assert!(matches!(
        verify(&claims, NonceCheck::Sha256Hex("abd")),
        Err(OidcError::InvalidNonce)
    ));
    claims["nonce"] = json!(SHA256_HEX_ABC.to_ascii_uppercase());
    assert!(matches!(
        verify(&claims, NonceCheck::Sha256Hex("abc")),
        Err(OidcError::InvalidNonce)
    ));
    claims["nonce"] = json!("");
    assert!(matches!(
        verify(&claims, NonceCheck::Exact("")),
        Err(OidcError::InvalidNonce)
    ));
}

#[test]
fn rejects_bad_signature_wrong_key_id_key_use_and_algorithm_mismatch() {
    let key = TestKey::new();
    let mut jwks = key.set();
    let token = key.sign(&claims());
    let verify = |token: &str, jwks: &JwkSet| verify_identity_token(token, jwks, &policy(), None, NOW);
    assert!(matches!(
        verify(&token, &TestKey::new().set()),
        Err(OidcError::InvalidSignature(_))
    ));

    jwks.keys[0].kid = Some("other".to_owned());
    assert!(matches!(verify(&token, &jwks), Err(OidcError::UnknownKeyId(_))));
    jwks.keys[0].kid = None;
    assert!(matches!(verify(&token, &jwks), Err(OidcError::UnknownKeyId(_))));

    jwks = key.set();
    jwks.keys[0].key_use = Some("enc".to_owned());
    assert!(verify(&token, &jwks).is_err());
    jwks = key.set();
    jwks.keys[0].alg = Some("RS256".to_owned());
    assert!(verify(&token, &jwks).is_err());
}

#[test]
fn rejects_algorithm_confusion_and_malformed_jose() {
    let key = TestKey::new();
    let jwks = key.set();
    let check = |header: &str, body: &str| {
        let token = key.sign_raw(header, body);
        verify_identity_token(&token, &jwks, &policy(), None, NOW)
    };
    let body = claims().to_string();
    for alg in ["none", "HS256"] {
        let header = json!({"alg": alg, "kid": "ec-test"}).to_string();
        assert!(matches!(
            check(&header, &body),
            Err(OidcError::DisallowedAlgorithm(_))
        ));
    }
    assert!(matches!(
        check(r#"{"alg":"PS256","kid":"ec-test"}"#, &body),
        Err(OidcError::AlgorithmNotAllowed { .. })
    ));
    for header in [
        r#"{"alg":"ES256","kid":"ec-test","kid":"other"}"#,
        r#"{"alg":"ES256"}"#,
        r#"{"alg":"ES256","kid":null}"#,
        r#"{"alg":"ES256","kid":"ec-test","typ":"at+jwt"}"#,
        r#"{"alg":"ES256","kid":"ec-test","b64":false}"#,
        r#"{"alg":"ES256","kid":"ec-test","crit":[]}"#,
        r#"{"alg":"ES256","kid":"ec-test","jku":"http://127.0.0.1/"}"#,
    ] {
        assert!(check(header, &body).is_err(), "accepted invalid header {header}");
    }

    let duplicate = format!("{},\"sub\":\"different\"}}", body.trim_end_matches('}'));
    assert!(check(r#"{"alg":"ES256","kid":"ec-test"}"#, &duplicate).is_err());
    let nested = format!(
        "{},\"nested\":{}0{}}}",
        body.trim_end_matches('}'),
        "[".repeat(130),
        "]".repeat(130)
    );
    assert!(check(r#"{"alg":"ES256","kid":"ec-test"}"#, &nested).is_err());
    assert!(matches!(
        verify_identity_token(&"a".repeat(65537), &jwks, &policy(), None, NOW),
        Err(OidcError::TokenTooLarge { .. })
    ));
}

struct Transport<'a> {
    requests: &'a AtomicUsize,
    status: u16,
    body: Vec<u8>,
}

impl HttpTransport for Transport<'_> {
    fn send<'a>(&'a self, request: HttpRequest) -> HttpFuture<'a> {
        Box::pin(async move {
            assert_eq!(request.url.as_str(), "https://appleid.apple.com/auth/keys");
            assert!(matches!(request.method, HttpMethod::Get));
            assert!(request.body.is_none());
            self.requests.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok(HttpResponse {
                status: self.status,
                headers: vec![],
                body: self.body.clone(),
            })
        })
    }
}

#[tokio::test]
async fn verifies_via_pinned_transport_and_reuses_one_fetch_across_requests() {
    let (token, _) = rsa_vector();
    let raw: Value = good(serde_json::from_str(include_str!(
        "fixtures/apple_rsa_vector.json"
    )));
    let requests = AtomicUsize::new(0);
    let verifier = good(AppleIdentityVerifier::with_transport(
        policy(),
        Transport {
            requests: &requests,
            status: 200,
            body: good(serde_json::to_vec(&raw["jwks"])),
        },
    ));
    let (one, two) = tokio::join!(
        verifier.verify_at(&token, None, NOW),
        verifier.verify_at(&token, None, NOW)
    );
    assert_eq!(good(one), good(two));

    let fake = TestKey::new().sign(&claims());
    let (one, two) = tokio::join!(
        verifier.verify_at(&fake, None, NOW),
        verifier.verify_at(&fake, None, NOW)
    );
    for result in [one, two] {
        assert!(matches!(result, Err(OidcError::UnknownKeyId(_))));
    }
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn rejects_redirects_and_duplicate_or_oversized_jwks_with_failure_cooldown() {
    let (token, _) = rsa_vector();
    for (status, body) in [
        (302, Vec::new()),
        (200, br#"{"keys":[],"keys":[]}"#.to_vec()),
        (200, vec![b' '; 1024 * 1024 + 1]),
    ] {
        let requests = AtomicUsize::new(0);
        let verifier = good(AppleIdentityVerifier::with_transport(
            policy(),
            Transport {
                requests: &requests,
                status,
                body,
            },
        ));
        for _ in 0..2 {
            assert!(verifier.verify_at(&token, None, NOW).await.is_err());
        }
        assert_eq!(requests.load(Ordering::SeqCst), 1);
    }
}

fn _assert_future_is_send<'a>(
    verifier: &'a AppleIdentityVerifier,
    token: &'a str,
) -> impl Future<Output = Result<AppleIdentity, OidcError>> + Send {
    verifier.verify(token, None)
}
