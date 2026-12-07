//! Comprehensive cryptographic, protocol, and security-invariant tests for `laravel-rust-oidc-core`.

#![forbid(unsafe_code)]

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel_rust_oidc_core::{
    AuthorizationState, HttpFuture, HttpRequest, HttpResponse, HttpTransport, JwkSet, LogoutParams,
    MAX_JWKS_KEYS, OidcClient, OidcClientConfig, OidcDiscovery, OidcError, OidcTokens, OidcUser,
    SigningAlgorithm, TokenEndpointAuthMethod, ValidationOptions, VerificationKey, build_logout_url,
    compute_at_hash, pkce_s256_challenge, validate_endpoint_url, verify_id_token, verify_state,
};
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair,
};
use serde_json::{Value, json};

const NOW: i64 = 1_700_000_100;

fn load_rsa_vectors() -> Value {
    let raw = include_str!("fixtures/rsa_public_vectors.json");
    serde_json::from_str(raw).unwrap_or_else(|e| panic!("invalid rsa_public_vectors.json: {e}"))
}

fn sign_ed25519(kp: &Ed25519KeyPair, header: Value, payload: Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(header.to_string());
    let p = URL_SAFE_NO_PAD.encode(payload.to_string());
    let input = format!("{h}.{p}");
    let sig = URL_SAFE_NO_PAD.encode(kp.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

fn ed25519_jwk(kp: &Ed25519KeyPair, kid: &str) -> Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "use": "sig",
        "alg": "EdDSA",
        "x": URL_SAFE_NO_PAD.encode(kp.public_key().as_ref())
    })
}

fn generate_ed25519() -> Ed25519KeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .unwrap_or_else(|_| panic!("failed to generate Ed25519 test key"));
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap_or_else(|_| panic!("failed to load Ed25519 test key"))
}

fn base_claims() -> Value {
    json!({
        "iss": "https://idp.example.com",
        "sub": "user-42",
        "aud": "client-app",
        "exp": NOW + 600,
        "iat": NOW - 10,
        "nonce": "nonce-abc-123"
    })
}

fn base_options(algs: Vec<SigningAlgorithm>) -> ValidationOptions {
    let mut opts = ValidationOptions::new("https://idp.example.com", "client-app");
    opts.allowed_algorithms = algs;
    opts.expected_nonce = Some("nonce-abc-123".to_owned());
    opts.now_unix_secs = Some(NOW);
    opts
}

#[test]
fn verifies_all_rsa_pkcs1_and_pss_algorithms_with_spki_pkcs1_and_x509_pem() {
    let vec = load_rsa_vectors();
    let spki = VerificationKey::from_pem(vec["spki_pem"].as_str().unwrap_or_default())
        .unwrap_or_else(|e| panic!("SPKI PEM parse failed: {e}"));
    let pkcs1 = VerificationKey::from_pem(vec["pkcs1_pem"].as_str().unwrap_or_default())
        .unwrap_or_else(|e| panic!("PKCS#1 PEM parse failed: {e}"));
    let cert = VerificationKey::from_pem(vec["cert_pem"].as_str().unwrap_or_default())
        .unwrap_or_else(|e| panic!("X.509 cert PEM parse failed: {e}"));

    let cases = [
        ("rs256", SigningAlgorithm::Rs256),
        ("rs384", SigningAlgorithm::Rs384),
        ("rs512", SigningAlgorithm::Rs512),
        ("ps256", SigningAlgorithm::Ps256),
        ("ps384", SigningAlgorithm::Ps384),
        ("ps512", SigningAlgorithm::Ps512),
    ];

    for (field, alg) in cases {
        let token = vec[field].as_str().unwrap_or_default();
        let mut opts = ValidationOptions::new("https://idp.example.com", "client-app");
        opts.allowed_algorithms = vec![alg];
        opts.expected_nonce = Some("rsa-nonce-1".to_owned());
        opts.now_unix_secs = Some(NOW);

        for key in [&spki, &pkcs1, &cert] {
            let verified = verify_id_token(token, std::slice::from_ref(key), &opts)
                .unwrap_or_else(|e| panic!("failed verifying {field}: {e}"));
            assert_eq!(verified.header.algorithm, alg);
            assert_eq!(verified.claims.sub, "rsa-user-1");
        }
    }
}

#[test]
fn verifies_es256_es384_and_eddsa() {
    let rng = SystemRandom::new();

    // ES256
    let p256_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .unwrap_or_else(|_| panic!("p256 keygen failed"));
    let p256_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, p256_pkcs8.as_ref(), &rng)
        .unwrap_or_else(|_| panic!("p256 load failed"));
    let p256_pub = p256_kp.public_key().as_ref();
    assert_eq!(p256_pub.len(), 65);
    let p256_jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "kid": "es256-1",
        "use": "sig",
        "alg": "ES256",
        "x": URL_SAFE_NO_PAD.encode(&p256_pub[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&p256_pub[33..65])
    });
    let p256_key = VerificationKey::from_jwk_json(&p256_jwk.to_string())
        .unwrap_or_else(|e| panic!("p256 jwk failed: {e}"));
    let es256_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(json!({"alg": "ES256", "kid": "es256-1"}).to_string()),
        URL_SAFE_NO_PAD.encode(base_claims().to_string())
    );
    let es256_sig = p256_kp
        .sign(&rng, es256_input.as_bytes())
        .unwrap_or_else(|_| panic!("es256 sign failed"));
    let es256_tok = format!("{es256_input}.{}", URL_SAFE_NO_PAD.encode(es256_sig.as_ref()));
    let verified = verify_id_token(
        &es256_tok,
        &[p256_key],
        &base_options(vec![SigningAlgorithm::Es256]),
    )
    .unwrap_or_else(|e| panic!("es256 verify failed: {e}"));
    assert_eq!(verified.header.algorithm, SigningAlgorithm::Es256);

    // ES384
    let p384_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
        .unwrap_or_else(|_| panic!("p384 keygen failed"));
    let p384_kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, p384_pkcs8.as_ref(), &rng)
        .unwrap_or_else(|_| panic!("p384 load failed"));
    let p384_pub = p384_kp.public_key().as_ref();
    assert_eq!(p384_pub.len(), 97);
    let p384_jwk = json!({
        "kty": "EC",
        "crv": "P-384",
        "kid": "es384-1",
        "use": "sig",
        "alg": "ES384",
        "x": URL_SAFE_NO_PAD.encode(&p384_pub[1..49]),
        "y": URL_SAFE_NO_PAD.encode(&p384_pub[49..97])
    });
    let p384_key = VerificationKey::from_jwk_json(&p384_jwk.to_string())
        .unwrap_or_else(|e| panic!("p384 jwk failed: {e}"));
    let es384_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(json!({"alg": "ES384", "kid": "es384-1"}).to_string()),
        URL_SAFE_NO_PAD.encode(base_claims().to_string())
    );
    let es384_sig = p384_kp
        .sign(&rng, es384_input.as_bytes())
        .unwrap_or_else(|_| panic!("es384 sign failed"));
    let es384_tok = format!("{es384_input}.{}", URL_SAFE_NO_PAD.encode(es384_sig.as_ref()));
    let verified = verify_id_token(
        &es384_tok,
        &[p384_key],
        &base_options(vec![SigningAlgorithm::Es384]),
    )
    .unwrap_or_else(|e| panic!("es384 verify failed: {e}"));
    assert_eq!(verified.header.algorithm, SigningAlgorithm::Es384);

    // EdDSA
    let ed_kp = generate_ed25519();
    let ed_key = VerificationKey::from_jwk_json(&ed25519_jwk(&ed_kp, "ed-1").to_string())
        .unwrap_or_else(|e| panic!("ed jwk failed: {e}"));
    let ed_tok = sign_ed25519(&ed_kp, json!({"alg": "EdDSA", "kid": "ed-1"}), base_claims());
    let verified = verify_id_token(&ed_tok, &[ed_key], &base_options(vec![SigningAlgorithm::EdDsa]))
        .unwrap_or_else(|e| panic!("eddsa verify failed: {e}"));
    assert_eq!(verified.header.algorithm, SigningAlgorithm::EdDsa);
}

#[test]
fn rejects_alg_none_all_cases_hs_key_confusion_unpinned_alg_crit_and_header_injection() {
    let vec = load_rsa_vectors();
    let rsa_pem = vec["spki_pem"].as_str().unwrap_or_default();
    let rsa_key = VerificationKey::from_pem(rsa_pem).unwrap_or_else(|e| panic!("{e}"));
    let ed_kp = generate_ed25519();
    let ed_key = VerificationKey::from_jwk_json(&ed25519_jwk(&ed_kp, "ed-1").to_string())
        .unwrap_or_else(|e| panic!("{e}"));

    // 1. alg: none (any case)
    for alg_none in ["none", "NONE", "NoNe"] {
        let h = URL_SAFE_NO_PAD.encode(json!({"alg": alg_none, "typ": "JWT"}).to_string());
        let p = URL_SAFE_NO_PAD.encode(base_claims().to_string());
        let tok = format!("{h}.{p}.sig");
        let err = verify_id_token(
            &tok,
            std::slice::from_ref(&rsa_key),
            &base_options(vec![SigningAlgorithm::Rs256]),
        );
        assert!(matches!(err, Err(OidcError::DisallowedAlgorithm(_))));
    }

    // 2. HS256 / HS384 / HS512 with RSA PEM public key as HMAC secret (key confusion!)
    for hs_alg in ["HS256", "HS384", "HS512", "hs256"] {
        let h = URL_SAFE_NO_PAD.encode(json!({"alg": hs_alg, "typ": "JWT"}).to_string());
        let p = URL_SAFE_NO_PAD.encode(base_claims().to_string());
        let input = format!("{h}.{p}");
        let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, rsa_pem.as_bytes());
        let tag = hmac::sign(&hmac_key, input.as_bytes());
        let tok = format!("{input}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()));
        let err = verify_id_token(
            &tok,
            std::slice::from_ref(&rsa_key),
            &base_options(vec![SigningAlgorithm::Rs256]),
        );
        assert!(matches!(err, Err(OidcError::DisallowedAlgorithm(_))));
    }

    // 3. Valid EdDSA signature rejected when client pins only RS256
    let ed_tok = sign_ed25519(&ed_kp, json!({"alg": "EdDSA", "kid": "ed-1"}), base_claims());
    let err = verify_id_token(
        &ed_tok,
        std::slice::from_ref(&ed_key),
        &base_options(vec![SigningAlgorithm::Rs256]),
    );
    assert!(matches!(err, Err(OidcError::AlgorithmNotAllowed { .. })));

    // 4. Unknown `crit` header (non-empty and empty) rejected
    for crit_val in [json!(["exp"]), json!([])] {
        let tok = sign_ed25519(
            &ed_kp,
            json!({"alg": "EdDSA", "kid": "ed-1", "crit": crit_val}),
            base_claims(),
        );
        let err = verify_id_token(
            &tok,
            std::slice::from_ref(&ed_key),
            &base_options(vec![SigningAlgorithm::EdDsa]),
        );
        assert!(matches!(err, Err(OidcError::UnsupportedCriticalHeader)));
    }

    // 5. Embedded key headers (`jwk`, `jku`, `x5u`) rejected
    for (param, val) in [
        ("jwk", ed25519_jwk(&ed_kp, "injected")),
        ("jku", json!("https://attacker.example.com/jwks.json")),
        ("x5u", json!("https://attacker.example.com/cert.pem")),
    ] {
        let mut hdr = json!({"alg": "EdDSA", "kid": "ed-1"});
        hdr[param] = val;
        let tok = sign_ed25519(&ed_kp, hdr, base_claims());
        let err = verify_id_token(
            &tok,
            std::slice::from_ref(&ed_key),
            &base_options(vec![SigningAlgorithm::EdDsa]),
        );
        assert!(
            matches!(err, Err(OidcError::DisallowedHeaderParameter(p)) if p == param),
            "expected DisallowedHeaderParameter({param}), got {err:?}"
        );
    }
}

#[test]
fn validates_all_id_token_claims_and_at_hash_and_token_size() {
    let ed_kp = generate_ed25519();
    let ed_key = VerificationKey::from_jwk_json(&ed25519_jwk(&ed_kp, "ed-1").to_string())
        .unwrap_or_else(|e| panic!("{e}"));
    let keys = [ed_key];
    let hdr = json!({"alg": "EdDSA", "kid": "ed-1"});

    // iss mismatch
    let mut c = base_claims();
    c["iss"] = json!("https://other.example.com");
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(matches!(
        verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])),
        Err(OidcError::InvalidClaims(_))
    ));

    // aud mismatch
    let mut c = base_claims();
    c["aud"] = json!("other-client");
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(matches!(
        verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])),
        Err(OidcError::InvalidClaims(_))
    ));

    // multi-aud WITHOUT azp rejected
    let mut c = base_claims();
    c["aud"] = json!(["client-app", "other-app"]);
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(matches!(
        verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])),
        Err(OidcError::InvalidClaims(_))
    ));

    // multi-aud WITH matching azp is rejected by default (single-audience default & untrusted extra aud)
    let mut c = base_claims();
    c["aud"] = json!(["client-app", "other-app"]);
    c["azp"] = json!("client-app");
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(matches!(
        verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])),
        Err(OidcError::InvalidClaims(_))
    ));
    // Even with `require_single_audience = false`, untrusted additional audiences are rejected.
    let mut multi_untrusted = base_options(vec![SigningAlgorithm::EdDsa]);
    multi_untrusted.require_single_audience = false;
    assert!(matches!(
        verify_id_token(&tok, &keys, &multi_untrusted),
        Err(OidcError::InvalidClaims(_))
    ));
    // Multi-aud succeeds only when `require_single_audience = false`, every extra audience is
    // explicitly listed in `trusted_audiences`, AND `azp == client_id`.
    let mut multi_trusted = base_options(vec![SigningAlgorithm::EdDsa]);
    multi_trusted.require_single_audience = false;
    multi_trusted.trusted_audiences = vec!["other-app".to_owned()];
    assert!(verify_id_token(&tok, &keys, &multi_trusted).is_ok());

    // single-aud WITH wrong azp rejected
    let mut c = base_claims();
    c["azp"] = json!("wrong-azp");
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(matches!(
        verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])),
        Err(OidcError::InvalidClaims(_))
    ));

    // empty sub rejected
    let mut c = base_claims();
    c["sub"] = json!("");
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(matches!(
        verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])),
        Err(OidcError::InvalidClaims(_))
    ));

    // exp within clock skew (60s) accepted, past clock skew rejected
    let mut c = base_claims();
    c["exp"] = json!(NOW - 30);
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])).is_ok());

    let mut c = base_claims();
    c["exp"] = json!(NOW - 60);
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(matches!(
        verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])),
        Err(OidcError::TokenExpired)
    ));

    // nbf in future beyond clock skew rejected, within clock skew accepted
    let mut c = base_claims();
    c["nbf"] = json!(NOW + 120);
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(matches!(
        verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])),
        Err(OidcError::TokenNotYetValid)
    ));

    let mut c = base_claims();
    c["nbf"] = json!(NOW + 30);
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])).is_ok());

    // iat too old (> 24h) or in future rejected
    let mut c = base_claims();
    c["iat"] = json!(NOW - 90_000);
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(matches!(
        verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])),
        Err(OidcError::InvalidIssuedAt(_))
    ));

    let mut c = base_claims();
    c["iat"] = json!(NOW + 120);
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    assert!(matches!(
        verify_id_token(&tok, &keys, &base_options(vec![SigningAlgorithm::EdDsa])),
        Err(OidcError::InvalidIssuedAt(_))
    ));

    // at_hash verification
    let mut c = base_claims();
    c["at_hash"] = json!(compute_at_hash("access-token-xyz", SigningAlgorithm::EdDsa));
    let tok = sign_ed25519(&ed_kp, hdr.clone(), c);
    let mut opts = base_options(vec![SigningAlgorithm::EdDsa]);
    opts.access_token = Some("access-token-xyz".to_owned());
    assert!(verify_id_token(&tok, &keys, &opts).is_ok());

    opts.access_token = Some("tampered-access-token".to_owned());
    assert!(matches!(
        verify_id_token(&tok, &keys, &opts),
        Err(OidcError::InvalidAccessTokenHash)
    ));

    // Oversized token (> max_token_bytes) rejected immediately
    let huge = "a".repeat(70_000);
    assert!(matches!(
        verify_id_token(&huge, &keys, &base_options(vec![SigningAlgorithm::EdDsa])),
        Err(OidcError::TokenTooLarge { .. })
    ));
}

#[test]
fn jwks_bounds_and_key_filtering() {
    let ed_kp = generate_ed25519();
    let valid_sig = ed25519_jwk(&ed_kp, "sig-1");
    let enc_key = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": "enc-1",
        "use": "enc",
        "x": valid_sig["x"]
    });
    let sym_key = json!({
        "kty": "oct",
        "kid": "sym-1",
        "k": "c2VjcmV0"
    });
    let jwks_bytes = json!({"keys": [valid_sig, enc_key, sym_key]}).to_string();
    let set = JwkSet::from_json_bytes(jwks_bytes.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    let keys = set.verification_keys();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].kid(), Some("sig-1"));

    // Reject JWKS exceeding MAX_JWKS_KEYS
    let too_many: Vec<Value> = (0..=MAX_JWKS_KEYS)
        .map(|i| ed25519_jwk(&ed_kp, &format!("k-{i}")))
        .collect();
    let huge_jwks = json!({"keys": too_many}).to_string();
    assert!(matches!(
        JwkSet::from_json_bytes(huge_jwks.as_bytes()),
        Err(OidcError::JwksFailed(_))
    ));
}

#[tokio::test]
async fn jwks_kid_rotation_refreshes_once_and_respects_cooldown() {
    struct RotatingJwksTransport {
        jwks_calls: Arc<AtomicUsize>,
        jwks_v1: String,
        jwks_v2: String,
    }

    impl HttpTransport for RotatingJwksTransport {
        fn send<'a>(&'a self, request: HttpRequest) -> HttpFuture<'a> {
            let calls = Arc::clone(&self.jwks_calls);
            let v1 = self.jwks_v1.clone();
            let v2 = self.jwks_v2.clone();
            Box::pin(async move {
                let body = if request.url.path() == "/.well-known/openid-configuration" {
                    json!({
                        "issuer": "https://idp.example.com",
                        "authorization_endpoint": "https://idp.example.com/authorize",
                        "token_endpoint": "https://idp.example.com/token",
                        "jwks_uri": "https://idp.example.com/jwks.json"
                    })
                    .to_string()
                } else {
                    let n = calls.fetch_add(1, Ordering::SeqCst);
                    if n == 0 { v1 } else { v2 }
                };
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                    body: body.into_bytes(),
                })
            })
        }
    }

    let kp1 = generate_ed25519();
    let kp2 = generate_ed25519();
    let jwks_calls = Arc::new(AtomicUsize::new(0));

    let mut cfg = OidcClientConfig::new(
        "https://idp.example.com",
        "client-app",
        "secret",
        "https://app.example.com/cb",
    );
    cfg.allowed_algorithms = vec![SigningAlgorithm::EdDsa];
    cfg.now_unix_secs = Some(NOW);
    cfg.jwks_refresh_cooldown = Duration::ZERO;

    let client = OidcClient::with_transport(
        cfg,
        RotatingJwksTransport {
            jwks_calls: Arc::clone(&jwks_calls),
            jwks_v1: json!({"keys": [ed25519_jwk(&kp1, "k1")]}).to_string(),
            jwks_v2: json!({"keys": [ed25519_jwk(&kp1, "k1"), ed25519_jwk(&kp2, "k2")]}).to_string(),
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));

    // First verify with k1 populates cache (1 JWKS fetch).
    let tok1 = sign_ed25519(&kp1, json!({"alg": "EdDSA", "kid": "k1"}), base_claims());
    assert!(
        client
            .verify_id_token(&tok1, Some("nonce-abc-123"), None)
            .await
            .is_ok()
    );
    assert_eq!(jwks_calls.load(Ordering::SeqCst), 1);

    // Next verify with rotated k2 triggers ONE refresh and succeeds (2 JWKS fetches total).
    let tok2 = sign_ed25519(&kp2, json!({"alg": "EdDSA", "kid": "k2"}), base_claims());
    assert!(
        client
            .verify_id_token(&tok2, Some("nonce-abc-123"), None)
            .await
            .is_ok()
    );
    assert_eq!(jwks_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn jwks_unknown_kid_cooldown_prevents_refresh_amplification() {
    struct CountingJwksTransport {
        jwks_calls: Arc<AtomicUsize>,
        jwks_body: String,
    }
    impl HttpTransport for CountingJwksTransport {
        fn send<'a>(&'a self, request: HttpRequest) -> HttpFuture<'a> {
            let calls = Arc::clone(&self.jwks_calls);
            let body = self.jwks_body.clone();
            Box::pin(async move {
                let text = if request.url.path() == "/.well-known/openid-configuration" {
                    json!({
                        "issuer": "https://idp.example.com",
                        "authorization_endpoint": "https://idp.example.com/authorize",
                        "token_endpoint": "https://idp.example.com/token",
                        "jwks_uri": "https://idp.example.com/jwks.json"
                    })
                    .to_string()
                } else {
                    calls.fetch_add(1, Ordering::SeqCst);
                    body
                };
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                    body: text.into_bytes(),
                })
            })
        }
    }

    let kp = generate_ed25519();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut cfg = OidcClientConfig::new(
        "https://idp.example.com",
        "client-app",
        "secret",
        "https://app.example.com/cb",
    );
    cfg.allowed_algorithms = vec![SigningAlgorithm::EdDsa];
    cfg.now_unix_secs = Some(NOW);
    cfg.jwks_refresh_cooldown = Duration::from_secs(300);

    let client = OidcClient::with_transport(
        cfg,
        CountingJwksTransport {
            jwks_calls: Arc::clone(&calls),
            jwks_body: json!({"keys": [ed25519_jwk(&kp, "k1")]}).to_string(),
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));

    // Populate cache once with k1
    let tok1 = sign_ed25519(&kp, json!({"alg": "EdDSA", "kid": "k1"}), base_claims());
    assert!(
        client
            .verify_id_token(&tok1, Some("nonce-abc-123"), None)
            .await
            .is_ok()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Repeated unknown kids within cooldown must NOT hammer jwks_uri
    let unknown_tok = sign_ed25519(&kp, json!({"alg": "EdDSA", "kid": "unknown-99"}), base_claims());
    for _ in 0..3 {
        assert!(matches!(
            client
                .verify_id_token(&unknown_tok, Some("nonce-abc-123"), None)
                .await,
            Err(OidcError::UnknownKeyId(_))
        ));
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn token_exchange_sends_pkce_verifier_and_basic_or_post_client_auth() {
    struct CaptureTransport {
        seen: Arc<Mutex<Vec<HttpRequest>>>,
        id_token: String,
    }
    impl HttpTransport for CaptureTransport {
        fn send<'a>(&'a self, request: HttpRequest) -> HttpFuture<'a> {
            let seen = Arc::clone(&self.seen);
            let id_token = self.id_token.clone();
            Box::pin(async move {
                if let Ok(mut g) = seen.lock() {
                    g.push(request);
                }
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                    body: json!({
                        "access_token": "acc-1",
                        "token_type": "Bearer",
                        "expires_in": 600,
                        "id_token": id_token
                    })
                    .to_string()
                    .into_bytes(),
                })
            })
        }
    }

    let kp = generate_ed25519();
    let key =
        VerificationKey::from_jwk_json(&ed25519_jwk(&kp, "k1").to_string()).unwrap_or_else(|e| panic!("{e}"));
    let mut claims = base_claims();
    claims["email"] = json!("ada@example.com");
    let id_token = sign_ed25519(&kp, json!({"alg": "EdDSA", "kid": "k1"}), claims);

    for auth_method in [
        TokenEndpointAuthMethod::ClientSecretBasic,
        TokenEndpointAuthMethod::ClientSecretPost,
    ] {
        let mut cfg = OidcClientConfig::new(
            "https://idp.example.com",
            "client-app",
            "client-secret",
            "https://app.example.com/cb",
        );
        cfg.discover = false;
        cfg.authorization_endpoint = Some("https://idp.example.com/auth".to_owned());
        cfg.token_endpoint = Some("https://idp.example.com/token".to_owned());
        cfg.allowed_algorithms = vec![SigningAlgorithm::EdDsa];
        cfg.static_keys = vec![key.clone()];
        cfg.token_auth_method = auth_method;
        cfg.now_unix_secs = Some(NOW);

        let seen = Arc::new(Mutex::new(Vec::new()));
        let client = OidcClient::with_transport(
            cfg,
            CaptureTransport {
                seen: Arc::clone(&seen),
                id_token: id_token.clone(),
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));

        let saved_state = AuthorizationState {
            state: "st-1".to_owned(),
            nonce: Some("nonce-abc-123".to_owned()),
            code_verifier: Some("pkce-verifier-value".to_owned()),
            code_challenge: Some(pkce_s256_challenge("pkce-verifier-value")),
            code_challenge_method: Some("S256".to_owned()),
        };

        let user = client
            .exchange_code("auth-code-1", "st-1", &saved_state)
            .await
            .unwrap_or_else(|e| panic!("exchange failed for {auth_method:?}: {e}"));
        assert_eq!(user.id(), "user-42");

        let reqs = seen.lock().map(|g| g.clone()).unwrap_or_default();
        assert_eq!(reqs.len(), 1);
        let body = String::from_utf8(reqs[0].body.clone().unwrap_or_default()).unwrap_or_default();
        assert!(body.contains("grant_type=authorization_code"));
        assert!(body.contains("code_verifier=pkce-verifier-value"));

        let has_basic = reqs[0]
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v.starts_with("Basic "));
        match auth_method {
            TokenEndpointAuthMethod::ClientSecretBasic => {
                assert!(has_basic);
                assert!(!body.contains("client_secret="));
            }
            TokenEndpointAuthMethod::ClientSecretPost => {
                assert!(!has_basic);
                assert!(body.contains("client_id=client-app"));
                assert!(body.contains("client_secret=client-secret"));
            }
            _ => {}
        }
    }
}

#[tokio::test]
async fn discovery_issuer_mismatch_and_userinfo_sub_mismatch_and_signed_userinfo() {
    // 1. Discovery issuer mismatch rejected (OIDC Discovery §4.3)
    let bad_discovery = json!({
        "issuer": "https://evil.example.com",
        "authorization_endpoint": "https://idp.example.com/auth",
        "token_endpoint": "https://idp.example.com/token"
    })
    .to_string();
    assert!(matches!(
        OidcDiscovery::parse_and_validate(bad_discovery.as_bytes(), "https://idp.example.com", false),
        Err(OidcError::DiscoveryIssuerMismatch { .. })
    ));

    // 2. Signed UserInfo JWT + sub mismatch rejection + Bearer header verification
    let kp = generate_ed25519();
    let key = VerificationKey::from_jwk_json(&ed25519_jwk(&kp, "ui-1").to_string())
        .unwrap_or_else(|e| panic!("{e}"));

    struct StaticTransport {
        response: HttpResponse,
        seen: Arc<Mutex<Vec<HttpRequest>>>,
    }
    impl HttpTransport for StaticTransport {
        fn send<'a>(&'a self, request: HttpRequest) -> HttpFuture<'a> {
            let resp = self.response.clone();
            let seen = Arc::clone(&self.seen);
            Box::pin(async move {
                if let Ok(mut g) = seen.lock() {
                    g.push(request);
                }
                Ok(resp)
            })
        }
    }

    let make_client = |resp: HttpResponse| {
        let mut cfg = OidcClientConfig::new(
            "https://idp.example.com",
            "client-app",
            "secret",
            "https://app.example.com/cb",
        );
        cfg.discover = false;
        cfg.authorization_endpoint = Some("https://idp.example.com/auth".to_owned());
        cfg.token_endpoint = Some("https://idp.example.com/token".to_owned());
        cfg.userinfo_endpoint = Some("https://idp.example.com/userinfo".to_owned());
        cfg.allowed_algorithms = vec![SigningAlgorithm::EdDsa];
        cfg.static_keys = vec![key.clone()];
        let seen = Arc::new(Mutex::new(Vec::new()));
        let client = OidcClient::with_transport(
            cfg,
            StaticTransport {
                response: resp,
                seen: Arc::clone(&seen),
            },
        )
        .unwrap_or_else(|e| panic!("{e}"));
        (client, seen)
    };

    // JSON UserInfo with mismatched sub -> UserInfoSubjectMismatch
    let (client, seen) = make_client(HttpResponse {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: json!({"sub": "different-user", "email": "x@example.com"})
            .to_string()
            .into_bytes(),
    });
    assert!(matches!(
        client.fetch_userinfo("secret-access-token", "user-42").await,
        Err(OidcError::UserInfoSubjectMismatch)
    ));
    let reqs = seen.lock().map(|g| g.clone()).unwrap_or_default();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].url.query().is_none());
    assert!(
        reqs[0]
            .headers
            .iter()
            .any(|(k, v)| { k.eq_ignore_ascii_case("authorization") && v == "Bearer secret-access-token" })
    );

    // Signed application/jwt UserInfo with matching sub -> Ok
    let signed_ui = sign_ed25519(
        &kp,
        json!({"alg": "EdDSA", "kid": "ui-1"}),
        json!({
            "iss": "https://idp.example.com",
            "aud": "client-app",
            "sub": "user-42",
            "email": "signed@example.com"
        }),
    );
    let (client, _) = make_client(HttpResponse {
        status: 200,
        headers: vec![(
            "content-type".to_owned(),
            "application/jwt; charset=utf-8".to_owned(),
        )],
        body: signed_ui.into_bytes(),
    });
    let claims = client
        .fetch_userinfo("secret-access-token", "user-42")
        .await
        .unwrap_or_else(|e| panic!("signed userinfo failed: {e}"));
    assert_eq!(
        claims.get("email").and_then(Value::as_str),
        Some("signed@example.com")
    );

    // Signed application/jwt UserInfo multi-audience enforcement:
    // 1) rejected by default (single-audience default & untrusted extra aud)
    let multi_aud_ui = sign_ed25519(
        &kp,
        json!({"alg": "EdDSA", "kid": "ui-1"}),
        json!({
            "iss": "https://idp.example.com",
            "aud": ["client-app", "partner-app"],
            "sub": "user-42",
            "email": "signed@example.com"
        }),
    );
    let make_ui_resp = || HttpResponse {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/jwt".to_owned())],
        body: multi_aud_ui.clone().into_bytes(),
    };
    let (default_client, _) = make_client(make_ui_resp());
    assert!(matches!(
        default_client
            .fetch_userinfo("secret-access-token", "user-42")
            .await,
        Err(OidcError::UserInfoFailed(_))
    ));

    // 2) rejected when `require_single_audience = false` but extra audience is unlisted
    let mut multi_cfg = OidcClientConfig::new(
        "https://idp.example.com",
        "client-app",
        "secret",
        "https://app.example.com/cb",
    );
    multi_cfg.discover = false;
    multi_cfg.authorization_endpoint = Some("https://idp.example.com/auth".to_owned());
    multi_cfg.token_endpoint = Some("https://idp.example.com/token".to_owned());
    multi_cfg.userinfo_endpoint = Some("https://idp.example.com/userinfo".to_owned());
    multi_cfg.allowed_algorithms = vec![SigningAlgorithm::EdDsa];
    multi_cfg.static_keys = vec![key.clone()];
    multi_cfg.require_single_audience = false;
    let unlisted_client = OidcClient::with_transport(
        multi_cfg.clone(),
        StaticTransport {
            response: make_ui_resp(),
            seen: Arc::new(Mutex::new(Vec::new())),
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        unlisted_client
            .fetch_userinfo("secret-access-token", "user-42")
            .await,
        Err(OidcError::UserInfoFailed(_))
    ));

    // 3) accepted only when extra audience is explicitly in `trusted_audiences`
    multi_cfg.trusted_audiences = vec!["partner-app".to_owned()];
    let trusted_client = OidcClient::with_transport(
        multi_cfg,
        StaticTransport {
            response: make_ui_resp(),
            seen: Arc::new(Mutex::new(Vec::new())),
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(
        trusted_client
            .fetch_userinfo("secret-access-token", "user-42")
            .await
            .is_ok()
    );
}

#[test]
fn pkce_state_urls_logout_and_bookstack_claim_helpers() {
    // RFC 7636 Appendix B PKCE S256 vector
    assert_eq!(
        pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );

    // Constant-time state check
    assert!(verify_state("abc123", "abc123").is_ok());
    assert!(matches!(
        verify_state("abc123", "abc124"),
        Err(OidcError::InvalidState)
    ));
    assert!(matches!(verify_state("", ""), Err(OidcError::InvalidState)));

    // Redacted Debug on AuthorizationState
    let state = AuthorizationState {
        state: "secret-state-val".to_owned(),
        nonce: Some("secret-nonce-val".to_owned()),
        code_verifier: Some("secret-verifier-val".to_owned()),
        code_challenge: Some("public-challenge".to_owned()),
        code_challenge_method: Some("S256".to_owned()),
    };
    let dbg = format!("{state:?}");
    assert!(!dbg.contains("secret-state-val"));
    assert!(!dbg.contains("secret-nonce-val"));
    assert!(!dbg.contains("secret-verifier-val"));
    assert!(dbg.contains("public-challenge"));

    // URL HTTPS policy
    assert!(validate_endpoint_url("https://idp.example.com/token", false).is_ok());
    assert!(matches!(
        validate_endpoint_url("http://idp.example.com/token", false),
        Err(OidcError::UnsafeUrl(_))
    ));
    assert!(validate_endpoint_url("http://127.0.0.1:8080/token", true).is_ok());
    assert!(matches!(
        validate_endpoint_url("https://user:pass@idp.example.com/token", false),
        Err(OidcError::UnsafeUrl(_))
    ));

    // RP-Initiated Logout URL preserves existing query parameters
    let logout = build_logout_url(
        "https://idp.example.com/logout?tenant=acme",
        &LogoutParams {
            id_token_hint: Some("hint-jwt"),
            post_logout_redirect_uri: Some("https://app.example.com/bye"),
            client_id: Some("client-app"),
            state: Some("bye-state"),
        },
        false,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let pairs: Vec<(String, String)> = logout
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert!(pairs.contains(&("tenant".to_owned(), "acme".to_owned())));
    assert!(pairs.contains(&("id_token_hint".to_owned(), "hint-jwt".to_owned())));
    assert!(pairs.contains(&(
        "post_logout_redirect_uri".to_owned(),
        "https://app.example.com/bye".to_owned()
    )));
    assert!(pairs.contains(&("client_id".to_owned(), "client-app".to_owned())));
    assert!(pairs.contains(&("state".to_owned(), "bye-state".to_owned())));

    // BookStack-compatible dot-path claim extraction and pipe-separated display name
    let raw = json!({
        "sub": "u-99",
        "given_name": "Grace",
        "family_name": "Hopper",
        "realm_access": { "roles": ["rear-admiral", "compiler", 42] },
        "https://example.com/org.name": "USN"
    })
    .as_object()
    .cloned()
    .unwrap_or_default();
    let user = OidcUser::from_claims(raw, OidcTokens::default()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        user.claim_string_list("realm_access.roles"),
        Some(vec!["rear-admiral".to_owned(), "compiler".to_owned()])
    );
    assert_eq!(user.claim_str("https://example.com/org.name"), Some("USN"));
    assert_eq!(
        user.display_name("given_name|family_name").as_deref(),
        Some("Grace Hopper")
    );
    assert_eq!(
        TokenEndpointAuthMethod::default(),
        TokenEndpointAuthMethod::ClientSecretBasic
    );
}
