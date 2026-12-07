//! Regression tests for the pre-release security audit (GIN-4466): JOSE parsing edge cases,
//! key/algorithm binding, claim validation, fail-closed session state, JWKS single-flight
//! refresh, secret redaction, and configuration bounds.

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel_rust_oidc_core::{
    AuthorizationState, HttpFuture, HttpMethod, HttpRequest, HttpResponse, HttpTransport, JwkSet,
    LogoutParams, OidcClient, OidcClientConfig, OidcDiscovery, OidcError, SigningAlgorithm,
    ValidationOptions, VerificationKey, build_logout_url, compute_at_hash, verify_id_token,
    verify_jws_signature,
};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};

const NOW: i64 = 1_700_000_100;
const ISSUER: &str = "https://idp.example.com";
const CLIENT: &str = "client-app";

fn ed25519() -> Ed25519KeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap_or_else(|_| panic!("keygen"));
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap_or_else(|_| panic!("key load"))
}

fn p256() -> EcdsaKeyPair {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
        .unwrap_or_else(|_| panic!("keygen"));
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
        .unwrap_or_else(|_| panic!("key load"))
}

fn ed_jwk(kp: &Ed25519KeyPair, kid: &str) -> Value {
    json!({
        "kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig", "alg": "EdDSA",
        "x": URL_SAFE_NO_PAD.encode(kp.public_key().as_ref())
    })
}

fn ec_jwk(kp: &EcdsaKeyPair, kid: &str) -> Value {
    let point = kp.public_key().as_ref();
    json!({
        "kty": "EC", "crv": "P-256", "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
        "y": URL_SAFE_NO_PAD.encode(&point[33..65])
    })
}

fn key_from(jwk: &Value) -> VerificationKey {
    VerificationKey::from_jwk_json(&jwk.to_string()).unwrap_or_else(|e| panic!("jwk: {e}"))
}

/// Signs raw header and payload JSON text (so tests can craft duplicate members).
fn sign_raw_ed(kp: &Ed25519KeyPair, header: &str, payload: &str) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload)
    );
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(kp.sign(input.as_bytes())))
}

fn sign_ed(kp: &Ed25519KeyPair, header: &Value, payload: &Value) -> String {
    sign_raw_ed(kp, &header.to_string(), &payload.to_string())
}

fn sign_ec(kp: &EcdsaKeyPair, header: &Value, payload: &Value) -> String {
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload.to_string())
    );
    let sig = kp
        .sign(&SystemRandom::new(), input.as_bytes())
        .unwrap_or_else(|_| panic!("sign"));
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
}

fn claims() -> Value {
    json!({
        "iss": ISSUER, "sub": "user-42", "aud": CLIENT,
        "exp": NOW + 600, "iat": NOW - 10, "nonce": "n-1"
    })
}

fn opts(algs: Vec<SigningAlgorithm>) -> ValidationOptions {
    let mut o = ValidationOptions::new(ISSUER, CLIENT);
    o.allowed_algorithms = algs;
    o.expected_nonce = Some("n-1".to_owned());
    o.now_unix_secs = Some(NOW);
    o
}

fn json_response(body: String) -> HttpResponse {
    HttpResponse {
        status: 200,
        headers: vec![("content-type".to_owned(), "application/json".to_owned())],
        body: body.into_bytes(),
    }
}

fn discovery_json() -> String {
    json!({
        "issuer": ISSUER,
        "authorization_endpoint": "https://idp.example.com/authorize",
        "token_endpoint": "https://idp.example.com/token",
        "jwks_uri": "https://idp.example.com/jwks.json",
        "scopes_supported": null,
        "id_token_signing_alg_values_supported": null
    })
    .to_string()
}

fn client_config() -> OidcClientConfig {
    let mut cfg = OidcClientConfig::new(ISSUER, CLIENT, "secret", "https://app.example.com/cb");
    cfg.allowed_algorithms = vec![SigningAlgorithm::EdDsa];
    cfg.now_unix_secs = Some(NOW);
    cfg
}

// ---------------------------------------------------------------------------------------------
// JOSE header and payload parsing
// ---------------------------------------------------------------------------------------------

#[test]
fn multibyte_alg_header_is_rejected_without_panicking() {
    let kp = ed25519();
    let keys = [key_from(&ed_jwk(&kp, "k"))];
    for alg in ["\u{20ac}", "\u{20ac}S256", "\u{1f600}", "h\u{e9}"] {
        let token = sign_ed(&kp, &json!({"alg": alg}), &claims());
        let result = verify_id_token(&token, &keys, &opts(vec![SigningAlgorithm::EdDsa]));
        assert!(result.is_err(), "alg {alg:?} must be rejected");
    }
}

#[test]
fn duplicate_header_or_claim_members_are_rejected_even_when_signed() {
    let kp = ed25519();
    let keys = [key_from(&ed_jwk(&kp, "k"))];
    let o = opts(vec![SigningAlgorithm::EdDsa]);

    let dup_alg = sign_raw_ed(&kp, r#"{"alg":"EdDSA","alg":"EdDSA"}"#, &claims().to_string());
    assert!(matches!(
        verify_id_token(&dup_alg, &keys, &o),
        Err(OidcError::InvalidToken(_))
    ));

    let payload = format!(
        r#"{{"iss":"{ISSUER}","sub":"user-42","sub":"admin","aud":"{CLIENT}","exp":{},"iat":{},"nonce":"n-1"}}"#,
        NOW + 600,
        NOW - 10
    );
    let dup_sub = sign_raw_ed(&kp, r#"{"alg":"EdDSA"}"#, &payload);
    assert!(matches!(
        verify_id_token(&dup_sub, &keys, &o),
        Err(OidcError::InvalidToken(_))
    ));

    let nested = format!(
        r#"{{"iss":"{ISSUER}","sub":"u","aud":"{CLIENT}","exp":{},"iat":{},"nonce":"n-1","r":{{"a":1,"a":2}}}}"#,
        NOW + 600,
        NOW - 10
    );
    let dup_nested = sign_raw_ed(&kp, r#"{"alg":"EdDSA"}"#, &nested);
    assert!(verify_id_token(&dup_nested, &keys, &o).is_err());
}

#[test]
fn embedded_key_and_certificate_headers_are_rejected() {
    let kp = ed25519();
    let keys = [key_from(&ed_jwk(&kp, "k"))];
    for param in ["jwk", "jku", "x5u", "x5c"] {
        let mut header = json!({"alg": "EdDSA"});
        header[param] = json!(["x"]);
        let token = sign_ed(&kp, &header, &claims());
        assert!(
            matches!(
                verify_jws_signature(&token, &keys, &[SigningAlgorithm::EdDsa], 65_536),
                Err(OidcError::DisallowedHeaderParameter(p)) if p == param
            ),
            "{param} must be rejected"
        );
    }
    for crit in [json!([]), json!(["exp"]), json!("b64")] {
        let token = sign_ed(&kp, &json!({"alg": "EdDSA", "crit": crit}), &claims());
        assert!(matches!(
            verify_jws_signature(&token, &keys, &[SigningAlgorithm::EdDsa], 65_536),
            Err(OidcError::UnsupportedCriticalHeader)
        ));
    }
}

#[test]
fn non_id_token_typ_values_are_rejected_for_id_tokens_only() {
    let kp = ed25519();
    let keys = [key_from(&ed_jwk(&kp, "k"))];
    let o = opts(vec![SigningAlgorithm::EdDsa]);
    for typ in [
        "at+jwt",
        "application/at+JWT",
        "logout+jwt",
        "secevent+jwt",
        "dpop+jwt",
        "oauth-authz-req+jwt",
        "application/vc+jwt",
        "custom-type",
        "",
    ] {
        let token = sign_ed(&kp, &json!({"alg": "EdDSA", "typ": typ}), &claims());
        assert!(
            matches!(
                verify_id_token(&token, &keys, &o),
                Err(OidcError::InvalidToken(_))
            ),
            "typ {typ} must not be accepted as an ID token"
        );
        // The raw JWS verifier (used for signed UserInfo) does not interpret `typ`.
        assert!(verify_jws_signature(&token, &keys, &[SigningAlgorithm::EdDsa], 65_536).is_ok());
    }
    for typ in ["JWT", "jwt", "application/jwt", "application/JWT"] {
        let token = sign_ed(&kp, &json!({"alg": "EdDSA", "typ": typ}), &claims());
        assert!(
            verify_id_token(&token, &keys, &o).is_ok(),
            "typ {typ} is an ID token"
        );
    }
    // Explicit JSON `null` for `typ` must be rejected (only an absent `typ` member is allowed).
    let null_typ = sign_ed(&kp, &json!({"alg": "EdDSA", "typ": null}), &claims());
    assert!(matches!(
        verify_id_token(&null_typ, &keys, &o),
        Err(OidcError::InvalidToken(_))
    ));
}

#[test]
fn base64url_must_be_canonical_unpadded_and_whitespace_free() {
    let kp = ed25519();
    let keys = [key_from(&ed_jwk(&kp, "k"))];
    let o = opts(vec![SigningAlgorithm::EdDsa]);
    let token = sign_ed(&kp, &json!({"alg": "EdDSA"}), &claims());
    assert!(verify_id_token(&token, &keys, &o).is_ok());

    let mut parts: Vec<String> = token.split('.').map(ToOwned::to_owned).collect();
    let sig = parts[2].clone();

    // Padding, standard alphabet, whitespace, and non-canonical trailing bits are all rejected.
    for bad_sig in [
        format!("{sig}=="),
        sig.replace('-', "+").replace('_', "/") + "+",
        format!(" {sig}"),
        format!("{sig}\n"),
    ] {
        parts[2] = bad_sig;
        assert!(verify_id_token(&parts.join("."), &keys, &o).is_err());
    }

    // An Ed25519 signature is 64 bytes = 86 base64url chars; the last char carries 2 data bits.
    // Flipping a low (non-data) bit of the last char changes the text but not the decoded bytes
    // under a lenient decoder; a strict decoder must reject it.
    let last = sig.chars().last().unwrap_or('A');
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let idx = alphabet.find(last).unwrap_or(0);
    let tweaked_char = alphabet.chars().nth(idx ^ 1).unwrap_or('A');
    let mut tweaked = sig.clone();
    tweaked.pop();
    tweaked.push(tweaked_char);
    parts[2] = tweaked;
    assert!(verify_id_token(&parts.join("."), &keys, &o).is_err());

    // Empty segments and extra segments.
    assert!(verify_id_token(&format!("{token}."), &keys, &o).is_err());
    assert!(verify_id_token("..", &keys, &o).is_err());
}

// ---------------------------------------------------------------------------------------------
// Key / algorithm binding
// ---------------------------------------------------------------------------------------------

#[test]
fn algorithm_must_match_key_type_and_curve() {
    let ec = p256();
    let ed = ed25519();
    let ec_key = key_from(&ec_jwk(&ec, "k"));
    let ed_key = key_from(&ed_jwk(&ed, "k"));
    let all = vec![
        SigningAlgorithm::Es256,
        SigningAlgorithm::Es384,
        SigningAlgorithm::EdDsa,
        SigningAlgorithm::Rs256,
        SigningAlgorithm::Ps256,
    ];

    let ec_token = sign_ec(&ec, &json!({"alg": "ES256"}), &claims());
    assert!(verify_id_token(&ec_token, std::slice::from_ref(&ec_key), &opts(all.clone())).is_ok());

    // Relabel the ES256 token as ES384 / EdDSA / RS256: never verified by the P-256 key.
    let parts: Vec<&str> = ec_token.split('.').collect();
    for alg in ["ES384", "EdDSA", "RS256", "PS256"] {
        let header = URL_SAFE_NO_PAD.encode(json!({"alg": alg}).to_string());
        let relabelled = format!("{header}.{}.{}", parts[1], parts[2]);
        assert!(verify_id_token(&relabelled, &[ec_key.clone(), ed_key.clone()], &opts(all.clone())).is_err());
    }

    assert!(!ec_key.is_compatible_with(SigningAlgorithm::Es384));
    assert!(!ec_key.is_compatible_with(SigningAlgorithm::EdDsa));
    assert!(!ed_key.is_compatible_with(SigningAlgorithm::Es256));

    // A JWK whose declared `alg` does not fit its key type is refused outright.
    let mut wrong = ec_jwk(&ec, "k");
    wrong["alg"] = json!("ES384");
    assert!(VerificationKey::from_jwk_json(&wrong.to_string()).is_err());
    wrong["alg"] = json!("RS256");
    assert!(VerificationKey::from_jwk_json(&wrong.to_string()).is_err());

    // A key pinned to one algorithm through `with_algorithm` refuses the others.
    let pinned = ec_key.with_algorithm(SigningAlgorithm::Es256);
    assert!(!pinned.is_compatible_with(SigningAlgorithm::Es384));
}

#[test]
fn ecdsa_signatures_must_be_fixed_width_raw_r_s() {
    let ec = p256();
    let key = key_from(&ec_jwk(&ec, "k"));
    let o = opts(vec![SigningAlgorithm::Es256]);
    let token = sign_ec(&ec, &json!({"alg": "ES256"}), &claims());
    let parts: Vec<&str> = token.split('.').collect();
    let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap_or_default();
    assert_eq!(sig.len(), 64);

    let mut der = vec![0x30, 0x44, 0x02, 0x20];
    der.extend_from_slice(&sig[..32]);
    der.extend_from_slice(&[0x02, 0x20]);
    der.extend_from_slice(&sig[32..]);
    for bad in [sig[..63].to_vec(), [sig.clone(), vec![0]].concat(), der] {
        let forged = format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode(bad));
        assert!(verify_id_token(&forged, std::slice::from_ref(&key), &o).is_err());
    }
}

#[test]
fn jwk_use_key_ops_and_kty_filters() {
    let ed = ed25519();
    let mut enc = ed_jwk(&ed, "k");
    enc["use"] = json!("enc");
    assert!(VerificationKey::from_jwk_json(&enc.to_string()).is_err());

    let mut sign_only = ed_jwk(&ed, "k");
    sign_only["key_ops"] = json!(["sign"]);
    assert!(VerificationKey::from_jwk_json(&sign_only.to_string()).is_err());

    let mut verify_ok = ed_jwk(&ed, "k");
    verify_ok["key_ops"] = json!(["verify"]);
    assert!(VerificationKey::from_jwk_json(&verify_ok.to_string()).is_ok());

    for bad in [
        json!({"kty": "oct", "k": "c2VjcmV0"}),
        json!({"kty": "OKP", "crv": "X25519", "x": URL_SAFE_NO_PAD.encode([1u8; 32])}),
        json!({"kty": "EC", "crv": "P-521", "x": "AA", "y": "AA"}),
        json!({"kty": "EC", "crv": "P-256", "x": URL_SAFE_NO_PAD.encode([1u8; 31]), "y": URL_SAFE_NO_PAD.encode([1u8; 32])}),
        json!({"kty": "RSA", "n": URL_SAFE_NO_PAD.encode([0xffu8; 128]), "e": "AQAB"}),
        json!({"kty": "RSA", "n": "", "e": "AQAB"}),
        json!({"kty": "OKP", "crv": "Ed25519", "x": "AA==", "alg": "EdDSA"}),
        json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode([1u8; 32]), "alg": "none"}),
    ] {
        assert!(VerificationKey::from_jwk_json(&bad.to_string()).is_err(), "{bad}");
    }
}

#[test]
fn jwks_skips_malformed_entries_and_tries_every_key_sharing_a_kid() {
    let good = ed25519();
    let other = ed25519();
    let body = json!({"keys": [
        {"kty": "OKP", "key_ops": "verify"},
        {"kty": 7},
        "not-an-object",
        ed_jwk(&other, "shared"),
        ed_jwk(&good, "shared")
    ]})
    .to_string();
    let set = JwkSet::from_json_bytes(body.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    let keys = set.verification_keys();
    assert_eq!(keys.len(), 2);

    let token = sign_ed(&good, &json!({"alg": "EdDSA", "kid": "shared"}), &claims());
    assert!(verify_id_token(&token, &keys, &opts(vec![SigningAlgorithm::EdDsa])).is_ok());

    for bad in [&b"{}"[..], b"{\"keys\":{}}", b"[]", b"", b"{\"keys\":null}"] {
        assert!(JwkSet::from_json_bytes(bad).is_err());
    }
}

// ---------------------------------------------------------------------------------------------
// Claims
// ---------------------------------------------------------------------------------------------

fn verify_claims(payload: &Value) -> Result<(), OidcError> {
    let kp = ed25519();
    let keys = [key_from(&ed_jwk(&kp, "k"))];
    let token = sign_ed(&kp, &json!({"alg": "EdDSA"}), payload);
    verify_id_token(&token, &keys, &opts(vec![SigningAlgorithm::EdDsa])).map(|_| ())
}

#[test]
fn claim_validation_edge_cases() {
    let with = |key: &str, value: Value| {
        let mut c = claims();
        c[key] = value;
        c
    };
    let without = |key: &str| {
        let mut c = claims();
        if let Some(map) = c.as_object_mut() {
            map.remove(key);
        }
        c
    };

    assert!(verify_claims(&claims()).is_ok());
    assert!(matches!(
        verify_claims(&without("exp")),
        Err(OidcError::InvalidClaims(_))
    ));
    assert!(matches!(
        verify_claims(&with("exp", json!("1"))),
        Err(OidcError::InvalidClaims(_))
    ));
    assert!(matches!(
        verify_claims(&with("exp", json!(NOW - 61))),
        Err(OidcError::TokenExpired)
    ));
    assert!(matches!(
        verify_claims(&with("nbf", json!(NOW + 61))),
        Err(OidcError::TokenNotYetValid)
    ));
    assert!(verify_claims(&with("nbf", json!(NOW + 30))).is_ok());
    assert!(matches!(
        verify_claims(&with("iat", json!(NOW + 61))),
        Err(OidcError::InvalidIssuedAt(_))
    ));
    assert!(matches!(
        verify_claims(&without("iat")),
        Err(OidcError::InvalidIssuedAt(_))
    ));
    assert!(matches!(
        verify_claims(&with("iss", json!("https://idp.example.com/"))),
        Err(OidcError::InvalidClaims(_))
    ));
    assert!(matches!(
        verify_claims(&with("sub", json!(""))),
        Err(OidcError::InvalidClaims(_))
    ));
    assert!(matches!(
        verify_claims(&with("sub", json!(42))),
        Err(OidcError::InvalidClaims(_))
    ));
    assert!(matches!(
        verify_claims(&without("sub")),
        Err(OidcError::InvalidClaims(_))
    ));

    // aud / azp (OIDC Core §3.1.3.7 steps 3-5).
    assert!(verify_claims(&with("aud", json!([CLIENT]))).is_ok());
    assert!(matches!(
        verify_claims(&with("aud", json!([]))),
        Err(OidcError::InvalidClaims(_))
    ));
    assert!(matches!(
        verify_claims(&with("aud", json!(["other"]))),
        Err(OidcError::InvalidClaims(_))
    ));
    assert!(matches!(
        verify_claims(&with("aud", json!([CLIENT, 7]))),
        Err(OidcError::InvalidClaims(_))
    ));
    assert!(matches!(
        verify_claims(&with("aud", json!([CLIENT, "other"]))),
        Err(OidcError::InvalidClaims(_))
    ));
    let mut multi = with("aud", json!([CLIENT, "other"]));
    multi["azp"] = json!(CLIENT);
    // Default options reject additional untrusted audiences.
    assert!(matches!(verify_claims(&multi), Err(OidcError::InvalidClaims(_))));
    // Allowing multi-audience without listing "other" in `trusted_audiences` still rejects.
    let kp = ed25519();
    let keys = [key_from(&ed_jwk(&kp, "k"))];
    let multi_tok = sign_ed(&kp, &json!({"alg": "EdDSA"}), &multi);
    let mut multi_opts = opts(vec![SigningAlgorithm::EdDsa]);
    multi_opts.require_single_audience = false;
    assert!(matches!(
        verify_id_token(&multi_tok, &keys, &multi_opts),
        Err(OidcError::InvalidClaims(_))
    ));
    multi_opts.trusted_audiences = vec!["other".to_owned()];
    assert!(verify_id_token(&multi_tok, &keys, &multi_opts).is_ok());
    multi["azp"] = json!("other");
    let bad_azp_tok = sign_ed(&kp, &json!({"alg": "EdDSA"}), &multi);
    assert!(matches!(
        verify_id_token(&bad_azp_tok, &keys, &multi_opts),
        Err(OidcError::InvalidClaims(_))
    ));
    assert!(matches!(
        verify_claims(&with("azp", json!("other"))),
        Err(OidcError::InvalidClaims(_))
    ));
    assert!(matches!(
        verify_claims(&with("azp", json!(1))),
        Err(OidcError::InvalidClaims(_))
    ));

    // nonce
    assert!(matches!(
        verify_claims(&without("nonce")),
        Err(OidcError::InvalidNonce)
    ));
    assert!(matches!(
        verify_claims(&with("nonce", json!("n-2"))),
        Err(OidcError::InvalidNonce)
    ));
    assert!(matches!(
        verify_claims(&with("nonce", json!(["n-1"]))),
        Err(OidcError::InvalidNonce)
    ));
}

#[test]
fn at_hash_uses_the_signing_algorithm_hash_and_is_enforced() {
    // OIDC Core §3.1.3.6: left half of SHA-512 for EdDSA (Ed25519), SHA-256 for *256.
    let ed_hash = compute_at_hash("access-1", SigningAlgorithm::EdDsa);
    let sha512 = ring::digest::digest(&ring::digest::SHA512, b"access-1");
    assert_eq!(ed_hash, URL_SAFE_NO_PAD.encode(&sha512.as_ref()[..32]));
    let sha256 = ring::digest::digest(&ring::digest::SHA256, b"access-1");
    assert_eq!(
        compute_at_hash("access-1", SigningAlgorithm::Es256),
        URL_SAFE_NO_PAD.encode(&sha256.as_ref()[..16])
    );

    let kp = ed25519();
    let keys = [key_from(&ed_jwk(&kp, "k"))];
    let mut o = opts(vec![SigningAlgorithm::EdDsa]);
    o.access_token = Some("access-1".to_owned());

    let mut good = claims();
    good["at_hash"] = json!(ed_hash);
    let token = sign_ed(&kp, &json!({"alg": "EdDSA"}), &good);
    assert!(verify_id_token(&token, &keys, &o).is_ok());

    let mut wrong = claims();
    wrong["at_hash"] = json!(compute_at_hash("access-1", SigningAlgorithm::Rs256));
    let token = sign_ed(&kp, &json!({"alg": "EdDSA"}), &wrong);
    assert!(matches!(
        verify_id_token(&token, &keys, &o),
        Err(OidcError::InvalidAccessTokenHash)
    ));

    let mut typed = claims();
    typed["at_hash"] = json!(5);
    let token = sign_ed(&kp, &json!({"alg": "EdDSA"}), &typed);
    assert!(matches!(
        verify_id_token(&token, &keys, &o),
        Err(OidcError::InvalidAccessTokenHash)
    ));
}

// ---------------------------------------------------------------------------------------------
// Client flow: fail-closed session state, reserved parameters, logout, configuration bounds
// ---------------------------------------------------------------------------------------------

struct CountingTransport {
    calls: Arc<AtomicUsize>,
    jwks_calls: Arc<AtomicUsize>,
    jwks_body: String,
    jwks_status: u16,
    delay: Duration,
}

impl CountingTransport {
    fn new(jwks_body: String) -> Self {
        Self {
            calls: Arc::new(AtomicUsize::new(0)),
            jwks_calls: Arc::new(AtomicUsize::new(0)),
            jwks_body,
            jwks_status: 200,
            delay: Duration::ZERO,
        }
    }
}

impl HttpTransport for CountingTransport {
    fn send<'a>(&'a self, request: HttpRequest) -> HttpFuture<'a> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if request.url.path() == "/.well-known/openid-configuration" {
                return Ok(json_response(discovery_json()));
            }
            self.jwks_calls.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            let mut response = json_response(self.jwks_body.clone());
            response.status = self.jwks_status;
            Ok(response)
        })
    }
}

fn saved_state(nonce: Option<&str>, verifier: Option<&str>) -> AuthorizationState {
    AuthorizationState {
        state: "state-1".to_owned(),
        nonce: nonce.map(ToOwned::to_owned),
        code_verifier: verifier.map(ToOwned::to_owned),
        code_challenge: None,
        code_challenge_method: None,
    }
}

#[tokio::test]
async fn exchange_code_fails_closed_when_saved_nonce_or_verifier_is_missing() {
    let transport = CountingTransport::new(String::new());
    let calls = Arc::clone(&transport.calls);
    let client = OidcClient::with_transport(client_config(), transport).unwrap_or_else(|e| panic!("{e}"));

    for state in [saved_state(None, Some("v")), saved_state(Some(""), Some("v"))] {
        assert!(matches!(
            client.exchange_code("code", "state-1", &state).await,
            Err(OidcError::InvalidNonce)
        ));
    }
    for state in [saved_state(Some("n"), None), saved_state(Some("n"), Some(""))] {
        assert!(matches!(
            client.exchange_code("code", "state-1", &state).await,
            Err(OidcError::InvalidState)
        ));
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "no network call before the session checks"
    );
}

#[tokio::test]
async fn reserved_authorization_parameters_cannot_be_overridden() {
    let client = OidcClient::with_transport(client_config(), CountingTransport::new(String::new()))
        .unwrap_or_else(|e| panic!("{e}"));
    for key in [
        "client_id",
        "redirect_uri",
        "scope",
        "response_type",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
    ] {
        assert!(matches!(
            client.authorization_url(&[(key, "attacker")]).await,
            Err(OidcError::Configuration(_))
        ));
    }
    let ok = client
        .authorization_url(&[("prompt", "login"), ("login_hint", "a@example.com")])
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let methods: Vec<String> = ok
        .url
        .query_pairs()
        .filter(|(k, _)| k == "code_challenge_method")
        .map(|(_, v)| v.into_owned())
        .collect();
    assert_eq!(methods, vec!["S256".to_owned()]);
}

#[test]
fn logout_url_preserves_existing_query_and_rejects_unsafe_redirects() {
    let url = build_logout_url(
        "https://idp.example.com/logout?tenant=a&x=1",
        &LogoutParams {
            id_token_hint: Some("tok"),
            post_logout_redirect_uri: Some("https://app.example.com/bye?next=%2Fhome"),
            client_id: Some("app"),
            state: Some("s&t=1"),
        },
        false,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert_eq!(pairs[0], ("tenant".to_owned(), "a".to_owned()));
    assert_eq!(pairs[1], ("x".to_owned(), "1".to_owned()));
    assert!(pairs.contains(&("state".to_owned(), "s&t=1".to_owned())));
    assert!(pairs.contains(&(
        "post_logout_redirect_uri".to_owned(),
        "https://app.example.com/bye?next=%2Fhome".to_owned()
    )));

    for bad in [
        "javascript:alert(1)",
        "data:text/html,x",
        "http://app.example.com/",
        "https://user:pw@app.example.com/",
        "//evil.example.com",
        "",
    ] {
        let params = LogoutParams {
            post_logout_redirect_uri: Some(bad),
            ..LogoutParams::default()
        };
        assert!(
            build_logout_url("https://idp.example.com/logout", &params, false).is_err(),
            "{bad}"
        );
    }
    assert!(build_logout_url("javascript:alert(1)", &LogoutParams::default(), false).is_err());
}

#[test]
fn configuration_bounds_fail_closed() {
    let mut cfg = client_config();
    cfg.clock_skew = Duration::from_secs(601);
    assert!(matches!(cfg.validate(), Err(OidcError::Configuration(_))));

    let mut cfg = client_config();
    cfg.scopes = vec!["email".to_owned()];
    assert!(matches!(cfg.validate(), Err(OidcError::Configuration(_))));

    let mut cfg = client_config();
    cfg.max_token_bytes = 0;
    assert!(matches!(cfg.validate(), Err(OidcError::Configuration(_))));

    let mut cfg = client_config();
    cfg.issuer = "http://idp.example.com".to_owned();
    assert!(matches!(cfg.validate(), Err(OidcError::UnsafeUrl(_))));

    assert!(OidcClientConfig::new(ISSUER, CLIENT, "s", "https://app.example.com/cb").require_email);
}

#[test]
fn discovery_tolerates_null_lists_but_keeps_exact_issuer() {
    let doc = OidcDiscovery::parse_and_validate(discovery_json().as_bytes(), ISSUER, false)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(doc.scopes_supported.is_empty());
    for issuer in [
        "https://idp.example.com/",
        "https://IDP.example.com",
        "https://idp.example.com:443",
    ] {
        assert!(matches!(
            OidcDiscovery::parse_and_validate(discovery_json().as_bytes(), issuer, false),
            Err(OidcError::DiscoveryIssuerMismatch { .. })
        ));
    }
    let insecure = discovery_json().replace(
        "https://idp.example.com/jwks.json",
        "http://idp.example.com/jwks.json",
    );
    assert!(OidcDiscovery::parse_and_validate(insecure.as_bytes(), ISSUER, false).is_err());
}

// ---------------------------------------------------------------------------------------------
// JWKS single-flight refresh and cooldown
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_cold_cache_verifications_share_one_jwks_fetch() {
    let kp = ed25519();
    let mut transport = CountingTransport::new(json!({"keys": [ed_jwk(&kp, "k1")]}).to_string());
    transport.delay = Duration::from_millis(50);
    let jwks_calls = Arc::clone(&transport.jwks_calls);
    let client =
        Arc::new(OidcClient::with_transport(client_config(), transport).unwrap_or_else(|e| panic!("{e}")));
    let token = Arc::new(sign_ed(&kp, &json!({"alg": "EdDSA", "kid": "k1"}), &claims()));

    let mut tasks = Vec::new();
    for _ in 0..16 {
        let client = Arc::clone(&client);
        let token = Arc::clone(&token);
        tasks.push(tokio::spawn(async move {
            client.verify_id_token(&token, Some("n-1"), None).await.is_ok()
        }));
    }
    for task in tasks {
        assert!(task.await.unwrap_or(false));
    }
    assert_eq!(jwks_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_unknown_kid_refreshes_once() {
    let old = ed25519();
    let rotated = ed25519();
    let mut cfg = client_config();
    cfg.jwks_refresh_cooldown = Duration::ZERO;

    let mut transport =
        CountingTransport::new(json!({"keys": [ed_jwk(&old, "k1"), ed_jwk(&rotated, "k2")]}).to_string());
    transport.delay = Duration::from_millis(50);
    let jwks_calls = Arc::clone(&transport.jwks_calls);
    let client = Arc::new(OidcClient::with_transport(cfg, transport).unwrap_or_else(|e| panic!("{e}")));

    // Warm the cache with a key set that, from the client's point of view, lacks k3.
    let warm = sign_ed(&old, &json!({"alg": "EdDSA", "kid": "k1"}), &claims());
    assert!(client.verify_id_token(&warm, Some("n-1"), None).await.is_ok());
    assert_eq!(jwks_calls.load(Ordering::SeqCst), 1);

    let unknown = Arc::new(sign_ed(
        &rotated,
        &json!({"alg": "EdDSA", "kid": "k3"}),
        &claims(),
    ));
    let mut tasks = Vec::new();
    for _ in 0..12 {
        let client = Arc::clone(&client);
        let token = Arc::clone(&unknown);
        tasks.push(tokio::spawn(async move {
            client.verify_id_token(&token, Some("n-1"), None).await
        }));
    }
    for task in tasks {
        let result = task.await.unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(result, Err(OidcError::UnknownKeyId(_))));
    }
    assert_eq!(
        jwks_calls.load(Ordering::SeqCst),
        2,
        "one shared refresh, not one per caller"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_callers_do_not_stack_fetches_behind_a_failed_one() {
    let kp = ed25519();
    let mut transport = CountingTransport::new("{}".to_owned());
    transport.jwks_status = 500;
    transport.delay = Duration::from_millis(200);
    let jwks_calls = Arc::clone(&transport.jwks_calls);
    let client =
        Arc::new(OidcClient::with_transport(client_config(), transport).unwrap_or_else(|e| panic!("{e}")));
    // Warm discovery so every task reaches the JWKS stage while the first fetch is in flight.
    assert!(client.discover().await.is_ok());
    let token = Arc::new(sign_ed(&kp, &json!({"alg": "EdDSA", "kid": "k1"}), &claims()));

    let mut tasks = Vec::new();
    for _ in 0..8 {
        let client = Arc::clone(&client);
        let token = Arc::clone(&token);
        tasks.push(tokio::spawn(async move {
            client.verify_id_token(&token, Some("n-1"), None).await
        }));
    }
    for task in tasks {
        let result = task.await.unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(result, Err(OidcError::JwksFailed(_))));
    }
    assert_eq!(
        jwks_calls.load(Ordering::SeqCst),
        1,
        "waiters must not refetch after a failure"
    );
}

// ---------------------------------------------------------------------------------------------
// Secret redaction
// ---------------------------------------------------------------------------------------------

#[test]
fn http_request_and_response_debug_never_show_credentials_or_bodies() {
    let request = HttpRequest {
        method: HttpMethod::Post,
        url: url::Url::parse("https://idp.example.com/token").unwrap_or_else(|e| panic!("{e}")),
        headers: vec![
            ("Authorization".to_owned(), "Bearer acc-secret".to_owned()),
            ("Accept".to_owned(), "application/json".to_owned()),
        ],
        body: Some(b"code=c0de&code_verifier=verif&client_secret=s3cret".to_vec()),
    };
    let debug = format!("{request:?}");
    for secret in ["acc-secret", "c0de", "verif", "s3cret"] {
        assert!(!debug.contains(secret), "{secret} leaked: {debug}");
    }
    assert!(debug.contains("application/json"));

    let response = json_response(r#"{"access_token":"acc-secret","id_token":"id-secret"}"#.to_owned());
    let debug = format!("{response:?}");
    assert!(!debug.contains("acc-secret") && !debug.contains("id-secret"));

    let cfg = OidcClientConfig::new(ISSUER, CLIENT, "client-s3cret", "https://app.example.com/cb");
    assert!(!format!("{cfg:?}").contains("client-s3cret"));
    let state = saved_state(Some("nonce-s3cret"), Some("verifier-s3cret"));
    let debug = format!("{state:?}");
    assert!(
        !debug.contains("nonce-s3cret") && !debug.contains("verifier-s3cret") && !debug.contains("state-1")
    );

    // ValidationOptions, LogoutParams, AuthorizationRequest, and UnsafeUrl errors redact secrets.
    let mut vo = opts(vec![SigningAlgorithm::EdDsa]);
    vo.expected_nonce = Some("nonce-top-secret".to_owned());
    vo.access_token = Some("access-top-secret".to_owned());
    let vo_dbg = format!("{vo:?}");
    assert!(!vo_dbg.contains("nonce-top-secret") && !vo_dbg.contains("access-top-secret"));

    let lp = LogoutParams {
        id_token_hint: Some("id-hint-top-secret"),
        post_logout_redirect_uri: Some("https://app.example.com/"),
        client_id: Some("client-app"),
        state: Some("logout-state-secret"),
    };
    let lp_dbg = format!("{lp:?}");
    assert!(!lp_dbg.contains("id-hint-top-secret") && !lp_dbg.contains("logout-state-secret"));

    let auth_req = laravel_rust_oidc_core::AuthorizationRequest {
        url: url::Url::parse("https://idp.example.com/authorize?state=st-secret&nonce=n-secret")
            .unwrap_or_else(|e| panic!("{e}")),
        state,
    };
    let ar_dbg = format!("{auth_req:?}");
    assert!(!ar_dbg.contains("st-secret") && !ar_dbg.contains("n-secret"));
    assert!(ar_dbg.contains("https://idp.example.com/authorize"));

    let cred_err = laravel_rust_oidc_core::validate_endpoint_url(
        "https://alice:pw-top-secret@idp.example.com/token?secret=q-secret",
        false,
    )
    .err()
    .map(|e| e.to_string())
    .unwrap_or_default();
    assert!(
        !cred_err.contains("pw-top-secret") && !cred_err.contains("q-secret") && !cred_err.contains("alice")
    );
}

#[test]
fn userinfo_merge_clears_email_verified_when_email_changes_without_status() {
    let raw = json!({
        "sub": "u-1",
        "email": "old@example.com",
        "email_verified": true
    })
    .as_object()
    .cloned()
    .unwrap_or_default();
    let mut user =
        laravel_rust_oidc_core::OidcUser::from_claims(raw, laravel_rust_oidc_core::OidcTokens::default())
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(user.email.as_deref(), Some("old@example.com"));
    assert_eq!(user.email_verified, Some(true));

    // UserInfo supplies a different email without `email_verified`: old flag MUST be cleared.
    let ui = json!({
        "sub": "u-1",
        "email": "new@example.com"
    })
    .as_object()
    .cloned()
    .unwrap_or_default();
    user.merge_userinfo(ui).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(user.email.as_deref(), Some("new@example.com"));
    assert_eq!(user.email_verified, None);
    assert!(!user.raw.contains_key("email_verified"));

    // UserInfo supplies a different email with a non-boolean `email_verified`: both typed and raw
    // flags MUST be cleared so they never disagree.
    let ui_malformed = json!({
        "sub": "u-1",
        "email": "spoofed@example.com",
        "email_verified": "true",
        "phone_number": "+15550001111",
        "phone_number_verified": 1
    })
    .as_object()
    .cloned()
    .unwrap_or_default();
    user.merge_userinfo(ui_malformed)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(user.email.as_deref(), Some("spoofed@example.com"));
    assert_eq!(user.email_verified, None);
    assert!(!user.raw.contains_key("email_verified"));
    assert!(!user.raw.contains_key("phone_number_verified"));

    // UserInfo supplies a new email WITH explicit `email_verified: true`: honored.
    let ui2 = json!({
        "sub": "u-1",
        "email": "verified@example.com",
        "email_verified": true
    })
    .as_object()
    .cloned()
    .unwrap_or_default();
    user.merge_userinfo(ui2).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(user.email.as_deref(), Some("verified@example.com"));
    assert_eq!(user.email_verified, Some(true));

    // UserInfo keeps the SAME email without `email_verified`: verification preserved.
    let ui3 = json!({
        "sub": "u-1",
        "email": "verified@example.com",
        "name": "Ada"
    })
    .as_object()
    .cloned()
    .unwrap_or_default();
    user.merge_userinfo(ui3).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(user.email_verified, Some(true));
}

#[tokio::test]
async fn caller_supplied_state_enforces_nonce_pkce_s256_and_rejects_endpoint_query_collisions() {
    let transport = CountingTransport::new(String::new());
    let calls = Arc::clone(&transport.calls);
    let client = OidcClient::with_transport(client_config(), transport).unwrap_or_else(|e| panic!("{e}"));

    let valid_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    // Missing verifier when uses_pkce=true fails BEFORE discovery.
    let missing_pkce = AuthorizationState {
        state: "s-1".to_owned(),
        nonce: Some("n-1".to_owned()),
        code_verifier: None,
        code_challenge: None,
        code_challenge_method: None,
    };
    assert!(matches!(
        client.authorization_url_with_state(missing_pkce, &[]).await,
        Err(OidcError::Configuration(_))
    ));

    // Weak `plain` method fails BEFORE discovery.
    let plain_pkce = AuthorizationState {
        state: "s-1".to_owned(),
        nonce: Some("n-1".to_owned()),
        code_verifier: Some(valid_verifier.to_owned()),
        code_challenge: Some(valid_verifier.to_owned()),
        code_challenge_method: Some("plain".to_owned()),
    };
    assert!(matches!(
        client.authorization_url_with_state(plain_pkce, &[]).await,
        Err(OidcError::Configuration(_))
    ));

    // Missing nonce when uses_nonce=true fails BEFORE discovery.
    let missing_nonce = AuthorizationState {
        state: "s-1".to_owned(),
        nonce: None,
        code_verifier: Some(valid_verifier.to_owned()),
        code_challenge: None,
        code_challenge_method: None,
    };
    assert!(matches!(
        client.authorization_url_with_state(missing_nonce, &[]).await,
        Err(OidcError::Configuration(_))
    ));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // Valid verifier with omitted challenge/method derives S256 automatically.
    let derived_state = AuthorizationState {
        state: "s-1".to_owned(),
        nonce: Some("n-1".to_owned()),
        code_verifier: Some(valid_verifier.to_owned()),
        code_challenge: None,
        code_challenge_method: None,
    };
    let req = client
        .authorization_url_with_state(derived_state, &[])
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(req.state.code_challenge_method.as_deref(), Some("S256"));
    assert_eq!(
        req.state.code_challenge.as_deref(),
        Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
    );

    // Direct `build_authorization_url` rejects non-SHA-256 precomputed `S256` challenges.
    let bogus_pkce = AuthorizationState {
        state: "s-1".to_owned(),
        nonce: Some("n-1".to_owned()),
        code_verifier: None,
        code_challenge: Some("not-a-32-byte-digest".to_owned()),
        code_challenge_method: Some("S256".to_owned()),
    };
    let ok_auth_url = url::Url::parse("https://idp.example.com/authorize").unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        laravel_rust_oidc_core::build_authorization_url(
            &ok_auth_url,
            CLIENT,
            "https://app.example.com/cb",
            &["openid".to_owned()],
            &bogus_pkce,
            &[],
        ),
        Err(OidcError::Configuration(_))
    ));

    // Endpoint queries containing managed protocol names are rejected.
    let dup_auth_url = url::Url::parse("https://idp.example.com/authorize?tenant=a&state=injected")
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        laravel_rust_oidc_core::build_authorization_url(
            &dup_auth_url,
            CLIENT,
            "https://app.example.com/cb",
            &["openid".to_owned()],
            &req.state,
            &[],
        ),
        Err(OidcError::Configuration(_))
    ));
    assert!(matches!(
        build_logout_url(
            "https://idp.example.com/logout?post_logout_redirect_uri=https://evil.example.com/",
            &LogoutParams::default(),
            false,
        ),
        Err(OidcError::Configuration(_))
    ));
}

#[tokio::test]
async fn lower_level_entry_points_enforce_https_clock_skew_token_type_and_userinfo_content_type() {
    // 1. Direct ReqwestTransport rejects plain http:// by default.
    let transport = laravel_rust_oidc_core::ReqwestTransport::new().unwrap_or_else(|e| panic!("{e}"));
    let err = transport
        .send(HttpRequest {
            method: HttpMethod::Get,
            url: url::Url::parse("http://127.0.0.1:9/test").unwrap_or_else(|e| panic!("{e}")),
            headers: Vec::new(),
            body: None,
        })
        .await;
    assert!(matches!(err, Err(OidcError::UnsafeUrl(_))));

    // 2. Direct verify_id_token enforces MAX_CLOCK_SKEW (10 minutes).
    let kp = ed25519();
    let keys = [key_from(&ed_jwk(&kp, "k"))];
    let tok = sign_ed(&kp, &json!({"alg": "EdDSA"}), &claims());
    let mut bad_opts = opts(vec![SigningAlgorithm::EdDsa]);
    bad_opts.clock_skew = Duration::from_secs(601);
    assert!(matches!(
        verify_id_token(&tok, &keys, &bad_opts),
        Err(OidcError::Configuration(_))
    ));

    // 3. Token exchange rejects missing or non-Bearer token_type, accepts case-insensitive bearer.
    struct FixedResponseTransport(HttpResponse);
    impl HttpTransport for FixedResponseTransport {
        fn send<'a>(&'a self, _req: HttpRequest) -> HttpFuture<'a> {
            let resp = self.0.clone();
            Box::pin(async move { Ok(resp) })
        }
    }
    let mut cfg = client_config();
    cfg.discover = false;
    cfg.authorization_endpoint = Some("https://idp.example.com/auth".to_owned());
    cfg.token_endpoint = Some("https://idp.example.com/token".to_owned());
    cfg.userinfo_endpoint = Some("https://idp.example.com/userinfo".to_owned());
    cfg.static_keys = vec![key_from(&ed_jwk(&kp, "k"))];
    let st = saved_state(Some("n-1"), Some("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"));

    for bad_body in [
        json!({"access_token": "a", "id_token": tok}).to_string(),
        json!({"access_token": "a", "token_type": "DPoP", "id_token": tok}).to_string(),
    ] {
        let c = OidcClient::with_transport(cfg.clone(), FixedResponseTransport(json_response(bad_body)))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(
            c.exchange_code("code-1", "state-1", &st).await,
            Err(OidcError::InvalidToken(_))
        ));
    }

    let mut claims_with_email = claims();
    claims_with_email["email"] = json!("ada@example.com");
    let tok_email = sign_ed(&kp, &json!({"alg": "EdDSA"}), &claims_with_email);
    let bearer_lower =
        json!({"access_token": "a", "token_type": "bearer", "id_token": tok_email}).to_string();
    let ok_client =
        OidcClient::with_transport(cfg.clone(), FixedResponseTransport(json_response(bearer_lower)))
            .unwrap_or_else(|e| panic!("{e}"));
    assert!(ok_client.exchange_code("code-1", "state-1", &st).await.is_ok());

    // 4. UserInfo rejects unrecognized, malformed (`+json`, `/+json`, `text/html+json`), or missing Content-Type.
    for bad_ct in [
        None,
        Some("text/html"),
        Some("text/plain"),
        Some("+json"),
        Some("application/+json"),
        Some("text/foo+json"),
    ] {
        let headers = bad_ct
            .map(|ct| vec![("content-type".to_owned(), ct.to_owned())])
            .unwrap_or_default();
        let resp = HttpResponse {
            status: 200,
            headers,
            body: br#"{"sub":"user-42"}"#.to_vec(),
        };
        let c = OidcClient::with_transport(cfg.clone(), FixedResponseTransport(resp))
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(
            c.fetch_userinfo("acc", "user-42").await,
            Err(OidcError::UserInfoFailed(_))
        ));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_discovery_failures_coalesce_and_jwks_rotation_works_with_unlabelled_keys_and_userinfo() {
    // 1. Concurrent discovery failures coalesce to 1 outbound HTTP fetch.
    struct FailingDiscoveryTransport {
        calls: Arc<AtomicUsize>,
    }
    impl HttpTransport for FailingDiscoveryTransport {
        fn send<'a>(&'a self, _req: HttpRequest) -> HttpFuture<'a> {
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(120)).await;
                Ok(HttpResponse {
                    status: 503,
                    headers: Vec::new(),
                    body: Vec::new(),
                })
            })
        }
    }
    let disc_calls = Arc::new(AtomicUsize::new(0));
    let client = Arc::new(
        OidcClient::with_transport(
            client_config(),
            FailingDiscoveryTransport {
                calls: Arc::clone(&disc_calls),
            },
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let client = Arc::clone(&client);
        tasks.push(tokio::spawn(async move { client.discover().await }));
    }
    for task in tasks {
        assert!(matches!(
            task.await.unwrap_or_else(|e| panic!("{e}")),
            Err(OidcError::DiscoveryFailed(_))
        ));
    }
    assert_eq!(disc_calls.load(Ordering::SeqCst), 1);

    // 1b. Concurrent discovery successes with `discovery_cache_ttl = Duration::ZERO` still return
    //     `Ok` to every waiting caller (instead of reporting `DiscoveryFailed`).
    let mut zero_ttl_cfg = client_config();
    zero_ttl_cfg.discovery_cache_ttl = Duration::ZERO;
    struct SlowOkDiscoveryTransport {
        calls: Arc<AtomicUsize>,
    }
    impl HttpTransport for SlowOkDiscoveryTransport {
        fn send<'a>(&'a self, _req: HttpRequest) -> HttpFuture<'a> {
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(80)).await;
                Ok(json_response(discovery_json()))
            })
        }
    }
    let ok_disc_calls = Arc::new(AtomicUsize::new(0));
    let zero_client = Arc::new(
        OidcClient::with_transport(
            zero_ttl_cfg,
            SlowOkDiscoveryTransport {
                calls: Arc::clone(&ok_disc_calls),
            },
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    let mut ok_tasks = Vec::new();
    for _ in 0..8 {
        let client = Arc::clone(&zero_client);
        ok_tasks.push(tokio::spawn(async move { client.discover().await }));
    }
    for task in ok_tasks {
        assert!(task.await.unwrap_or_else(|e| panic!("{e}")).is_ok());
    }
    assert_eq!(ok_disc_calls.load(Ordering::SeqCst), 1);

    // 2. Unlabelled key in remote JWKS does NOT suppress rotation recovery on unknown `kid`,
    //    and signed `application/jwt` UserInfo shares the same rotation recovery path.
    struct RotatingTransport {
        jwks_calls: Arc<AtomicUsize>,
        jwks_v1: String,
        jwks_v2: String,
        signed_userinfo: String,
    }
    impl HttpTransport for RotatingTransport {
        fn send<'a>(&'a self, req: HttpRequest) -> HttpFuture<'a> {
            let jwks_calls = Arc::clone(&self.jwks_calls);
            let v1 = self.jwks_v1.clone();
            let v2 = self.jwks_v2.clone();
            let ui = self.signed_userinfo.clone();
            Box::pin(async move {
                match req.url.path() {
                    "/.well-known/openid-configuration" => Ok(json_response(
                        json!({
                            "issuer": ISSUER,
                            "authorization_endpoint": "https://idp.example.com/authorize",
                            "token_endpoint": "https://idp.example.com/token",
                            "userinfo_endpoint": "https://idp.example.com/userinfo",
                            "jwks_uri": "https://idp.example.com/jwks.json"
                        })
                        .to_string(),
                    )),
                    "/jwks.json" => {
                        let n = jwks_calls.fetch_add(1, Ordering::SeqCst);
                        Ok(json_response(if n == 0 { v1 } else { v2 }))
                    }
                    "/userinfo" => Ok(HttpResponse {
                        status: 200,
                        headers: vec![("content-type".to_owned(), "application/jwt".to_owned())],
                        body: ui.into_bytes(),
                    }),
                    other => Err(OidcError::Http(format!("unexpected path {other}"))),
                }
            })
        }
    }

    let unlabelled_kp = ed25519();
    let rotated_kp = ed25519();
    let unlabelled_jwk = json!({
        "kty": "OKP", "crv": "Ed25519", "use": "sig", "alg": "EdDSA",
        "x": URL_SAFE_NO_PAD.encode(unlabelled_kp.public_key().as_ref())
    });
    let rotated_jwk = ed_jwk(&rotated_kp, "rot-2");
    let signed_ui = sign_ed(
        &rotated_kp,
        &json!({"alg": "EdDSA", "kid": "rot-2"}),
        &json!({"iss": ISSUER, "aud": CLIENT, "sub": "user-42", "email": "rot@example.com"}),
    );

    let jwks_calls = Arc::new(AtomicUsize::new(0));
    let mut cfg = client_config();
    cfg.jwks_refresh_cooldown = Duration::ZERO;
    let client = OidcClient::with_transport(
        cfg,
        RotatingTransport {
            jwks_calls: Arc::clone(&jwks_calls),
            jwks_v1: json!({"keys": [unlabelled_jwk.clone()]}).to_string(),
            jwks_v2: json!({"keys": [unlabelled_jwk, rotated_jwk]}).to_string(),
            signed_userinfo: signed_ui,
        },
    )
    .unwrap_or_else(|e| panic!("{e}"));

    // Warm JWKS cache with only the unlabelled key.
    let tok_no_kid = sign_ed(&unlabelled_kp, &json!({"alg": "EdDSA"}), &claims());
    assert!(
        client
            .verify_id_token(&tok_no_kid, Some("n-1"), None)
            .await
            .is_ok()
    );
    assert_eq!(jwks_calls.load(Ordering::SeqCst), 1);

    // Signed UserInfo with rotated `kid: "rot-2"` MUST NOT fall back to the unlabelled JWKS key;
    // it triggers JWKS refresh and succeeds.
    let ui_claims = client
        .fetch_userinfo("access-tok", "user-42")
        .await
        .unwrap_or_else(|e| panic!("signed userinfo rotation failed: {e}"));
    assert_eq!(
        ui_claims.get("email").and_then(Value::as_str),
        Some("rot@example.com")
    );
    assert_eq!(jwks_calls.load(Ordering::SeqCst), 2);
}
