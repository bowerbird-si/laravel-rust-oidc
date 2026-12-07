//! Quick start: offline end-to-end OpenID Connect flow using a local Ed25519 keypair and
//! an in-memory mock transport (zero network calls).

use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel_rust_oidc::{
    HttpFuture, HttpRequest, HttpResponse, HttpTransport, LogoutParams, OidcClient, OidcClientConfig,
    SigningAlgorithm, VerificationKey, compute_at_hash,
};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::json;

struct DemoIdp {
    keypair: Arc<Ed25519KeyPair>,
    expected_nonce: Arc<Mutex<String>>,
}

impl HttpTransport for DemoIdp {
    fn send<'a>(&'a self, request: HttpRequest) -> HttpFuture<'a> {
        let keypair = Arc::clone(&self.keypair);
        let expected_nonce = Arc::clone(&self.expected_nonce);
        Box::pin(async move {
            let body = match request.url.path() {
                "/.well-known/openid-configuration" => json!({
                    "issuer": "https://idp.example.com",
                    "authorization_endpoint": "https://idp.example.com/authorize",
                    "token_endpoint": "https://idp.example.com/token",
                    "userinfo_endpoint": "https://idp.example.com/userinfo",
                    "end_session_endpoint": "https://idp.example.com/logout"
                })
                .to_string(),
                "/token" => {
                    let nonce = expected_nonce.lock().map(|g| g.clone()).unwrap_or_default();
                    let access_token = "demo-access-token";
                    let header = URL_SAFE_NO_PAD
                        .encode(json!({"alg": "EdDSA", "typ": "JWT", "kid": "demo-1"}).to_string());
                    let now = 1_800_000_000_i64;
                    let payload = URL_SAFE_NO_PAD.encode(
                        json!({
                            "iss": "https://idp.example.com",
                            "sub": "user-42",
                            "aud": "my-app",
                            "exp": now + 600,
                            "iat": now,
                            "nonce": nonce,
                            "at_hash": compute_at_hash(access_token, SigningAlgorithm::EdDsa),
                            "name": "Ada Lovelace"
                        })
                        .to_string(),
                    );
                    let signing_input = format!("{header}.{payload}");
                    let sig = URL_SAFE_NO_PAD.encode(keypair.sign(signing_input.as_bytes()));
                    let id_token = format!("{signing_input}.{sig}");

                    json!({
                        "access_token": access_token,
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "id_token": id_token
                    })
                    .to_string()
                }
                "/userinfo" => json!({
                    "sub": "user-42",
                    "email": "ada@example.com",
                    "email_verified": true,
                    "realm_access": { "roles": ["engineering", "maintainers"] }
                })
                .to_string(),
                _ => "{}".to_owned(),
            };

            Ok(HttpResponse {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                body: body.into_bytes(),
            })
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let rng = SystemRandom::new();
    let pkcs8 =
        Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "failed to generate ephemeral Ed25519 test key")?;
    let keypair = Arc::new(
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| "failed to load ephemeral Ed25519 test key")?,
    );

    let jwk_json = json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": "demo-1",
        "use": "sig",
        "alg": "EdDSA",
        "x": URL_SAFE_NO_PAD.encode(keypair.public_key().as_ref())
    })
    .to_string();

    let mut config = OidcClientConfig::new(
        "https://idp.example.com",
        "my-app",
        "client-secret",
        "https://app.example.com/auth/oidc/callback",
    );
    config.allowed_algorithms = vec![SigningAlgorithm::EdDsa];
    config.static_keys = vec![VerificationKey::from_jwk_json(&jwk_json)?];
    config.now_unix_secs = Some(1_800_000_000);

    let shared_nonce = Arc::new(Mutex::new(String::new()));
    let client = OidcClient::with_transport(
        config,
        DemoIdp {
            keypair,
            expected_nonce: Arc::clone(&shared_nonce),
        },
    )?;

    let auth = client.authorization_url(&[]).await?;
    // Persist `auth.state` in the user's session before redirecting the browser to `auth.url`.
    let saved_state = auth.state;
    if let Ok(mut guard) = shared_nonce.lock() {
        *guard = saved_state.nonce.clone().unwrap_or_default();
    }

    // Simulate the identity provider redirecting the browser back with `code` and `state` query
    // parameters; in a web handler, read both from the incoming callback request and consume
    // `saved_state` from the session.
    let returned_state = auth
        .url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default();
    let user = client
        .exchange_code("demo-auth-code", &returned_state, &saved_state)
        .await?;

    let logout = client
        .logout_url(&LogoutParams {
            id_token_hint: user.tokens.id_token.as_deref(),
            post_logout_redirect_uri: Some("https://app.example.com/"),
            client_id: None,
            state: None,
        })
        .await?;

    println!(
        "Verified OIDC user sub={} email={} roles={:?} logout_host={}",
        user.id(),
        user.email.as_deref().unwrap_or(""),
        user.claim_string_list("realm_access.roles").unwrap_or_default(),
        logout.host_str().unwrap_or("")
    );

    Ok(())
}
