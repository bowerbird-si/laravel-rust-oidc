# Cookbook

Complete recipes for session-bound OIDC callbacks, nested role claims, RP-Initiated Logout, non-RS256 providers, static keys, and offline tests.

## 1. Session-bound login callback and safe account linking

**Goal:** Persist `AuthorizationState` as JSON in a server-side session, consume it atomically on callback, and link accounts safely on `(issuer, sub)` or verified email.

```rust
use laravel_rust_oidc::{AuthorizationState, OidcClient, OidcError, OidcUser};

async fn begin_oidc_login(client: &OidcClient) -> laravel_rust_oidc::Result<(String, String)> {
    let auth = client.authorization_url(&[("prompt", "select_account")]).await?;
    let serialized_state = serde_json::to_string(&auth.state)
        .map_err(|err| OidcError::Configuration(err.to_string()))?;
    // Store `serialized_state` in a server-side session keyed by an HttpOnly, Secure, SameSite=Lax cookie.
    Ok((auth.url.to_string(), serialized_state))
}

async fn finish_oidc_login(
    client: &OidcClient,
    code: &str,
    returned_state: &str,
    popped_session_json: Option<String>,
) -> laravel_rust_oidc::Result<(String, String, Option<String>)> {
    let raw_state = popped_session_json.ok_or(OidcError::InvalidState)?;
    let saved_state: AuthorizationState =
        serde_json::from_str(&raw_state).map_err(|_| OidcError::InvalidState)?;

    let user: OidcUser = client
        .exchange_code(code, returned_state, &saved_state)
        .await?;

    // Primary account key: stable (issuer, sub) pair.
    let issuer = client.config().issuer.clone();
    let subject = user.id().to_owned();

    // Only auto-link by email when the provider explicitly verified it.
    let verified_email = if user.email_verified == Some(true) {
        user.email.clone()
    } else {
        None
    };

    Ok((issuer, subject, verified_email))
}
```

**Pitfalls:**
- Always delete the stored `AuthorizationState` from the session *before* awaiting `exchange_code`, so a failed or replayed callback cannot reuse the same `state` or `nonce`.
- Regenerate the browser session ID after sign-in succeeds to prevent session fixation.
- Passing reserved protocol keys (`client_id`, `redirect_uri`, `scope`, `response_type`, `state`, `nonce`, `code_challenge`, `code_challenge_method`) in `extra_parameters` returns `OidcError::Configuration`.

## 2. Extract nested groups, namespaced claims, and display names

**Goal:** Read Keycloak-style nested role arrays (`realm_access.roles`), literal namespaced keys containing dots (`https://example.com/roles`), and BookStack-style pipe-delimited display names (`given_name|family_name`).

```rust
use laravel_rust_oidc::OidcUser;

fn map_directory_profile(user: &OidcUser) -> (String, Vec<String>) {
    // Try pipe-separated claim specs, falling back to `name`, `nickname`, or `sub`.
    let display_name = user
        .display_name("given_name|family_name")
        .or_else(|| user.name.clone())
        .or_else(|| user.nickname.clone())
        .unwrap_or_else(|| user.id().to_owned());

    // `claim_string_list` checks literal top-level keys first (for URL-namespaced claims),
    // then walks `.`-separated segments (for nested objects like Keycloak `realm_access.roles`).
    let roles = user
        .claim_string_list("https://example.com/roles")
        .or_else(|| user.claim_string_list("realm_access.roles"))
        .or_else(|| user.groups.clone())
        .unwrap_or_default();

    (display_name, roles)
}
```

**How it works:**
- `OidcUser::claim` checks an exact top-level key match before splitting on `.`, so both `"https://example.com/roles"` and `"realm_access.roles"` work without escaping.
- `OidcUser::display_name("given_name|family_name")` joins non-empty matching claims with spaces, mirroring BookStack's `OIDC_DISPLAY_NAME_CLAIMS`.
- If UserInfo returns a different `email` than the ID token without supplying a boolean `email_verified`, `merge_userinfo` clears `email_verified` rather than carrying over the old flag.

## 3. RP-Initiated Logout with safe fallback

**Goal:** Redirect signing-out users to the provider's `end_session_endpoint` when advertised, passing `id_token_hint`, and fall back to a local redirect when the provider does not support RP-Initiated Logout.

```rust
use laravel_rust_oidc::{LogoutParams, OidcClient, OidcError};

async fn logout_redirect_target(
    client: &OidcClient,
    id_token_hint: Option<&str>,
) -> laravel_rust_oidc::Result<String> {
    // Always use an application-controlled post-logout URL, never an untrusted query parameter.
    let post_logout = "https://app.example.com/signed-out";

    match client
        .logout_url(&LogoutParams {
            id_token_hint,
            post_logout_redirect_uri: Some(post_logout),
            client_id: None,
            state: None,
        })
        .await
    {
        Ok(url) => Ok(url.to_string()),
        Err(OidcError::Configuration(_)) => Ok(post_logout.to_owned()),
        Err(err) => Err(err),
    }
}
```

**Pitfalls:**
- Store only the raw ID token you need in the server-side session (`user.tokens.id_token`); `OidcTokens` redacts tokens in `Debug` and zeroizes them on drop.
- If the provider's `end_session_endpoint` is absent from discovery and `OIDC_END_SESSION_ENDPOINT` is unset, `logout_url` returns `OidcError::Configuration`.

## 4. Non-RS256 providers, `client_secret_post`, and multi-audience tokens

**Goal:** Connect to an identity provider that signs with `ES256` or `EdDSA`, expects client credentials in the token POST body, or issues multi-audience ID tokens with `azp == client_id`.

```rust
use laravel_rust_oidc::{
    OidcClient, OidcClientConfig, SigningAlgorithm, TokenEndpointAuthMethod,
};

fn build_es256_client() -> laravel_rust_oidc::Result<OidcClient> {
    let mut cfg = OidcClientConfig::new(
        "https://idp.example.com",
        "web-app",
        "client-secret",
        "https://app.example.com/auth/oidc/callback",
    );
    cfg.allowed_algorithms = vec![SigningAlgorithm::Es256, SigningAlgorithm::EdDsa];
    cfg.token_auth_method = TokenEndpointAuthMethod::ClientSecretPost;
    cfg.always_fetch_userinfo = true;

    // Allow multi-audience ID tokens only for explicitly trusted peer audiences:
    cfg.require_single_audience = false;
    cfg.trusted_audiences = vec!["https://api.example.com".to_owned()];

    OidcClient::new(cfg)
}
```

**How it works:**
- By default, `OidcClientConfig` pins `[SigningAlgorithm::Rs256]`, uses RFC 6749 §2.3.1 `ClientSecretBasic`, and requires single-audience `aud == client_id`.
- Even with `require_single_audience = false`, OIDC Core §3.1.3.7 still requires `azp == client_id` whenever `aud` contains multiple entries, and every additional audience must appear in `trusted_audiences`.

## 5. Manual endpoints and static public keys (no discovery)

**Goal:** Authenticate against an internal or air-gapped IdP that does not expose `.well-known/openid-configuration`, pinning a static PEM or JWK public key.

```rust
use laravel_rust_oidc::{OidcClient, OidcClientConfig, SigningAlgorithm, VerificationKey};

fn build_manual_client(public_key_pem: &str) -> laravel_rust_oidc::Result<OidcClient> {
    let mut cfg = OidcClientConfig::new(
        "https://sso.internal.example",
        "docs-portal",
        "client-secret",
        "https://docs.internal.example/auth/oidc/callback",
    );
    cfg.discover = false;
    cfg.authorization_endpoint = Some("https://sso.internal.example/oauth2/authorize".to_owned());
    cfg.token_endpoint = Some("https://sso.internal.example/oauth2/token".to_owned());
    cfg.userinfo_endpoint = Some("https://sso.internal.example/oauth2/userinfo".to_owned());
    cfg.allowed_algorithms = vec![SigningAlgorithm::Rs256];
    cfg.static_keys = vec![VerificationKey::from_pem_or_jwk(public_key_pem)?];

    OidcClient::new(cfg)
}
```

**Pitfalls:**
- When `discover = false`, `validate()` requires `authorization_endpoint`, `token_endpoint`, and at least one of `static_keys` or `jwks_uri`.
- A `CERTIFICATE` PEM passed to `VerificationKey::from_pem_or_jwk` is treated as a public-key container only; certificate chains and X.509 validity dates are not checked.

## 6. Offline integration testing with a custom `HttpTransport`

**Goal:** Test the full discovery, PKCE, signature verification, and UserInfo pipeline deterministically without network calls using `OidcClient::with_transport` and a fixed clock (`now_unix_secs`).

See [`crates/laravel-rust-oidc/examples/quickstart.rs`](../crates/laravel-rust-oidc/examples/quickstart.rs) for the complete runnable program (`cargo run --example quickstart`). The core wiring is:

```rust
use laravel_rust_oidc::{
    HttpFuture, HttpRequest, HttpResponse, HttpTransport, OidcClient, OidcClientConfig,
    SigningAlgorithm, VerificationKey,
};

struct StubTransport;

impl HttpTransport for StubTransport {
    fn send<'a>(&'a self, _request: HttpRequest) -> HttpFuture<'a> {
        Box::pin(async move {
            Ok(HttpResponse {
                status: 200,
                headers: vec![("content-type".to_owned(), "application/json".to_owned())],
                body: b"{}".to_vec(),
            })
        })
    }
}

fn build_test_client(jwk_json: &str) -> laravel_rust_oidc::Result<OidcClient<StubTransport>> {
    let mut cfg = OidcClientConfig::new(
        "https://idp.example.com",
        "test-app",
        "test-secret",
        "https://app.example.com/callback",
    );
    cfg.allowed_algorithms = vec![SigningAlgorithm::EdDsa];
    cfg.static_keys = vec![VerificationKey::from_jwk_json(jwk_json)?];
    cfg.now_unix_secs = Some(1_800_000_000);

    OidcClient::with_transport(cfg, StubTransport)
}
```

In Laravel for Rust tests, you can also register `OidcServiceProvider::new().with_config(cfg)` to inject a prebuilt `OidcClientConfig` without touching process environment variables.
