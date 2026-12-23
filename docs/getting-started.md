# Getting started

Install `laravel-rust-oidc`, configure `OIDC_*` environment variables, register `OidcServiceProvider`, and complete an OpenID Connect login flow.

## Choose a crate

| Crate | Framework dependency | Use when |
| --- | --- | --- |
| `laravel-rust-oidc` | `laravel-rust` 0.5 | Integrating OIDC login into a Laravel for Rust application via `OidcServiceProvider` and `OidcConfig`. |
| `laravel-rust-oidc-core` | none | Embedding an async OIDC client in a standalone Axum/Tokio service, CLI, or custom web framework. |

Both crates enforce `#![forbid(unsafe_code)]` and use `ring` + `rustls` with `webpki-roots` (no OpenSSL dependency).

## Install

Add the Laravel adapter from crates.io:

```sh
cargo add laravel-rust-oidc@0.5
```

Or add it to `Cargo.toml`:

```toml
[dependencies]
laravel-rust-oidc = "0.5"
```

For the framework-free core client only:

```toml
[dependencies]
laravel-rust-oidc-core = "0.5"
```

## Configure Laravel for Rust

`OidcConfig` discovers both `kovah/laravel-socialite-oidc` and BookStack `OIDC_*` environment variables:

```dotenv
OIDC_BASE_URL=https://idp.example.com
OIDC_CLIENT_ID=my-client
OIDC_CLIENT_SECRET=my-secret
OIDC_REDIRECT_URI=https://app.example.com/auth/oidc/callback
# Optional overrides:
# OIDC_SCOPES="openid email profile groups"
# OIDC_ALLOWED_ALGORITHMS="RS256"
# OIDC_TOKEN_AUTH_METHOD=client_secret_basic
# OIDC_REQUIRE_EMAIL=true
```

| Environment variable | Alias | Default | Purpose |
| --- | --- | --- | --- |
| `OIDC_BASE_URL` | `OIDC_ISSUER` | `""` | Exact expected issuer (must match discovery `issuer` byte for byte, including any trailing slash). |
| `OIDC_CLIENT_ID` | — | `""` | OAuth 2.0 client identifier. |
| `OIDC_CLIENT_SECRET` | — | `""` | OAuth 2.0 client secret (redacted in `Debug`, zeroized on drop). |
| `OIDC_REDIRECT_URI` | — | `""` | Registered HTTPS callback URL. |
| `OIDC_SCOPES` | — | `openid email profile` | Space- or comma-separated scopes (must include `openid`). |
| `OIDC_ALLOWED_ALGORITHMS` | — | `RS256` | Comma- or space-separated pinned asymmetric JWS algorithms (`RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA`). |
| `OIDC_JWT_PUBLIC_KEY` | `OIDC_PUBLIC_KEY` | unset | Static PEM or JWK verification key (skips remote JWKS fetch when set). |
| `OIDC_DISCOVER` | `OIDC_ISSUER_DISCOVER` | `true` | Fetch `.well-known/openid-configuration` automatically. |
| `OIDC_AUTH_ENDPOINT` | — | discovered | Manual authorization endpoint override. |
| `OIDC_TOKEN_ENDPOINT` | — | discovered | Manual token endpoint override. |
| `OIDC_USERINFO_ENDPOINT` | — | discovered | Manual UserInfo endpoint override. |
| `OIDC_JWKS_URI` | — | discovered | Manual JWKS URI override. |
| `OIDC_END_SESSION_ENDPOINT` | — | discovered | Manual RP-Initiated Logout endpoint override. |
| `OIDC_USES_NONCE` | — | `true` | Send and verify OIDC `nonce` in ID tokens. |
| `OIDC_USES_PKCE` | — | `true` | Send PKCE `S256` challenge and verifier. |
| `OIDC_REQUIRE_EMAIL` | — | `true` | Fail with `OidcError::EmptyEmail` if neither ID token nor UserInfo contains `email`. |
| `OIDC_CLOCK_SKEW_SECONDS` | — | `60` | Allowed clock skew for `exp`, `nbf`, and `iat` (maximum 600 s). |
| `OIDC_JWKS_CACHE_TTL_SECONDS` | — | `3600` | Remote JWKS cache TTL in seconds. |
| `OIDC_TOKEN_AUTH_METHOD` | — | `client_secret_basic` | Token endpoint client auth: `client_secret_basic` or `client_secret_post`. |

Register `OidcServiceProvider` during application bootstrap:

```rust
use laravel::foundation::Application;
use laravel_rust_oidc::OidcServiceProvider;

fn configure() {
    let _ = Application::configure().with_providers(|providers| {
        providers.add(OidcServiceProvider::new());
    });
}
```

When `OIDC_BASE_URL`, `OIDC_CLIENT_ID`, and `OIDC_REDIRECT_URI` are set, `OidcServiceProvider::boot` validates `OidcConfig::to_client_config()` immediately so misconfigured algorithms, non-HTTPS endpoints, or missing `openid` scopes fail fast at startup. Resolve the singleton `OidcClient` from the container in your route handlers (for example via `laravel::container::Inject<OidcClient>` or `container.resolve::<OidcClient>().await`).

## Redirect, callback, and logout

Every login takes two HTTP round trips plus an optional RP-Initiated Logout redirect:

```rust
use laravel_rust_oidc::{AuthorizationState, LogoutParams, OidcClient, OidcError, OidcUser};

/// Step 1: redirect handler — save `auth.state` in the user's session and redirect to `auth.url`.
async fn start_login(
    client: &OidcClient,
    save_state: impl FnOnce(AuthorizationState),
) -> laravel_rust_oidc::Result<String> {
    let auth = client.authorization_url(&[]).await?;
    save_state(auth.state);
    Ok(auth.url.to_string())
}

/// Step 2: callback handler — take (delete) `AuthorizationState` from the session before exchanging.
async fn handle_callback(
    client: &OidcClient,
    callback_code: &str,
    callback_state: &str,
    take_saved_state: impl FnOnce() -> Option<AuthorizationState>,
) -> laravel_rust_oidc::Result<OidcUser> {
    let saved_state = take_saved_state().ok_or(OidcError::InvalidState)?;
    let user = client
        .exchange_code(callback_code, callback_state, &saved_state)
        .await?;

    // Inspect typed fields or nested dot-path claims:
    let _subject = user.id();
    let _roles = user.claim_string_list("realm_access.roles");
    let _display = user.display_name("given_name|family_name");
    Ok(user)
}

/// Step 3 (optional): build an RP-Initiated Logout redirect URL.
async fn build_logout_redirect(client: &OidcClient, user: &OidcUser) -> Option<String> {
    client
        .logout_url(&LogoutParams {
            id_token_hint: user.tokens.id_token.as_deref(),
            post_logout_redirect_uri: Some("https://app.example.com/"),
            client_id: None,
            state: None,
        })
        .await
        .ok()
        .map(|url| url.to_string())
}
```

`AuthorizationState` implements `Serialize` and `Deserialize` so you can store it directly in a server-side session or encrypted session cookie. Always remove it from the session before calling `exchange_code` so callbacks cannot be replayed.

## Run the offline quickstart example

The repository includes an offline end-to-end example using an ephemeral Ed25519 keypair and an in-memory `HttpTransport` covering discovery, PKCE, signature verification, UserInfo merging, dot-path claims, and RP-Initiated Logout with zero network calls:

```sh
cargo run --example quickstart
```

## Manual endpoints without discovery

If your identity provider does not serve `.well-known/openid-configuration`, disable discovery (`OIDC_DISCOVER=false` or `cfg.discover = false`) and supply `authorization_endpoint`, `token_endpoint`, and either `static_keys` (`OIDC_JWT_PUBLIC_KEY`) or `jwks_uri` (`OIDC_JWKS_URI`).

## Next steps

- Copy end-to-end patterns for session handling, claims, non-RS256 providers, and offline tests in the [Cookbook](cookbook.md).
- Review algorithm pinning, JWKS limits, and application obligations in [Security](security.md).
- Diagnose `OidcError` variants and provider quirks in [Troubleshooting](troubleshooting.md).
- Map PHP `kovah/laravel-socialite-oidc` and BookStack calls in [Migrating from PHP](migrating-from-php.md).

For native Apple sign-in, see the [Sign in with Apple guide](apple.md).
