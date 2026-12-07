# Getting started

Add `laravel-rust-oidc` to your Rust project, configure `OIDC_*` environment variables, and verify your first OpenID Connect login callback.

## Install

Add the crate to `Cargo.toml`:

```toml
[dependencies]
laravel-rust-oidc = "0.1"
```

If you want only the framework-free client without Laravel for Rust, depend on `laravel-rust-oidc-core = "0.1"`.

## Configure Laravel for Rust

Set the `OIDC_*` environment variables:

```shellscript
OIDC_BASE_URL=https://idp.example.com
OIDC_CLIENT_ID=my-client
OIDC_CLIENT_SECRET=my-secret
OIDC_REDIRECT_URI=https://app.example.com/auth/oidc/callback
# Optional overrides:
# OIDC_SCOPES="openid email profile groups"
# OIDC_ALLOWED_ALGORITHMS="RS256"
# OIDC_JWT_PUBLIC_KEY="-----BEGIN PUBLIC KEY-----..."
```

`OIDC_BASE_URL` is the issuer, and it must match the `issuer` in your provider's `.well-known/openid-configuration` exactly, including any trailing slash. Logins without an email address fail with `OidcError::EmptyEmail` unless you set `OIDC_REQUIRE_EMAIL=false`.

Register `OidcServiceProvider` when booting your application:

```rust
use laravel::foundation::Application;
use laravel_rust_oidc::OidcServiceProvider;

fn configure() {
    let _ = Application::configure().with_providers(|providers| {
        providers.add(OidcServiceProvider::new());
    });
}
```

## Redirect and handle the callback

Call `authorization_url` to generate a CSPRNG `state`, `nonce`, and PKCE `S256` verifier. Persist `auth.state` in the user's session, redirect to `auth.url`, and pass the saved state to `exchange_code` on the callback:

```rust
use laravel_rust_oidc::{OidcClient, OidcClientConfig};

async fn start_login(client: &OidcClient) -> laravel_rust_oidc::Result<()> {
    let auth = client.authorization_url(&[]).await?;
    // Persist `auth.state` (Serialize + Deserialize) in the user's session, then redirect to `auth.url`.
    let _redirect_to = auth.url;
    Ok(())
}
```

Run the included offline example to see discovery, PKCE, signature verification, UserInfo merging, dot-path claim lookup, and RP-Initiated Logout end to end with zero network calls:

```shellscript
cargo run --example quickstart
```

## Manual endpoints without discovery

If your identity provider does not expose `.well-known/openid-configuration`, set `discover = false` (or `OIDC_DISCOVER=false`) and provide `authorization_endpoint`, `token_endpoint`, and either `static_keys` or `jwks_uri`.

## Next

- [Migrating from PHP](migrating-from-php.md) for PHP-to-Rust equivalents and intentional differences.
- [Security](security.md) for algorithm pinning, JWKS caching limits, and application responsibilities.
