# laravel-rust-oidc

Rust port of `kovah/laravel-socialite-oidc` v0.8.0: OpenID Connect 1.0 discovery, PKCE (`S256`), JWKS caching, and mandatory JWT verification.

`laravel-rust-oidc-core` provides the framework-free async OIDC client on pure-Rust `ring` and `rustls` (no OpenSSL). `laravel-rust-oidc` adds `OidcConfig` and `OidcServiceProvider` for Laravel for Rust `0.5`, tested against 24 PHP fixtures.

Community package, not affiliated with Laravel.

## Start here

| If you want to… | Read |
| --- | --- |
| Install the crate, configure `OIDC_*` variables, and run your first login flow | [Getting started](getting-started.md) |

## Recipes and operations

| If you want to… | Read |
| --- | --- |
| Follow complete patterns for sessions, role claims, logout, non-RS256 keys, and offline tests | [Cookbook](cookbook.md) |
| Generate Apple client secrets and verify native identity tokens | [Sign in with Apple](apple.md) |
| Review algorithm pinning, JWKS and HTTP limits, secret redaction, and app obligations | [Security](security.md) |
| Diagnose `OidcError` variants, trailing-slash issuer mismatches, key rotation, and cookies | [Troubleshooting](troubleshooting.md) |

## Migration

| If you want to… | Read |
| --- | --- |
| Map `kovah/laravel-socialite-oidc` and BookStack OIDC calls, configs, and exceptions to Rust | [Migrating from PHP](migrating-from-php.md) |

## Crates and design documents

- `laravel-rust-oidc` provides `OidcConfig` (`#[derive(Section)]`) and `OidcServiceProvider` for Laravel for Rust `0.5`, and re-exports every public core type (with `laravel_rust_oidc::core` available as a namespace).
- `laravel-rust-oidc-core` provides `OidcClient`, `OidcClientConfig`, `OidcUser`, `OidcTokens`, `AuthorizationState`, `VerificationKey`, `SigningAlgorithm`, `LogoutParams`, and `HttpTransport` without Laravel.
- Detailed protocol design, threat analysis, and PHP parity tracking live in [design/SPEC.md](../design/SPEC.md), [design/threat-model.md](../design/threat-model.md), [parity.toml](../parity.toml), and [SECURITY.md](../SECURITY.md).
