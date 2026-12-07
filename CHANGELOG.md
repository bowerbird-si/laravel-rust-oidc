# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-07

### Added

- Two-crate workspace split: framework-free `laravel-rust-oidc-core` and Laravel for Rust `0.2` adapter `laravel-rust-oidc` (`OidcConfig`, `OidcServiceProvider`).
- OpenID Connect Discovery 1.0 (`.well-known/openid-configuration`) with exact issuer equality checking and manual endpoint overrides.
- Authorization request builder with CSPRNG `state`, `nonce`, PKCE `S256`, configurable scopes (`openid email profile` default), and extra parameters.
- Pure-Rust cryptographic JWT signature verification (`ring` + `rustls`, no OpenSSL) with strict algorithm pinning (`RS256` default; opt-in `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, `EdDSA`), unconditional rejection of `alg: "none"`, `HS*`, unknown `crit`, and embedded `jwk`/`jku`/`x5u` headers.
- Static PEM (`PUBLIC KEY`, `RSA PUBLIC KEY`, `CERTIFICATE`) and JWK verification keys plus bounded JWKS fetching, TTL caching, and rate-limited single refresh on unknown `kid`.
- Full OIDC Core 1.0 ID token claim validation (`iss`, `aud`/`azp`, `sub`, `exp`, `nbf`, `iat`, constant-time `nonce`, optional `at_hash`).
- UserInfo fetching via `Authorization: Bearer` supporting `application/json` and signed `application/jwt`, enforcing `userinfo.sub == id_token.sub`, plus dot-path claim extraction and pipe-separated display name helpers.
- RP-Initiated Logout 1.0 URL builder (`end_session_endpoint`).
- PHP 8.4 conformance oracle pinned to `kovah/laravel-socialite-oidc` v0.8.0 (24 fixtures).
