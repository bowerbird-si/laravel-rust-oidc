# ADR 0001: Rust API design and two-crate core split

- **Status:** Accepted
- **Date:** 2026-12-07

## Context

`kovah/laravel-socialite-oidc` couples OIDC protocol logic directly to Laravel's `AbstractProvider`, `Session`, `Cache`, and Guzzle HTTP client. Consumers in the Rust ecosystem — including Laravel for Rust applications, BookStack-like ports, CLI tools, and unit tests — need framework-independent OIDC discovery, PKCE, token exchange, and cryptographic JWT verification without pulling in web-framework dependencies.

At the same time, security-critical JWT verification must not rely on OpenSSL or crates with unresolved timing-attack advisories.

## Decision

1. **Two-crate workspace:**
   - `crates/core` (`laravel-rust-oidc-core`) holds all protocol logic, cryptography, JWKS caching, HTTP transport abstraction, and user claim extraction with zero `laravel-rust` dependency.
   - `crates/laravel-rust-oidc` (`laravel-rust-oidc`) depends on `laravel-rust-oidc-core` and `laravel-rust = { version = "0.2", default-features = false }`, exposing `OidcConfig` (`#[derive(Section)]`), `OidcServiceProvider` (`impl ServiceProvider`), and re-exporting the entire core API at crate root.

2. **Pure-Rust crypto via `ring` + `rustls`:**
   - All asymmetric signature verification (`RS256/384/512`, `PS256/384/512`, `ES256/384`, `EdDSA`), SHA-256/384/512 digests (PKCE `S256` and `at_hash`), and CSPRNG token generation use `ring`, which `rustls` already requires.
   - PEM/DER public key parsing uses `der` + `spki` + `pem-rfc7468` (plus a strict minimal X.509 `tbsCertificate.subjectPublicKeyInfo` extractor) with `#![forbid(unsafe_code)]`.
   - `reqwest` is configured with `default-features = false, features = ["rustls-no-provider"]` and an explicit `rustls::ClientConfig` built with `ring` and `webpki-roots`.

3. **Explicit `HttpTransport` trait and `AuthorizationState`:**
   - `OidcClient<T: HttpTransport = ReqwestTransport>` abstracts outbound HTTP so the entire OIDC flow (discovery, JWKS rotation, token exchange, UserInfo) is deterministically testable without real network I/O.
   - Rather than coupling to a hidden global session facade, `authorization_url` returns an `AuthorizationRequest { url, state: AuthorizationState }`. The caller persists `AuthorizationState` in the user's session and passes it back to `exchange_code`, keeping state management explicit and verifiable in constant time.

4. **Strict non-exhaustive public enums and typed errors:**
   - `OidcError`, `SigningAlgorithm`, and `TokenEndpointAuthMethod` are `#[non_exhaustive]` so new OIDC algorithms or error categories can be added in minor/patch releases without breaking callers.

## Consequences

- Downstream Rust applications without Laravel can depend directly on `laravel-rust-oidc-core`.
- Laravel for Rust applications register `OidcServiceProvider::new()`, configure `OIDC_*` environment variables, and inject `OidcClient`.
- Every cryptographic check, key rotation edge case, and conformance fixture executes offline and deterministically in CI.
