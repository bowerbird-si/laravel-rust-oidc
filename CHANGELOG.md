# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.6.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.5
Update your dependencies in `Cargo.toml`.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-oidc = "0.5"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-oidc = "0.6"
```

If you use only `laravel-rust-oidc-core`, update it to `"0.6"`. The core crate remains independent of Laravel.

## [0.5.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands and requirement lines in the README and the guides name the current versions, and the README's status line no longer names an old version.

### Migration from 0.4

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-oidc = "0.4"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-oidc = "0.5"
```

If you use only `laravel-rust-oidc-core`, update it to `"0.5"`. The core crate remains independent of Laravel.

## [0.4.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).

### Migration from 0.3

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-oidc = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-oidc = "0.4"
```

If you use only `laravel-rust-oidc-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.1] - 2026-12-16

### Changed

- Reworded JWT verification and UserInfo notes in `parity.toml` and `design/SPEC.md` to describe Rust behaviour neutrally.

## [0.3.0] - 2026-12-14

### Added

- Opt-in `apple` feature on both crates. Sign ES256 client secrets from Apple P-256 PKCS#8 keys
  and verify native identity tokens against Apple's cached JWKS or an offline key set.
- `AppleConfig` and `AppleServiceProvider` for sharing the native verifier in the Laravel container.

### Changed

- Package kit updated to v0.3.21.

### Upgrade from 0.2

Set your `laravel-rust-oidc` or `laravel-rust-oidc-core` dependency to `"0.3"`. For Apple
support, add `features = ["apple"]` and follow the [Sign in with Apple guide](docs/apple.md).

## [0.2.1] - 2026-12-12

### Fixed

- The future returned by `OidcClient::exchange_code` is now `Send`, so it can be awaited in handlers that require `Send` futures.

## [0.2.0] - 2026-12-11

Requires `laravel-rust` 0.3 (was 0.2).

### Changed

- **Breaking:** requires `laravel-rust` 0.3 (was 0.2).

### Migration from 0.1

Update both dependencies if you use the Laravel adapter.

Before

```toml
[dependencies]
laravel-rust = "0.2"
laravel-rust-oidc = "0.1"
```

After

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-oidc = "0.2"
```

If you use only `laravel-rust-oidc-core`, update it to `"0.2"`.
The core crate remains independent of Laravel.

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
- `require_email` (`OIDC_REQUIRE_EMAIL`) defaults to `true`, matching PHP's `EmptyEmailException`.
- Tolerant provider parsing: `expires_in` accepts numeric strings, discovery lists given as `null` are read as empty, and a malformed JWKS entry is skipped instead of rejecting the whole set.
- Threat model (`design/threat-model.md`) and four `cargo-fuzz` targets (`jwt_verify`, `jwks_parse`, `discovery_parse`, `user_claims`) with seed corpora.

### Security

- Rejects `x5c` headers, duplicate JSON members in JWT headers and claims, parameterized `id-RSASSA-PSS` SPKI keys, and non-generic ID token `typ` headers (allowlists absent, `JWT`, and `application/jwt`).
- Defaults to single-audience enforcement (`require_single_audience = true`) with explicit `trusted_audiences` allowlisting for multi-audience ID tokens and signed UserInfo JWTs.
- Clears stale or non-boolean `email_verified`/`phone_number_verified` claims when merging UserInfo overrides, and requires case-insensitive `Bearer` token type and strict RFC 9110 UserInfo `Content-Type` validation.
- Never panics on a multi-byte JWT `alg` header.
- RSA keys are measured on their minimal encoding (2048 to 8192 bits); `id-RSASSA-PSS` keys verify only `PS*`; EC SPKI curve parameters must be an OID.
- `exchange_code` fails closed when the saved state lacks the nonce or PKCE verifier; extra authorization parameters cannot override protocol parameters.
- JWKS and discovery fetches are single-flight; failed JWKS fetches count towards the unknown-`kid` cooldown.
- `HttpRequest` and `HttpResponse` redact credentials and bodies in `Debug` and zeroize them on drop; provider error text is truncated and stripped of control characters.
- `clock_skew` is capped at 10 minutes and `scopes` must include `openid`.
