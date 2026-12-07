# Specification: `laravel-rust-oidc`

## Scope and upstream references

`laravel-rust-oidc` is a Rust port of [`kovah/laravel-socialite-oidc`](https://github.com/Kovah/laravel-socialite-oidc) `v0.8.0` (commit `cfd9c9a658da97b961d936159c45ca4ed082e62a`, MIT) for Laravel for Rust, extended with OpenID Connect Core 1.0, OpenID Connect Discovery 1.0, RP-Initiated Logout 1.0, and BookStack `v26.09.3` OIDC consumer parity (`app/Access/Oidc/`, `app/Config/oidc.php`).

## Architecture

The workspace splits into two crates:

1. `laravel-rust-oidc-core` (`crates/core`): framework-free pure-Rust OpenID Connect 1.0 client, discovery parser, JWK/PEM key parser and JWKS cache, strict JWT verifier, PKCE/state/nonce builder, UserInfo client, claim extractor, and RP-Initiated Logout URL builder.
2. `laravel-rust-oidc` (`crates/laravel-rust-oidc`): thin Laravel for Rust `0.2` adapter providing `OidcConfig` (`laravel::config::Section`), `OidcServiceProvider` (`laravel::foundation::ServiceProvider`), and full re-exports of the core crate.

## Security and cryptographic invariants

1. **Pure-Rust TLS and cryptography:** Outbound HTTPS uses `reqwest` + `rustls` (`ring` crypto provider + `webpki-roots`), with no OpenSSL dependency.
2. **Mandatory signature verification:** Every ID token (and signed UserInfo JWT) undergoes full cryptographic signature verification. There is no `verify_jwt = false` bypass to unverified base64 decoding.
3. **Strict algorithm pinning:** Each client configures an explicit `allowed_algorithms` set, defaulting to `[SigningAlgorithm::Rs256]`. Supported asymmetric algorithms are `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, and `EdDSA` (Ed25519). The verifier never derives the verification algorithm from an unverified JWT header.
4. **Algorithm and header confusion prevention:** The verifier unconditionally rejects:
   - `alg: "none"` (in any case) or missing/empty `alg`,
   - symmetric `HS256`/`HS384`/`HS512` (any `HS*` algorithm) to prevent RSA/EC public key confusion attacks,
   - any algorithm not present in `allowed_algorithms`,
   - any `crit` header (RFC 7515 §4.1.11; no extensions are understood),
   - embedded key or certificate headers (`jwk`, `jku`, `x5u`, `x5c`),
   - duplicate JSON member names in the header or claims (RFC 7515 §5.2, RFC 7519 §7.2),
   - for ID tokens, a `typ` naming another token type (`at+jwt`, `logout+jwt`, `secevent+jwt`, `dpop+jwt`).
5. **Key sources and JWKS caching:**
   - Static PEM public keys (SubjectPublicKeyInfo `BEGIN PUBLIC KEY`, PKCS#1 `BEGIN RSA PUBLIC KEY`, X.509 certificate `BEGIN CERTIFICATE`) and static JWK JSON keys.
   - Remote JWKS fetched from `jwks_uri`, bounded to at most 64 keys, filtered by `kid`, `kty`, `use == "sig"` (or absent), `key_ops` containing `"verify"` (or absent), and optional JWK `alg` compatibility.
   - Bounded TTL caching (default 3600s) with rate-limited single refresh on unknown `kid` (default 30s cooldown, counting failed attempts) to support zero-downtime key rotation without enabling JWKS DoS amplification. Concurrent fetches are coalesced behind one refresh lock.
   - RSA keys must be 2048 to 8192 bits on their minimal encoding; `id-RSASSA-PSS` SPKI keys verify only `PS*`.
6. **Discovery and outbound HTTP safety:**
   - Discovery fetches `<base_url>/.well-known/openid-configuration` (stripping trailing slashes) and enforces exact equality `discovery.issuer == configured_issuer` (OIDC Discovery §4.3).
   - Manual endpoint configuration works without discovery (`authorization_endpoint`, `token_endpoint`, `userinfo_endpoint`, `jwks_uri`, `end_session_endpoint`).
   - All provider endpoints must use `https://` by default (rejecting credentials in URLs and non-HTTPS schemes), with an explicit opt-in `allow_insecure_http_for_testing` for local mock servers.
   - Automatic HTTP redirects are disabled (`Policy::none()`) so bearer tokens and client credentials are never forwarded cross-origin.
   - HTTP responses are bounded (default 1 MiB) and JWT inputs are bounded (default 64 KiB).
7. **Authorization request, PKCE, state, and nonce:**
   - Generates CSPRNG `state`, `nonce`, and PKCE `S256` (`code_verifier`, `code_challenge`, `code_challenge_method = "S256"`).
   - Stores secrets in `AuthorizationState` with `ZeroizeOnDrop` and redacted `Debug`.
   - Verifies callback `state` in constant time before exchanging the authorization code.
   - Supports configurable scopes (default `openid email profile`, space-separated; `openid` required) and extra query parameters, which may not override the protocol parameters.
   - `exchange_code` fails closed when the saved state lacks the nonce (`InvalidNonce`) or PKCE verifier (`InvalidState`) the client is configured to use.
8. **Token exchange and ID token validation:**
   - Exchanges authorization codes with `grant_type=authorization_code`, PKCE `code_verifier`, and configurable client authentication (`client_secret_basic` or `client_secret_post`).
   - Validates `iss` (exact match), `aud` (contains `client_id`, and if multiple audiences exist requires `azp == client_id`; if `azp` is present requires `azp == client_id`), non-empty `sub`, required `exp` with bounded `clock_skew` (default 60s), optional `nbf` with `clock_skew`, `iat` sanity window (future bound `now + clock_skew` and max age default 24h), constant-time `nonce` match when `uses_nonce` is enabled, and optional `at_hash` verification when `access_token` is supplied.
9. **UserInfo and claim extraction:**
   - Fetches `userinfo_endpoint` with `Authorization: Bearer <access_token>` (never via `?access_token=` query string).
   - Supports both `application/json` and signed `application/jwt` UserInfo responses.
   - Enforces `userinfo.sub == id_token.sub` (OIDC Core §5.3.4).
   - Maps `OidcUser` fields (`sub`/`id`, `email`, `email_verified`, `name`, `given_name`, `family_name`, `nickname`, `picture`, `idp`, `role`, `groups`, raw JSON claims) and provides BookStack-compatible dot-path claim extraction (`claim`, `claim_str`, `claim_string_list`) and pipe-separated display-name composition (`display_name`).
10. **RP-Initiated Logout:**
    - Builds logout redirect URLs from `end_session_endpoint` with `id_token_hint`, `post_logout_redirect_uri`, `client_id`, and optional `state`, preserving any existing query parameters on the endpoint.

## Intentional differences from `kovah/laravel-socialite-oidc`

1. **Mandatory JWT signature verification:** PHP defaults `verify_jwt` to `false` and falls back to unsigned base64 payload decoding. Rust always verifies signatures against pinned algorithms and configured/discovered keys.
2. **Bearer header for UserInfo:** PHP sends `access_token` in the UserInfo URL query string (`?access_token=...`), which risks leaking tokens into logs and proxies. Rust sends `Authorization: Bearer <access_token>` per RFC 6750 §2.1 and OIDC Core §5.3.1.
3. **Strict OIDC Core 1.0 claim and discovery checks:** Rust enforces exact discovery issuer matching, `iss`/`aud`/`azp`/`exp`/`nbf`/`iat`/`sub` validation, constant-time `state`/`nonce` checks, `userinfo.sub == id_token.sub`, and HTTPS-by-default endpoint validation.
4. **Reserved authorization parameters:** PHP's `array_merge` lets `with()` override `state`, `nonce` and the PKCE fields; Rust rejects those keys.
5. **UserInfo merge:** PHP replaces the claim set with UserInfo when the email is missing; Rust merges, keeping the ID token's protocol claims.
6. **Laravel for Rust adapter shape:** PHP integrates via Socialite's `SocialiteWasCalled` event and session facade. Rust provides `OidcConfig` (`Section`), `OidcServiceProvider`, and an explicit `AuthorizationState` value that callers persist in their session store.
