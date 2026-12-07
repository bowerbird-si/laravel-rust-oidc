# Security

Learn what cryptographic checks, algorithm pinning, transport limits, and claim validations `laravel-rust-oidc` enforces, and what your application must handle.

## Cryptographic algorithm pinning

Every `OidcClient` verifies ID tokens and signed UserInfo JWTs exclusively against its configured `allowed_algorithms` list, which defaults to `[SigningAlgorithm::Rs256]`.

- Supported asymmetric algorithms: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, and `EdDSA` (Ed25519).
- Unconditionally rejected headers: `alg: "none"` (any case), symmetric `HS*` algorithms (preventing RSA/EC public-key-as-HMAC confusion), any algorithm absent from `allowed_algorithms`, any `crit` header extension, and embedded key parameters (`jwk`, `jku`, `x5u`).
- Cryptography and TLS use `ring` and `rustls` with `webpki-roots` (no OpenSSL dependency).

## Mandatory checks and bounds

| Boundary | Enforced check |
| --- | --- |
| Discovery | Exact `discovery.issuer == configured_issuer` equality (OIDC Discovery §4.3); HTTPS required on all advertised endpoints. |
| Outbound HTTP | HTTPS required by default (no embedded credentials or fragments), redirects disabled (`Policy::none()`), 15-second timeout, 1 MiB response body limit. |
| JWT input | 64 KiB compact token cap, strict 3-segment base64url structure, cryptographic signature checked before payload claims are trusted. |
| ID token claims | Exact `iss`, `aud` contains `client_id`, `azp == client_id` required for multi-audience tokens (and validated whenever present), non-empty `sub`, required `exp` with 60-second default skew, optional `nbf`, `iat` freshness window (default 24 hours), constant-time `nonce`, optional `at_hash`. |
| JWKS | Maximum 64 keys per JWKS document, filters `use == "sig"` and `key_ops` containing `"verify"`, rejects `kty: "oct"`, 1-hour TTL cache with rate-limited single refresh on unknown `kid` (30-second default cooldown). |
| UserInfo | `Authorization: Bearer` header only (never query string), supports JSON and signed `application/jwt`, requires `userinfo.sub == id_token.sub`. |
| Secrets in memory | `client_secret`, `AuthorizationState` secrets, and `OidcTokens` are redacted in `Debug` and zeroized on drop. |

## What your application must still do

- **Bind `AuthorizationState` to the browser session:** Store `AuthorizationState` in an encrypted, HttpOnly, SameSite=Lax session cookie (or server-side session) and delete it immediately after `exchange_code` consumes it so callbacks cannot be replayed.
- **Check `email_verified` before account linking:** Never link an OIDC login to an existing local account by email address unless you check `user.email_verified == Some(true)` and trust the identity provider's email ownership policy. Prefer linking on `(issuer, user.sub)`.
- **Keep `allow_insecure_http_for_testing = false` in production:** Only enable it for local mock tests against loopback addresses.
- **Validate `post_logout_redirect_uri`:** Pass only application-controlled URLs to `logout_url`, never unvalidated query parameters from incoming requests.

## Reporting vulnerabilities

See the repository [security policy](../SECURITY.md) for how to report a vulnerability privately.
