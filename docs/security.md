# Security

Learn what cryptographic checks, algorithm pinning, transport limits, and claim validations `laravel-rust-oidc` enforces, and what your application must handle.

## Cryptographic algorithm pinning

Every `OidcClient` verifies ID tokens and signed UserInfo JWTs exclusively against its configured `allowed_algorithms` list, which defaults to `[SigningAlgorithm::Rs256]`.

- Supported asymmetric algorithms: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, and `EdDSA` (Ed25519).
- Unconditionally rejected headers: `alg: "none"` (any case), symmetric `HS*` algorithms (preventing RSA/EC public-key-as-HMAC confusion), any algorithm absent from `allowed_algorithms`, any `crit` header extension, and embedded key or certificate parameters (`jwk`, `jku`, `x5u`, `x5c`).
- Each algorithm needs its own key type: `RS*`/`PS*` an RSA key of 2048 to 8192 bits, `ES256` a P-256 key, `ES384` a P-384 key, `EdDSA` an Ed25519 key. A JWK whose `alg` does not match its key type is refused, and a key from an `id-RSASSA-PSS` certificate or SPKI only verifies `PS*`.
- JOSE headers and claim sets with duplicate member names are rejected, as are ID tokens whose `typ` names another token type (`at+jwt`, `logout+jwt`, `secevent+jwt`, `dpop+jwt`).
- Cryptography and TLS use `ring` and `rustls` with `webpki-roots` (no OpenSSL dependency).

## Mandatory checks and bounds

| Boundary | Enforced check |
| --- | --- |
| Discovery | Exact `discovery.issuer == configured_issuer` equality, with no trailing-slash or case normalisation (OIDC Discovery §4.3); HTTPS required on all advertised endpoints. Concurrent callers share one fetch. |
| Outbound HTTP | HTTPS required by default (no embedded credentials or fragments), redirects disabled (`Policy::none()`), 15-second timeout, 1 MiB response body limit. |
| JWT input | 64 KiB compact token cap, strict 3-segment unpadded canonical base64url, fixed-width `R \|\| S` ECDSA signatures, cryptographic signature checked before the payload is parsed. |
| ID token claims | Exact `iss`, `aud` contains `client_id`, `azp == client_id` required for multi-audience tokens (and validated whenever present), non-empty `sub`, required `exp` with 60-second default skew (at most 10 minutes), optional `nbf`, required `iat` within a 24-hour window, constant-time `nonce`, `at_hash` checked with the signing algorithm's hash (SHA-512 for `EdDSA`) when present. |
| JWKS | Maximum 64 keys per JWKS document (malformed entries skipped), filters `use == "sig"` and `key_ops` containing `"verify"`, rejects `kty: "oct"`, 1-hour TTL cache. Concurrent cache misses share one fetch; an unknown `kid` triggers at most one refresh per 30-second cooldown, and failed fetches count towards it. |
| UserInfo | `Authorization: Bearer` header only (never query string), supports JSON and signed `application/jwt`, requires `userinfo.sub == id_token.sub`. |
| Session state | `exchange_code` fails closed when the saved `AuthorizationState` lacks the nonce or PKCE verifier the client uses. Extra authorization parameters cannot override `state`, `nonce`, PKCE, `client_id`, `redirect_uri`, `scope` or `response_type`. |
| Secrets in memory | `client_secret`, `AuthorizationState` secrets, `TokenResponse`/`OidcTokens`, and `HttpRequest`/`HttpResponse` credential headers and bodies are redacted in `Debug` and zeroized on drop. Provider error text is truncated to 256 characters without control characters. |

## What your application must still do

- **Bind `AuthorizationState` to the browser session:** Store `AuthorizationState` in an encrypted, HttpOnly, SameSite=Lax session cookie (or server-side session) and delete it immediately after `exchange_code` consumes it so callbacks cannot be replayed.
- **Check `email_verified` before account linking:** Never link an OIDC login to an existing local account by email address unless you check `user.email_verified == Some(true)` and trust the identity provider's email ownership policy. Prefer linking on `(issuer, user.sub)`.
- **Keep `allow_insecure_http_for_testing = false` in production:** Only enable it for local mock tests against loopback addresses.
- **Restrict outbound requests if you need to:** discovered endpoints may point at any HTTPS host the provider names (Google serves its JWKS from another host than its issuer). If your network must not reach internal addresses, enforce that with egress rules or a custom `HttpTransport`.
- **Static certificates are key containers:** a `CERTIFICATE` PEM is used only for its public key; its chain and validity dates are not checked.
- **Validate `post_logout_redirect_uri`:** Pass only application-controlled URLs to `logout_url`, never unvalidated query parameters from incoming requests.

## Reporting vulnerabilities

See the repository [security policy](../SECURITY.md) for how to report a vulnerability privately.
