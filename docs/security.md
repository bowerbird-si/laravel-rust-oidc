# Security

Learn what cryptographic checks, algorithm pinning, transport limits, and claim validations `laravel-rust-oidc` enforces, and what your application must handle.

## Cryptographic algorithm pinning

Every `OidcClient` verifies ID tokens and signed UserInfo JWTs exclusively against its configured `allowed_algorithms` list, which defaults to `[SigningAlgorithm::Rs256]`.

- Supported asymmetric algorithms: `RS256`, `RS384`, `RS512`, `PS256`, `PS384`, `PS512`, `ES256`, `ES384`, and `EdDSA` (Ed25519).
- Unconditionally rejected headers: `alg: "none"` (any case), symmetric `HS*` algorithms (preventing RSA/EC public-key-as-HMAC confusion), any algorithm absent from `allowed_algorithms`, any `crit` header extension, and embedded key or certificate parameters (`jwk`, `jku`, `x5u`, `x5c`).
- Each algorithm needs its own key type: `RS*`/`PS*` an RSA key of 2048 to 8192 bits, `ES256` a P-256 key, `ES384` a P-384 key, `EdDSA` an Ed25519 key. A JWK whose `alg` does not match its key type is refused, unrestricted `id-RSASSA-PSS` SPKI keys only verify `PS*`, and parameterized `id-RSASSA-PSS` SPKI keys are rejected.
- JOSE headers and claim sets with duplicate member names are rejected, as are ID tokens whose explicit `typ` is anything other than generic `JWT`/`application/jwt` (absent `typ` remains accepted).
- Cryptography and TLS use `ring` and `rustls` with `webpki-roots` (no OpenSSL dependency).

## Mandatory checks and bounds

| Boundary | Enforced check |
| --- | --- |
| Discovery | Exact `discovery.issuer == configured_issuer` equality, with no trailing-slash or case normalisation (OIDC Discovery §4.3); HTTPS required on all advertised endpoints. Concurrent callers share one fetch (both successes and failures). |
| Outbound HTTP | HTTPS required by default (including on direct `ReqwestTransport::send`, with no embedded credentials or fragments), redirects disabled (`Policy::none()`), 15-second timeout, 1 MiB response body limit. |
| JWT input | 64 KiB compact token cap, strict 3-segment unpadded canonical base64url, fixed-width `R \|\| S` ECDSA signatures, cryptographic signature checked before the payload is parsed. |
| ID token claims | Exact `iss`, single-audience `aud == client_id` by default (or explicit `trusted_audiences` with `azp == client_id`), non-empty `sub`, required `exp` with 60-second default skew (capped at 10 minutes at both config and `verify_id_token` entry points), optional `nbf`, required `iat` within a 24-hour window, constant-time `nonce`, `at_hash` checked with the signing algorithm's hash (SHA-512 for `EdDSA`) when present. |
| Token response | Non-empty `access_token` and case-insensitive `token_type: Bearer` required per OIDC Core §3.1.3.3. |
| JWKS | Maximum 64 keys per JWKS document (malformed entries skipped), filters `use == "sig"` and `key_ops` containing `"verify"`, rejects `kty: "oct"`, 1-hour TTL cache. Remote unlabelled JWKS keys never suppress `UnknownKeyId` refresh recovery; ID tokens and signed UserInfo share the single-flight, cooldown-bounded refresh path. |
| UserInfo | `Authorization: Bearer` header only (never query string), requires `application/json` (or `+json`) or signed `application/jwt`, enforces `userinfo.sub == id_token.sub`, and clears `email_verified` whenever UserInfo changes `email` without supplying a new verification status. |
| Session state | `authorization_url_with_state` validates configured nonce and PKCE `S256` invariants before discovery; `exchange_code` fails closed when the saved `AuthorizationState` lacks the nonce or PKCE verifier. Extra parameters and existing endpoint query parameters cannot override or duplicate managed authorization or logout parameters. |
| Secrets in memory | `client_secret` (`OidcClientConfig`, `OidcConfig`), `AuthorizationState` / `AuthorizationRequest`, `ValidationOptions`, `LogoutParams`, `TokenResponse` / `OidcTokens`, and `HttpRequest` / `HttpResponse` credentials and bodies are redacted in `Debug` (and omitted from URL errors) and zeroized on drop where owned. Provider error text is truncated to 256 characters without control characters. |

## What your application must still do

- **Bind `AuthorizationState` to the browser session:** Store `AuthorizationState` in an encrypted, HttpOnly, SameSite=Lax session cookie (or server-side session) and delete it immediately after `exchange_code` consumes it so callbacks cannot be replayed.
- **Check `email_verified` before account linking:** Never link an OIDC login to an existing local account by email address unless you check `user.email_verified == Some(true)` and trust the identity provider's email ownership policy. Prefer linking on `(issuer, user.sub)`.
- **Keep `allow_insecure_http_for_testing = false` in production:** Only enable it for local mock tests against loopback addresses.
- **Restrict outbound requests if you need to:** discovered endpoints may point at any HTTPS host the provider names (Google serves its JWKS from another host than its issuer). If your network must not reach internal addresses, enforce that with egress rules or a custom `HttpTransport`.
- **Static certificates are key containers:** a `CERTIFICATE` PEM is used only for its public key; its chain and validity dates are not checked.
- **Validate `post_logout_redirect_uri`:** Pass only application-controlled URLs to `logout_url`, never unvalidated query parameters from incoming requests.

## Sign in with Apple

- The signer accepts a single unencrypted P-256 PKCS#8 `.p8` key, up to 4 KiB of PEM. It
  checks that the key's public point matches the private scalar. Owned PEM, DER, and client-secret
  JWT buffers are zeroized on drop. Formatting the key or JWT produces a redacted value.
- Client secrets use ES256 with 64-byte IEEE P1363 signatures (`r || s`). Lifetime is limited to
  1 through 15,552,000 seconds (180 days). Use a short lifetime and keep the `.p8` in server-side secret storage.
- Identity tokens accept only RS256 and require an exact `kid` match with a compatible RSA JWK.
  If a JWK advertises `use`, it must be `sig`. The RSA modulus and exponent must use minimal
  unsigned encodings. The JOSE header cannot select a key URL or embed a
  verification key. The parser rejects symmetric and unsigned tokens and duplicate JSON members.
- The async verifier uses the fixed Apple HTTPS JWKS URL with certificate validation and redirects
  disabled by the default transport. Both this path and `AppleJwks::from_json_bytes` enforce a
  1 MiB body limit, a 64-key limit and strict JSON parsing. Fresh keys
  are cached for an hour. At most one fetch can run per verifier, attempts have a 30-second
  cooldown, and a known key with a failed signature does not trigger rotation. Custom transports
  must preserve TLS validation and the no-redirect policy.
- Signed claims must contain the exact Apple issuer, a nonblank subject, and valid integer
  `iat` and `exp` timestamps. The audience must be an allowlisted client ID or a non-empty array
  containing only allowlisted client IDs. The expiration boundary is strict after
  applying the configured skew (60 seconds by default, up to 300). The two optional email flags
  accept JSON booleans and the lowercase strings `"true"` or `"false"`.
- When supplied, both nonce policies require the signed claim and compare its bytes in constant
  time for equal lengths. The application generates and consumes the nonce for each session.
  A signed `nonce_supported: false` does not bypass a requested nonce check.

## Reporting vulnerabilities

See the repository [security policy](../SECURITY.md) for how to report a vulnerability privately, and [design/threat-model.md](../design/threat-model.md) for the full threat analysis.

## Next steps

- Copy session-handling and offline test patterns from the [Cookbook](cookbook.md).
- Diagnose verification and discovery errors in [Troubleshooting](troubleshooting.md).
