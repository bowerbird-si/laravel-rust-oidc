# Troubleshooting

Diagnose `OidcError` variants, trailing-slash issuer mismatches, algorithm pinning, missing emails, token auth mismatches, and session cookie issues.

## `OidcError` reference

| Variant | Trigger | Typical fix |
| --- | --- | --- |
| `OidcError::Configuration(msg)` | Empty `issuer`/`client_id`/`redirect_uri`, missing `openid` scope, `clock_skew > 600s`, reserved extra parameter, missing manual endpoints when `discover = false`, or missing `end_session_endpoint`. | Fix `OIDC_*` variables or `OidcClientConfig`; remove reserved keys from `extra_parameters`. |
| `OidcError::UnsafeUrl(msg)` | Non-HTTPS URL, embedded `user:pass@` credentials, or fragment on an endpoint URL. | Use `https://` URLs without credentials; set `allow_insecure_http_for_testing = true` only in loopback tests. |
| `OidcError::DiscoveryFailed(msg)` | Network error, non-200 status, or invalid JSON from `.well-known/openid-configuration`. | Check `OIDC_BASE_URL` reachability and TLS trust, or configure manual endpoints with `OIDC_DISCOVER=false`. |
| `OidcError::DiscoveryIssuerMismatch` | Discovery `issuer` does not equal `OIDC_BASE_URL` byte for byte. | Copy the exact `issuer` string (including or omitting any trailing `/`) into `OIDC_BASE_URL`. |
| `OidcError::Http(msg)` | Outbound request failed, timed out (15 s), hit a redirect (`Policy::none()`), or returned an error status. | Verify endpoint URLs are canonical (no 3xx redirects) and reachable within 15 s. |
| `OidcError::ResponseTooLarge` | Discovery, JWKS, token, or UserInfo response exceeded 1 MiB. | Inspect upstream proxy or provider response size. |
| `OidcError::InvalidState` | Callback `state` missing/mismatched, or saved `AuthorizationState` missing `pkce_verifier` when `uses_pkce = true`. | Persist `AuthorizationState` in a `SameSite=Lax` session cookie and consume it once on callback. |
| `OidcError::InvalidCode(msg)` | Authorization code missing or rejected by the token endpoint (4xx/error payload). | Check `OIDC_REDIRECT_URI` exact match, code single-use expiry, and `OIDC_TOKEN_AUTH_METHOD`. |
| `OidcError::InvalidToken(msg)` | Malformed JWT structure, duplicate JSON keys, unexpected `typ`, or invalid token response (`token_type` not `Bearer`). | Verify the provider issues standard OIDC ID tokens with `token_type: Bearer`. |
| `OidcError::TokenTooLarge` | Serialized JWT exceeded `max_token_bytes` (default 64 KiB). | Trim oversized group/role claims at the IdP or raise `max_token_bytes` if strictly required. |
| `OidcError::DisallowedAlgorithm(alg)` | Token header requested `none` or a symmetric `HS*` algorithm. | Configure the IdP to sign ID tokens with an asymmetric algorithm (`RS256`, `ES256`, `EdDSA`, etc.). |
| `OidcError::UnsupportedAlgorithm(alg)` | Token header requested an unrecognized or unsupported JWS algorithm. | Switch the IdP to one of `RS256`/`384`/`512`, `PS256`/`384`/`512`, `ES256`/`384`, or `EdDSA`. |
| `OidcError::AlgorithmNotAllowed` | Token header uses a supported asymmetric algorithm absent from `allowed_algorithms`. | Add the provider's signing algorithm to `OIDC_ALLOWED_ALGORITHMS` (for example `RS256,ES256`). |
| `OidcError::DisallowedHeaderParameter` | JWT header contains `jwk`, `jku`, `x5u`, or `x5c`. | Disable embedded header keys on the IdP; serve public keys via `jwks_uri` or `static_keys`. |
| `OidcError::UnsupportedCriticalHeader` | JWT header contains a `crit` extension parameter. | Disable non-standard critical JOSE extensions on the IdP. |
| `OidcError::InvalidKey(msg)` | Malformed PEM/DER/JWK key, RSA key outside 2048–8192 bits, or parameterized `id-RSASSA-PSS` SPKI key. | Supply a valid SPKI/X.509 PEM or JWK matching the pinned algorithm. |
| `OidcError::JwksFailed(msg)` | Fetching or parsing `jwks_uri` failed, or no usable signing keys were returned. | Check `jwks_uri` accessibility and confirm keys declare `use: "sig"` (or omit `use`) and are not `kty: "oct"`. |
| `OidcError::UnknownKeyId(kid)` | No verification key matched the JWT `kid` (even after a cooldown-permitted JWKS refresh). | Wait past `jwks_refresh_cooldown` (default 30 s) or update `static_keys` / `OIDC_JWT_PUBLIC_KEY`. |
| `OidcError::InvalidSignature(msg)` | Cryptographic JWS verification failed against matching keys. | Verify `OIDC_JWT_PUBLIC_KEY` matches the active signing key and that the token was not altered in transit. |
| `OidcError::TokenExpired` / `TokenNotYetValid` / `InvalidIssuedAt` | `exp` passed, `nbf` in the future, or `iat` missing / older than `max_iat_age` (24 h). | Check server NTP clock sync or adjust `OIDC_CLOCK_SKEW_SECONDS` (up to 600 s). |
| `OidcError::InvalidNonce` | ID token `nonce` missing or does not match `saved_state.nonce`. | Ensure `saved_state` from `authorization_url` is preserved intact; set `OIDC_USES_NONCE=false` only if the IdP cannot echo `nonce`. |
| `OidcError::InvalidAccessTokenHash` | ID token `at_hash` does not match the returned `access_token`. | Confirm the IdP computes `at_hash` using the hash associated with the ID token's signing algorithm. |
| `OidcError::InvalidClaims(msg)` | `iss`, `aud`, `azp`, or `sub` failed validation. | Match `OIDC_BASE_URL` to `iss`; for multi-audience tokens set `require_single_audience = false` and `trusted_audiences`. |
| `OidcError::UserInfoFailed(msg)` | UserInfo endpoint error, unsupported content type, or failed signed UserInfo verification. | Verify `userinfo_endpoint` returns `application/json` (or `+json`) or a signed `application/jwt`. |
| `OidcError::UserInfoSubjectMismatch` | UserInfo `sub` did not match ID token `sub`. | Investigate the IdP mapping; never ignore a subject mismatch. |
| `OidcError::EmptyEmail` | Neither verified ID token nor UserInfo provided a non-empty `email` while `require_email = true`. | Include `email` in `OIDC_SCOPES` and IdP claims, or set `OIDC_REQUIRE_EMAIL=false`. |

## Common symptoms and fixes

### `DiscoveryIssuerMismatch` because of a trailing slash

- **Cause:** OIDC Discovery §4.3 requires exact byte-for-byte equality between the configured issuer (`OIDC_BASE_URL`) and the `issuer` field in `.well-known/openid-configuration`. Providers such as Authentik publish a trailing slash (for example `https://auth.example.com/application/o/app/`), whereas others omit it.
- **Fix:** Fetch `<your-base-url>/.well-known/openid-configuration` and copy the exact `"issuer"` string into `OIDC_BASE_URL` verbatim:

```dotenv
OIDC_BASE_URL=https://auth.example.com/application/o/app/
```

### `AlgorithmNotAllowed` or `DisallowedAlgorithm` on login callback

- **Cause:** `allowed_algorithms` defaults to `[RS256]`. If your IdP signs ID tokens with `ES256`, `PS256`, or `EdDSA`, verification fails with `OidcError::AlgorithmNotAllowed`. If the IdP uses `HS256` or `none`, verification fails with `OidcError::DisallowedAlgorithm`.
- **Fix:** For asymmetric algorithms, list the exact algorithm(s) your IdP uses:

```dotenv
OIDC_ALLOWED_ALGORITHMS=RS256,ES256
```

If your IdP is configured for `HS256` (shared-secret HMAC), switch the IdP client configuration to an asymmetric signing algorithm (`RS256`, `ES256`, or `EdDSA`); `HS*` is intentionally forbidden.

### Token exchange fails with `InvalidCode` (`401 Unauthorized` / `invalid_client`)

- **Cause:** `laravel-rust-oidc` defaults to `client_secret_basic` (HTTP Basic header per RFC 6749 §2.3.1), whereas `kovah/laravel-socialite-oidc` and some IdP client configurations expect `client_secret_post` (form body).
- **Fix:** Switch the token authentication method:

```dotenv
OIDC_TOKEN_AUTH_METHOD=client_secret_post
```

### `InvalidState` on every callback in a browser

- **Cause:** The browser dropped your session cookie during the cross-site redirect back from the IdP (typically because the cookie uses `SameSite=Strict`), or the callback handler failed to save/deserialize `AuthorizationState` (including `pkce_verifier` when `OIDC_USES_PKCE=true`).
- **Fix:** Set your session cookie to `SameSite=Lax` (with `HttpOnly` and `Secure`), persist the entire `AuthorizationState` returned by `authorization_url`, and remove it from the session immediately before calling `exchange_code`.

### `EmptyEmail` after verifying the ID token

- **Cause:** `require_email` defaults to `true` (matching PHP's `EmptyEmailException`). Even though the client automatically calls `userinfo_endpoint` when the ID token omits `email` (`fetch_userinfo_when_email_missing = true`), some IdP accounts or service accounts have no email attribute.
- **Fix:** Confirm `"email"` is in `OIDC_SCOPES` and released by the IdP, or allow email-less logins when linking by `(issuer, sub)`:

```dotenv
OIDC_REQUIRE_EMAIL=false
```

### `InvalidClaims` on multi-audience ID tokens

- **Cause:** By default `require_single_audience = true`, so an ID token whose `aud` array contains another audience alongside `client_id` is rejected.
- **Fix:** Explicitly disable single-audience enforcement and allowlist the exact additional audience(s) on `OidcClientConfig` (the client still enforces `azp == client_id`):

```rust
cfg.require_single_audience = false;
cfg.trusted_audiences = vec!["https://api.example.com".to_owned()];
```

### `UnknownKeyId` right after IdP key rotation

- **Cause:** If you pinned a static key (`OIDC_JWT_PUBLIC_KEY`), remote JWKS is bypassed, so rotating keys at the IdP breaks verification until you update the static key. If you use remote JWKS, forced refreshes on unknown `kid` are throttled by `jwks_refresh_cooldown` (default 30 seconds).
- **Fix:** Prefer remote `jwks_uri` over static keys when your IdP rotates keys automatically. If using `static_keys`, include both the outgoing and incoming public keys during a rotation window.

### `UnsafeUrl` when testing against a local `http://127.0.0.1` mock server

- **Cause:** All OIDC endpoints and `redirect_uri` require `https://` by default.
- **Fix:** Use `OidcClient::with_transport` with an in-memory `HttpTransport` (see [Cookbook Recipe 6](cookbook.md#6-offline-integration-testing-with-a-custom-httptransport)), or set `cfg.allow_insecure_http_for_testing = true` exclusively in local loopback tests—never in production.

## Next steps

- Copy end-to-end recipes from the [Cookbook](cookbook.md).
- Review cryptographic guarantees and application obligations in [Security](security.md).
- Compare PHP `kovah/laravel-socialite-oidc` exceptions in [Migrating from PHP](migrating-from-php.md).
