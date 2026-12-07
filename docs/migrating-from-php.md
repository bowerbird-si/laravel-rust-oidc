# Migrating from PHP

Map configuration keys, provider methods, and exception types from `kovah/laravel-socialite-oidc` and BookStack's OIDC client to `laravel-rust-oidc`.

## Method and type mapping

| PHP (`kovah/laravel-socialite-oidc` / BookStack) | Rust (`laravel-rust-oidc`) |
| --- | --- |
| `Socialite::driver('oidc')->redirect()` | `client.authorization_url(&[]).await?` |
| `Socialite::driver('oidc')->user()` | `client.exchange_code(code, returned_state, &saved_state).await?` |
| `Provider::getOpenIdConfig()` | `client.discover().await?` -> `OidcDiscovery` |
| `Provider::verifyAndDecodeJWT($jwt)` | `client.verify_id_token(id_token, expected_nonce, access_token).await?` |
| `Provider::getUserByToken($token)` | `client.fetch_userinfo(access_token, expected_sub).await?` |
| `OIDCExtendSocialite::handle()` | `providers.add(OidcServiceProvider::new())` |
| `config('services.oidc.*')` / `config('oidc.*')` | `OidcConfig` (`#[derive(Section)]`) / `OidcClientConfig` |
| `$user->getId()`, `$user->email`, `$user->user[...]` | `user.id()`, `user.email`, `user.raw`, `user.claim("a.b")` |
| `OidcUserDetails::getUserGroups()` | `user.claim_string_list("realm_access.roles")` |
| `OidcUserDetails::getUserDisplayName()` | `user.display_name("given_name\|family_name")` |
| `OidcService::logout()` | `client.logout_url(&LogoutParams { ... }).await?` |

## Exception mapping

| PHP exception | Rust `OidcError` variant |
| --- | --- |
| `ConfigurationFetchingException` | `OidcError::DiscoveryFailed` / `OidcError::DiscoveryIssuerMismatch` |
| `InvalidStateException` | `OidcError::InvalidState` |
| `InvalidCodeException` | `OidcError::InvalidCode` |
| `InvalidTokenException` | `OidcError::InvalidToken` / `OidcError::TokenTooLarge` |
| `JwtVerificationException` | `OidcError::InvalidSignature` / `OidcError::TokenExpired` / `OidcError::DisallowedAlgorithm` / `OidcError::AlgorithmNotAllowed` |
| `InvalidNonceException` | `OidcError::InvalidNonce` |
| `EmptyEmailException` | `OidcError::EmptyEmail` (when `require_email = true`) |

## Configuration keys

`OidcConfig` reads both `kovah/laravel-socialite-oidc` and BookStack environment variable names:

| Environment variable | Equivalent PHP key | Default |
| --- | --- | --- |
| `OIDC_BASE_URL` or `OIDC_ISSUER` | `services.oidc.base_url` / `oidc.issuer` | `""` |
| `OIDC_CLIENT_ID` | `services.oidc.client_id` | `""` |
| `OIDC_CLIENT_SECRET` | `services.oidc.client_secret` | `""` |
| `OIDC_REDIRECT_URI` | `services.oidc.redirect` | `""` |
| `OIDC_SCOPES` | `services.oidc.scopes` | `openid email profile` |
| `OIDC_JWT_PUBLIC_KEY` or `OIDC_PUBLIC_KEY` | `services.oidc.jwt_public_key` / `oidc.jwt_public_key` | none (uses JWKS) |
| `OIDC_ALLOWED_ALGORITHMS` | RS256 hardcoded | `RS256` |
| `OIDC_DISCOVER` or `OIDC_ISSUER_DISCOVER` | `oidc.discover` | `true` |
| `OIDC_AUTH_ENDPOINT`, `OIDC_TOKEN_ENDPOINT`, `OIDC_USERINFO_ENDPOINT`, `OIDC_JWKS_URI`, `OIDC_END_SESSION_ENDPOINT` | `oidc.*_endpoint` | discovered |
| `OIDC_TOKEN_AUTH_METHOD` | Basic (BookStack) / Post (`kovah`) | `client_secret_basic` |

## Deliberate differences from PHP

1. **JWT signature verification is mandatory (`mandatory-jwt-verification`):** `kovah/laravel-socialite-oidc` defaults `verify_jwt` to `false` and decodes base64 payloads without verifying signatures. `laravel-rust-oidc` always verifies the signature against pinned asymmetric algorithms and either static keys or JWKS. Remove `verify_jwt = false` when migrating and configure `OIDC_JWT_PUBLIC_KEY` or allow discovery of `jwks_uri`.
2. **UserInfo uses `Authorization: Bearer` (`userinfo-fallback-and-bearer-auth`):** PHP passes `?access_token=` in the URL query string. Rust sends the token in the `Authorization: Bearer` header per RFC 6750 §2.1 and rejects any UserInfo response whose `sub` does not equal the ID token's `sub` per OIDC Core §5.3.4.
3. **Explicit session state (`laravel-service-provider-and-config`):** Instead of writing to a global session inside Socialite, `authorization_url` returns an `AuthorizationState` struct that your handler stores in the user's session and passes back to `exchange_code`.
