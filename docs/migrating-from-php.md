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
| `EmptyEmailException` | `OidcError::EmptyEmail` (`require_email` is `true` by default, as in PHP) |

## Configuration keys

`OidcConfig` reads both `kovah/laravel-socialite-oidc` and BookStack environment variable names:

| Environment variable | Equivalent PHP key | Default |
| --- | --- | --- |
| `OIDC_BASE_URL` or `OIDC_ISSUER` | `services.oidc.base_url` / `oidc.issuer` | `""` (must equal the provider's `issuer` exactly) |
| `OIDC_CLIENT_ID` | `services.oidc.client_id` | `""` |
| `OIDC_CLIENT_SECRET` | `services.oidc.client_secret` | `""` |
| `OIDC_REDIRECT_URI` | `services.oidc.redirect` | `""` |
| `OIDC_SCOPES` | `services.oidc.scopes` | `openid email profile` |
| `OIDC_JWT_PUBLIC_KEY` or `OIDC_PUBLIC_KEY` | `services.oidc.jwt_public_key` / `oidc.jwt_public_key` | none (uses JWKS) |
| `OIDC_ALLOWED_ALGORITHMS` | RS256 hardcoded | `RS256` |
| `OIDC_DISCOVER` or `OIDC_ISSUER_DISCOVER` | `oidc.discover` | `true` |
| `OIDC_AUTH_ENDPOINT`, `OIDC_TOKEN_ENDPOINT`, `OIDC_USERINFO_ENDPOINT`, `OIDC_JWKS_URI`, `OIDC_END_SESSION_ENDPOINT` | `oidc.*_endpoint` | discovered |
| `OIDC_TOKEN_AUTH_METHOD` | Basic (BookStack) / Post (`kovah`) | `client_secret_basic` |
| `OIDC_REQUIRE_EMAIL` | always on (`EmptyEmailException`) | `true` |

## Deliberate differences from PHP

1. **JWT signature verification is mandatory (`mandatory-jwt-verification`):** `kovah/laravel-socialite-oidc` defaults `verify_jwt` to `false` and decodes base64 payloads without verifying signatures. `laravel-rust-oidc` always verifies the signature against pinned asymmetric algorithms and either static keys or JWKS. Remove `verify_jwt = false` when migrating and configure `OIDC_JWT_PUBLIC_KEY` or allow discovery of `jwks_uri`.
2. **UserInfo uses `Authorization: Bearer` (`userinfo-fallback-and-bearer-auth`):** PHP passes `?access_token=` in the URL query string. Rust sends the token in the `Authorization: Bearer` header per RFC 6750 §2.1 and rejects any UserInfo response whose `sub` does not equal the ID token's `sub` per OIDC Core §5.3.4.
3. **Explicit session state (`laravel-service-provider-and-config`):** Instead of writing to a global session inside Socialite, `authorization_url` returns an `AuthorizationState` struct that your handler stores in the user's session and passes back to `exchange_code`. A saved state that lacks the nonce fails with `InvalidNonce` (as in PHP); one that lacks the PKCE verifier fails with `InvalidState` before the token request.
4. **Strict issuer, audience, token-type, and claim checks (`strict-issuer-and-claim-validation`):** PHP never compares the issuer or `token_type`. Rust requires the discovery `issuer` and the ID token `iss` to equal `OIDC_BASE_URL` byte for byte (OIDC Discovery §4.3). Some providers publish an issuer with a trailing slash (for example `https://auth.example.com/application/o/app/`); copy the `issuer` value from the provider's `.well-known/openid-configuration` into `OIDC_BASE_URL`. Rust defaults to single-audience `aud == client_id` (set `require_single_audience = false` and list additional recipients in `trusted_audiences` to allow multi-audience tokens with `azp == client_id`), requires `exp`, `iat`, and `token_type: Bearer` (case-insensitive), and refuses `http://` endpoints.
5. **Token-endpoint authentication default (`token-exchange`):** PHP Socialite defaults to `client_secret_post`. Rust defaults to RFC 6749 §2.3.1 `client_secret_basic` (matching BookStack) and supports `client_secret_post` via `OIDC_TOKEN_AUTH_METHOD=client_secret_post` or `TokenEndpointAuthMethod::ClientSecretPost`.
6. **Reserved authorization and logout parameters (`reserved-authorization-parameters`):** `Socialite::driver('oidc')->with([...])` can override `state`, `nonce` or the PKCE fields in PHP. `authorization_url(&[...])`, `build_authorization_url`, and `build_logout_url` return `OidcError::Configuration` when extra parameters or existing endpoint queries collide with managed protocol parameters; set scopes through `OIDC_SCOPES` instead.
7. **UserInfo is merged safely, not substituted:** when the ID token has no email, PHP replaces the whole claim set with the UserInfo response. Rust accepts `application/json` (or `+json`) and signed `application/jwt` responses, merges UserInfo into the verified ID token claims while keeping `iss`, `sub`, `aud`, `azp`, `exp`, `iat`, `nbf`, `nonce` and `at_hash` from the ID token, and clears `email_verified` whenever UserInfo changes `email` without providing a new verification status.

## Next steps

- Copy worked session, claim, logout, and test patterns from the [Cookbook](cookbook.md).
- Review algorithm pinning and HTTP bounds in [Security](security.md).
- Look up `OidcError` variants and provider quirks in [Troubleshooting](troubleshooting.md).
