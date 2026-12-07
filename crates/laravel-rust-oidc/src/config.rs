//! Laravel for Rust configuration section (`OidcConfig`) loaded from `OIDC_*` environment variables.

use std::fmt;
use std::time::Duration;

use laravel::config::{Env, Section};
use laravel_rust_oidc_core::{
    OidcClientConfig, OidcError, Result, SigningAlgorithm, TokenEndpointAuthMethod, VerificationKey,
    default_scopes,
};
use zeroize::Zeroizing;

/// OpenID Connect settings loaded from the Laravel environment (`OIDC_*`).
///
/// Mirrors `config/services.php` (`services.oidc.*`) in `kovah/laravel-socialite-oidc` and
/// `config/oidc.php` in BookStack.
///
/// | Field | Variable(s) | Default |
/// | --- | --- | --- |
/// | `base_url` | `OIDC_BASE_URL` or `OIDC_ISSUER` | `""` |
/// | `client_id` | `OIDC_CLIENT_ID` | `""` |
/// | `client_secret` | `OIDC_CLIENT_SECRET` | `""` |
/// | `redirect_uri` | `OIDC_REDIRECT_URI` | `""` |
/// | `scopes` | `OIDC_SCOPES` (space- or comma-separated) | `openid email profile` |
/// | `allowed_algorithms` | `OIDC_ALLOWED_ALGORITHMS` (comma-separated) | `RS256` |
/// | `jwt_public_key` | `OIDC_JWT_PUBLIC_KEY` or `OIDC_PUBLIC_KEY` | `None` |
/// | `discover` | `OIDC_DISCOVER` or `OIDC_ISSUER_DISCOVER` | `true` |
/// | `authorization_endpoint` | `OIDC_AUTH_ENDPOINT` | `None` |
/// | `token_endpoint` | `OIDC_TOKEN_ENDPOINT` | `None` |
/// | `userinfo_endpoint` | `OIDC_USERINFO_ENDPOINT` | `None` |
/// | `jwks_uri` | `OIDC_JWKS_URI` | `None` |
/// | `end_session_endpoint` | `OIDC_END_SESSION_ENDPOINT` | `None` |
/// | `uses_nonce` | `OIDC_USES_NONCE` | `true` |
/// | `uses_pkce` | `OIDC_USES_PKCE` | `true` |
/// | `require_email` | `OIDC_REQUIRE_EMAIL` | `true` |
/// | `clock_skew_seconds` | `OIDC_CLOCK_SKEW_SECONDS` | `60` |
/// | `jwks_cache_ttl_seconds` | `OIDC_JWKS_CACHE_TTL_SECONDS` | `3600` |
/// | `token_auth_method` | `OIDC_TOKEN_AUTH_METHOD` | `client_secret_basic` |
///
/// `client_secret` is always redacted in [`fmt::Debug`] output.
///
/// ```
/// use laravel::config::Env;
/// use laravel_rust_oidc::OidcConfig;
///
/// let env = Env::from_iter([
///     ("OIDC_BASE_URL", "https://idp.example.com"),
///     ("OIDC_CLIENT_ID", "my-client"),
///     ("OIDC_CLIENT_SECRET", "top-secret"),
///     ("OIDC_REDIRECT_URI", "https://app.example.com/auth/oidc/callback"),
/// ]);
/// let cfg = OidcConfig::from_env(&env);
/// assert_eq!(cfg.base_url, "https://idp.example.com");
/// assert_eq!(cfg.scopes, vec!["openid", "email", "profile"]);
/// assert!(!format!("{cfg:?}").contains("top-secret"));
/// ```
#[derive(Clone, Section)]
pub struct OidcConfig {
    /// OpenID Provider base URL / exact expected issuer (`OIDC_BASE_URL` or `OIDC_ISSUER`).
    #[env(with = base_url_from_env, default = String::new())]
    pub base_url: String,
    /// OAuth 2.0 `client_id` (`OIDC_CLIENT_ID`).
    #[env("OIDC_CLIENT_ID", default = "")]
    pub client_id: String,
    /// OAuth 2.0 `client_secret` (`OIDC_CLIENT_SECRET`). Redacted in `Debug` and zeroized on drop.
    #[env(with = client_secret_from_env, default = Zeroizing::new(String::new()))]
    pub client_secret: Zeroizing<String>,
    /// Registered callback URI (`OIDC_REDIRECT_URI`).
    #[env("OIDC_REDIRECT_URI", default = "")]
    pub redirect_uri: String,
    /// Requested OIDC scopes (`OIDC_SCOPES`, default `openid email profile`).
    #[env(with = scopes_from_env, default = default_scopes())]
    pub scopes: Vec<String>,
    /// Allowed JWS signing algorithm names (`OIDC_ALLOWED_ALGORITHMS`, default `["RS256"]`).
    #[env(with = algorithms_from_env, default = vec!["RS256".to_owned()])]
    pub allowed_algorithms: Vec<String>,
    /// Optional static PEM or JWK public key (`OIDC_JWT_PUBLIC_KEY` or `OIDC_PUBLIC_KEY`).
    #[env(with = public_key_from_env)]
    pub jwt_public_key: Option<String>,
    /// Whether to run `.well-known/openid-configuration` discovery (`OIDC_DISCOVER`, default `true`).
    #[env(with = discover_from_env, default = true)]
    pub discover: bool,
    /// Optional manual authorization endpoint (`OIDC_AUTH_ENDPOINT`).
    #[env("OIDC_AUTH_ENDPOINT")]
    pub authorization_endpoint: Option<String>,
    /// Optional manual token endpoint (`OIDC_TOKEN_ENDPOINT`).
    #[env("OIDC_TOKEN_ENDPOINT")]
    pub token_endpoint: Option<String>,
    /// Optional manual UserInfo endpoint (`OIDC_USERINFO_ENDPOINT`).
    #[env("OIDC_USERINFO_ENDPOINT")]
    pub userinfo_endpoint: Option<String>,
    /// Optional manual JWKS URI (`OIDC_JWKS_URI`).
    #[env("OIDC_JWKS_URI")]
    pub jwks_uri: Option<String>,
    /// Optional manual RP-Initiated Logout endpoint (`OIDC_END_SESSION_ENDPOINT`).
    #[env("OIDC_END_SESSION_ENDPOINT")]
    pub end_session_endpoint: Option<String>,
    /// Enable OIDC `nonce` replay protection (`OIDC_USES_NONCE`, default `true`).
    #[env("OIDC_USES_NONCE", default = true)]
    pub uses_nonce: bool,
    /// Enable PKCE `S256` (`OIDC_USES_PKCE`, default `true`).
    #[env("OIDC_USES_PKCE", default = true)]
    pub uses_pkce: bool,
    /// Reject logins whose verified ID token and UserInfo contain no `email` (`OIDC_REQUIRE_EMAIL`,
    /// default `true`, matching PHP's `EmptyEmailException`).
    #[env("OIDC_REQUIRE_EMAIL", default = true)]
    pub require_email: bool,
    /// Allowed clock skew in seconds (`OIDC_CLOCK_SKEW_SECONDS`, default `60`).
    #[env("OIDC_CLOCK_SKEW_SECONDS", default = 60)]
    pub clock_skew_seconds: u64,
    /// JWKS cache TTL in seconds (`OIDC_JWKS_CACHE_TTL_SECONDS`, default `3600`).
    #[env("OIDC_JWKS_CACHE_TTL_SECONDS", default = 3600)]
    pub jwks_cache_ttl_seconds: u64,
    /// Token endpoint authentication method (`client_secret_basic` or `client_secret_post`).
    #[env("OIDC_TOKEN_AUTH_METHOD", default = "client_secret_basic")]
    pub token_auth_method: String,
}

impl fmt::Debug for OidcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcConfig")
            .field("base_url", &self.base_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .field("allowed_algorithms", &self.allowed_algorithms)
            .field("jwt_public_key", &self.jwt_public_key.as_ref().map(|_| "[SET]"))
            .field("discover", &self.discover)
            .field("uses_nonce", &self.uses_nonce)
            .field("uses_pkce", &self.uses_pkce)
            .field("require_email", &self.require_email)
            .field("clock_skew_seconds", &self.clock_skew_seconds)
            .field("jwks_cache_ttl_seconds", &self.jwks_cache_ttl_seconds)
            .field("token_auth_method", &self.token_auth_method)
            .finish()
    }
}

impl OidcConfig {
    /// Returns `true` when `base_url`, `client_id`, and `redirect_uri` have been configured.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        !self.base_url.trim().is_empty()
            && !self.client_id.trim().is_empty()
            && !self.redirect_uri.trim().is_empty()
    }

    /// Converts this Laravel configuration section into a validated [`OidcClientConfig`].
    pub fn to_client_config(&self) -> Result<OidcClientConfig> {
        let mut cfg = OidcClientConfig::new(
            self.base_url.trim(),
            self.client_id.trim(),
            self.client_secret.as_str(),
            self.redirect_uri.trim(),
        );
        cfg.scopes = self.scopes.clone();
        cfg.discover = self.discover;
        cfg.authorization_endpoint = non_empty(self.authorization_endpoint.as_deref());
        cfg.token_endpoint = non_empty(self.token_endpoint.as_deref());
        cfg.userinfo_endpoint = non_empty(self.userinfo_endpoint.as_deref());
        cfg.jwks_uri = non_empty(self.jwks_uri.as_deref());
        cfg.end_session_endpoint = non_empty(self.end_session_endpoint.as_deref());
        cfg.uses_nonce = self.uses_nonce;
        cfg.uses_pkce = self.uses_pkce;
        cfg.require_email = self.require_email;
        cfg.clock_skew = Duration::from_secs(self.clock_skew_seconds);
        cfg.jwks_cache_ttl = Duration::from_secs(self.jwks_cache_ttl_seconds);

        let mut parsed_algs = Vec::with_capacity(self.allowed_algorithms.len());
        for raw_alg in &self.allowed_algorithms {
            let trimmed = raw_alg.trim();
            if trimmed.is_empty() {
                continue;
            }
            parsed_algs.push(SigningAlgorithm::parse_jws_alg(trimmed)?);
        }
        cfg.allowed_algorithms = parsed_algs;

        cfg.token_auth_method = match self.token_auth_method.trim() {
            "" | "client_secret_basic" => TokenEndpointAuthMethod::ClientSecretBasic,
            "client_secret_post" => TokenEndpointAuthMethod::ClientSecretPost,
            other => {
                return Err(OidcError::Configuration(format!(
                    "unsupported OIDC_TOKEN_AUTH_METHOD `{other}`; expected `client_secret_basic` or `client_secret_post`"
                )));
            }
        };

        if let Some(ref key_str) = self.jwt_public_key {
            let trimmed = key_str.trim();
            if !trimmed.is_empty() {
                cfg.static_keys.push(VerificationKey::from_pem_or_jwk(trimmed)?);
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn base_url_from_env(env: &Env) -> Option<String> {
    env.get::<String>("OIDC_BASE_URL")
        .or_else(|| env.get::<String>("OIDC_ISSUER"))
}

fn client_secret_from_env(env: &Env) -> Option<Zeroizing<String>> {
    env.get::<String>("OIDC_CLIENT_SECRET").map(Zeroizing::new)
}

fn public_key_from_env(env: &Env) -> Option<String> {
    env.get::<String>("OIDC_JWT_PUBLIC_KEY")
        .or_else(|| env.get::<String>("OIDC_PUBLIC_KEY"))
}

fn discover_from_env(env: &Env) -> Option<bool> {
    env.get::<bool>("OIDC_DISCOVER")
        .or_else(|| env.get::<bool>("OIDC_ISSUER_DISCOVER"))
}

fn scopes_from_env(env: &Env) -> Option<Vec<String>> {
    env.get::<String>("OIDC_SCOPES").map(|raw| {
        raw.split([' ', ','])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
}

fn algorithms_from_env(env: &Env) -> Option<Vec<String>> {
    env.get::<String>("OIDC_ALLOWED_ALGORITHMS").map(|raw| {
        raw.split([',', ' '])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    })
}
