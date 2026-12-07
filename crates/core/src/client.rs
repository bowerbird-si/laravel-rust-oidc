//! High-level asynchronous OpenID Connect 1.0 client orchestrating discovery, PKCE, JWKS caching,
//! token exchange, ID token verification, UserInfo, and RP-Initiated Logout.

use std::fmt;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};
use tokio::sync::{Mutex, RwLock};
use url::Url;
use zeroize::Zeroize;

use crate::algorithm::SigningAlgorithm;
use crate::discovery::{OidcDiscovery, discovery_url};
use crate::error::{OidcError, Result};
use crate::http::{HttpMethod, HttpRequest, HttpTransport, ReqwestTransport, validate_endpoint_url};
use crate::jwk::{DEFAULT_JWKS_CACHE_TTL, DEFAULT_JWKS_REFRESH_COOLDOWN, JwkSet, JwksCache, VerificationKey};
pub use crate::jwt::MAX_CLOCK_SKEW;
use crate::jwt::{
    Audience, DEFAULT_CLOCK_SKEW, DEFAULT_MAX_IAT_AGE, DEFAULT_MAX_TOKEN_BYTES, ValidationOptions,
    VerifiedIdToken, verify_id_token as verify_id_token_with_keys, verify_jws_signature,
};
use crate::logout::{LogoutParams, build_logout_url};
use crate::pkce::{
    AuthorizationRequest, AuthorizationState, RESERVED_AUTHORIZATION_PARAMETERS, build_authorization_url,
    generate_authorization_state, pkce_s256_challenge, validate_pkce_verifier, verify_state,
};
use crate::token::{TokenEndpointAuthMethod, TokenExchangeParams, exchange_authorization_code};
use crate::user::{OidcTokens, OidcUser};

/// Default discovery document cache TTL (15 minutes, matching BookStack).
pub const DEFAULT_DISCOVERY_CACHE_TTL: Duration = Duration::from_secs(900);

/// Default OIDC scopes requested during authorization (`openid email profile`).
#[must_use]
pub fn default_scopes() -> Vec<String> {
    vec!["openid".to_owned(), "email".to_owned(), "profile".to_owned()]
}

/// Configuration for [`OidcClient`].
///
/// Mirrors the configuration keys of `kovah/laravel-socialite-oidc` (`base_url`, `client_id`,
/// `client_secret`, `redirect`, `scopes`, `jwt_public_key`) and BookStack's `config/oidc.php`
/// (`issuer`, `discover`, manual endpoints, `end_session_endpoint`).
///
/// `client_secret` is redacted in [`fmt::Debug`] and zeroized on drop.
#[derive(Clone)]
pub struct OidcClientConfig {
    /// Expected OpenID Provider Issuer Identifier / base URL (without `/.well-known/openid-configuration`).
    pub issuer: String,
    /// OAuth 2.0 `client_id`.
    pub client_id: String,
    /// OAuth 2.0 `client_secret` (redacted in `Debug`, zeroized on drop).
    pub client_secret: String,
    /// Registered callback URL (`redirect_uri`).
    pub redirect_uri: String,
    /// Requested scopes (default: `["openid", "email", "profile"]`).
    pub scopes: Vec<String>,
    /// Explicitly pinned signing algorithms (default: `[SigningAlgorithm::Rs256]`).
    pub allowed_algorithms: Vec<SigningAlgorithm>,
    /// Optional static PEM/JWK public keys. When non-empty, used directly without calling `jwks_uri`.
    pub static_keys: Vec<VerificationKey>,
    /// Optional manual authorization endpoint URL (overrides discovery).
    pub authorization_endpoint: Option<String>,
    /// Optional manual token endpoint URL (overrides discovery).
    pub token_endpoint: Option<String>,
    /// Optional manual UserInfo endpoint URL (overrides discovery).
    pub userinfo_endpoint: Option<String>,
    /// Optional manual JWKS URI (overrides discovery).
    pub jwks_uri: Option<String>,
    /// Optional manual RP-Initiated Logout endpoint URL (overrides discovery).
    pub end_session_endpoint: Option<String>,
    /// Whether to fetch `.well-known/openid-configuration` when endpoints/keys are not manually set.
    pub discover: bool,
    /// Whether to send and validate an OIDC `nonce` parameter (default: `true`).
    pub uses_nonce: bool,
    /// Whether to send PKCE `S256` challenge/verifier (default: `true`).
    pub uses_pkce: bool,
    /// Whether to require a non-empty `email` claim on [`OidcClient::exchange_code`] (default: `true`,
    /// matching `kovah/laravel-socialite-oidc`'s `EmptyEmailException`).
    pub require_email: bool,
    /// Fetch UserInfo automatically when the ID token lacks an `email` claim (default: `true`,
    /// matching `kovah/laravel-socialite-oidc`).
    pub fetch_userinfo_when_email_missing: bool,
    /// Always fetch UserInfo when a `userinfo_endpoint` is available (default: `false`).
    pub always_fetch_userinfo: bool,
    /// Require `aud` to contain only `client_id` (default: `true`, matching BookStack
    /// `OidcIdToken` and OIDC Core §3.1.3.7). Set to `false` together with
    /// [`Self::trusted_audiences`] to allow explicitly trusted additional audiences with
    /// `azp == client_id`.
    pub require_single_audience: bool,
    /// Explicit allowlist of additional trusted audiences permitted alongside `client_id` when
    /// [`Self::require_single_audience`] is `false` (OIDC Core §3.1.3.7 step 3).
    pub trusted_audiences: Vec<String>,
    /// Require the `iat` claim to be present in ID tokens (default: `true`).
    pub require_iat: bool,
    /// Allowed clock skew for `exp`, `nbf`, and `iat` (default: 60 seconds).
    pub clock_skew: Duration,
    /// Maximum accepted age for `iat` (default: 24 hours; `None` disables age bound).
    pub max_iat_age: Option<Duration>,
    /// Maximum allowed serialized JWT size in bytes (default: 64 KiB).
    pub max_token_bytes: usize,
    /// Cache TTL for remote JWKS documents (default: 1 hour).
    pub jwks_cache_ttl: Duration,
    /// Minimum cooldown between forced JWKS refreshes on unknown `kid` (default: 30 seconds).
    pub jwks_refresh_cooldown: Duration,
    /// Cache TTL for remote discovery documents (default: 15 minutes).
    pub discovery_cache_ttl: Duration,
    /// Client authentication method for the token endpoint (default: `ClientSecretBasic`).
    pub token_auth_method: TokenEndpointAuthMethod,
    /// Explicit opt-in to allow `http://` endpoints in local mock tests (default: `false`).
    pub allow_insecure_http_for_testing: bool,
    /// Optional fixed Unix timestamp in seconds for deterministic clock testing.
    pub now_unix_secs: Option<i64>,
}

impl Drop for OidcClientConfig {
    fn drop(&mut self) {
        self.client_secret.zeroize();
    }
}

impl fmt::Debug for OidcClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcClientConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .field("allowed_algorithms", &self.allowed_algorithms)
            .field("static_keys_count", &self.static_keys.len())
            .field("discover", &self.discover)
            .field("uses_nonce", &self.uses_nonce)
            .field("uses_pkce", &self.uses_pkce)
            .field("token_auth_method", &self.token_auth_method)
            .field(
                "allow_insecure_http_for_testing",
                &self.allow_insecure_http_for_testing,
            )
            .finish()
    }
}

impl OidcClientConfig {
    /// Creates a new configuration with strict defaults (`RS256` pinned, HTTPS required, PKCE +
    /// nonce enabled, `openid email profile` scopes).
    #[must_use]
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_uri: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            redirect_uri: redirect_uri.into(),
            scopes: default_scopes(),
            allowed_algorithms: SigningAlgorithm::default_allowed(),
            static_keys: Vec::new(),
            authorization_endpoint: None,
            token_endpoint: None,
            userinfo_endpoint: None,
            jwks_uri: None,
            end_session_endpoint: None,
            discover: true,
            uses_nonce: true,
            uses_pkce: true,
            require_email: true,
            fetch_userinfo_when_email_missing: true,
            always_fetch_userinfo: false,
            require_single_audience: true,
            trusted_audiences: Vec::new(),
            require_iat: true,
            clock_skew: DEFAULT_CLOCK_SKEW,
            max_iat_age: Some(DEFAULT_MAX_IAT_AGE),
            max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
            jwks_cache_ttl: DEFAULT_JWKS_CACHE_TTL,
            jwks_refresh_cooldown: DEFAULT_JWKS_REFRESH_COOLDOWN,
            discovery_cache_ttl: DEFAULT_DISCOVERY_CACHE_TTL,
            token_auth_method: TokenEndpointAuthMethod::ClientSecretBasic,
            allow_insecure_http_for_testing: false,
            now_unix_secs: None,
        }
    }

    /// Validates configuration invariants and endpoint URL schemes.
    pub fn validate(&self) -> Result<()> {
        if self.issuer.trim().is_empty() {
            return Err(OidcError::Configuration("issuer must not be empty".to_owned()));
        }
        validate_endpoint_url(&self.issuer, self.allow_insecure_http_for_testing)?;

        if self.client_id.trim().is_empty() {
            return Err(OidcError::Configuration("client_id must not be empty".to_owned()));
        }
        if self.redirect_uri.trim().is_empty() {
            return Err(OidcError::Configuration(
                "redirect_uri must not be empty".to_owned(),
            ));
        }
        validate_endpoint_url(&self.redirect_uri, self.allow_insecure_http_for_testing)?;

        if self.allowed_algorithms.is_empty() {
            return Err(OidcError::Configuration(
                "allowed_algorithms must contain at least one asymmetric signing algorithm".to_owned(),
            ));
        }

        if !self.scopes.iter().any(|scope| scope == "openid") {
            return Err(OidcError::Configuration(
                "scopes must contain `openid`".to_owned(),
            ));
        }

        if self.clock_skew > MAX_CLOCK_SKEW {
            return Err(OidcError::Configuration(format!(
                "clock_skew must not exceed {} seconds",
                MAX_CLOCK_SKEW.as_secs()
            )));
        }

        if self.max_token_bytes == 0 {
            return Err(OidcError::Configuration(
                "max_token_bytes must be greater than zero".to_owned(),
            ));
        }

        for endpoint in [
            self.authorization_endpoint.as_deref(),
            self.token_endpoint.as_deref(),
            self.userinfo_endpoint.as_deref(),
            self.jwks_uri.as_deref(),
            self.end_session_endpoint.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            validate_endpoint_url(endpoint, self.allow_insecure_http_for_testing)?;
        }

        if !self.discover {
            if self.authorization_endpoint.is_none() {
                return Err(OidcError::Configuration(
                    "authorization_endpoint is required when discovery is disabled".to_owned(),
                ));
            }
            if self.token_endpoint.is_none() {
                return Err(OidcError::Configuration(
                    "token_endpoint is required when discovery is disabled".to_owned(),
                ));
            }
            if self.static_keys.is_empty() && self.jwks_uri.is_none() {
                return Err(OidcError::Configuration(
                    "either static_keys or jwks_uri is required when discovery is disabled".to_owned(),
                ));
            }
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
struct CachedDiscovery {
    document: OidcDiscovery,
    fetched_at: Instant,
}

#[derive(Debug, Default)]
struct DiscoveryCacheState {
    entry: Option<CachedDiscovery>,
    last_attempt: Option<Instant>,
    last_attempt_succeeded: bool,
}

#[derive(Debug, Clone)]
struct ResolvedEndpoints {
    authorization_endpoint: Url,
    token_endpoint: Url,
    userinfo_endpoint: Option<Url>,
    jwks_uri: Option<Url>,
    end_session_endpoint: Option<Url>,
}

/// Asynchronous OpenID Connect 1.0 Relying Party client.
///
/// Generic over [`HttpTransport`] (defaulting to [`ReqwestTransport`]) so unit tests and offline
/// examples can run the full protocol deterministically without real network I/O.
///
/// PHP equivalent: `SocialiteProviders\OIDC\Provider` (`kovah/laravel-socialite-oidc`) and
/// `BookStack\Access\Oidc\OidcService`.
pub struct OidcClient<T = ReqwestTransport> {
    config: OidcClientConfig,
    transport: T,
    discovery_cache: RwLock<DiscoveryCacheState>,
    discovery_refresh: Mutex<()>,
    jwks_cache: JwksCache,
}

impl<T> fmt::Debug for OidcClient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcClient")
            .field("config", &self.config)
            .finish()
    }
}

impl OidcClient<ReqwestTransport> {
    /// Creates an [`OidcClient`] backed by the pure-Rust `reqwest`/`rustls` HTTP transport.
    pub fn new(config: OidcClientConfig) -> Result<Self> {
        config.validate()?;
        let transport =
            ReqwestTransport::new()?.with_insecure_http_for_testing(config.allow_insecure_http_for_testing);
        Self::with_transport(config, transport)
    }
}

impl<T: HttpTransport> OidcClient<T> {
    /// Creates an [`OidcClient`] using a custom [`HttpTransport`] implementation.
    pub fn with_transport(config: OidcClientConfig, transport: T) -> Result<Self> {
        config.validate()?;
        let jwks_cache = JwksCache::new(config.jwks_cache_ttl, config.jwks_refresh_cooldown);
        Ok(Self {
            config,
            transport,
            discovery_cache: RwLock::new(DiscoveryCacheState::default()),
            discovery_refresh: Mutex::new(()),
            jwks_cache,
        })
    }

    /// Returns a reference to this client's configuration.
    #[must_use]
    pub fn config(&self) -> &OidcClientConfig {
        &self.config
    }

    /// Fetches (or returns a fresh cached copy of) `.well-known/openid-configuration`.
    ///
    /// Enforces exact `discovery.issuer == config.issuer` equality (OIDC Discovery §4.3) and
    /// validates every returned endpoint URL against the client's HTTPS policy. Concurrent callers
    /// share one in-flight fetch (both successes and failures) so an outage does not queue a burst
    /// of sequential timeouts.
    ///
    /// PHP equivalent: `Provider::getOpenIdConfig()`.
    pub async fn discover(&self) -> Result<OidcDiscovery> {
        if let Some(document) = self.cached_discovery().await {
            return Ok(document);
        }

        // Single-flight: concurrent callers wait for one fetch and share its success or failure,
        // even when `discovery_cache_ttl` is `Duration::ZERO`.
        let waited_from = Instant::now();
        let _refresh = self.discovery_refresh.lock().await;
        if let Some(document) = self.cached_discovery().await {
            return Ok(document);
        }
        {
            let guard = self.discovery_cache.read().await;
            if guard.last_attempt.is_some_and(|attempt| attempt >= waited_from) {
                if guard.last_attempt_succeeded
                    && let Some(ref cached) = guard.entry
                {
                    return Ok(cached.document.clone());
                }
                return Err(OidcError::DiscoveryFailed(
                    "a concurrent discovery fetch failed".to_owned(),
                ));
            }
        }

        let result = self.fetch_discovery_uncached().await;
        let now = Instant::now();
        let mut guard = self.discovery_cache.write().await;
        guard.last_attempt = Some(now);
        match result {
            Ok(ref document) => {
                guard.last_attempt_succeeded = true;
                guard.entry = Some(CachedDiscovery {
                    document: document.clone(),
                    fetched_at: now,
                });
            }
            Err(_) => {
                guard.last_attempt_succeeded = false;
            }
        }
        result
    }

    async fn fetch_discovery_uncached(&self) -> Result<OidcDiscovery> {
        let url = discovery_url(&self.config.issuer, self.config.allow_insecure_http_for_testing)?;
        let request = HttpRequest {
            method: HttpMethod::Get,
            url,
            headers: vec![("Accept".to_owned(), "application/json".to_owned())],
            body: None,
        };

        let response = self
            .transport
            .send(request)
            .await
            .map_err(|err| OidcError::DiscoveryFailed(err.to_string()))?;

        if !(200..300).contains(&response.status) {
            return Err(OidcError::DiscoveryFailed(format!(
                "unexpected HTTP status {}",
                response.status
            )));
        }

        OidcDiscovery::parse_and_validate(
            &response.body,
            &self.config.issuer,
            self.config.allow_insecure_http_for_testing,
        )
    }

    async fn cached_discovery(&self) -> Option<OidcDiscovery> {
        let guard = self.discovery_cache.read().await;
        guard
            .entry
            .as_ref()
            .filter(|cached| cached.fetched_at.elapsed() < self.config.discovery_cache_ttl)
            .map(|cached| cached.document.clone())
    }

    async fn resolve_endpoints(&self) -> Result<ResolvedEndpoints> {
        let discovered = if self.config.discover
            && (self.config.authorization_endpoint.is_none()
                || self.config.token_endpoint.is_none()
                || (self.config.static_keys.is_empty() && self.config.jwks_uri.is_none())
                || self.config.userinfo_endpoint.is_none()
                || self.config.end_session_endpoint.is_none())
        {
            Some(self.discover().await?)
        } else {
            None
        };

        let allow_http = self.config.allow_insecure_http_for_testing;

        let auth_raw = self
            .config
            .authorization_endpoint
            .as_deref()
            .or_else(|| discovered.as_ref().map(|d| d.authorization_endpoint.as_str()))
            .ok_or_else(|| {
                OidcError::Configuration("authorization_endpoint could not be resolved".to_owned())
            })?;
        let token_raw = self
            .config
            .token_endpoint
            .as_deref()
            .or_else(|| discovered.as_ref().map(|d| d.token_endpoint.as_str()))
            .ok_or_else(|| OidcError::Configuration("token_endpoint could not be resolved".to_owned()))?;

        let userinfo_raw = self.config.userinfo_endpoint.as_deref().or_else(|| {
            discovered
                .as_ref()
                .and_then(|d| d.userinfo_endpoint.as_deref())
                .filter(|s| !s.is_empty())
        });
        let jwks_raw = self.config.jwks_uri.as_deref().or_else(|| {
            discovered
                .as_ref()
                .and_then(|d| d.jwks_uri.as_deref())
                .filter(|s| !s.is_empty())
        });
        let end_session_raw = self.config.end_session_endpoint.as_deref().or_else(|| {
            discovered
                .as_ref()
                .and_then(|d| d.end_session_endpoint.as_deref())
                .filter(|s| !s.is_empty())
        });

        Ok(ResolvedEndpoints {
            authorization_endpoint: validate_endpoint_url(auth_raw, allow_http)?,
            token_endpoint: validate_endpoint_url(token_raw, allow_http)?,
            userinfo_endpoint: userinfo_raw
                .map(|u| validate_endpoint_url(u, allow_http))
                .transpose()?,
            jwks_uri: jwks_raw
                .map(|u| validate_endpoint_url(u, allow_http))
                .transpose()?,
            end_session_endpoint: end_session_raw
                .map(|u| validate_endpoint_url(u, allow_http))
                .transpose()?,
        })
    }

    /// Generates fresh CSPRNG `state`, `nonce`, and PKCE `S256` values and builds the full
    /// provider authorization redirect URL.
    ///
    /// Persist the returned [`AuthorizationRequest::state`] in the user's session and pass it to
    /// [`Self::exchange_code`] when handling the callback.
    ///
    /// PHP equivalent: `Provider::redirect()` in `kovah/laravel-socialite-oidc`.
    pub async fn authorization_url(&self, extra_parameters: &[(&str, &str)]) -> Result<AuthorizationRequest> {
        let state = generate_authorization_state(self.config.uses_nonce, self.config.uses_pkce)?;
        self.authorization_url_with_state(state, extra_parameters).await
    }

    /// Builds an authorization redirect URL using a caller-supplied [`AuthorizationState`].
    ///
    /// Useful for deterministic tests and conformance checks where `state`, `nonce`, and PKCE
    /// verifier values are fixed. Validates `state`, configured `nonce` / PKCE `S256` invariants,
    /// and `extra_parameters` before calling discovery, and derives the `S256` `code_challenge`
    /// from `code_verifier` whenever PKCE is enabled.
    pub async fn authorization_url_with_state(
        &self,
        mut state: AuthorizationState,
        extra_parameters: &[(&str, &str)],
    ) -> Result<AuthorizationRequest> {
        if state.state.is_empty() {
            return Err(OidcError::Configuration(
                "authorization `state` must not be empty".to_owned(),
            ));
        }

        if self.config.uses_nonce && !state.nonce.as_deref().is_some_and(|n| !n.is_empty()) {
            return Err(OidcError::Configuration(
                "uses_nonce is enabled, so AuthorizationState.nonce must be non-empty".to_owned(),
            ));
        }

        if self.config.uses_pkce {
            let verifier = state.code_verifier.as_deref().ok_or_else(|| {
                OidcError::Configuration(
                    "uses_pkce is enabled, so AuthorizationState.code_verifier must be present".to_owned(),
                )
            })?;
            validate_pkce_verifier(verifier)?;
            if let Some(method) = state.code_challenge_method.as_deref()
                && method != "S256"
            {
                return Err(OidcError::Configuration(format!(
                    "unsupported PKCE `code_challenge_method` `{method}`; only `S256` is permitted"
                )));
            }
            let derived = pkce_s256_challenge(verifier);
            if let Some(provided) = state.code_challenge.as_deref()
                && provided != derived
            {
                return Err(OidcError::Configuration(
                    "PKCE `code_challenge` does not match `S256(code_verifier)`".to_owned(),
                ));
            }
            state.code_challenge = Some(derived);
            state.code_challenge_method = Some("S256".to_owned());
        }

        for &(key, _) in extra_parameters {
            if RESERVED_AUTHORIZATION_PARAMETERS.contains(&key) {
                return Err(OidcError::Configuration(format!(
                    "extra authorization parameter `{key}` is reserved and cannot be overridden"
                )));
            }
        }

        let endpoints = self.resolve_endpoints().await?;
        let extra: Vec<(String, String)> = extra_parameters
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let url = build_authorization_url(
            &endpoints.authorization_endpoint,
            &self.config.client_id,
            &self.config.redirect_uri,
            &self.config.scopes,
            &state,
            &extra,
        )?;
        Ok(AuthorizationRequest { url, state })
    }

    /// Fetches the JWKS and records when the attempt finished (success or failure), so callers
    /// that waited on the refresh lock can tell a fetch completed meanwhile. Callers must hold
    /// [`JwksCache::lock_refresh`].
    async fn fetch_jwks(&self, jwks_uri: &Url) -> Result<Vec<VerificationKey>> {
        let result = self.fetch_jwks_uncached(jwks_uri).await;
        match result {
            Ok(ref keys) => self.jwks_cache.store(keys.clone()).await,
            Err(_) => self.jwks_cache.record_attempt().await,
        }
        result
    }

    async fn fetch_jwks_uncached(&self, jwks_uri: &Url) -> Result<Vec<VerificationKey>> {
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: jwks_uri.clone(),
            headers: vec![("Accept".to_owned(), "application/json".to_owned())],
            body: None,
        };
        let response = self
            .transport
            .send(request)
            .await
            .map_err(|err| OidcError::JwksFailed(err.to_string()))?;

        if !(200..300).contains(&response.status) {
            return Err(OidcError::JwksFailed(format!(
                "unexpected HTTP status {} fetching JWKS",
                response.status
            )));
        }

        let jwk_set = JwkSet::from_json_bytes(&response.body)?;
        let keys = jwk_set.verification_keys();
        if keys.is_empty() {
            return Err(OidcError::JwksFailed(
                "JWKS contained no eligible asymmetric signature verification keys".to_owned(),
            ));
        }
        Ok(keys)
    }

    async fn verification_keys(&self, jwks_uri: Option<&Url>) -> Result<Vec<VerificationKey>> {
        if !self.config.static_keys.is_empty() {
            return Ok(self.config.static_keys.clone());
        }

        if let Some(cached) = self.jwks_cache.get_fresh().await {
            return Ok(cached);
        }

        let uri = jwks_uri.ok_or_else(|| {
            OidcError::JwksFailed("no static public keys configured and no `jwks_uri` available".to_owned())
        })?;

        // Single-flight: wait for any in-flight fetch, then re-check the cache.
        let waited_from = Instant::now();
        let _refresh = self.jwks_cache.lock_refresh().await;
        if let Some(cached) = self.jwks_cache.get_fresh().await {
            return Ok(cached);
        }
        if self
            .jwks_cache
            .last_attempt()
            .await
            .is_some_and(|attempt| attempt >= waited_from)
        {
            // A fetch finished while this caller waited and left no fresh keys: it failed. Fail
            // closed instead of stacking another request behind it.
            return Err(OidcError::JwksFailed("a concurrent JWKS fetch failed".to_owned()));
        }
        self.fetch_jwks(uri).await
    }

    /// Runs `verify` against cached/static keys, performing at most one single-flight rate-limited
    /// JWKS refresh when a remote JWKS misses an unknown `kid`. Shared by ID token verification
    /// and signed `application/jwt` UserInfo verification.
    async fn verify_with_jwks_refresh<R, F>(&self, jwks_uri: Option<&Url>, verify: F) -> Result<R>
    where
        F: Fn(&[VerificationKey]) -> Result<R>,
    {
        let keys = self.verification_keys(jwks_uri).await?;
        match verify(&keys) {
            Err(OidcError::UnknownKeyId(kid)) if self.config.static_keys.is_empty() => {
                let Some(uri) = jwks_uri else {
                    return Err(OidcError::UnknownKeyId(kid));
                };

                let waited_from = Instant::now();
                let _refresh = self.jwks_cache.lock_refresh().await;
                let refreshed_while_waiting = self
                    .jwks_cache
                    .last_attempt()
                    .await
                    .is_some_and(|attempt| attempt >= waited_from);

                // Always re-check the latest cached keys under the refresh lock first: another
                // caller may have finished a refresh just before we recorded `waited_from`.
                if let Some(latest) = self.jwks_cache.get_fresh().await {
                    match verify(&latest) {
                        Ok(verified) => return Ok(verified),
                        Err(OidcError::UnknownKeyId(_)) if refreshed_while_waiting => {
                            return Err(OidcError::UnknownKeyId(kid));
                        }
                        Err(OidcError::UnknownKeyId(_)) => {}
                        Err(other) => return Err(other),
                    }
                } else if refreshed_while_waiting {
                    return Err(OidcError::JwksFailed(
                        "a concurrent JWKS refresh failed".to_owned(),
                    ));
                }

                if !self.jwks_cache.can_force_refresh().await {
                    return Err(OidcError::UnknownKeyId(kid));
                }
                let refreshed = self.fetch_jwks(uri).await?;
                verify(&refreshed)
            }
            other => other,
        }
    }

    fn validation_options(
        &self,
        expected_nonce: Option<&str>,
        access_token: Option<&str>,
    ) -> ValidationOptions {
        let mut opts = ValidationOptions::new(&self.config.issuer, &self.config.client_id);
        opts.allowed_algorithms = self.config.allowed_algorithms.clone();
        opts.expected_nonce = expected_nonce.map(ToOwned::to_owned);
        opts.access_token = access_token.map(ToOwned::to_owned);
        opts.clock_skew = self.config.clock_skew;
        opts.require_iat = self.config.require_iat;
        opts.max_iat_age = self.config.max_iat_age;
        opts.require_single_audience = self.config.require_single_audience;
        opts.trusted_audiences = self.config.trusted_audiences.clone();
        opts.max_token_bytes = self.config.max_token_bytes;
        opts.now_unix_secs = self.config.now_unix_secs;
        opts
    }

    /// Cryptographically verifies an ID token against static keys or the provider's JWKS.
    ///
    /// When using a remote `jwks_uri` and verification encounters an unknown `kid`, performs at
    /// most one rate-limited JWKS refresh (bounded by `jwks_refresh_cooldown`) to handle key
    /// rotation transparently.
    ///
    /// PHP equivalent: `Provider::verifyAndDecodeJWT()` in `kovah/laravel-socialite-oidc`.
    pub async fn verify_id_token(
        &self,
        id_token: &str,
        expected_nonce: Option<&str>,
        access_token: Option<&str>,
    ) -> Result<VerifiedIdToken> {
        let endpoints = if self.config.static_keys.is_empty() && self.config.jwks_uri.is_none() {
            Some(self.resolve_endpoints().await?)
        } else {
            None
        };
        let jwks_uri = match self.config.jwks_uri.as_deref() {
            Some(raw) => Some(validate_endpoint_url(
                raw,
                self.config.allow_insecure_http_for_testing,
            )?),
            None => endpoints.and_then(|e| e.jwks_uri),
        };

        let options = self.validation_options(expected_nonce, access_token);
        self.verify_with_jwks_refresh(jwks_uri.as_ref(), |keys| {
            verify_id_token_with_keys(id_token, keys, &options)
        })
        .await
    }

    /// Completes the OIDC authorization code callback: validates `state` in constant time,
    /// exchanges `code` for tokens, cryptographically verifies the ID token, optionally fetches
    /// and validates UserInfo, and returns the authenticated [`OidcUser`].
    ///
    /// PHP equivalent: `Provider::user()` in `kovah/laravel-socialite-oidc` and
    /// `OidcService::processAuthorizeResponse()` in BookStack.
    pub async fn exchange_code(
        &self,
        code: &str,
        returned_state: &str,
        saved_state: &AuthorizationState,
    ) -> Result<OidcUser> {
        // 1. Verify anti-CSRF state in constant time BEFORE any network request.
        verify_state(&saved_state.state, returned_state)?;

        // Fail closed when the saved session state lacks the nonce or PKCE verifier this client is
        // configured to use: a stripped session must not silently disable those checks. PHP throws
        // `InvalidNonceException` for a missing session nonce as well.
        let expected_nonce = if self.config.uses_nonce {
            match saved_state.nonce.as_deref() {
                Some(nonce) if !nonce.is_empty() => Some(nonce),
                _ => return Err(OidcError::InvalidNonce),
            }
        } else {
            None
        };
        let code_verifier = if self.config.uses_pkce {
            match saved_state.code_verifier.as_deref() {
                Some(verifier) if !verifier.is_empty() => Some(verifier),
                _ => return Err(OidcError::InvalidState),
            }
        } else {
            None
        };

        // 2. Resolve endpoints (discovery or manual).
        let endpoints = self.resolve_endpoints().await?;

        // 3. Exchange authorization code for tokens.
        let token_response = exchange_authorization_code(
            &self.transport,
            &TokenExchangeParams {
                token_endpoint: &endpoints.token_endpoint,
                client_id: &self.config.client_id,
                client_secret: &self.config.client_secret,
                redirect_uri: &self.config.redirect_uri,
                code,
                code_verifier,
                auth_method: self.config.token_auth_method,
            },
        )
        .await?;

        // 4. Verify the ID token cryptographically (mandatory).
        let id_token_raw = token_response.id_token.as_deref().ok_or_else(|| {
            OidcError::InvalidToken("token response did not include an `id_token`".to_owned())
        })?;
        let verified = self
            .verify_id_token(id_token_raw, expected_nonce, Some(&token_response.access_token))
            .await?;

        let tokens = OidcTokens {
            access_token: Some(token_response.access_token.clone()),
            refresh_token: token_response.refresh_token.clone(),
            id_token: Some(id_token_raw.to_owned()),
            expires_in: token_response.expires_in,
        };

        let mut user = OidcUser::from_claims(verified.claims.raw, tokens)?;

        // 5. Fetch UserInfo if configured or if email is missing (matching kovah).
        let should_fetch_userinfo = self.config.always_fetch_userinfo
            || (self.config.fetch_userinfo_when_email_missing && user.email.is_none());

        if should_fetch_userinfo && let Some(ref userinfo_url) = endpoints.userinfo_endpoint {
            let userinfo_claims = self
                .fetch_userinfo_from_url(
                    userinfo_url,
                    endpoints.jwks_uri.as_ref(),
                    &token_response.access_token,
                    &user.sub,
                )
                .await?;
            user.merge_userinfo(userinfo_claims)?;
        }

        if self.config.require_email && user.email.is_none() {
            return Err(OidcError::EmptyEmail);
        }

        Ok(user)
    }

    /// Fetches the provider's UserInfo endpoint using `Authorization: Bearer <access_token>`
    /// (never passing the access token in the URL query string) and enforces
    /// `userinfo.sub == expected_sub` per OIDC Core §5.3.4.
    ///
    /// Supports both `application/json` and signed `application/jwt` responses.
    ///
    /// PHP equivalent: `Provider::getUserByToken()` (hardened to use Bearer auth) and
    /// `BookStack\Access\Oidc\OidcUserinfoResponse`.
    pub async fn fetch_userinfo(&self, access_token: &str, expected_sub: &str) -> Result<Map<String, Value>> {
        let endpoints = self.resolve_endpoints().await?;
        let userinfo_url = endpoints.userinfo_endpoint.ok_or_else(|| {
            OidcError::UserInfoFailed("provider does not configure a `userinfo_endpoint`".to_owned())
        })?;
        self.fetch_userinfo_from_url(
            &userinfo_url,
            endpoints.jwks_uri.as_ref(),
            access_token,
            expected_sub,
        )
        .await
    }

    async fn fetch_userinfo_from_url(
        &self,
        userinfo_url: &Url,
        jwks_uri: Option<&Url>,
        access_token: &str,
        expected_sub: &str,
    ) -> Result<Map<String, Value>> {
        if access_token.is_empty() {
            return Err(OidcError::UserInfoFailed(
                "access_token must not be empty".to_owned(),
            ));
        }

        let request = HttpRequest {
            method: HttpMethod::Get,
            url: userinfo_url.clone(),
            headers: vec![
                (
                    "Accept".to_owned(),
                    "application/json, application/jwt".to_owned(),
                ),
                ("Authorization".to_owned(), format!("Bearer {access_token}")),
            ],
            body: None,
        };

        let response = self
            .transport
            .send(request)
            .await
            .map_err(|err| OidcError::UserInfoFailed(err.to_string()))?;

        if !(200..300).contains(&response.status) {
            return Err(OidcError::UserInfoFailed(format!(
                "unexpected HTTP status {}",
                response.status
            )));
        }

        let content_type = response.content_type().unwrap_or_default();
        let claims = if content_type == "application/jwt" {
            let jwt_str = std::str::from_utf8(&response.body).map_err(|_| {
                OidcError::UserInfoFailed("signed UserInfo JWT is not valid UTF-8".to_owned())
            })?;
            let (_, payload) = self
                .verify_with_jwks_refresh(jwks_uri, |keys| {
                    verify_jws_signature(
                        jwt_str.trim(),
                        keys,
                        &self.config.allowed_algorithms,
                        self.config.max_token_bytes,
                    )
                })
                .await?;
            validate_signed_userinfo_claims(
                &payload,
                &self.config.issuer,
                &self.config.client_id,
                self.config.require_single_audience,
                &self.config.trusted_audiences,
            )?;
            payload
        } else if is_json_media_type(&content_type) {
            let value: Value = serde_json::from_slice(&response.body)
                .map_err(|err| OidcError::UserInfoFailed(format!("invalid UserInfo JSON: {err}")))?;
            value.as_object().cloned().ok_or_else(|| {
                OidcError::UserInfoFailed("UserInfo payload must be a JSON object".to_owned())
            })?
        } else {
            return Err(OidcError::UserInfoFailed(format!(
                "unsupported UserInfo Content-Type `{content_type}`; expected `application/json` or `application/jwt`"
            )));
        };

        let actual_sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(OidcError::UserInfoSubjectMismatch)?;

        if actual_sub != expected_sub {
            return Err(OidcError::UserInfoSubjectMismatch);
        }

        Ok(claims)
    }

    /// Builds an OIDC RP-Initiated Logout URL using the configured or discovered
    /// `end_session_endpoint`.
    ///
    /// BookStack equivalent: `OidcService::logout()`.
    pub async fn logout_url(&self, params: &LogoutParams<'_>) -> Result<Url> {
        let endpoints = self.resolve_endpoints().await?;
        let end_session = endpoints.end_session_endpoint.ok_or_else(|| {
            OidcError::Configuration("provider does not advertise `end_session_endpoint`".to_owned())
        })?;
        let effective = LogoutParams {
            id_token_hint: params.id_token_hint,
            post_logout_redirect_uri: params.post_logout_redirect_uri,
            client_id: params.client_id.or(Some(self.config.client_id.as_str())),
            state: params.state,
        };
        build_logout_url(
            end_session.as_str(),
            &effective,
            self.config.allow_insecure_http_for_testing,
        )
    }
}

fn validate_signed_userinfo_claims(
    payload: &Map<String, Value>,
    expected_issuer: &str,
    client_id: &str,
    require_single_audience: bool,
    trusted_audiences: &[String],
) -> Result<()> {
    // OIDC Core §5.3.2: Signed UserInfo responses MUST contain `iss` and `aud` claims.
    let iss = payload
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| OidcError::UserInfoFailed("signed UserInfo JWT missing `iss`".to_owned()))?;
    if iss != expected_issuer {
        return Err(OidcError::UserInfoFailed(format!(
            "signed UserInfo JWT issuer mismatch: expected `{expected_issuer}`, got `{iss}`"
        )));
    }

    let aud_val = payload
        .get("aud")
        .ok_or_else(|| OidcError::UserInfoFailed("signed UserInfo JWT missing `aud`".to_owned()))?;
    let aud: Audience = serde_json::from_value(aud_val.clone()).map_err(|_| {
        OidcError::UserInfoFailed("signed UserInfo JWT `aud` must be string or string array".to_owned())
    })?;
    if aud.is_empty() || !aud.contains(client_id) {
        return Err(OidcError::UserInfoFailed(
            "signed UserInfo JWT `aud` does not contain expected `client_id`".to_owned(),
        ));
    }
    if require_single_audience && aud.len() != 1 {
        return Err(OidcError::UserInfoFailed(format!(
            "signed UserInfo JWT `aud` contains {} entries, expected exactly 1",
            aud.len()
        )));
    }
    for entry in aud.as_vec() {
        if entry != client_id && !trusted_audiences.iter().any(|t| t == entry) {
            return Err(OidcError::UserInfoFailed(
                "signed UserInfo JWT `aud` contains an untrusted additional audience".to_owned(),
            ));
        }
    }

    Ok(())
}

/// Validates RFC 9110 `application/json` or `application/<token>+json` media types (rejecting
/// bare `+json`, missing type/subtype, or non-application types).
fn is_json_media_type(media_type: &str) -> bool {
    let Some((ty, subtype)) = media_type.split_once('/') else {
        return false;
    };
    if ty != "application" || subtype.contains('/') {
        return false;
    }
    if subtype == "json" {
        return true;
    }
    let Some(prefix) = subtype.strip_suffix("+json") else {
        return false;
    };
    !prefix.is_empty() && prefix.bytes().all(is_http_tchar)
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}
