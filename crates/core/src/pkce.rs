//! Cryptographic randomness, PKCE (`S256`), `state`, and `nonce` generation and verification.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{OidcError, Result};
use crate::http::sanitize_url_for_diagnostics;

/// Default number of random bytes used for `state`, `nonce`, and PKCE `code_verifier` (32 bytes = 256 bits).
pub const DEFAULT_TOKEN_ENTROPY_BYTES: usize = 32;

/// Session-bound OIDC authorization state persisted between redirect and callback.
///
/// Holds the CSRF `state`, replay-protection `nonce`, and PKCE `S256` `code_verifier`.
/// Secrets are zeroized on drop and redacted in [`fmt::Debug`] output.
///
/// PHP equivalent: session keys `state`, `nonce`, and `code_verifier` written by
/// `Provider::redirect()` in `kovah/laravel-socialite-oidc` and `oidc_pkce_code` in BookStack.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AuthorizationState {
    /// Anti-CSRF OAuth 2.0 `state` parameter.
    pub state: String,
    /// Optional OIDC replay-protection `nonce` parameter.
    pub nonce: Option<String>,
    /// Optional PKCE `code_verifier` secret (RFC 7636).
    pub code_verifier: Option<String>,
    /// Optional PKCE `code_challenge` derived from `code_verifier`.
    pub code_challenge: Option<String>,
    /// Optional PKCE `code_challenge_method` (`"S256"`).
    pub code_challenge_method: Option<String>,
}

impl fmt::Debug for AuthorizationState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationState")
            .field("state", &"[REDACTED]")
            .field("nonce", &self.nonce.as_ref().map(|_| "[REDACTED]"))
            .field(
                "code_verifier",
                &self.code_verifier.as_ref().map(|_| "[REDACTED]"),
            )
            .field("code_challenge", &self.code_challenge)
            .field("code_challenge_method", &self.code_challenge_method)
            .finish()
    }
}

/// Output of building an OIDC authorization redirect request.
///
/// [`fmt::Debug`] redacts query parameters (which carry `state` and `nonce`) and delegates to
/// [`AuthorizationState`]'s redacted formatter.
#[derive(Clone)]
pub struct AuthorizationRequest {
    /// Full authorization endpoint URL to redirect the user-agent to.
    pub url: Url,
    /// State to persist in the user's session and pass to [`crate::OidcClient::exchange_code`].
    pub state: AuthorizationState,
}

impl fmt::Debug for AuthorizationRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationRequest")
            .field("url", &sanitize_url_for_diagnostics(&self.url))
            .field("state", &self.state)
            .finish()
    }
}

/// Validates an RFC 7636 §4.1 PKCE `code_verifier`: 43 to 128 unreserved ASCII characters
/// (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`).
pub fn validate_pkce_verifier(code_verifier: &str) -> Result<()> {
    let len = code_verifier.len();
    if !(43..=128).contains(&len)
        || !code_verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        return Err(OidcError::Configuration(
            "PKCE `code_verifier` must be 43..=128 RFC 7636 unreserved ASCII characters".to_owned(),
        ));
    }
    Ok(())
}

/// Generates a URL-safe random token with `num_bytes` bytes of CSPRNG entropy, encoded as
/// base64url without padding.
///
/// ```
/// use laravel_rust_oidc_core::pkce::generate_random_token;
///
/// let token = generate_random_token(32).unwrap();
/// assert_eq!(token.len(), 43);
/// ```
pub fn generate_random_token(num_bytes: usize) -> Result<String> {
    if num_bytes < 16 {
        return Err(OidcError::Configuration(
            "random OIDC tokens require at least 16 bytes of entropy".to_owned(),
        ));
    }
    let rng = SystemRandom::new();
    let mut buf = vec![0u8; num_bytes];
    rng.fill(&mut buf)
        .map_err(|_| OidcError::RandomGenerationFailed)?;
    let encoded = URL_SAFE_NO_PAD.encode(&buf);
    buf.zeroize();
    Ok(encoded)
}

/// Computes the RFC 7636 PKCE `S256` `code_challenge` (`BASE64URL(SHA256(verifier))`) without padding.
///
/// ```
/// use laravel_rust_oidc_core::pkce::pkce_s256_challenge;
///
/// // RFC 7636 Appendix B test vector:
/// let challenge = pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
/// assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
/// ```
#[must_use]
pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    let hash = digest(&SHA256, code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.as_ref())
}

/// Verifies an OAuth 2.0 `state` callback value in constant time.
///
/// PHP equivalent: `Provider::hasInvalidState()` in `kovah/laravel-socialite-oidc`.
///
/// ```
/// use laravel_rust_oidc_core::pkce::verify_state;
///
/// assert!(verify_state("expected-state", "expected-state").is_ok());
/// assert!(verify_state("expected-state", "wrong-state").is_err());
/// ```
pub fn verify_state(expected: &str, actual: &str) -> Result<()> {
    if expected.is_empty()
        || actual.is_empty()
        || expected.len() != actual.len()
        || !bool::from(expected.as_bytes().ct_eq(actual.as_bytes()))
    {
        return Err(OidcError::InvalidState);
    }
    Ok(())
}

/// Generates a fresh [`AuthorizationState`] using the OS CSPRNG.
pub fn generate_authorization_state(uses_nonce: bool, uses_pkce: bool) -> Result<AuthorizationState> {
    let state = generate_random_token(DEFAULT_TOKEN_ENTROPY_BYTES)?;
    let nonce = if uses_nonce {
        Some(generate_random_token(DEFAULT_TOKEN_ENTROPY_BYTES)?)
    } else {
        None
    };

    let (code_verifier, code_challenge, code_challenge_method) = if uses_pkce {
        let verifier = generate_random_token(DEFAULT_TOKEN_ENTROPY_BYTES)?;
        let challenge = pkce_s256_challenge(&verifier);
        (Some(verifier), Some(challenge), Some("S256".to_owned()))
    } else {
        (None, None, None)
    };

    Ok(AuthorizationState {
        state,
        nonce,
        code_verifier,
        code_challenge,
        code_challenge_method,
    })
}

/// Authorization request parameters that `extra_parameters` may not set: they carry the client
/// identity, the CSRF `state`, the replay `nonce`, and the PKCE challenge.
pub const RESERVED_AUTHORIZATION_PARAMETERS: [&str; 8] = [
    "client_id",
    "redirect_uri",
    "scope",
    "response_type",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
];

/// Builds an OIDC authorization URL from an endpoint URL, parameters, and pre-built [`AuthorizationState`].
///
/// `extra_parameters` (for example `prompt` or `login_hint`) are appended after the protocol
/// parameters. A key from [`RESERVED_AUTHORIZATION_PARAMETERS`] is rejected with
/// [`OidcError::Configuration`]: appending a second `state`, `nonce`, `code_challenge_method` or
/// `redirect_uri` would let a provider that reads the last value bypass CSRF, replay or PKCE
/// protection. Set scopes through the client configuration instead.
///
/// PHP equivalent: `Provider::buildAuthUrlFromBase()` and `Provider::getCodeFields()`.
///
/// ```
/// use laravel_rust_oidc_core::pkce::{AuthorizationState, build_authorization_url};
/// use url::Url;
///
/// let endpoint = Url::parse("https://idp.example.com/authorize").unwrap();
/// let state = AuthorizationState {
///     state: "s".to_owned(),
///     nonce: None,
///     code_verifier: None,
///     code_challenge: None,
///     code_challenge_method: None,
/// };
/// let scopes = vec!["openid".to_owned()];
/// let ok = build_authorization_url(
///     &endpoint, "app", "https://app.example.com/cb", &scopes, &state,
///     &[("prompt".to_owned(), "login".to_owned())],
/// );
/// assert!(ok.is_ok());
/// let downgrade = build_authorization_url(
///     &endpoint, "app", "https://app.example.com/cb", &scopes, &state,
///     &[("code_challenge_method".to_owned(), "plain".to_owned())],
/// );
/// assert!(downgrade.is_err());
/// ```
pub fn build_authorization_url(
    authorization_endpoint: &Url,
    client_id: &str,
    redirect_uri: &str,
    scopes: &[String],
    state: &AuthorizationState,
    extra_parameters: &[(String, String)],
) -> Result<Url> {
    if state.state.is_empty() {
        return Err(OidcError::Configuration(
            "authorization `state` must not be empty".to_owned(),
        ));
    }

    for (key, _) in authorization_endpoint.query_pairs() {
        if RESERVED_AUTHORIZATION_PARAMETERS.contains(&key.as_ref()) {
            return Err(OidcError::Configuration(format!(
                "authorization endpoint query already contains reserved parameter `{key}`"
            )));
        }
    }

    for (key, _) in extra_parameters {
        if RESERVED_AUTHORIZATION_PARAMETERS.contains(&key.as_str()) {
            return Err(OidcError::Configuration(format!(
                "extra authorization parameter `{key}` is reserved and cannot be overridden"
            )));
        }
    }

    // Validate PKCE consistency: only `S256` is permitted, challenge and method must appear
    // together, and any provided verifier must match the challenge.
    let pkce_pair = match (
        state.code_verifier.as_deref(),
        state.code_challenge.as_deref(),
        state.code_challenge_method.as_deref(),
    ) {
        (None, None, None) => None,
        (Some(verifier), challenge_opt, method_opt) => {
            validate_pkce_verifier(verifier)?;
            if let Some(method) = method_opt
                && method != "S256"
            {
                return Err(OidcError::Configuration(format!(
                    "unsupported PKCE `code_challenge_method` `{method}`; only `S256` is permitted"
                )));
            }
            let derived = pkce_s256_challenge(verifier);
            if let Some(provided) = challenge_opt
                && provided != derived
            {
                return Err(OidcError::Configuration(
                    "PKCE `code_challenge` does not match `S256(code_verifier)`".to_owned(),
                ));
            }
            Some((derived, "S256"))
        }
        (None, Some(challenge), Some("S256")) => {
            let decoded = URL_SAFE_NO_PAD.decode(challenge.as_bytes()).map_err(|_| {
                OidcError::Configuration(
                    "PKCE `code_challenge` must be a canonical base64url-encoded 32-byte SHA-256 digest"
                        .to_owned(),
                )
            })?;
            if decoded.len() != 32 {
                return Err(OidcError::Configuration(
                    "PKCE `code_challenge` must decode to exactly 32 bytes for `S256`".to_owned(),
                ));
            }
            Some((challenge.to_owned(), "S256"))
        }
        (None, _, Some(method)) if method != "S256" => {
            return Err(OidcError::Configuration(format!(
                "unsupported PKCE `code_challenge_method` `{method}`; only `S256` is permitted"
            )));
        }
        (None, _, _) => {
            return Err(OidcError::Configuration(
                "incomplete PKCE parameters on AuthorizationState".to_owned(),
            ));
        }
    };

    let mut url = authorization_endpoint.clone();
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("client_id", client_id);
        pairs.append_pair("redirect_uri", redirect_uri);
        pairs.append_pair("scope", &scopes.join(" "));
        pairs.append_pair("response_type", "code");
        pairs.append_pair("state", &state.state);

        if let Some(ref nonce) = state.nonce {
            pairs.append_pair("nonce", nonce);
        }

        if let Some((ref challenge, method)) = pkce_pair {
            pairs.append_pair("code_challenge", challenge);
            pairs.append_pair("code_challenge_method", method);
        }

        for (key, value) in extra_parameters {
            pairs.append_pair(key, value);
        }
    }
    Ok(url)
}
