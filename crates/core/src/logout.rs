//! OpenID Connect RP-Initiated Logout 1.0 URL construction.

use std::fmt;

use url::Url;

use crate::error::{OidcError, Result};
use crate::http::validate_endpoint_url;

/// RP-Initiated Logout query parameters managed by [`build_logout_url`].
///
/// An `end_session_endpoint` whose existing query string already contains any of these names is
/// rejected so protocol parameters are never duplicated.
pub const RESERVED_LOGOUT_PARAMETERS: [&str; 4] =
    ["id_token_hint", "post_logout_redirect_uri", "client_id", "state"];

/// Parameters for building an OIDC RP-Initiated Logout redirect URL.
///
/// `id_token_hint` and `state` are redacted in [`fmt::Debug`].
///
/// Reference: <https://openid.net/specs/openid-connect-rpinitiated-1_0.html>
/// BookStack equivalent: `OidcService::logout()`.
#[derive(Clone, Default)]
pub struct LogoutParams<'a> {
    /// Previously issued ID token (`id_token_hint`).
    pub id_token_hint: Option<&'a str>,
    /// URL to redirect the user-agent back to after logout (`post_logout_redirect_uri`).
    pub post_logout_redirect_uri: Option<&'a str>,
    /// Relying Party OAuth 2.0 `client_id`.
    pub client_id: Option<&'a str>,
    /// Optional opaque `state` value echoed back to `post_logout_redirect_uri`.
    pub state: Option<&'a str>,
}

impl fmt::Debug for LogoutParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogoutParams")
            .field("id_token_hint", &self.id_token_hint.map(|_| "[REDACTED]"))
            .field("post_logout_redirect_uri", &self.post_logout_redirect_uri)
            .field("client_id", &self.client_id)
            .field("state", &self.state.map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Builds a validated RP-Initiated Logout redirect URL from `end_session_endpoint`.
///
/// Enforces HTTPS on `end_session_endpoint` (unless `allow_insecure_http` is `true` for local
/// tests), rejects existing query parameters that collide with [`RESERVED_LOGOUT_PARAMETERS`], and
/// preserves any unrelated query parameters on the endpoint.
///
/// ```
/// use laravel_rust_oidc_core::logout::{LogoutParams, build_logout_url};
///
/// let url = build_logout_url(
///     "https://idp.example.com/logout",
///     &LogoutParams {
///         id_token_hint: Some("eyJ..."),
///         post_logout_redirect_uri: Some("https://app.example.com/"),
///         client_id: Some("my-client"),
///         state: Some("logout-state-1"),
///     },
///     false,
/// ).unwrap();
/// assert_eq!(url.host_str(), Some("idp.example.com"));
/// ```
pub fn build_logout_url(
    end_session_endpoint: &str,
    params: &LogoutParams<'_>,
    allow_insecure_http: bool,
) -> Result<Url> {
    let mut url = validate_endpoint_url(end_session_endpoint, allow_insecure_http)?;

    for (key, _) in url.query_pairs() {
        if RESERVED_LOGOUT_PARAMETERS.contains(&key.as_ref()) {
            return Err(OidcError::Configuration(format!(
                "end_session_endpoint query already contains reserved parameter `{key}`"
            )));
        }
    }

    if let Some(post_logout) = params.post_logout_redirect_uri {
        validate_endpoint_url(post_logout, allow_insecure_http)?;
    }

    {
        let mut query = url.query_pairs_mut();
        if let Some(hint) = params.id_token_hint
            && !hint.is_empty()
        {
            query.append_pair("id_token_hint", hint);
        }
        if let Some(post_logout) = params.post_logout_redirect_uri
            && !post_logout.is_empty()
        {
            query.append_pair("post_logout_redirect_uri", post_logout);
        }
        if let Some(client_id) = params.client_id
            && !client_id.is_empty()
        {
            query.append_pair("client_id", client_id);
        }
        if let Some(state) = params.state
            && !state.is_empty()
        {
            query.append_pair("state", state);
        }
    }

    Ok(url)
}
