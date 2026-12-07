//! OAuth 2.0 authorization-code token exchange and redacted token response types.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use url::{Url, form_urlencoded};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{OidcError, Result};
use crate::http::{HttpMethod, HttpRequest, HttpTransport};

/// Client authentication method used when calling the OIDC token endpoint.
///
/// - `ClientSecretBasic` (RFC 6749 §2.3.1, default — matches BookStack's `HttpBasicAuthOptionProvider`)
/// - `ClientSecretPost` (matches `kovah/laravel-socialite-oidc` form parameters)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum TokenEndpointAuthMethod {
    /// Send `Authorization: Basic base64(urlencode(client_id):urlencode(client_secret))`.
    #[default]
    ClientSecretBasic,
    /// Send `client_id` and `client_secret` in the `application/x-www-form-urlencoded` body.
    ClientSecretPost,
}

/// Raw OAuth 2.0 / OIDC token endpoint response with secret zeroization and redacted `Debug`.
#[derive(Clone, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct TokenResponse {
    /// OAuth 2.0 access token.
    pub access_token: String,
    /// OpenID Connect ID token (compact JWS).
    pub id_token: Option<String>,
    /// Optional refresh token.
    #[serde(default)]
    pub refresh_token: Option<String>,
    /// Token type (typically `"Bearer"`).
    #[serde(default)]
    pub token_type: Option<String>,
    /// Lifetime in seconds.
    #[serde(default)]
    pub expires_in: Option<u64>,
    /// Space-delimited granted scope string, if returned.
    #[serde(default)]
    pub scope: Option<String>,
}

impl fmt::Debug for TokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("id_token", &self.id_token.as_ref().map(|_| "[REDACTED]"))
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field("scope", &self.scope)
            .finish()
    }
}

#[derive(Debug, Deserialize)]
struct OAuthErrorBody {
    error: Option<String>,
    error_description: Option<String>,
}

/// Parameters for exchanging an authorization code at the provider's token endpoint.
pub(crate) struct TokenExchangeParams<'a> {
    pub token_endpoint: &'a Url,
    pub client_id: &'a str,
    pub client_secret: &'a str,
    pub redirect_uri: &'a str,
    pub code: &'a str,
    pub code_verifier: Option<&'a str>,
    pub auth_method: TokenEndpointAuthMethod,
}

/// Executes the `authorization_code` grant against `token_endpoint`.
///
/// PHP equivalent: `Provider::getAccessTokenResponse()` in `kovah/laravel-socialite-oidc`.
pub(crate) async fn exchange_authorization_code<T: HttpTransport>(
    transport: &T,
    params: &TokenExchangeParams<'_>,
) -> Result<TokenResponse> {
    if params.code.trim().is_empty() {
        return Err(OidcError::InvalidCode(
            "authorization code must not be empty".to_owned(),
        ));
    }

    let mut form = form_urlencoded::Serializer::new(String::new());
    form.append_pair("grant_type", "authorization_code");
    form.append_pair("code", params.code);
    form.append_pair("redirect_uri", params.redirect_uri);

    if let Some(verifier) = params.code_verifier {
        form.append_pair("code_verifier", verifier);
    }

    let mut headers = vec![
        ("Accept".to_owned(), "application/json".to_owned()),
        (
            "Content-Type".to_owned(),
            "application/x-www-form-urlencoded".to_owned(),
        ),
    ];

    match params.auth_method {
        TokenEndpointAuthMethod::ClientSecretBasic => {
            // RFC 6749 §2.3.1: URL-encode client_id and client_secret before base64 encoding.
            let encoded_id: String = form_urlencoded::byte_serialize(params.client_id.as_bytes()).collect();
            let encoded_secret: String =
                form_urlencoded::byte_serialize(params.client_secret.as_bytes()).collect();
            let credentials = format!("{encoded_id}:{encoded_secret}");
            let header_val = format!("Basic {}", STANDARD.encode(credentials.as_bytes()));
            headers.push(("Authorization".to_owned(), header_val));
        }
        TokenEndpointAuthMethod::ClientSecretPost => {
            form.append_pair("client_id", params.client_id);
            form.append_pair("client_secret", params.client_secret);
        }
    }

    let body = form.finish().into_bytes();
    let request = HttpRequest {
        method: HttpMethod::Post,
        url: params.token_endpoint.clone(),
        headers,
        body: Some(body),
    };

    let response = transport.send(request).await?;
    if !(200..300).contains(&response.status) {
        let detail = serde_json::from_slice::<OAuthErrorBody>(&response.body)
            .ok()
            .and_then(|err| match (err.error, err.error_description) {
                (Some(e), Some(d)) => Some(format!("{e}: {d}")),
                (Some(e), None) => Some(e),
                _ => None,
            })
            .unwrap_or_else(|| format!("HTTP status {}", response.status));
        return Err(OidcError::InvalidCode(detail));
    }

    let token_response: TokenResponse = serde_json::from_slice(&response.body)
        .map_err(|err| OidcError::InvalidToken(format!("invalid token response JSON: {err}")))?;

    if token_response.access_token.is_empty() {
        return Err(OidcError::InvalidToken(
            "token response contained empty `access_token`".to_owned(),
        ));
    }

    Ok(token_response)
}
