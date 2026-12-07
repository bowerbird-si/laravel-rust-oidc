//! OpenID Connect Discovery 1.0 document parsing and validation.

use serde::{Deserialize, Deserializer, Serialize};
use url::Url;

use crate::error::{OidcError, Result};
use crate::http::validate_endpoint_url;

/// Well-known OpenID Connect Discovery 1.0 metadata document.
///
/// PHP equivalent: `Provider::getOpenIdConfig()` in `kovah/laravel-socialite-oidc` and
/// `OidcProviderSettings::loadSettingsFromIssuerDiscovery()` in BookStack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcDiscovery {
    /// Exact OpenID Provider Issuer Identifier URL.
    pub issuer: String,
    /// OAuth 2.0 Authorization Endpoint URL.
    pub authorization_endpoint: String,
    /// OAuth 2.0 Token Endpoint URL.
    pub token_endpoint: String,
    /// Optional OIDC UserInfo Endpoint URL.
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    /// Optional JSON Web Key Set (`jwks_uri`) URL.
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// Optional RP-Initiated Logout Endpoint URL.
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
    /// Optional list of JWS signing algorithms supported for ID tokens.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub id_token_signing_alg_values_supported: Vec<String>,
    /// Optional list of scopes advertised by the provider.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub scopes_supported: Vec<String>,
    /// Optional list of OAuth 2.0 response types supported.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub response_types_supported: Vec<String>,
    /// Optional list of PKCE `code_challenge_method` values supported.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub code_challenge_methods_supported: Vec<String>,
    /// Optional list of token endpoint authentication methods supported.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub token_endpoint_auth_methods_supported: Vec<String>,
}

/// Treats an explicit JSON `null` like an absent list (some providers publish `"scopes_supported": null`).
fn null_as_empty<'de, D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Vec<String>, D::Error> {
    Ok(Option::<Vec<String>>::deserialize(deserializer)?.unwrap_or_default())
}

/// Builds the `.well-known/openid-configuration` discovery URL from a provider base URL.
///
/// Strips trailing slashes from `base_url` before appending `/.well-known/openid-configuration`,
/// matching `kovah/laravel-socialite-oidc`'s `rtrim($baseUrl, '/') . '/.well-known/openid-configuration'`
/// and OIDC Discovery 1.0 §4.1.
///
/// ```
/// use laravel_rust_oidc_core::discovery::discovery_url;
///
/// let url = discovery_url("https://auth.example.com/application/app/", false).unwrap();
/// assert_eq!(
///     url.as_str(),
///     "https://auth.example.com/application/app/.well-known/openid-configuration"
/// );
/// ```
pub fn discovery_url(base_url: &str, allow_insecure_http: bool) -> Result<Url> {
    let parsed = validate_endpoint_url(base_url, allow_insecure_http)?;
    if parsed.query().is_some() {
        return Err(OidcError::UnsafeUrl(
            "OIDC base URL / issuer must not contain a query string".to_owned(),
        ));
    }

    let trimmed = parsed.as_str().trim_end_matches('/');
    let full = format!("{trimmed}/.well-known/openid-configuration");
    validate_endpoint_url(&full, allow_insecure_http)
}

impl OidcDiscovery {
    /// Parses a discovery document from JSON bytes and validates it against `expected_issuer`.
    ///
    /// Enforces exact issuer equality (`discovery.issuer == expected_issuer` per OIDC Discovery §4.3)
    /// and validates that every advertised endpoint URL obeys the transport scheme policy.
    pub fn parse_and_validate(
        bytes: &[u8],
        expected_issuer: &str,
        allow_insecure_http: bool,
    ) -> Result<Self> {
        let doc: Self = serde_json::from_slice(bytes)
            .map_err(|err| OidcError::DiscoveryFailed(format!("invalid JSON: {err}")))?;
        doc.validate(expected_issuer, allow_insecure_http)?;
        Ok(doc)
    }

    /// Validates this discovery document against `expected_issuer` and URL policy.
    ///
    /// The issuer comparison is an exact string match: no trailing-slash, case or percent-encoding
    /// normalisation (OIDC Discovery 1.0 §4.3). Configure the issuer exactly as the provider
    /// publishes it, for example with the trailing slash some providers include.
    ///
    /// ```
    /// use laravel_rust_oidc_core::OidcDiscovery;
    ///
    /// let doc = br#"{"issuer":"https://idp.example.com/","authorization_endpoint":"https://idp.example.com/a","token_endpoint":"https://idp.example.com/t"}"#;
    /// assert!(OidcDiscovery::parse_and_validate(doc, "https://idp.example.com/", false).is_ok());
    /// assert!(OidcDiscovery::parse_and_validate(doc, "https://idp.example.com", false).is_err());
    /// ```
    pub fn validate(&self, expected_issuer: &str, allow_insecure_http: bool) -> Result<()> {
        if self.issuer != expected_issuer {
            return Err(OidcError::DiscoveryIssuerMismatch {
                expected: expected_issuer.to_owned(),
                actual: self.issuer.clone(),
            });
        }

        validate_endpoint_url(&self.authorization_endpoint, allow_insecure_http)?;
        validate_endpoint_url(&self.token_endpoint, allow_insecure_http)?;

        if let Some(ref userinfo) = self.userinfo_endpoint
            && !userinfo.is_empty()
        {
            validate_endpoint_url(userinfo, allow_insecure_http)?;
        }

        if let Some(ref jwks) = self.jwks_uri
            && !jwks.is_empty()
        {
            validate_endpoint_url(jwks, allow_insecure_http)?;
        }

        if let Some(ref end_session) = self.end_session_endpoint
            && !end_session.is_empty()
        {
            validate_endpoint_url(end_session, allow_insecure_http)?;
        }

        Ok(())
    }
}
