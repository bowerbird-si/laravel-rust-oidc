//! Error types for OpenID Connect operations.

use thiserror::Error;

/// Result alias for OpenID Connect operations.
pub type Result<T> = std::result::Result<T, OidcError>;

/// Errors produced by `laravel-rust-oidc-core`.
///
/// Maps the exception hierarchy of `kovah/laravel-socialite-oidc`
/// (`ConfigurationFetchingException`, `InvalidStateException`, `InvalidNonceException`,
/// `InvalidCodeException`, `InvalidTokenException`, `JwtVerificationException`,
/// `EmptyEmailException`) and BookStack's `OidcException` family onto typed Rust variants.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OidcError {
    /// Invalid or incomplete client configuration.
    #[error("OIDC configuration error: {0}")]
    Configuration(String),

    /// Endpoint URL violated transport policy (for example non-HTTPS or embedded credentials).
    #[error("unsafe OIDC endpoint URL: {0}")]
    UnsafeUrl(String),

    /// Fetching or parsing `.well-known/openid-configuration` failed.
    ///
    /// PHP equivalent: `SocialiteProviders\OIDC\ConfigurationFetchingException`.
    #[error("failed to fetch OIDC discovery document: {0}")]
    DiscoveryFailed(String),

    /// The discovery document's `issuer` did not match the configured issuer.
    #[error("OIDC discovery issuer mismatch: expected `{expected}`, got `{actual}`")]
    DiscoveryIssuerMismatch {
        /// Configured expected issuer identifier.
        expected: String,
        /// Issuer value returned by the discovery document.
        actual: String,
    },

    /// Outbound HTTP request failed or returned an unexpected status.
    #[error("OIDC HTTP request failed: {0}")]
    Http(String),

    /// Outbound HTTP response exceeded the configured byte limit.
    #[error("OIDC HTTP response exceeded limit of {limit} bytes")]
    ResponseTooLarge {
        /// Maximum allowed response size in bytes.
        limit: usize,
    },

    /// OAuth callback `state` parameter was missing or did not match, or the saved
    /// [`crate::AuthorizationState`] lacks the PKCE `code_verifier` the client is configured to send.
    ///
    /// PHP equivalent: `SocialiteProviders\OIDC\InvalidStateException`.
    #[error("OIDC callback state is missing or invalid")]
    InvalidState,

    /// Authorization code was missing or rejected by the token endpoint.
    ///
    /// PHP equivalent: `SocialiteProviders\OIDC\InvalidCodeException`.
    #[error("OIDC authorization code exchange failed: {0}")]
    InvalidCode(String),

    /// ID token or JWT was structurally invalid or exceeded size bounds.
    ///
    /// PHP equivalent: `SocialiteProviders\OIDC\InvalidTokenException`.
    #[error("OIDC token is malformed: {0}")]
    InvalidToken(String),

    /// Token exceeded the configured maximum byte length.
    #[error("OIDC token exceeded maximum size of {limit} bytes")]
    TokenTooLarge {
        /// Maximum allowed token length in bytes.
        limit: usize,
    },

    /// JWT header requested a forbidden algorithm such as `none` or `HS*`.
    #[error("JWT algorithm `{0}` is forbidden")]
    DisallowedAlgorithm(String),

    /// JWT header requested an unknown or unsupported signing algorithm.
    #[error("JWT algorithm `{0}` is not supported")]
    UnsupportedAlgorithm(String),

    /// JWT header algorithm is not in the client's pinned `allowed_algorithms`.
    #[error("JWT algorithm `{algorithm}` is not permitted by client policy")]
    AlgorithmNotAllowed {
        /// Algorithm declared in the JWT header.
        algorithm: String,
    },

    /// JWT header contained a forbidden embedded key parameter (`jwk`, `jku`, `x5u`, or `x5c`).
    #[error("JWT header parameter `{0}` is forbidden")]
    DisallowedHeaderParameter(&'static str),

    /// JWT header contained unknown critical (`crit`) extensions.
    #[error("JWT header contains unsupported `crit` parameter(s)")]
    UnsupportedCriticalHeader,

    /// Parsing a PEM, DER, or JWK verification key failed.
    ///
    /// BookStack equivalent: `BookStack\Access\Oidc\OidcInvalidKeyException`.
    #[error("invalid OIDC verification key: {0}")]
    InvalidKey(String),

    /// Fetching or parsing the remote JWKS document failed.
    #[error("failed to fetch or parse JWKS: {0}")]
    JwksFailed(String),

    /// No verification key matched the JWT's `kid` header.
    #[error("no verification key matched kid `{0}`")]
    UnknownKeyId(String),

    /// Cryptographic signature verification failed.
    ///
    /// PHP equivalent: `SocialiteProviders\OIDC\JwtVerificationException`.
    #[error("JWT signature verification failed: {0}")]
    InvalidSignature(String),

    /// ID token `exp` claim has passed.
    #[error("ID token has expired")]
    TokenExpired,

    /// ID token `nbf` claim is in the future.
    #[error("ID token is not yet valid")]
    TokenNotYetValid,

    /// ID token `iat` claim is missing or outside the accepted freshness window.
    #[error("ID token `iat` claim is missing or out of bounds: {0}")]
    InvalidIssuedAt(String),

    /// ID token `nonce` claim was missing or did not match the expected session nonce.
    ///
    /// PHP equivalent: `SocialiteProviders\OIDC\InvalidNonceException`.
    #[error("ID token nonce is missing or invalid")]
    InvalidNonce,

    /// ID token `at_hash` claim did not match the accompanying access token.
    #[error("ID token `at_hash` claim does not match access token")]
    InvalidAccessTokenHash,

    /// One or more required ID token claims (`iss`, `aud`, `azp`, `sub`) failed validation.
    #[error("ID token claim validation failed: {0}")]
    InvalidClaims(String),

    /// Fetching or validating the UserInfo response failed.
    #[error("OIDC UserInfo request or validation failed: {0}")]
    UserInfoFailed(String),

    /// UserInfo `sub` claim did not match the verified ID token `sub` claim (OIDC Core §5.3.4).
    #[error("OIDC UserInfo `sub` claim does not match ID token `sub`")]
    UserInfoSubjectMismatch,

    /// User has no email address when `require_email` is enabled.
    ///
    /// PHP equivalent: `SocialiteProviders\OIDC\EmptyEmailException`.
    #[error("OIDC user has no email address")]
    EmptyEmail,

    /// Cryptographic random number generation failed.
    #[error("failed to generate cryptographic randomness")]
    RandomGenerationFailed,
}
