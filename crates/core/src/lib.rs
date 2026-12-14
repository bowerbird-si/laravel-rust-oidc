//! Framework-free OpenID Connect 1.0 client, discovery, PKCE, JWKS caching, and strict JWT
//! verification in pure Rust (`rustls` + `ring`, no OpenSSL).
//!
//! This crate backs [`laravel-rust-oidc`](https://github.com/bowerbird-si/laravel-rust-oidc),
//! the Rust port of [`kovah/laravel-socialite-oidc`](https://github.com/Kovah/laravel-socialite-oidc).
//!
//! # Security invariants
//!
//! - **Signature verification is always mandatory**: unverified base64 payload decoding is never
//!   permitted.
//! - **Algorithm pinning**: clients pin `allowed_algorithms` (default `[SigningAlgorithm::Rs256]`).
//!   `alg: "none"`, symmetric `HS*`, unknown `crit` headers, embedded `jwk`/`jku`/`x5u`/`x5c` headers, and duplicate JSON
//!   member names
//!   are unconditionally rejected.
//! - **HTTPS by default**: discovery, JWKS, token, UserInfo, and end-session endpoints require
//!   `https://` unless `allow_insecure_http_for_testing` is explicitly opted into.
//! - **Bearer UserInfo**: access tokens are transmitted via `Authorization: Bearer`, never as a
//!   URL query parameter, and `userinfo.sub` must equal `id_token.sub`.
//!
//! ```
//! use laravel_rust_oidc_core::{SigningAlgorithm, pkce::pkce_s256_challenge};
//!
//! assert_eq!(SigningAlgorithm::default_allowed(), vec![SigningAlgorithm::Rs256]);
//! assert_eq!(
//!     pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
//!     "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
//! );
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod algorithm;
#[cfg(feature = "apple")]
pub mod apple;
pub mod client;
pub mod discovery;
pub mod error;
pub mod http;
pub mod jwk;
pub mod jwt;
pub mod logout;
pub mod pkce;
mod strict_json;
pub mod token;
pub mod user;

pub use algorithm::SigningAlgorithm;
pub use client::{DEFAULT_DISCOVERY_CACHE_TTL, MAX_CLOCK_SKEW, OidcClient, OidcClientConfig, default_scopes};
pub use discovery::{OidcDiscovery, discovery_url};
pub use error::{OidcError, Result};
pub use http::{
    DEFAULT_HTTP_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, HttpFuture, HttpMethod, HttpRequest, HttpResponse,
    HttpTransport, ReqwestTransport, validate_endpoint_url,
};
pub use jwk::{
    DEFAULT_JWKS_CACHE_TTL, DEFAULT_JWKS_REFRESH_COOLDOWN, Jwk, JwkSet, JwksCache, MAX_JWKS_KEYS,
    VerificationKey,
};
pub use jwt::{
    Audience, DEFAULT_CLOCK_SKEW, DEFAULT_MAX_IAT_AGE, DEFAULT_MAX_TOKEN_BYTES, IdTokenClaims, JwtHeader,
    ValidationOptions, VerifiedIdToken, compute_at_hash, verify_id_token, verify_jws_signature,
};
pub use logout::{LogoutParams, RESERVED_LOGOUT_PARAMETERS, build_logout_url};
pub use pkce::{
    AuthorizationRequest, AuthorizationState, DEFAULT_TOKEN_ENTROPY_BYTES, RESERVED_AUTHORIZATION_PARAMETERS,
    build_authorization_url, generate_authorization_state, generate_random_token, pkce_s256_challenge,
    validate_pkce_verifier, verify_state,
};
pub use token::{TokenEndpointAuthMethod, TokenResponse};
pub use user::{OidcTokens, OidcUser, extract_claim};

/// The version of `laravel-rust-oidc-core`.
///
/// ```
/// assert!(!laravel_rust_oidc_core::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
