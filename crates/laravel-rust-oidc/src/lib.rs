//! Rust port of [`kovah/laravel-socialite-oidc`](https://github.com/Kovah/laravel-socialite-oidc):
//! OpenID Connect 1.0 client, discovery, PKCE (`S256`), JWKS caching, strict JWT signature
//! verification, UserInfo merging, RP-Initiated Logout, and Laravel for Rust integration.
//! Community package, not affiliated with Laravel.
//!
//! Framework-free OIDC logic lives in [`laravel_rust_oidc_core`] and is re-exported here alongside
//! [`OidcConfig`] and [`OidcServiceProvider`] for Laravel for Rust `0.3`.
//!
//! ```
//! use laravel_rust_oidc::{SigningAlgorithm, pkce_s256_challenge};
//!
//! assert_eq!(SigningAlgorithm::default_allowed(), vec![SigningAlgorithm::Rs256]);
//! assert_eq!(
//!     pkce_s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
//!     "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
//! );
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "apple")]
mod apple_adapter;
pub mod config;
pub mod provider;

#[cfg(feature = "apple")]
pub use apple_adapter::{AppleConfig, AppleServiceProvider};
pub use config::OidcConfig;
pub use laravel_rust_oidc_core as core;
pub use laravel_rust_oidc_core::*;
pub use provider::OidcServiceProvider;

/// The version of `laravel-rust-oidc`.
///
/// ```
/// assert!(!laravel_rust_oidc::version().is_empty());
/// ```
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
