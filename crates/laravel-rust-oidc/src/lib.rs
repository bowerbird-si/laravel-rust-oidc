//! Rust port of kovah/laravel-socialite-oidc: openID Connect client, discovery, PKCE and JWT verification for Laravel for Rust.
//!
//! Upstream: <https://github.com/Kovah/laravel-socialite-oidc>
//!
//! ```
//! assert_eq!(laravel_rust_oidc::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_oidc::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
