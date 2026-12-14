//! Sign in with Apple client-secret generation and native identity-token verification.
//!
//! Enable the `apple` Cargo feature to use this module.

mod client_secret;
mod identity;

pub use client_secret::{AppleClientSecret, AppleSigningError, AppleSigningKey, MAX_CLIENT_SECRET_TTL};
pub use identity::{
    AppleIdentity, AppleIdentityPolicy, AppleIdentityVerifier, AppleJwks, NonceCheck, verify_identity_token,
};

const APPLE_ISSUER: &str = "https://appleid.apple.com";
