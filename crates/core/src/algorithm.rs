//! Supported asymmetric JWT signing algorithms and strict algorithm pinning.

use std::fmt;
use std::str::FromStr;

use crate::error::{OidcError, Result};

/// Asymmetric JWS signing algorithms supported for ID token and UserInfo verification.
///
/// Symmetric algorithms (`HS256`, `HS384`, `HS512`) and `none` are intentionally absent and are
/// unconditionally rejected by the verifier to prevent algorithm-confusion attacks.
///
/// Default client policy pins `[SigningAlgorithm::Rs256]`, matching `kovah/laravel-socialite-oidc`
/// and BookStack's RS256 verification.
///
/// ```
/// use laravel_rust_oidc_core::SigningAlgorithm;
///
/// assert_eq!(SigningAlgorithm::Rs256.as_str(), "RS256");
/// assert_eq!("ES256".parse::<SigningAlgorithm>().ok(), Some(SigningAlgorithm::Es256));
/// assert!("none".parse::<SigningAlgorithm>().is_err());
/// assert!("HS256".parse::<SigningAlgorithm>().is_err());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigningAlgorithm {
    /// RSASSA-PKCS1-v1_5 using SHA-256 (`RS256`).
    Rs256,
    /// RSASSA-PKCS1-v1_5 using SHA-384 (`RS384`).
    Rs384,
    /// RSASSA-PKCS1-v1_5 using SHA-512 (`RS512`).
    Rs512,
    /// RSASSA-PSS using SHA-256 and MGF1 with SHA-256 (`PS256`).
    Ps256,
    /// RSASSA-PSS using SHA-384 and MGF1 with SHA-384 (`PS384`).
    Ps384,
    /// RSASSA-PSS using SHA-512 and MGF1 with SHA-512 (`PS512`).
    Ps512,
    /// ECDSA using P-256 and SHA-256 (`ES256`).
    Es256,
    /// ECDSA using P-384 and SHA-384 (`ES384`).
    Es384,
    /// EdDSA using Ed25519 (`EdDSA`).
    EdDsa,
}

impl SigningAlgorithm {
    /// Returns the default pinned algorithm list (`[SigningAlgorithm::Rs256]`).
    #[must_use]
    pub fn default_allowed() -> Vec<Self> {
        vec![Self::Rs256]
    }

    /// Returns the standard JWS `alg` header string for this algorithm.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
        }
    }

    /// Parses a JWS `alg` header value, rejecting `none` and symmetric `HS*` explicitly.
    pub fn parse_jws_alg(value: &str) -> Result<Self> {
        if value.eq_ignore_ascii_case("none") {
            return Err(OidcError::DisallowedAlgorithm(value.to_owned()));
        }
        if value.len() >= 2 && value[..2].eq_ignore_ascii_case("hs") {
            return Err(OidcError::DisallowedAlgorithm(value.to_owned()));
        }

        match value {
            "RS256" => Ok(Self::Rs256),
            "RS384" => Ok(Self::Rs384),
            "RS512" => Ok(Self::Rs512),
            "PS256" => Ok(Self::Ps256),
            "PS384" => Ok(Self::Ps384),
            "PS512" => Ok(Self::Ps512),
            "ES256" => Ok(Self::Es256),
            "ES384" => Ok(Self::Es384),
            "EdDSA" => Ok(Self::EdDsa),
            other => Err(OidcError::UnsupportedAlgorithm(other.to_owned())),
        }
    }

    /// Returns the hash algorithm used for `at_hash` / `c_hash` computation per OIDC Core §3.1.3.6.
    pub(crate) fn digest_algorithm(self) -> &'static ring::digest::Algorithm {
        match self {
            Self::Rs256 | Self::Ps256 | Self::Es256 => &ring::digest::SHA256,
            Self::Rs384 | Self::Ps384 | Self::Es384 => &ring::digest::SHA384,
            Self::Rs512 | Self::Ps512 | Self::EdDsa => &ring::digest::SHA512,
        }
    }
}

impl fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SigningAlgorithm {
    type Err = OidcError;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse_jws_alg(s.trim())
    }
}
