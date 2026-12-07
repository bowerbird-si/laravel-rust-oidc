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
    ///
    /// Matching is case-sensitive (RFC 7515 §4.1.1), so `rs256` is unsupported. Never panics, even
    /// for non-ASCII input.
    ///
    /// ```
    /// use laravel_rust_oidc_core::SigningAlgorithm;
    ///
    /// assert_eq!(SigningAlgorithm::parse_jws_alg("PS256").ok(), Some(SigningAlgorithm::Ps256));
    /// assert!(SigningAlgorithm::parse_jws_alg("rs256").is_err());
    /// assert!(SigningAlgorithm::parse_jws_alg("NoNe").is_err());
    /// assert!(SigningAlgorithm::parse_jws_alg("\u{20ac}RS256").is_err());
    /// ```
    pub fn parse_jws_alg(value: &str) -> Result<Self> {
        if value.eq_ignore_ascii_case("none") {
            return Err(OidcError::DisallowedAlgorithm(value.to_owned()));
        }
        // Byte-level prefix check: slicing `&value[..2]` would panic when the header `alg` starts with
        // a multi-byte UTF-8 character (attacker-controlled input parsed before signature checks).
        if value
            .as_bytes()
            .get(..2)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"hs"))
        {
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

#[cfg(test)]
mod tests {
    use super::SigningAlgorithm;
    use crate::error::OidcError;

    #[test]
    fn parse_jws_alg_never_panics_on_multibyte_prefixes() {
        for raw in [
            "\u{20ac}",
            "\u{20ac}S256",
            "h\u{e9}",
            "\u{e9}",
            "\u{1f600}RS256",
            "H",
        ] {
            assert!(
                SigningAlgorithm::parse_jws_alg(raw).is_err(),
                "{raw:?} must be rejected"
            );
        }
    }

    #[test]
    fn parse_jws_alg_rejects_none_and_hmac_in_any_case() {
        for raw in ["none", "NONE", "nOnE", "HS256", "hs384", "Hs512", "HSXYZ"] {
            assert!(
                matches!(
                    SigningAlgorithm::parse_jws_alg(raw),
                    Err(OidcError::DisallowedAlgorithm(_))
                ),
                "{raw:?} must be a disallowed algorithm"
            );
        }
        for raw in ["rs256", "es256", "eddsa", "ES512", "RS1", ""] {
            assert!(matches!(
                SigningAlgorithm::parse_jws_alg(raw),
                Err(OidcError::UnsupportedAlgorithm(_))
            ));
        }
    }

    #[test]
    fn at_hash_digest_matches_signing_hash_size() {
        assert_eq!(SigningAlgorithm::Rs256.digest_algorithm().output_len(), 32);
        assert_eq!(SigningAlgorithm::Ps384.digest_algorithm().output_len(), 48);
        assert_eq!(SigningAlgorithm::Es384.digest_algorithm().output_len(), 48);
        assert_eq!(SigningAlgorithm::Rs512.digest_algorithm().output_len(), 64);
        assert_eq!(SigningAlgorithm::EdDsa.digest_algorithm().output_len(), 64);
    }
}
