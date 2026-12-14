//! Strict JWT header validation, signature verification, and OIDC ID token claim checking.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::algorithm::SigningAlgorithm;
use crate::error::{OidcError, Result};
use crate::jwk::VerificationKey;
use crate::strict_json;

/// Default maximum serialized JWT size in bytes (64 KiB).
pub const DEFAULT_MAX_TOKEN_BYTES: usize = 64 * 1024;

/// Default allowed clock skew for `exp`, `nbf`, and `iat` checks (60 seconds).
pub const DEFAULT_CLOCK_SKEW: Duration = Duration::from_secs(60);

/// Largest accepted `clock_skew` (10 minutes). Larger values would let expired tokens through.
pub const MAX_CLOCK_SKEW: Duration = Duration::from_secs(600);

/// Default maximum age for `iat` claims (24 hours, matching BookStack `OidcIdToken`).
pub const DEFAULT_MAX_IAT_AGE: Duration = Duration::from_secs(86_400);

/// JOSE header parameters that are always rejected: embedded or remote keys and certificates.
const FORBIDDEN_HEADER_PARAMETERS: [&str; 4] = ["jwk", "jku", "x5u", "x5c"];

/// Accepted explicit JWT `typ` values for OIDC ID tokens after lowercasing and stripping an
/// optional `application/` prefix (RFC 7515 §4.1.9). Absent `typ` is also accepted per OIDC Core.
/// Every other explicit type (`at+jwt`, `logout+jwt`, `secevent+jwt`, `dpop+jwt`, etc.) is rejected.
const ACCEPTED_ID_TOKEN_TYPES: [&str; 1] = ["jwt"];

/// Parsed and validated JWS header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtHeader {
    /// Verified pinned signing algorithm.
    pub algorithm: SigningAlgorithm,
    /// Optional Key ID (`kid`).
    pub kid: Option<String>,
    /// Optional token type (`typ`, for example `"JWT"`).
    pub typ: Option<String>,
}

impl JwtHeader {
    pub(crate) fn validate_id_token_type(&self) -> Result<()> {
        // Token-substitution defence: allow absent `typ` or explicit generic `JWT` (`application/jwt`),
        // and reject any other explicit media type (such as `at+jwt`, `logout+jwt`, `secevent+jwt`,
        // `dpop+jwt`, `oauth-authz-req+jwt`, or custom explicit types).
        if let Some(typ) = self.typ.as_deref() {
            let lowered = typ.to_ascii_lowercase();
            let media = lowered.strip_prefix("application/").unwrap_or(&lowered);
            if !ACCEPTED_ID_TOKEN_TYPES.contains(&media) {
                return Err(OidcError::InvalidToken(format!(
                    "JWT `typ` `{typ}` is not an accepted ID token type"
                )));
            }
        }
        Ok(())
    }
}

/// Audience claim representation (`aud` may be a single string or an array of strings per RFC 7519).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    /// Single audience string.
    Single(String),
    /// Multiple audience strings.
    Multiple(Vec<String>),
}

impl Audience {
    /// Returns all audience strings as a slice-like vector.
    #[must_use]
    pub fn as_vec(&self) -> Vec<&str> {
        match self {
            Self::Single(s) => vec![s.as_str()],
            Self::Multiple(v) => v.iter().map(String::as_str).collect(),
        }
    }

    /// Returns `true` if `client_id` is listed in the audience.
    #[must_use]
    pub fn contains(&self, client_id: &str) -> bool {
        match self {
            Self::Single(s) => s == client_id,
            Self::Multiple(v) => v.iter().any(|item| item == client_id),
        }
    }

    /// Returns the number of entries in the `aud` claim.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Multiple(v) => v.len(),
        }
    }

    /// Returns `true` if the `aud` claim contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Validated OpenID Connect ID Token claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdTokenClaims {
    /// Issuer Identifier (`iss`).
    pub iss: String,
    /// Subject Identifier (`sub`).
    pub sub: String,
    /// Audience (`aud`).
    pub aud: Audience,
    /// Authorized party (`azp`), required when `aud` contains multiple entries.
    pub azp: Option<String>,
    /// Expiration time (`exp`, Unix seconds).
    pub exp: i64,
    /// Issued-at time (`iat`, Unix seconds).
    pub iat: Option<i64>,
    /// Not-before time (`nbf`, Unix seconds).
    pub nbf: Option<i64>,
    /// Nonce value (`nonce`).
    pub nonce: Option<String>,
    /// Access token hash (`at_hash`).
    pub at_hash: Option<String>,
    /// Full JSON claims map from the verified JWT payload.
    pub raw: Map<String, Value>,
}

/// Verified JWT containing both the validated header and validated ID token claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdToken {
    /// Validated JWS header.
    pub header: JwtHeader,
    /// Validated OIDC claims and raw payload object.
    pub claims: IdTokenClaims,
}

/// Policy and contextual inputs for ID token verification.
///
/// `expected_nonce` and `access_token` are redacted in [`fmt::Debug`] and zeroized on drop.
#[derive(Clone)]
pub struct ValidationOptions {
    /// Expected exact `iss` value.
    pub issuer: String,
    /// Expected `client_id` in `aud` (and `azp`).
    pub client_id: String,
    /// Explicitly pinned allowed asymmetric algorithms (default: `[SigningAlgorithm::Rs256]`).
    pub allowed_algorithms: Vec<SigningAlgorithm>,
    /// Expected session `nonce`, checked in constant time when `Some`.
    pub expected_nonce: Option<String>,
    /// Accompanying OAuth `access_token`, used to verify `at_hash` when present in the token.
    pub access_token: Option<String>,
    /// Allowed clock skew for `exp`, `nbf`, and `iat` (default: 60s, capped at [`MAX_CLOCK_SKEW`]).
    pub clock_skew: Duration,
    /// Require the `iat` claim to be present (default: `true`).
    pub require_iat: bool,
    /// Maximum accepted age of `iat` relative to `now` (default: 24h; `None` disables age check).
    pub max_iat_age: Option<Duration>,
    /// Require `aud` to contain only `client_id` (default: `true`, matching BookStack
    /// `OidcIdToken` and OIDC Core §3.1.3.7). Set to `false` together with
    /// [`Self::trusted_audiences`] to allow explicitly trusted additional audiences with
    /// `azp == client_id`.
    pub require_single_audience: bool,
    /// Explicit allowlist of additional trusted audiences permitted alongside `client_id` when
    /// [`Self::require_single_audience`] is `false` (OIDC Core §3.1.3.7 step 3).
    pub trusted_audiences: Vec<String>,
    /// Maximum allowed byte length of the compact JWS string (default: 64 KiB).
    pub max_token_bytes: usize,
    /// Optional explicit Unix timestamp in seconds for deterministic testing.
    pub now_unix_secs: Option<i64>,
}

impl fmt::Debug for ValidationOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidationOptions")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("allowed_algorithms", &self.allowed_algorithms)
            .field(
                "expected_nonce",
                &self.expected_nonce.as_ref().map(|_| "[REDACTED]"),
            )
            .field("access_token", &self.access_token.as_ref().map(|_| "[REDACTED]"))
            .field("clock_skew", &self.clock_skew)
            .field("require_iat", &self.require_iat)
            .field("max_iat_age", &self.max_iat_age)
            .field("require_single_audience", &self.require_single_audience)
            .field("trusted_audiences", &self.trusted_audiences)
            .field("max_token_bytes", &self.max_token_bytes)
            .field("now_unix_secs", &self.now_unix_secs)
            .finish()
    }
}

impl Drop for ValidationOptions {
    fn drop(&mut self) {
        self.expected_nonce.zeroize();
        self.access_token.zeroize();
    }
}

impl ValidationOptions {
    /// Creates validation options with safe defaults (`RS256` pinned, single audience, 60s skew,
    /// 64 KiB cap).
    #[must_use]
    pub fn new(issuer: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            client_id: client_id.into(),
            allowed_algorithms: SigningAlgorithm::default_allowed(),
            expected_nonce: None,
            access_token: None,
            clock_skew: DEFAULT_CLOCK_SKEW,
            require_iat: true,
            max_iat_age: Some(DEFAULT_MAX_IAT_AGE),
            require_single_audience: true,
            trusted_audiences: Vec::new(),
            max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
            now_unix_secs: None,
        }
    }

    fn current_unix_secs(&self) -> Result<i64> {
        if let Some(now) = self.now_unix_secs {
            return Ok(now);
        }
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| OidcError::InvalidClaims("system clock is before UNIX epoch".to_owned()))?;
        i64::try_from(dur.as_secs())
            .map_err(|_| OidcError::InvalidClaims("system clock timestamp overflow".to_owned()))
    }
}

/// Verifies a compact JWS ID token against `keys` using pinned algorithms and full OIDC Core 1.0
/// claim validation.
///
/// PHP equivalent: `Provider::verifyAndDecodeJWT()` in `kovah/laravel-socialite-oidc` and
/// `OidcIdToken::validate()` in BookStack.
pub fn verify_id_token(
    token: &str,
    keys: &[VerificationKey],
    options: &ValidationOptions,
) -> Result<VerifiedIdToken> {
    let (header, raw_payload) =
        verify_jws_signature(token, keys, &options.allowed_algorithms, options.max_token_bytes)?;

    header.validate_id_token_type()?;
    let claims = validate_id_token_claims(raw_payload, header.algorithm, options)?;
    Ok(VerifiedIdToken { header, claims })
}

/// Verifies a signed JWT (such as a signed `application/jwt` UserInfo response) against `keys`
/// using pinned algorithms and returns the validated header and payload JSON map.
///
/// BookStack equivalent: `OidcJwtWithClaims::validateCommonTokenDetails()`.
pub fn verify_jws_signature(
    token: &str,
    keys: &[VerificationKey],
    allowed_algorithms: &[SigningAlgorithm],
    max_token_bytes: usize,
) -> Result<(JwtHeader, Map<String, Value>)> {
    let parsed = parse_jws(token, allowed_algorithms, max_token_bytes, false)?;
    let payload = parsed.verify(keys)?;
    Ok((parsed.header, payload))
}

/// A compact JWS with a parsed header and decoded signature. Claims are parsed only after verification.
pub(crate) struct ParsedJws<'a> {
    pub(crate) header: JwtHeader,
    payload_b64: &'a str,
    signing_input: &'a str,
    signature: Vec<u8>,
}

pub(crate) fn parse_jws<'a>(
    token: &'a str,
    allowed_algorithms: &[SigningAlgorithm],
    max_token_bytes: usize,
    require_jwks_kid: bool,
) -> Result<ParsedJws<'a>> {
    if allowed_algorithms.is_empty() {
        return Err(OidcError::Configuration(
            "allowed_algorithms must not be empty".to_owned(),
        ));
    }

    if max_token_bytes == 0 {
        return Err(OidcError::Configuration(
            "max_token_bytes must be greater than zero".to_owned(),
        ));
    }

    if token.len() > max_token_bytes {
        return Err(OidcError::TokenTooLarge {
            limit: max_token_bytes,
        });
    }

    if token.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(OidcError::InvalidToken(
            "JWT must not contain whitespace".to_owned(),
        ));
    }

    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(OidcError::InvalidToken(
            "JWT must consist of exactly three dot-separated segments".to_owned(),
        ));
    };

    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(OidcError::InvalidToken(
            "JWT segments must not be empty".to_owned(),
        ));
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64.as_bytes())
        .map_err(|err| OidcError::InvalidToken(format!("invalid base64url in JWT header: {err}")))?;
    let header_obj = strict_json::parse_object(&header_bytes)
        .map_err(|err| OidcError::InvalidToken(format!("invalid JWT header JSON: {err}")))?;

    // Reject embedded or remote key header parameters unconditionally (OIDC Core §10.1: ID tokens
    // SHOULD NOT use `x5u`, `x5c`, `jku`, or `jwk`). Keys only ever come from configuration or the
    // discovered `jwks_uri`, never from the token being verified.
    for forbidden in FORBIDDEN_HEADER_PARAMETERS {
        if header_obj.contains_key(forbidden) {
            return Err(OidcError::DisallowedHeaderParameter(forbidden));
        }
    }

    // Reject any critical header extensions (RFC 7515 §4.1.11).
    // No extensions are understood, so any `crit` (including an empty array, which RFC 7515 §4.1.11
    // forbids) fails closed.
    if header_obj.contains_key("crit") {
        return Err(OidcError::UnsupportedCriticalHeader);
    }

    // Strict algorithm pinning: parse header `alg` and look it up in `allowed_algorithms`.
    let raw_alg = header_obj
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| OidcError::InvalidToken("JWT header is missing string `alg`".to_owned()))?;
    let parsed_alg = SigningAlgorithm::parse_jws_alg(raw_alg)?;
    let pinned_alg = allowed_algorithms
        .iter()
        .copied()
        .find(|&allowed| allowed == parsed_alg)
        .ok_or_else(|| OidcError::AlgorithmNotAllowed {
            algorithm: parsed_alg.as_str().to_owned(),
        })?;

    let kid = match header_obj.get("kid") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(_) => {
            return Err(OidcError::InvalidToken(
                "JWT header `kid` must be a non-empty string".to_owned(),
            ));
        }
    };

    let typ = match header_obj.get("typ") {
        None => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(OidcError::InvalidToken(
                "JWT header `typ` must be a string".to_owned(),
            ));
        }
    };

    if require_jwks_kid {
        if kid.as_deref().is_none_or(|value| value.trim().is_empty()) {
            return Err(OidcError::InvalidToken(
                "JWT requires a non-empty `kid`".to_owned(),
            ));
        }
        if header_obj.contains_key("b64") {
            return Err(OidcError::DisallowedHeaderParameter("b64"));
        }
    }

    let signature = URL_SAFE_NO_PAD
        .decode(sig_b64.as_bytes())
        .map_err(|err| OidcError::InvalidToken(format!("invalid base64url in JWT signature: {err}")))?;

    Ok(ParsedJws {
        header: JwtHeader {
            algorithm: pinned_alg,
            kid,
            typ,
        },
        payload_b64,
        signing_input: &token[..token.len() - sig_b64.len() - 1],
        signature,
    })
}

impl ParsedJws<'_> {
    pub(crate) fn verify(&self, keys: &[VerificationKey]) -> Result<Map<String, Value>> {
        let pinned_alg = self.header.algorithm;
        // Select candidate verification keys.
        let candidates: Vec<&VerificationKey> = if let Some(ref requested_kid) = self.header.kid {
            let matched: Vec<&VerificationKey> = keys
                .iter()
                .filter(|k| k.kid() == Some(requested_kid.as_str()))
                .collect();
            if matched.is_empty() {
                // Only fall back to unlabelled static keys (e.g. a configured PEM `jwt_public_key`).
                // Never fall back to unlabelled remote JWKS keys, so a rotated `kid` always returns
                // `UnknownKeyId` and triggers rate-limited JWKS refresh recovery.
                let unlabelled_static: Vec<&VerificationKey> = keys
                    .iter()
                    .filter(|k| !k.is_from_jwks() && k.kid().is_none() && k.is_compatible_with(pinned_alg))
                    .collect();
                if unlabelled_static.is_empty() {
                    return Err(OidcError::UnknownKeyId(requested_kid.clone()));
                }
                unlabelled_static
            } else {
                matched
            }
        } else {
            keys.iter().filter(|k| k.is_compatible_with(pinned_alg)).collect()
        };

        if candidates.is_empty() {
            return Err(OidcError::InvalidSignature(format!(
                "no verification key available for algorithm `{pinned_alg}`"
            )));
        }

        let mut verified = false;
        for key in candidates {
            if key.is_compatible_with(pinned_alg)
                && key
                    .verify(pinned_alg, self.signing_input.as_bytes(), &self.signature)
                    .is_ok()
            {
                verified = true;
                break;
            }
        }

        if !verified {
            return Err(OidcError::InvalidSignature(
                "JWT signature did not match any eligible verification key".to_owned(),
            ));
        }

        // Only parse the payload AFTER cryptographic signature verification succeeds.
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(self.payload_b64.as_bytes())
            .map_err(|err| OidcError::InvalidToken(format!("invalid base64url in JWT payload: {err}")))?;
        strict_json::parse_object(&payload_bytes)
            .map_err(|err| OidcError::InvalidToken(format!("invalid JWT payload JSON: {err}")))
    }
}

fn validate_id_token_claims(
    raw: Map<String, Value>,
    algorithm: SigningAlgorithm,
    options: &ValidationOptions,
) -> Result<IdTokenClaims> {
    if options.clock_skew > MAX_CLOCK_SKEW {
        return Err(OidcError::Configuration(format!(
            "clock_skew must not exceed {} seconds",
            MAX_CLOCK_SKEW.as_secs()
        )));
    }
    let now = options.current_unix_secs()?;
    let skew = i64::try_from(options.clock_skew.as_secs()).unwrap_or(60);

    // 1. iss exact match (OIDC Core §3.1.3.7 #2)
    let iss = raw
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| OidcError::InvalidClaims("missing string `iss` claim".to_owned()))?;
    if iss != options.issuer {
        return Err(OidcError::InvalidClaims(format!(
            "issuer mismatch: expected `{}`, got `{iss}`",
            options.issuer
        )));
    }

    // 2. sub non-empty string
    let sub = raw
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| OidcError::InvalidClaims("missing or empty `sub` claim".to_owned()))?;

    // 3. aud contains client_id + untrusted-audience rejection + azp rules (OIDC Core §3.1.3.7 #3-5)
    let aud_val = raw
        .get("aud")
        .ok_or_else(|| OidcError::InvalidClaims("missing `aud` claim".to_owned()))?;
    let aud: Audience = serde_json::from_value(aud_val.clone()).map_err(|_| {
        OidcError::InvalidClaims("`aud` claim must be a string or array of strings".to_owned())
    })?;
    if aud.is_empty() || !aud.contains(&options.client_id) {
        return Err(OidcError::InvalidClaims(
            "`aud` claim does not contain expected `client_id`".to_owned(),
        ));
    }
    if options.require_single_audience && aud.len() != 1 {
        return Err(OidcError::InvalidClaims(format!(
            "`aud` claim contains {} entries, expected exactly 1",
            aud.len()
        )));
    }
    for entry in aud.as_vec() {
        if entry != options.client_id && !options.trusted_audiences.iter().any(|t| t == entry) {
            return Err(OidcError::InvalidClaims(
                "`aud` claim contains an untrusted additional audience".to_owned(),
            ));
        }
    }

    let azp = match raw.get("azp") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err(OidcError::InvalidClaims(
                "`azp` claim must be a string".to_owned(),
            ));
        }
    };

    if aud.len() > 1 {
        match azp.as_deref() {
            Some(azp_val) if azp_val == options.client_id => {}
            _ => {
                return Err(OidcError::InvalidClaims(
                    "multi-audience ID token must have `azp` equal to `client_id`".to_owned(),
                ));
            }
        }
    } else if let Some(ref azp_val) = azp
        && azp_val != &options.client_id
    {
        return Err(OidcError::InvalidClaims(
            "`azp` claim does not match expected `client_id`".to_owned(),
        ));
    }

    // 4. exp required (OIDC Core §3.1.3.7 #9)
    let exp = extract_timestamp(&raw, "exp")?
        .ok_or_else(|| OidcError::InvalidClaims("missing `exp` claim".to_owned()))?;
    if now >= exp.saturating_add(skew) {
        return Err(OidcError::TokenExpired);
    }

    // 5. nbf optional (RFC 7519 §4.1.5)
    let nbf = extract_timestamp(&raw, "nbf")?;
    if let Some(nbf_ts) = nbf
        && now.saturating_add(skew) < nbf_ts
    {
        return Err(OidcError::TokenNotYetValid);
    }

    // 6. iat freshness (OIDC Core §3.1.3.7 #10)
    let iat = extract_timestamp(&raw, "iat")?;
    if options.require_iat && iat.is_none() {
        return Err(OidcError::InvalidIssuedAt("missing `iat` claim".to_owned()));
    }
    if let Some(iat_ts) = iat {
        if iat_ts > now.saturating_add(skew) {
            return Err(OidcError::InvalidIssuedAt(
                "`iat` claim is in the future".to_owned(),
            ));
        }
        if let Some(max_age) = options.max_iat_age {
            let max_age_secs = i64::try_from(max_age.as_secs()).unwrap_or(86_400);
            if iat_ts < now.saturating_sub(max_age_secs) {
                return Err(OidcError::InvalidIssuedAt(
                    "`iat` claim is older than the allowed maximum age".to_owned(),
                ));
            }
        }
    }

    // 7. nonce constant-time verification (OIDC Core §3.1.3.7 #11)
    let nonce = match raw.get("nonce") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(OidcError::InvalidNonce),
    };
    if let Some(ref expected_nonce) = options.expected_nonce {
        let Some(ref actual_nonce) = nonce else {
            return Err(OidcError::InvalidNonce);
        };
        if expected_nonce.is_empty()
            || actual_nonce.is_empty()
            || expected_nonce.len() != actual_nonce.len()
            || !bool::from(expected_nonce.as_bytes().ct_eq(actual_nonce.as_bytes()))
        {
            return Err(OidcError::InvalidNonce);
        }
    }

    // 8. at_hash verification when both `at_hash` and `access_token` are present (OIDC Core §3.1.3.6)
    let at_hash = match raw.get("at_hash") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => return Err(OidcError::InvalidAccessTokenHash),
    };
    if let (Some(expected_hash), Some(access_token)) = (at_hash.as_deref(), options.access_token.as_deref()) {
        let computed = compute_at_hash(access_token, algorithm);
        if computed.len() != expected_hash.len()
            || !bool::from(computed.as_bytes().ct_eq(expected_hash.as_bytes()))
        {
            return Err(OidcError::InvalidAccessTokenHash);
        }
    }

    Ok(IdTokenClaims {
        iss: iss.to_owned(),
        sub: sub.to_owned(),
        aud,
        azp,
        exp,
        iat,
        nbf,
        nonce,
        at_hash,
        raw,
    })
}

fn extract_timestamp(raw: &Map<String, Value>, name: &str) -> Result<Option<i64>> {
    match raw.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(num)) => {
            if let Some(i) = num.as_i64() {
                Ok(Some(i))
            } else if let Some(f) = num.as_f64() {
                if f.is_finite() && f >= i64::MIN as f64 && f <= i64::MAX as f64 {
                    Ok(Some(f.trunc() as i64))
                } else {
                    Err(OidcError::InvalidClaims(format!(
                        "`{name}` timestamp is out of range"
                    )))
                }
            } else {
                Err(OidcError::InvalidClaims(format!(
                    "`{name}` claim must be numeric"
                )))
            }
        }
        Some(_) => Err(OidcError::InvalidClaims(format!(
            "`{name}` claim must be numeric"
        ))),
    }
}

/// Computes the OIDC Core §3.1.3.6 `at_hash` value for `access_token` and `algorithm`.
///
/// Takes the left-most half of the hash of the ASCII `access_token` using the digest paired with
/// `algorithm` (`SHA-256`, `SHA-384`, or `SHA-512`), then base64url-encodes without padding.
///
/// ```
/// use laravel_rust_oidc_core::{SigningAlgorithm, jwt::compute_at_hash};
///
/// let hash = compute_at_hash("jHkWjgUXFm10", SigningAlgorithm::Rs256);
/// assert!(!hash.is_empty());
/// ```
#[must_use]
pub fn compute_at_hash(access_token: &str, algorithm: SigningAlgorithm) -> String {
    let digest = ring::digest::digest(algorithm.digest_algorithm(), access_token.as_bytes());
    let bytes = digest.as_ref();
    let half = &bytes[..bytes.len() / 2];
    URL_SAFE_NO_PAD.encode(half)
}
