use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::digest::{SHA256, digest};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use url::Url;
use zeroize::Zeroizing;

use crate::algorithm::SigningAlgorithm::{self, Rs256};
use crate::error::{OidcError, Result};
use crate::http::{
    DEFAULT_HTTP_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES, HttpMethod, HttpRequest, HttpTransport,
    ReqwestTransport, validate_endpoint_url,
};
use crate::jwk::{
    DEFAULT_JWKS_CACHE_TTL, DEFAULT_JWKS_REFRESH_COOLDOWN, JwkSet, JwksCache, MAX_JWKS_KEYS, VerificationKey,
};
use crate::jwt::{DEFAULT_CLOCK_SKEW, DEFAULT_MAX_TOKEN_BYTES, ParsedJws, parse_jws};

use super::APPLE_ISSUER;

const APPLE_JWKS_URL: &str = "https://appleid.apple.com/auth/keys";
const ALGORITHMS: [SigningAlgorithm; 1] = [Rs256];
const MAX_CLOCK_SKEW: Duration = Duration::from_secs(300);

/// How an expected session nonce is represented in an Apple identity token.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum NonceCheck<'a> {
    /// Require the signed `nonce` claim to equal this value byte for byte.
    Exact(&'a str),
    /// Hash the supplied raw nonce with SHA-256 and require its lowercase hex form in the claim.
    Sha256Hex(&'a str),
}

impl fmt::Debug for NonceCheck<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(_) => f.write_str("Exact([REDACTED])"),
            Self::Sha256Hex(_) => f.write_str("Sha256Hex([REDACTED])"),
        }
    }
}

/// Verified identity claims from a native Sign in with Apple token.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AppleIdentity {
    /// Apple's stable, developer-team-scoped subject identifier.
    pub sub: String,
    /// The matching App ID or Services ID. For an audience array, this is its first entry.
    pub aud: String,
    /// Email address, when supplied. This may be an Apple relay address.
    pub email: Option<String>,
    /// Whether Apple verified the email address, when specified.
    pub email_verified: Option<bool>,
    /// Whether the email address uses Apple's private relay, when specified.
    pub is_private_email: Option<bool>,
    /// Apple user detection status (0 unsupported, 1 unknown, 2 likely real).
    pub real_user_status: Option<u8>,
    /// Authentication time in Unix seconds, when supplied.
    pub auth_time: Option<u64>,
    /// Whether the originating client supports nonces, when specified.
    pub nonce_supported: Option<bool>,
    /// Issued-at time in Unix seconds.
    pub iat: u64,
    /// Expiration time in Unix seconds.
    pub exp: u64,
}

/// Audience allowlist and clock tolerance for Sign in with Apple.
#[derive(Debug, Clone)]
pub struct AppleIdentityPolicy {
    audiences: Vec<String>,
    clock_skew: Duration,
}

impl AppleIdentityPolicy {
    /// Creates a policy with a non-empty audience allowlist and a 60-second clock tolerance.
    ///
    /// Audience identifiers are matched exactly, including case.
    ///
    /// ```
    /// use laravel_rust_oidc_core::apple::AppleIdentityPolicy;
    ///
    /// let policy = AppleIdentityPolicy::new(["com.example.ios", "com.example.web"])?;
    /// # Ok::<(), laravel_rust_oidc_core::OidcError>(())
    /// ```
    pub fn new(audiences: impl IntoIterator<Item = impl Into<String>>) -> Result<Self> {
        let audiences: Vec<_> = audiences.into_iter().map(Into::into).collect();
        if audiences.is_empty()
            || audiences
                .iter()
                .any(|aud| aud.trim().is_empty() || aud.chars().any(|c| c.is_whitespace() || c.is_control()))
        {
            return Err(OidcError::Configuration(
                "Apple audiences must contain at least one non-empty client ID without whitespace".to_owned(),
            ));
        }
        Ok(Self {
            audiences,
            clock_skew: DEFAULT_CLOCK_SKEW,
        })
    }

    /// Overrides clock skew, in whole seconds from 0 to 300 inclusive.
    pub fn with_clock_skew(mut self, skew: Duration) -> Result<Self> {
        if skew > MAX_CLOCK_SKEW || skew.subsec_nanos() != 0 {
            return Err(OidcError::Configuration(
                "Apple clock skew must be a whole number of seconds between 0 and 300".to_owned(),
            ));
        }
        self.clock_skew = skew;
        Ok(self)
    }
}

/// Validated RSA verification keys from a trusted Sign in with Apple JWKS snapshot.
#[derive(Debug)]
pub struct AppleJwks(Vec<VerificationKey>);

impl AppleJwks {
    /// Parses trusted JSON bytes with the same limits and key filtering as the online verifier.
    ///
    /// The parser rejects documents over 1 MiB, more than 64 keys, duplicate JSON members
    /// and nesting beyond serde_json's recursion limit. It skips ineligible keys, including
    /// keys with explicit null signing metadata, and requires at least one RS256-capable key.
    ///
    /// PHP equivalent: fetching Apple's signing keys for native ID token verification.
    ///
    /// ```
    /// use laravel_rust_oidc_core::apple::AppleJwks;
    ///
    /// assert!(AppleJwks::from_json_bytes(br#"{"keys":[]}"#).is_err());
    /// ```
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > DEFAULT_MAX_RESPONSE_BYTES {
            return Err(OidcError::ResponseTooLarge {
                limit: DEFAULT_MAX_RESPONSE_BYTES,
            });
        }
        let keys = eligible_keys(&JwkSet::from_strict_json_bytes(bytes)?)?;
        if keys.is_empty() {
            return Err(OidcError::JwksFailed(
                "Apple JWKS has no eligible signing keys".to_owned(),
            ));
        }
        Ok(Self(keys))
    }

    /// Verifies an Apple identity token offline at the supplied Unix timestamp.
    ///
    /// PHP equivalent: verifying the signature and claims of a native Apple ID token.
    ///
    /// ```
    /// # use laravel_rust_oidc_core::{Result, apple::{AppleIdentity, AppleIdentityPolicy, AppleJwks, NonceCheck}};
    /// fn verify(jwks_json: &[u8], token: &str, nonce: &str, now: u64) -> Result<AppleIdentity> {
    ///     let snapshot = AppleJwks::from_json_bytes(jwks_json)?;
    ///     let policy = AppleIdentityPolicy::new(["com.example.ios"])?;
    ///     snapshot.verify_at(token, &policy, Some(NonceCheck::Exact(nonce)), now)
    /// }
    /// ```
    pub fn verify_at(
        &self,
        token: &str,
        policy: &AppleIdentityPolicy,
        nonce: Option<NonceCheck<'_>>,
        now: u64,
    ) -> Result<AppleIdentity> {
        let jws = parse_identity_token(token)?;
        verify_identity(&jws, &self.0, policy, nonce, now)
    }
}

/// Verifies a native Apple identity token against a trusted offline JWKS snapshot.
///
/// `now` is the current Unix time in seconds. Pass a nonce check to require the nonce stored
/// for this login. Use this function with an already constructed key set. When loading
/// Apple's JWKS from JSON bytes, use [`AppleJwks::from_json_bytes`].
pub fn verify_identity_token(
    token: &str,
    jwks: &JwkSet,
    policy: &AppleIdentityPolicy,
    nonce: Option<NonceCheck<'_>>,
    now: u64,
) -> Result<AppleIdentity> {
    let jws = parse_identity_token(token)?;
    verify_identity(&jws, &eligible_keys(jwks)?, policy, nonce, now)
}

/// Fetches and caches Apple's public keys for native Sign in with Apple authentication.
///
/// Share a single verifier across requests. The endpoint is fixed, keys expire after one hour,
/// and requests are serialized with a 30-second cooldown between fetch attempts. An unknown
/// `kid` can trigger one rate-limited fetch per verification.
pub struct AppleIdentityVerifier<T = ReqwestTransport> {
    transport: T,
    jwks_url: Url,
    policy: AppleIdentityPolicy,
    cache: JwksCache,
}

impl AppleIdentityVerifier<ReqwestTransport> {
    /// Builds an Apple verifier with the package's HTTPS transport and disabled redirects.
    pub fn new(policy: AppleIdentityPolicy) -> Result<Self> {
        Self::with_transport(policy, ReqwestTransport::new()?)
    }
}

impl<T: HttpTransport> AppleIdentityVerifier<T> {
    /// Injects a trusted transport, for example to verify against mock Apple JWKS responses.
    ///
    /// A production transport must validate TLS, reject redirects, and enforce response limits
    /// while reading. The verifier applies its own 15-second deadline and 1 MiB parsing limit.
    pub fn with_transport(policy: AppleIdentityPolicy, transport: T) -> Result<Self> {
        Ok(Self {
            transport,
            jwks_url: validate_endpoint_url(APPLE_JWKS_URL, false)?,
            policy,
            cache: JwksCache::new(DEFAULT_JWKS_CACHE_TTL, DEFAULT_JWKS_REFRESH_COOLDOWN),
        })
    }

    /// Verifies an Apple identity token using the current system clock.
    ///
    /// Pass the login's server-generated nonce as `Some(NonceCheck::...)` to require a match.
    pub async fn verify(&self, token: &str, nonce: Option<NonceCheck<'_>>) -> Result<AppleIdentity> {
        self.verify_inner(token, nonce, None).await
    }

    /// Verifies an Apple identity token using an explicit Unix timestamp in seconds.
    ///
    /// The timestamp controls claim validation. Cache deadlines use a monotonic clock.
    pub async fn verify_at(
        &self,
        token: &str,
        nonce: Option<NonceCheck<'_>>,
        now: u64,
    ) -> Result<AppleIdentity> {
        self.verify_inner(token, nonce, Some(now)).await
    }

    async fn verify_inner(
        &self,
        token: &str,
        nonce: Option<NonceCheck<'_>>,
        now: Option<u64>,
    ) -> Result<AppleIdentity> {
        let jws = parse_identity_token(token)?;
        let kid = jws
            .header
            .kid
            .as_deref()
            .ok_or_else(|| OidcError::InvalidToken("missing Apple kid".to_owned()))?;
        let keys = self.keys_for(kid).await?;
        let now = match now {
            Some(now) => now,
            None => SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| OidcError::InvalidClaims("system clock is before UNIX epoch".to_owned()))?
                .as_secs(),
        };
        verify_identity(&jws, &keys, &self.policy, nonce, now)
    }

    async fn keys_for(&self, kid: &str) -> Result<Vec<VerificationKey>> {
        if let Some(keys) = self.cache.get_fresh().await
            && contains_kid(&keys, kid)
        {
            return Ok(keys);
        }
        let _refresh = self.cache.lock_refresh().await;
        let cached = self.cache.get_fresh().await;
        if let Some(keys) = &cached
            && contains_kid(keys, kid)
        {
            return Ok(keys.clone());
        }
        if !self.cache.can_force_refresh().await {
            return cached
                .ok_or_else(|| OidcError::JwksFailed("Apple JWKS fetch is cooling down".to_owned()));
        }
        // Record the attempt before awaiting I/O so cancelled requests also count.
        self.cache.record_attempt().await;
        let result = self.fetch_keys().await;
        match &result {
            Ok(keys) => self.cache.store(keys.clone()).await,
            Err(_) => self.cache.record_attempt().await,
        }
        result
    }

    async fn fetch_keys(&self) -> Result<Vec<VerificationKey>> {
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: self.jwks_url.clone(),
            headers: vec![("Accept".to_owned(), "application/json".to_owned())],
            body: None,
        };
        let response = tokio::time::timeout(DEFAULT_HTTP_TIMEOUT, self.transport.send(request))
            .await
            .map_err(|_| OidcError::JwksFailed("Apple JWKS request timed out".to_owned()))?
            .map_err(|_| OidcError::JwksFailed("Apple JWKS request failed".to_owned()))?;
        if response.status != 200 {
            return Err(OidcError::JwksFailed(format!(
                "Apple JWKS returned HTTP {}",
                response.status
            )));
        }
        AppleJwks::from_json_bytes(&response.body).map(|jwks| jwks.0)
    }
}

fn contains_kid(keys: &[VerificationKey], kid: &str) -> bool {
    keys.iter().any(|key| key.kid() == Some(kid))
}

fn eligible_keys(jwks: &JwkSet) -> Result<Vec<VerificationKey>> {
    if jwks.keys.len() > MAX_JWKS_KEYS {
        return Err(OidcError::JwksFailed("Apple JWKS has too many keys".to_owned()));
    }
    let mut keys = jwks.canonical_rsa_verification_keys();
    keys.retain(|key| key.kid().is_some_and(|kid| !kid.trim().is_empty()) && key.is_compatible_with(Rs256));
    Ok(keys)
}

fn parse_identity_token(token: &str) -> Result<ParsedJws<'_>> {
    let parsed = parse_jws(token, &ALGORITHMS, DEFAULT_MAX_TOKEN_BYTES, true)?;
    parsed.header.validate_id_token_type()?;
    Ok(parsed)
}

fn verify_identity(
    jws: &ParsedJws<'_>,
    keys: &[VerificationKey],
    policy: &AppleIdentityPolicy,
    nonce: Option<NonceCheck<'_>>,
    now: u64,
) -> Result<AppleIdentity> {
    let mut claims = jws.verify(keys)?;
    if claims.get("iss").and_then(Value::as_str) != Some(APPLE_ISSUER) {
        return Err(invalid_claim("iss"));
    }
    let audiences = match claims.get("aud") {
        Some(value @ Value::String(_)) => std::slice::from_ref(value),
        Some(Value::Array(values)) => values.as_slice(),
        _ => return Err(invalid_claim("aud")),
    };
    let aud = audiences
        .first()
        .and_then(Value::as_str)
        .filter(|_| {
            audiences.iter().all(|value| {
                value.as_str().is_some_and(|aud| {
                    !aud.is_empty() && policy.audiences.iter().any(|trusted| trusted == aud)
                })
            })
        })
        .ok_or_else(|| invalid_claim("aud"))?
        .to_owned();

    let exp = optional_claim(&mut claims, "exp", Value::as_u64)?.ok_or_else(|| invalid_claim("exp"))?;
    let skew = policy.clock_skew.as_secs();
    if exp <= now.saturating_sub(skew) {
        return Err(OidcError::TokenExpired);
    }
    let iat = optional_claim(&mut claims, "iat", Value::as_u64)?.ok_or_else(|| invalid_claim("iat"))?;
    if iat > now.saturating_add(skew) || iat >= exp {
        return Err(OidcError::InvalidIssuedAt(
            "outside the Apple identity token validity window".to_owned(),
        ));
    }
    if optional_claim(&mut claims, "nbf", Value::as_u64)?.is_some_and(|nbf| nbf > now.saturating_add(skew)) {
        return Err(OidcError::TokenNotYetValid);
    }

    let sub = take_string(&mut claims, "sub")?
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| invalid_claim("sub"))?;
    let actual_nonce = take_string(&mut claims, "nonce")
        .map_err(|_| OidcError::InvalidNonce)?
        .map(Zeroizing::new);
    if let Some(check) = nonce {
        let actual = actual_nonce.as_deref().ok_or(OidcError::InvalidNonce)?;
        if !nonce_matches(check, actual) {
            return Err(OidcError::InvalidNonce);
        }
    }

    Ok(AppleIdentity {
        sub,
        aud,
        email: take_string(&mut claims, "email")?,
        email_verified: optional_claim(&mut claims, "email_verified", bool_or_string)?,
        is_private_email: optional_claim(&mut claims, "is_private_email", bool_or_string)?,
        real_user_status: optional_claim(&mut claims, "real_user_status", |value| {
            u8::try_from(value.as_u64()?).ok().filter(|&status| status <= 2)
        })?,
        auth_time: optional_claim(&mut claims, "auth_time", Value::as_u64)?,
        nonce_supported: optional_claim(&mut claims, "nonce_supported", Value::as_bool)?,
        iat,
        exp,
    })
}

fn nonce_matches(check: NonceCheck<'_>, actual: &str) -> bool {
    match check {
        NonceCheck::Exact(expected) => {
            !expected.is_empty() && bool::from(expected.as_bytes().ct_eq(actual.as_bytes()))
        }
        NonceCheck::Sha256Hex(raw) => {
            if raw.is_empty() {
                return false;
            }
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let hash = digest(&SHA256, raw.as_bytes());
            let mut expected = Zeroizing::new([0_u8; 64]);
            for (byte, pair) in hash.as_ref().iter().zip(expected.as_chunks_mut::<2>().0) {
                pair[0] = HEX[usize::from(byte >> 4)];
                pair[1] = HEX[usize::from(byte & 0x0f)];
            }
            bool::from(expected.as_slice().ct_eq(actual.as_bytes()))
        }
    }
}

fn bool_or_string(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::String(value) if value == "true" => Some(true),
        Value::String(value) if value == "false" => Some(false),
        _ => None,
    }
}

fn take_string(claims: &mut Map<String, Value>, name: &str) -> Result<Option<String>> {
    match claims.remove(name) {
        None => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(invalid_claim(name)),
    }
}

fn optional_claim<T>(
    claims: &mut Map<String, Value>,
    name: &str,
    parse: impl FnOnce(&Value) -> Option<T>,
) -> Result<Option<T>> {
    claims
        .remove(name)
        .map(|value| parse(&value).ok_or_else(|| invalid_claim(name)))
        .transpose()
}

fn invalid_claim(name: &str) -> OidcError {
    OidcError::InvalidClaims(format!("missing or invalid Apple `{name}` claim"))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::{HttpFuture, HttpResponse};

    use super::*;

    struct RotationTransport {
        requests: AtomicUsize,
        jwks: Vec<u8>,
    }

    impl HttpTransport for RotationTransport {
        fn send<'a>(&'a self, _request: HttpRequest) -> HttpFuture<'a> {
            Box::pin(async move {
                self.requests.fetch_add(1, Ordering::SeqCst);
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: self.jwks.clone(),
                })
            })
        }
    }

    #[tokio::test]
    async fn unknown_kid_fetches_once_when_the_cache_is_eligible_for_rotation() {
        let vector: Value = serde_json::from_str(include_str!("../../tests/fixtures/apple_rsa_vector.json"))
            .unwrap_or_else(|_| panic!("read RSA fixture"));
        let token = vector["token"].as_str().unwrap_or_default();
        let jwks = vector["jwks"].to_string();
        let old_keys = JwkSet::from_json_bytes(jwks.replace("rsa-test", "old-key").as_bytes())
            .unwrap_or_else(|_| panic!("read old keys"));
        let transport = RotationTransport {
            requests: AtomicUsize::new(0),
            jwks: jwks.into_bytes(),
        };
        let policy = AppleIdentityPolicy::new(["com.example.ios"]).unwrap_or_else(|_| panic!("test policy"));
        let mut verifier = AppleIdentityVerifier::with_transport(policy, transport)
            .unwrap_or_else(|_| panic!("test transport"));
        // Model a warm cache after the refresh cooldown, without waiting on the wall clock.
        verifier.cache = JwksCache::new(DEFAULT_JWKS_CACHE_TTL, Duration::ZERO);
        verifier
            .cache
            .store(eligible_keys(&old_keys).unwrap_or_default())
            .await;
        assert!(verifier.verify_at(token, None, 1200).await.is_ok());
        assert_eq!(verifier.transport.requests.load(Ordering::SeqCst), 1);
        assert!(verifier.verify_at(token, None, 1200).await.is_ok());
        assert_eq!(verifier.transport.requests.load(Ordering::SeqCst), 1);

        // A refresh that still misses the requested ID must not re-enter the fetch path.
        let (_, payload_and_signature) = token.split_once('.').unwrap_or_default();
        let header = "eyJhbGciOiJSUzI1NiIsImtpZCI6Im1pc3NpbmcifQ"; // RS256, kid "missing"
        let unknown = format!("{header}.{payload_and_signature}");
        assert!(matches!(
            verifier.verify_at(&unknown, None, 1200).await,
            Err(OidcError::UnknownKeyId(_))
        ));
        assert_eq!(verifier.transport.requests.load(Ordering::SeqCst), 2);
    }
}
