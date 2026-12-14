//! JWK, JWKS, and PEM/SPKI/X.509 public key parsing, filtering, and TTL caching.

use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use der::asn1::{ContextSpecific, ObjectIdentifier, UintRef};
use der::{Decode, Reader, SliceReader, Tag, TagNumber};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA512, RSA_PSS_2048_8192_SHA256,
    RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512, RsaPublicKeyComponents, UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use spki::SubjectPublicKeyInfoRef;
use tokio::sync::{Mutex, MutexGuard, RwLock};

use crate::algorithm::SigningAlgorithm;
use crate::error::{OidcError, Result};

/// Maximum number of keys accepted from a single JWKS document.
pub const MAX_JWKS_KEYS: usize = 64;

/// Default JWKS cache time-to-live (1 hour, matching `kovah/laravel-socialite-oidc`).
pub const DEFAULT_JWKS_CACHE_TTL: Duration = Duration::from_secs(3600);

/// Default minimum cooldown between forced JWKS refreshes on an unknown `kid`.
pub const DEFAULT_JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// Single JSON Web Key (RFC 7517) deserialized from a JWKS or static configuration.
///
/// PHP equivalent: `Firebase\JWT\JWK` entry in `kovah/laravel-socialite-oidc` and
/// `BookStack\Access\Oidc\OidcJwtSigningKey`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    /// Key type (`"RSA"`, `"EC"`, `"OKP"`).
    pub kty: String,
    /// Optional Key ID (`kid`).
    #[serde(default)]
    pub kid: Option<String>,
    /// Optional Public Key Use (`"sig"` or `"enc"`).
    #[serde(rename = "use", default)]
    pub key_use: Option<String>,
    /// Optional Key Operations (`["verify", ...]`).
    #[serde(default)]
    pub key_ops: Option<Vec<String>>,
    /// Optional intended signing algorithm (`"RS256"`, `"ES256"`, etc.).
    #[serde(default)]
    pub alg: Option<String>,
    /// RSA modulus (`n`, base64url unsigned big-endian).
    #[serde(default)]
    pub n: Option<String>,
    /// RSA public exponent (`e`, base64url unsigned big-endian).
    #[serde(default)]
    pub e: Option<String>,
    /// EC or OKP curve (`"P-256"`, `"P-384"`, `"Ed25519"`).
    #[serde(default)]
    pub crv: Option<String>,
    /// EC x-coordinate or OKP public key bytes (`x`, base64url).
    #[serde(default)]
    pub x: Option<String>,
    /// EC y-coordinate (`y`, base64url).
    #[serde(default)]
    pub y: Option<String>,
}

/// JSON Web Key Set (RFC 7517 §5) returned by an OIDC provider's `jwks_uri`.
///
/// PHP equivalent: `Provider::getJwks()` in `kovah/laravel-socialite-oidc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkSet {
    /// Keys advertised in the key set.
    pub keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct RawJwkSet {
    keys: Vec<Value>,
}

impl JwkSet {
    /// Parses a JWKS document from JSON bytes and enforces [`MAX_JWKS_KEYS`].
    ///
    /// The document must be an object with a `keys` array of at most [`MAX_JWKS_KEYS`] entries.
    /// Individual entries that are not well-formed JWK objects (for example a `key_ops` string
    /// instead of an array) are skipped instead of failing the whole set, so one odd key published
    /// by a provider cannot lock every login out.
    ///
    /// ```
    /// use laravel_rust_oidc_core::JwkSet;
    ///
    /// let set = JwkSet::from_json_bytes(br#"{"keys":[{"kty":"oct","k":"AA"},{"kty":7}]}"#).unwrap();
    /// assert_eq!(set.keys.len(), 1);
    /// assert!(set.verification_keys().is_empty());
    /// assert!(JwkSet::from_json_bytes(b"[]").is_err());
    /// ```
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let raw: RawJwkSet = serde_json::from_slice(bytes)
            .map_err(|err| OidcError::JwksFailed(format!("invalid JWKS JSON: {err}")))?;
        Self::from_raw(raw)
    }

    #[cfg(feature = "apple")]
    pub(crate) fn from_strict_json_bytes(bytes: &[u8]) -> Result<Self> {
        let map = crate::strict_json::parse_object(bytes).map_err(OidcError::JwksFailed)?;
        let mut raw: RawJwkSet = serde_json::from_value(Value::Object(map))
            .map_err(|_| OidcError::JwksFailed("invalid JWKS structure".to_owned()))?;
        // JWK metadata is optional, but explicit null values are not valid metadata.
        for key in &mut raw.keys {
            if ["use", "key_ops", "alg"]
                .iter()
                .any(|name| key.get(name).is_some_and(Value::is_null))
            {
                *key = Value::Null;
            }
        }
        Self::from_raw(raw)
    }

    fn from_raw(raw: RawJwkSet) -> Result<Self> {
        if raw.keys.len() > MAX_JWKS_KEYS {
            return Err(OidcError::JwksFailed(format!(
                "JWKS contains {} keys, exceeding maximum of {MAX_JWKS_KEYS}",
                raw.keys.len()
            )));
        }
        let keys = raw
            .keys
            .into_iter()
            .filter_map(|value| serde_json::from_value::<Jwk>(value).ok())
            .collect();
        Ok(Self { keys })
    }

    /// Converts all eligible signature-verification keys in this set into [`VerificationKey`]s.
    ///
    /// Keys whose `use` is not `"sig"` (for example `"enc"`), whose `key_ops` does not contain
    /// `"verify"`, or whose key type/curve is unsupported (such as symmetric `"oct"` keys) are
    /// filtered out.
    #[must_use]
    pub fn verification_keys(&self) -> Vec<VerificationKey> {
        self.keys
            .iter()
            .filter_map(|jwk| {
                let mut key = VerificationKey::from_jwk(jwk).ok()?;
                key.from_jwks = true;
                Some(key)
            })
            .collect()
    }

    #[cfg(feature = "apple")]
    #[must_use]
    pub(crate) fn canonical_rsa_verification_keys(&self) -> Vec<VerificationKey> {
        self.keys
            .iter()
            .filter_map(|jwk| {
                let mut key = VerificationKey::from_jwk_canonical_rsa(jwk).ok()?;
                key.from_jwks = true;
                Some(key)
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyMaterial {
    /// RSA public key. `pss_only` is set for `id-RSASSA-PSS` SPKI keys, which RFC 4055 §1.2
    /// restricts to RSASSA-PSS signatures.
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
        pss_only: bool,
    },
    EcP256(Vec<u8>),
    EcP384(Vec<u8>),
    Ed25519(Vec<u8>),
}

/// Parsed asymmetric public key ready for cryptographic JWS verification.
///
/// Supports static PEM keys (`PUBLIC KEY` SubjectPublicKeyInfo, `RSA PUBLIC KEY` PKCS#1, and
/// `CERTIFICATE` X.509), as well as RFC 7517 JWK objects (`RSA`, `EC` P-256/P-384, `OKP` Ed25519).
///
/// PHP equivalent: `jwt_public_key` / `Firebase\JWT\Key` in `kovah/laravel-socialite-oidc` and
/// `BookStack\Access\Oidc\OidcJwtSigningKey`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationKey {
    kid: Option<String>,
    alg: Option<SigningAlgorithm>,
    from_jwks: bool,
    material: KeyMaterial,
}

impl VerificationKey {
    /// Parses either a PEM-encoded public key/certificate or a JSON JWK string.
    pub fn from_pem_or_jwk(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        if trimmed.starts_with('{') {
            Self::from_jwk_json(trimmed)
        } else {
            Self::from_pem(trimmed)
        }
    }

    /// Parses a PEM-encoded `PUBLIC KEY` (SPKI), `RSA PUBLIC KEY` (PKCS#1), or `CERTIFICATE` (X.509).
    pub fn from_pem(pem: &str) -> Result<Self> {
        let (label, der_bytes) = pem_rfc7468::decode_vec(pem.trim().as_bytes())
            .map_err(|err| OidcError::InvalidKey(format!("invalid PEM encoding: {err}")))?;

        let material = match label {
            "PUBLIC KEY" => parse_spki_der(&der_bytes)?,
            "RSA PUBLIC KEY" => parse_pkcs1_rsa_der(&der_bytes, false)?,
            "CERTIFICATE" => parse_x509_cert_spki(&der_bytes)?,
            other => {
                return Err(OidcError::InvalidKey(format!(
                    "unsupported PEM label `{other}`; expected PUBLIC KEY, RSA PUBLIC KEY, or CERTIFICATE"
                )));
            }
        };

        Ok(Self {
            kid: None,
            alg: None,
            from_jwks: false,
            material,
        })
    }

    /// Parses a single RFC 7517 JWK JSON object.
    pub fn from_jwk_json(json: &str) -> Result<Self> {
        let jwk: Jwk = serde_json::from_str(json)
            .map_err(|err| OidcError::InvalidKey(format!("invalid JWK JSON: {err}")))?;
        Self::from_jwk(&jwk)
    }

    /// Parses a [`Jwk`] into a [`VerificationKey`], enforcing signature-only use and asymmetric types.
    pub fn from_jwk(jwk: &Jwk) -> Result<Self> {
        Self::from_jwk_inner(jwk, false)
    }

    #[cfg(feature = "apple")]
    pub(crate) fn from_jwk_canonical_rsa(jwk: &Jwk) -> Result<Self> {
        Self::from_jwk_inner(jwk, true)
    }

    fn from_jwk_inner(jwk: &Jwk, canonical_rsa: bool) -> Result<Self> {
        if let Some(ref key_use) = jwk.key_use
            && key_use != "sig"
        {
            return Err(OidcError::InvalidKey(format!("JWK use `{key_use}` is not `sig`")));
        }

        if let Some(ref ops) = jwk.key_ops
            && !ops.iter().any(|op| op == "verify")
        {
            return Err(OidcError::InvalidKey(
                "JWK key_ops does not include `verify`".to_owned(),
            ));
        }

        let alg = match jwk.alg.as_deref() {
            Some(alg_str) => Some(SigningAlgorithm::parse_jws_alg(alg_str)?),
            None => None,
        };

        let material = match jwk.kty.as_str() {
            "RSA" => {
                let (n, e) = if canonical_rsa {
                    (
                        decode_jwk_uint(jwk.n.as_deref(), "n")?,
                        decode_jwk_uint(jwk.e.as_deref(), "e")?,
                    )
                } else {
                    (
                        decode_jwk_component(jwk.n.as_deref(), "n")?,
                        decode_jwk_component(jwk.e.as_deref(), "e")?,
                    )
                };
                let (n, e) = normalize_rsa_components(&n, &e)?;
                KeyMaterial::Rsa {
                    n,
                    e,
                    pss_only: false,
                }
            }
            "EC" => {
                let crv = jwk
                    .crv
                    .as_deref()
                    .ok_or_else(|| OidcError::InvalidKey("EC JWK missing `crv`".to_owned()))?;
                let x = decode_jwk_component(jwk.x.as_deref(), "x")?;
                let y = decode_jwk_component(jwk.y.as_deref(), "y")?;
                match crv {
                    "P-256" => {
                        if x.len() != 32 || y.len() != 32 {
                            return Err(OidcError::InvalidKey(
                                "P-256 JWK `x` and `y` must each be 32 bytes".to_owned(),
                            ));
                        }
                        let mut point = Vec::with_capacity(65);
                        point.push(0x04);
                        point.extend_from_slice(&x);
                        point.extend_from_slice(&y);
                        KeyMaterial::EcP256(point)
                    }
                    "P-384" => {
                        if x.len() != 48 || y.len() != 48 {
                            return Err(OidcError::InvalidKey(
                                "P-384 JWK `x` and `y` must each be 48 bytes".to_owned(),
                            ));
                        }
                        let mut point = Vec::with_capacity(97);
                        point.push(0x04);
                        point.extend_from_slice(&x);
                        point.extend_from_slice(&y);
                        KeyMaterial::EcP384(point)
                    }
                    other => {
                        return Err(OidcError::InvalidKey(format!("unsupported EC curve `{other}`")));
                    }
                }
            }
            "OKP" => {
                let crv = jwk
                    .crv
                    .as_deref()
                    .ok_or_else(|| OidcError::InvalidKey("OKP JWK missing `crv`".to_owned()))?;
                if crv != "Ed25519" {
                    return Err(OidcError::InvalidKey(format!("unsupported OKP curve `{crv}`")));
                }
                let x = decode_jwk_component(jwk.x.as_deref(), "x")?;
                if x.len() != 32 {
                    return Err(OidcError::InvalidKey(
                        "Ed25519 JWK `x` must be 32 bytes".to_owned(),
                    ));
                }
                KeyMaterial::Ed25519(x)
            }
            "oct" => {
                return Err(OidcError::InvalidKey(
                    "symmetric `oct` JWKs are forbidden".to_owned(),
                ));
            }
            other => {
                return Err(OidcError::InvalidKey(format!(
                    "unsupported JWK key type `{other}`"
                )));
            }
        };

        let key = Self {
            kid: jwk.kid.clone(),
            alg,
            from_jwks: false,
            material,
        };

        if let Some(declared_alg) = alg
            && !key.material_matches_algorithm(declared_alg)
        {
            return Err(OidcError::InvalidKey(format!(
                "JWK alg `{declared_alg}` does not match key type `{}`",
                jwk.kty
            )));
        }

        Ok(key)
    }

    /// Associates a Key ID (`kid`) with this static verification key.
    #[must_use]
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = Some(kid.into());
        self
    }

    /// Restricts this key to a single [`SigningAlgorithm`].
    #[must_use]
    pub fn with_algorithm(mut self, alg: SigningAlgorithm) -> Self {
        self.alg = Some(alg);
        self
    }

    /// Returns the optional Key ID (`kid`) associated with this key.
    #[must_use]
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// Returns the optional restricted [`SigningAlgorithm`] of this key.
    #[must_use]
    pub const fn algorithm(&self) -> Option<SigningAlgorithm> {
        self.alg
    }

    /// Returns `true` when this key originated from a parsed [`JwkSet`] rather than a static key.
    #[must_use]
    pub(crate) const fn is_from_jwks(&self) -> bool {
        self.from_jwks
    }

    /// Returns `true` if this key can verify signatures for `alg`.
    #[must_use]
    pub fn is_compatible_with(&self, alg: SigningAlgorithm) -> bool {
        if let Some(restricted) = self.alg
            && restricted != alg
        {
            return false;
        }
        self.material_matches_algorithm(alg)
    }

    fn material_matches_algorithm(&self, alg: SigningAlgorithm) -> bool {
        matches!(
            (&self.material, alg),
            (
                KeyMaterial::Rsa { pss_only: false, .. },
                SigningAlgorithm::Rs256 | SigningAlgorithm::Rs384 | SigningAlgorithm::Rs512
            ) | (
                KeyMaterial::Rsa { .. },
                SigningAlgorithm::Ps256 | SigningAlgorithm::Ps384 | SigningAlgorithm::Ps512
            ) | (KeyMaterial::EcP256(_), SigningAlgorithm::Es256)
                | (KeyMaterial::EcP384(_), SigningAlgorithm::Es384)
                | (KeyMaterial::Ed25519(_), SigningAlgorithm::EdDsa)
        )
    }

    /// Verifies `signature` over `message` using the caller-pinned `alg`.
    pub fn verify(&self, alg: SigningAlgorithm, message: &[u8], signature: &[u8]) -> Result<()> {
        if !self.is_compatible_with(alg) {
            return Err(OidcError::InvalidSignature(format!(
                "verification key is not compatible with pinned algorithm `{alg}`"
            )));
        }

        match (&self.material, alg) {
            (KeyMaterial::Rsa { n, e, .. }, SigningAlgorithm::Rs256) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .map_err(|_| OidcError::InvalidSignature("RS256 signature mismatch".to_owned())),
            (KeyMaterial::Rsa { n, e, .. }, SigningAlgorithm::Rs384) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA384, message, signature)
                .map_err(|_| OidcError::InvalidSignature("RS384 signature mismatch".to_owned())),
            (KeyMaterial::Rsa { n, e, .. }, SigningAlgorithm::Rs512) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA512, message, signature)
                .map_err(|_| OidcError::InvalidSignature("RS512 signature mismatch".to_owned())),
            (KeyMaterial::Rsa { n, e, .. }, SigningAlgorithm::Ps256) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PSS_2048_8192_SHA256, message, signature)
                .map_err(|_| OidcError::InvalidSignature("PS256 signature mismatch".to_owned())),
            (KeyMaterial::Rsa { n, e, .. }, SigningAlgorithm::Ps384) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PSS_2048_8192_SHA384, message, signature)
                .map_err(|_| OidcError::InvalidSignature("PS384 signature mismatch".to_owned())),
            (KeyMaterial::Rsa { n, e, .. }, SigningAlgorithm::Ps512) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PSS_2048_8192_SHA512, message, signature)
                .map_err(|_| OidcError::InvalidSignature("PS512 signature mismatch".to_owned())),
            (KeyMaterial::EcP256(point), SigningAlgorithm::Es256) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                    .verify(message, signature)
                    .map_err(|_| OidcError::InvalidSignature("ES256 signature mismatch".to_owned()))
            }
            (KeyMaterial::EcP384(point), SigningAlgorithm::Es384) => {
                UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, point)
                    .verify(message, signature)
                    .map_err(|_| OidcError::InvalidSignature("ES384 signature mismatch".to_owned()))
            }
            (KeyMaterial::Ed25519(key), SigningAlgorithm::EdDsa) => UnparsedPublicKey::new(&ED25519, key)
                .verify(message, signature)
                .map_err(|_| OidcError::InvalidSignature("EdDSA signature mismatch".to_owned())),
            _ => Err(OidcError::InvalidSignature(format!(
                "key material incompatible with `{alg}`"
            ))),
        }
    }
}

fn decode_jwk_component(value: Option<&str>, name: &str) -> Result<Vec<u8>> {
    let raw =
        value.ok_or_else(|| OidcError::InvalidKey(format!("JWK missing required `{name}` parameter")))?;
    if raw.is_empty() {
        return Err(OidcError::InvalidKey(format!(
            "JWK `{name}` parameter must not be empty"
        )));
    }
    URL_SAFE_NO_PAD
        .decode(raw.as_bytes())
        .map_err(|err| OidcError::InvalidKey(format!("invalid base64url in JWK `{name}`: {err}")))
}

fn decode_jwk_uint(value: Option<&str>, name: &str) -> Result<Vec<u8>> {
    let bytes = decode_jwk_component(value, name)?;
    // RFC 7518 §2 requires the minimal unsigned big-endian encoding.
    if matches!(bytes.as_slice(), [0, _, ..]) {
        return Err(OidcError::InvalidKey(format!(
            "JWK `{name}` parameter has a redundant leading zero octet"
        )));
    }
    Ok(bytes)
}

/// Minimum accepted RSA modulus size in bits (NIST SP 800-131A; `ring`'s `*_2048_8192` limits).
const MIN_RSA_MODULUS_BITS: usize = 2048;
/// Maximum accepted RSA modulus size in bits (bounds verification cost).
const MAX_RSA_MODULUS_BITS: usize = 8192;

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_nonzero..]
}

/// Strips leading zero octets and checks the RSA modulus bit length and public exponent.
///
/// The bit length is measured on the minimal big-endian encoding, so a 2040-bit modulus padded
/// with a leading zero octet to 256 bytes is still rejected.
fn normalize_rsa_components(n: &[u8], e: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let n = strip_leading_zeros(n);
    let e = strip_leading_zeros(e);
    let bits = match n.first() {
        Some(&top) => (n.len() - 1) * 8 + (8 - top.leading_zeros() as usize),
        None => 0,
    };
    if !(MIN_RSA_MODULUS_BITS..=MAX_RSA_MODULUS_BITS).contains(&bits) {
        return Err(OidcError::InvalidKey(format!(
            "RSA modulus is {bits} bits; it must be between {MIN_RSA_MODULUS_BITS} and {MAX_RSA_MODULUS_BITS} bits"
        )));
    }
    let (Some(&last), true) = (e.last(), e.len() <= 4) else {
        return Err(OidcError::InvalidKey(
            "RSA public exponent is empty or out of bounds".to_owned(),
        ));
    };
    if last & 1 == 0 || e == [1] {
        return Err(OidcError::InvalidKey(
            "RSA public exponent must be odd and at least 3".to_owned(),
        ));
    }
    Ok((n.to_vec(), e.to_vec()))
}

fn parse_pkcs1_rsa_der(der_bytes: &[u8], pss_only: bool) -> Result<KeyMaterial> {
    let mut reader = SliceReader::new(der_bytes)
        .map_err(|err| OidcError::InvalidKey(format!("invalid RSA DER: {err}")))?;
    let (n, e) = reader
        .sequence(|seq| -> der::Result<_> {
            let n = UintRef::decode(seq)?.as_bytes().to_vec();
            let e = UintRef::decode(seq)?.as_bytes().to_vec();
            Ok((n, e))
        })
        .map_err(|err| OidcError::InvalidKey(format!("invalid PKCS#1 RSAPublicKey DER: {err}")))?;
    reader
        .finish()
        .map_err(|err| OidcError::InvalidKey(format!("trailing bytes in RSA key DER: {err}")))?;
    let (n, e) = normalize_rsa_components(&n, &e)?;
    Ok(KeyMaterial::Rsa { n, e, pss_only })
}

fn parse_spki_der(der_bytes: &[u8]) -> Result<KeyMaterial> {
    let spki = SubjectPublicKeyInfoRef::from_der(der_bytes)
        .map_err(|err| OidcError::InvalidKey(format!("invalid SPKI DER: {err}")))?;
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| OidcError::InvalidKey("SPKI subjectPublicKey is not byte-aligned".to_owned()))?;

    let alg_oid = spki.algorithm.oid;
    if alg_oid == OID_RSA_ENCRYPTION {
        return parse_pkcs1_rsa_der(key_bytes, false);
    }
    if alg_oid == OID_RSASSA_PSS {
        // RFC 4055 §3.3: an `id-RSASSA-PSS` key with explicit RSASSA-PSS-params constrains the
        // hash, MGF, and minimum salt length. Reject parameterized PSS SPKI keys until those
        // restrictions are enforced during algorithm selection; unrestricted keys (`parameters`
        // absent) remain eligible for client-enabled `PS*` algorithms.
        if spki.algorithm.parameters.is_some() {
            return Err(OidcError::InvalidKey(
                "parameterized id-RSASSA-PSS SPKI keys are not supported".to_owned(),
            ));
        }
        return parse_pkcs1_rsa_der(key_bytes, true);
    }

    if alg_oid == OID_EC_PUBLIC_KEY {
        let param_any = spki
            .algorithm
            .parameters
            .ok_or_else(|| OidcError::InvalidKey("EC SPKI is missing curve parameter OID".to_owned()))?;
        // RFC 5480 §2.1.1: only `namedCurve` (an OBJECT IDENTIFIER) is accepted; the TLV tag must
        // be OBJECT IDENTIFIER, so other encodings that merely contain an OID's bytes are refused.
        let curve_oid = param_any
            .decode_as::<ObjectIdentifier>()
            .map_err(|err| OidcError::InvalidKey(format!("invalid EC curve OID: {err}")))?;

        if curve_oid == OID_SECP256R1 {
            if key_bytes.len() != 65 || key_bytes[0] != 0x04 {
                return Err(OidcError::InvalidKey(
                    "P-256 SPKI key must be an uncompressed 65-byte point".to_owned(),
                ));
            }
            return Ok(KeyMaterial::EcP256(key_bytes.to_vec()));
        }
        if curve_oid == OID_SECP384R1 {
            if key_bytes.len() != 97 || key_bytes[0] != 0x04 {
                return Err(OidcError::InvalidKey(
                    "P-384 SPKI key must be an uncompressed 97-byte point".to_owned(),
                ));
            }
            return Ok(KeyMaterial::EcP384(key_bytes.to_vec()));
        }
        return Err(OidcError::InvalidKey(format!(
            "unsupported EC curve OID `{curve_oid}`"
        )));
    }

    if alg_oid == OID_ED25519 {
        if key_bytes.len() != 32 {
            return Err(OidcError::InvalidKey(
                "Ed25519 SPKI key must be 32 bytes".to_owned(),
            ));
        }
        return Ok(KeyMaterial::Ed25519(key_bytes.to_vec()));
    }

    Err(OidcError::InvalidKey(format!(
        "unsupported SPKI algorithm OID `{alg_oid}`"
    )))
}

fn parse_x509_cert_spki(der_bytes: &[u8]) -> Result<KeyMaterial> {
    let mut outer = SliceReader::new(der_bytes)
        .map_err(|err| OidcError::InvalidKey(format!("invalid X.509 DER: {err}")))?;

    let spki_bytes = outer
        .sequence(|cert| -> der::Result<_> {
            // tbsCertificate SEQUENCE
            let spki_der = cert.sequence(|tbs| -> der::Result<_> {
                // Optional [0] EXPLICIT version
                if Tag::peek(tbs).ok().is_some_and(|tag| {
                    tag == Tag::ContextSpecific {
                        constructed: true,
                        number: TagNumber(0),
                    }
                }) {
                    let _: ContextSpecific<der::asn1::AnyRef<'_>> = tbs.decode()?;
                }
                // serialNumber
                let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                // signature AlgorithmIdentifier
                let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                // issuer Name
                let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                // validity Validity
                let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                // subject Name
                let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                // subjectPublicKeyInfo SubjectPublicKeyInfo (read raw TLV bytes)
                let spki_tlv = tbs.tlv_bytes()?;
                // Drain remaining tbsCertificate fields (issuerUniqueID, subjectUniqueID, extensions)
                while !tbs.is_finished() {
                    let _: der::asn1::AnyRef<'_> = tbs.decode()?;
                }
                Ok(spki_tlv.to_vec())
            })?;
            // signatureAlgorithm
            let _: der::asn1::AnyRef<'_> = cert.decode()?;
            // signatureValue
            let _: der::asn1::AnyRef<'_> = cert.decode()?;
            Ok(spki_der)
        })
        .map_err(|err| OidcError::InvalidKey(format!("invalid X.509 certificate DER: {err}")))?;

    outer
        .finish()
        .map_err(|err| OidcError::InvalidKey(format!("trailing bytes in X.509 DER: {err}")))?;

    parse_spki_der(&spki_bytes)
}

#[derive(Debug, Clone)]
struct CachedJwks {
    keys: Vec<VerificationKey>,
    fetched_at: Instant,
}

#[derive(Debug, Default)]
struct CacheState {
    entry: Option<CachedJwks>,
    last_attempt: Option<Instant>,
}

/// Async TTL-bounded JWKS cache with rate-limited single refresh on unknown `kid`.
///
/// Fetches are serialised through a refresh lock so concurrent callers that all miss the cache
/// (cold start, expired TTL, or the same unknown `kid`) cause one request to `jwks_uri`, not one
/// each. The unknown-`kid` cooldown counts every fetch attempt, failed ones included, so a flood
/// of tokens with random `kid` values cannot turn into a flood of JWKS requests.
#[derive(Debug)]
pub struct JwksCache {
    ttl: Duration,
    refresh_cooldown: Duration,
    state: RwLock<CacheState>,
    refresh: Mutex<()>,
}

impl JwksCache {
    /// Creates a new JWKS cache with the given `ttl` and unknown-`kid` `refresh_cooldown`.
    ///
    /// ```
    /// use std::time::Duration;
    /// use laravel_rust_oidc_core::JwksCache;
    ///
    /// let cache = JwksCache::new(Duration::from_secs(3600), Duration::from_secs(30));
    /// # tokio_test_block_on(async {
    /// assert!(cache.get_fresh().await.is_none());
    /// assert!(cache.can_force_refresh().await);
    /// cache.store(Vec::new()).await;
    /// assert!(cache.get_fresh().await.is_some());
    /// assert!(!cache.can_force_refresh().await);
    /// # });
    /// # fn tokio_test_block_on<F: std::future::Future>(f: F) -> F::Output {
    /// #     tokio::runtime::Builder::new_current_thread().build().map(|rt| rt.block_on(f)).unwrap()
    /// # }
    /// ```
    #[must_use]
    pub fn new(ttl: Duration, refresh_cooldown: Duration) -> Self {
        Self {
            ttl,
            refresh_cooldown,
            state: RwLock::new(CacheState::default()),
            refresh: Mutex::new(()),
        }
    }

    /// Returns cached keys if they exist and are still within `ttl`.
    pub async fn get_fresh(&self) -> Option<Vec<VerificationKey>> {
        let guard = self.state.read().await;
        guard.entry.as_ref().and_then(|entry| {
            if entry.fetched_at.elapsed() < self.ttl {
                Some(entry.keys.clone())
            } else {
                None
            }
        })
    }

    /// Returns `true` if a forced refresh is permitted: no fetch has been attempted yet, or the
    /// last attempt (successful or not) is older than the refresh cooldown.
    pub async fn can_force_refresh(&self) -> bool {
        let guard = self.state.read().await;
        let last = match (guard.entry.as_ref(), guard.last_attempt) {
            (Some(entry), Some(attempt)) => Some(entry.fetched_at.max(attempt)),
            (Some(entry), None) => Some(entry.fetched_at),
            (None, attempt) => attempt,
        };
        last.is_none_or(|at| at.elapsed() >= self.refresh_cooldown)
    }

    /// Stores freshly fetched verification keys and updates the timestamp.
    pub async fn store(&self, keys: Vec<VerificationKey>) {
        let mut guard = self.state.write().await;
        let now = Instant::now();
        guard.entry = Some(CachedJwks {
            keys,
            fetched_at: now,
        });
        guard.last_attempt = Some(now);
    }

    /// Records that a fetch attempt just finished without storing keys (a failure). Counted by
    /// the cooldown like a successful [`Self::store`].
    pub(crate) async fn record_attempt(&self) {
        self.state.write().await.last_attempt = Some(Instant::now());
    }

    /// Returns when the most recent fetch attempt (successful or failed) finished.
    pub(crate) async fn last_attempt(&self) -> Option<Instant> {
        self.state.read().await.last_attempt
    }

    /// Serialises JWKS fetches; hold the guard across check-then-fetch.
    pub(crate) async fn lock_refresh(&self) -> MutexGuard<'_, ()> {
        self.refresh.lock().await
    }
}

#[cfg(test)]
mod tests {
    use super::{KeyMaterial, VerificationKey, normalize_rsa_components, parse_spki_der};
    use crate::SigningAlgorithm;

    #[test]
    fn rsa_modulus_bit_length_ignores_leading_zero_padding() {
        // 2040-bit modulus padded with a zero octet to 256 bytes must be rejected.
        let mut short = vec![0u8; 256];
        short[1] = 0xff;
        assert!(normalize_rsa_components(&short, &[1, 0, 1]).is_err());

        // 2048-bit modulus with an extra leading zero (non-minimal encoding) is accepted and
        // normalised to its minimal form.
        let mut padded = vec![0u8; 257];
        padded[1] = 0x80;
        padded[256] = 1;
        let normalised = normalize_rsa_components(&padded, &[0, 1, 0, 1]);
        let (n, e) = normalised.unwrap_or_default();
        assert_eq!(n.len(), 256);
        assert_eq!(e, vec![1, 0, 1]);

        // 8193-bit modulus is rejected.
        let mut huge = vec![0u8; 1025];
        huge[0] = 1;
        assert!(normalize_rsa_components(&huge, &[3]).is_err());

        // Generic OIDC JWK loading preserves leading-zero RSA normalization.
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let jwk = super::Jwk {
            kty: "RSA".to_owned(),
            kid: Some("padded".to_owned()),
            key_use: Some("sig".to_owned()),
            key_ops: None,
            alg: Some("RS256".to_owned()),
            n: Some(URL_SAFE_NO_PAD.encode(&padded)),
            e: Some(URL_SAFE_NO_PAD.encode([0, 1, 0, 1])),
            crv: None,
            x: None,
            y: None,
        };
        assert!(VerificationKey::from_jwk(&jwk).is_ok());
        #[cfg(feature = "apple")]
        assert!(VerificationKey::from_jwk_canonical_rsa(&jwk).is_err());
    }

    #[tokio::test]
    async fn failed_fetch_attempts_count_towards_the_refresh_cooldown() {
        let cache = super::JwksCache::new(
            std::time::Duration::from_secs(3600),
            std::time::Duration::from_secs(300),
        );
        assert!(cache.can_force_refresh().await);
        assert!(cache.last_attempt().await.is_none());
        cache.record_attempt().await;
        assert!(cache.get_fresh().await.is_none());
        assert!(
            !cache.can_force_refresh().await,
            "a failed attempt must start the cooldown"
        );

        let zero = super::JwksCache::new(std::time::Duration::ZERO, std::time::Duration::ZERO);
        zero.store(Vec::new()).await;
        assert!(
            zero.get_fresh().await.is_none(),
            "zero TTL never serves cached keys"
        );
        assert!(zero.can_force_refresh().await);
    }

    #[test]
    fn rsa_exponent_bounds() {
        let mut n = vec![0u8; 256];
        n[0] = 0x80;
        assert!(normalize_rsa_components(&n, &[]).is_err());
        assert!(normalize_rsa_components(&n, &[0]).is_err());
        assert!(normalize_rsa_components(&n, &[1]).is_err());
        assert!(normalize_rsa_components(&n, &[2]).is_err());
        assert!(normalize_rsa_components(&n, &[1, 0, 0, 0, 1]).is_err());
        assert!(normalize_rsa_components(&n, &[3]).is_ok());
    }

    #[test]
    fn rsassa_pss_spki_keys_only_verify_pss() {
        let key = VerificationKey {
            kid: None,
            alg: None,
            from_jwks: false,
            material: KeyMaterial::Rsa {
                n: vec![0x80; 256],
                e: vec![1, 0, 1],
                pss_only: true,
            },
        };
        for alg in [
            SigningAlgorithm::Rs256,
            SigningAlgorithm::Rs384,
            SigningAlgorithm::Rs512,
        ] {
            assert!(!key.is_compatible_with(alg));
        }
        for alg in [
            SigningAlgorithm::Ps256,
            SigningAlgorithm::Ps384,
            SigningAlgorithm::Ps512,
        ] {
            assert!(key.is_compatible_with(alg));
        }
    }

    #[test]
    fn parameterized_rsassa_pss_spki_key_is_rejected() {
        // Build a minimal RSAPublicKey (2048-bit n, e=65537) wrapped in an id-RSASSA-PSS SPKI
        // whose AlgorithmIdentifier carries an explicit RSASSA-PSS-params SEQUENCE {}.
        let mut modulus = vec![0x00, 0x80];
        modulus.extend(std::iter::repeat_n(0x11u8, 255));
        let mut rsa_inner = Vec::new();
        // INTEGER n (257 bytes -> length 0x82 0x01 0x01)
        rsa_inner.extend_from_slice(&[0x02, 0x82, 0x01, 0x01]);
        rsa_inner.extend_from_slice(&modulus);
        // INTEGER e = 65537
        rsa_inner.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]);
        let mut rsa_seq = vec![0x30, 0x82];
        rsa_seq.extend_from_slice(&(rsa_inner.len() as u16).to_be_bytes());
        rsa_seq.extend_from_slice(&rsa_inner);

        let mut bit_string = vec![0x03, 0x82];
        bit_string.extend_from_slice(&((rsa_seq.len() + 1) as u16).to_be_bytes());
        bit_string.push(0x00); // unused bits
        bit_string.extend_from_slice(&rsa_seq);

        // OID 1.2.840.113549.1.1.10 (id-RSASSA-PSS) = 06 09 2a 86 48 86 f7 0d 01 01 0a
        let oid_pss = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a];

        // 1. Unrestricted id-RSASSA-PSS (no parameters) -> accepted as pss_only.
        let mut alg_no_params = vec![0x30, oid_pss.len() as u8];
        alg_no_params.extend_from_slice(&oid_pss);
        let mut spki_body = alg_no_params;
        spki_body.extend_from_slice(&bit_string);
        let mut spki_unrestricted = vec![0x30, 0x82];
        spki_unrestricted.extend_from_slice(&(spki_body.len() as u16).to_be_bytes());
        spki_unrestricted.extend_from_slice(&spki_body);
        assert!(parse_spki_der(&spki_unrestricted).is_ok());

        // 2. Parameterized id-RSASSA-PSS (SEQUENCE {} parameters) -> rejected.
        let mut alg_with_params = vec![0x30, (oid_pss.len() + 2) as u8];
        alg_with_params.extend_from_slice(&oid_pss);
        alg_with_params.extend_from_slice(&[0x30, 0x00]); // RSASSA-PSS-params SEQUENCE {}
        let mut spki_param_body = alg_with_params;
        spki_param_body.extend_from_slice(&bit_string);
        let mut spki_parameterized = vec![0x30, 0x82];
        spki_parameterized.extend_from_slice(&(spki_param_body.len() as u16).to_be_bytes());
        spki_parameterized.extend_from_slice(&spki_param_body);
        assert!(parse_spki_der(&spki_parameterized).is_err());
    }

    #[test]
    fn ec_spki_curve_parameter_must_be_an_oid_tlv() {
        // SubjectPublicKeyInfo with algorithm id-ecPublicKey and an OCTET STRING parameter that
        // wraps the DER encoding of the P-256 OID. Only a real OBJECT IDENTIFIER is accepted.
        let mut point = vec![0x04];
        point.extend_from_slice(&[0x11; 64]);
        let wrapped_oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        let mut alg_id = vec![0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x04, 0x0a];
        alg_id.extend_from_slice(&wrapped_oid);
        let mut alg_seq = vec![0x30, u8::try_from(alg_id.len()).unwrap_or(0)];
        alg_seq.extend_from_slice(&alg_id);
        let mut bit_string = vec![0x03, 0x42, 0x00];
        bit_string.extend_from_slice(&point);
        let mut body = alg_seq;
        body.extend_from_slice(&bit_string);
        let mut spki = vec![0x30, u8::try_from(body.len()).unwrap_or(0)];
        spki.extend_from_slice(&body);
        assert!(parse_spki_der(&spki).is_err());
    }
}
