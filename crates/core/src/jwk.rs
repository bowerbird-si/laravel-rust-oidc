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
use spki::SubjectPublicKeyInfoRef;
use tokio::sync::RwLock;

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

impl JwkSet {
    /// Parses a JWKS document from JSON bytes and enforces [`MAX_JWKS_KEYS`].
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        let set: Self = serde_json::from_slice(bytes)
            .map_err(|err| OidcError::JwksFailed(format!("invalid JWKS JSON: {err}")))?;
        if set.keys.len() > MAX_JWKS_KEYS {
            return Err(OidcError::JwksFailed(format!(
                "JWKS contains {} keys, exceeding maximum of {MAX_JWKS_KEYS}",
                set.keys.len()
            )));
        }
        Ok(set)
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
            .filter_map(|jwk| VerificationKey::from_jwk(jwk).ok())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyMaterial {
    Rsa { n: Vec<u8>, e: Vec<u8> },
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
            "RSA PUBLIC KEY" => parse_pkcs1_rsa_der(&der_bytes)?,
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
                let n = decode_jwk_component(jwk.n.as_deref(), "n")?;
                let e = decode_jwk_component(jwk.e.as_deref(), "e")?;
                validate_rsa_components(&n, &e)?;
                KeyMaterial::Rsa { n, e }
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
                KeyMaterial::Rsa { .. },
                SigningAlgorithm::Rs256
                    | SigningAlgorithm::Rs384
                    | SigningAlgorithm::Rs512
                    | SigningAlgorithm::Ps256
                    | SigningAlgorithm::Ps384
                    | SigningAlgorithm::Ps512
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
            (KeyMaterial::Rsa { n, e }, SigningAlgorithm::Rs256) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, message, signature)
                .map_err(|_| OidcError::InvalidSignature("RS256 signature mismatch".to_owned())),
            (KeyMaterial::Rsa { n, e }, SigningAlgorithm::Rs384) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA384, message, signature)
                .map_err(|_| OidcError::InvalidSignature("RS384 signature mismatch".to_owned())),
            (KeyMaterial::Rsa { n, e }, SigningAlgorithm::Rs512) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA512, message, signature)
                .map_err(|_| OidcError::InvalidSignature("RS512 signature mismatch".to_owned())),
            (KeyMaterial::Rsa { n, e }, SigningAlgorithm::Ps256) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PSS_2048_8192_SHA256, message, signature)
                .map_err(|_| OidcError::InvalidSignature("PS256 signature mismatch".to_owned())),
            (KeyMaterial::Rsa { n, e }, SigningAlgorithm::Ps384) => RsaPublicKeyComponents { n, e }
                .verify(&RSA_PSS_2048_8192_SHA384, message, signature)
                .map_err(|_| OidcError::InvalidSignature("PS384 signature mismatch".to_owned())),
            (KeyMaterial::Rsa { n, e }, SigningAlgorithm::Ps512) => RsaPublicKeyComponents { n, e }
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

fn validate_rsa_components(n: &[u8], e: &[u8]) -> Result<()> {
    if n.len() < 256 || n.len() > 1024 {
        return Err(OidcError::InvalidKey(
            "RSA modulus must be between 2048 and 8192 bits".to_owned(),
        ));
    }
    if e.is_empty() || e.len() > 8 {
        return Err(OidcError::InvalidKey(
            "RSA public exponent is empty or out of bounds".to_owned(),
        ));
    }
    if e[e.len() - 1] & 1 == 0 {
        return Err(OidcError::InvalidKey(
            "RSA public exponent must be odd".to_owned(),
        ));
    }
    Ok(())
}

fn parse_pkcs1_rsa_der(der_bytes: &[u8]) -> Result<KeyMaterial> {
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
    validate_rsa_components(&n, &e)?;
    Ok(KeyMaterial::Rsa { n, e })
}

fn parse_spki_der(der_bytes: &[u8]) -> Result<KeyMaterial> {
    let spki = SubjectPublicKeyInfoRef::from_der(der_bytes)
        .map_err(|err| OidcError::InvalidKey(format!("invalid SPKI DER: {err}")))?;
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| OidcError::InvalidKey("SPKI subjectPublicKey is not byte-aligned".to_owned()))?;

    let alg_oid = spki.algorithm.oid;
    if alg_oid == OID_RSA_ENCRYPTION || alg_oid == OID_RSASSA_PSS {
        return parse_pkcs1_rsa_der(key_bytes);
    }

    if alg_oid == OID_EC_PUBLIC_KEY {
        let param_any = spki
            .algorithm
            .parameters
            .ok_or_else(|| OidcError::InvalidKey("EC SPKI is missing curve parameter OID".to_owned()))?;
        let curve_oid = ObjectIdentifier::from_der(param_any.value())
            .or_else(|_| param_any.decode_as::<ObjectIdentifier>())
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

/// Async TTL-bounded JWKS cache with rate-limited single refresh on unknown `kid`.
#[derive(Debug)]
pub struct JwksCache {
    ttl: Duration,
    refresh_cooldown: Duration,
    state: RwLock<Option<CachedJwks>>,
}

impl JwksCache {
    /// Creates a new JWKS cache with the given `ttl` and unknown-`kid` `refresh_cooldown`.
    #[must_use]
    pub fn new(ttl: Duration, refresh_cooldown: Duration) -> Self {
        Self {
            ttl,
            refresh_cooldown,
            state: RwLock::new(None),
        }
    }

    /// Returns cached keys if they exist and are still within `ttl`.
    pub async fn get_fresh(&self) -> Option<Vec<VerificationKey>> {
        let guard = self.state.read().await;
        guard.as_ref().and_then(|entry| {
            if entry.fetched_at.elapsed() < self.ttl {
                Some(entry.keys.clone())
            } else {
                None
            }
        })
    }

    /// Returns `true` if a forced refresh is permitted (either empty or cooldown elapsed).
    pub async fn can_force_refresh(&self) -> bool {
        let guard = self.state.read().await;
        match guard.as_ref() {
            None => true,
            Some(entry) => entry.fetched_at.elapsed() >= self.refresh_cooldown,
        }
    }

    /// Stores freshly fetched verification keys and updates the timestamp.
    pub async fn store(&self, keys: Vec<VerificationKey>) {
        let mut guard = self.state.write().await;
        *guard = Some(CachedJwks {
            keys,
            fetched_at: Instant::now(),
        });
    }
}
