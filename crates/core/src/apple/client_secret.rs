use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use der::asn1::{AnyRef, OctetStringRef};
use der::{Decode, Reader};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use serde::Serialize;
use spki::AlgorithmIdentifierRef;
use thiserror::Error;
use zeroize::Zeroizing;

use super::APPLE_ISSUER;

/// Maximum Apple client-secret lifetime in seconds (six months).
pub const MAX_CLIENT_SECRET_TTL: u64 = 15_777_000;

const MAX_PEM_BYTES: usize = 4096;

/// Failure while loading a Sign in with Apple key or creating a client secret.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum AppleSigningError {
    /// PEM input exceeds the 4 KiB limit.
    #[error("Apple private key PEM exceeds 4096 bytes")]
    KeyTooLarge,
    /// Input is malformed or lacks an unencrypted P-256 PKCS#8 private key.
    #[error("invalid Apple P-256 PKCS#8 private key")]
    InvalidKey,
    /// The Team ID, key ID, or client ID has an invalid format.
    #[error("invalid Apple {0}")]
    InvalidIdentifier(&'static str),
    /// Lifetime is outside Apple's permitted range.
    #[error("Apple client secret lifetime must be 1 through {MAX_CLIENT_SECRET_TTL} seconds")]
    InvalidTtl,
    /// The clock predates the Unix epoch or adding the lifetime overflowed.
    #[error("Apple client secret timestamp is out of range")]
    InvalidTime,
    /// Failed to serialize or sign the client secret.
    #[error("failed to create Apple client secret")]
    SigningFailed,
}

/// A validated Apple `.p8` private key, with zeroizing DER storage and redacted formatting.
pub struct AppleSigningKey(Zeroizing<Vec<u8>>);

impl AppleSigningKey {
    /// Loads a single unencrypted P-256 PKCS#8 PEM key (Apple's `PRIVATE KEY` format).
    ///
    /// Pass the owned file bytes in a zeroizing buffer. The embedded public key must match
    /// the private key. Inputs above 4 KiB are rejected before decoding.
    pub fn from_pem(pem: Zeroizing<Vec<u8>>) -> Result<Self, AppleSigningError> {
        if pem.len() > MAX_PEM_BYTES {
            return Err(AppleSigningError::KeyTooLarge);
        }
        if !pem.starts_with(b"-----BEGIN PRIVATE KEY-----") {
            return Err(AppleSigningError::InvalidKey);
        }
        // Decode into an already-zeroizing destination, including on partial decode failure.
        let mut der = Zeroizing::new(vec![0; pem.len()]);
        let (label, decoded) =
            pem_rfc7468::decode(&pem, &mut der).map_err(|_| AppleSigningError::InvalidKey)?;
        if label != "PRIVATE KEY" {
            return Err(AppleSigningError::InvalidKey);
        }
        let len = decoded.len();
        // Keep only the decoded key. The remaining bytes are zero-initialized.
        der.truncate(len);
        // Apple exports a bare PrivateKeyInfo. ring validates the algorithm and EC key but
        // ignores optional outer attributes, so check the entire DER envelope first.
        validate_private_key_info(&der).map_err(|_| AppleSigningError::InvalidKey)?;
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &SystemRandom::new())
            .map_err(|_| AppleSigningError::InvalidKey)?;
        Ok(Self(der))
    }

    /// Signs an ES256 client secret for the supplied identifiers and TTL using the system clock.
    ///
    /// Team and key IDs are ten ASCII alphanumeric characters. The client ID is a case-sensitive
    /// App ID or Services ID consisting of ASCII letters, digits, dots, and hyphens.
    pub fn sign(
        &self,
        team_id: &str,
        key_id: &str,
        client_id: &str,
        ttl_secs: u64,
    ) -> Result<AppleClientSecret, AppleSigningError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AppleSigningError::InvalidTime)?
            .as_secs();
        self.sign_at(team_id, key_id, client_id, ttl_secs, now)
    }

    /// Signs a client secret with an explicit Unix timestamp in seconds.
    pub fn sign_at(
        &self,
        team_id: &str,
        key_id: &str,
        client_id: &str,
        ttl_secs: u64,
        now: u64,
    ) -> Result<AppleClientSecret, AppleSigningError> {
        for (name, value) in [("Team ID", team_id), ("key ID", key_id)] {
            if value.len() != 10 || !value.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                return Err(AppleSigningError::InvalidIdentifier(name));
            }
        }
        if client_id.is_empty() || client_id.len() > 255 || !client_id.bytes().all(is_client_id_byte) {
            return Err(AppleSigningError::InvalidIdentifier("client ID"));
        }
        if !(1..=MAX_CLIENT_SECRET_TTL).contains(&ttl_secs) {
            return Err(AppleSigningError::InvalidTtl);
        }
        let exp = now.checked_add(ttl_secs).ok_or(AppleSigningError::InvalidTime)?;
        let header = encode_json(&Header {
            alg: "ES256",
            kid: key_id,
        })?;
        let claims = encode_json(&Claims {
            iss: team_id,
            sub: client_id,
            aud: APPLE_ISSUER,
            iat: now,
            exp,
        })?;

        let rng = SystemRandom::new();
        // Keep the parsed ring key pair local to this operation.
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &self.0, &rng)
            .map_err(|_| AppleSigningError::SigningFailed)?;
        let mut jwt = Zeroizing::new(String::with_capacity(header.len() + claims.len() + 2 + 86));
        jwt.push_str(&header);
        jwt.push('.');
        jwt.push_str(&claims);
        let sig = key
            .sign(&rng, jwt.as_bytes())
            .map_err(|_| AppleSigningError::SigningFailed)?;
        jwt.push('.');
        URL_SAFE_NO_PAD.encode_string(sig.as_ref(), &mut jwt);
        Ok(AppleClientSecret(jwt))
    }
}

fn validate_private_key_info(bytes: &[u8]) -> der::Result<()> {
    AnyRef::from_der(bytes)?.sequence(|reader| {
        let _: u8 = reader.decode()?;
        let _: AlgorithmIdentifierRef<'_> = reader.decode()?;
        let _: &OctetStringRef = reader.decode()?;
        Ok(())
    })
}

fn is_client_id_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')
}

#[derive(Serialize)]
struct Header<'a> {
    alg: &'a str,
    kid: &'a str,
}

#[derive(Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

fn encode_json(value: &impl Serialize) -> Result<String, AppleSigningError> {
    let json = serde_json::to_vec(value).map_err(|_| AppleSigningError::SigningFailed)?;
    Ok(URL_SAFE_NO_PAD.encode(json))
}

/// A signed client-secret JWT, redacted in logs and zeroized on drop.
pub struct AppleClientSecret(Zeroizing<String>);

impl AppleClientSecret {
    /// Borrows the compact JWT to send as the OAuth `client_secret`.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AppleSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppleSigningKey([REDACTED])")
    }
}

impl fmt::Debug for AppleSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl fmt::Display for AppleClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppleClientSecret([REDACTED])")
    }
}

impl fmt::Debug for AppleClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use ring::signature::{
        ECDSA_P256_SHA256_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, KeyPair, UnparsedPublicKey,
    };
    use serde_json::{Value, json};

    use super::*;

    const TEAM: &str = "TEAMID1234";
    const KEY: &str = "KEYID12345";
    const CLIENT: &str = "com.example.app";

    fn pem(der: &[u8]) -> Zeroizing<Vec<u8>> {
        let text = pem_rfc7468::encode_string("PRIVATE KEY", pem_rfc7468::LineEnding::LF, der)
            .unwrap_or_else(|_| panic!("encode test key"));
        Zeroizing::new(text.into_bytes())
    }

    fn key() -> (AppleSigningKey, Vec<u8>) {
        let rng = SystemRandom::new();
        let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .unwrap_or_else(|_| panic!("generate test key"));
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der.as_ref(), &rng)
            .unwrap_or_else(|_| panic!("parse test key"));
        let key = AppleSigningKey::from_pem(pem(der.as_ref())).unwrap_or_else(|_| panic!("load test PEM"));
        (key, pair.public_key().as_ref().to_vec())
    }

    #[test]
    fn signs_apple_claims_with_a_fixed_width_signature() {
        let (key, public_key) = key();
        let jwt = key
            .sign_at(TEAM, KEY, CLIENT, 120, 1000)
            .unwrap_or_else(|_| panic!("sign client secret"));
        let (input, sig) = jwt
            .expose_secret()
            .rsplit_once('.')
            .unwrap_or_else(|| panic!("compact JWT"));
        let (header, claims) = input.split_once('.').unwrap_or_else(|| panic!("compact JWT"));
        let decode_json = |segment| -> Value {
            let bytes = URL_SAFE_NO_PAD
                .decode(segment)
                .unwrap_or_else(|_| panic!("base64url segment"));
            serde_json::from_slice(&bytes).unwrap_or_else(|_| panic!("JSON segment"))
        };
        assert_eq!(decode_json(header), json!({"alg": "ES256", "kid": KEY}));
        assert_eq!(
            decode_json(claims),
            json!({
                "iss": TEAM, "sub": CLIENT, "aud": APPLE_ISSUER, "iat": 1000, "exp": 1120
            })
        );
        let signature = URL_SAFE_NO_PAD
            .decode(sig)
            .unwrap_or_else(|_| panic!("base64url signature"));
        assert_eq!(signature.len(), 64);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, public_key)
            .verify(input.as_bytes(), &signature)
            .unwrap_or_else(|_| panic!("verify ES256 signature"));
        assert_eq!(
            format!("{key:?} {key}"),
            "AppleSigningKey([REDACTED]) AppleSigningKey([REDACTED])"
        );
        assert_eq!(
            format!("{jwt:?} {jwt}"),
            "AppleClientSecret([REDACTED]) AppleClientSecret([REDACTED])"
        );
    }

    #[test]
    fn validates_lifetime_identifiers_and_clock_overflow() {
        let (key, _) = key();
        for ttl in [1, MAX_CLIENT_SECRET_TTL] {
            assert!(key.sign_at(TEAM, KEY, CLIENT, ttl, 0).is_ok());
        }
        for ttl in [0, MAX_CLIENT_SECRET_TTL + 1] {
            assert!(matches!(
                key.sign_at(TEAM, KEY, CLIENT, ttl, 0),
                Err(AppleSigningError::InvalidTtl)
            ));
        }
        assert!(matches!(
            key.sign_at(TEAM, KEY, CLIENT, 1, u64::MAX),
            Err(AppleSigningError::InvalidTime)
        ));
        for (team, kid, client) in [
            ("", KEY, CLIENT),
            (TEAM, "", CLIENT),
            (TEAM, KEY, ""),
            (TEAM, KEY, "com.example.\napp"),
        ] {
            assert!(matches!(
                key.sign_at(team, kid, client, 1, 0),
                Err(AppleSigningError::InvalidIdentifier(_))
            ));
        }
    }

    #[test]
    fn rejects_wrong_curve_malformed_and_oversized_pem() {
        let p384 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &SystemRandom::new())
            .unwrap_or_else(|_| panic!("generate test key"));
        assert!(matches!(
            AppleSigningKey::from_pem(pem(p384.as_ref())),
            Err(AppleSigningError::InvalidKey)
        ));
        for bytes in [
            b"not pem".as_slice(),
            b"-----BEGIN PRIVATE KEY-----\nAA@@\n-----END PRIVATE KEY-----\n",
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        ] {
            assert!(matches!(
                AppleSigningKey::from_pem(Zeroizing::new(bytes.to_vec())),
                Err(AppleSigningError::InvalidKey)
            ));
        }
        assert!(matches!(
            AppleSigningKey::from_pem(Zeroizing::new(vec![b'A'; MAX_PEM_BYTES + 1])),
            Err(AppleSigningError::KeyTooLarge)
        ));
    }
}
