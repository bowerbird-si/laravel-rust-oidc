//! Arbitrary JSON and PEM/DER bytes into the JWKS, JWK, SPKI, PKCS#1 and X.509 key parsers.
//!
//! Invariants: never panics; a parsed JWKS holds at most `MAX_JWKS_KEYS` entries and never yields
//! more verification keys than entries.

#![no_main]

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use laravel_rust_oidc_core::{JwkSet, MAX_JWKS_KEYS, SigningAlgorithm, VerificationKey};
use libfuzzer_sys::fuzz_target;

fn exercise(key: &VerificationKey, data: &[u8]) {
    for alg in [
        SigningAlgorithm::Rs256,
        SigningAlgorithm::Ps512,
        SigningAlgorithm::Es256,
        SigningAlgorithm::Es384,
        SigningAlgorithm::EdDsa,
    ] {
        let _ = key.is_compatible_with(alg);
        let _ = key.verify(alg, b"header.payload", data);
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }

    if let Ok(set) = JwkSet::from_json_bytes(data) {
        assert!(set.keys.len() <= MAX_JWKS_KEYS);
        let keys = set.verification_keys();
        assert!(keys.len() <= set.keys.len());
        for key in &keys {
            exercise(key, data);
        }
    }

    let text = String::from_utf8_lossy(data);
    if let Ok(key) = VerificationKey::from_pem_or_jwk(&text) {
        exercise(&key, data);
    }
    let _ = VerificationKey::from_jwk_json(&text);

    // Feed the raw bytes as DER through every supported PEM label.
    let body = STANDARD.encode(data);
    for label in ["PUBLIC KEY", "RSA PUBLIC KEY", "CERTIFICATE", "PRIVATE KEY"] {
        let mut pem = format!("-----BEGIN {label}-----\n");
        for chunk in body.as_bytes().chunks(64) {
            pem.push_str(&String::from_utf8_lossy(chunk));
            pem.push('\n');
        }
        pem.push_str(&format!("-----END {label}-----\n"));
        if let Ok(key) = VerificationKey::from_pem(&pem) {
            exercise(&key, data);
        }
    }
});
