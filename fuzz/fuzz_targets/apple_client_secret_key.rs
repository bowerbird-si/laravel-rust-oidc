//! Exercise the Apple PEM limit, PKCS#8 decoding and signing with accepted keys.

#![no_main]

use laravel_rust_oidc_core::apple::{AppleSigningError, AppleSigningKey};
use libfuzzer_sys::fuzz_target;
use zeroize::Zeroizing;

fuzz_target!(|data: &[u8]| {
    let key = AppleSigningKey::from_pem(Zeroizing::new(data.to_vec()));
    if data.len() > 4096 {
        assert!(matches!(key, Err(AppleSigningError::KeyTooLarge)));
    }
    if let Ok(key) = key {
        assert!(
            key.sign_at("TEAMID1234", "KEYID12345", "com.example.ios", 120, 1000)
                .is_ok()
        );
    }
});
