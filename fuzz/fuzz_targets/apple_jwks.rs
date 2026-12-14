//! Exercise the strict parser shared by offline snapshots and the online Apple verifier.

#![no_main]

use laravel_rust_oidc_core::{DEFAULT_MAX_RESPONSE_BYTES, OidcError, apple::AppleJwks};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let result = AppleJwks::from_json_bytes(data);
    if data.len() > DEFAULT_MAX_RESPONSE_BYTES {
        assert!(matches!(result, Err(OidcError::ResponseTooLarge { .. })));
    }
});
