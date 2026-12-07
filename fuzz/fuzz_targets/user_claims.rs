//! Arbitrary JSON claim maps and dot-paths into `OidcUser` mapping, UserInfo merging and claim
//! extraction.
//!
//! Input layout: `<path>\n<id token claims JSON>\0<userinfo JSON>`.
//! Invariants: never panics; a mapped user always has a non-empty `sub`; a UserInfo merge never
//! changes `sub` and never overwrites protected ID token claims.

#![no_main]

use laravel_rust_oidc_core::{OidcTokens, OidcUser, extract_claim};
use libfuzzer_sys::fuzz_target;
use serde_json::{Map, Value};

fn object(bytes: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(map)) => Some(map),
        _ => None,
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let newline = data.iter().position(|&b| b == b'\n').unwrap_or(data.len());
    let path = String::from_utf8_lossy(&data[..newline]);
    let rest = data.get(newline + 1..).unwrap_or_default();
    let nul = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    let Some(claims) = object(&rest[..nul]) else {
        return;
    };
    let userinfo = rest.get(nul + 1..).and_then(object);

    let _ = extract_claim(&claims, &path);

    let Ok(mut user) = OidcUser::from_claims(claims.clone(), OidcTokens::default()) else {
        return;
    };
    assert!(!user.sub.is_empty());
    let _ = user.claim(&path);
    let _ = user.claim_str(&path);
    let _ = user.claim_string_list(&path);
    let _ = user.display_name(&path);

    if let Some(info) = userinfo {
        let sub_before = user.sub.clone();
        let email_before = user.email.clone();
        let info_has_email = info.contains_key("email");
        let info_has_ev = info.get("email_verified").is_some_and(Value::is_boolean);
        let protected: Vec<(String, Option<Value>)> = [
            "iss", "sub", "aud", "azp", "exp", "iat", "nbf", "nonce", "at_hash",
        ]
        .iter()
        .map(|k| ((*k).to_owned(), user.raw.get(*k).cloned()))
        .collect();
        if user.merge_userinfo(info).is_ok() {
            assert_eq!(user.sub, sub_before);
            if info_has_email && user.email != email_before && !info_has_ev {
                assert_eq!(user.email_verified, None);
                assert!(!user.raw.contains_key("email_verified"));
            }
            if let Some(ev) = user.raw.get("email_verified") {
                assert!(ev.is_boolean(), "non-boolean email_verified survived in raw");
            }
            for (key, before) in protected {
                assert_eq!(
                    user.raw.get(&key).cloned(),
                    before,
                    "protected claim {key} changed"
                );
            }
            let _ = user.display_name(&path);
        }
    }
});
