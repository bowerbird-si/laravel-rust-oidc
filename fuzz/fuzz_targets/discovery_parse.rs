//! Arbitrary issuer URLs and JSON documents into discovery parsing and validation, endpoint URL
//! policy, and the logout URL builder.
//!
//! Input layout: `<flags byte><issuer>\0<json>`.
//! Invariants: never panics; an accepted document's `issuer` equals the expected issuer exactly;
//! every accepted endpoint URL is `https://` unless insecure HTTP was explicitly allowed.

#![no_main]

use laravel_rust_oidc_core::{
    LogoutParams, OidcDiscovery, build_logout_url, discovery_url, validate_endpoint_url,
};
use libfuzzer_sys::fuzz_target;

fn assert_policy(raw: &str, allow_http: bool) {
    if let Ok(url) = validate_endpoint_url(raw, allow_http) {
        assert!(url.scheme() == "https" || (allow_http && url.scheme() == "http"));
        assert!(url.username().is_empty() && url.password().is_none());
        assert!(url.fragment().is_none());
        assert!(url.host().is_some());
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let (flags, rest) = data.split_first().map_or((0, data), |(f, r)| (*f, r));
    let allow_http = flags & 1 == 1;
    let split = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    let issuer = String::from_utf8_lossy(&rest[..split]);
    let json = rest.get(split + 1..).unwrap_or_default();

    assert_policy(&issuer, allow_http);
    if let Ok(url) = discovery_url(&issuer, allow_http) {
        assert!(url.path().ends_with("/.well-known/openid-configuration"));
        assert!(url.query().is_none());
    }

    if let Ok(doc) = OidcDiscovery::parse_and_validate(json, &issuer, allow_http) {
        assert_eq!(doc.issuer, issuer.as_ref(), "issuer equality invariant");
        assert_policy(&doc.authorization_endpoint, allow_http);
        assert_policy(&doc.token_endpoint, allow_http);
        for endpoint in [&doc.userinfo_endpoint, &doc.jwks_uri, &doc.end_session_endpoint]
            .into_iter()
            .flatten()
        {
            if !endpoint.is_empty() {
                assert!(validate_endpoint_url(endpoint, allow_http).is_ok());
            }
        }
        if let Some(end_session) = doc.end_session_endpoint.as_deref() {
            let _ = build_logout_url(end_session, &LogoutParams::default(), allow_http);
        }
    }

    // Logout builder with fuzzed redirect and state.
    let text = String::from_utf8_lossy(json);
    let params = LogoutParams {
        id_token_hint: Some(&text),
        post_logout_redirect_uri: Some(&issuer),
        client_id: Some("client"),
        state: Some(&text),
    };
    if let Ok(url) = build_logout_url("https://idp.example.com/logout?x=1", &params, allow_http) {
        assert_eq!(url.host_str(), Some("idp.example.com"));
        assert!(url.query().is_some_and(|q| q.starts_with("x=1")));
    }
});
