//! Integration tests for the Laravel for Rust `0.2` adapter (`OidcConfig`, `OidcServiceProvider`).

#![forbid(unsafe_code)]

use laravel::config::{Config, Env};
use laravel::foundation::ServiceProvider;
use laravel_rust_oidc::{
    OidcConfig, OidcError, OidcServiceProvider, SigningAlgorithm, TokenEndpointAuthMethod,
};

#[test]
fn oidc_config_loads_kovah_and_bookstack_env_vars_and_redacts_secret() {
    let env = Env::from_iter([
        ("OIDC_BASE_URL", "https://idp.example.com"),
        ("OIDC_CLIENT_ID", "app-client"),
        ("OIDC_CLIENT_SECRET", "super-secret-value"),
        ("OIDC_REDIRECT_URI", "https://app.example.com/auth/oidc/callback"),
        ("OIDC_SCOPES", "openid email profile groups"),
        ("OIDC_ALLOWED_ALGORITHMS", "RS256,ES256"),
        ("OIDC_TOKEN_AUTH_METHOD", "client_secret_post"),
        ("OIDC_REQUIRE_EMAIL", "true"),
        ("OIDC_CLOCK_SKEW_SECONDS", "90"),
    ]);

    let cfg = OidcConfig::from_env(&env);
    assert!(cfg.is_configured());
    assert!(!format!("{cfg:?}").contains("super-secret-value"));

    let client_cfg = cfg
        .to_client_config()
        .unwrap_or_else(|e| panic!("to_client_config failed: {e}"));
    assert_eq!(client_cfg.issuer, "https://idp.example.com");
    assert_eq!(client_cfg.scopes, vec!["openid", "email", "profile", "groups"]);
    assert_eq!(
        client_cfg.allowed_algorithms,
        vec![SigningAlgorithm::Rs256, SigningAlgorithm::Es256]
    );
    assert_eq!(
        client_cfg.token_auth_method,
        TokenEndpointAuthMethod::ClientSecretPost
    );
    assert!(client_cfg.require_email);
    assert_eq!(client_cfg.clock_skew.as_secs(), 90);
}

#[test]
fn oidc_config_accepts_bookstack_env_aliases_and_rejects_disallowed_algorithms() {
    let env = Env::from_iter([
        ("OIDC_ISSUER", "https://auth.example.com"),
        ("OIDC_CLIENT_ID", "bookstack"),
        ("OIDC_CLIENT_SECRET", "sec"),
        ("OIDC_REDIRECT_URI", "https://docs.example.com/oidc/callback"),
        ("OIDC_ISSUER_DISCOVER", "true"),
    ]);
    let cfg = OidcConfig::from_env(&env);
    assert_eq!(cfg.base_url, "https://auth.example.com");
    assert!(cfg.discover);
    assert!(cfg.to_client_config().is_ok());

    let bad_alg_env = Env::from_iter([
        ("OIDC_BASE_URL", "https://auth.example.com"),
        ("OIDC_CLIENT_ID", "bookstack"),
        ("OIDC_CLIENT_SECRET", "sec"),
        ("OIDC_REDIRECT_URI", "https://docs.example.com/oidc/callback"),
        ("OIDC_ALLOWED_ALGORITHMS", "HS256"),
    ]);
    let bad_cfg = OidcConfig::from_env(&bad_alg_env);
    assert!(matches!(
        bad_cfg.to_client_config(),
        Err(OidcError::DisallowedAlgorithm(_))
    ));
}

#[test]
fn service_provider_discovers_oidc_config_section() {
    let provider = OidcServiceProvider::new();
    let mut config = Config::default();
    let env = Env::from_iter([
        ("OIDC_BASE_URL", "https://idp.example.com"),
        ("OIDC_CLIENT_ID", "client-1"),
        ("OIDC_CLIENT_SECRET", "secret-1"),
        ("OIDC_REDIRECT_URI", "https://app.example.com/callback"),
    ]);
    provider.config(&mut config, &env);
    let section = config.section::<OidcConfig>();
    assert_eq!(section.base_url, "https://idp.example.com");
    assert_eq!(section.client_id, "client-1");
}

#[test]
fn adapter_maps_php_provider_metadata_fixture_config_keys() {
    let fixture_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/fixtures/urls.json");
    let raw = std::fs::read_to_string(&fixture_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", fixture_path.display()));
    let doc: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|e| panic!("{e}"));
    let meta = doc["cases"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["id"] == "provider-metadata-constants"))
        .unwrap_or_else(|| panic!("missing provider-metadata-constants fixture"));
    let php_keys: Vec<&str> = meta["out"]["additional_config_keys"]
        .as_array()
        .map(|a| a.iter().filter_map(serde_json::Value::as_str).collect())
        .unwrap_or_default();
    assert_eq!(
        php_keys,
        vec!["base_url", "scopes", "verify_jwt", "jwt_public_key"]
    );

    // `base_url`, `scopes`, and `jwt_public_key` map to `OidcConfig`; `verify_jwt` is intentionally
    // omitted because cryptographic verification is always mandatory in Rust.
    let env = Env::from_iter([
        ("OIDC_BASE_URL", "https://idp.example.com"),
        ("OIDC_CLIENT_ID", "client-1"),
        ("OIDC_CLIENT_SECRET", "secret-1"),
        ("OIDC_REDIRECT_URI", "https://app.example.com/callback"),
        ("OIDC_SCOPES", "openid email profile"),
        (
            "OIDC_JWT_PUBLIC_KEY",
            "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----",
        ),
    ]);
    let cfg = OidcConfig::from_env(&env);
    assert_eq!(cfg.base_url, "https://idp.example.com");
    assert_eq!(cfg.scopes, vec!["openid", "email", "profile"]);
    assert!(cfg.jwt_public_key.is_some());
}

#[cfg(feature = "apple")]
#[test]
fn apple_provider_discovers_and_validates_native_verifier_config() {
    use laravel_rust_oidc::{AppleConfig, AppleServiceProvider};

    let mut config = Config::default();
    let env = Env::from_iter([
        ("APPLE_CLIENT_IDS", "com.example.ios, com.example.web"),
        ("APPLE_CLOCK_SKEW_SECONDS", "90"),
    ]);
    AppleServiceProvider.config(&mut config, &env);
    let section = config.section::<AppleConfig>();
    assert_eq!(section.clock_skew_seconds, 90);
    assert!(section.to_identity_policy().is_ok());

    for (ids, skew) in [("", "60"), ("com.example.ios", "301"), ("com.example.ios", "bad")] {
        let env = Env::from_iter([("APPLE_CLIENT_IDS", ids), ("APPLE_CLOCK_SKEW_SECONDS", skew)]);
        assert!(AppleConfig::from_env(&env).to_identity_policy().is_err());
    }
}

#[cfg(feature = "apple")]
#[tokio::test]
async fn apple_provider_boots_and_shares_one_verifier() {
    use laravel::foundation::Application;
    use laravel_rust_oidc::AppleServiceProvider;
    use laravel_rust_oidc::apple::AppleIdentityVerifier;

    let app = Application::configure()
        .replace_env(Env::from_iter([("APPLE_CLIENT_IDS", "com.example.ios")]))
        .with_providers(|providers| {
            providers.add(AppleServiceProvider);
        })
        .create();
    let first = app.resolve::<AppleIdentityVerifier>().await;
    let second = app.resolve::<AppleIdentityVerifier>().await;
    assert!(std::ptr::eq(&*first, &*second));
}
