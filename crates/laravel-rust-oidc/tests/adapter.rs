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
