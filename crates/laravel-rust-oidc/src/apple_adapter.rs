use std::time::Duration;

use laravel::config::{Config, Env, Section};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel_rust_oidc_core::Result;
use laravel_rust_oidc_core::apple::{AppleIdentityPolicy, AppleIdentityVerifier};

/// Native Sign in with Apple verification settings loaded from the Laravel environment.
///
/// `APPLE_CLIENT_IDS` is a comma-separated allowlist of App IDs and Services IDs.
/// `APPLE_CLOCK_SKEW_SECONDS` defaults to 60 and accepts values from 0 to 300.
///
/// ```
/// use laravel::config::Env;
/// use laravel_rust_oidc::AppleConfig;
///
/// let env = Env::from_iter([("APPLE_CLIENT_IDS", "com.example.ios,com.example.web")]);
/// let policy = AppleConfig::from_env(&env).to_identity_policy()?;
/// # Ok::<(), laravel_rust_oidc::OidcError>(())
/// ```
#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct AppleConfig {
    /// Allowed Apple client IDs (`APPLE_CLIENT_IDS`, comma-separated).
    #[env("APPLE_CLIENT_IDS", default = "")]
    pub client_ids: String,
    /// Clock tolerance in seconds (`APPLE_CLOCK_SKEW_SECONDS`, default 60).
    #[env(with = clock_skew_from_env, default = 60)]
    pub clock_skew_seconds: u64,
}

impl AppleConfig {
    /// Validates the configured allowlist and clock tolerance.
    pub fn to_identity_policy(&self) -> Result<AppleIdentityPolicy> {
        AppleIdentityPolicy::new(self.client_ids.split(',').map(str::trim))?
            .with_clock_skew(Duration::from_secs(self.clock_skew_seconds))
    }
}

fn clock_skew_from_env(env: &Env) -> Option<u64> {
    env.get::<String>("APPLE_CLOCK_SKEW_SECONDS")
        .map(|value| value.parse().unwrap_or(u64::MAX))
}

/// Registers a singleton Apple identity verifier using the application's AppleConfig.
///
/// Register this provider to validate the allowlist and skew at application boot and share
/// the verifier's JWKS cache across request handlers.
///
/// ```no_run
/// use laravel::foundation::Application;
/// use laravel_rust_oidc::AppleServiceProvider;
///
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(AppleServiceProvider);
/// });
/// ```
#[derive(Debug, Default, Clone, Copy)]
pub struct AppleServiceProvider;

impl ServiceProvider for AppleServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.singleton(|container: Container| async move {
            let policy = container
                .config()
                .section::<AppleConfig>()
                .to_identity_policy()
                .map_err(|err| laravel::Error::msg(err.to_string()))?;
            AppleIdentityVerifier::new(policy).map_err(|err| laravel::Error::msg(err.to_string()))
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        app.config()
            .section::<AppleConfig>()
            .to_identity_policy()
            .map_err(|err| laravel::Error::msg(err.to_string()))?;
        Ok(())
    }
}
