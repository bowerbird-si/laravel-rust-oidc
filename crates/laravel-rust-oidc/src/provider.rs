//! Laravel for Rust service provider registering `OidcConfig` and `OidcClient`.

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel_rust_oidc_core::{OidcClient, OidcClientConfig};

use crate::config::OidcConfig;

/// Service provider that discovers [`OidcConfig`] from the environment and registers a singleton
/// [`OidcClient`] in the Laravel container.
///
/// PHP equivalent: `SocialiteProviders\OIDC\OIDCExtendSocialite` in
/// `kovah/laravel-socialite-oidc`.
///
/// ```ignore
/// use laravel::foundation::Application;
/// use laravel_rust_oidc::OidcServiceProvider;
///
/// Application::configure().with_providers(|providers| {
///     providers.add(OidcServiceProvider::new());
/// });
/// ```
#[derive(Debug, Default, Clone)]
pub struct OidcServiceProvider {
    config_override: Option<OidcClientConfig>,
}

impl OidcServiceProvider {
    /// Creates a service provider that configures [`OidcClient`] from [`OidcConfig`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the client configuration explicitly (useful in tests or multi-tenant setups).
    #[must_use]
    pub fn with_config(mut self, config: OidcClientConfig) -> Self {
        self.config_override = Some(config);
        self
    }
}

impl ServiceProvider for OidcServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let override_cfg = self.config_override.clone();
        app.singleton(move |container: Container| {
            let override_cfg = override_cfg.clone();
            async move {
                let client_cfg = match override_cfg {
                    Some(cfg) => cfg,
                    None => container
                        .config()
                        .section::<OidcConfig>()
                        .to_client_config()
                        .map_err(|err| laravel::Error::msg(err.to_string()))?,
                };
                OidcClient::new(client_cfg).map_err(|err| laravel::Error::msg(err.to_string()))
            }
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        if let Some(ref cfg) = self.config_override {
            cfg.validate()
                .map_err(|err| laravel::Error::msg(err.to_string()))?;
        } else {
            let section = app.config().section::<OidcConfig>();
            if section.is_configured() {
                section
                    .to_client_config()
                    .map_err(|err| laravel::Error::msg(err.to_string()))?;
            }
        }
        Ok(())
    }
}
