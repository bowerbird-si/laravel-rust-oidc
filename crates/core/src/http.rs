//! Outbound HTTP transport abstraction, URL safety checks, and pure-Rust `reqwest`/`rustls` client.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, RootCertStore};
use url::Url;

use crate::error::{OidcError, Result};

/// Default maximum HTTP response body size (1 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// Default outbound HTTP request timeout (15 seconds).
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// HTTP method for outbound OIDC requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// HTTP GET.
    Get,
    /// HTTP POST.
    Post,
}

/// Outbound HTTP request sent by [`crate::OidcClient`].
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// Request method.
    pub method: HttpMethod,
    /// Target endpoint URL.
    pub url: Url,
    /// Request headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Optional UTF-8 request body (for example `application/x-www-form-urlencoded`).
    pub body: Option<Vec<u8>>,
}

/// HTTP response returned by an [`HttpTransport`].
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// HTTP status code (for example `200`).
    pub status: u16,
    /// Response headers as `(lowercase_name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Returns the first header matching `name` (ASCII case-insensitive).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns the media type portion of `Content-Type`, lowercased and stripped of parameters.
    #[must_use]
    pub fn content_type(&self) -> Option<String> {
        self.header("content-type")
            .map(|value| value.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
    }
}

/// Boxed future returned by [`HttpTransport::send`].
pub type HttpFuture<'a> = Pin<Box<dyn Future<Output = Result<HttpResponse>> + Send + 'a>>;

/// Pluggable HTTP transport for OIDC discovery, JWKS, token exchange, and UserInfo calls.
///
/// Implementing this trait lets callers and tests run the entire OIDC flow offline without
/// touching the network.
pub trait HttpTransport: Send + Sync {
    /// Sends an HTTP request and returns a bounded response.
    fn send<'a>(&'a self, request: HttpRequest) -> HttpFuture<'a>;
}

/// Pure-Rust HTTPS transport built on `reqwest`, `rustls`, `ring`, and `webpki-roots`.
///
/// Redirects are disabled (`reqwest::redirect::Policy::none()`) so client credentials and bearer
/// tokens are never forwarded automatically across origins. Responses are read incrementally and
/// rejected if they exceed `max_response_bytes`.
#[derive(Clone, Debug)]
pub struct ReqwestTransport {
    client: reqwest::Client,
    max_response_bytes: usize,
}

impl ReqwestTransport {
    /// Creates a new `ReqwestTransport` with the default 15-second timeout and 1 MiB response cap.
    pub fn new() -> Result<Self> {
        Self::with_limits(DEFAULT_HTTP_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES)
    }

    /// Creates a new `ReqwestTransport` with explicit timeout and response-size limits.
    pub fn with_limits(timeout: Duration, max_response_bytes: usize) -> Result<Self> {
        if max_response_bytes == 0 {
            return Err(OidcError::Configuration(
                "max_response_bytes must be greater than zero".to_owned(),
            ));
        }

        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        // Pin pure-Rust/ring provider consistently with JWS verification (no OpenSSL/aws-lc-sys).
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| OidcError::Configuration(format!("failed to build TLS config: {err}")))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls_config)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|err| OidcError::Configuration(format!("failed to build HTTP client: {err}")))?;

        Ok(Self {
            client,
            max_response_bytes,
        })
    }
}

impl HttpTransport for ReqwestTransport {
    fn send<'a>(&'a self, request: HttpRequest) -> HttpFuture<'a> {
        Box::pin(async move {
            let mut builder = match request.method {
                HttpMethod::Get => self.client.get(request.url.clone()),
                HttpMethod::Post => self.client.post(request.url.clone()),
            };

            for (name, value) in &request.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }

            if let Some(body) = request.body {
                builder = builder.body(body);
            }

            let mut response = builder
                .send()
                .await
                .map_err(|err| OidcError::Http(err.to_string()))?;

            let status = response.status().as_u16();
            if let Some(content_length) = response.content_length()
                && content_length > self.max_response_bytes as u64
            {
                return Err(OidcError::ResponseTooLarge {
                    limit: self.max_response_bytes,
                });
            }

            let headers = response
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|val| (k.as_str().to_ascii_lowercase(), val.to_owned()))
                })
                .collect();

            let mut body = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|err| OidcError::Http(err.to_string()))?
            {
                if body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                    return Err(OidcError::ResponseTooLarge {
                        limit: self.max_response_bytes,
                    });
                }
                body.extend_from_slice(&chunk);
            }

            Ok(HttpResponse {
                status,
                headers,
                body,
            })
        })
    }
}

/// Validates an OIDC provider endpoint URL.
///
/// Requires `https://` by default (unless `allow_insecure_http` is `true` for local mock testing),
/// a non-empty host, no embedded username or password, and no fragment.
///
/// ```
/// use laravel_rust_oidc_core::http::validate_endpoint_url;
///
/// assert!(validate_endpoint_url("https://idp.example.com/oauth/token", false).is_ok());
/// assert!(validate_endpoint_url("http://idp.example.com/oauth/token", false).is_err());
/// assert!(validate_endpoint_url("http://127.0.0.1:8080/oauth/token", true).is_ok());
/// ```
pub fn validate_endpoint_url(raw: &str, allow_insecure_http: bool) -> Result<Url> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OidcError::UnsafeUrl("endpoint URL must not be empty".to_owned()));
    }
    let url =
        Url::parse(trimmed).map_err(|err| OidcError::UnsafeUrl(format!("invalid URL `{trimmed}`: {err}")))?;

    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => allow_insecure_http,
        other => {
            return Err(OidcError::UnsafeUrl(format!(
                "scheme `{other}` is not permitted for OIDC endpoints"
            )));
        }
    };

    if !scheme_ok {
        return Err(OidcError::UnsafeUrl(format!(
            "OIDC endpoint `{trimmed}` must use https://"
        )));
    }

    if url.host().is_none() {
        return Err(OidcError::UnsafeUrl(format!(
            "OIDC endpoint `{trimmed}` is missing a host"
        )));
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(OidcError::UnsafeUrl(format!(
            "OIDC endpoint `{trimmed}` must not contain embedded credentials"
        )));
    }

    if url.fragment().is_some() {
        return Err(OidcError::UnsafeUrl(format!(
            "OIDC endpoint `{trimmed}` must not contain a URL fragment"
        )));
    }

    Ok(url)
}
