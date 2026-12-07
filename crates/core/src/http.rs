//! Outbound HTTP transport abstraction, URL safety checks, and pure-Rust `reqwest`/`rustls` client.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, RootCertStore};
use url::Url;
use zeroize::Zeroize;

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

/// Header names whose values are credentials and are redacted in [`fmt::Debug`] output.
const SENSITIVE_HEADERS: [&str; 4] = ["authorization", "proxy-authorization", "cookie", "set-cookie"];

fn redacted_headers(headers: &[(String, String)]) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|(name, value)| {
            let shown = if SENSITIVE_HEADERS.iter().any(|h| name.eq_ignore_ascii_case(h)) {
                "[REDACTED]"
            } else {
                value.as_str()
            };
            (name.as_str(), shown)
        })
        .collect()
}

/// Outbound HTTP request sent by [`crate::OidcClient`].
///
/// Token requests carry the client secret, authorization code and PKCE verifier in `headers` and
/// `body`, and UserInfo requests carry the access token. [`fmt::Debug`] therefore redacts
/// credential headers and the body, and header values and the body are zeroized on drop, so a
/// custom [`HttpTransport`] that logs requests with `{:?}` does not leak them.
///
/// ```
/// use laravel_rust_oidc_core::{HttpMethod, HttpRequest};
///
/// let request = HttpRequest {
///     method: HttpMethod::Post,
///     url: url::Url::parse("https://idp.example.com/token").unwrap(),
///     headers: vec![("Authorization".to_owned(), "Basic c2VjcmV0".to_owned())],
///     body: Some(b"client_secret=top-secret".to_vec()),
/// };
/// let debug = format!("{request:?}");
/// assert!(!debug.contains("c2VjcmV0") && !debug.contains("top-secret"));
/// ```
#[derive(Clone)]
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

/// Formats a URL for diagnostics without embedded credentials, query strings, or fragments.
pub(crate) fn sanitize_url_for_diagnostics(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(port) => format!("{}://{host}:{port}{}", url.scheme(), url.path()),
        None => format!("{}://{host}{}", url.scheme(), url.path()),
    }
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("method", &self.method)
            .field("url", &sanitize_url_for_diagnostics(&self.url))
            .field("headers", &redacted_headers(&self.headers))
            .field("body_len", &self.body.as_ref().map(Vec::len))
            .finish()
    }
}

impl Drop for HttpRequest {
    fn drop(&mut self) {
        for (_, value) in &mut self.headers {
            value.zeroize();
        }
        self.body.zeroize();
    }
}

/// HTTP response returned by an [`HttpTransport`].
///
/// A token endpoint response body holds the access, refresh and ID tokens, so [`fmt::Debug`]
/// shows only the body length and the body is zeroized on drop.
#[derive(Clone)]
pub struct HttpResponse {
    /// HTTP status code (for example `200`).
    pub status: u16,
    /// Response headers as `(lowercase_name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("status", &self.status)
            .field("headers", &redacted_headers(&self.headers))
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl Drop for HttpResponse {
    fn drop(&mut self) {
        self.body.zeroize();
    }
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
/// Enforces `https://` on every outgoing request by default (unless
/// [`Self::with_insecure_http_for_testing`] is opted into for local tests). Redirects are disabled
/// (`reqwest::redirect::Policy::none()`) so client credentials and bearer tokens are never
/// forwarded automatically across origins. Responses are read incrementally and rejected if they
/// exceed `max_response_bytes`.
#[derive(Clone, Debug)]
pub struct ReqwestTransport {
    client: reqwest::Client,
    max_response_bytes: usize,
    allow_insecure_http: bool,
}

impl ReqwestTransport {
    /// Creates a new `ReqwestTransport` with the default 15-second timeout, 1 MiB response cap,
    /// and strict HTTPS enforcement.
    pub fn new() -> Result<Self> {
        Self::with_limits(DEFAULT_HTTP_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES)
    }

    /// Creates a new `ReqwestTransport` with explicit timeout and response-size limits and strict
    /// HTTPS enforcement.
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
            allow_insecure_http: false,
        })
    }

    /// Explicitly opts in to plain `http://` endpoints for local mock tests.
    #[must_use]
    pub const fn with_insecure_http_for_testing(mut self, allow: bool) -> Self {
        self.allow_insecure_http = allow;
        self
    }
}

impl HttpTransport for ReqwestTransport {
    fn send<'a>(&'a self, mut request: HttpRequest) -> HttpFuture<'a> {
        Box::pin(async move {
            validate_endpoint_url(request.url.as_str(), self.allow_insecure_http)?;

            let mut builder = match request.method {
                HttpMethod::Get => self.client.get(request.url.clone()),
                HttpMethod::Post => self.client.post(request.url.clone()),
            };

            for (name, value) in &request.headers {
                builder = builder.header(name.as_str(), value.as_str());
            }

            if let Some(body) = request.body.take() {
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

            let headers: Vec<(String, String)> = response
                .headers()
                .iter()
                .filter_map(|(k, v)| {
                    v.to_str()
                        .ok()
                        .map(|val| (k.as_str().to_ascii_lowercase(), val.to_owned()))
                })
                .collect();

            // Build the response first so the partial body is zeroized on every early return.
            let mut out = HttpResponse {
                status,
                headers,
                body: Vec::new(),
            };
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|err| OidcError::Http(err.to_string()))?
            {
                if out.body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                    return Err(OidcError::ResponseTooLarge {
                        limit: self.max_response_bytes,
                    });
                }
                out.body.extend_from_slice(&chunk);
            }

            Ok(out)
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
        Url::parse(trimmed).map_err(|err| OidcError::UnsafeUrl(format!("invalid endpoint URL: {err}")))?;

    let safe_target = sanitize_url_for_diagnostics(&url);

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
            "OIDC endpoint `{safe_target}` must use https://"
        )));
    }

    if url.host().is_none() {
        return Err(OidcError::UnsafeUrl("OIDC endpoint is missing a host".to_owned()));
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(OidcError::UnsafeUrl(format!(
            "OIDC endpoint `{safe_target}` must not contain embedded credentials"
        )));
    }

    if url.fragment().is_some() {
        return Err(OidcError::UnsafeUrl(format!(
            "OIDC endpoint `{safe_target}` must not contain a URL fragment"
        )));
    }

    Ok(url)
}
