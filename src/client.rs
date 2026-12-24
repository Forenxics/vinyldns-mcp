//! Minimal signed HTTP client for the VinylDNS REST API.

use std::sync::Arc;

use reqwest::{Method, StatusCode};
use serde_json::Value;
use thiserror::Error;
use url::Url;

use crate::config::Config;
use crate::signer::{Signer, encode_component};

/// Query parameters; `None` values are omitted.
pub type Query<'a> = [(&'a str, Option<String>)];

#[derive(Debug, Error)]
pub enum ApiError {
    /// VinylDNS answered with a non-success status.
    #[error("VinylDNS returned HTTP {status}: {message}")]
    Status { status: StatusCode, message: String },
    /// The request never got a response (DNS, TLS, timeout, ...).
    #[error("could not reach VinylDNS: {0}")]
    Transport(#[from] reqwest::Error),
    /// The client has no credentials, so nothing is sent. A shared server's
    /// template client is like this; each request gets the caller's own.
    #[error("no VinylDNS credentials for this request")]
    Unauthenticated,
}

impl ApiError {
    pub fn status(&self) -> Option<StatusCode> {
        match self {
            Self::Status { status, .. } => Some(*status),
            Self::Transport(_) | Self::Unauthenticated => None,
        }
    }

    /// A short hint for the model on how to recover from common failures.
    pub fn hint(&self) -> Option<&'static str> {
        match self.status()?.as_u16() {
            401 => Some(
                "The access key / secret key were rejected. Check VINYLDNS_ACCESS_KEY and VINYLDNS_SECRET_KEY (stdio), or the X-VinylDNS-Access-Key and X-VinylDNS-Secret-Key headers (HTTP).",
            ),
            403 => Some(
                "VinylDNS refused the action: either the user lacks permission (zone admin group, ACL rule, or support/super user role), or it is not allowed right now (e.g. a sync shortly after the last one). The message says which.",
            ),
            404 => Some(
                "The referenced zone, record set, group or batch change does not exist or is not visible to this user.",
            ),
            409 => Some(
                "A conflicting resource exists (e.g. a record set with the same name and type) or a change is already in progress.",
            ),
            422 => Some("VinylDNS rejected the input as invalid; read the message and fix the request."),
            _ => None,
        }
    }
}

/// Whether the client follows HTTP redirects from VinylDNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redirects {
    /// reqwest's default (up to 10). stdio keeps this for now (task 54).
    Follow,
    /// A 3xx answer is returned as an error. The HTTP transport uses this.
    Refuse,
}

/// Called when VinylDNS reports an authentication failure (see
/// [`is_auth_failure`]), so a shared server can stop trusting the
/// credentials that were used.
#[derive(Clone)]
pub struct AuthFailureHook(Arc<dyn Fn() + Send + Sync>);

impl AuthFailureHook {
    pub fn new(f: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }
}

impl std::fmt::Debug for AuthFailureHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AuthFailureHook")
    }
}

#[derive(Debug, Clone)]
pub struct VinylDnsClient {
    http: reqwest::Client,
    base: Url,
    /// `None`: an unauthenticated template client that refuses to send.
    signer: Option<Signer>,
    on_auth_failure: Option<AuthFailureHook>,
}

impl VinylDnsClient {
    /// A client signing with the configured keys (stdio), following
    /// redirects. Without configured keys (HTTP mode) it has no credentials
    /// and refuses redirects.
    pub fn new(config: &Config) -> Result<Self, reqwest::Error> {
        match (&config.access_key, &config.secret_key) {
            (Some(access), Some(secret)) => {
                let signer = Signer::new(access, secret, &config.signing_region, &config.signing_service);
                Self::build(config, Redirects::Follow, Some(signer))
            }
            _ => Self::build(config, Redirects::Refuse, None),
        }
    }

    /// A signer for other credentials with this configuration's scope.
    pub fn signer_for(config: &Config, access_key: &str, secret_key: &str) -> Signer {
        Signer::new(access_key, secret_key, &config.signing_region, &config.signing_service)
    }

    /// A client with an explicit redirect setting and, optionally, no
    /// credentials (every call then fails with [`ApiError::Unauthenticated`]).
    pub fn build(config: &Config, redirects: Redirects, signer: Option<Signer>) -> Result<Self, reqwest::Error> {
        let mut builder = reqwest::Client::builder()
            .timeout(config.http_timeout)
            .user_agent(concat!("vinyldns-mcp/", env!("CARGO_PKG_VERSION")));
        if redirects == Redirects::Refuse {
            builder = builder.redirect(reqwest::redirect::Policy::none());
        }
        Ok(Self {
            http: builder.build()?,
            base: config.api_url.clone(),
            signer,
            on_auth_failure: None,
        })
    }

    /// The same client (connection pool, base URL, redirect setting) signing
    /// with other credentials.
    pub fn with_signer(&self, signer: Signer) -> Self {
        Self {
            http: self.http.clone(),
            base: self.base.clone(),
            signer: Some(signer),
            on_auth_failure: None,
        }
    }

    /// Runs `hook` whenever VinylDNS reports an authentication failure.
    pub fn with_auth_failure_hook(mut self, hook: AuthFailureHook) -> Self {
        self.on_auth_failure = Some(hook);
        self
    }

    /// Unsigned `GET /status`, for readiness checks: the HTTP status, or the
    /// transport error. The endpoint needs no credentials.
    pub async fn status_unsigned(&self) -> Result<StatusCode, ApiError> {
        let resp = self.http.get(self.url("status", &[])).send().await?;
        Ok(resp.status())
    }

    pub async fn get(&self, path: &str, query: &Query<'_>) -> Result<Value, ApiError> {
        self.send(Method::GET, path, query, None).await
    }

    pub async fn post(&self, path: &str, query: &Query<'_>, body: Option<&Value>) -> Result<Value, ApiError> {
        self.send(Method::POST, path, query, body).await
    }

    pub async fn put(&self, path: &str, body: &Value) -> Result<Value, ApiError> {
        self.send(Method::PUT, path, &[], Some(body)).await
    }

    /// DELETE; most endpoints take no body, but zone ACL rule removal does.
    pub async fn delete(&self, path: &str, body: Option<&Value>) -> Result<Value, ApiError> {
        self.send(Method::DELETE, path, &[], body).await
    }

    /// Builds the full request URL. Path segments supplied by callers must
    /// already be encoded with [`segment`].
    pub fn url(&self, path: &str, query: &Query<'_>) -> Url {
        let mut url = self.base.clone();
        let joined = format!(
            "{}/{}",
            self.base.path().trim_end_matches('/'),
            path.trim_start_matches('/')
        );
        url.set_path(&joined);
        let qs = query
            .iter()
            .filter_map(|(k, v)| {
                v.as_ref()
                    .map(|v| format!("{}={}", encode_component(k), encode_component(v)))
            })
            .collect::<Vec<_>>()
            .join("&");
        url.set_query(if qs.is_empty() { None } else { Some(&qs) });
        url
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        query: &Query<'_>,
        body: Option<&Value>,
    ) -> Result<Value, ApiError> {
        let signer = self.signer.as_ref().ok_or(ApiError::Unauthenticated)?;
        let url = self.url(path, query);
        let body_bytes = match body {
            Some(b) => serde_json::to_vec(b).expect("serde_json::Value always serializes"),
            None => Vec::new(),
        };
        let signed = signer.sign(method.as_str(), &url, &body_bytes, std::time::SystemTime::now());

        tracing::debug!(%method, %url, "calling VinylDNS");
        let mut req = self
            .http
            .request(method, url)
            .header("Authorization", signed.authorization)
            .header("X-Amz-Date", signed.x_amz_date)
            .header("Accept", "application/json");
        if body.is_some() {
            req = req.header("Content-Type", "application/json").body(body_bytes);
        }

        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await?;

        if is_auth_failure(status, &text)
            && let Some(hook) = &self.on_auth_failure
        {
            (hook.0)();
        }
        if !status.is_success() {
            return Err(ApiError::Status {
                status,
                message: error_message(&text),
            });
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }
}

/// Whether VinylDNS refused the credentials themselves, as opposed to the
/// action. VinylDNS answers 401 for every authentication failure and 403 for a
/// locked account, both with a body starting `Authentication Failed`; other
/// 403s are permission denials and say nothing about the credentials.
pub fn is_auth_failure(status: StatusCode, body: &str) -> bool {
    status == StatusCode::UNAUTHORIZED
        || (status == StatusCode::FORBIDDEN && body.trim_start().starts_with("Authentication Failed"))
}

/// Percent-encodes a value for use as one URL path segment.
pub fn segment(s: &str) -> String {
    encode_component(s)
}

/// VinylDNS errors are either plain text or `{"errors": [...]}`.
fn error_message(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return "(empty response body)".into();
    }
    if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(trimmed)
        && let Some(Value::Array(errors)) = obj.get("errors")
    {
        let msgs: Vec<String> = errors
            .iter()
            .map(|e| e.as_str().map(str::to_string).unwrap_or_else(|| e.to_string()))
            .collect();
        if !msgs.is_empty() {
            return msgs.join("; ");
        }
    }
    trimmed.chars().take(4000).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_authentication_failures_count() {
        use reqwest::StatusCode as S;
        assert!(is_auth_failure(S::UNAUTHORIZED, ""));
        assert!(is_auth_failure(S::FORBIDDEN, "Authentication Failed: account locked"));
        assert!(is_auth_failure(S::FORBIDDEN, "  Authentication Failed"));
        assert!(!is_auth_failure(S::FORBIDDEN, "User does not have access to zone"));
        assert!(!is_auth_failure(S::FORBIDDEN, ""));
        assert!(!is_auth_failure(S::NOT_FOUND, "Authentication Failed"));
    }

    #[test]
    fn extracts_error_lists() {
        assert_eq!(error_message(r#"{"errors":["a","b"]}"#), "a; b");
        assert_eq!(error_message("Zone not found"), "Zone not found");
        assert_eq!(error_message("  "), "(empty response body)");
    }

    fn config(url: &str) -> Config {
        let vars = [
            ("VINYLDNS_API_URL", url),
            ("VINYLDNS_ACCESS_KEY", "ak"),
            ("VINYLDNS_SECRET_KEY", "sk"),
        ];
        Config::from_lookup(|k| vars.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string())).unwrap()
    }

    #[tokio::test]
    async fn unauthenticated_clients_send_nothing() {
        // Port 9 (discard) on loopback: a request that went out would fail
        // with a transport error, not Unauthenticated.
        let cfg = config("http://127.0.0.1:9");
        let client = VinylDnsClient::build(&cfg, Redirects::Refuse, None).unwrap();
        assert!(matches!(
            client.get("status", &[]).await,
            Err(ApiError::Unauthenticated)
        ));
        let signed = client.with_signer(Signer::new("ak2", "sk2", "us-east-1", "VinylDNS"));
        assert!(matches!(signed.get("status", &[]).await, Err(ApiError::Transport(_))));
    }

    #[tokio::test]
    async fn refused_redirects_are_errors_and_are_not_followed() {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(path("/status"))
            .respond_with(ResponseTemplate::new(302).insert_header("Location", format!("{}/elsewhere", server.uri())))
            .mount(&server)
            .await;
        Mock::given(path("/elsewhere"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .expect(0)
            .mount(&server)
            .await;
        let cfg = config(&server.uri());
        let signer = Signer::new("ak", "sk", "us-east-1", "VinylDNS");
        let refusing = VinylDnsClient::build(&cfg, Redirects::Refuse, Some(signer)).unwrap();
        let err = refusing.get("status", &[]).await.unwrap_err();
        assert_eq!(err.status().map(|s| s.as_u16()), Some(302));
    }

    #[test]
    fn segment_encodes_reserved_characters() {
        assert_eq!(segment("ok.zone."), "ok.zone.");
        assert_eq!(segment("a/b c"), "a%2Fb%20c");
    }
}
