//! The gate in front of rmcp: routing, Host/Origin checks, authentication,
//! per-caller rate limits and session ownership (design §1.3, §1.6, §2).

use std::cell::Cell;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures_util::StreamExt;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, BodyStream, Full, StreamBody, combinators::BoxBody};
use rmcp::transport::streamable_http_server::StreamableHttpService;

use super::handler::HttpServer;
use super::keys::{AuthReject, Caller, CredentialResolver, KeysResolver};
use super::limits::RequestRates;
use super::sessions::{BoundedSessionManager, GATE, GateContext, SessionRegistry};
use crate::client::VinylDnsClient;
use crate::config::HttpConfig;
use crate::dns_policy::Cidr;

pub type Body = BoxBody<Bytes, Infallible>;

/// The generic body of every 401.
pub const INVALID_CREDENTIALS: &str = r#"{"error":"invalid VinylDNS credentials"}"#;
/// Longest life of a standalone (GET) event stream.
pub const STREAM_MAX_LIFE: Duration = Duration::from_secs(3600);
/// How often a standalone stream checks that its caller is still trusted.
const STREAM_CHECK: Duration = Duration::from_secs(5);
/// How long a readiness answer is reused.
const READY_CACHE: Duration = Duration::from_secs(5);

/// Host and Origin rules (§1.6).
#[derive(Debug, Clone)]
pub struct OriginRules {
    allowed_hosts: Vec<(String, Option<u16>)>,
    allowed_origins: Vec<String>,
    trusted_proxies: Vec<Cidr>,
}

impl OriginRules {
    pub fn new(http: &HttpConfig) -> Self {
        Self {
            allowed_hosts: http.allowed_hosts.iter().filter_map(|h| split_authority(h)).collect(),
            allowed_origins: http
                .allowed_origins
                .iter()
                .filter_map(|o| normalize_origin(o))
                .collect(),
            trusted_proxies: http.trusted_proxies.clone(),
        }
    }

    /// The reason a request is refused, if it is.
    pub fn check(&self, uri: &http::Uri, headers: &HeaderMap) -> Result<(), &'static str> {
        let host = headers
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_string)
            .or_else(|| uri.authority().map(|a| a.to_string()))
            .ok_or("missing Host header")?;
        let (host, port) = split_authority(&host).ok_or("malformed Host header")?;
        let host_ok = self
            .allowed_hosts
            .iter()
            .any(|(h, p)| *h == host && p.is_none_or(|p| Some(p) == port));
        if !host_ok {
            return Err("Host header is not allowed");
        }
        if let Some(origin) = headers.get(header::ORIGIN) {
            let origin = origin
                .to_str()
                .ok()
                .and_then(normalize_origin)
                .ok_or("malformed Origin header")?;
            if !self.allowed_origins.contains(&origin) {
                return Err("Origin is not allowed");
            }
        }
        Ok(())
    }

    /// The client address for the failure limiter (§2.4): the TCP peer, or
    /// behind a trusted proxy the right-most untrusted `X-Forwarded-For`
    /// entry. `None` when there is no reliable address.
    pub fn client_ip(&self, peer: IpAddr, headers: &HeaderMap) -> Option<IpAddr> {
        let forwarded: Vec<&str> = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .collect();
        let trusted = |ip: IpAddr| self.trusted_proxies.iter().any(|c| c.contains(ip));
        if !trusted(peer) {
            // A forwarded request from a proxy we were not told about: its
            // address is the proxy's, shared by everyone behind it.
            return forwarded.is_empty().then_some(peer);
        }
        for entry in forwarded.iter().rev() {
            match entry.parse::<IpAddr>() {
                Ok(ip) if trusted(ip) => continue,
                Ok(ip) => return Some(ip),
                Err(_) => return None,
            }
        }
        None
    }
}

/// `host[:port]` → lowercased host without brackets, and the port.
fn split_authority(s: &str) -> Option<(String, Option<u16>)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?.parse().ok()?),
        };
        return Some((host.to_ascii_lowercase(), port));
    }
    match s.rsplit_once(':') {
        // A bare IPv6 address has several colons and no port.
        Some((h, _)) if h.contains(':') => Some((s.to_ascii_lowercase(), None)),
        Some((h, p)) => Some((h.to_ascii_lowercase(), Some(p.parse().ok()?))),
        None => Some((s.to_ascii_lowercase(), None)),
    }
}

/// `scheme://host[:port]` with the default port dropped, lowercased.
fn normalize_origin(s: &str) -> Option<String> {
    let s = s.trim().trim_end_matches('/').to_ascii_lowercase();
    if s == "null" {
        return Some(s);
    }
    let (scheme, rest) = s.split_once("://")?;
    let (host, port) = split_authority(rest)?;
    let default = match scheme {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    Some(match port {
        Some(p) if p != default => format!("{scheme}://{host}:{p}"),
        _ => format!("{scheme}://{host}"),
    })
}

pub fn text(status: StatusCode, body: &'static str) -> Response<Body> {
    respond(status, "text/plain; charset=utf-8", body)
}

fn json(status: StatusCode, body: &'static str) -> Response<Body> {
    respond(status, "application/json", body)
}

fn respond(status: StatusCode, content_type: &'static str, body: &'static str) -> Response<Body> {
    let mut r = Response::new(Full::new(Bytes::from_static(body.as_bytes())).boxed());
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

fn retry_after(mut r: Response<Body>, wait: Duration) -> Response<Body> {
    let secs = wait.as_secs_f64().ceil().max(1.0) as u64;
    r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(secs));
    r
}

fn reject(r: AuthReject) -> Response<Body> {
    match r {
        AuthReject::Mixed => json(
            StatusCode::BAD_REQUEST,
            r#"{"error":"send either a Bearer token or X-VinylDNS-* headers, not both"}"#,
        ),
        // Deliberately the same for every reason, and without WWW-Authenticate.
        AuthReject::Invalid(_) => json(StatusCode::UNAUTHORIZED, INVALID_CREDENTIALS),
        AuthReject::TooMany(wait) => retry_after(
            json(StatusCode::TOO_MANY_REQUESTS, r#"{"error":"too many failed attempts"}"#),
            wait,
        ),
        AuthReject::Unavailable(wait) => retry_after(
            json(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"credentials cannot be checked right now"}"#,
            ),
            wait,
        ),
    }
}

fn sessions_full() -> Response<Body> {
    retry_after(
        json(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"too many open sessions; close one or try again later"}"#,
        ),
        Duration::from_secs(30),
    )
}

/// Readiness: VinylDNS's `GET /status`, cached for a few seconds.
struct Readiness {
    client: VinylDnsClient,
    last: tokio::sync::Mutex<Option<(Instant, bool)>>,
}

impl Readiness {
    async fn ready(&self) -> bool {
        let mut last = self.last.lock().await;
        if let Some((at, ok)) = *last
            && at.elapsed() < READY_CACHE
        {
            return ok;
        }
        let ok = matches!(self.client.status_unsigned().await, Ok(s) if s.is_success());
        *last = Some((Instant::now(), ok));
        ok
    }
}

/// Everything the gate needs, shared by all connections.
pub struct Gate {
    rules: OriginRules,
    resolver: Arc<KeysResolver>,
    rates: RequestRates,
    registry: Arc<SessionRegistry>,
    mcp: StreamableHttpService<HttpServer, BoundedSessionManager>,
    readiness: Readiness,
}

impl Gate {
    pub fn new(
        http: &HttpConfig,
        resolver: Arc<KeysResolver>,
        registry: Arc<SessionRegistry>,
        mcp: StreamableHttpService<HttpServer, BoundedSessionManager>,
        client: VinylDnsClient,
    ) -> Self {
        Self {
            rules: OriginRules::new(http),
            resolver,
            rates: RequestRates::new(http.rate_limit),
            registry,
            mcp,
            readiness: Readiness {
                client,
                last: tokio::sync::Mutex::new(None),
            },
        }
    }

    /// Handles one request. `B` is the body type of the connection.
    pub async fn handle<B>(&self, req: Request<B>, peer: SocketAddr) -> Response<Body>
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: std::fmt::Display,
    {
        if let Err(why) = self.rules.check(req.uri(), req.headers()) {
            tracing::warn!(reason = why, "refused a request by its Host or Origin header");
            return text(StatusCode::FORBIDDEN, "Forbidden");
        }
        match req.uri().path() {
            "/mcp" => self.mcp(req, peer).await,
            "/healthz" if req.method() == Method::GET || req.method() == Method::HEAD => {
                if req.uri().query() == Some("ready") {
                    if self.readiness.ready().await {
                        json(StatusCode::OK, r#"{"status":"ready"}"#)
                    } else {
                        json(StatusCode::SERVICE_UNAVAILABLE, r#"{"status":"vinyldns unavailable"}"#)
                    }
                } else {
                    json(StatusCode::OK, r#"{"status":"ok"}"#)
                }
            }
            "/healthz" => {
                let mut r = text(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
                r.headers_mut()
                    .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
                r
            }
            _ => text(StatusCode::NOT_FOUND, "Not Found"),
        }
    }

    async fn mcp<B>(&self, req: Request<B>, peer: SocketAddr) -> Response<Body>
    where
        B: http_body::Body<Data = Bytes> + Send + 'static,
        B::Error: std::fmt::Display,
    {
        if !matches!(*req.method(), Method::POST | Method::GET | Method::DELETE) {
            let mut r = text(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed");
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, POST, DELETE"));
            return r;
        }
        let (mut parts, body) = req.into_parts();
        let ip = self.rules.client_ip(peer.ip(), &parts.headers);
        let caller = match self.resolver.resolve(&mut parts, ip).await {
            Ok(c) => c,
            Err(r) => return reject(r),
        };
        if let Err(wait) = self.rates.check(&caller.principal, Instant::now()) {
            return retry_after(
                json(StatusCode::TOO_MANY_REQUESTS, r#"{"error":"too many requests"}"#),
                wait,
            );
        }
        if let Some(id) = parts.headers.get("mcp-session-id") {
            // Someone else's session looks exactly like one that does not exist.
            let owned = id
                .to_str()
                .ok()
                .and_then(|id| self.registry.owner(id))
                .is_some_and(|owner| owner == caller.principal);
            if !owned {
                return text(StatusCode::NOT_FOUND, "Not Found: Session not found");
            }
        } else if parts.method == Method::POST
            && !parts.headers.contains_key("mcp-protocol-version")
            && !self.registry.has_room(&caller.principal)
        {
            // Most likely an `initialize`: refuse it here rather than let rmcp
            // log an error. The session manager re-checks, for races and for
            // requests this guess misses.
            return sessions_full();
        }
        let is_get = parts.method == Method::GET;
        let principal = caller.principal.clone();
        parts.extensions.insert::<Caller>(caller);
        let req = Request::from_parts(parts, body);
        let ctx = GateContext {
            principal: principal.clone(),
            sessions_full: Cell::new(false),
        };
        let (response, full) = GATE
            .scope(ctx, async {
                let response = self.mcp.handle(req).await;
                (response, GATE.with(|g| g.sessions_full.get()))
            })
            .await;
        if full {
            return sessions_full();
        }
        if is_get && response.status() == StatusCode::OK {
            return self.limit_stream(response, principal);
        }
        response
    }

    /// Ends a standalone event stream when its caller is no longer trusted,
    /// or after [`STREAM_MAX_LIFE`] (§2.5).
    fn limit_stream(&self, response: Response<Body>, principal: crate::pending::PrincipalId) -> Response<Body> {
        let resolver = Arc::clone(&self.resolver);
        let (parts, body) = response.into_parts();
        let stop = async move {
            let deadline = tokio::time::sleep(STREAM_MAX_LIFE);
            tokio::pin!(deadline);
            let mut check = tokio::time::interval(STREAM_CHECK);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    _ = check.tick() => if !resolver.is_trusted(&principal) { break },
                }
            }
        };
        let frames = BodyStream::new(body).take_until(stop);
        Response::from_parts(parts, BodyExt::boxed(StreamBody::new(frames)))
    }
}

/// Counts open connections, for the connection cap.
#[derive(Debug, Default)]
pub struct ConnectionCount(Mutex<usize>);

impl ConnectionCount {
    pub fn try_open(self: &Arc<Self>, max: usize) -> Option<ConnectionGuard> {
        let mut n = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(ConnectionGuard(Arc::clone(self)))
    }
}

pub struct ConnectionGuard(Arc<ConnectionCount>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut n = self.0.0.lock().unwrap_or_else(|e| e.into_inner());
        *n -= 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(hosts: &[&str], origins: &[&str], proxies: &[&str]) -> OriginRules {
        OriginRules {
            allowed_hosts: hosts.iter().filter_map(|h| split_authority(h)).collect(),
            allowed_origins: origins.iter().filter_map(|o| normalize_origin(o)).collect(),
            trusted_proxies: proxies.iter().map(|p| Cidr::parse(p).unwrap()).collect(),
        }
    }

    fn h(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.append(
                http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        m
    }

    #[test]
    fn host_rules() {
        let r = rules(&["localhost", "127.0.0.1", "::1", "mcp.example.com:8443"], &[], &[]);
        let uri: http::Uri = "/mcp".parse().unwrap();
        for ok in [
            "localhost",
            "LOCALHOST:8765",
            "127.0.0.1:1",
            "[::1]:8765",
            "mcp.example.com:8443",
        ] {
            assert!(r.check(&uri, &h(&[("host", ok)])).is_ok(), "{ok}");
        }
        for bad in [
            "evil.example",
            "mcp.example.com",
            "mcp.example.com:443",
            "localhost:x",
            "",
        ] {
            assert!(r.check(&uri, &h(&[("host", bad)])).is_err(), "{bad}");
        }
        assert!(r.check(&uri, &HeaderMap::new()).is_err());
        // HTTP/2 carries the authority in the URI.
        let h2: http::Uri = "https://localhost:8765/mcp".parse().unwrap();
        assert!(r.check(&h2, &HeaderMap::new()).is_ok());
    }

    #[test]
    fn origin_rules() {
        let uri: http::Uri = "/mcp".parse().unwrap();
        let none = rules(&["localhost"], &[], &[]);
        assert!(
            none.check(&uri, &h(&[("host", "localhost")])).is_ok(),
            "no Origin is fine"
        );
        assert!(
            none.check(&uri, &h(&[("host", "localhost"), ("origin", "http://localhost")]))
                .is_err()
        );
        let some = rules(
            &["localhost"],
            &["https://app.example.com", "http://localhost:3000"],
            &[],
        );
        for ok in [
            "https://app.example.com",
            "https://APP.example.com:443",
            "http://localhost:3000",
        ] {
            assert!(
                some.check(&uri, &h(&[("host", "localhost"), ("origin", ok)])).is_ok(),
                "{ok}"
            );
        }
        for bad in [
            "https://app.example.com:8443",
            "http://app.example.com",
            "null",
            "garbage",
        ] {
            assert!(
                some.check(&uri, &h(&[("host", "localhost"), ("origin", bad)])).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn client_address() {
        let peer: IpAddr = "10.0.0.5".parse().unwrap();
        let direct = rules(&[], &[], &[]);
        assert_eq!(direct.client_ip(peer, &HeaderMap::new()), Some(peer));
        // An unexpected proxy: no per-address bucket rather than a shared one.
        assert_eq!(direct.client_ip(peer, &h(&[("x-forwarded-for", "192.0.2.1")])), None);

        let proxied = rules(&[], &[], &["10.0.0.0/8"]);
        let xff = |v: &str| proxied.client_ip(peer, &h(&[("x-forwarded-for", v)]));
        assert_eq!(xff("192.0.2.1"), Some("192.0.2.1".parse().unwrap()));
        // Right-most untrusted entry: a client cannot spoof by prepending.
        assert_eq!(
            xff("198.51.100.9, 192.0.2.1, 10.0.0.7"),
            Some("192.0.2.1".parse().unwrap())
        );
        assert_eq!(xff("192.0.2.1, junk"), None);
        assert_eq!(xff("10.0.0.7"), None);
        assert_eq!(proxied.client_ip(peer, &HeaderMap::new()), None);
        // Several header lines are one list.
        let two = h(&[("x-forwarded-for", "192.0.2.1"), ("x-forwarded-for", "198.51.100.2")]);
        assert_eq!(proxied.client_ip(peer, &two), Some("198.51.100.2".parse().unwrap()));
    }

    #[test]
    fn origin_normalization() {
        assert_eq!(
            normalize_origin("HTTPS://Example.com:443/").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            normalize_origin("http://[::1]:3000").as_deref(),
            Some("http://[::1]:3000")
        );
        assert_eq!(normalize_origin("ftp://example.com"), None);
        assert_eq!(normalize_origin("example.com"), None);
    }

    #[test]
    fn rejections_are_generic() {
        use super::super::keys::FailClass::*;
        let bodies: Vec<_> = [Bearer, Missing, Duplicate, Malformed, NotAllowed, Rejected]
            .into_iter()
            .map(|c| {
                let r = reject(AuthReject::Invalid(c));
                assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
                assert!(r.headers().get(header::WWW_AUTHENTICATE).is_none());
                r
            })
            .collect();
        assert_eq!(bodies.len(), 6);
        assert_eq!(reject(AuthReject::Mixed).status(), StatusCode::BAD_REQUEST);
        let r = reject(AuthReject::TooMany(Duration::from_millis(1500)));
        assert_eq!(r.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(r.headers()[header::RETRY_AFTER], "2");
    }

    #[test]
    fn connection_cap() {
        let count = Arc::new(ConnectionCount::default());
        let a = count.try_open(2).unwrap();
        let _b = count.try_open(2).unwrap();
        assert!(count.try_open(2).is_none());
        drop(a);
        assert!(count.try_open(2).is_some());
    }
}
