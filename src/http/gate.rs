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
        let host = match headers.get(header::HOST) {
            // A Host header that is present but unreadable is refused, never
            // replaced by the request target's authority.
            Some(h) => h.to_str().map_err(|_| "malformed Host header")?.to_string(),
            None => uri.authority().map(|a| a.to_string()).ok_or("missing Host header")?,
        };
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
            // Off loopback the server speaks TLS itself, so a remote proxy
            // must pass TLS through and cannot add X-Forwarded-For: a remote
            // peer's header was written by the client and is ignored. A
            // loopback peer that forwards is a local proxy we were not told
            // about; its address is shared by everyone behind it, so there
            // is no reliable client address.
            if peer.is_loopback() || peer.to_canonical().is_loopback() {
                return forwarded.is_empty().then_some(peer);
            }
            return Some(peer);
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
pub fn split_authority(s: &str) -> Option<(String, Option<u16>)> {
    let s = s.trim();
    if s.is_empty() || s.bytes().any(|b| b"/?#@ \t\\".contains(&b) || b.is_ascii_control()) {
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
        Some(("", _)) => None,
        Some((h, p)) => Some((h.to_ascii_lowercase(), Some(p.parse().ok()?))),
        None => Some((s.to_ascii_lowercase(), None)),
    }
}

/// `scheme://host[:port]` with the default port dropped, lowercased.
pub fn normalize_origin(s: &str) -> Option<String> {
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
    last: Mutex<Option<(Instant, bool)>>,
    /// Held while one request asks VinylDNS; others reuse the last answer.
    asking: tokio::sync::Mutex<()>,
}

impl Readiness {
    fn cached(&self, max_age: Duration) -> Option<bool> {
        let last = *self.last.lock().unwrap_or_else(|e| e.into_inner());
        last.filter(|(at, _)| at.elapsed() < max_age).map(|(_, ok)| ok)
    }

    async fn ready(&self) -> bool {
        if let Some(ok) = self.cached(READY_CACHE) {
            return ok;
        }
        // While another request is asking, answer with the last result, even
        // if stale, rather than queue behind a slow VinylDNS.
        let _asking = match self.asking.try_lock() {
            Ok(guard) => guard,
            Err(_) => match self.cached(Duration::MAX) {
                Some(ok) => return ok,
                None => self.asking.lock().await,
            },
        };
        if let Some(ok) = self.cached(READY_CACHE) {
            return ok;
        }
        let ok = matches!(self.client.status_unsigned().await, Ok(s) if s.is_success());
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), ok));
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
    /// When the unlisted-proxy warning was last logged.
    proxy_warning: Mutex<Option<Instant>>,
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
            proxy_warning: Mutex::new(None),
            readiness: Readiness {
                client,
                last: Mutex::new(None),
                asking: tokio::sync::Mutex::new(()),
            },
        }
    }

    /// A remote peer sent X-Forwarded-For without being a trusted proxy: most
    /// likely a TLS-bridging proxy that should be in TRUSTED_PROXIES (else
    /// all its users share one client address). Logged at most once a minute.
    fn warn_unlisted_proxy(&self, peer: IpAddr) {
        let mut last = self.proxy_warning.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
            *last = Some(Instant::now());
            tracing::warn!(
                %peer,
                "ignoring X-Forwarded-For from a peer not in VINYLDNS_MCP_HTTP_TRUSTED_PROXIES; \
                 if it is your proxy, list it there (logged once a minute)"
            );
        }
    }

    /// Whether connections from `peer` carry many users (a local or trusted
    /// proxy), so they get no per-client connection share.
    pub fn is_shared_peer(&self, peer: IpAddr) -> bool {
        peer.to_canonical().is_loopback() || self.rules.trusted_proxies.iter().any(|c| c.contains(peer))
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
        if ip == Some(peer.ip()) && parts.headers.contains_key("x-forwarded-for") && !self.is_shared_peer(peer.ip()) {
            self.warn_unlisted_proxy(peer.ip());
        }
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

/// Open connections, in total and per client address, for the connection caps.
#[derive(Debug, Default)]
pub struct Connections {
    inner: Mutex<ConnectionsInner>,
}

#[derive(Debug, Default)]
struct ConnectionsInner {
    total: usize,
    per_client: std::collections::HashMap<IpAddr, usize>,
    last_warning: Option<Instant>,
}

/// Why a connection was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionRefusal {
    Total,
    PerClient,
}

impl Connections {
    /// Admits a connection from `peer`, unless the total or that client's
    /// share is used up. `shared` peers (local or trusted proxies, which carry
    /// many users) have no per-client share.
    pub fn try_open(
        self: &Arc<Self>,
        peer: IpAddr,
        shared: bool,
        max_total: usize,
        max_per_client: usize,
    ) -> Result<ConnectionGuard, ConnectionRefusal> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.total >= max_total {
            return Err(ConnectionRefusal::Total);
        }
        let key = (!shared).then(|| super::limits::client_key(peer));
        if let Some(key) = key {
            let n = inner.per_client.entry(key).or_insert(0);
            if *n >= max_per_client {
                return Err(ConnectionRefusal::PerClient);
            }
            *n += 1;
        }
        inner.total += 1;
        Ok(ConnectionGuard {
            connections: Arc::clone(self),
            key,
        })
    }

    pub fn open(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).total
    }

    /// Whether to log a refusal as a warning: at most once a minute, so a
    /// flood of connections cannot flood the log.
    pub fn should_warn(&self) -> bool {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let due = inner
            .last_warning
            .is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
        if due {
            inner.last_warning = Some(Instant::now());
        }
        due
    }
}

pub struct ConnectionGuard {
    connections: Arc<Connections>,
    key: Option<IpAddr>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let mut inner = self.connections.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.total -= 1;
        if let Some(key) = self.key
            && let Some(n) = inner.per_client.get_mut(&key)
        {
            *n -= 1;
            if *n == 0 {
                inner.per_client.remove(&key);
            }
        }
    }
}

/// Requests in progress on one connection (a response counts until its
/// body ends) and when the connection last made progress (a request ended or
/// a body frame was produced), for the idle timeout.
#[derive(Debug)]
pub struct Activity {
    in_flight: std::sync::atomic::AtomicUsize,
    last: Mutex<tokio::time::Instant>,
}

impl Default for Activity {
    fn default() -> Self {
        Self {
            in_flight: Default::default(),
            last: Mutex::new(tokio::time::Instant::now()),
        }
    }
}

pub struct ActiveRequest(Arc<Activity>);

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.0.touch();
        self.0.in_flight.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Activity {
    pub fn start(self: &Arc<Self>) -> ActiveRequest {
        self.in_flight.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        ActiveRequest(Arc::clone(self))
    }

    fn touch(&self) {
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = tokio::time::Instant::now();
    }

    /// Completes once nothing has been in progress for `idle`, or requests
    /// are in progress but none has produced anything for `stalled` (a
    /// client that never reads, or never opens its HTTP/2 flow-control
    /// window). Event streams send a keep-alive every 15 s, so a healthy
    /// stream never looks stalled.
    pub async fn idle(&self, idle: Duration, stalled: Duration) {
        loop {
            let busy = self.in_flight.load(std::sync::atomic::Ordering::SeqCst) > 0;
            let limit = if busy { stalled } else { idle };
            let quiet = self.last.lock().unwrap_or_else(|e| e.into_inner()).elapsed();
            if quiet >= limit {
                return;
            }
            // Re-check at least every `idle`, since `busy` can change.
            tokio::time::sleep((limit - quiet).min(idle).max(Duration::from_millis(100))).await;
        }
    }
}

/// A response body that holds an [`ActiveRequest`] until it ends or is
/// dropped, and records progress for each frame. Size hints pass through, so
/// fixed-size responses keep their Content-Length.
struct Tracked {
    inner: Body,
    guard: ActiveRequest,
}

impl http_body::Body for Tracked {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Infallible>>> {
        let polled = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if let std::task::Poll::Ready(Some(_)) = &polled {
            self.guard.0.touch();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

/// Keeps `guard` alive until the response body has been sent or dropped.
pub fn hold_until_sent(response: Response<Body>, guard: ActiveRequest) -> Response<Body> {
    let (parts, inner) = response.into_parts();
    Response::from_parts(parts, BodyExt::boxed(Tracked { inner, guard }))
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
        // A remote peer cannot have a proxy in front (TLS is end to end):
        // its own X-Forwarded-For is ignored, so it cannot dodge the limit.
        assert_eq!(
            direct.client_ip(peer, &h(&[("x-forwarded-for", "192.0.2.1")])),
            Some(peer)
        );
        // An unexpected local proxy: no per-address bucket rather than a shared one.
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(direct.client_ip(local, &h(&[("x-forwarded-for", "192.0.2.1")])), None);
        assert_eq!(direct.client_ip(local, &HeaderMap::new()), Some(local));
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(direct.client_ip(mapped, &h(&[("x-forwarded-for", "192.0.2.1")])), None);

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
    fn authority_parsing() {
        assert_eq!(
            split_authority("Example.com:8443"),
            Some(("example.com".into(), Some(8443)))
        );
        assert_eq!(split_authority("[::1]:80"), Some(("::1".into(), Some(80))));
        assert_eq!(split_authority("::1"), Some(("::1".into(), None)));
        for bad in ["", "[::1", "host:", ":80", "h:abc", "x/path", "a@b", "a b", "[::1]x"] {
            assert_eq!(split_authority(bad), None, "{bad:?}");
        }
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
        assert_eq!(normalize_origin("https://example.com/path"), None);
    }

    #[test]
    fn unreadable_host_is_refused() {
        let r = rules(&["localhost"], &[], &[]);
        let mut m = HeaderMap::new();
        m.insert(header::HOST, HeaderValue::from_bytes(b"local\xffhost").unwrap());
        let absolute: http::Uri = "http://localhost/healthz".parse().unwrap();
        assert_eq!(r.check(&absolute, &m), Err("malformed Host header"));
    }

    #[tokio::test]
    async fn rejection_bodies_are_byte_identical() {
        use super::super::keys::FailClass::*;
        let mut bodies = Vec::new();
        for c in [Bearer, Missing, Duplicate, Malformed, NotAllowed, Rejected] {
            let body = reject(AuthReject::Invalid(c))
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes();
            bodies.push(body);
        }
        assert!(bodies.iter().all(|b| b == &bodies[0]));
        assert_eq!(&bodies[0][..], INVALID_CREDENTIALS.as_bytes());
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
    fn connection_caps() {
        let c = Arc::new(Connections::default());
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let g1 = c.try_open(a, false, 3, 2).unwrap();
        let _g2 = c.try_open(a, false, 3, 2).unwrap();
        assert_eq!(c.try_open(a, false, 3, 2).err(), Some(ConnectionRefusal::PerClient));
        // A shared peer (local or trusted proxy) has no per-client share.
        let _g3 = c.try_open(b, true, 3, 2).unwrap();
        assert_eq!(c.try_open(b, false, 3, 2).err(), Some(ConnectionRefusal::Total));
        drop(g1);
        assert_eq!(c.open(), 2);
        assert!(c.try_open(a, false, 3, 2).is_ok());
        assert!(c.should_warn());
        assert!(!c.should_warn());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_waits_for_quiet_and_for_streams_to_end() {
        let a = Arc::new(Activity::default());
        let idle = Duration::from_secs(60);
        let stalled = Duration::from_secs(600);
        let req = a.start();
        // Busy and making progress: not idle.
        for _ in 0..5 {
            assert!(
                tokio::time::timeout(Duration::from_secs(120), a.idle(idle, stalled))
                    .await
                    .is_err()
            );
            a.touch();
        }
        // Busy without progress: stalled, so treated as idle.
        let t0 = tokio::time::Instant::now();
        a.idle(idle, stalled).await;
        assert!(t0.elapsed() >= stalled - Duration::from_secs(1));
        drop(req);
        let t0 = tokio::time::Instant::now();
        a.idle(Duration::from_millis(200), stalled).await;
        assert!(t0.elapsed() >= Duration::from_millis(200));
    }

    #[tokio::test]
    async fn tracked_bodies_keep_their_length_and_release_the_guard() {
        let a = Arc::new(Activity::default());
        let response = text(StatusCode::OK, "hello");
        let tracked = hold_until_sent(response, a.start());
        assert_eq!(http_body::Body::size_hint(tracked.body()).exact(), Some(5));
        assert_eq!(a.in_flight.load(std::sync::atomic::Ordering::SeqCst), 1);
        let body = tracked.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"hello");
        assert_eq!(a.in_flight.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}
