//! End-to-end tests of the HTTP transport (task 22e): the real listener on a
//! loopback port, a wiremock VinylDNS, rmcp's own streamable HTTP client for
//! the protocol paths and raw requests for the edge cases.
//!
//! Test IDs (T-n) refer to design-final.md §8.

mod common;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::TestClient;
use http::{HeaderName, HeaderValue};
use rmcp::model::{CallToolRequestParams, CallToolResult};
use rmcp::service::RunningService;
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use rmcp::{RoleClient, ServiceExt};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use vinyldns_mcp::config::Config;
use wiremock::matchers::{header_regex, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const ZONE: &str = "11111111-2222-3333-4444-555555555555";
const ALICE: (&str, &str) = ("aliceAccessKey", "aliceSecretKey");
const BOB: (&str, &str) = ("bobAccessKey1", "bobSecretKey1");

/// A running HTTP server; stops when dropped.
struct Server {
    base: String,
    stop: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

async fn start(api: &MockServer, extra: &[(&str, &str)]) -> Server {
    let mut env: HashMap<String, String> = [
        ("VINYLDNS_API_URL", api.uri()),
        ("VINYLDNS_MCP_TRANSPORT", "http".into()),
        ("VINYLDNS_HTTP_TIMEOUT_SECS", "5".into()),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    for (k, v) in extra {
        env.insert(k.to_string(), v.to_string());
    }
    let config = Config::from_lookup(|k| env.get(k).cloned()).expect("valid config");
    let prepared = vinyldns_mcp::http::prepare(&config).expect("prepare");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(vinyldns_mcp::http::run(
        listener,
        None,
        prepared.gate,
        prepared.cancel,
        async {
            let _ = stopped.await;
        },
    ));
    Server {
        base,
        stop: Some(stop),
        task: Some(task),
    }
}

/// VinylDNS answering the key probe for everyone, and a zone to plan in.
async fn vinyldns() -> MockServer {
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/groups"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "groups": [] })))
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "zone": { "id": ZONE, "name": "example.com.", "shared": false } })),
        )
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE}/recordsets")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSets": [] })))
        .mount(&api)
        .await;
    api
}

async fn probes(api: &MockServer) -> usize {
    api.received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/groups")
        .count()
}

fn http_client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

/// An rmcp client sending `keys` with every request.
async fn connect(server: &Server, keys: (&str, &str), handler: TestClient) -> RunningService<RoleClient, TestClient> {
    let headers = HashMap::from([
        (
            HeaderName::from_static("x-vinyldns-access-key"),
            HeaderValue::from_str(keys.0).unwrap(),
        ),
        (
            HeaderName::from_static("x-vinyldns-secret-key"),
            HeaderValue::from_str(keys.1).unwrap(),
        ),
    ]);
    let config = StreamableHttpClientTransportConfig::with_uri(format!("{}/mcp", server.base)).custom_headers(headers);
    let transport = StreamableHttpClientTransport::with_client(http_client(), config);
    handler.serve(transport).await.expect("MCP handshake over HTTP")
}

async fn call(client: &RunningService<RoleClient, TestClient>, tool: &'static str, args: Value) -> CallToolResult {
    let Value::Object(args) = args else { panic!("object") };
    client
        .call_tool(CallToolRequestParams::new(tool).with_arguments(args))
        .await
        .expect("tool call")
}

fn text(r: &CallToolResult) -> String {
    r.content[0].as_text().expect("text").text.clone()
}

fn json_of(r: &CallToolResult) -> Value {
    assert_ne!(r.is_error, Some(true), "tool error: {}", text(r));
    serde_json::from_str(&text(r)).expect("JSON")
}

// ----- raw requests --------------------------------------------------------

const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}"#;

const STILL_OPEN: &str = "<response still open after 2 s>";

struct Raw {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: String,
}

async fn raw(
    server: &Server,
    method: reqwest::Method,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<String>,
) -> Raw {
    let mut req = http_client()
        .request(method, format!("{}{path}", server.base))
        .header("accept", "application/json, text/event-stream");
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    if let Some(b) = body {
        req = req.header("content-type", "application/json").body(b);
    }
    let resp = req.send().await.unwrap();
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    // SSE responses may stay open: mark that, so no assertion on the body
    // can pass because the body was never read.
    let body = match tokio::time::timeout(Duration::from_secs(2), resp.text()).await {
        Ok(Ok(t)) => t,
        _ => STILL_OPEN.to_string(),
    };
    Raw { status, headers, body }
}

fn keys(k: (&'static str, &'static str)) -> Vec<(&'static str, &'static str)> {
    vec![("x-vinyldns-access-key", k.0), ("x-vinyldns-secret-key", k.1)]
}

/// Opens a session with raw requests and returns its ID.
async fn raw_session(server: &Server, k: (&'static str, &'static str)) -> String {
    let r = raw(server, reqwest::Method::POST, "/mcp", &keys(k), Some(INIT.into())).await;
    assert_eq!(r.status, 200, "{}", r.body);
    r.headers["mcp-session-id"].to_str().unwrap().to_string()
}

// ----- tests ---------------------------------------------------------------

/// T-1 and the routes: Host/Origin on every route, health, 404 elsewhere.
#[tokio::test]
async fn routes_and_host_origin_checks() {
    let api = vinyldns().await;
    Mock::given(method("GET"))
        .and(path("/status"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "color": "green" })))
        .mount(&api)
        .await;
    let server = start(&api, &[]).await;
    use reqwest::Method as M;
    assert_eq!(raw(&server, M::GET, "/healthz", &[], None).await.status, 200);
    assert_eq!(raw(&server, M::GET, "/healthz?ready", &[], None).await.status, 200);
    assert_eq!(raw(&server, M::GET, "/healthz?ready", &[], None).await.status, 200);
    let status_calls = api
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/status")
        .count();
    assert_eq!(status_calls, 1, "readiness is cached");
    assert_eq!(raw(&server, M::POST, "/healthz", &[], None).await.status, 405);
    for p in ["/", "/.well-known/oauth-protected-resource", "/mcp/x"] {
        assert_eq!(raw(&server, M::GET, p, &[], None).await.status, 404, "{p}");
    }
    for p in ["/healthz", "/mcp"] {
        let evil_host = raw(&server, M::GET, p, &[("host", "evil.example")], None).await;
        assert_eq!(evil_host.status, 403, "{p}");
        let origin = raw(&server, M::GET, p, &[("origin", "https://evil.example")], None).await;
        assert_eq!(origin.status, 403, "{p}");
    }
    assert_eq!(probes(&api).await, 0);
}

/// T-2 and T-12: no credentials, malformed ones, or Bearer get the same 401
/// on every method, without asking VinylDNS and without opening a session.
#[tokio::test]
async fn unauthenticated_requests_are_refused_without_a_probe() {
    let api = vinyldns().await;
    // One session at most: if any refused request had opened one, the real
    // initialize at the end would get 503.
    let server = start(&api, &[("VINYLDNS_MCP_HTTP_MAX_SESSIONS", "1")]).await;
    use reqwest::Method as M;
    let generic = r#"{"error":"invalid VinylDNS credentials"}"#;
    for m in [M::POST, M::GET, M::DELETE] {
        let r = raw(&server, m.clone(), "/mcp", &[], Some(INIT.into())).await;
        assert_eq!((r.status, r.body.as_str()), (401, generic), "{m}");
        assert!(r.headers.get("www-authenticate").is_none());
        assert!(r.headers.get("mcp-session-id").is_none());
    }
    for bad in ["okAccess/Key", "okAccess,Key", "okAccess=Key", "short"] {
        let h = [
            ("x-vinyldns-access-key", bad),
            ("x-vinyldns-secret-key", "aliceSecretKey"),
        ];
        let r = raw(&server, M::POST, "/mcp", &h, Some(INIT.into())).await;
        assert_eq!((r.status, r.body.as_str()), (401, generic), "{bad}");
    }
    // CRLF cannot even be sent as a header value; a space in the secret is malformed.
    let h = [
        ("x-vinyldns-access-key", "aliceAccessKey"),
        ("x-vinyldns-secret-key", "has space"),
    ];
    assert_eq!(raw(&server, M::POST, "/mcp", &h, Some(INIT.into())).await.status, 401);
    let r = raw(
        &server,
        M::POST,
        "/mcp",
        &[("authorization", "Bearer abc")],
        Some(INIT.into()),
    )
    .await;
    assert_eq!((r.status, r.body.as_str()), (401, generic));
    let mut mixed = keys(ALICE);
    mixed.push(("authorization", "Bearer abc"));
    assert_eq!(
        raw(&server, M::POST, "/mcp", &mixed, Some(INIT.into())).await.status,
        400
    );
    assert_eq!(probes(&api).await, 0, "no probe for malformed credentials");
    raw_session(&server, ALICE).await;
}

/// Keys VinylDNS rejects get the same 401; a later 401 on a tool call makes
/// the server ask VinylDNS again on the next request.
#[tokio::test]
async fn rejected_and_revoked_keys() {
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/groups"))
        .and(header_regex("authorization", "Credential=revokedKey1/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .up_to_n_times(1)
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/groups"))
        .respond_with(ResponseTemplate::new(401).set_body_string("Authentication Failed: bad signature"))
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .respond_with(ResponseTemplate::new(401).set_body_string("Authentication Failed: revoked"))
        .mount(&api)
        .await;
    let server = start(&api, &[]).await;
    let r = raw(&server, reqwest::Method::POST, "/mcp", &keys(BOB), Some(INIT.into())).await;
    assert_eq!(r.status, 401);
    assert_eq!(r.body, r#"{"error":"invalid VinylDNS credentials"}"#);

    let client = connect(
        &server,
        ("revokedKey1", "revokedSecret1"),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = call(&client, "list_zones", json!({})).await;
    assert_eq!(out.is_error, Some(true));
    // Evicted: the next request is probed again, and now refused.
    let err = client.list_all_tools().await;
    assert!(err.is_err(), "the revoked key is refused at the gate");
}

/// T-4, T-5 and elicitation: plans are invisible to other users and other
/// sessions of the same user, and the write is signed with the creator's key.
#[tokio::test]
async fn plans_are_isolated_and_writes_signed_by_their_creator() {
    let api = vinyldns().await;
    Mock::given(method("POST"))
        .and(path(format!("/zones/{ZONE}/recordsets")))
        .and(header_regex("authorization", "Credential=aliceAccessKey/"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({ "id": "chg-a" })))
        .expect(1)
        .mount(&api)
        .await;
    let writes = [
        ("VINYLDNS_MCP_ENABLE_WRITES", "true"),
        ("VINYLDNS_MCP_CONFIRMATION", "elicit"),
    ];
    let server = start(&api, &writes).await;
    let yes = TestClient {
        elicit_answer: Some(true),
    };
    let alice = connect(&server, ALICE, yes.clone()).await;
    let alice2 = connect(&server, ALICE, yes.clone()).await;
    let bob = connect(&server, BOB, yes).await;

    let args = json!({ "zone_id": ZONE, "name": "www", "record_type": "A", "ttl": 300, "records": [{ "address": "10.0.0.5" }] });
    let plan = json_of(&call(&alice, "plan_create_record_set", args).await);
    let token = plan["token"].clone();
    for other in [&bob, &alice2] {
        let listed = json_of(&call(other, "list_pending_changes", json!({})).await);
        assert_eq!(listed["pending"], json!([]));
        let confirm = call(other, "confirm_change", json!({ "token": token })).await;
        assert_eq!(confirm.is_error, Some(true));
        assert!(text(&confirm).contains("no pending change"), "{}", text(&confirm));
        let discarded = json_of(&call(other, "discard_pending_change", json!({ "token": token })).await);
        assert_eq!(discarded["discarded"], false);
    }
    let applied = json_of(&call(&alice, "confirm_change", json!({ "token": token })).await);
    assert_eq!(applied["result"]["id"], "chg-a");
}

/// Elicitation decline over HTTP: nothing is written.
#[tokio::test]
async fn declined_confirmation_writes_nothing() {
    let api = vinyldns().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({ "id": "x" })))
        .expect(0)
        .mount(&api)
        .await;
    let writes = [
        ("VINYLDNS_MCP_ENABLE_WRITES", "true"),
        ("VINYLDNS_MCP_CONFIRMATION", "elicit"),
    ];
    let server = start(&api, &writes).await;
    let alice = connect(
        &server,
        ALICE,
        TestClient {
            elicit_answer: Some(false),
        },
    )
    .await;
    let args = json!({ "zone_id": ZONE, "name": "www", "record_type": "A", "ttl": 300, "records": [{ "address": "10.0.0.5" }] });
    let token = json_of(&call(&alice, "plan_create_record_set", args).await)["token"].clone();
    let out = call(&alice, "confirm_change", json!({ "token": token })).await;
    assert!(!text(&out).contains("chg"), "{}", text(&out));
}

/// T-3 and T-6: another user's session ID behaves like an unknown one, on
/// POST, GET (also with Last-Event-ID) and DELETE; the owner can close it.
#[tokio::test]
async fn sessions_belong_to_their_creator() {
    let api = vinyldns().await;
    let server = start(&api, &[]).await;
    let sid = raw_session(&server, ALICE).await;
    use reqwest::Method as M;
    let list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.to_string();
    let mut bob = keys(BOB);
    bob.push(("mcp-session-id", &sid));
    bob.push(("mcp-protocol-version", "2025-06-18"));
    assert_eq!(
        raw(&server, M::POST, "/mcp", &bob, Some(list.clone())).await.status,
        404
    );
    assert_eq!(raw(&server, M::GET, "/mcp", &bob, None).await.status, 404);
    let mut resume = bob.clone();
    resume.push(("last-event-id", "0/0"));
    assert_eq!(raw(&server, M::GET, "/mcp", &resume, None).await.status, 404);
    assert_eq!(raw(&server, M::DELETE, "/mcp", &bob, None).await.status, 404);
    // Without credentials, even the owner's session ID gets 401.
    let anon = [("mcp-session-id", sid.as_str())];
    assert_eq!(raw(&server, M::DELETE, "/mcp", &anon, None).await.status, 401);

    let mut alice = keys(ALICE);
    alice.push(("mcp-session-id", &sid));
    alice.push(("mcp-protocol-version", "2025-06-18"));
    let initialized = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string();
    assert_eq!(
        raw(&server, M::POST, "/mcp", &alice, Some(initialized)).await.status,
        202
    );
    let r = raw(&server, M::POST, "/mcp", &alice, Some(list.clone())).await;
    assert_eq!(r.status, 200);
    assert!(r.body.contains("list_zones"), "{}", r.body);
    assert_eq!(raw(&server, M::DELETE, "/mcp", &alice, None).await.status, 202);
    assert_eq!(raw(&server, M::POST, "/mcp", &alice, Some(list)).await.status, 404);
}

/// T-8: body limit, session cap (503, not 500) per principal and in total.
#[tokio::test]
async fn limits_on_bodies_and_sessions() {
    let api = vinyldns().await;
    let server = start(
        &api,
        &[
            ("VINYLDNS_MCP_HTTP_MAX_SESSIONS", "2"),
            ("VINYLDNS_MCP_HTTP_MAX_BODY_BYTES", "1024"),
        ],
    )
    .await;
    use reqwest::Method as M;
    let big = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"ping","params":{{"pad":"{}"}}}}"#,
        "x".repeat(2000)
    );
    assert_eq!(raw(&server, M::POST, "/mcp", &keys(ALICE), Some(big)).await.status, 413);
    raw_session(&server, ALICE).await;
    raw_session(&server, BOB).await;
    let r = raw(&server, M::POST, "/mcp", &keys(ALICE), Some(INIT.into())).await;
    assert_eq!(r.status, 503);
    assert!(r.headers.get("retry-after").is_some());
    // Also when the client sends a protocol version header (the manager's own check).
    let mut h = keys(BOB);
    h.push(("mcp-protocol-version", "2025-06-18"));
    assert_eq!(raw(&server, M::POST, "/mcp", &h, Some(INIT.into())).await.status, 503);
}

/// Per-user request rate: 429 with Retry-After once the burst is spent.
#[tokio::test]
async fn request_rate_per_user() {
    let api = vinyldns().await;
    let server = start(&api, &[("VINYLDNS_MCP_HTTP_RATE_LIMIT", "1")]).await;
    use reqwest::Method as M;
    let ping = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let mut statuses = Vec::new();
    for _ in 0..4 {
        statuses.push(
            raw(&server, M::POST, "/mcp", &keys(ALICE), Some(ping.into()))
                .await
                .status,
        );
    }
    assert!(statuses.contains(&429), "{statuses:?}");
    // Another user is not affected.
    let sid = raw_session(&server, BOB).await;
    let mut bob = keys(BOB);
    bob.push(("mcp-session-id", &sid));
    bob.push(("mcp-protocol-version", "2025-06-18"));
    let r = raw(&server, M::POST, "/mcp", &bob, Some(ping.into())).await;
    assert_eq!(r.status, 200, "{}", r.body);
}

/// `elicit` confirmation: 2026-07-28 (no elicitation) is not offered, so
/// clients stay on 2025-11-25; without elicit it is.
#[tokio::test]
async fn elicit_pins_the_protocol_version() {
    let api = vinyldns().await;
    let discover = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"raw","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    let mut h = keys(ALICE);
    h.push(("mcp-protocol-version", "2026-07-28"));
    h.push(("mcp-method", "server/discover"));
    let writes = [
        ("VINYLDNS_MCP_ENABLE_WRITES", "true"),
        ("VINYLDNS_MCP_CONFIRMATION", "elicit"),
    ];
    let pinned = start(&api, &writes).await;
    let r = raw(&pinned, reqwest::Method::POST, "/mcp", &h, Some(discover.into())).await;
    assert!(r.body.contains("Unsupported protocol version"), "{}", r.body);
    assert!(
        r.body
            .contains(r#""supported":["2024-11-05","2025-03-26","2025-06-18","2025-11-25"]"#),
        "{}",
        r.body
    );
    // A sessionless 2026-07-28 tool call is refused too.
    let call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_zones","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"raw","version":"1"},"io.modelcontextprotocol/clientCapabilities":{}}}}"#;
    let mut hc = keys(ALICE);
    hc.push(("mcp-protocol-version", "2026-07-28"));
    hc.push(("mcp-method", "tools/call"));
    hc.push(("mcp-name", "list_zones"));
    let r = raw(&pinned, reqwest::Method::POST, "/mcp", &hc, Some(call.into())).await;
    assert!(r.body.contains("Unsupported protocol version"), "{}", r.body);
    // A client offering 2026-07-28 in initialize lands on 2025-11-25.
    let init = INIT.replace("2025-06-18", "2026-07-28");
    let r = raw(&pinned, reqwest::Method::POST, "/mcp", &keys(ALICE), Some(init)).await;
    assert!(r.body.contains(r#""protocolVersion":"2025-11-25""#), "{}", r.body);

    let plain = start(&api, &[]).await;
    let r = raw(&plain, reqwest::Method::POST, "/mcp", &h, Some(discover.into())).await;
    assert_eq!(r.status, 200, "{}", r.body);
    assert!(r.body.contains(r#""2026-07-28"]"#), "{}", r.body);
}

/// T-11: a redirect from VinylDNS is an error, not followed with the caller's signature.
#[tokio::test]
async fn redirects_from_vinyldns_are_not_followed() {
    let api = vinyldns().await;
    let elsewhere = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "zones": [] })))
        .expect(0)
        .mount(&elsewhere)
        .await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", format!("{}/zones", elsewhere.uri())))
        .mount(&api)
        .await;
    let server = start(&api, &[]).await;
    let alice = connect(&server, ALICE, TestClient { elicit_answer: None }).await;
    let out = call(&alice, "list_zones", json!({})).await;
    assert_eq!(out.is_error, Some(true));
    assert!(text(&out).contains("302"), "{}", text(&out));
}

/// A stub nameserver that only counts what reaches it (UDP and TCP).
struct CountingDns {
    addr: std::net::SocketAddr,
    packets: Arc<AtomicUsize>,
}

async fn counting_dns() -> CountingDns {
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let udp = tokio::net::UdpSocket::bind(addr).await.unwrap();
    let packets = Arc::new(AtomicUsize::new(0));
    let (p1, p2) = (Arc::clone(&packets), Arc::clone(&packets));
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while udp.recv_from(&mut buf).await.is_ok() {
            p1.fetch_add(1, Ordering::SeqCst);
        }
    });
    tokio::spawn(async move {
        while tcp.accept().await.is_ok() {
            p2.fetch_add(1, Ordering::SeqCst);
        }
    });
    CountingDns { addr, packets }
}

/// T-7: caller-supplied nameservers are refused over HTTP by default, and
/// loopback even when caller targets are on; nothing reaches the stub.
#[tokio::test]
async fn caller_nameservers_are_refused_without_sending_a_packet() {
    let api = vinyldns().await;
    let record = json!({ "id": "r1", "zoneId": ZONE, "name": "www", "type": "A", "ttl": 300,
        "records": [{ "address": "10.0.0.5" }], "status": "Active" });
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE}/recordsets/r1")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSet": record })))
        .mount(&api)
        .await;
    let dns = counting_dns().await;
    let args = json!({ "zone_id": ZONE, "record_set_id": "r1", "nameservers": [dns.addr.to_string()] });
    for extra in [vec![], vec![("VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS", "true")]] {
        let server = start(&api, &extra).await;
        let alice = connect(&server, ALICE, TestClient { elicit_answer: None }).await;
        let out = call(&alice, "check_record_set_dns", args.clone()).await;
        assert!(text(&out).contains("refused_by_policy"), "{extra:?}: {}", text(&out));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(dns.packets.load(Ordering::SeqCst), 0);
}

/// Strict mode: an operator rule re-opens exactly the stub's address and port.
#[tokio::test]
async fn allowed_nets_reopen_a_local_nameserver() {
    let api = vinyldns().await;
    let record = json!({ "id": "r1", "zoneId": ZONE, "name": "www", "type": "A", "ttl": 300,
        "records": [{ "address": "10.0.0.5" }], "status": "Active" });
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE}/recordsets/r1")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSet": record })))
        .mount(&api)
        .await;
    let dns = counting_dns().await;
    let rule = format!("127.0.0.1/32:{}", dns.addr.port());
    let server = start(
        &api,
        &[
            ("VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS", "true"),
            ("VINYLDNS_MCP_DNS_ALLOWED_NETS", rule.as_str()),
            ("VINYLDNS_MCP_DNS_TIMEOUT_SECS", "1"),
        ],
    )
    .await;
    let alice = connect(&server, ALICE, TestClient { elicit_answer: None }).await;
    let args = json!({ "zone_id": ZONE, "record_set_id": "r1", "nameservers": [dns.addr.to_string()] });
    let out = call(&alice, "check_record_set_dns", args).await;
    assert!(!text(&out).contains("refused_by_policy"), "{}", text(&out));
    assert!(dns.packets.load(Ordering::SeqCst) > 0, "the query was sent");
}

/// Shutdown: the listener closes, an open event stream is ended, and `run`
/// returns well within the drain time.
#[tokio::test]
async fn shutdown_ends_open_streams_and_returns() {
    let api = vinyldns().await;
    let mut server = start(&api, &[]).await;
    let sid = raw_session(&server, ALICE).await;
    let mut h = keys(ALICE);
    h.push(("mcp-session-id", &sid));
    h.push(("mcp-protocol-version", "2025-06-18"));
    let initialized = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_string();
    assert_eq!(
        raw(&server, reqwest::Method::POST, "/mcp", &h, Some(initialized))
            .await
            .status,
        202
    );
    let mut req = http_client()
        .get(format!("{}/mcp", server.base))
        .header("accept", "text/event-stream");
    for (k, v) in &h {
        req = req.header(*k, *v);
    }
    let stream = req.send().await.unwrap();
    assert_eq!(stream.status(), 200);

    let started = std::time::Instant::now();
    server.stop.take().unwrap().send(()).unwrap();
    let task = server.task.take().unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("run returns while a stream is open")
        .unwrap()
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    // The stream ends rather than hanging.
    let rest = tokio::time::timeout(Duration::from_secs(5), stream.bytes()).await;
    assert!(rest.is_ok(), "the event stream was closed");
    let refused = http_client().get(format!("{}/healthz", server.base)).send().await;
    assert!(refused.is_err(), "nothing listens after shutdown");
}

/// T-9: a trace-level log of a whole session holds no secret, signature,
/// raw session ID or plan token. rmcp stays at warn, as the binary forces over
/// HTTP (it logs raw session IDs at info and messages at trace).
#[tokio::test]
async fn trace_logs_hold_no_secrets() {
    use std::io::Write;
    #[derive(Clone, Default)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl Write for Capture {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let capture = Capture::default();
    let sink = capture.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter("trace,rmcp=warn")
        .with_writer(move || sink.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let api = vinyldns().await;
    let writes = [
        ("VINYLDNS_MCP_ENABLE_WRITES", "true"),
        ("VINYLDNS_MCP_CONFIRMATION", "elicit"),
    ];
    let server = start(&api, &writes).await;
    let sid = raw_session(&server, ALICE).await;
    // A rejected secret goes through the failure path too.
    raw(
        &server,
        reqwest::Method::POST,
        "/mcp",
        &keys((ALICE.0, "wrongSecretKey")),
        Some(INIT.into()),
    )
    .await;
    let alice = connect(
        &server,
        ALICE,
        TestClient {
            elicit_answer: Some(false),
        },
    )
    .await;
    let args = json!({ "zone_id": ZONE, "name": "www", "record_type": "A", "ttl": 300, "records": [{ "address": "10.0.0.5" }] });
    let token = json_of(&call(&alice, "plan_create_record_set", args).await)["token"]
        .as_str()
        .unwrap()
        .to_string();
    call(&alice, "confirm_change", json!({ "token": token })).await;
    drop(alice);

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("tool_call"), "the capture works");
    for secret in [ALICE.1, "wrongSecretKey", "Signature=", sid.as_str(), token.as_str()] {
        if let Some(line) = log.lines().find(|l| l.contains(secret)) {
            panic!("the log contains {secret:?}: {line}");
        }
    }
}
