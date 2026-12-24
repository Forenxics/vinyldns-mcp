//! Shared helpers for the end-to-end tests: an in-process MCP client talking
//! to the server, which talks to a wiremock VinylDNS.
#![allow(dead_code)]

use std::time::Duration;

use rmcp::{
    ClientHandler, ErrorData as McpError, RoleClient, ServiceExt,
    model::{
        CallToolRequestParams, CallToolResult, ClientCapabilities, ClientConfig, ElicitRequestParams, ElicitResult,
        ElicitationAction, Implementation, ProtocolVersion,
    },
    service::{ClientLifecycleMode, ClientServiceExt, RequestContext, RunningService},
};
use serde_json::{Value, json};
use url::Url;
use vinyldns_mcp::{
    client::VinylDnsClient,
    config::{Config, ConfirmationMode},
    server::VinylDnsServer,
};
use wiremock::{MockServer, Request};

/// A test MCP client. `elicit_answer` is `None` for a client without
/// elicitation support; otherwise it is the user's yes/no answer.
#[derive(Clone)]
pub struct TestClient {
    pub elicit_answer: Option<bool>,
}

impl ClientHandler for TestClient {
    async fn create_elicitation(
        &self,
        _request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, McpError> {
        Ok(match self.elicit_answer {
            Some(answer) => ElicitResult::new(ElicitationAction::Accept).with_content(json!({ "confirm": answer })),
            None => ElicitResult::new(ElicitationAction::Decline),
        })
    }

    fn get_info(&self) -> ClientConfig {
        let caps = if self.elicit_answer.is_some() {
            ClientCapabilities::builder().enable_elicitation().build()
        } else {
            ClientCapabilities::default()
        };
        ClientConfig::new(caps, Implementation::new("test-client", "0.0.0"))
    }
}

/// A client on MCP protocol 2026-07-28, which has no `initialize` handshake and
/// where servers may not send requests (such as elicitation) to the client. It
/// declares elicitation support and would approve, so a test can tell whether
/// the server tried to ask it.
#[derive(Clone)]
pub struct NewProtocolClient;

impl ClientHandler for NewProtocolClient {
    async fn create_elicitation(
        &self,
        _request: ElicitRequestParams,
        _context: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, McpError> {
        Ok(ElicitResult::new(ElicitationAction::Accept).with_content(json!({ "confirm": true })))
    }

    fn get_info(&self) -> ClientConfig {
        ClientConfig::new(
            ClientCapabilities::builder().enable_elicitation().build(),
            Implementation::new("new-protocol-client", "0.0.0"),
        )
        .with_protocol_version(ProtocolVersion::V_2026_07_28)
    }
}

pub fn config(api: &MockServer, enable_writes: bool, confirmation: ConfirmationMode) -> Config {
    Config {
        api_url: Url::parse(&api.uri()).unwrap(),
        transport: vinyldns_mcp::config::Transport::Stdio,
        http: None,
        access_key: Some("testAccessKey".into()),
        secret_key: Some("testSecretKey".into()),
        signing_region: "us-east-1".into(),
        signing_service: "VinylDNS".into(),
        http_timeout: Duration::from_secs(5),
        enable_writes,
        enable_admin: false,
        confirmation,
        pending_ttl: Duration::from_secs(60),
        dns_nameservers: Vec::new(),
        dns_timeout: Duration::from_secs(2),
        tools: None,
        policy_file: None,
        policy: Default::default(),
        dns_allowed_nets: Vec::new(),
    }
}

pub async fn connect<C: ClientHandler>(cfg: Config, client: C) -> RunningService<RoleClient, C> {
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let server = VinylDnsServer::new(&cfg, VinylDnsClient::new(&cfg).unwrap()).unwrap();
    tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });
    client.serve(client_io).await.expect("MCP handshake")
}

/// Connects a client to an already-built server (e.g. one made with
/// `for_caller` or `with_dns_policy`).
pub async fn connect_server<C: ClientHandler>(server: VinylDnsServer, client: C) -> RunningService<RoleClient, C> {
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });
    client.serve(client_io).await.expect("MCP handshake")
}

/// Like [`connect`], but the client starts with `server/discover` on protocol
/// 2026-07-28 instead of the legacy `initialize` handshake.
pub async fn connect_new_protocol(cfg: Config) -> RunningService<RoleClient, NewProtocolClient> {
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let server = VinylDnsServer::new(&cfg, VinylDnsClient::new(&cfg).unwrap()).unwrap();
    tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });
    NewProtocolClient
        .serve_with_lifecycle(
            client_io,
            ClientLifecycleMode::Discover {
                preferred_versions: vec![ProtocolVersion::V_2026_07_28],
            },
        )
        .await
        // Discover mode never falls back to `initialize`, so success means the
        // session runs on 2026-07-28.
        .expect("MCP discover")
}

pub async fn call<C: ClientHandler>(
    client: &RunningService<RoleClient, C>,
    tool: &'static str,
    args: Value,
) -> CallToolResult {
    let Value::Object(args) = args else {
        panic!("args must be an object")
    };
    client
        .call_tool(CallToolRequestParams::new(tool).with_arguments(args))
        .await
        .expect("tool call")
}

pub fn text(result: &CallToolResult) -> String {
    result.content[0].as_text().expect("text content").text.clone()
}

pub fn json_of(result: &CallToolResult) -> Value {
    assert_ne!(result.is_error, Some(true), "unexpected tool error: {}", text(result));
    serde_json::from_str(&text(result)).expect("JSON tool output")
}

pub fn signed(req: &Request) -> bool {
    req.headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("AWS4-HMAC-SHA256 Credential=testAccessKey/") && v.contains("Signature="))
}

/// Config with writes and admin tools enabled, confirmed by token only.
pub fn admin_config(api: &MockServer) -> Config {
    Config {
        enable_admin: true,
        ..config(api, true, ConfirmationMode::Token)
    }
}

/// Connects a client without elicitation support to an admin-enabled server.
pub async fn admin_client(api: &MockServer) -> RunningService<RoleClient, TestClient> {
    connect(admin_config(api), TestClient { elicit_answer: None }).await
}
