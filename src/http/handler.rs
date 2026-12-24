//! The MCP handler for HTTP callers (design §3). One shared template server
//! holds the tools, policy and plan store; each tool call runs on a copy of
//! it with the caller's own credentials and plans.

use std::borrow::Cow;
use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ListToolsResult, PaginatedRequestParams,
    ProtocolVersion, ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler};
use sha2::{Digest, Sha256};

use super::keys::{Caller, CredentialResolver, KeysResolver};
use super::limits::{PERMIT_WAIT, SharedPermits};
use crate::client::{AuthFailureHook, VinylDnsClient};
use crate::pending::Owner;
use crate::server::VinylDnsServer;

/// Tool calls in progress: 8 per principal, 64 in total.
pub const IN_FLIGHT: (usize, usize) = (64, 8);
/// DNS check tools in progress: 8 in total, 2 per principal.
pub const DNS_TOOLS: (usize, usize) = (8, 2);
/// `wait_for_change` calls in progress: 32 in total, 4 per principal.
pub const WAIT_TOOLS: (usize, usize) = (32, 4);

/// What every per-session handler shares.
pub struct HttpState {
    pub template: VinylDnsServer,
    /// The unauthenticated template client; each call gets the caller's signer.
    pub client: VinylDnsClient,
    pub resolver: Arc<KeysResolver>,
    /// Hide protocol versions without elicitation, for `elicit` confirmation.
    pub pin_versions: bool,
    pub in_flight: SharedPermits,
    pub dns_tools: SharedPermits,
    pub wait_tools: SharedPermits,
}

impl HttpState {
    pub fn new(
        template: VinylDnsServer,
        client: VinylDnsClient,
        resolver: Arc<KeysResolver>,
        pin_versions: bool,
    ) -> Self {
        Self {
            template,
            client,
            resolver,
            pin_versions,
            in_flight: SharedPermits::new(IN_FLIGHT.0, IN_FLIGHT.1),
            dns_tools: SharedPermits::new(DNS_TOOLS.0, DNS_TOOLS.1),
            wait_tools: SharedPermits::new(WAIT_TOOLS.0, WAIT_TOOLS.1),
        }
    }
}

/// The handler rmcp creates for each session (and, on stateless protocol
/// versions, for each request). It is a cheap handle on [`HttpState`].
#[derive(Clone)]
pub struct HttpServer {
    state: Arc<HttpState>,
}

impl HttpServer {
    pub fn new(state: Arc<HttpState>) -> Self {
        Self { state }
    }
}

/// A short, non-reversible label for a session ID, for logs.
pub fn session_hash(id: &str) -> String {
    hex::encode(&Sha256::digest(id.as_bytes())[..6])
}

fn busy() -> CallToolResponse {
    CallToolResult::error(vec![ContentBlock::text(
        "The server is busy with other calls from you or other users; try again in a few seconds.",
    )])
    .into()
}

impl ServerHandler for HttpServer {
    fn get_info(&self) -> ServerConfig {
        self.state.template.get_info()
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        if self.state.pin_versions {
            // 2026-07-28 has no elicitation; clients that also speak
            // 2025-11-25 then keep it, and others fail at connect, not at confirm.
            Cow::Borrowed(ProtocolVersion::known_up_to(&ProtocolVersion::V_2025_11_25))
        } else {
            Cow::Borrowed(ProtocolVersion::KNOWN_VERSIONS)
        }
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let mut result = self.state.template.list_tools(request, context.clone()).await?;
        if let Some(caller) = caller(&context) {
            result.tools.retain(|t| caller.ceiling.allows(&t.name));
        }
        Ok(result)
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.state.template.get_tool(name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        // The gate always puts a Caller in; a missing one is a bug, not a user error.
        let caller = caller(&context).ok_or_else(|| McpError::internal_error("request was not authenticated", None))?;
        let tool = request.name.to_string();
        // The name is caller-chosen: log it only if it is one of ours.
        let logged_tool = if self.get_tool(&tool).is_some() {
            tool.as_str()
        } else {
            "unknown"
        }
        .to_string();
        if !caller.ceiling.allows(&tool) {
            return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "Your credentials do not allow the tool {tool}."
            ))])
            .into());
        }
        let session = context
            .extensions
            .get::<http::request::Parts>()
            .and_then(|p| p.headers.get("mcp-session-id"))
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let principal = caller.principal.clone();

        let state = &self.state;
        // The permits are held for the whole call, including the wait for the
        // user's answer when confirm_change asks through elicitation.
        let Some(_call) = state.in_flight.acquire(&principal, PERMIT_WAIT).await else {
            return Ok(busy());
        };
        let _tool_permit = match state.template.tool_group(&tool) {
            "dns" => match state.dns_tools.acquire(&principal, PERMIT_WAIT).await {
                Some(p) => Some(p),
                None => return Ok(busy()),
            },
            "wait" => match state.wait_tools.acquire(&principal, PERMIT_WAIT).await {
                Some(p) => Some(p),
                None => return Ok(busy()),
            },
            _ => None,
        };

        let resolver = Arc::clone(&state.resolver);
        let evicted = principal.clone();
        let client = state
            .client
            .with_signer(caller.signer.clone())
            .with_auth_failure_hook(AuthFailureHook::new(move || resolver.evict(&evicted)));
        let session_hash = session.as_deref().map(session_hash).unwrap_or_default();
        let owner = Owner { principal, session };
        let result = state
            .template
            .for_caller(client, owner)
            .call_tool(request, context)
            .await;
        let outcome = match &result {
            Ok(CallToolResponse::Complete(r)) if r.is_error == Some(true) => "error",
            Ok(_) => "ok",
            Err(_) => "protocol_error",
        };
        tracing::info!(
            target: "vinyldns_mcp::audit",
            event = "tool_call",
            principal = %caller.label,
            session_hash,
            ip = caller.ip.map(|i| i.to_string()).unwrap_or_default(),
            tool = logged_tool,
            outcome,
        );
        result
    }
}

fn caller(context: &RequestContext<RoleServer>) -> Option<Caller> {
    context
        .extensions
        .get::<http::request::Parts>()
        .and_then(|p| p.extensions.get::<Caller>())
        .cloned()
}
