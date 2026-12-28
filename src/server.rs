//! MCP server: tool definitions and the plan → confirm write workflow.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, Implementation, ProtocolVersion, ServerCapabilities, ServerConfig},
    schemars::{self, JsonSchema},
    service::{ElicitationError, RequestContext},
    tool, tool_handler, tool_router,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::client::{ApiError, VinylDnsClient, segment};
use crate::config::{Config, ConfirmationMode};
use crate::dns_policy::AddressPolicy;
use crate::pending::{Owner, PendingChange, PendingStore, PlannedAction};
use crate::policy::{
    ChangeFacts, Facts, MIN_TTL, Policy, PtrTarget, SUPPORTED_TYPES, TtlFact, forward_candidates, ptr_target,
    v6_candidates,
};

/// Names of tools that change state. They are not registered in read-only mode.
pub const WRITE_TOOLS: &[&str] = &[
    "plan_create_record_set",
    "plan_update_record_set",
    "plan_delete_record_set",
    "plan_batch_change",
    "plan_cancel_batch_change",
    "list_pending_changes",
    "discard_pending_change",
    "confirm_change",
];

/// Zone management and batch review tools. Registered only when
/// `VINYLDNS_MCP_ENABLE_ADMIN=true` (which also requires writes).
pub const ADMIN_TOOLS: &[&str] = &[
    "plan_approve_batch_change",
    "plan_reject_batch_change",
    "plan_connect_zone",
    "plan_update_zone",
    "plan_sync_zone",
    "plan_delete_zone",
    "plan_add_zone_acl_rule",
    "plan_delete_zone_acl_rule",
];

/// Groups accepted in `VINYLDNS_MCP_TOOLS`, besides individual tool names.
pub const TOOL_GROUPS: &[&str] = &["all", "read", "write", "admin", "dns", "wait"];

/// The pending-change tools a `plan_*` tool cannot work without.
const PLAN_COMPANIONS: &[&str] = &["confirm_change", "discard_pending_change", "list_pending_changes"];

/// Tool names that come from routers rather than the const lists above.
struct ToolGroups {
    dns: Vec<String>,
    wait: Vec<String>,
}

impl ToolGroups {
    /// The group a tool belongs to. Order matters: `list_pending_changes` is a
    /// write tool even though it only reads, and the admin router's read tools
    /// (`list_deleted_zones`, `list_backend_ids`) are `read`.
    fn of(&self, name: &str) -> &'static str {
        if WRITE_TOOLS.contains(&name) {
            "write"
        } else if ADMIN_TOOLS.contains(&name) {
            "admin"
        } else if self.dns.iter().any(|n| n == name) {
            "dns"
        } else if self.wait.iter().any(|n| n == name) {
            "wait"
        } else {
            "read"
        }
    }
}

/// Number of single-character edits between two strings, for "did you mean".
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            cur.push((prev[j] + usize::from(ca != *cb)).min(prev[j + 1] + 1).min(cur[j] + 1));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// Resolves `VINYLDNS_MCP_TOOLS` into the set of tools to register, plus notes to log.
fn select_tools(
    all: &[String],
    groups: &ToolGroups,
    requested: Option<&[String]>,
    writes: bool,
    admin: bool,
) -> Result<(BTreeSet<String>, Vec<String>), String> {
    let gate = |group: &str| -> Option<&'static str> {
        match group {
            "write" if !writes => Some("VINYLDNS_MCP_ENABLE_WRITES=true"),
            "admin" if !(writes && admin) => Some("VINYLDNS_MCP_ENABLE_WRITES=true and VINYLDNS_MCP_ENABLE_ADMIN=true"),
            _ => None,
        }
    };
    let allowed = |name: &String| gate(groups.of(name)).is_none();
    let Some(requested) = requested else {
        return Ok((all.iter().filter(|n| allowed(n)).cloned().collect(), Vec::new()));
    };

    let mut selected = BTreeSet::new();
    for entry in requested {
        let entry = entry.as_str();
        if entry == "all" {
            selected.extend(all.iter().filter(|n| allowed(n)).cloned());
        } else if TOOL_GROUPS.contains(&entry) {
            if let Some(needs) = gate(entry) {
                return Err(format!("VINYLDNS_MCP_TOOLS: group '{entry}' needs {needs}"));
            }
            selected.extend(all.iter().filter(|n| groups.of(n) == entry).cloned());
        } else if let Some(name) = all.iter().find(|n| n.as_str() == entry) {
            if let Some(needs) = gate(groups.of(name)) {
                return Err(format!("VINYLDNS_MCP_TOOLS: tool '{entry}' needs {needs}"));
            }
            selected.insert(name.clone());
        } else {
            let suggestion = all
                .iter()
                .map(String::as_str)
                .chain(TOOL_GROUPS.iter().copied())
                .map(|n| (edit_distance(entry, n), n))
                .min()
                .filter(|(d, _)| *d <= 3)
                .map(|(_, n)| format!(" (did you mean '{n}'?)"))
                .unwrap_or_default();
            return Err(format!(
                "VINYLDNS_MCP_TOOLS: unknown tool or group '{entry}'{suggestion}. Groups: {}. Tools: {}",
                TOOL_GROUPS.join(", "),
                all.join(", ")
            ));
        }
    }

    let mut notes = Vec::new();
    if selected.iter().any(|n| n.starts_with("plan_")) {
        let added: Vec<&str> = PLAN_COMPANIONS
            .iter()
            .copied()
            .filter(|c| selected.insert((*c).to_string()))
            .collect();
        if !added.is_empty() {
            notes.push(format!(
                "VINYLDNS_MCP_TOOLS: added {} because plan_* tools need them",
                added.join(", ")
            ));
        }
    } else if selected.contains("confirm_change") {
        notes.push(
            "VINYLDNS_MCP_TOOLS: confirm_change is registered without any plan_* tool, so it has nothing to confirm"
                .into(),
        );
    }
    Ok((selected, notes))
}

// ---------------------------------------------------------------------------
// Tool parameter types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListZonesParams {
    /// Only zones whose name contains this text (supports `*` wildcard).
    #[serde(default)]
    pub name_filter: Option<String>,
    /// Pagination cursor: the `nextId` from a previous response.
    #[serde(default)]
    pub start_from: Option<String>,
    /// Page size, 1-100 (server default 100).
    #[serde(default)]
    pub max_items: Option<u32>,
    /// Treat `name_filter` as an admin group name instead of a zone name.
    #[serde(default)]
    pub search_by_admin_group: Option<bool>,
    /// List all zones, not just those the user can access (only metadata is shown for others).
    #[serde(default)]
    pub ignore_access: Option<bool>,
    /// Include reverse (in-addr.arpa / ip6.arpa) zones. Default true.
    #[serde(default)]
    pub include_reverse: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetZoneParams {
    /// Zone ID (UUID) or zone name. Provide this or `zone_name`.
    #[serde(default)]
    pub zone_id: Option<String>,
    /// Zone name, e.g. `example.com.`. Provide this or `zone_id`.
    #[serde(default)]
    pub zone_name: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ZonePageParams {
    /// Zone ID (UUID) or zone name, e.g. `example.com.`.
    pub zone_id: String,
    /// Pagination cursor from the previous response (`nextId`).
    #[serde(default)]
    pub start_from: Option<String>,
    /// Page size, 1-100.
    #[serde(default)]
    pub max_items: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListRecordSetsParams {
    /// Zone ID (UUID) or zone name, e.g. `example.com.`.
    pub zone_id: String,
    /// Record name filter (supports `*` wildcard).
    #[serde(default)]
    pub name_filter: Option<String>,
    /// Comma-separated record types, e.g. `A,AAAA`.
    #[serde(default)]
    pub type_filter: Option<String>,
    /// Only records owned by this group ID (shared zones).
    #[serde(default)]
    pub owner_group_filter: Option<String>,
    /// Pagination cursor from the previous response (`nextId`).
    #[serde(default)]
    pub start_from: Option<String>,
    /// Page size, 1-100.
    #[serde(default)]
    pub max_items: Option<u32>,
    /// `ASC` (default) or `DESC`.
    #[serde(default)]
    pub name_sort: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SearchRecordSetsParams {
    /// Record name filter across all zones, e.g. `www*` or `api.example.com.`. At least two
    /// non-wildcard characters are required by VinylDNS.
    pub name_filter: String,
    /// Comma-separated record types, e.g. `A,CNAME`.
    #[serde(default)]
    pub type_filter: Option<String>,
    /// Only records owned by this group ID.
    #[serde(default)]
    pub owner_group_filter: Option<String>,
    /// Pagination cursor from the previous response (`nextId`).
    #[serde(default)]
    pub start_from: Option<String>,
    /// Page size, 1-100.
    #[serde(default)]
    pub max_items: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordSetRef {
    /// Zone ID (UUID) or zone name, e.g. `example.com.`.
    pub zone_id: String,
    /// Record set ID (UUID).
    pub record_set_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct RecordSetChangeRef {
    /// Zone ID (UUID) or zone name, e.g. `example.com.`.
    pub zone_id: String,
    /// Record set ID (UUID).
    pub record_set_id: String,
    /// Change ID returned when the change was submitted.
    pub change_id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListBatchChangesParams {
    /// Filter by approval status: AutoApproved, PendingReview, ManuallyApproved, Rejected, Cancelled.
    #[serde(default)]
    pub approval_status: Option<String>,
    /// Only batch changes submitted by this user name.
    #[serde(default)]
    pub user_name: Option<String>,
    /// ISO-8601 lower bound on creation time.
    #[serde(default)]
    pub date_time_range_start: Option<String>,
    /// ISO-8601 upper bound on creation time.
    #[serde(default)]
    pub date_time_range_end: Option<String>,
    /// Include other users' batch changes (support/super users only).
    #[serde(default)]
    pub ignore_access: Option<bool>,
    /// Pagination offset from the previous response (`nextId`).
    #[serde(default)]
    pub start_from: Option<u32>,
    /// Page size, 1-100.
    #[serde(default)]
    pub max_items: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct IdParam {
    /// Resource ID.
    pub id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListGroupsParams {
    /// Only groups whose name contains this text.
    #[serde(default)]
    pub name_filter: Option<String>,
    /// List all groups, not just the user's.
    #[serde(default)]
    pub ignore_access: Option<bool>,
    /// Pagination cursor from the previous response (`nextId`).
    #[serde(default)]
    pub start_from: Option<String>,
    /// Page size, 1-100.
    #[serde(default)]
    pub max_items: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GroupPageParams {
    /// Group ID (UUID).
    pub group_id: String,
    /// Pagination cursor from the previous response (`nextId`).
    #[serde(default)]
    pub start_from: Option<String>,
    /// Page size, 1-100.
    #[serde(default)]
    pub max_items: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetUserParams {
    /// User ID or user name.
    pub user: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PlanCreateRecordSetParams {
    /// Zone ID (UUID) or zone name, e.g. `example.com.`.
    pub zone_id: String,
    /// Record name relative to the zone (e.g. `www`), or `@`/the zone name for the apex.
    pub name: String,
    /// Record type, e.g. `A`, `CNAME`, `TXT`.
    pub record_type: String,
    /// TTL in seconds (minimum 30).
    pub ttl: i64,
    #[schemars(
        description = "Record data objects; all must match the record type. A/AAAA {address}; CNAME {cname}; PTR {ptrdname}; NS {nsdname}; TXT/SPF {text}; MX {preference, exchange}; SRV {priority, weight, port, target}; NAPTR {order, preference, flags, service, regexp, replacement}; DS {keytag, algorithm, digesttype, digest}; SSHFP {algorithm, type, fingerprint}. Hostnames should be fully qualified with a trailing dot."
    )]
    pub records: Vec<Map<String, Value>>,
    /// Owner group ID; needed in shared zones.
    #[serde(default)]
    pub owner_group_id: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PlanUpdateRecordSetParams {
    /// Zone ID (UUID) or zone name, e.g. `example.com.`.
    pub zone_id: String,
    /// Record set ID (UUID) to update.
    pub record_set_id: String,
    /// New TTL in seconds. Omit to keep the current TTL.
    #[serde(default)]
    pub ttl: Option<i64>,
    /// Replacement record data (replaces ALL existing records in the set). Omit to keep current records.
    #[serde(default)]
    pub records: Option<Vec<Map<String, Value>>>,
    /// New owner group ID. Omit to keep the current owner group (it is preserved automatically).
    #[serde(default)]
    pub owner_group_id: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub enum BatchChangeType {
    /// Add a record (an Add plus a DeleteRecordSet of the same name/type acts as an update).
    Add,
    /// Delete a whole record set, or one record if `record` is given.
    DeleteRecordSet,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct BatchChangeItem {
    /// `Add` or `DeleteRecordSet`.
    pub change_type: BatchChangeType,
    /// Fully qualified name (e.g. `www.example.com.`); for PTR, the IP address.
    pub input_name: String,
    /// Record type: A, AAAA, CNAME, MX, PTR, TXT (others depend on server config).
    pub record_type: String,
    /// TTL in seconds (Add only, optional).
    #[serde(default)]
    pub ttl: Option<i64>,
    /// Record data (required for Add; optional for DeleteRecordSet to delete a single record).
    #[serde(default)]
    pub record: Option<Map<String, Value>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct PlanBatchChangeParams {
    /// Changes to apply, possibly across zones. Deletes are applied before adds.
    pub changes: Vec<BatchChangeItem>,
    /// Free-text comment stored with the batch change.
    #[serde(default)]
    pub comments: Option<String>,
    /// Owner group ID; required when adding unowned records in shared zones.
    #[serde(default)]
    pub owner_group_id: Option<String>,
    /// ISO-8601 time to process the change (scheduled changes require manual review to be enabled).
    #[serde(default)]
    pub scheduled_time: Option<String>,
    /// Allow VinylDNS to route the batch to manual review instead of failing it. Default true.
    #[serde(default)]
    pub allow_manual_review: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct TokenParam {
    /// Token returned by a `plan_*` tool.
    pub token: String,
}

/// Answer requested from the human through MCP elicitation.
#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct ConfirmDecision {
    /// Set to true to apply this DNS change.
    pub confirm: bool,
}
rmcp::elicit_safe!(ConfirmDecision);

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct VinylDnsServer {
    client: VinylDnsClient,
    pending: Arc<PendingStore>,
    /// Whose plans this server instance sees: the local user on stdio, the
    /// calling user (and session) on a shared server.
    owner: Owner,
    /// Which addresses the DNS check tools may query.
    dns_policy: Arc<AddressPolicy>,
    confirmation: ConfirmationMode,
    writes_enabled: bool,
    admin_enabled: bool,
    dns_nameservers: Vec<String>,
    dns_timeout: std::time::Duration,
    policy: Arc<Policy>,
    groups: Arc<ToolGroups>,
    tool_router: ToolRouter<Self>,
}

type ToolResult = Result<CallToolResult, McpError>;

fn ok_json(value: Value) -> ToolResult {
    Ok(CallToolResult::success(vec![ContentBlock::json(value)?]))
}

/// Tool-level error: visible to the model so it can correct itself.
fn tool_error(message: impl Into<String>) -> ToolResult {
    Ok(CallToolResult::error(vec![ContentBlock::text(message.into())]))
}

fn api_error(err: ApiError) -> ToolResult {
    let mut msg = err.to_string();
    if let Some(hint) = err.hint() {
        msg.push_str("\nHint: ");
        msg.push_str(hint);
    }
    tool_error(msg)
}

/// Unwraps an API result or returns it as a tool error from the enclosing function.
macro_rules! api {
    ($e:expr) => {
        match $e {
            Ok(v) => v,
            Err(err) => return api_error(err),
        }
    };
}

/// Resolves a `zone_id` argument (a zone UUID or a zone name) to the zone's ID,
/// or returns the tool error from the enclosing function.
macro_rules! zone {
    ($self:ident, $zone:expr) => {
        match $self.resolve_zone($zone).await {
            Ok(id) => id,
            Err(result) => return result,
        }
    };
}

/// True for a VinylDNS resource ID (a UUID such as `2467dc05-68eb-4498-a9d5-78d24bb0893c`).
fn looks_like_uuid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn num(v: Option<u32>) -> Option<String> {
    v.map(|n| n.to_string())
}

fn flag(v: Option<bool>) -> Option<String> {
    v.map(|b| b.to_string())
}

fn validate_records(record_type: &str, records: &[Map<String, Value>]) -> Result<(), String> {
    if records.is_empty() {
        return Err("at least one record is required".into());
    }
    let required: &[&str] = match record_type {
        "A" | "AAAA" => &["address"],
        "CNAME" => &["cname"],
        "PTR" => &["ptrdname"],
        "NS" => &["nsdname"],
        "TXT" | "SPF" => &["text"],
        "MX" => &["preference", "exchange"],
        "SRV" => &["priority", "weight", "port", "target"],
        "NAPTR" => &["order", "preference", "flags", "service", "regexp", "replacement"],
        "DS" => &["keytag", "algorithm", "digesttype", "digest"],
        "SSHFP" => &["algorithm", "type", "fingerprint"],
        _ => &[],
    };
    for (i, r) in records.iter().enumerate() {
        let missing: Vec<_> = required.iter().filter(|f| !r.contains_key(**f)).collect();
        if !missing.is_empty() {
            return Err(format!(
                "record {i} for type {record_type} is missing field(s): {missing:?}"
            ));
        }
    }
    if record_type == "CNAME" && records.len() > 1 {
        return Err("a CNAME record set can contain only one record".into());
    }
    Ok(())
}

fn normalize_type(t: &str) -> Result<String, String> {
    let upper = t.trim().to_ascii_uppercase();
    if upper == "SOA" {
        return Err("SOA records are read-only in VinylDNS".into());
    }
    if SUPPORTED_TYPES.contains(&upper.as_str()) {
        Ok(upper)
    } else {
        Err(format!(
            "unsupported record type '{t}'; supported: {}",
            SUPPORTED_TYPES.join(", ")
        ))
    }
}

fn validate_ttl(ttl: i64) -> Result<(), String> {
    if ttl < MIN_TTL {
        Err(format!("ttl must be at least {MIN_TTL} seconds (got {ttl})"))
    } else {
        Ok(())
    }
}

mod admin;
mod delegation;
mod dns_check;
mod fwdrev;
mod lookup;
mod wait;

/// Fully qualified name of a record within a zone, for previews.
fn fqdn(name: &str, zone_name: &str) -> String {
    let zone = if zone_name.ends_with('.') {
        zone_name.to_string()
    } else {
        format!("{zone_name}.")
    };
    if name == "@" || name == zone || format!("{name}.") == zone {
        zone
    } else if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.{zone}")
    }
}

/// True for MCP protocol 2026-07-28 and later, where a server may not send
/// requests (such as elicitation) to the client. The same check rmcp makes.
fn forbids_server_requests(version: Option<&ProtocolVersion>) -> bool {
    version.is_some_and(|v| *v >= ProtocolVersion::V_2026_07_28)
}

/// True when the client cannot be asked through elicitation at all, as opposed
/// to a request that failed. Two cases:
/// - the client did not declare the elicitation capability;
/// - the client uses MCP protocol 2026-07-28 or later, where servers may not
///   send requests to the client (rmcp refuses with `invalid_request` before
///   checking capabilities; the protocol replaces this with `InputRequiredResult`).
///   `confirm_change` checks the version first; matching rmcp's wording here
///   is a fallback, guarded by the end-to-end test
///   `new_protocol_clients_fall_back_like_clients_without_elicitation`.
fn elicitation_unavailable(e: &ElicitationError) -> bool {
    match e {
        ElicitationError::CapabilityNotSupported => true,
        ElicitationError::Service(rmcp::service::ServiceError::McpError(err)) => {
            err.code == rmcp::model::ErrorCode::INVALID_REQUEST
                && err.message.contains("server-to-client requests are not allowed")
        }
        _ => false,
    }
}

/// Refuses a record set that does not belong to the zone in the request.
/// VinylDNS's delete looks the record set up by ID alone, so without this a
/// record set from another zone could be deleted through a zone the caller
/// may write to.
fn record_set_in_zone(rs: &Value, zone_id: &str) -> Result<(), String> {
    match rs.get("zoneId").and_then(Value::as_str) {
        Some(z) if z == zone_id => Ok(()),
        Some(z) => Err(format!(
            "record set {} belongs to zone {z}, not to zone {zone_id}; give the zone it belongs to",
            rs.get("id").and_then(Value::as_str).unwrap_or("?")
        )),
        None => Err("unexpected response: the record set has no zoneId".into()),
    }
}

/// One batch change input, as the policy sees it.
pub(super) struct BatchInput {
    pub input_name: String,
    pub record_type: String,
    pub ttl: TtlFact,
}

/// Zone lookups shared by all inputs of one batch change.
#[derive(Default)]
struct ZoneCache {
    exists: HashMap<String, bool>,
    children: HashMap<String, Vec<String>>,
}

#[tool_router]
impl VinylDnsServer {
    /// Builds the server. Fails when `VINYLDNS_MCP_TOOLS` names an unknown tool
    /// or a tool its write/admin settings do not allow.
    pub fn new(config: &Config, client: VinylDnsClient) -> Result<Self, String> {
        let names =
            |r: ToolRouter<Self>| -> Vec<String> { r.list_all().into_iter().map(|t| t.name.to_string()).collect() };
        let mut tool_router = Self::tool_router() + Self::admin_router() + Self::dns_router() + Self::wait_router();
        let all = names(Self::tool_router() + Self::admin_router() + Self::dns_router() + Self::wait_router());
        let groups = ToolGroups {
            dns: names(Self::dns_router()),
            wait: names(Self::wait_router()),
        };
        let (selected, notes) = select_tools(
            &all,
            &groups,
            config.tools.as_deref(),
            config.enable_writes,
            config.enable_admin,
        )?;
        for note in notes {
            tracing::info!("{note}");
        }
        for name in &all {
            if !selected.contains(name) {
                tool_router.remove_route(name);
            }
        }
        tracing::info!(tools = ?selected, "registered {} tool(s)", selected.len());
        if !config.policy.is_empty() {
            if !config.enable_writes {
                tracing::warn!(
                    "VINYLDNS_MCP_POLICY_FILE is set but writes are disabled, so the policy has nothing to limit"
                );
            }
            let unusable = config.policy.types_unusable_in_batches();
            if !unusable.is_empty() {
                tracing::warn!(
                    types = ?unusable,
                    "the policy allows record types that batch changes cannot use; they work only with the record set tools"
                );
            }
            tracing::info!(policy = ?config.policy, "write policy loaded");
        }
        Ok(Self {
            client,
            pending: Arc::new(PendingStore::new(config.pending_ttl)),
            owner: Owner::local(),
            dns_policy: Arc::new(AddressPolicy::Unrestricted),
            confirmation: config.confirmation,
            writes_enabled: config.enable_writes,
            admin_enabled: config.enable_writes && config.enable_admin,
            dns_nameservers: config.dns_nameservers.clone(),
            dns_timeout: config.dns_timeout,
            policy: config.policy.clone(),
            groups: Arc::new(groups),
            tool_router,
        })
    }

    /// The group a tool belongs to: `read`, `write`, `admin`, `dns` or `wait`.
    pub fn tool_group(&self, name: &str) -> &'static str {
        self.groups.of(name)
    }

    /// This server acting for another caller: their client (credentials) and
    /// their plans. Tools, policy and settings stay the same. The HTTP
    /// transport makes one of these per request.
    pub fn for_caller(&self, client: VinylDnsClient, owner: Owner) -> Self {
        Self {
            client,
            owner,
            ..self.clone()
        }
    }

    /// Replaces the plan store, e.g. with one shared by every caller of an
    /// HTTP server and its per-user limits.
    pub fn with_pending_store(mut self, store: Arc<PendingStore>) -> Self {
        self.pending = store;
        self
    }

    /// Replaces the DNS outbound address policy (stdio: unrestricted).
    pub fn with_dns_policy(mut self, policy: AddressPolicy) -> Self {
        self.dns_policy = Arc::new(policy);
        self
    }

    // ----- read tools ------------------------------------------------------

    #[tool(
        description = "Check connectivity to VinylDNS: server status (version, whether processing is disabled) and whether the configured credentials are accepted.",
        annotations(title = "Check VinylDNS connection", read_only_hint = true, open_world_hint = true)
    )]
    async fn check_connection(&self) -> ToolResult {
        let status = self.client.get("status", &[]).await;
        let auth = self.client.get("groups", &[("maxItems", Some("1".into()))]).await;
        ok_json(json!({
            "status": match &status { Ok(v) => v.clone(), Err(e) => json!({ "error": e.to_string() }) },
            "credentials_valid": auth.is_ok(),
            "credentials_error": auth.err().map(|e| e.to_string()),
            "writes_enabled": self.writes_enabled,
            "admin_enabled": self.admin_enabled,
        }))
    }

    #[tool(
        description = "List DNS zones visible to the user. Returns zones and a `nextId` cursor for pagination.",
        annotations(title = "List zones", read_only_hint = true, open_world_hint = true)
    )]
    async fn list_zones(&self, Parameters(p): Parameters<ListZonesParams>) -> ToolResult {
        let v = api!(
            self.client
                .get(
                    "zones",
                    &[
                        ("nameFilter", p.name_filter),
                        ("startFrom", p.start_from),
                        ("maxItems", num(p.max_items)),
                        ("searchByAdminGroup", flag(p.search_by_admin_group)),
                        ("ignoreAccess", flag(p.ignore_access)),
                        ("includeReverse", flag(p.include_reverse)),
                    ],
                )
                .await
        );
        ok_json(v)
    }

    #[tool(
        description = "Get one zone by ID or by name (including its admin group, ACL rules, and whether it is shared).",
        annotations(title = "Get zone", read_only_hint = true, open_world_hint = true)
    )]
    async fn get_zone(&self, Parameters(p): Parameters<GetZoneParams>) -> ToolResult {
        let path = match (p.zone_id, p.zone_name) {
            (Some(id), _) if looks_like_uuid(id.trim()) => format!("zones/{}", segment(id.trim())),
            // Classless names can't go through zones/name/{name}: resolve the ID first.
            (Some(name), _) | (None, Some(name)) if name.contains('/') => {
                format!("zones/{}", segment(&zone!(self, &name)))
            }
            (Some(name), _) => format!(
                "zones/name/{}",
                segment(&format!("{}.", name.trim().trim_end_matches('.')))
            ),
            (None, Some(name)) => format!("zones/name/{}", segment(&name)),
            (None, None) => return tool_error("provide zone_id or zone_name"),
        };
        ok_json(api!(self.client.get(&path, &[]).await))
    }

    #[tool(
        description = "List the change history of a zone's settings (create/update/sync/delete of the zone itself).",
        annotations(title = "List zone changes", read_only_hint = true, open_world_hint = true)
    )]
    async fn list_zone_changes(&self, Parameters(mut p): Parameters<ZonePageParams>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        let path = format!("zones/{}/changes", segment(&p.zone_id));
        ok_json(api!(
            self.client
                .get(&path, &[("startFrom", p.start_from), ("maxItems", num(p.max_items))])
                .await
        ))
    }

    #[tool(
        description = "List record sets in a zone, optionally filtered by name, type, or owner group.",
        annotations(title = "List record sets", read_only_hint = true, open_world_hint = true)
    )]
    async fn list_record_sets(&self, Parameters(mut p): Parameters<ListRecordSetsParams>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        let path = format!("zones/{}/recordsets", segment(&p.zone_id));
        ok_json(api!(
            self.client
                .get(
                    &path,
                    &[
                        ("recordNameFilter", p.name_filter),
                        ("recordTypeFilter", p.type_filter),
                        ("recordOwnerGroupFilter", p.owner_group_filter),
                        ("startFrom", p.start_from),
                        ("maxItems", num(p.max_items)),
                        ("nameSort", p.name_sort),
                    ],
                )
                .await
        ))
    }

    #[tool(
        description = "Search record sets by name across all zones the user can see (e.g. to find which zone holds a name).",
        annotations(title = "Search record sets", read_only_hint = true, open_world_hint = true)
    )]
    async fn search_record_sets(&self, Parameters(p): Parameters<SearchRecordSetsParams>) -> ToolResult {
        ok_json(api!(
            self.client
                .get(
                    "recordsets",
                    &[
                        ("recordNameFilter", Some(p.name_filter)),
                        ("recordTypeFilter", p.type_filter),
                        ("recordOwnerGroupFilter", p.owner_group_filter),
                        ("startFrom", p.start_from),
                        ("maxItems", num(p.max_items)),
                    ],
                )
                .await
        ))
    }

    #[tool(
        description = "Get one record set by zone ID and record set ID.",
        annotations(title = "Get record set", read_only_hint = true, open_world_hint = true)
    )]
    async fn get_record_set(&self, Parameters(mut p): Parameters<RecordSetRef>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        let path = format!("zones/{}/recordsets/{}", segment(&p.zone_id), segment(&p.record_set_id));
        ok_json(api!(self.client.get(&path, &[]).await))
    }

    #[tool(
        description = "Get the status of a single record set change (Pending, Complete, Failed) — use after confirming a record set change. \
                       A 404 shortly after submission means the change is still queued; retry after a few seconds.",
        annotations(title = "Get record set change", read_only_hint = true, open_world_hint = true)
    )]
    async fn get_record_set_change(&self, Parameters(mut p): Parameters<RecordSetChangeRef>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        let path = format!(
            "zones/{}/recordsets/{}/changes/{}",
            segment(&p.zone_id),
            segment(&p.record_set_id),
            segment(&p.change_id)
        );
        ok_json(api!(self.client.get(&path, &[]).await))
    }

    #[tool(
        description = "List recent record set changes in a zone (an audit trail: who changed what, when, and the outcome).",
        annotations(title = "List record set changes", read_only_hint = true, open_world_hint = true)
    )]
    async fn list_record_set_changes(&self, Parameters(mut p): Parameters<ZonePageParams>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        let path = format!("zones/{}/recordsetchanges", segment(&p.zone_id));
        ok_json(api!(
            self.client
                .get(&path, &[("startFrom", p.start_from), ("maxItems", num(p.max_items))])
                .await
        ))
    }

    #[tool(
        description = "List batch change summaries (newest first), optionally filtered by approval status, user, or date range.",
        annotations(title = "List batch changes", read_only_hint = true, open_world_hint = true)
    )]
    async fn list_batch_changes(&self, Parameters(p): Parameters<ListBatchChangesParams>) -> ToolResult {
        ok_json(api!(
            self.client
                .get(
                    "zones/batchrecordchanges",
                    &[
                        ("approvalStatus", p.approval_status),
                        ("userName", p.user_name),
                        ("dateTimeRangeStart", p.date_time_range_start),
                        ("dateTimeRangeEnd", p.date_time_range_end),
                        ("ignoreAccess", flag(p.ignore_access)),
                        ("startFrom", num(p.start_from)),
                        ("maxItems", num(p.max_items)),
                    ],
                )
                .await
        ))
    }

    #[tool(
        description = "Get a batch change with the status and any validation errors of each single change.",
        annotations(title = "Get batch change", read_only_hint = true, open_world_hint = true)
    )]
    async fn get_batch_change(&self, Parameters(p): Parameters<IdParam>) -> ToolResult {
        let path = format!("zones/batchrecordchanges/{}", segment(&p.id));
        ok_json(api!(self.client.get(&path, &[]).await))
    }

    #[tool(
        description = "List groups the user belongs to (or all groups with ignore_access).",
        annotations(title = "List groups", read_only_hint = true, open_world_hint = true)
    )]
    async fn list_groups(&self, Parameters(p): Parameters<ListGroupsParams>) -> ToolResult {
        ok_json(api!(
            self.client
                .get(
                    "groups",
                    &[
                        ("groupNameFilter", p.name_filter),
                        ("ignoreAccess", flag(p.ignore_access)),
                        ("startFrom", p.start_from),
                        ("maxItems", num(p.max_items)),
                    ],
                )
                .await
        ))
    }

    #[tool(
        description = "Get a group by ID, including its members and admins.",
        annotations(title = "Get group", read_only_hint = true, open_world_hint = true)
    )]
    async fn get_group(&self, Parameters(p): Parameters<IdParam>) -> ToolResult {
        let path = format!("groups/{}", segment(&p.id));
        ok_json(api!(self.client.get(&path, &[]).await))
    }

    #[tool(
        description = "List the members of a group.",
        annotations(title = "List group members", read_only_hint = true, open_world_hint = true)
    )]
    async fn list_group_members(&self, Parameters(p): Parameters<GroupPageParams>) -> ToolResult {
        let path = format!("groups/{}/members", segment(&p.group_id));
        ok_json(api!(
            self.client
                .get(&path, &[("startFrom", p.start_from), ("maxItems", num(p.max_items))])
                .await
        ))
    }

    #[tool(
        description = "Look up a user by ID or user name (returns ID, user name, and group IDs).",
        annotations(title = "Get user", read_only_hint = true, open_world_hint = true)
    )]
    async fn get_user(&self, Parameters(p): Parameters<GetUserParams>) -> ToolResult {
        let path = format!("users/{}", segment(&p.user));
        ok_json(api!(self.client.get(&path, &[]).await))
    }

    // ----- write planning tools -------------------------------------------

    #[tool(
        description = "Plan creating a record set. Validates input and checks for an existing record set with the same name and type, \
                       then returns a preview and a confirmation token. NOTHING is changed until `confirm_change` is called with the token. \
                       Show the preview to the user before confirming.",
        annotations(
            title = "Plan: create record set",
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn plan_create_record_set(&self, Parameters(mut p): Parameters<PlanCreateRecordSetParams>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        let record_type = match normalize_type(&p.record_type) {
            Ok(t) => t,
            Err(e) => return tool_error(e),
        };
        if let Err(e) = validate_ttl(p.ttl).and_then(|_| validate_records(&record_type, &p.records)) {
            return tool_error(e);
        }

        let zone = api!(self.client.get(&format!("zones/{}", segment(&p.zone_id)), &[]).await);
        let zone_name = zone
            .pointer("/zone/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();

        let mut warnings = Vec::new();
        let existing = api!(
            self.client
                .get(
                    &format!("zones/{}/recordsets", segment(&p.zone_id)),
                    &[
                        ("recordNameFilter", Some(p.name.clone())),
                        ("recordTypeFilter", Some(record_type.clone()))
                    ],
                )
                .await
        );
        let conflict = existing
            .get("recordSets")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .find(|rs| rs.get("name").and_then(Value::as_str) == Some(p.name.as_str()));
        if let Some(rs) = conflict {
            warnings.push(format!(
                "A {record_type} record set named '{}' already exists (id {}); creating will fail with 409. Use plan_update_record_set instead.",
                p.name,
                rs.get("id").and_then(Value::as_str).unwrap_or("?")
            ));
        }
        if zone.pointer("/zone/shared").and_then(Value::as_bool) == Some(true) && p.owner_group_id.is_none() {
            warnings.push("This is a shared zone; consider setting owner_group_id so the record has an owner.".into());
        }

        let mut body = json!({
            "zoneId": p.zone_id,
            "name": p.name,
            "type": record_type,
            "ttl": p.ttl,
            "records": p.records,
        });
        if let Some(g) = &p.owner_group_id {
            body["ownerGroupId"] = json!(g);
        }

        let summary = format!(
            "Create {record_type} {} (ttl {}) with {} record(s)",
            fqdn(&p.name, &zone_name),
            p.ttl,
            p.records.len()
        );
        let facts = Facts::single(ChangeFacts {
            label: String::new(),
            zones: vec![zone_name.clone()],
            record_type: Some(record_type.clone()),
            ttl: TtlFact::Set(p.ttl),
        });
        self.store_plan(
            PlannedAction::CreateRecordSet {
                zone_id: p.zone_id,
                body: body.clone(),
            },
            facts,
            summary,
            json!({ "zone": zone_name, "request": body, "warnings": warnings }),
        )
    }

    #[tool(
        description = "Plan updating a record set's TTL, records, and/or owner group. Fetches the current record set, preserves fields you \
                       do not change (including ownerGroupId), and returns a before/after diff and a confirmation token. \
                       NOTHING is changed until `confirm_change` is called.",
        annotations(
            title = "Plan: update record set",
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn plan_update_record_set(&self, Parameters(mut p): Parameters<PlanUpdateRecordSetParams>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        if p.ttl.is_none() && p.records.is_none() && p.owner_group_id.is_none() {
            return tool_error("nothing to change: provide ttl, records, and/or owner_group_id");
        }
        let path = format!("zones/{}/recordsets/{}", segment(&p.zone_id), segment(&p.record_set_id));
        let current = api!(self.client.get(&path, &[]).await);
        let Some(rs) = current.get("recordSet").cloned() else {
            return tool_error("unexpected response: no recordSet in VinylDNS reply");
        };
        if let Err(e) = record_set_in_zone(&rs, &p.zone_id) {
            return tool_error(e);
        }
        let record_type = rs.get("type").and_then(Value::as_str).unwrap_or_default().to_string();
        if let Some(ttl) = p.ttl
            && let Err(e) = validate_ttl(ttl)
        {
            return tool_error(e);
        }
        if let Some(records) = &p.records
            && let Err(e) = validate_records(&record_type, records)
        {
            return tool_error(e);
        }

        let before = json!({
            "ttl": rs.get("ttl"),
            "records": rs.get("records"),
            "ownerGroupId": rs.get("ownerGroupId"),
        });
        let mut body = json!({
            "id": rs.get("id"),
            "zoneId": rs.get("zoneId"),
            "name": rs.get("name"),
            "type": rs.get("type"),
            "ttl": p.ttl.map(Value::from).or_else(|| rs.get("ttl").cloned()),
            "records": p.records.map(|r| json!(r)).or_else(|| rs.get("records").cloned()),
        });
        if let Some(owner) = p
            .owner_group_id
            .map(Value::from)
            .or_else(|| rs.get("ownerGroupId").cloned())
        {
            body["ownerGroupId"] = owner;
        }
        let after = json!({ "ttl": body["ttl"], "records": body["records"], "ownerGroupId": body.get("ownerGroupId") });
        if before == after {
            return tool_error("the requested values are identical to the current record set; nothing to do");
        }

        let ttl_fact = match p.ttl {
            Some(ttl) if rs.get("ttl").and_then(Value::as_i64) != Some(ttl) => TtlFact::Set(ttl),
            _ => TtlFact::NotSet,
        };
        let facts = Facts::single(ChangeFacts {
            label: String::new(),
            zones: match self.zone_names_for_policy(&p.zone_id).await {
                Ok(z) => z,
                Err(e) => return e,
            },
            record_type: Some(record_type.clone()),
            ttl: ttl_fact,
        });
        let summary = format!(
            "Update {record_type} {} ({})",
            rs.get("fqdn")
                .or_else(|| rs.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("?"),
            p.record_set_id
        );
        self.store_plan(
            PlannedAction::UpdateRecordSet {
                zone_id: p.zone_id,
                record_set_id: p.record_set_id,
                body: body.clone(),
            },
            facts,
            summary,
            json!({ "before": before, "after": after, "request": body }),
        )
    }

    #[tool(
        description = "Plan deleting a record set. Fetches it so the user can see exactly what will be removed, and returns a \
                       confirmation token. NOTHING is deleted until `confirm_change` is called.",
        annotations(
            title = "Plan: delete record set",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn plan_delete_record_set(&self, Parameters(mut p): Parameters<RecordSetRef>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        let path = format!("zones/{}/recordsets/{}", segment(&p.zone_id), segment(&p.record_set_id));
        let current = api!(self.client.get(&path, &[]).await);
        let Some(rs) = current.get("recordSet").cloned().filter(Value::is_object) else {
            return tool_error("unexpected response: no recordSet in VinylDNS reply");
        };
        if let Err(e) = record_set_in_zone(&rs, &p.zone_id) {
            return tool_error(e);
        }
        let Some(record_type) = rs.get("type").and_then(Value::as_str).map(str::to_string) else {
            return tool_error("unexpected response: the record set has no type");
        };
        let facts = Facts::single(ChangeFacts {
            label: String::new(),
            zones: match self.zone_names_for_policy(&p.zone_id).await {
                Ok(z) => z,
                Err(e) => return e,
            },
            record_type: Some(record_type),
            ttl: TtlFact::NotSet,
        });
        let summary = format!(
            "DELETE {} {} ({} record(s))",
            rs.get("type").and_then(Value::as_str).unwrap_or("?"),
            rs.get("fqdn")
                .or_else(|| rs.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("?"),
            rs.get("records").and_then(Value::as_array).map_or(0, Vec::len)
        );
        self.store_plan(
            PlannedAction::DeleteRecordSet {
                zone_id: p.zone_id,
                record_set_id: p.record_set_id,
            },
            facts,
            summary,
            json!({ "will_delete": rs }),
        )
    }

    #[tool(
        description = "Plan a batch change: several record adds/deletes, possibly across zones, applied together. A DeleteRecordSet \
                       plus an Add of the same name and type acts as an update. Returns a preview and a confirmation token; \
                       NOTHING is submitted until `confirm_change`. VinylDNS validates the batch on submission and may route it \
                       to manual review.",
        annotations(
            title = "Plan: batch change",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn plan_batch_change(&self, Parameters(p): Parameters<PlanBatchChangeParams>) -> ToolResult {
        if p.changes.is_empty() {
            return tool_error("a batch change needs at least one change");
        }
        let mut changes = Vec::with_capacity(p.changes.len());
        let mut lines = Vec::with_capacity(p.changes.len());
        let mut inputs = Vec::with_capacity(p.changes.len());
        for (i, c) in p.changes.iter().enumerate() {
            let record_type = c.record_type.trim().to_ascii_uppercase();
            inputs.push(BatchInput {
                input_name: c.input_name.clone(),
                record_type: record_type.clone(),
                ttl: match c.change_type {
                    BatchChangeType::Add => c.ttl.map_or(TtlFact::Unspecified, TtlFact::Set),
                    BatchChangeType::DeleteRecordSet => TtlFact::NotSet,
                },
            });
            let mut change = json!({
                "changeType": c.change_type,
                "inputName": c.input_name,
                "type": record_type,
            });
            match c.change_type {
                BatchChangeType::Add => {
                    let Some(record) = &c.record else {
                        return tool_error(format!("change {i}: Add requires `record`"));
                    };
                    if let Err(e) = validate_records(&record_type, std::slice::from_ref(record)) {
                        return tool_error(format!("change {i}: {e}"));
                    }
                    if let Some(ttl) = c.ttl {
                        if let Err(e) = validate_ttl(ttl) {
                            return tool_error(format!("change {i}: {e}"));
                        }
                        change["ttl"] = json!(ttl);
                    }
                    change["record"] = json!(record);
                    lines.push(format!(
                        "ADD {record_type} {} -> {}",
                        c.input_name,
                        Value::Object(record.clone())
                    ));
                }
                BatchChangeType::DeleteRecordSet => {
                    if let Some(record) = &c.record {
                        change["record"] = json!(record);
                        lines.push(format!(
                            "DELETE {record_type} {} record {}",
                            c.input_name,
                            Value::Object(record.clone())
                        ));
                    } else {
                        lines.push(format!("DELETE {record_type} {} (entire record set)", c.input_name));
                    }
                }
            }
            changes.push(change);
        }

        let mut body = json!({ "changes": changes });
        if let Some(c) = &p.comments {
            body["comments"] = json!(c);
        }
        if let Some(g) = &p.owner_group_id {
            body["ownerGroupId"] = json!(g);
        }
        if let Some(t) = &p.scheduled_time {
            body["scheduledTime"] = json!(t);
        }
        let allow_manual_review = p.allow_manual_review.unwrap_or(true);
        let summary = format!("Submit batch change with {} change(s)", changes.len());
        let facts = match self.batch_facts(inputs).await {
            Ok(f) => f,
            Err(e) => return tool_error(e),
        };
        self.store_plan(
            PlannedAction::SubmitBatchChange {
                body: body.clone(),
                allow_manual_review,
            },
            facts,
            summary,
            json!({ "changes": lines, "allow_manual_review": allow_manual_review, "request": body }),
        )
    }

    #[tool(
        description = "Plan cancelling one of your own batch changes that is waiting for manual review. Returns a confirmation token.",
        annotations(
            title = "Plan: cancel batch change",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn plan_cancel_batch_change(&self, Parameters(p): Parameters<IdParam>) -> ToolResult {
        let batch = api!(
            self.client
                .get(&format!("zones/batchrecordchanges/{}", segment(&p.id)), &[])
                .await
        );
        let approval = batch.get("approvalStatus").and_then(Value::as_str).unwrap_or_default();
        if approval != "PendingReview" {
            return tool_error(format!(
                "only batch changes in PendingReview can be cancelled; this one is '{approval}'"
            ));
        }
        let summary = format!(
            "Cancel batch change {} ({} change(s), comments: {})",
            p.id,
            batch.get("changes").and_then(Value::as_array).map_or(0, Vec::len),
            batch.get("comments").and_then(Value::as_str).unwrap_or("-")
        );
        self.store_plan(
            PlannedAction::CancelBatchChange { batch_change_id: p.id },
            Facts::default(),
            summary,
            json!({ "batch_change": batch }),
        )
    }

    // ----- pending change management --------------------------------------

    #[tool(
        description = "List planned changes that have not been confirmed or discarded yet.",
        annotations(title = "List pending changes", read_only_hint = true, open_world_hint = false)
    )]
    async fn list_pending_changes(&self) -> ToolResult {
        ok_json(json!({ "pending": self.pending.list(&self.owner) }))
    }

    #[tool(
        description = "Discard a planned change without applying it.",
        annotations(
            title = "Discard pending change",
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn discard_pending_change(&self, Parameters(p): Parameters<TokenParam>) -> ToolResult {
        let found = self.pending.discard(&self.owner, &p.token);
        ok_json(json!({ "discarded": found }))
    }

    #[tool(
        description = "Apply a planned change to VinylDNS. Only call this after the user has seen the plan's preview and explicitly \
                       agreed. If the client supports it, the user is asked to confirm in a dialog; declining discards the plan.",
        annotations(
            title = "Confirm and apply change",
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn confirm_change(
        &self,
        Parameters(p): Parameters<TokenParam>,
        ctx: RequestContext<RoleServer>,
    ) -> ToolResult {
        let change = match self.pending.peek(&self.owner, &p.token) {
            Ok(c) => c,
            Err(e) => return tool_error(e.to_string()),
        };

        if self.confirmation != ConfirmationMode::Token {
            let message = format!(
                "VinylDNS change requested by the assistant:\n\n{}\n\nDetails:\n{}\n\nApply this change?",
                change.summary,
                serde_json::to_string_pretty(&change.preview).unwrap_or_default()
            );
            // On protocol 2026-07-28 or later a server may not send the client
            // requests, so don't try: rmcp would refuse. The error-message check
            // in `elicitation_unavailable` is only a fallback for this.
            let decision = if forbids_server_requests(ctx.protocol_version().as_ref()) {
                Err(ElicitationError::CapabilityNotSupported)
            } else {
                ctx.peer.elicit::<ConfirmDecision>(message).await
            };
            match decision {
                Ok(Some(ConfirmDecision { confirm: true })) => {}
                Ok(_) | Err(ElicitationError::UserDeclined) => {
                    self.pending.discard(&self.owner, &p.token);
                    return tool_error("The user declined this change; it was discarded and nothing was applied.");
                }
                Err(ElicitationError::UserCancelled) => {
                    return tool_error(
                        "The user dismissed the confirmation; nothing was applied. The plan is still pending.",
                    );
                }
                Err(e) if elicitation_unavailable(&e) && self.confirmation == ConfirmationMode::Auto => {
                    tracing::info!(reason = %e, "elicitation unavailable; relying on the client's tool-call approval");
                }
                Err(e) if elicitation_unavailable(&e) => {
                    return tool_error(
                        "This server requires interactive confirmation (VINYLDNS_MCP_CONFIRMATION=elicit), \
                         but this MCP client cannot be asked: it does not support elicitation, or it uses MCP \
                         protocol 2026-07-28 or later, where a server can no longer send it requests during a \
                         tool call. Nothing was applied.",
                    );
                }
                Err(e) => return tool_error(format!("confirmation failed: {e}; nothing was applied")),
            }
        }

        let change = match self.pending.take(&self.owner, &p.token) {
            Ok(c) => c,
            Err(e) => return tool_error(e.to_string()),
        };
        self.apply(change).await
    }
}

impl VinylDnsServer {
    /// Accepts a zone ID or a zone name (with or without the trailing dot) and
    /// returns the zone ID. Names are looked up with `GET /zones/name/{name}`,
    /// classless reverse zone names through the zone list.
    async fn resolve_zone(&self, zone: &str) -> Result<String, ToolResult> {
        let zone = zone.trim();
        if zone.is_empty() {
            return Err(tool_error(
                "zone_id is empty: give a zone ID or a zone name such as example.com.",
            ));
        }
        if looks_like_uuid(zone) {
            return Ok(zone.to_string());
        }
        let name = format!("{}.", zone.trim_end_matches('.'));
        if name.contains('/') {
            // RFC 2317 classless names hold a "/", which zones/name/{name} can't
            // carry (an encoded slash breaks the request signature).
            return match self
                .managed_zone(&name, &lookup::LookupCache::new(self.dns_timeout))
                .await
            {
                Ok(Some(z)) => Ok(z.id),
                Ok(None) => Err(tool_error(format!(
                    "no zone named {name} exists in VinylDNS; check the name with list_zones"
                ))),
                Err(e) => Err(tool_error(e)),
            };
        }
        match self.client.get(&format!("zones/name/{}", segment(&name)), &[]).await {
            Ok(v) => v
                .pointer("/zone/id")
                .and_then(Value::as_str)
                .map(str::to_string)
                .ok_or_else(|| tool_error(format!("unexpected VinylDNS response when looking up zone {name}"))),
            Err(e) if e.status().map(|s| s.as_u16()) == Some(404) => Err(tool_error(format!(
                "no zone named {name} exists in VinylDNS; check the name with list_zones"
            ))),
            Err(e) => Err(api_error(e)),
        }
    }

    /// The zone name for policy facts, fetched only when the policy has zone rules.
    async fn zone_names_for_policy(&self, zone_id: &str) -> Result<Vec<String>, ToolResult> {
        if !self.policy.has_zone_rules() {
            return Ok(Vec::new());
        }
        match self.client.get(&format!("zones/{}", segment(zone_id)), &[]).await {
            Ok(v) => Ok(vec![
                v.pointer("/zone/name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string(),
            ]),
            Err(e) => Err(api_error(e)),
        }
    }

    /// Whether a zone with exactly this name exists in VinylDNS. Only a 404
    /// means "no"; any other failure refuses the plan.
    async fn zone_exists(&self, name: &str, cache: &mut ZoneCache) -> Result<bool, String> {
        if let Some(found) = cache.exists.get(name) {
            return Ok(*found);
        }
        let found = if name.contains('/') {
            // Classless zone names are looked up through the zone list with an
            // exact filter (the trailing dot makes VinylDNS's LIKE exact), not
            // through /zones/name/ with an encoded "/" in the path.
            let page = self
                .client
                .get(
                    "zones",
                    &[
                        ("nameFilter", Some(name.to_string())),
                        ("ignoreAccess", Some("true".into())),
                        ("maxItems", Some("100".into())),
                    ],
                )
                .await
                .map_err(|e| format!("policy: could not look up zone {name}: {e}"))?;
            page.get("zones")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|z| z.get("name").and_then(Value::as_str))
                .any(|n| n.eq_ignore_ascii_case(name))
        } else {
            match self.client.get(&format!("zones/name/{}", segment(name)), &[]).await {
                Ok(_) => true,
                Err(e) if e.status().map(|s| s.as_u16()) == Some(404) => false,
                Err(e) => return Err(format!("policy: could not look up zone {name}: {e}")),
            }
        };
        cache.exists.insert(name.to_string(), found);
        Ok(found)
    }

    /// Classless reverse zones below an IPv4 /24 zone name (all users' zones).
    async fn classless_children(&self, base: &str, cache: &mut ZoneCache) -> Result<Vec<String>, String> {
        if let Some(found) = cache.children.get(base) {
            return Ok(found.clone());
        }
        let suffix = format!(".{base}");
        let filter = format!("*.{}", base.trim_end_matches('.'));
        let page = self
            .client
            .get(
                "zones",
                &[
                    ("nameFilter", Some(filter)),
                    ("ignoreAccess", Some("true".into())),
                    ("maxItems", Some("100".into())),
                ],
            )
            .await
            .map_err(|e| format!("policy: could not list reverse zones below {base}: {e}"))?;
        // VinylDNS pages this list without sorting it (GROUP BY with no ORDER BY),
        // so later pages can skip zones. Rather than risk missing a read-only
        // zone, refuse when there is more than one page.
        if page
            .get("nextId")
            .and_then(Value::as_str)
            .is_some_and(|n| !n.is_empty())
        {
            return Err(format!(
                "policy: more than 100 reverse zones lie below {base}; they cannot be listed reliably, so the change is refused"
            ));
        }
        let found: Vec<String> = page
            .get("zones")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|z| z.get("name").and_then(Value::as_str))
            .map(|n| n.to_ascii_lowercase())
            .filter(|n| n.ends_with(&suffix))
            .collect();
        cache.children.insert(base.to_string(), found.clone());
        Ok(found)
    }

    /// The zones a batch change input can land in, following VinylDNS's own zone
    /// discovery (`BatchChangeService.zoneDiscovery`). Where VinylDNS's choice
    /// depends on server settings or classless delegation, every candidate is
    /// returned, so the policy must allow all of them.
    async fn batch_input_zones(&self, input: &BatchInput, cache: &mut ZoneCache) -> Result<Vec<String>, String> {
        if input.record_type == "PTR" {
            return match ptr_target(&input.input_name) {
                None => Err("policy: a PTR change's input name must be an IP address".into()),
                Some(PtrTarget::V4Base(base)) => {
                    let mut zones = self.classless_children(&base, cache).await?;
                    if self.zone_exists(&base, cache).await? {
                        zones.push(base.clone());
                    }
                    if zones.is_empty() {
                        Err(format!("policy: no VinylDNS zone contains {}", input.input_name))
                    } else {
                        Ok(zones)
                    }
                }
                Some(PtrTarget::V6Full(full)) => {
                    let mut zones = Vec::new();
                    for candidate in v6_candidates(&full) {
                        if self.zone_exists(&candidate, cache).await? {
                            zones.push(candidate);
                        }
                    }
                    if zones.is_empty() {
                        Err(format!("policy: no VinylDNS zone contains {}", input.input_name))
                    } else {
                        Ok(zones)
                    }
                }
            };
        }
        for candidate in forward_candidates(&input.input_name) {
            if self.zone_exists(&candidate, cache).await? {
                return Ok(vec![candidate]);
            }
        }
        Err(format!("policy: no VinylDNS zone contains {}", input.input_name))
    }

    /// Policy facts for a batch change (submitted here or being approved).
    pub(super) async fn batch_facts(&self, inputs: Vec<BatchInput>) -> Result<Facts, String> {
        // The size limit is cheap to check; do it before any zone lookups.
        self.policy.check(&Facts {
            changes: Vec::new(),
            batch_size: Some(inputs.len()),
        })?;
        let mut cache = ZoneCache::default();
        let mut changes = Vec::with_capacity(inputs.len());
        for (i, input) in inputs.iter().enumerate() {
            let label = format!("change {i} ({})", input.input_name);
            let zones = if self.policy.has_zone_rules() {
                self.batch_input_zones(input, &mut cache)
                    .await
                    .map_err(|e| format!("{label}: {e}"))?
            } else {
                Vec::new()
            };
            changes.push(ChangeFacts {
                label,
                zones,
                record_type: Some(input.record_type.clone()),
                ttl: input.ttl,
            });
        }
        Ok(Facts {
            batch_size: Some(changes.len()),
            changes,
        })
    }

    /// Checks a plan against the policy and stores it. This is the only way to
    /// create a pending change: [`PendingStore::insert`] takes an approval.
    fn store_plan(&self, action: PlannedAction, facts: Facts, summary: String, preview: Value) -> ToolResult {
        let approved = match self.policy.approve(action, facts) {
            Ok(a) => a,
            Err(e) => return tool_error(e),
        };
        match self.pending.insert(&self.owner, approved, summary, preview) {
            Ok(change) => ok_json(json!({
                "status": "pending_confirmation",
                "token": change.token,
                "summary": change.summary,
                "expires_in_seconds": self.pending.ttl().as_secs(),
                "preview": change.preview,
                "next_step": "Show this preview to the user. Only if they approve, call confirm_change with the token; otherwise call discard_pending_change.",
            })),
            Err(e) => tool_error(e.to_string()),
        }
    }

    /// Executes a confirmed plan against the VinylDNS API.
    pub(crate) async fn apply(&self, change: PendingChange) -> ToolResult {
        // The policy cannot change while the server runs, but checking the stored
        // facts here keeps this single choke point safe on its own.
        if let Err(e) = self.policy.verify(&change.action, &change.facts) {
            return tool_error(e);
        }
        tracing::info!(kind = change.action.kind(), summary = %change.summary, "applying confirmed change");
        let (result, follow_up) = match &change.action {
            PlannedAction::CreateRecordSet { zone_id, body } => (
                self.client
                    .post(&format!("zones/{}/recordsets", segment(zone_id)), &[], Some(body))
                    .await,
                "Processing is asynchronous: call wait_for_change with kind record_set_change, this zone, recordSet.id and this change's id.",
            ),
            PlannedAction::UpdateRecordSet {
                zone_id,
                record_set_id,
                body,
            } => (
                self.client
                    .put(
                        &format!("zones/{}/recordsets/{}", segment(zone_id), segment(record_set_id)),
                        body,
                    )
                    .await,
                "Processing is asynchronous: call wait_for_change with kind record_set_change, this zone, recordSet.id and this change's id.",
            ),
            PlannedAction::DeleteRecordSet { zone_id, record_set_id } => (
                self.client
                    .delete(
                        &format!("zones/{}/recordsets/{}", segment(zone_id), segment(record_set_id)),
                        None,
                    )
                    .await,
                "Processing is asynchronous: call wait_for_change with kind record_set_change, this zone, recordSet.id and this change's id.",
            ),
            PlannedAction::SubmitBatchChange {
                body,
                allow_manual_review,
            } => (
                self.client
                    .post(
                        "zones/batchrecordchanges",
                        &[("allowManualReview", Some(allow_manual_review.to_string()))],
                        Some(body),
                    )
                    .await,
                "Call wait_for_change with kind batch_change and the returned id. Status PendingReview means an administrator must approve it.",
            ),
            PlannedAction::CancelBatchChange { batch_change_id } => (
                self.client
                    .post(
                        &format!("zones/batchrecordchanges/{}/cancel", segment(batch_change_id)),
                        &[],
                        None,
                    )
                    .await,
                "The batch change is cancelled and will not be applied.",
            ),
            admin_action => self.apply_admin(admin_action).await,
        };
        match result {
            Ok(v) => ok_json(json!({ "applied": change.summary, "result": v, "next_step": follow_up })),
            Err(e) => {
                tracing::warn!(error = %e, "VinylDNS rejected confirmed change");
                api_error(e)
            }
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for VinylDnsServer {
    fn get_info(&self) -> ServerConfig {
        let mode = match (self.writes_enabled, self.admin_enabled) {
            (false, _) => "Read-only mode: no tools can change DNS.",
            (true, false) => {
                "Writes are ENABLED but always two-step: plan_* tools only return a preview and a token; \
                 confirm_change applies it. Always show the preview to the user and get explicit approval before confirm_change."
            }
            (true, true) => {
                "Writes and ADMIN tools (zone management, batch review) are ENABLED, always two-step: plan_* tools \
                 only return a preview and a token; confirm_change applies it. Always show the preview to the user and \
                 get explicit approval before confirm_change. Zone changes affect every record in the zone."
            }
        };
        let policy = match (self.writes_enabled, self.policy.summary()) {
            (true, Some(s)) => format!(" {s}"),
            _ => String::new(),
        };
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(
                Implementation::new("vinyldns-mcp", env!("CARGO_PKG_VERSION"))
                    .with_title("VinylDNS")
                    .with_description("Manage DNS zones, records and batch changes in VinylDNS"),
            )
            .with_instructions(format!(
                "Tools for the VinylDNS DNS management API. Wherever a tool takes zone_id, a zone name such as example.com. works too. Record set IDs \
                 are UUIDs: find them with list_record_sets / search_record_sets. Changes are processed \
                 asynchronously: wait_for_change waits for them to finish. To verify that VinylDNS matches what DNS actually serves, use \
                 check_record_set_dns or check_zone_dns. {mode}{policy}"
            ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_tools() -> (Vec<String>, ToolGroups) {
        let names = |r: ToolRouter<VinylDnsServer>| -> Vec<String> {
            r.list_all().into_iter().map(|t| t.name.to_string()).collect()
        };
        let all = names(
            VinylDnsServer::tool_router()
                + VinylDnsServer::admin_router()
                + VinylDnsServer::dns_router()
                + VinylDnsServer::wait_router(),
        );
        let groups = ToolGroups {
            dns: names(VinylDnsServer::dns_router()),
            wait: names(VinylDnsServer::wait_router()),
        };
        (all, groups)
    }

    #[test]
    fn every_tool_has_a_group_and_the_const_lists_are_real_tools() {
        let (all, groups) = all_tools();
        for name in WRITE_TOOLS.iter().chain(ADMIN_TOOLS) {
            assert!(all.iter().any(|n| n == name), "{name} is listed but not a tool");
        }
        assert_eq!(groups.of("list_pending_changes"), "write");
        assert_eq!(groups.of("list_deleted_zones"), "read");
        assert_eq!(groups.of("list_backend_ids"), "read");
        assert_eq!(groups.of("plan_sync_zone"), "admin");
        assert_eq!(groups.of("check_zone_dns"), "dns");
        assert_eq!(groups.of("wait_for_change"), "wait");
        // Selecting the groups one by one covers every tool exactly once
        // (ignoring the companions added to plan_* tools).
        let mut count = std::collections::BTreeMap::<String, usize>::new();
        for g in ["read", "write", "admin", "dns", "wait"] {
            let (set, _) = select_tools(&all, &groups, Some(&[g.to_string()]), true, true).unwrap();
            for n in set.into_iter().filter(|n| groups.of(n) == g) {
                *count.entry(n).or_default() += 1;
            }
        }
        for n in &all {
            assert_eq!(count.get(n), Some(&1), "{n} should be in exactly one group");
        }
    }

    #[test]
    fn unset_allowlist_follows_the_write_settings() {
        let (all, groups) = all_tools();
        let (read_only, _) = select_tools(&all, &groups, None, false, false).unwrap();
        assert!(
            read_only
                .iter()
                .all(|n| groups.of(n) != "write" && groups.of(n) != "admin")
        );
        let (everything, _) = select_tools(&all, &groups, None, true, true).unwrap();
        assert_eq!(everything.len(), all.len());
    }

    #[test]
    fn plan_tools_bring_their_companions() {
        let (all, groups) = all_tools();
        let (set, notes) = select_tools(&all, &groups, Some(&["plan_sync_zone".to_string()]), true, true).unwrap();
        for c in PLAN_COMPANIONS {
            assert!(set.contains(*c));
        }
        assert!(notes[0].contains("added"));
        let (_, notes) = select_tools(&all, &groups, Some(&["confirm_change".to_string()]), true, false).unwrap();
        assert!(notes[0].contains("nothing to confirm"));
    }

    #[test]
    fn forbids_server_requests_from_protocol_2026_07_28() {
        assert!(!forbids_server_requests(None));
        assert!(!forbids_server_requests(Some(&ProtocolVersion::V_2025_11_25)));
        assert!(forbids_server_requests(Some(&ProtocolVersion::V_2026_07_28)));
    }

    #[test]
    fn elicitation_unavailable_covers_new_protocol_refusals_only() {
        use rmcp::model::ErrorData;
        use rmcp::service::ServiceError;
        assert!(elicitation_unavailable(&ElicitationError::CapabilityNotSupported));
        let refused = ServiceError::McpError(ErrorData::invalid_request(
            "server-to-client requests are not allowed on protocol 2026-07-28 or later; return InputRequiredResult instead",
            None,
        ));
        assert!(elicitation_unavailable(&ElicitationError::Service(refused)));
        let other = ServiceError::McpError(ErrorData::invalid_request("something else", None));
        assert!(!elicitation_unavailable(&ElicitationError::Service(other)));
        assert!(!elicitation_unavailable(&ElicitationError::UserDeclined));
    }

    #[test]
    fn edit_distance_counts_edits() {
        assert_eq!(edit_distance("list_zones", "list_zones"), 0);
        assert_eq!(edit_distance("lsit_zones", "list_zones"), 2);
        assert_eq!(edit_distance("", "abc"), 3);
    }

    #[test]
    fn uuids_are_told_apart_from_zone_names() {
        assert!(looks_like_uuid("2467dc05-68eb-4498-a9d5-78d24bb0893c"));
        assert!(looks_like_uuid("2467DC05-68EB-4498-A9D5-78D24BB0893C"));
        assert!(!looks_like_uuid("example.com."));
        assert!(!looks_like_uuid("2467dc05-68eb-4498-a9d5-78d24bb0893"));
        assert!(!looks_like_uuid("2467dc05x68eb-4498-a9d5-78d24bb0893c"));
        assert!(!looks_like_uuid("gggggggg-68eb-4498-a9d5-78d24bb0893c"));
    }

    #[test]
    fn fqdn_handles_relative_absolute_and_apex() {
        assert_eq!(fqdn("www", "example.com."), "www.example.com.");
        assert_eq!(fqdn("www", "example.com"), "www.example.com.");
        assert_eq!(fqdn("@", "example.com."), "example.com.");
        assert_eq!(fqdn("example.com.", "example.com."), "example.com.");
        assert_eq!(fqdn("a.other.", "example.com."), "a.other.");
    }

    #[test]
    fn record_validation() {
        let rec = |pairs: &[(&str, Value)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect::<Map<_, _>>()
        };
        assert!(validate_records("A", &[rec(&[("address", json!("10.0.0.1"))])]).is_ok());
        assert!(validate_records("A", &[]).is_err());
        assert!(
            validate_records("MX", &[rec(&[("exchange", json!("mx."))])])
                .unwrap_err()
                .contains("preference")
        );
        let cname = rec(&[("cname", json!("a."))]);
        assert!(validate_records("CNAME", &[cname.clone(), cname]).is_err());
    }

    #[test]
    fn type_and_ttl_validation() {
        assert_eq!(normalize_type(" aaaa ").unwrap(), "AAAA");
        assert!(normalize_type("SOA").unwrap_err().contains("read-only"));
        assert!(normalize_type("BOGUS").is_err());
        assert!(validate_ttl(29).is_err());
        assert!(validate_ttl(30).is_ok());
    }
}
