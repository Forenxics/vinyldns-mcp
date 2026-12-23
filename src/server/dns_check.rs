//! Read-only tools that compare VinylDNS's records with live DNS.

use std::net::SocketAddr;

use futures_util::{StreamExt, stream};
use rmcp::{
    handler::server::wrapper::Parameters,
    schemars::{self, JsonSchema},
    tool, tool_router,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use super::delegation::DelegationCtx;
use super::{ToolResult, VinylDnsServer, api_error, fqdn, ok_json, tool_error};
use crate::client::segment;
use crate::dns::{self, SyncStatus};
use crate::dns_policy::{Origin, Refused, Target};

/// Default and maximum number of record sets `check_zone_dns` inspects.
const DEFAULT_ZONE_LIMIT: usize = 200;
pub(super) const MAX_ZONE_LIMIT: usize = 1000;
/// Record sets checked in parallel.
pub(super) const CONCURRENCY: usize = 8;
/// Full per-record-set detail is included for at most this many problems.
pub(super) const MAX_DETAILED_PROBLEMS: usize = 50;

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckRecordSetDnsParams {
    /// Zone ID (UUID) or zone name, e.g. `example.com.`.
    pub zone_id: String,
    /// Record set ID (UUID).
    pub record_set_id: String,
    /// Nameservers to query (`ip`, `ip:port` or `host[:port]`). Default: the server's configured
    /// list, otherwise the zone's authoritative nameservers from its NS records.
    #[serde(default)]
    pub nameservers: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckZoneDnsParams {
    /// Zone ID (UUID) or zone name, e.g. `example.com.`.
    pub zone_id: String,
    /// Nameservers to query; see `check_record_set_dns`.
    #[serde(default)]
    pub nameservers: Option<Vec<String>>,
    /// Only record sets whose name matches this filter (supports `*`).
    #[serde(default)]
    pub name_filter: Option<String>,
    /// Only these record types, comma-separated, e.g. `A,CNAME`.
    #[serde(default)]
    pub type_filter: Option<String>,
    /// Maximum record sets to check (default 200, max 1000).
    #[serde(default)]
    pub max_record_sets: Option<usize>,
    /// Also list the names of record sets that are in sync (default false: counts only).
    #[serde(default)]
    pub include_in_sync: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckForwardReverseParams {
    /// Zone ID (UUID) or zone name. A forward zone checks its A/AAAA records against PTRs; a reverse
    /// zone (`in-addr.arpa.` or `ip6.arpa.`) checks its PTRs against A/AAAA records.
    pub zone_id: String,
    /// Only record sets whose name matches this filter (supports `*`).
    #[serde(default)]
    pub name_filter: Option<String>,
    /// Maximum record sets to check (default 200, max 1000).
    #[serde(default)]
    pub max_record_sets: Option<usize>,
    /// Also list the addresses that are consistent (default false: counts only).
    #[serde(default)]
    pub include_ok: Option<bool>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckDelegationsParams {
    /// Zone ID (UUID) or zone name, e.g. `example.com.`.
    pub zone_id: String,
    /// Also check NS record sets below the apex that delegate subzones (default true).
    #[serde(default)]
    pub include_subzones: Option<bool>,
    /// Maximum subzone delegations to check (default 20, max 200).
    #[serde(default)]
    pub max_delegations: Option<usize>,
    /// Addresses to use for nameserver host names that don't resolve from here (private or
    /// split-horizon DNS), e.g. `{"ns1.example.com.": ["10.0.0.53", "10.0.0.54:5353"]}`.
    #[serde(default)]
    pub nameserver_addresses: Option<std::collections::HashMap<String, Vec<String>>>,
}

/// Default and maximum subzone delegations `check_delegations` inspects.
const DEFAULT_DELEGATIONS: usize = 20;
const MAX_DELEGATIONS: usize = 200;
/// Overall time budget for `check_delegations`.
const DELEGATION_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);
/// Delegations probed at the same time (each probes up to `CONCURRENCY` addresses).
const DELEGATION_CONCURRENCY: usize = 4;

/// A nameserver to query and whether the DNS address policy admits it.
struct Nameserver {
    label: String,
    addr: SocketAddr,
    target: Result<Target, Refused>,
}

/// Parses `ip` or `ip:port` / `[v6]:port` (port 53 by default).
fn parse_address(spec: &str) -> Result<SocketAddr, String> {
    let spec = spec.trim();
    spec.parse::<SocketAddr>()
        .or_else(|_| spec.parse::<std::net::IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(|_| format!("'{spec}' is not an IP address or ip:port"))
}

/// Overall severity across nameservers: the worst result wins.
fn severity(s: SyncStatus) -> u8 {
    match s {
        SyncStatus::InSync => 0,
        SyncStatus::Error => 1,
        SyncStatus::TtlMismatch => 2,
        SyncStatus::MissingInDns => 3,
        SyncStatus::Mismatch => 4,
    }
}

fn status_name(s: SyncStatus) -> &'static str {
    match s {
        SyncStatus::InSync => "in_sync",
        SyncStatus::TtlMismatch => "ttl_mismatch",
        SyncStatus::Mismatch => "mismatch",
        SyncStatus::MissingInDns => "missing_in_dns",
        SyncStatus::Error => "error",
    }
}

impl VinylDnsServer {
    /// Picks the nameservers to query: explicit parameter, then configuration,
    /// then discovery from the zone's NS records. Each address is checked
    /// against the DNS address policy once, here.
    async fn nameservers_for(
        &self,
        zone_name: &str,
        requested: Option<Vec<String>>,
    ) -> Result<(Vec<Nameserver>, &'static str), String> {
        let (specs, source, origin) = match requested.filter(|v| !v.is_empty()) {
            Some(v) => {
                // Refuse before resolving anything the caller named.
                self.dns_policy.check_caller_count(v.len()).map_err(|e| e.to_string())?;
                (v, "parameter", Origin::Caller)
            }
            None if !self.dns_nameservers.is_empty() => {
                (self.dns_nameservers.clone(), "configuration", Origin::Operator)
            }
            None => {
                let found = dns::discover_nameservers(zone_name).await?;
                let out = found
                    .into_iter()
                    .map(|(label, addr)| self.nameserver(label, addr, Origin::Discovered))
                    .collect();
                return Ok((out, "NS records"));
            }
        };
        let mut addrs = Vec::new();
        for spec in specs {
            for addr in dns::resolve_nameserver(&spec).await? {
                addrs.push((spec.clone(), addr));
            }
        }
        if origin == Origin::Caller {
            self.dns_policy
                .check_caller_count(addrs.len())
                .map_err(|e| e.to_string())?;
        }
        let out = addrs
            .into_iter()
            .map(|(label, addr)| self.nameserver(label, addr, origin))
            .collect();
        Ok((out, source))
    }

    fn nameserver(&self, label: String, addr: SocketAddr, origin: Origin) -> Nameserver {
        Nameserver {
            target: self.dns_policy.admit(addr, origin),
            label,
            addr,
        }
    }

    /// Compares one record set (as returned by VinylDNS) with each nameserver.
    async fn check_one(&self, zone_name: &str, rs: &Value, servers: &[Nameserver]) -> Value {
        let name = rs.get("name").and_then(Value::as_str).unwrap_or_default();
        let rtype_name = rs.get("type").and_then(Value::as_str).unwrap_or_default();
        let fqdn = fqdn(name, zone_name);
        let base = json!({ "name": fqdn, "type": rtype_name, "record_set_id": rs.get("id") });

        let skip = |reason: &str| {
            let mut v = base.clone();
            v["status"] = json!("skipped");
            v["reason"] = json!(reason);
            v
        };
        if rtype_name.eq_ignore_ascii_case("SOA") {
            return skip("SOA serial numbers change on every update, so SOA is not compared");
        }
        let Some(rtype) = dns::record_type(rtype_name) else {
            return skip("record type not supported by the DNS check");
        };
        let records: Vec<Map<String, Value>> = rs
            .get("records")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_object().cloned())
            .collect();
        let mut expected: Vec<String> = records
            .iter()
            .filter_map(|r| dns::canonical_vinyldns(rtype_name, r))
            .collect();
        expected.sort();
        expected.dedup();
        let expected_ttl = rs
            .get("ttl")
            .and_then(Value::as_u64)
            .and_then(|t| u32::try_from(t).ok());

        let mut worst = SyncStatus::InSync;
        let mut answers: Vec<Vec<String>> = Vec::new();
        let mut notes = Vec::new();
        let mut results = Vec::with_capacity(servers.len());
        for Nameserver { label, addr, target } in servers {
            let target = match target {
                Ok(t) => *t,
                Err(refused) => {
                    if severity(SyncStatus::Error) > severity(worst) {
                        worst = SyncStatus::Error;
                    }
                    results.push(json!({
                        "nameserver": label,
                        "address": addr.to_string(),
                        "status": "refused_by_policy",
                        "error": refused.0,
                    }));
                    continue;
                }
            };
            let entry = match dns::query(target, &fqdn, rtype, self.dns_timeout).await {
                Ok(answer) => {
                    let cmp = dns::compare(&expected, expected_ttl, &answer);
                    if !answer.authoritative {
                        notes.push(format!(
                            "{label} answered without the authoritative flag (a cache, a forwarder, or a network that intercepts DNS traffic?); its TTLs are not compared and its data may be stale"
                        ));
                    }
                    answers.push(answer.records.clone());
                    if severity(cmp.status) > severity(worst) {
                        worst = cmp.status;
                    }
                    json!({
                        "nameserver": label,
                        "address": addr.to_string(),
                        "status": status_name(cmp.status),
                        "rcode": answer.rcode,
                        "authoritative": answer.authoritative,
                        "ttl": answer.ttl,
                        "records": answer.records,
                        "only_in_vinyldns": cmp.only_in_vinyldns,
                        "only_in_dns": cmp.only_in_dns,
                        "via_tcp": answer.via_tcp,
                    })
                }
                Err(error) => {
                    if severity(SyncStatus::Error) > severity(worst) {
                        worst = SyncStatus::Error;
                    }
                    json!({ "nameserver": label, "address": addr.to_string(), "status": "error", "error": error })
                }
            };
            results.push(entry);
        }
        answers.dedup();
        if answers.len() > 1 {
            notes.push("Nameservers disagree with each other (a secondary may be lagging behind the primary).".into());
        }
        let rs_status = rs.get("status").and_then(Value::as_str).unwrap_or("Active");
        if rs_status != "Active" && worst != SyncStatus::InSync {
            notes.push(format!(
                "The record set is '{rs_status}' in VinylDNS: a change is in progress, so differences may be temporary."
            ));
        }
        if expected.len() < records.len() {
            notes.push("Some VinylDNS record data could not be interpreted and was left out of the comparison.".into());
        }
        notes.dedup();

        let mut v = base;
        v["status"] = json!(status_name(worst));
        v["vinyldns"] = json!({ "ttl": expected_ttl, "records": expected, "status": rs_status });
        v["nameservers"] = json!(results);
        if !notes.is_empty() {
            v["notes"] = json!(notes);
        }
        v
    }

    /// Up to `limit` record sets of a zone, page by page, and whether more exist.
    pub(super) async fn collect_record_sets(
        &self,
        zone_id: &str,
        name_filter: Option<String>,
        type_filter: Option<String>,
        limit: usize,
    ) -> Result<(Vec<Value>, bool), crate::client::ApiError> {
        let path = format!("zones/{}/recordsets", segment(zone_id));
        let mut record_sets: Vec<Value> = Vec::new();
        let mut start_from: Option<String> = None;
        loop {
            let page = self
                .client
                .get(
                    &path,
                    &[
                        ("recordNameFilter", name_filter.clone()),
                        ("recordTypeFilter", type_filter.clone()),
                        ("startFrom", start_from.clone()),
                        ("maxItems", Some("100".into())),
                    ],
                )
                .await?;
            record_sets.extend(
                page.get("recordSets")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default(),
            );
            start_from = page.get("nextId").and_then(|v| match v {
                Value::String(s) if !s.is_empty() => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            });
            if record_sets.len() >= limit {
                let truncated = start_from.is_some() || record_sets.len() > limit;
                record_sets.truncate(limit);
                return Ok((record_sets, truncated));
            }
            if start_from.is_none() {
                return Ok((record_sets, false));
            }
        }
    }

    pub(super) async fn zone_name(&self, zone_id: &str) -> Result<String, crate::client::ApiError> {
        let v = self.client.get(&format!("zones/{}", segment(zone_id)), &[]).await?;
        Ok(v.pointer("/zone/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string())
    }
}

#[tool_router(router = dns_router, vis = "pub(super)")]
impl VinylDnsServer {
    #[tool(
        description = "Check whether one record set in VinylDNS matches what DNS actually serves. Queries the zone's \
                       authoritative nameservers directly (no caches) and reports, per nameserver, whether the records \
                       and TTL match: in_sync, ttl_mismatch, mismatch, missing_in_dns or error. Read-only.",
        annotations(
            title = "Check record set against DNS",
            read_only_hint = true,
            open_world_hint = true
        )
    )]
    async fn check_record_set_dns(&self, Parameters(mut p): Parameters<CheckRecordSetDnsParams>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        let zone_name = api!(self.zone_name(&p.zone_id).await);
        let rs = api!(
            self.client
                .get(
                    &format!("zones/{}/recordsets/{}", segment(&p.zone_id), segment(&p.record_set_id)),
                    &[],
                )
                .await
        );
        let rs = rs.get("recordSet").cloned().unwrap_or(rs);
        let (servers, source) = match self.nameservers_for(&zone_name, p.nameservers).await {
            Ok(s) => s,
            Err(e) => return tool_error(format!("{e}. Pass `nameservers` explicitly (e.g. [\"10.0.0.53\"]).")),
        };
        let mut result = self.check_one(&zone_name, &rs, &servers).await;
        result["nameserver_source"] = json!(source);
        ok_json(result)
    }

    #[tool(
        description = "Check that forward and reverse DNS agree. For a forward zone, each A/AAAA address needs a PTR \
                       that names the host (missing_ptr, ptr_mismatch; a PTR naming another host of the same address \
                       is only a note). For a reverse zone, each PTR target must resolve back to the address \
                       (ptr_dangling, ptr_mismatch). Looks in VinylDNS first and falls back to live DNS when the \
                       other zone isn't in VinylDNS or can't be read; each result says which source it used. Read-only.",
        annotations(title = "Check forward/reverse DNS", read_only_hint = true, open_world_hint = true)
    )]
    async fn check_forward_reverse(&self, Parameters(mut p): Parameters<CheckForwardReverseParams>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        let limit = p.max_record_sets.unwrap_or(DEFAULT_ZONE_LIMIT).clamp(1, MAX_ZONE_LIMIT);
        let zone_name = dns::canonical_name(&api!(self.zone_name(&p.zone_id).await));
        let reverse = dns::is_reverse_name(&zone_name);
        let types = if reverse { "PTR" } else { "A,AAAA" };
        let (record_sets, truncated) = api!(
            self.collect_record_sets(&p.zone_id, p.name_filter.clone(), Some(types.into()), limit)
                .await
        );
        let mut out = self
            .forward_reverse_report(&zone_name, reverse, &record_sets, p.include_ok.unwrap_or(false))
            .await;
        let mut notes = Vec::new();
        if truncated {
            notes.push(format!(
                "Only the first {limit} record sets were checked; narrow with name_filter or raise max_record_sets (max {MAX_ZONE_LIMIT})."
            ));
        }
        if out.get("unchecked").is_some() {
            notes.push(format!(
                "The {}s time budget ran out (usually slow or unreachable nameservers in live DNS); the addresses in `unchecked` were not checked.",
                super::fwdrev::FWDREV_BUDGET.as_secs()
            ));
        }
        out["truncated"] = json!(!notes.is_empty());
        if !notes.is_empty() {
            out["note"] = json!(notes.join(" "));
        }
        ok_json(out)
    }

    #[tool(
        description = "Check a zone's delegations for lame or broken nameservers. For the zone itself and (by default) \
                       every subzone delegated by NS records in it, each nameserver address gets a non-recursive SOA \
                       query and is reported as authoritative, lame (answers without authority, refuses, or refers \
                       elsewhere), unreachable or without an address. Also reports SOA serials that differ between \
                       nameservers, NS sets that differ between the parent zone, VinylDNS and the zone's own \
                       nameservers, and missing or wrong glue. Read-only.",
        annotations(title = "Check delegations", read_only_hint = true, open_world_hint = true)
    )]
    async fn check_delegations(&self, Parameters(mut p): Parameters<CheckDelegationsParams>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        let max = p
            .max_delegations
            .unwrap_or(DEFAULT_DELEGATIONS)
            .clamp(1, MAX_DELEGATIONS);
        let requested = p.nameserver_addresses.unwrap_or_default();
        // Caller-supplied addresses: refused or capped before anything is sent.
        // Both the host entries and their addresses count against the cap.
        let addresses: usize = requested.values().map(Vec::len).sum();
        for count in [requested.len(), addresses] {
            if let Err(e) = self.dns_policy.check_caller_count(count) {
                return tool_error(e.to_string());
            }
        }
        let mut overrides = std::collections::HashMap::new();
        for (host, specs) in requested {
            let mut addrs = Vec::new();
            for spec in specs {
                match parse_address(&spec) {
                    Ok(a) => addrs.push(a),
                    Err(e) => return tool_error(format!("nameserver_addresses[{host}]: {e}")),
                }
            }
            overrides.insert(dns::canonical_name(&host), addrs);
        }
        let zone_name = dns::canonical_name(&api!(self.zone_name(&p.zone_id).await));
        // The budget covers the whole call: collecting the delegations (which
        // asks the parent zone in live DNS) and probing them.
        let deadline = tokio::time::Instant::now() + DELEGATION_BUDGET;
        let ctx = DelegationCtx::new(overrides, self.dns_timeout, self.dns_policy.clone());
        let collected = tokio::time::timeout_at(
            deadline,
            self.delegations(&p.zone_id, &zone_name, p.include_subzones.unwrap_or(true), max, &ctx),
        )
        .await;
        let Ok(collected) = collected else {
            return tool_error(format!(
                "the {}s time budget ran out while asking the parent zone of {zone_name} and VinylDNS for the delegations; \
                 the parent's nameservers may be unreachable from here",
                DELEGATION_BUDGET.as_secs()
            ));
        };
        let (delegations, mut truncated) = api!(collected);
        // A few delegations at a time, each within what is left of the budget.
        let futures: Vec<_> = delegations
            .into_iter()
            .map(|d| {
                let name = d.name.clone();
                let ctx = &ctx;
                async move {
                    tokio::time::timeout_at(deadline, self.check_delegation(d, ctx))
                        .await
                        .map_err(|_| name)
                }
            })
            .collect();
        let outcomes: Vec<Result<Value, String>> = futures_util::stream::iter(futures)
            .buffered(DELEGATION_CONCURRENCY)
            .collect()
            .await;
        let mut results = Vec::new();
        let mut unchecked = Vec::new();
        for outcome in outcomes {
            match outcome {
                Ok(v) => results.push(v),
                Err(name) => unchecked.push(name),
            }
        }
        // Without any IPv6 answer at all, IPv6 failures say more about this
        // host's network than about the nameservers: fold them into one note.
        let mut notes = Vec::new();
        if !ctx.v6_answered.load(std::sync::atomic::Ordering::Relaxed) {
            let mut folded = 0;
            for r in &mut results {
                if let Some(issues) = r.get_mut("issues").and_then(Value::as_array_mut) {
                    let before = issues.len();
                    issues.retain(|i| !(i["issue"] == "unreachable" && i["ipv6"] == true));
                    folded += before - issues.len();
                }
            }
            if folded > 0 {
                notes.push(format!(
                    "{folded} IPv6 nameserver address(es) did not answer, and no IPv6 address answered at all: this host probably has no IPv6 route, so they are not reported as unreachable."
                ));
            }
        }
        let mut counts: Map<String, Value> = Map::new();
        for r in &results {
            for i in r["issues"].as_array().into_iter().flatten() {
                let k = i["issue"].as_str().unwrap_or("error").to_string();
                let n = counts.get(&k).and_then(Value::as_u64).unwrap_or(0) + 1;
                counts.insert(k, json!(n));
            }
        }
        if !unchecked.is_empty() {
            truncated = true;
            notes.push(format!(
                "The {}s time budget ran out; not checked: {}.",
                DELEGATION_BUDGET.as_secs(),
                unchecked.join(", ")
            ));
        }
        let mut out = json!({
            "zone": zone_name,
            "delegations_checked": results.len(),
            "truncated": truncated,
            "issue_counts": counts,
            "delegations": results,
        });
        if !notes.is_empty() {
            out["notes"] = json!(notes);
        }
        ok_json(out)
    }

    #[tool(
        description = "Check a whole zone (or a filtered part of it) against live DNS: every record set in VinylDNS is \
                       looked up on the zone's authoritative nameservers. Returns counts per status and details of every \
                       record set that is not in sync. Records that exist only in DNS (not in VinylDNS) are not detected; \
                       use plan_sync_zone for that. Read-only.",
        annotations(title = "Check zone against DNS", read_only_hint = true, open_world_hint = true)
    )]
    async fn check_zone_dns(&self, Parameters(mut p): Parameters<CheckZoneDnsParams>) -> ToolResult {
        p.zone_id = zone!(self, &p.zone_id);
        let limit = p.max_record_sets.unwrap_or(DEFAULT_ZONE_LIMIT).clamp(1, MAX_ZONE_LIMIT);
        let zone_name = api!(self.zone_name(&p.zone_id).await);
        let (servers, source) = match self.nameservers_for(&zone_name, p.nameservers).await {
            Ok(s) => s,
            Err(e) => return tool_error(format!("{e}. Pass `nameservers` explicitly (e.g. [\"10.0.0.53\"]).")),
        };

        let (record_sets, truncated) = api!(
            self.collect_record_sets(&p.zone_id, p.name_filter.clone(), p.type_filter.clone(), limit)
                .await
        );

        // Build the futures first: a closure inside the stream would hit
        // rustc's higher-ranked lifetime limitation for `Send` futures.
        let futures: Vec<_> = record_sets
            .iter()
            .map(|rs| self.check_one(&zone_name, rs, &servers))
            .collect();
        let checks: Vec<Value> = stream::iter(futures).buffer_unordered(CONCURRENCY).collect().await;

        let mut counts: Map<String, Value> = Map::new();
        let mut problems = Vec::new();
        let mut in_sync = Vec::new();
        for c in checks {
            let status = c["status"].as_str().unwrap_or("error").to_string();
            let n = counts.get(&status).and_then(Value::as_u64).unwrap_or(0) + 1;
            counts.insert(status.clone(), json!(n));
            match status.as_str() {
                "in_sync" => in_sync.push(format!(
                    "{} {}",
                    c["type"].as_str().unwrap_or("?"),
                    c["name"].as_str().unwrap_or("?")
                )),
                "skipped" => {}
                _ => problems.push(c),
            }
        }
        problems.sort_by_key(|c| {
            (
                c["name"].as_str().unwrap_or("").to_string(),
                c["type"].as_str().unwrap_or("").to_string(),
            )
        });
        in_sync.sort();
        let more_problems: Vec<String> = problems
            .iter()
            .skip(MAX_DETAILED_PROBLEMS)
            .map(|c| {
                format!(
                    "{} {} ({})",
                    c["type"].as_str().unwrap_or("?"),
                    c["name"].as_str().unwrap_or("?"),
                    c["status"].as_str().unwrap_or("?")
                )
            })
            .collect();
        problems.truncate(MAX_DETAILED_PROBLEMS);

        let mut out = json!({
            "zone": zone_name,
            "nameservers": servers.iter().map(|n| format!("{} ({})", n.label, n.addr)).collect::<Vec<_>>(),
            "nameserver_source": source,
            "checked": record_sets.len(),
            "truncated": truncated,
            "counts": counts,
            "problems": problems,
        });
        if !more_problems.is_empty() {
            out["more_problems"] = json!(more_problems);
        }
        if p.include_in_sync.unwrap_or(false) {
            out["in_sync"] = json!(in_sync);
        }
        if truncated {
            out["note"] = json!(format!(
                "Only the first {limit} record sets were checked; narrow with name_filter/type_filter or raise max_record_sets (max {MAX_ZONE_LIMIT})."
            ));
        }
        ok_json(out)
    }
}
