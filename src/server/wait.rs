//! `wait_for_change`: waits for an asynchronous VinylDNS change to finish, so
//! the model does not have to write its own polling loop.
//!
//! Design notes (settled in a twin review, see the PR):
//! - Zone work is followed through the zone *change* (`zone_change`), because the
//!   zone's own status is unreliable for that: an update never sets Syncing, and a
//!   failed sync puts the zone back to Active.
//! - A processed delete removes the zone row, and with it the zone's change history,
//!   so deletes are followed with `zone_deleted` (the zone disappearing).

use std::time::{Duration, Instant};

use rmcp::{
    Peer, RoleServer,
    handler::server::wrapper::Parameters,
    model::{ProgressNotificationParam, RequestMetaObject},
    schemars::{self, JsonSchema},
    tool, tool_router,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ToolResult, VinylDnsServer, api_error, looks_like_uuid, ok_json, tool_error};
use crate::client::{ApiError, segment};

const DEFAULT_TIMEOUT_SECS: u64 = 30;
const MAX_TIMEOUT_SECS: u64 = 300;
/// The first poll waits this long; each later one 1.5x longer, up to the maximum.
const FIRST_INTERVAL: Duration = Duration::from_millis(500);
const MAX_INTERVAL: Duration = Duration::from_secs(5);
/// Transient errors (network, 5xx, 429) tolerated in a row before giving up.
const MAX_CONSECUTIVE_ERRORS: u32 = 3;

/// What to wait for.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WaitKind {
    /// A record set change from confirm_change: needs `zone_id`, `record_set_id` and `change_id`.
    /// Finished at Complete or Failed.
    RecordSetChange,
    /// A batch change: needs `batch_change_id`. Finished once it is no longer PendingProcessing.
    BatchChange,
    /// A zone change from confirm_change (connect, update, sync, ACL rule): needs `zone_id` and
    /// `change_id` (the `id` of the returned zone change). Finished at Synced or Failed.
    ZoneChange,
    /// A zone delete: needs `zone_id` (the zone's ID; a deleted zone can't be found by name).
    /// Finished when VinylDNS no longer returns the zone.
    ZoneDeleted,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WaitForChangeParams {
    /// What to wait for: `record_set_change`, `batch_change`, `zone_change` or `zone_deleted`.
    pub kind: WaitKind,
    /// Zone ID (UUID) or zone name (record_set_change, zone_change); zone_deleted needs the ID.
    #[serde(default)]
    pub zone_id: Option<String>,
    /// Record set ID (record_set_change): `recordSet.id` from confirm_change's result.
    #[serde(default)]
    pub record_set_id: Option<String>,
    /// Change ID (record_set_change, zone_change): `id` from confirm_change's result.
    #[serde(default)]
    pub change_id: Option<String>,
    /// Batch change ID (batch_change).
    #[serde(default)]
    pub batch_change_id: Option<String>,
    /// How long to wait at most, in seconds (default 30, max 300). On timeout the tool returns
    /// the latest state with `done: false`; call it again to keep waiting.
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

/// One poll's outcome. `found` is false while the target has not been seen at all.
#[derive(Debug, PartialEq)]
enum Poll {
    Done { status: String, result: Value },
    Pending { status: String, result: Value, found: bool },
}

fn pending(status: &str, result: Value, found: bool) -> Poll {
    Poll::Pending {
        status: status.into(),
        result,
        found,
    }
}

/// Classifies a record set change response (`None` = 404, still queued).
fn record_set_change_state(v: Option<Value>) -> Poll {
    let Some(v) = v else {
        return pending("Queued", Value::Null, false);
    };
    let status = v.get("status").and_then(Value::as_str).unwrap_or("Unknown").to_string();
    if matches!(status.as_str(), "Complete" | "Failed") {
        Poll::Done { status, result: v }
    } else {
        Poll::Pending {
            status,
            result: v,
            found: true,
        }
    }
}

fn batch_change_state(v: Value) -> Poll {
    let status = v.get("status").and_then(Value::as_str).unwrap_or("Unknown").to_string();
    if status == "PendingProcessing" {
        Poll::Pending {
            status,
            result: v,
            found: true,
        }
    } else {
        Poll::Done { status, result: v }
    }
}

/// Classifies a page of `GET /zones/{id}/changes` (`None` = the zone 404s).
/// `zone_seen` says whether an earlier poll found the zone.
fn zone_change_state(page: Option<Value>, change_id: &str, zone_seen: bool) -> Poll {
    let Some(page) = page else {
        if zone_seen {
            // The zone existed earlier in this wait and is gone now: it was deleted.
            return Poll::Done {
                status: "ZoneDeleted".into(),
                result: json!({ "note": "the zone no longer exists: it was deleted while waiting (use zone_deleted to follow a delete)" }),
            };
        }
        // A connect is only saved once VinylDNS processes it.
        return pending("ZoneNotFoundYet", Value::Null, false);
    };
    let change = page
        .get("zoneChanges")
        .and_then(Value::as_array)
        .and_then(|changes| {
            changes
                .iter()
                .find(|c| c.get("id").and_then(Value::as_str) == Some(change_id))
        })
        .cloned();
    let Some(change) = change else {
        return pending("ChangeNotListedYet", Value::Null, false);
    };
    let status = change
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("Unknown")
        .to_string();
    if matches!(status.as_str(), "Synced" | "Failed") {
        Poll::Done { status, result: change }
    } else {
        Poll::Pending {
            status,
            result: change,
            found: true,
        }
    }
}

/// Classifies a zone response for zone_deleted (`None` = 404).
fn zone_deleted_state(v: Option<Value>) -> Poll {
    match v.map(|v| v.get("zone").cloned().unwrap_or(v)) {
        None => Poll::Done {
            status: "Deleted".into(),
            result: Value::Null,
        },
        Some(z) => {
            let status = z.get("status").and_then(Value::as_str).unwrap_or("Unknown").to_string();
            Poll::Pending {
                status,
                result: z,
                found: true,
            }
        }
    }
}

/// What a finished status means for the user, so `done: true` isn't read as "applied".
fn outcome(kind: WaitKind, status: &str) -> &'static str {
    match (kind, status) {
        (WaitKind::BatchChange, "PartialFailure") => "partially_applied",
        (WaitKind::BatchChange, "PendingReview" | "Scheduled") => "needs_action",
        (WaitKind::BatchChange, "Rejected" | "Cancelled") => "not_applied",
        (WaitKind::ZoneDeleted, "Deleted") => "applied",
        (_, "Complete" | "Synced") => "applied",
        (_, "Failed") => "failed",
        _ => "unknown",
    }
}

fn next_interval(current: Duration) -> Duration {
    current.mul_f64(1.5).min(MAX_INTERVAL)
}

/// Treats HTTP 404 as "not there (yet)" and returns any other error.
fn found(result: Result<Value, ApiError>) -> Result<Option<Value>, ApiError> {
    match result {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.status().map(|s| s.as_u16()) == Some(404) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Network errors, server errors and rate limiting are worth retrying.
fn is_transient(e: &ApiError) -> bool {
    match e.status() {
        None => true,
        Some(s) => s.is_server_error() || s.as_u16() == 429,
    }
}

fn need(v: &Option<String>, kind: WaitKind, name: &str) -> Result<String, String> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("kind {kind:?} needs `{name}`"))
}

/// Checks the arguments `kind` needs, before any API call.
fn check_args(p: &WaitForChangeParams) -> Result<(), String> {
    match p.kind {
        WaitKind::RecordSetChange => {
            need(&p.zone_id, p.kind, "zone_id")?;
            need(&p.record_set_id, p.kind, "record_set_id")?;
            need(&p.change_id, p.kind, "change_id")?;
        }
        WaitKind::BatchChange => {
            need(&p.batch_change_id, p.kind, "batch_change_id")?;
        }
        WaitKind::ZoneChange => {
            need(&p.zone_id, p.kind, "zone_id")?;
            need(&p.change_id, p.kind, "change_id")?;
        }
        WaitKind::ZoneDeleted => {
            let zone = need(&p.zone_id, p.kind, "zone_id")?;
            if !looks_like_uuid(&zone) {
                return Err(
                    "kind zone_deleted needs the zone's ID (UUID): a deleted zone can't be found by name".into(),
                );
            }
        }
    }
    Ok(())
}

/// Hint for a wait that ended before the target was ever seen.
fn never_found_hint(kind: WaitKind) -> &'static str {
    match kind {
        WaitKind::RecordSetChange => {
            "The change was never found. The IDs may be wrong, or the change may still be queued; check list_record_set_changes."
        }
        WaitKind::ZoneChange => {
            "The zone or change was never found. The IDs may be wrong, or a connect may still be queued or have failed; check list_zone_changes or list_zones."
        }
        _ => "Still in progress. Call wait_for_change again to keep waiting, or check back later.",
    }
}

impl VinylDnsServer {
    /// Polls once. For `zone_change` given a zone name, the name is looked up on each poll
    /// until the zone exists (right after a connect it doesn't yet); `zone_ref` caches the ID.
    async fn poll_once(
        &self,
        p: &WaitForChangeParams,
        zone_ref: &mut Option<String>,
        zone_seen: &mut bool,
    ) -> Result<Poll, ApiError> {
        let zone_arg = p.zone_id.as_deref().map(str::trim).unwrap_or_default();
        match p.kind {
            WaitKind::RecordSetChange => {
                let path = format!(
                    "zones/{}/recordsets/{}/changes/{}",
                    segment(zone_ref.as_deref().unwrap_or(zone_arg)),
                    segment(p.record_set_id.as_deref().unwrap_or_default().trim()),
                    segment(p.change_id.as_deref().unwrap_or_default().trim())
                );
                found(self.client.get(&path, &[]).await).map(record_set_change_state)
            }
            WaitKind::BatchChange => {
                let path = format!(
                    "zones/batchrecordchanges/{}",
                    segment(p.batch_change_id.as_deref().unwrap_or_default().trim())
                );
                self.client.get(&path, &[]).await.map(batch_change_state)
            }
            WaitKind::ZoneChange => {
                if zone_ref.is_none() {
                    let name = format!("{}.", zone_arg.trim_end_matches('.'));
                    let lookup = found(self.client.get(&format!("zones/name/{}", segment(&name)), &[]).await)?;
                    match lookup
                        .as_ref()
                        .and_then(|v| v.pointer("/zone/id"))
                        .and_then(Value::as_str)
                    {
                        Some(id) => *zone_ref = Some(id.to_string()),
                        None => return Ok(pending("ZoneNotFoundYet", Value::Null, false)),
                    }
                }
                let zone_id = zone_ref.clone().unwrap_or_default();
                let page = found(
                    self.client
                        .get(
                            &format!("zones/{}/changes", segment(&zone_id)),
                            &[("maxItems", Some("100".into()))],
                        )
                        .await,
                )?;
                let state = zone_change_state(
                    page.clone(),
                    p.change_id.as_deref().unwrap_or_default().trim(),
                    *zone_seen,
                );
                if page.is_some() {
                    *zone_seen = true;
                }
                Ok(state)
            }
            WaitKind::ZoneDeleted => {
                found(self.client.get(&format!("zones/{}", segment(zone_arg)), &[]).await).map(zone_deleted_state)
            }
        }
    }
}

#[tool_router(router = wait_router, vis = "pub(super)")]
impl VinylDnsServer {
    #[tool(
        description = "Wait until an asynchronous change finishes, instead of polling: a record set change, a batch change, \
                       a zone change (connect, update, sync, ACL rule) or a zone delete. Returns `done`, the final `status` \
                       and an `outcome` (applied, failed, partially_applied, not_applied, needs_action), or the latest state \
                       with done=false once timeout_seconds (default 30) passes. Sends progress notifications when the \
                       client asks for them. Read-only.",
        annotations(title = "Wait for a change to finish", read_only_hint = true, open_world_hint = true)
    )]
    async fn wait_for_change(
        &self,
        Parameters(p): Parameters<WaitForChangeParams>,
        meta: RequestMetaObject,
        peer: Peer<RoleServer>,
    ) -> ToolResult {
        if let Err(msg) = check_args(&p) {
            return tool_error(msg);
        }
        let timeout = Duration::from_secs(
            p.timeout_seconds
                .unwrap_or(DEFAULT_TIMEOUT_SECS)
                .clamp(1, MAX_TIMEOUT_SECS),
        );
        // Record set changes need the zone ID up front; zone changes resolve names while
        // polling (a connected zone's name appears only once VinylDNS has processed it).
        let mut zone_ref = match (p.kind, p.zone_id.as_deref()) {
            (WaitKind::RecordSetChange, Some(z)) => Some(zone!(self, z)),
            (WaitKind::ZoneChange, Some(z)) if looks_like_uuid(z.trim()) => Some(z.trim().to_string()),
            _ => None,
        };
        let progress_token = meta.get_progress_token();

        let started = Instant::now();
        let mut interval = FIRST_INTERVAL;
        let mut polls = 0u32;
        let mut errors_in_a_row = 0u32;
        let mut zone_seen = false;
        let mut ever_found = false;
        let mut last_status = "NotPolledYet".to_string();
        let mut last_result = Value::Null;
        // The state to report when the time is up, whatever caused it.
        let timed_out = |status: &str, result: &Value, polls: u32, ever_found: bool, note: Option<&str>| {
            let mut out = json!({
                "done": false,
                "status": status,
                "outcome": "pending",
                "waited_seconds": started.elapsed().as_secs_f32().round(),
                "polls": polls,
                "result": result,
                "next_step": if ever_found {
                    "Still in progress. Call wait_for_change again to keep waiting, or check back later."
                } else {
                    never_found_hint(p.kind)
                },
            });
            if let Some(note) = note {
                out["note"] = json!(note);
            }
            ok_json(out)
        };
        loop {
            polls += 1;
            // No single poll may run past the overall timeout either.
            let remaining = timeout.saturating_sub(started.elapsed()).max(Duration::from_secs(1));
            let polled = tokio::time::timeout(remaining, self.poll_once(&p, &mut zone_ref, &mut zone_seen)).await;
            let state = match polled {
                Err(_elapsed) => {
                    return timed_out(
                        &last_status,
                        &last_result,
                        polls,
                        ever_found,
                        Some("the last poll did not answer in time"),
                    );
                }
                Ok(Ok(state)) => {
                    errors_in_a_row = 0;
                    Some(state)
                }
                Ok(Err(e)) if is_transient(&e) && errors_in_a_row + 1 < MAX_CONSECUTIVE_ERRORS => {
                    errors_in_a_row += 1;
                    tracing::warn!(error = %e, errors_in_a_row, "transient error while waiting; retrying");
                    None
                }
                Ok(Err(e)) => return api_error(e),
            };
            let waited = started.elapsed();
            match state {
                Some(Poll::Done { status, result }) => {
                    return ok_json(json!({
                        "done": true,
                        "status": status,
                        "outcome": outcome(p.kind, &status),
                        "waited_seconds": waited.as_secs_f32().round(),
                        "polls": polls,
                        "result": result,
                    }));
                }
                Some(Poll::Pending { status, result, found }) => {
                    ever_found |= found;
                    last_status = status;
                    last_result = result;
                    if waited + interval >= timeout {
                        return timed_out(&last_status, &last_result, polls, ever_found, None);
                    }
                    if let Some(token) = &progress_token {
                        let param = ProgressNotificationParam::new(token.clone(), f64::from(polls))
                            .with_message(format!("{last_status} after {}s", waited.as_secs()));
                        let _ = peer.notify_progress(param).await;
                    }
                }
                None if waited + interval >= timeout => {
                    return timed_out(
                        &last_status,
                        &last_result,
                        polls,
                        ever_found,
                        Some("the last poll failed with a transient error"),
                    );
                }
                None => {}
            }
            tokio::time::sleep(interval).await;
            interval = next_interval(interval);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(kind: WaitKind) -> WaitForChangeParams {
        WaitForChangeParams {
            kind,
            zone_id: None,
            record_set_id: None,
            change_id: None,
            batch_change_id: None,
            timeout_seconds: None,
        }
    }

    #[test]
    fn record_set_change_states() {
        assert_eq!(record_set_change_state(None), pending("Queued", Value::Null, false));
        assert!(matches!(
            record_set_change_state(Some(json!({"status": "Pending"}))),
            Poll::Pending { found: true, .. }
        ));
        assert!(matches!(
            record_set_change_state(Some(json!({"status": "Complete"}))),
            Poll::Done { .. }
        ));
        assert!(matches!(
            record_set_change_state(Some(json!({"status": "Failed"}))),
            Poll::Done { .. }
        ));
    }

    #[test]
    fn batch_change_states() {
        assert!(matches!(
            batch_change_state(json!({"status": "PendingProcessing"})),
            Poll::Pending { .. }
        ));
        for done in [
            "Complete",
            "Failed",
            "PartialFailure",
            "PendingReview",
            "Scheduled",
            "Rejected",
            "Cancelled",
        ] {
            assert!(
                matches!(batch_change_state(json!({"status": done})), Poll::Done { .. }),
                "{done}"
            );
        }
    }

    #[test]
    fn zone_change_states() {
        let page = |status: &str| json!({ "zoneChanges": [{ "id": "other", "status": "Synced" }, { "id": "c1", "status": status }] });
        assert_eq!(
            zone_change_state(None, "c1", false),
            pending("ZoneNotFoundYet", Value::Null, false)
        );
        assert!(matches!(
            zone_change_state(Some(json!({ "zoneChanges": [] })), "c1", true),
            Poll::Pending { found: false, .. }
        ));
        assert!(matches!(
            zone_change_state(Some(page("Pending")), "c1", true),
            Poll::Pending { found: true, .. }
        ));
        assert!(
            matches!(zone_change_state(Some(page("Synced")), "c1", true), Poll::Done { ref status, .. } if status == "Synced")
        );
        // A failed sync leaves the zone Active; the change itself says Failed.
        assert!(
            matches!(zone_change_state(Some(page("Failed")), "c1", true), Poll::Done { ref status, .. } if status == "Failed")
        );
        // The zone disappearing after it was seen means it was deleted meanwhile.
        assert!(
            matches!(zone_change_state(None, "c1", true), Poll::Done { ref status, .. } if status == "ZoneDeleted")
        );
        assert_eq!(outcome(WaitKind::ZoneChange, "ZoneDeleted"), "unknown");
    }

    #[test]
    fn zone_deleted_states() {
        assert!(matches!(zone_deleted_state(None), Poll::Done { ref status, .. } if status == "Deleted"));
        assert!(matches!(
            zone_deleted_state(Some(json!({"zone": {"status": "Active"}}))),
            Poll::Pending { .. }
        ));
    }

    #[test]
    fn outcomes() {
        assert_eq!(outcome(WaitKind::RecordSetChange, "Complete"), "applied");
        assert_eq!(outcome(WaitKind::RecordSetChange, "Failed"), "failed");
        assert_eq!(outcome(WaitKind::BatchChange, "Complete"), "applied");
        assert_eq!(outcome(WaitKind::BatchChange, "PartialFailure"), "partially_applied");
        assert_eq!(outcome(WaitKind::BatchChange, "PendingReview"), "needs_action");
        assert_eq!(outcome(WaitKind::BatchChange, "Scheduled"), "needs_action");
        assert_eq!(outcome(WaitKind::BatchChange, "Rejected"), "not_applied");
        assert_eq!(outcome(WaitKind::BatchChange, "Cancelled"), "not_applied");
        assert_eq!(outcome(WaitKind::ZoneChange, "Synced"), "applied");
        assert_eq!(outcome(WaitKind::ZoneChange, "Failed"), "failed");
        assert_eq!(outcome(WaitKind::ZoneDeleted, "Deleted"), "applied");
    }

    #[test]
    fn transient_errors_are_classified() {
        use reqwest::StatusCode;
        let status = |s: u16| ApiError::Status {
            status: StatusCode::from_u16(s).unwrap(),
            message: String::new(),
        };
        assert!(is_transient(&status(502)));
        assert!(is_transient(&status(503)));
        assert!(is_transient(&status(429)));
        assert!(!is_transient(&status(403)));
        assert!(!is_transient(&status(404)));
    }

    #[test]
    fn intervals_back_off_to_a_maximum() {
        let mut i = FIRST_INTERVAL;
        for _ in 0..20 {
            i = next_interval(i);
        }
        assert_eq!(i, MAX_INTERVAL);
        assert_eq!(next_interval(Duration::from_millis(500)), Duration::from_millis(750));
    }

    #[test]
    fn missing_arguments_are_reported() {
        let p = params(WaitKind::RecordSetChange);
        assert!(check_args(&p).unwrap_err().contains("zone_id"));
        let mut p = params(WaitKind::ZoneChange);
        p.zone_id = Some("example.com".into());
        assert!(check_args(&p).unwrap_err().contains("change_id"));
        assert!(
            check_args(&params(WaitKind::BatchChange))
                .unwrap_err()
                .contains("batch_change_id")
        );
        let mut d = params(WaitKind::ZoneDeleted);
        d.zone_id = Some("dummy.".into());
        assert!(check_args(&d).unwrap_err().contains("ID"));
        d.zone_id = Some("2467dc05-68eb-4498-a9d5-78d24bb0893c".into());
        assert!(check_args(&d).is_ok());
    }
}
