//! `wait_for_change`: waits for an asynchronous VinylDNS change to finish, so
//! the model does not have to write its own polling loop.

use std::time::{Duration, Instant};

use rmcp::{
    handler::server::wrapper::Parameters,
    schemars::{self, JsonSchema},
    tool, tool_router,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ToolResult, VinylDnsServer, api_error, ok_json, tool_error};
use crate::client::{ApiError, segment};

const DEFAULT_TIMEOUT_SECS: u64 = 60;
const MAX_TIMEOUT_SECS: u64 = 300;
/// The first poll waits this long; each later one 1.5x longer, up to the maximum.
const FIRST_INTERVAL: Duration = Duration::from_millis(500);
const MAX_INTERVAL: Duration = Duration::from_secs(5);

/// What to wait for.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WaitKind {
    /// A record set change from confirm_change: needs `zone_id`, `record_set_id` and `change_id`.
    /// Finished at Complete or Failed.
    RecordSetChange,
    /// A batch change: needs `batch_change_id`. Finished once it is no longer PendingProcessing
    /// (Complete, Failed, PartialFailure, PendingReview, Scheduled, Rejected or Cancelled).
    BatchChange,
    /// A connected or updated zone: needs `zone_id` (ID or name; a name that doesn't exist yet,
    /// e.g. right after a connect, counts as not ready yet). Finished when the zone is Active.
    ZoneActive,
    /// A deleted zone: needs `zone_id` (its ID; the name no longer resolves once it is gone).
    /// Finished when VinylDNS no longer returns the zone.
    ZoneDeleted,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct WaitForChangeParams {
    /// What to wait for: `record_set_change`, `batch_change`, `zone_active` or `zone_deleted`.
    pub kind: WaitKind,
    /// Zone ID (UUID) or zone name (record_set_change, zone_active; zone_deleted needs the ID).
    #[serde(default)]
    pub zone_id: Option<String>,
    /// Record set ID (record_set_change): `recordSet.id` from confirm_change's result.
    #[serde(default)]
    pub record_set_id: Option<String>,
    /// Change ID (record_set_change): `id` from confirm_change's result.
    #[serde(default)]
    pub change_id: Option<String>,
    /// Batch change ID (batch_change).
    #[serde(default)]
    pub batch_change_id: Option<String>,
    /// How long to wait at most, in seconds (default 60, max 300). On timeout the tool returns
    /// the latest state with `done: false`; call it again to keep waiting.
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

/// One poll's outcome.
#[derive(Debug, PartialEq)]
enum Poll {
    Done { status: String, result: Value },
    Pending { status: String, result: Value },
}

/// Classifies a record set change response (`None` = 404, still queued).
fn record_set_change_state(v: Option<Value>) -> Poll {
    let Some(v) = v else {
        return Poll::Pending {
            status: "Queued".into(),
            result: Value::Null,
        };
    };
    let status = v.get("status").and_then(Value::as_str).unwrap_or("Unknown").to_string();
    if matches!(status.as_str(), "Complete" | "Failed") {
        Poll::Done { status, result: v }
    } else {
        Poll::Pending { status, result: v }
    }
}

fn batch_change_state(v: Value) -> Poll {
    let status = v.get("status").and_then(Value::as_str).unwrap_or("Unknown").to_string();
    if status == "PendingProcessing" {
        Poll::Pending { status, result: v }
    } else {
        Poll::Done { status, result: v }
    }
}

/// Classifies a zone response (`None` = 404) for zone_active / zone_deleted.
fn zone_state(kind: WaitKind, v: Option<Value>) -> Poll {
    let zone = v.map(|v| v.get("zone").cloned().unwrap_or(v));
    let status = zone
        .as_ref()
        .and_then(|z| z.get("status"))
        .and_then(Value::as_str)
        .map(str::to_string);
    match (kind, zone, status) {
        (WaitKind::ZoneDeleted, None, _) => Poll::Done {
            status: "Deleted".into(),
            result: Value::Null,
        },
        (WaitKind::ZoneDeleted, Some(z), Some(s)) if s == "Deleted" => Poll::Done { status: s, result: z },
        (WaitKind::ZoneActive, Some(z), Some(s)) if s == "Active" => Poll::Done { status: s, result: z },
        (_, None, _) => Poll::Pending {
            status: "NotFound".into(),
            result: Value::Null,
        },
        (_, Some(z), s) => Poll::Pending {
            status: s.unwrap_or_else(|| "Unknown".into()),
            result: z,
        },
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

/// The URL path to poll, after checking the arguments `kind` needs.
fn poll_path(kind: WaitKind, zone_id: Option<&str>, p: &WaitForChangeParams) -> Result<String, String> {
    let need = |v: &Option<String>, name: &str| -> Result<String, String> {
        v.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| format!("kind {kind:?} needs `{name}`"))
    };
    Ok(match kind {
        WaitKind::RecordSetChange => format!(
            "zones/{}/recordsets/{}/changes/{}",
            segment(zone_id.ok_or("kind record_set_change needs `zone_id`")?),
            segment(&need(&p.record_set_id, "record_set_id")?),
            segment(&need(&p.change_id, "change_id")?)
        ),
        WaitKind::BatchChange => format!(
            "zones/batchrecordchanges/{}",
            segment(&need(&p.batch_change_id, "batch_change_id")?)
        ),
        WaitKind::ZoneActive | WaitKind::ZoneDeleted => {
            let zone = zone_id.ok_or("this kind needs `zone_id`")?;
            if super::looks_like_uuid(zone) {
                format!("zones/{}", segment(zone))
            } else if kind == WaitKind::ZoneActive {
                // Poll by name: right after a connect the name is not known yet, and a 404
                // just means "not there yet".
                format!("zones/name/{}", segment(&format!("{}.", zone.trim_end_matches('.'))))
            } else {
                return Err(
                    "kind zone_deleted needs the zone's ID (UUID): a deleted zone can't be found by name".into(),
                );
            }
        }
    })
}

#[tool_router(router = wait_router, vis = "pub(super)")]
impl VinylDnsServer {
    #[tool(
        description = "Wait until an asynchronous change finishes, instead of polling: a record set change (Complete/Failed), \
                       a batch change (no longer PendingProcessing), a zone becoming Active, or a zone being deleted. \
                       Returns the final state, or the latest state with done=false if timeout_seconds (default 60) passes. \
                       Read-only.",
        annotations(title = "Wait for a change to finish", read_only_hint = true, open_world_hint = true)
    )]
    async fn wait_for_change(&self, Parameters(p): Parameters<WaitForChangeParams>) -> ToolResult {
        let timeout = Duration::from_secs(
            p.timeout_seconds
                .unwrap_or(DEFAULT_TIMEOUT_SECS)
                .clamp(1, MAX_TIMEOUT_SECS),
        );
        let zone_id = match (p.kind, p.zone_id.as_deref()) {
            (WaitKind::BatchChange, _) | (_, None) => None,
            // A deleted zone's name no longer resolves, and a zone that is still being
            // connected doesn't resolve yet: both are polled as given (see poll_path).
            (WaitKind::ZoneDeleted | WaitKind::ZoneActive, Some(z)) => Some(z.trim().to_string()),
            (_, Some(z)) => Some(zone!(self, z)),
        };
        let path = match poll_path(p.kind, zone_id.as_deref(), &p) {
            Ok(path) => path,
            Err(msg) => return tool_error(msg),
        };

        let started = Instant::now();
        let mut interval = FIRST_INTERVAL;
        let mut polls = 0u32;
        loop {
            polls += 1;
            let fetched = self.client.get(&path, &[]).await;
            let state = match p.kind {
                WaitKind::RecordSetChange => found(fetched).map(record_set_change_state),
                WaitKind::BatchChange => fetched.map(batch_change_state),
                WaitKind::ZoneActive | WaitKind::ZoneDeleted => found(fetched).map(|v| zone_state(p.kind, v)),
            };
            let state = match state {
                Ok(s) => s,
                Err(e) => return api_error(e),
            };
            let waited = started.elapsed();
            match state {
                Poll::Done { status, result } => {
                    return ok_json(json!({
                        "done": true,
                        "status": status,
                        "waited_seconds": waited.as_secs_f32().round(),
                        "polls": polls,
                        "result": result,
                    }));
                }
                Poll::Pending { status, result } if waited + interval >= timeout => {
                    return ok_json(json!({
                        "done": false,
                        "status": status,
                        "waited_seconds": waited.as_secs_f32().round(),
                        "polls": polls,
                        "result": result,
                        "next_step": "Still in progress. Call wait_for_change again to keep waiting, or check back later.",
                    }));
                }
                Poll::Pending { .. } => {
                    tokio::time::sleep(interval).await;
                    interval = next_interval(interval);
                }
            }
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
        assert!(matches!(record_set_change_state(None), Poll::Pending { ref status, .. } if status == "Queued"));
        assert!(matches!(
            record_set_change_state(Some(json!({"status": "Pending"}))),
            Poll::Pending { .. }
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
    fn zone_states() {
        let syncing = Some(json!({"zone": {"status": "Syncing"}}));
        let active = Some(json!({"zone": {"status": "Active"}}));
        assert!(matches!(
            zone_state(WaitKind::ZoneActive, syncing.clone()),
            Poll::Pending { .. }
        ));
        assert!(matches!(
            zone_state(WaitKind::ZoneActive, active.clone()),
            Poll::Done { .. }
        ));
        assert!(
            matches!(zone_state(WaitKind::ZoneActive, None), Poll::Pending { ref status, .. } if status == "NotFound")
        );
        assert!(matches!(
            zone_state(WaitKind::ZoneDeleted, active),
            Poll::Pending { .. }
        ));
        assert!(
            matches!(zone_state(WaitKind::ZoneDeleted, None), Poll::Done { ref status, .. } if status == "Deleted")
        );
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
        assert!(
            poll_path(WaitKind::RecordSetChange, None, &p)
                .unwrap_err()
                .contains("zone_id")
        );
        assert!(
            poll_path(WaitKind::RecordSetChange, Some("z"), &p)
                .unwrap_err()
                .contains("record_set_id")
        );
        assert!(
            poll_path(WaitKind::BatchChange, None, &p)
                .unwrap_err()
                .contains("batch_change_id")
        );
        let mut p = params(WaitKind::BatchChange);
        p.batch_change_id = Some("b1".into());
        assert_eq!(
            poll_path(WaitKind::BatchChange, None, &p).unwrap(),
            "zones/batchrecordchanges/b1"
        );
        let z = params(WaitKind::ZoneActive);
        assert_eq!(
            poll_path(WaitKind::ZoneActive, Some("dummy"), &z).unwrap(),
            "zones/name/dummy."
        );
        let id = "2467dc05-68eb-4498-a9d5-78d24bb0893c";
        assert_eq!(
            poll_path(WaitKind::ZoneActive, Some(id), &z).unwrap(),
            format!("zones/{id}")
        );
        assert!(
            poll_path(WaitKind::ZoneDeleted, Some("dummy."), &z)
                .unwrap_err()
                .contains("ID")
        );
    }
}
