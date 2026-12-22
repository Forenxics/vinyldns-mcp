//! End-to-end tests for zone names in place of zone IDs, and for wait_for_change.

mod common;

use common::*;
use serde_json::json;
use vinyldns_mcp::config::ConfirmationMode;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_partial_json, method, path},
};

const ZONE: &str = "2467dc05-68eb-4498-a9d5-78d24bb0893c";

async fn mock_zone_by_name(api: &MockServer) {
    Mock::given(method("GET"))
        .and(path("/zones/name/example.com."))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "zone": { "id": ZONE, "name": "example.com." } })),
        )
        .mount(api)
        .await;
}

#[tokio::test]
async fn zone_names_work_in_place_of_zone_ids() {
    let api = MockServer::start().await;
    mock_zone_by_name(&api).await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE}/recordsets")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSets": [{ "name": "www" }] })))
        .expect(2)
        .mount(&api)
        .await;

    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    // With and without the trailing dot.
    for zone in ["example.com", "example.com."] {
        let out = json_of(&call(&client, "list_record_sets", json!({ "zone_id": zone })).await);
        assert_eq!(out["recordSets"][0]["name"], "www");
    }
}

#[tokio::test]
async fn plans_store_the_resolved_zone_id() {
    let api = MockServer::start().await;
    mock_zone_by_name(&api).await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "zone": { "id": ZONE, "name": "example.com." } })),
        )
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE}/recordsets")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSets": [] })))
        .mount(&api)
        .await;
    Mock::given(method("POST"))
        .and(path(format!("/zones/{ZONE}/recordsets")))
        .and(body_partial_json(json!({ "zoneId": ZONE, "name": "www" })))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({ "id": "chg-1" })))
        .expect(1)
        .mount(&api)
        .await;

    let client = connect(
        config(&api, true, ConfirmationMode::Token),
        TestClient { elicit_answer: None },
    )
    .await;
    let plan = json_of(
        &call(
            &client,
            "plan_create_record_set",
            json!({ "zone_id": "example.com", "name": "www", "record_type": "A", "ttl": 300,
                    "records": [{ "address": "10.0.0.5" }] }),
        )
        .await,
    );
    assert_eq!(plan["preview"]["request"]["zoneId"], ZONE);
    let applied = json_of(&call(&client, "confirm_change", json!({ "token": plan["token"] })).await);
    assert_eq!(applied["result"]["id"], "chg-1");
}

#[tokio::test]
async fn unknown_zone_name_is_a_clear_tool_error() {
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/zones/name/nope.example."))
        .respond_with(ResponseTemplate::new(404).set_body_string("Zone not found"))
        .mount(&api)
        .await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let result = call(&client, "list_record_sets", json!({ "zone_id": "nope.example" })).await;
    assert_eq!(result.is_error, Some(true));
    let msg = text(&result);
    assert!(
        msg.contains("no zone named nope.example.") && msg.contains("list_zones"),
        "{msg}"
    );
}

#[tokio::test]
async fn wait_for_record_set_change_until_complete() {
    let api = MockServer::start().await;
    mock_zone_by_name(&api).await;
    let change = format!("/zones/{ZONE}/recordsets/rs1/changes/chg-1");
    // Queued (404) first, then Pending, then Complete.
    Mock::given(method("GET"))
        .and(path(change.clone()))
        .respond_with(ResponseTemplate::new(404))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path(change.clone()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "chg-1", "status": "Pending" })))
        .up_to_n_times(1)
        .with_priority(2)
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path(change))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "chg-1", "status": "Complete" })))
        .with_priority(3)
        .mount(&api)
        .await;

    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "record_set_change", "zone_id": "example.com.", "record_set_id": "rs1", "change_id": "chg-1" }),
        )
        .await,
    );
    assert_eq!(out["done"], true);
    assert_eq!(out["status"], "Complete");
    assert_eq!(out["outcome"], "applied");
    assert_eq!(out["polls"], 3);
}

#[tokio::test]
async fn wait_for_batch_change_stops_at_pending_review() {
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/zones/batchrecordchanges/bc1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "bc1", "status": "PendingProcessing" })))
        .up_to_n_times(1)
        .with_priority(1)
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/zones/batchrecordchanges/bc1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "bc1", "status": "PendingReview" })))
        .with_priority(2)
        .mount(&api)
        .await;

    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "batch_change", "batch_change_id": "bc1" }),
        )
        .await,
    );
    assert_eq!(out["done"], true);
    assert_eq!(out["status"], "PendingReview");
    assert_eq!(out["outcome"], "needs_action");
}

#[tokio::test]
async fn wait_times_out_with_the_latest_state() {
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/zones/batchrecordchanges/bc2"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "bc2", "status": "PendingProcessing" })))
        .mount(&api)
        .await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "batch_change", "batch_change_id": "bc2", "timeout_seconds": 1 }),
        )
        .await,
    );
    assert_eq!(out["done"], false);
    assert_eq!(out["status"], "PendingProcessing");
    assert!(out["next_step"].as_str().unwrap().contains("wait_for_change again"));
}

#[tokio::test]
async fn wait_for_zone_deleted_by_id() {
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE}")))
        .respond_with(ResponseTemplate::new(404))
        .mount(&api)
        .await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "zone_deleted", "zone_id": ZONE }),
        )
        .await,
    );
    assert_eq!(out["done"], true);
    assert_eq!(out["status"], "Deleted");
    assert_eq!(out["polls"], 1);
}

#[tokio::test]
async fn wait_reports_missing_arguments() {
    let api = MockServer::start().await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let result = call(&client, "wait_for_change", json!({ "kind": "batch_change" })).await;
    assert_eq!(result.is_error, Some(true));
    assert!(text(&result).contains("batch_change_id"));
    assert!(api.received_requests().await.unwrap().is_empty());
}

/// Mounts responses for `path` that are served in order; the last one repeats.
async fn sequence(api: &MockServer, path_str: &str, responses: Vec<ResponseTemplate>) {
    let n = responses.len();
    for (i, r) in responses.into_iter().enumerate() {
        let mock = Mock::given(method("GET"))
            .and(path(path_str))
            .respond_with(r)
            .with_priority((i + 1) as u8);
        let mock = if i + 1 < n { mock.up_to_n_times(1) } else { mock };
        mock.mount(api).await;
    }
}

fn changes(status: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(json!({ "zoneId": ZONE, "zoneChanges": [
        { "id": "zc-old", "status": "Synced", "changeType": "Create" },
        { "id": "zc-1", "status": status, "changeType": "Update" }
    ]}))
}

#[tokio::test]
async fn zone_change_after_connect_by_name_waits_for_the_zone_to_appear() {
    let api = MockServer::start().await;
    // The new zone's name 404s until VinylDNS processes the connect.
    sequence(
        &api,
        "/zones/name/new.example.",
        vec![
            ResponseTemplate::new(404),
            ResponseTemplate::new(200).set_body_json(json!({ "zone": { "id": ZONE, "name": "new.example." } })),
        ],
    )
    .await;
    sequence(
        &api,
        &format!("/zones/{ZONE}/changes"),
        vec![changes("Pending"), changes("Synced")],
    )
    .await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "zone_change", "zone_id": "new.example", "change_id": "zc-1" }),
        )
        .await,
    );
    assert_eq!(out["done"], true, "{out:#}");
    assert_eq!(out["status"], "Synced");
    assert_eq!(out["outcome"], "applied");
    assert_eq!(out["polls"], 3);
}

#[tokio::test]
async fn zone_change_does_not_finish_early_after_an_update() {
    // The zone stays Active throughout an update; only the change shows progress.
    let api = MockServer::start().await;
    sequence(
        &api,
        &format!("/zones/{ZONE}/changes"),
        vec![changes("Pending"), changes("Pending"), changes("Synced")],
    )
    .await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "zone_change", "zone_id": ZONE, "change_id": "zc-1" }),
        )
        .await,
    );
    assert_eq!(out["status"], "Synced");
    assert_eq!(out["polls"], 3);
}

#[tokio::test]
async fn failed_sync_is_reported_as_failed() {
    // VinylDNS puts the zone back to Active after a failed sync; the change says Failed.
    let api = MockServer::start().await;
    sequence(&api, &format!("/zones/{ZONE}/changes"), vec![changes("Failed")]).await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "zone_change", "zone_id": ZONE, "change_id": "zc-1" }),
        )
        .await,
    );
    assert_eq!(out["done"], true);
    assert_eq!(out["status"], "Failed");
    assert_eq!(out["outcome"], "failed");
}

#[tokio::test]
async fn zone_change_on_a_delete_finishes_when_the_zone_disappears() {
    let api = MockServer::start().await;
    sequence(
        &api,
        &format!("/zones/{ZONE}/changes"),
        vec![changes("Pending"), ResponseTemplate::new(404)],
    )
    .await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "zone_change", "zone_id": ZONE, "change_id": "zc-1" }),
        )
        .await,
    );
    assert_eq!(out["done"], true);
    assert_eq!(out["status"], "ZoneDeleted");
    assert!(out["result"]["note"].as_str().unwrap().contains("deleted"));
}

#[tokio::test]
async fn transient_errors_are_retried() {
    let api = MockServer::start().await;
    sequence(
        &api,
        "/zones/batchrecordchanges/bc3",
        vec![
            ResponseTemplate::new(503),
            ResponseTemplate::new(502),
            ResponseTemplate::new(200).set_body_json(json!({ "id": "bc3", "status": "Complete" })),
        ],
    )
    .await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "batch_change", "batch_change_id": "bc3" }),
        )
        .await,
    );
    assert_eq!(out["status"], "Complete");
    assert_eq!(out["polls"], 3);
}

#[tokio::test]
async fn three_transient_errors_in_a_row_give_up() {
    let api = MockServer::start().await;
    sequence(&api, "/zones/batchrecordchanges/bc4", vec![ResponseTemplate::new(503)]).await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let result = call(
        &client,
        "wait_for_change",
        json!({ "kind": "batch_change", "batch_change_id": "bc4" }),
    )
    .await;
    assert_eq!(result.is_error, Some(true));
    assert!(text(&result).contains("503"));
    assert_eq!(api.received_requests().await.unwrap().len(), 3);
}

#[tokio::test]
async fn a_change_that_is_never_found_says_the_ids_may_be_wrong() {
    let api = MockServer::start().await;
    sequence(
        &api,
        &format!("/zones/{ZONE}/recordsets/rs9/changes/nope"),
        vec![ResponseTemplate::new(404)],
    )
    .await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "record_set_change", "zone_id": ZONE, "record_set_id": "rs9", "change_id": "nope",
                    "timeout_seconds": 1 }),
        )
        .await,
    );
    assert_eq!(out["done"], false);
    assert_eq!(out["outcome"], "pending");
    assert!(out["next_step"].as_str().unwrap().contains("IDs may be wrong"));
}

#[tokio::test]
async fn classless_zone_names_are_looked_up_through_the_zone_list() {
    // A "/" can't go through GET /zones/name/{name} (VinylDNS rejects the
    // encoded slash), so classless names are matched exactly in the zone list.
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "zones": [
            { "id": "aaaaaaaa-2222-3333-4444-555555555555", "name": "10/25.2.0.192.in-addr.arpa." },
            { "id": "bbbbbbbb-2222-3333-4444-555555555555", "name": "0/25.2.0.192.in-addr.arpa." },
        ] })))
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/zones/bbbbbbbb-2222-3333-4444-555555555555/recordsets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSets": [] })))
        .mount(&api)
        .await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let result = call(
        &client,
        "list_record_sets",
        json!({ "zone_id": "0/25.2.0.192.In-Addr.Arpa" }),
    )
    .await;
    assert_ne!(result.is_error, Some(true), "{}", text(&result));
    let requests = api.received_requests().await.unwrap();
    assert_eq!(requests[0].url.path(), "/zones");
    assert!(
        requests[0]
            .url
            .query_pairs()
            .any(|(k, v)| k == "nameFilter" && v == "0/25.2.0.192.in-addr.arpa."),
        "{:?}",
        requests[0].url
    );
    assert_eq!(
        requests[1].url.path(),
        "/zones/bbbbbbbb-2222-3333-4444-555555555555/recordsets"
    );

    let missing = call(
        &client,
        "get_zone",
        json!({ "zone_name": "64/26.2.0.192.in-addr.arpa" }),
    )
    .await;
    assert_eq!(missing.is_error, Some(true));
    assert!(
        text(&missing).contains("no zone named 64/26.2.0.192.in-addr.arpa."),
        "{}",
        text(&missing)
    );
}

/// A client that counts the progress notifications it receives.
#[derive(Clone, Default)]
struct ProgressClient {
    seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl rmcp::ClientHandler for ProgressClient {
    async fn on_progress(
        &self,
        params: rmcp::model::ProgressNotificationParam,
        _context: rmcp::service::NotificationContext<rmcp::RoleClient>,
    ) {
        self.seen.lock().unwrap().push(params.message.unwrap_or_default());
    }
}

#[tokio::test]
async fn progress_notifications_are_sent_when_requested() {
    use rmcp::ServiceExt;
    use rmcp::model::{CallToolRequestParams, NumberOrString, ProgressToken, RequestMetaObject};

    let api = MockServer::start().await;
    sequence(
        &api,
        "/zones/batchrecordchanges/bc5",
        vec![
            ResponseTemplate::new(200).set_body_json(json!({ "id": "bc5", "status": "PendingProcessing" })),
            ResponseTemplate::new(200).set_body_json(json!({ "id": "bc5", "status": "PendingProcessing" })),
            ResponseTemplate::new(200).set_body_json(json!({ "id": "bc5", "status": "Complete" })),
        ],
    )
    .await;

    let cfg = config(&api, false, ConfirmationMode::Auto);
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let server =
        vinyldns_mcp::server::VinylDnsServer::new(&cfg, vinyldns_mcp::client::VinylDnsClient::new(&cfg).unwrap())
            .unwrap();
    tokio::spawn(async move {
        if let Ok(running) = server.serve(server_io).await {
            let _ = running.waiting().await;
        }
    });
    let handler = ProgressClient::default();
    let seen = handler.seen.clone();
    let client = handler.serve(client_io).await.unwrap();

    let mut meta = RequestMetaObject::default();
    meta.set_progress_token(ProgressToken(NumberOrString::String("wait-1".into())));
    let mut params = CallToolRequestParams::new("wait_for_change").with_arguments(
        json!({ "kind": "batch_change", "batch_change_id": "bc5" })
            .as_object()
            .unwrap()
            .clone(),
    );
    params.meta = Some(meta);
    let result = client.call_tool(params).await.unwrap();
    assert_ne!(result.is_error, Some(true));

    // Two pending polls, so two notifications (they may arrive just after the result).
    for _ in 0..50 {
        if seen.lock().unwrap().len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen[0].starts_with("PendingProcessing"), "{seen:?}");
}

#[tokio::test]
async fn a_hanging_poll_cannot_overrun_the_timeout() {
    let api = MockServer::start().await;
    // Every poll hangs far longer than the 2 s wait allows.
    Mock::given(method("GET"))
        .and(path("/zones/batchrecordchanges/bc6"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "id": "bc6", "status": "PendingProcessing" }))
                .set_delay(std::time::Duration::from_secs(20)),
        )
        .mount(&api)
        .await;
    let mut cfg = config(&api, false, ConfirmationMode::Auto);
    cfg.http_timeout = std::time::Duration::from_secs(30);
    let client = connect(cfg, TestClient { elicit_answer: None }).await;
    let started = std::time::Instant::now();
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "batch_change", "batch_change_id": "bc6", "timeout_seconds": 2 }),
        )
        .await,
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "took {:?}",
        started.elapsed()
    );
    assert_eq!(out["done"], false);
    assert!(out["note"].as_str().unwrap().contains("did not answer in time"));
}

#[tokio::test]
async fn transient_errors_at_the_deadline_end_the_wait_without_overrunning() {
    let api = MockServer::start().await;
    sequence(
        &api,
        "/zones/batchrecordchanges/bc7",
        vec![
            ResponseTemplate::new(200).set_body_json(json!({ "id": "bc7", "status": "PendingProcessing" })),
            ResponseTemplate::new(503),
        ],
    )
    .await;
    let client = connect(
        config(&api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await;
    let out = json_of(
        &call(
            &client,
            "wait_for_change",
            json!({ "kind": "batch_change", "batch_change_id": "bc7", "timeout_seconds": 1 }),
        )
        .await,
    );
    assert_eq!(out["done"], false);
    assert_eq!(out["status"], "PendingProcessing");
}
