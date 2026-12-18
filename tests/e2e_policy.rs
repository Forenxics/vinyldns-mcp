//! End-to-end tests for the tool allowlist (`VINYLDNS_MCP_TOOLS`) and the
//! local write policy (`VINYLDNS_MCP_POLICY_FILE`).
//!
//! Wiremock answers 404 to any request without a matching mock, which is
//! exactly what VinylDNS answers for a zone name that does not exist, so only
//! existing zones are mocked.

mod common;

use std::sync::Arc;

use common::*;
use serde_json::{Value, json};
use vinyldns_mcp::{
    client::VinylDnsClient,
    config::{Config, ConfirmationMode},
    policy::Policy,
    server::VinylDnsServer,
};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path, query_param},
};

const ZONE_ID: &str = "11111111-2222-3333-4444-555555555555";
const OTHER_ZONE_ID: &str = "99999999-8888-7777-6666-555555555555";

fn with_policy(api: &MockServer, policy: &str) -> Config {
    Config {
        policy: Arc::new(Policy::parse(policy).unwrap()),
        ..admin_config(api)
    }
}

fn with_tools(api: &MockServer, writes: bool, admin: bool, tools: &[&str]) -> Config {
    Config {
        enable_admin: admin,
        tools: Some(tools.iter().map(|t| t.to_string()).collect()),
        ..config(api, writes, ConfirmationMode::Token)
    }
}

async fn tool_names(cfg: Config) -> Vec<String> {
    let client = connect(cfg, TestClient { elicit_answer: None }).await;
    client
        .list_all_tools()
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.name.to_string())
        .collect()
}

fn build_error(cfg: Config) -> String {
    match VinylDnsServer::new(&cfg, VinylDnsClient::new(&cfg).unwrap()) {
        Ok(_) => panic!("expected the server to refuse this configuration"),
        Err(e) => e,
    }
}

/// Mocks `GET /zones/name/{name}` for a zone that exists.
async fn mock_zone_name(api: &MockServer, name: &str, id: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/zones/name/{name}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "zone": { "id": id, "name": name } })))
        .mount(api)
        .await;
}

async fn mock_zone_id(api: &MockServer, id: &str, name: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/zones/{id}")))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({ "zone": { "id": id, "name": name, "shared": false } })),
        )
        .mount(api)
        .await;
}

/// Fails the test if a batch change is ever submitted.
async fn forbid_batch_submit(api: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/zones/batchrecordchanges"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({ "id": "b1" })))
        .expect(0)
        .mount(api)
        .await;
}

fn batch(changes: Value) -> Value {
    json!({ "changes": changes })
}

fn error_text(result: &rmcp::model::CallToolResult) -> String {
    assert_eq!(
        result.is_error,
        Some(true),
        "expected a tool error, got: {}",
        text(result)
    );
    text(result)
}

// ----- tool allowlist ------------------------------------------------------

#[tokio::test]
async fn allowlist_registers_only_named_tools_and_groups() {
    let api = MockServer::start().await;
    let names = tool_names(with_tools(
        &api,
        true,
        false,
        &["read", "wait", "plan_create_record_set"],
    ))
    .await;
    for expected in [
        "list_zones",
        "list_deleted_zones",
        "wait_for_change",
        "plan_create_record_set",
        "confirm_change",
        "discard_pending_change",
        "list_pending_changes",
    ] {
        assert!(
            names.contains(&expected.to_string()),
            "{expected} missing from {names:?}"
        );
    }
    for hidden in [
        "check_zone_dns",
        "plan_delete_record_set",
        "plan_batch_change",
        "plan_sync_zone",
    ] {
        assert!(
            !names.contains(&hidden.to_string()),
            "{hidden} should not be registered"
        );
    }
}

#[tokio::test]
async fn allowlist_all_respects_the_write_settings() {
    let api = MockServer::start().await;
    let names = tool_names(with_tools(&api, false, false, &["all"])).await;
    assert!(names.contains(&"check_zone_dns".to_string()));
    assert!(!names.iter().any(|n| n.starts_with("plan_") || n == "confirm_change"));
}

#[tokio::test]
async fn allowlist_mistakes_stop_startup() {
    let api = MockServer::start().await;
    let e = build_error(with_tools(&api, false, false, &["lsit_zones"]));
    assert!(
        e.contains("unknown tool or group 'lsit_zones'") && e.contains("did you mean 'list_zones'"),
        "{e}"
    );

    let e = build_error(with_tools(&api, false, false, &["plan_create_record_set"]));
    assert!(e.contains("needs VINYLDNS_MCP_ENABLE_WRITES=true"), "{e}");

    let e = build_error(with_tools(&api, true, false, &["admin"]));
    assert!(e.contains("group 'admin' needs"), "{e}");
}

// ----- policy: single record sets ----------------------------------------

#[tokio::test]
async fn create_outside_writable_zones_is_refused_before_anything_is_planned() {
    let api = MockServer::start().await;
    mock_zone_id(&api, ZONE_ID, "example.com.").await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE_ID}/recordsets")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSets": [] })))
        .mount(&api)
        .await;
    let client = connect(
        with_policy(&api, "[zones]\nwritable = [\"example.org.\"]"),
        TestClient { elicit_answer: None },
    )
    .await;
    let args = json!({ "zone_id": ZONE_ID, "name": "www", "record_type": "A", "ttl": 300, "records": [{ "address": "10.0.0.5" }] });
    let e = error_text(&call(&client, "plan_create_record_set", args).await);
    assert!(
        e.contains("policy: zone example.com. is not in the writable zone list"),
        "{e}"
    );
    assert_eq!(
        json_of(&call(&client, "list_pending_changes", json!({})).await),
        json!({ "pending": [] })
    );
}

#[tokio::test]
async fn record_type_and_ttl_limits_apply_to_creates() {
    let api = MockServer::start().await;
    mock_zone_id(&api, ZONE_ID, "example.com.").await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE_ID}/recordsets")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSets": [] })))
        .mount(&api)
        .await;
    let client = connect(
        with_policy(&api, "[records]\nallowed_types = [\"A\"]\nmin_ttl = 300"),
        TestClient { elicit_answer: None },
    )
    .await;
    let txt =
        json!({ "zone_id": ZONE_ID, "name": "t", "record_type": "TXT", "ttl": 300, "records": [{ "text": "x" }] });
    assert!(error_text(&call(&client, "plan_create_record_set", txt).await).contains("record type TXT is not allowed"));
    let low = json!({ "zone_id": ZONE_ID, "name": "a", "record_type": "A", "ttl": 60, "records": [{ "address": "10.0.0.5" }] });
    assert!(
        error_text(&call(&client, "plan_create_record_set", low).await).contains("TTL 60 is below the minimum of 300")
    );
    let ok = json!({ "zone_id": ZONE_ID, "name": "a", "record_type": "A", "ttl": 300, "records": [{ "address": "10.0.0.5" }] });
    assert_eq!(
        json_of(&call(&client, "plan_create_record_set", ok).await)["status"],
        "pending_confirmation"
    );
}

#[tokio::test]
async fn delete_of_a_record_set_from_another_zone_is_refused() {
    // VinylDNS deletes a record set by ID without checking it belongs to the
    // zone in the path, so the server must check.
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE_ID}/recordsets/rs-prod")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSet": {
            "id": "rs-prod", "zoneId": OTHER_ZONE_ID, "name": "db", "type": "A", "ttl": 300, "records": []
        }})))
        .mount(&api)
        .await;
    let client = connect(admin_config(&api), TestClient { elicit_answer: None }).await;
    let e = error_text(
        &call(
            &client,
            "plan_delete_record_set",
            json!({ "zone_id": ZONE_ID, "record_set_id": "rs-prod" }),
        )
        .await,
    );
    assert!(e.contains(&format!("belongs to zone {OTHER_ZONE_ID}")), "{e}");
}

#[tokio::test]
async fn update_checks_the_zone_and_only_a_changed_ttl() {
    let api = MockServer::start().await;
    mock_zone_id(&api, ZONE_ID, "prod.example.com.").await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE_ID}/recordsets/rs1")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSet": {
            "id": "rs1", "zoneId": ZONE_ID, "name": "www", "type": "A", "ttl": 30,
            "records": [{ "address": "10.0.0.5" }], "fqdn": "www.prod.example.com."
        }})))
        .mount(&api)
        .await;

    // A TTL below the minimum that is already there does not block a records-only change.
    let client = connect(
        with_policy(&api, "[records]\nmin_ttl = 300"),
        TestClient { elicit_answer: None },
    )
    .await;
    let records =
        json!({ "zone_id": ZONE_ID, "record_set_id": "rs1", "ttl": 30, "records": [{ "address": "10.0.0.6" }] });
    assert_eq!(
        json_of(&call(&client, "plan_update_record_set", records).await)["status"],
        "pending_confirmation"
    );
    let ttl = json!({ "zone_id": ZONE_ID, "record_set_id": "rs1", "ttl": 60 });
    assert!(error_text(&call(&client, "plan_update_record_set", ttl).await).contains("TTL 60 is below"));

    let client = connect(
        with_policy(&api, "[zones]\nread_only = [\"prod.example.com.\"]"),
        TestClient { elicit_answer: None },
    )
    .await;
    let ttl = json!({ "zone_id": ZONE_ID, "record_set_id": "rs1", "ttl": 600 });
    assert!(
        error_text(&call(&client, "plan_update_record_set", ttl).await).contains("zone prod.example.com. is read-only")
    );
}

// ----- policy: batch changes -------------------------------------------------

const ZONES_POLICY: &str = r#"
[zones]
writable = ["example.com.", "*.example.com.", "2.0.192.in-addr.arpa.", "*.2.0.192.in-addr.arpa."]
read_only = ["prod.example.com.", "0/25.2.0.192.in-addr.arpa."]
"#;

#[tokio::test]
async fn batch_changes_land_in_the_most_specific_zone() {
    let api = MockServer::start().await;
    mock_zone_name(&api, "example.com.", ZONE_ID).await;
    mock_zone_name(&api, "prod.example.com.", OTHER_ZONE_ID).await;
    Mock::given(method("POST"))
        .and(path("/zones/batchrecordchanges"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({ "id": "b1" })))
        .expect(1)
        .mount(&api)
        .await;
    let client = connect(with_policy(&api, ZONES_POLICY), TestClient { elicit_answer: None }).await;

    let e = error_text(
        &call(
            &client,
            "plan_batch_change",
            batch(json!([
                { "change_type": "Add", "input_name": "www.example.com.", "record_type": "A", "ttl": 300, "record": { "address": "10.0.0.1" } },
                { "change_type": "DeleteRecordSet", "input_name": "db.Prod.example.com", "record_type": "A" }
            ])),
        )
        .await,
    );
    assert!(
        e.contains("change 1 (db.Prod.example.com): policy: zone prod.example.com. is read-only"),
        "{e}"
    );

    let plan = json_of(
        &call(
            &client,
            "plan_batch_change",
            batch(json!([
                { "change_type": "Add", "input_name": "www.dev.example.com.", "record_type": "A", "ttl": 300, "record": { "address": "10.0.0.1" } }
            ])),
        )
        .await,
    );
    json_of(&call(&client, "confirm_change", json!({ "token": plan["token"] })).await);
}

#[tokio::test]
async fn batch_names_outside_every_zone_are_refused() {
    let api = MockServer::start().await;
    forbid_batch_submit(&api).await;
    let client = connect(with_policy(&api, ZONES_POLICY), TestClient { elicit_answer: None }).await;
    let e = error_text(
        &call(
            &client,
            "plan_batch_change",
            batch(json!([{ "change_type": "DeleteRecordSet", "input_name": "www.nowhere.test.", "record_type": "A" }])),
        )
        .await,
    );
    assert!(e.contains("no VinylDNS zone contains www.nowhere.test."), "{e}");
}

#[tokio::test]
async fn ipv4_ptr_checks_classless_reverse_zones_too() {
    let api = MockServer::start().await;
    forbid_batch_submit(&api).await;
    mock_zone_name(&api, "2.0.192.in-addr.arpa.", ZONE_ID).await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("nameFilter", "*.2.0.192.in-addr.arpa"))
        .and(query_param("ignoreAccess", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "zones": [{ "name": "0/25.2.0.192.in-addr.arpa." }, { "name": "12.0.192.in-addr.arpa." }]
        })))
        .mount(&api)
        .await;
    let client = connect(with_policy(&api, ZONES_POLICY), TestClient { elicit_answer: None }).await;
    let e = error_text(
        &call(
            &client,
            "plan_batch_change",
            batch(json!([{ "change_type": "Add", "input_name": "192.0.2.10", "record_type": "PTR", "ttl": 300, "record": { "ptrdname": "www.example.com." } }])),
        )
        .await,
    );
    assert!(e.contains("zone 0/25.2.0.192.in-addr.arpa. is read-only"), "{e}");

    let e = error_text(
        &call(
            &client,
            "plan_batch_change",
            batch(
                json!([{ "change_type": "DeleteRecordSet", "input_name": "host.example.com", "record_type": "PTR" }]),
            ),
        )
        .await,
    );
    assert!(e.contains("must be an IP address"), "{e}");
}

#[tokio::test]
async fn ipv6_ptr_checks_every_existing_reverse_zone() {
    let api = MockServer::start().await;
    forbid_batch_submit(&api).await;
    mock_zone_name(&api, "8.b.d.0.1.0.0.2.ip6.arpa.", ZONE_ID).await;
    mock_zone_name(&api, "0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", OTHER_ZONE_ID).await;
    let client = connect(
        with_policy(
            &api,
            "[zones]\nwritable = [\"8.b.d.0.1.0.0.2.ip6.arpa.\"]\nread_only = [\"0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.\"]",
        ),
        TestClient { elicit_answer: None },
    )
    .await;
    let e = error_text(
        &call(
            &client,
            "plan_batch_change",
            batch(json!([{ "change_type": "DeleteRecordSet", "input_name": "2001:db8::1", "record_type": "PTR" }])),
        )
        .await,
    );
    assert!(e.contains("zone 0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa. is read-only"), "{e}");
}

#[tokio::test]
async fn zone_lookup_failures_refuse_the_plan() {
    let api = MockServer::start().await;
    forbid_batch_submit(&api).await;
    Mock::given(method("GET"))
        .and(path("/zones/name/www.example.com."))
        .respond_with(ResponseTemplate::new(503))
        .mount(&api)
        .await;
    let client = connect(with_policy(&api, ZONES_POLICY), TestClient { elicit_answer: None }).await;
    let e = error_text(
        &call(
            &client,
            "plan_batch_change",
            batch(json!([{ "change_type": "DeleteRecordSet", "input_name": "www.example.com.", "record_type": "A" }])),
        )
        .await,
    );
    assert!(e.contains("could not look up zone www.example.com."), "{e}");
}

#[tokio::test]
async fn batch_size_and_missing_ttl_limits() {
    let api = MockServer::start().await;
    forbid_batch_submit(&api).await;
    let client = connect(
        with_policy(&api, "[records]\nmax_ttl = 3600\n[changes]\nmax_per_confirmation = 1"),
        TestClient { elicit_answer: None },
    )
    .await;
    let add = |name: &str| json!({ "change_type": "Add", "input_name": name, "record_type": "A", "ttl": 300, "record": { "address": "10.0.0.1" } });
    let e = error_text(
        &call(
            &client,
            "plan_batch_change",
            batch(json!([add("a.example.com."), add("b.example.com.")])),
        )
        .await,
    );
    assert!(e.contains("this batch has 2 changes; the limit is 1"), "{e}");

    let e = error_text(
        &call(
            &client,
            "plan_batch_change",
            batch(json!([{ "change_type": "Add", "input_name": "a.example.com.", "record_type": "A", "record": { "address": "10.0.0.1" } }])),
        )
        .await,
    );
    assert!(e.contains("set ttl explicitly"), "{e}");
}

#[tokio::test]
async fn approving_a_batch_checks_its_changes_but_rejecting_does_not() {
    let api = MockServer::start().await;
    mock_zone_name(&api, "prod.example.com.", OTHER_ZONE_ID).await;
    Mock::given(method("GET"))
        .and(path("/zones/batchrecordchanges/b9"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "b9", "userName": "alice", "approvalStatus": "PendingReview",
            "changes": [{ "changeType": "Add", "inputName": "db.prod.example.com.", "type": "A", "ttl": 300,
                          "record": { "address": "10.0.0.9" }, "status": "NeedsReview" }]
        })))
        .mount(&api)
        .await;
    let client = connect(with_policy(&api, ZONES_POLICY), TestClient { elicit_answer: None }).await;
    let e = error_text(&call(&client, "plan_approve_batch_change", json!({ "id": "b9" })).await);
    assert!(e.contains("zone prod.example.com. is read-only"), "{e}");
    let plan = json_of(&call(&client, "plan_reject_batch_change", json!({ "id": "b9" })).await);
    assert_eq!(plan["status"], "pending_confirmation");
}

#[tokio::test]
async fn zone_admin_tools_follow_the_zone_rules() {
    let api = MockServer::start().await;
    mock_zone_id(&api, ZONE_ID, "prod.example.com.").await;
    let client = connect(with_policy(&api, ZONES_POLICY), TestClient { elicit_answer: None }).await;
    let e = error_text(&call(&client, "plan_sync_zone", json!({ "zone_id": ZONE_ID })).await);
    assert!(e.contains("zone prod.example.com. is read-only"), "{e}");
    let e = error_text(
        &call(
            &client,
            "plan_connect_zone",
            json!({ "name": "other.org", "email": "dns@example.com", "admin_group_id": "g1" }),
        )
        .await,
    );
    assert!(e.contains("zone other.org. is not in the writable zone list"), "{e}");
}

#[tokio::test]
async fn instructions_describe_the_active_policy() {
    let api = MockServer::start().await;
    let client = connect(with_policy(&api, ZONES_POLICY), TestClient { elicit_answer: None }).await;
    let instructions = client.peer_info().unwrap().instructions.clone().unwrap();
    assert!(instructions.contains("A local policy limits writes"), "{instructions}");
    assert!(
        instructions.contains("never to zones prod.example.com."),
        "{instructions}"
    );
}

// ----- gaps found in the twin review ---------------------------------------

#[tokio::test]
async fn update_of_a_record_set_from_another_zone_is_refused() {
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE_ID}/recordsets/rs-prod")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSet": {
            "id": "rs-prod", "zoneId": OTHER_ZONE_ID, "name": "db", "type": "A", "ttl": 300, "records": []
        }})))
        .mount(&api)
        .await;
    let client = connect(admin_config(&api), TestClient { elicit_answer: None }).await;
    let e = error_text(
        &call(
            &client,
            "plan_update_record_set",
            json!({ "zone_id": ZONE_ID, "record_set_id": "rs-prod", "ttl": 600 }),
        )
        .await,
    );
    assert!(e.contains(&format!("belongs to zone {OTHER_ZONE_ID}")), "{e}");
}

#[tokio::test]
async fn a_removed_tool_cannot_be_called() {
    let api = MockServer::start().await;
    let client = connect(
        with_tools(&api, true, false, &["read"]),
        TestClient { elicit_answer: None },
    )
    .await;
    let args = json!({ "zone_id": ZONE_ID, "record_set_id": "rs1" });
    let Value::Object(args) = args else { unreachable!() };
    let result = client
        .call_tool(rmcp::model::CallToolRequestParams::new("plan_delete_record_set").with_arguments(args))
        .await;
    assert!(result.is_err() || result.unwrap().is_error == Some(true));
}

fn ptr_add(ip: &str) -> Value {
    batch(
        json!([{ "change_type": "Add", "input_name": ip, "record_type": "PTR", "ttl": 300, "record": { "ptrdname": "www.example.com." } }]),
    )
}

#[tokio::test]
async fn classless_listing_that_pages_or_fails_refuses_the_plan() {
    let api = MockServer::start().await;
    forbid_batch_submit(&api).await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("nameFilter", "*.2.0.192.in-addr.arpa"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "zones": [{ "name": "0/25.2.0.192.in-addr.arpa." }], "nextId": "0/25.2.0.192.in-addr.arpa."
        })))
        .mount(&api)
        .await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("nameFilter", "*.3.0.192.in-addr.arpa"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&api)
        .await;
    let client = connect(with_policy(&api, ZONES_POLICY), TestClient { elicit_answer: None }).await;
    let e = error_text(&call(&client, "plan_batch_change", ptr_add("192.0.2.10")).await);
    assert!(e.contains("cannot be listed reliably"), "{e}");
    let e = error_text(&call(&client, "plan_batch_change", ptr_add("192.0.3.10")).await);
    assert!(
        e.contains("could not list reverse zones below 3.0.192.in-addr.arpa."),
        "{e}"
    );
}

#[tokio::test]
async fn a_classless_zone_without_its_24_is_used() {
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("nameFilter", "*.2.0.192.in-addr.arpa"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "zones": [{ "name": "128/25.2.0.192.in-addr.arpa." }]
        })))
        .mount(&api)
        .await;
    Mock::given(method("POST"))
        .and(path("/zones/batchrecordchanges"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({ "id": "b1" })))
        .mount(&api)
        .await;
    let client = connect(with_policy(&api, ZONES_POLICY), TestClient { elicit_answer: None }).await;
    let plan = json_of(&call(&client, "plan_batch_change", ptr_add("192.0.2.200")).await);
    assert_eq!(plan["status"], "pending_confirmation");
}

#[tokio::test]
async fn forward_names_inside_a_classless_zone_are_looked_up_through_the_list() {
    let api = MockServer::start().await;
    forbid_batch_submit(&api).await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .and(query_param("nameFilter", "0/25.2.0.192.in-addr.arpa."))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "zones": [{ "name": "0/25.2.0.192.in-addr.arpa." }]
        })))
        .mount(&api)
        .await;
    // Any other list filter matches nothing, as VinylDNS answers.
    Mock::given(method("GET"))
        .and(path("/zones"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "zones": [] })))
        .with_priority(10)
        .mount(&api)
        .await;
    let client = connect(with_policy(&api, ZONES_POLICY), TestClient { elicit_answer: None }).await;
    let e = error_text(
        &call(
            &client,
            "plan_batch_change",
            batch(json!([{ "change_type": "DeleteRecordSet", "input_name": "10.0/25.2.0.192.in-addr.arpa.", "record_type": "CNAME" }])),
        )
        .await,
    );
    assert!(e.contains("zone 0/25.2.0.192.in-addr.arpa. is read-only"), "{e}");
}

#[tokio::test]
async fn a_failed_ipv6_candidate_lookup_refuses_the_plan() {
    let api = MockServer::start().await;
    forbid_batch_submit(&api).await;
    Mock::given(method("GET"))
        .and(path("/zones/name/8.b.d.0.1.0.0.2.ip6.arpa."))
        .respond_with(ResponseTemplate::new(503))
        .mount(&api)
        .await;
    let client = connect(
        with_policy(&api, "[zones]\nwritable = [\"8.b.d.0.1.0.0.2.ip6.arpa.\"]"),
        TestClient { elicit_answer: None },
    )
    .await;
    let e = error_text(
        &call(
            &client,
            "plan_batch_change",
            batch(json!([{ "change_type": "DeleteRecordSet", "input_name": "2001:db8::1", "record_type": "PTR" }])),
        )
        .await,
    );
    assert!(e.contains("could not look up zone 8.b.d.0.1.0.0.2.ip6.arpa."), "{e}");
}
