//! End-to-end tests for per-caller isolation (task 22a): servers made with
//! `for_caller` share one plan store, but each caller sees, confirms and
//! discards only its own plans, and signs with its own keys.

mod common;

use std::sync::Arc;

use common::*;
use serde_json::{Value, json};
use vinyldns_mcp::{
    client::VinylDnsClient,
    config::ConfirmationMode,
    pending::{Owner, PendingLimits, PendingStore, PrincipalId},
    server::VinylDnsServer,
    signer::Signer,
};
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{header_regex, method, path},
};

const ZONE: &str = "11111111-2222-3333-4444-555555555555";

async fn mock_zone(api: &MockServer) {
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({ "zone": { "id": ZONE, "name": "example.com.", "shared": false } })),
        )
        .mount(api)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{ZONE}/recordsets")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSets": [] })))
        .mount(api)
        .await;
}

fn create_args() -> Value {
    json!({ "zone_id": ZONE, "name": "www", "record_type": "A", "ttl": 300, "records": [{ "address": "10.0.0.5" }] })
}

fn owner(n: u8, session: &str) -> Owner {
    Owner {
        principal: PrincipalId::Keys([n; 32]),
        session: Some(session.into()),
    }
}

#[tokio::test]
async fn callers_see_and_confirm_only_their_own_plans() {
    let api = MockServer::start().await;
    mock_zone(&api).await;
    // Only Alice's key may apply the change.
    Mock::given(method("POST"))
        .and(path(format!("/zones/{ZONE}/recordsets")))
        .and(header_regex("authorization", "Credential=aliceKey/"))
        .respond_with(ResponseTemplate::new(202).set_body_json(json!({ "id": "chg-a" })))
        .expect(1)
        .mount(&api)
        .await;

    let cfg = config(&api, true, ConfirmationMode::Token);
    let base = VinylDnsClient::new(&cfg).unwrap();
    let store = Arc::new(PendingStore::with_limits(cfg.pending_ttl, PendingLimits::SHARED));
    let template = VinylDnsServer::new(&cfg, base.clone())
        .unwrap()
        .with_pending_store(store);
    let as_user = |key: &str, owner: Owner| {
        let client = base.with_signer(Signer::new(key, "secret", "us-east-1", "VinylDNS"));
        template.for_caller(client, owner)
    };
    let no_elicitation = TestClient { elicit_answer: None };
    let alice = connect_server(as_user("aliceKey", owner(1, "s1")), no_elicitation.clone()).await;
    let bob = connect_server(as_user("bobKey", owner(2, "s2")), no_elicitation.clone()).await;
    let alice_other_session = connect_server(as_user("aliceKey", owner(1, "s3")), no_elicitation).await;

    let plan = json_of(&call(&alice, "plan_create_record_set", create_args()).await);
    let token = plan["token"].clone();

    for other in [&bob, &alice_other_session] {
        let listed = json_of(&call(other, "list_pending_changes", json!({})).await);
        assert_eq!(listed["pending"], json!([]));
        let confirm = call(other, "confirm_change", json!({ "token": token })).await;
        assert_eq!(confirm.is_error, Some(true));
        assert!(text(&confirm).contains("no pending change"), "{}", text(&confirm));
        let discarded = json_of(&call(other, "discard_pending_change", json!({ "token": token })).await);
        assert_eq!(discarded["discarded"], false);
    }

    let listed = json_of(&call(&alice, "list_pending_changes", json!({})).await);
    assert_eq!(listed["pending"].as_array().unwrap().len(), 1);
    let applied = json_of(&call(&alice, "confirm_change", json!({ "token": token })).await);
    assert_eq!(applied["result"]["id"], "chg-a");
}

#[tokio::test]
async fn an_unauthenticated_template_sends_nothing() {
    let api = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
        .expect(0)
        .mount(&api)
        .await;
    let cfg = config(&api, false, ConfirmationMode::Token);
    let template_client = VinylDnsClient::build(&cfg, vinyldns_mcp::client::Redirects::Refuse, None).unwrap();
    let server = VinylDnsServer::new(&cfg, template_client).unwrap();
    let client = connect_server(server, TestClient { elicit_answer: None }).await;
    let out = call(&client, "get_zone", json!({ "zone_id": ZONE })).await;
    assert_eq!(out.is_error, Some(true));
    assert!(text(&out).contains("no VinylDNS credentials"), "{}", text(&out));
}
