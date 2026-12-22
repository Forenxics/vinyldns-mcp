//! End-to-end tests for the DNS cross-check tools: the MCP client calls the
//! server, which reads VinylDNS (wiremock) and queries a fake authoritative
//! DNS server running inside the test (UDP and TCP).

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use common::*;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, CNAME, NS, SOA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use vinyldns_mcp::config::ConfirmationMode;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

type Zone = HashMap<(String, RecordType), Vec<Record>>;

/// A tiny authoritative server. Names in `truncate` get an empty, truncated
/// UDP answer, so the client must retry over TCP.
struct FakeDns {
    addr: SocketAddr,
}

/// How a [`FakeDns`] answers.
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Authoritative,
    /// Same data, but without the AA flag (a lame or caching server).
    NotAuthoritative,
    /// Every query is answered REFUSED.
    Refuse,
}

fn answer(zone: &Zone, truncate: &[String], query: &[u8], udp: bool, mode: Mode) -> Vec<u8> {
    let req = Message::from_vec(query).unwrap();
    let q = req.queries[0].clone();
    let mut resp = Message::new(req.metadata.id, MessageType::Response, OpCode::Query);
    resp.metadata.authoritative = mode == Mode::Authoritative;
    resp.add_query(q.clone());
    if mode == Mode::Refuse {
        resp.metadata.response_code = ResponseCode::Refused;
        return resp.to_vec().unwrap();
    }
    let qname = q.name().to_lowercase().to_ascii();
    if udp && truncate.contains(&qname) {
        resp.metadata.truncation = true;
        return resp.to_vec().unwrap();
    }
    let known_name = zone.keys().any(|(n, _)| *n == qname);
    match zone.get(&(qname, q.query_type())) {
        Some(records) => {
            resp.add_answers(records.clone());
        }
        None if !known_name => resp.metadata.response_code = ResponseCode::NXDomain,
        None => {}
    }
    resp.to_vec().unwrap()
}

impl FakeDns {
    async fn start(records: Vec<Record>, truncate: Vec<&str>) -> Self {
        Self::start_mode(records, truncate, Mode::Authoritative).await
    }

    async fn start_mode(records: Vec<Record>, truncate: Vec<&str>, mode: Mode) -> Self {
        let mut zone: Zone = HashMap::new();
        for r in records {
            zone.entry((r.name.to_lowercase().to_ascii(), r.record_type()))
                .or_default()
                .push(r);
        }
        let zone = Arc::new(zone);
        let truncate: Arc<Vec<String>> = Arc::new(truncate.into_iter().map(String::from).collect());

        // UDP and TCP on the same port.
        let (udp, tcp) = loop {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            if let Ok(tcp) = TcpListener::bind(udp.local_addr().unwrap()).await {
                break (udp, tcp);
            }
        };
        let addr = udp.local_addr().unwrap();

        let (z, t) = (zone.clone(), truncate.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
                let out = answer(&z, &t, &buf[..n], true, mode);
                let _ = udp.send_to(&out, peer).await;
            }
        });
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let (z, t) = (zone.clone(), truncate.clone());
                tokio::spawn(async move {
                    let len = stream.read_u16().await.unwrap();
                    let mut buf = vec![0u8; usize::from(len)];
                    stream.read_exact(&mut buf).await.unwrap();
                    let out = answer(&z, &t, &buf, false, mode);
                    stream.write_u16(out.len() as u16).await.unwrap();
                    stream.write_all(&out).await.unwrap();
                });
            }
        });
        Self { addr }
    }
}

fn a(name: &str, ttl: u32, ip: &str) -> Record {
    Record::from_rdata(Name::from_ascii(name).unwrap(), ttl, RData::A(A(ip.parse().unwrap())))
}

fn rs(id: &str, name: &str, rtype: &str, ttl: u32, records: Value) -> Value {
    json!({ "id": id, "zoneId": "11111111-2222-3333-4444-555555555555", "name": name, "type": rtype, "ttl": ttl, "records": records, "status": "Active" })
}

async fn mock_vinyldns(api: &MockServer, record_sets: Vec<Value>) {
    Mock::given(method("GET"))
        .and(path("/zones/11111111-2222-3333-4444-555555555555"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(
                json!({ "zone": { "id": "11111111-2222-3333-4444-555555555555", "name": "example.com." } }),
            ),
        )
        .mount(api)
        .await;
    for r in &record_sets {
        Mock::given(method("GET"))
            .and(path(format!(
                "/zones/11111111-2222-3333-4444-555555555555/recordsets/{}",
                r["id"].as_str().unwrap()
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSet": r })))
            .mount(api)
            .await;
    }
    Mock::given(method("GET"))
        .and(path("/zones/11111111-2222-3333-4444-555555555555/recordsets"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSets": record_sets, "maxItems": 100 })))
        .mount(api)
        .await;
}

async fn client(api: &MockServer) -> rmcp::service::RunningService<rmcp::RoleClient, TestClient> {
    connect(
        config(api, false, ConfirmationMode::Auto),
        TestClient { elicit_answer: None },
    )
    .await
}

#[tokio::test]
async fn record_set_in_sync() {
    let dns = FakeDns::start(vec![a("www.example.com.", 300, "10.0.0.5")], vec![]).await;
    let api = MockServer::start().await;
    mock_vinyldns(
        &api,
        vec![rs("r1", "www", "A", 300, json!([{ "address": "10.0.0.5" }]))],
    )
    .await;
    let client = client(&api).await;

    let out = json_of(
        &call(
            &client,
            "check_record_set_dns",
            json!({ "zone_id": "11111111-2222-3333-4444-555555555555", "record_set_id": "r1", "nameservers": [dns.addr.to_string()] }),
        )
        .await,
    );
    assert_eq!(out["status"], "in_sync", "{out:#}");
    assert_eq!(out["name"], "www.example.com.");
    assert_eq!(out["nameserver_source"], "parameter");
    assert_eq!(out["nameservers"][0]["authoritative"], true);
}

#[tokio::test]
async fn zone_check_reports_each_kind_of_drift() {
    let dns = FakeDns::start(
        vec![
            a("ok.example.com.", 300, "10.0.0.1"),
            a("drift.example.com.", 300, "10.0.0.99"),
            a("ttl.example.com.", 60, "10.0.0.3"),
            Record::from_rdata(
                Name::from_ascii("alias.example.com.").unwrap(),
                300,
                RData::CNAME(CNAME(Name::from_ascii("ok.example.com.").unwrap())),
            ),
            // Long TXT split into several strings, served only over TCP.
            Record::from_rdata(
                Name::from_ascii("big.example.com.").unwrap(),
                300,
                RData::TXT(
                    TXT::try_new(
                        ["a".repeat(255), "tail".to_string()]
                            .into_iter()
                            .map(String::into_bytes),
                    )
                    .unwrap(),
                ),
            ),
        ],
        vec!["big.example.com."],
    )
    .await;
    let api = MockServer::start().await;
    mock_vinyldns(
        &api,
        vec![
            rs("r1", "ok", "A", 300, json!([{ "address": "10.0.0.1" }])),
            rs("r2", "drift", "A", 300, json!([{ "address": "10.0.0.2" }])),
            rs("r3", "ttl", "A", 300, json!([{ "address": "10.0.0.3" }])),
            rs("r4", "gone", "A", 300, json!([{ "address": "10.0.0.4" }])),
            rs("r5", "alias", "CNAME", 300, json!([{ "cname": "OK.example.com" }])),
            rs(
                "r6",
                "big",
                "TXT",
                300,
                json!([{ "text": format!("{}tail", "a".repeat(255)) }]),
            ),
            rs(
                "r7",
                "example.com.",
                "SOA",
                300,
                json!([{ "mname": "ns1.example.com." }]),
            ),
        ],
    )
    .await;
    let client = client(&api).await;

    let out = json_of(
        &call(
            &client,
            "check_zone_dns",
            json!({ "zone_id": "11111111-2222-3333-4444-555555555555", "nameservers": [dns.addr.to_string()], "include_in_sync": true }),
        )
        .await,
    );
    assert_eq!(out["checked"], 7);
    assert_eq!(
        out["counts"],
        json!({ "in_sync": 3, "mismatch": 1, "ttl_mismatch": 1, "missing_in_dns": 1, "skipped": 1 }),
        "{out:#}"
    );
    assert_eq!(
        out["in_sync"],
        json!(["A ok.example.com.", "CNAME alias.example.com.", "TXT big.example.com."])
    );
    let problem = |name: &str| {
        out["problems"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .unwrap_or_else(|| panic!("no problem entry for {name}"))
            .clone()
    };
    let drift = problem("drift.example.com.");
    assert_eq!(drift["nameservers"][0]["only_in_vinyldns"], json!(["10.0.0.2"]));
    assert_eq!(drift["nameservers"][0]["only_in_dns"], json!(["10.0.0.99"]));
    assert_eq!(problem("ttl.example.com.")["nameservers"][0]["ttl"], 60);
    assert_eq!(
        problem("gone.example.com.")["nameservers"][0]["rcode"],
        "Non-Existent Domain"
    );
}

#[tokio::test]
async fn unreachable_nameserver_is_an_error_not_a_hang() {
    // Nothing listens here, so the query times out (the test config uses 2s).
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = silent.local_addr().unwrap();
    let api = MockServer::start().await;
    mock_vinyldns(
        &api,
        vec![rs("r1", "www", "A", 300, json!([{ "address": "10.0.0.5" }]))],
    )
    .await;
    let client = client(&api).await;

    let out = json_of(
        &call(
            &client,
            "check_record_set_dns",
            json!({ "zone_id": "11111111-2222-3333-4444-555555555555", "record_set_id": "r1", "nameservers": [addr.to_string()] }),
        )
        .await,
    );
    assert_eq!(out["status"], "error");
    assert!(
        out["nameservers"][0]["error"].as_str().unwrap().contains("timed out"),
        "{out:#}"
    );
}

fn soa(zone: &str, serial: u32) -> Record {
    let n = Name::from_ascii(zone).unwrap();
    Record::from_rdata(n.clone(), 300, RData::SOA(SOA::new(n.clone(), n, serial, 1, 1, 1, 1)))
}

fn ns(owner: &str, host: &str) -> Record {
    Record::from_rdata(
        Name::from_ascii(owner).unwrap(),
        300,
        RData::NS(NS(Name::from_ascii(host).unwrap())),
    )
}

const ZONE_ID: &str = "11111111-2222-3333-4444-555555555555";
const REVERSE_ID: &str = "99999999-2222-3333-4444-555555555555";

/// A forward zone `example.test.` (a reserved TLD, so the live parent check
/// can't find a real delegation) with the given record sets.
async fn mock_zone(api: &MockServer, id: &str, name: &str, record_sets: Vec<Value>) {
    let zone = json!({ "id": id, "name": name, "accessLevel": "Delete" });
    Mock::given(method("GET"))
        .and(path(format!("/zones/{id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "zone": zone })))
        .mount(api)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/name/{name}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "zone": zone })))
        .mount(api)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/zones/{id}/recordsets")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "recordSets": record_sets, "maxItems": 100 })))
        .mount(api)
        .await;
}

fn issues_of(d: &Value) -> Vec<(String, String)> {
    d["issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            (
                i["issue"].as_str().unwrap().to_string(),
                i["host"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect()
}

#[tokio::test]
async fn delegations_report_lame_refusing_and_out_of_date_servers() {
    let zone = "example.test.";
    let data = |serial| {
        vec![
            soa(zone, serial),
            ns(zone, "ns1.example.test."),
            ns(zone, "ns2.example.test."),
        ]
    };
    let ns1 = FakeDns::start(data(5), vec![]).await;
    let ns2 = FakeDns::start(data(4), vec![]).await; // a secondary that fell behind
    let ns3 = FakeDns::start_mode(data(5), vec![], Mode::NotAuthoritative).await;
    let ns4 = FakeDns::start_mode(vec![], vec![], Mode::Refuse).await;
    let api = MockServer::start().await;
    let nsrs = |id: &str, name: &str, hosts: &[&str]| {
        rs(
            id,
            name,
            "NS",
            300,
            json!(hosts.iter().map(|h| json!({ "nsdname": h })).collect::<Vec<_>>()),
        )
    };
    mock_zone(
        &api,
        ZONE_ID,
        zone,
        vec![
            nsrs(
                "n1",
                zone,
                &["ns1.example.test.", "ns2.example.test.", "ns3.example.test."],
            ),
            nsrs("n2", "sub", &["ns4.example.test."]),
            nsrs("n3", "other", &["ns1.example.test."]),
        ],
    )
    .await;
    let client = client(&api).await;
    let out = json_of(
        &call(
            &client,
            "check_delegations",
            json!({ "zone_id": zone, "nameserver_addresses": {
                "ns1.example.test.": [ns1.addr.to_string()],
                "ns2.example.test": [ns2.addr.to_string()],
                "NS3.example.test.": [ns3.addr.to_string()],
                "ns4.example.test.": [ns4.addr.to_string()],
            }}),
        )
        .await,
    );
    let by_name: HashMap<&str, &Value> = out["delegations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["name"].as_str().unwrap(), d))
        .collect();
    assert_eq!(out["delegations_checked"], 3, "{out:#}");

    let apex = by_name["example.test."];
    let issues = issues_of(apex);
    assert!(
        issues.contains(&("lame".into(), "ns3.example.test.".into())),
        "{apex:#}"
    );
    let serial = apex["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["issue"] == "serial_inconsistent");
    let serial = serial.unwrap_or_else(|| panic!("no serial issue: {apex:#}"));
    assert_eq!(serial["reference"], 5);
    assert_eq!(
        serial["differs"].as_object().unwrap().values().next().unwrap(),
        "behind"
    );
    // VinylDNS lists ns3, the zone itself lists ns2: both differences are reported.
    let mismatch = apex["issues"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["issue"] == "ns_mismatch");
    let mismatch = mismatch.unwrap_or_else(|| panic!("no NS mismatch: {apex:#}"));
    assert_eq!(
        mismatch["missing_from"]["child"],
        json!(["ns3.example.test."]),
        "{apex:#}"
    );
    assert_eq!(apex["authoritative_servers"].as_object().unwrap().len(), 2);

    let sub = by_name["sub.example.test."];
    let lame = &sub["issues"].as_array().unwrap()[0];
    assert_eq!(lame["issue"], "lame", "{sub:#}");
    assert!(lame["detail"].as_str().unwrap().contains("Refused"), "{sub:#}");
    // ns1 is authoritative for example.test., not for other.example.test.: it
    // answers NXDOMAIN, which is lame for the delegated name.
    let other = by_name["other.example.test."];
    assert!(
        issues_of(other).contains(&("lame".into(), "ns1.example.test.".into())),
        "{other:#}"
    );
    assert!(other["authoritative_servers"].as_object().unwrap().is_empty());
}

#[tokio::test]
async fn delegations_refuse_a_bad_address_override() {
    let api = MockServer::start().await;
    mock_zone(&api, ZONE_ID, "example.test.", vec![]).await;
    let client = client(&api).await;
    let result = call(
        &client,
        "check_delegations",
        json!({ "zone_id": ZONE_ID, "nameserver_addresses": { "ns1.example.test.": ["not-an-ip"] } }),
    )
    .await;
    assert_eq!(result.is_error, Some(true));
    assert!(text(&result).contains("not-an-ip"), "{}", text(&result));
}

#[tokio::test]
async fn forward_reverse_reports_each_kind_of_mismatch() {
    let api = MockServer::start().await;
    mock_zone(
        &api,
        ZONE_ID,
        "example.test.",
        vec![
            rs("a1", "good", "A", 300, json!([{ "address": "192.0.2.10" }])),
            rs("a2", "nopetr", "A", 300, json!([{ "address": "192.0.2.11" }])),
            rs("a3", "wrong", "A", 300, json!([{ "address": "192.0.2.12" }])),
            // 192.0.2.13 is shared: its PTR names `primary`, which also resolves to it.
            rs("a4", "alias", "A", 300, json!([{ "address": "192.0.2.13" }])),
            rs("a5", "primary", "A", 300, json!([{ "address": "192.0.2.13" }])),
            // The PTR of .12 names this host, which lives at another address.
            rs("a6", "elsewhere", "A", 300, json!([{ "address": "192.0.2.99" }])),
        ],
    )
    .await;
    // No classless zones; the /24 reverse zone is managed.
    Mock::given(method("GET"))
        .and(path("/zones"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "zones": [], "maxItems": 100 })))
        .mount(&api)
        .await;
    let ptr = |id: &str, name: &str, target: &str| rs(id, name, "PTR", 300, json!([{ "ptrdname": target }]));
    mock_zone(
        &api,
        REVERSE_ID,
        "2.0.192.in-addr.arpa.",
        vec![
            ptr("p1", "10", "GOOD.example.test."),
            ptr("p3", "12", "elsewhere.example.test."),
            ptr("p4", "13", "primary.example.test."),
            ptr("p5", "14", "gone.example.test."),
        ],
    )
    .await;
    let client = client(&api).await;

    let fwd = json_of(
        &call(
            &client,
            "check_forward_reverse",
            json!({ "zone_id": "example.test", "include_ok": true }),
        )
        .await,
    );
    let status = |report: &Value, name: &str| -> String {
        for key in ["problems", "notes"] {
            if let Some(item) = report[key].as_array().unwrap().iter().find(|i| i["name"] == name) {
                return item["status"].as_str().unwrap().to_string();
            }
        }
        "ok".into()
    };
    assert_eq!(fwd["mode"], "forward", "{fwd:#}");
    assert_eq!(status(&fwd, "good.example.test."), "ok", "{fwd:#}");
    assert_eq!(status(&fwd, "nopetr.example.test."), "missing_ptr", "{fwd:#}");
    assert_eq!(status(&fwd, "wrong.example.test."), "ptr_mismatch", "{fwd:#}");
    assert_eq!(status(&fwd, "alias.example.test."), "ptr_names_other_host", "{fwd:#}");
    assert_eq!(fwd["counts"]["ok"], 2, "{fwd:#}");
    assert_eq!(fwd["problems"][0]["ptr"]["source"], "vinyldns", "{fwd:#}");

    let rev = json_of(&call(&client, "check_forward_reverse", json!({ "zone_id": REVERSE_ID })).await);
    assert_eq!(rev["mode"], "reverse", "{rev:#}");
    assert_eq!(status(&rev, "12.2.0.192.in-addr.arpa."), "ptr_mismatch", "{rev:#}");
    assert_eq!(status(&rev, "14.2.0.192.in-addr.arpa."), "ptr_dangling", "{rev:#}");
    assert_eq!(rev["counts"]["ok"], 2, "{rev:#}");
    assert!(rev.get("ok").is_none(), "ok list only with include_ok: {rev:#}");
}
