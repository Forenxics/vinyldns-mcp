//! End-to-end tests for the DNS cross-check tools: the MCP client calls the
//! server, which reads VinylDNS (wiremock) and queries a fake authoritative
//! DNS server running inside the test (UDP and TCP).

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

use common::*;
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, CNAME, NS, SOA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use vinyldns_mcp::client::VinylDnsClient;
use vinyldns_mcp::config::ConfirmationMode;
use vinyldns_mcp::dns_policy::{AddressPolicy, NetRule, Restricted};
use vinyldns_mcp::server::VinylDnsServer;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

type Zone = HashMap<(String, RecordType), Vec<Record>>;

/// A tiny authoritative server. Names in `truncate` get an empty, truncated
/// UDP answer, so the client must retry over TCP.
struct FakeDns {
    addr: SocketAddr,
    /// Queries received (UDP and TCP).
    queries: Arc<AtomicUsize>,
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
        let queries = Arc::new(AtomicUsize::new(0));

        let (z, t, q) = (zone.clone(), truncate.clone(), queries.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
                q.fetch_add(1, AtomicOrdering::SeqCst);
                let out = answer(&z, &t, &buf[..n], true, mode);
                let _ = udp.send_to(&out, peer).await;
            }
        });
        let q = queries.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                q.fetch_add(1, AtomicOrdering::SeqCst);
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
        Self { addr, queries }
    }

    fn query_count(&self) -> usize {
        self.queries.load(AtomicOrdering::SeqCst)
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
const CLASSLESS_ID: &str = "88888888-2222-3333-4444-555555555555";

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
            // .20 is in an RFC 2317 block whose zone name (16-28) isn't a CIDR:
            // the /24 points at it with a CNAME, and its PTR names another host.
            rs("a7", "classless", "A", 300, json!([{ "address": "192.0.2.20" }])),
            // A wildcard answers for x.wild.example.test.; no PTR can name `*`.
            rs("a8", "*.wild", "A", 300, json!([{ "address": "192.0.2.15" }])),
            rs("c1", "cn", "CNAME", 300, json!([{ "cname": "primary.example.test." }])),
            // A delegated subzone: its names are answered by its own servers.
            rs("n1", "sub", "NS", 300, json!([{ "nsdname": "ns.elsewhere.invalid." }])),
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
            ptr("p6", "15", "x.wild.example.test."),
            ptr("p7", "16", "cn.example.test."),
            ptr("p8", "17", "host.sub.example.test."),
            rs(
                "c2",
                "20",
                "CNAME",
                300,
                json!([{ "cname": "20.16-28.2.0.192.in-addr.arpa." }]),
            ),
        ],
    )
    .await;
    mock_zone(
        &api,
        CLASSLESS_ID,
        "16-28.2.0.192.in-addr.arpa.",
        vec![ptr("p9", "20", "someone-else.example.test.")],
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
    let classless = fwd["problems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["name"] == "classless.example.test.")
        .unwrap_or_else(|| panic!("{fwd:#}"));
    assert_eq!(classless["status"], "ptr_mismatch", "{fwd:#}");
    assert_eq!(
        classless["ptr"]["via_cname"], "20.16-28.2.0.192.in-addr.arpa.",
        "{fwd:#}"
    );
    assert_eq!(classless["ptr"]["zone"], "16-28.2.0.192.in-addr.arpa.", "{fwd:#}");
    assert_eq!(classless["ptr"]["targets"], json!(["someone-else.example.test."]));
    assert_eq!(fwd["skipped"][0]["name"], "*.wild.example.test.", "{fwd:#}");

    let rev = json_of(&call(&client, "check_forward_reverse", json!({ "zone_id": REVERSE_ID })).await);
    assert_eq!(rev["mode"], "reverse", "{rev:#}");
    assert_eq!(status(&rev, "12.2.0.192.in-addr.arpa."), "ptr_mismatch", "{rev:#}");
    assert_eq!(status(&rev, "14.2.0.192.in-addr.arpa."), "ptr_dangling", "{rev:#}");
    assert_eq!(rev["counts"]["ok"], 2, "{rev:#}");
    assert!(rev.get("ok").is_none(), "ok list only with include_ok: {rev:#}");
    assert_eq!(status(&rev, "15.2.0.192.in-addr.arpa."), "ok_via_wildcard", "{rev:#}");
    assert_eq!(status(&rev, "16.2.0.192.in-addr.arpa."), "target_is_cname", "{rev:#}");
    // host.sub.example.test. is delegated away from example.test., so live DNS
    // is asked instead of reporting a dangling PTR from VinylDNS's view.
    let delegated = rev["problems"]
        .as_array()
        .unwrap()
        .iter()
        .chain(rev["notes"].as_array().unwrap())
        .find(|i| i["name"] == "17.2.0.192.in-addr.arpa.")
        .unwrap_or_else(|| panic!("{rev:#}"));
    assert_eq!(delegated["target"]["source"], "live_dns", "{rev:#}");
}

#[tokio::test]
async fn reverse_zone_without_access_falls_back_to_live_dns() {
    let api = MockServer::start().await;
    mock_zone(
        &api,
        ZONE_ID,
        "example.test.",
        vec![rs("a1", "host", "A", 300, json!([{ "address": "192.0.2.10" }]))],
    )
    .await;
    Mock::given(method("GET"))
        .and(path("/zones"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "zones": [] })))
        .mount(&api)
        .await;
    let zone = json!({ "id": REVERSE_ID, "name": "2.0.192.in-addr.arpa.", "accessLevel": "NoAccess" });
    Mock::given(method("GET"))
        .and(path("/zones/name/2.0.192.in-addr.arpa."))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "zone": zone })))
        .mount(&api)
        .await;
    let client = client(&api).await;
    let out = json_of(&call(&client, "check_forward_reverse", json!({ "zone_id": ZONE_ID })).await);
    // The live answer depends on this host's network; the fallback and its
    // reason don't.
    let item = out["problems"][0].clone();
    assert_eq!(item["ptr"]["source"], "live_dns", "{out:#}");
    assert_eq!(
        item["ptr"]["reason"], "no access to 2.0.192.in-addr.arpa. in VinylDNS",
        "{out:#}"
    );
    let requests = api.received_requests().await.unwrap();
    assert!(
        !requests.iter().any(|r| r.url.path().contains(REVERSE_ID)),
        "records of a NoAccess zone must not be requested"
    );
}

#[tokio::test]
async fn delegations_report_unreachable_servers_and_missing_glue() {
    let zone = "example.test.";
    let ns1 = FakeDns::start(vec![soa(zone, 1), ns(zone, "ns1.example.test.")], vec![]).await;
    // Nothing answers here: a bound but silent IPv4 socket, and an IPv6
    // address with nothing listening (or no IPv6 at all on this host).
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let api = MockServer::start().await;
    mock_zone(
        &api,
        ZONE_ID,
        zone,
        vec![
            rs("n1", zone, "NS", 300, json!([{ "nsdname": "ns1.example.test." }, { "nsdname": "ns5.example.test." }, { "nsdname": "ns6.example.test." }])),
            // ns.deep.example.test. is inside deep.example.test., so the zone
            // needs an A or AAAA record (glue) for it, and has none.
            rs("n2", "deep", "NS", 300, json!([{ "nsdname": "ns.deep.example.test." }])),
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
                "ns5.example.test.": [silent.local_addr().unwrap().to_string()],
                "ns6.example.test.": ["[::1]:9"],
                "ns.deep.example.test.": [ns1.addr.to_string()],
            }}),
        )
        .await,
    );
    let apex = &out["delegations"][0];
    let issues = issues_of(apex);
    assert!(
        issues.contains(&("unreachable".into(), "ns5.example.test.".into())),
        "{out:#}"
    );
    // No IPv6 address answered in the whole call: the IPv6 failure is a note.
    assert!(
        !issues.contains(&("unreachable".into(), "ns6.example.test.".into())),
        "{out:#}"
    );
    assert!(out["notes"][0].as_str().unwrap().contains("IPv6"), "{out:#}");
    let deep = out["delegations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "deep.example.test.")
        .unwrap();
    assert!(
        issues_of(deep).contains(&("missing_glue".into(), "ns.deep.example.test.".into())),
        "{out:#}"
    );
}

// ----- DNS outbound address policy (task 22b) --------------------------------

/// A client of a server using a restricted DNS address policy.
async fn restricted_client(
    api: &MockServer,
    caller_targets: bool,
    allowed_nets: &[String],
) -> rmcp::service::RunningService<rmcp::RoleClient, TestClient> {
    let cfg = config(api, false, ConfirmationMode::Auto);
    let policy = AddressPolicy::Restricted(Restricted {
        caller_targets,
        allowed_nets: allowed_nets.iter().map(|n| NetRule::parse(n).unwrap()).collect(),
        local: Vec::new(),
    });
    let server = VinylDnsServer::new(&cfg, VinylDnsClient::new(&cfg).unwrap())
        .unwrap()
        .with_dns_policy(policy);
    connect_server(server, TestClient { elicit_answer: None }).await
}

fn www_args(dns: &FakeDns) -> Value {
    json!({ "zone_id": "11111111-2222-3333-4444-555555555555", "record_set_id": "r1", "nameservers": [dns.addr.to_string()] })
}

#[tokio::test]
async fn restricted_policy_refuses_caller_nameservers_when_they_are_off() {
    let dns = FakeDns::start(vec![a("www.example.com.", 300, "10.0.0.5")], vec![]).await;
    let api = MockServer::start().await;
    mock_vinyldns(
        &api,
        vec![rs("r1", "www", "A", 300, json!([{ "address": "10.0.0.5" }]))],
    )
    .await;
    let client = restricted_client(&api, false, &[]).await;
    let out = call(&client, "check_record_set_dns", www_args(&dns)).await;
    assert_eq!(out.is_error, Some(true));
    assert!(text(&out).contains("refused_by_policy"), "{}", text(&out));
    assert_eq!(dns.query_count(), 0, "no packet may be sent");
}

#[tokio::test]
async fn restricted_policy_refuses_loopback_caller_nameservers() {
    let dns = FakeDns::start(vec![a("www.example.com.", 300, "10.0.0.5")], vec![]).await;
    let api = MockServer::start().await;
    mock_vinyldns(
        &api,
        vec![rs("r1", "www", "A", 300, json!([{ "address": "10.0.0.5" }]))],
    )
    .await;
    let client = restricted_client(&api, true, &[]).await;
    let out = json_of(&call(&client, "check_record_set_dns", www_args(&dns)).await);
    assert_eq!(out["nameservers"][0]["status"], "refused_by_policy", "{out:#}");
    assert_eq!(out["status"], "error");
    assert_eq!(dns.query_count(), 0, "no packet may be sent");
}

#[tokio::test]
async fn restricted_policy_caps_caller_nameservers() {
    let api = MockServer::start().await;
    mock_vinyldns(
        &api,
        vec![rs("r1", "www", "A", 300, json!([{ "address": "10.0.0.5" }]))],
    )
    .await;
    let client = restricted_client(&api, true, &[]).await;
    let many: Vec<String> = (1..=11).map(|i| format!("198.51.100.{i}")).collect();
    let out = call(
        &client,
        "check_record_set_dns",
        json!({ "zone_id": "11111111-2222-3333-4444-555555555555", "record_set_id": "r1", "nameservers": many }),
    )
    .await;
    assert_eq!(out.is_error, Some(true));
    assert!(text(&out).contains("at most 10"), "{}", text(&out));
}

#[tokio::test]
async fn allowed_nets_re_allow_a_local_test_server() {
    let dns = FakeDns::start(vec![a("www.example.com.", 300, "10.0.0.5")], vec![]).await;
    let api = MockServer::start().await;
    mock_vinyldns(
        &api,
        vec![rs("r1", "www", "A", 300, json!([{ "address": "10.0.0.5" }]))],
    )
    .await;
    let rule = format!("127.0.0.1/32:{}", dns.addr.port());
    let client = restricted_client(&api, true, &[rule]).await;
    let out = json_of(&call(&client, "check_record_set_dns", www_args(&dns)).await);
    assert_eq!(out["status"], "in_sync", "{out:#}");
}

#[tokio::test]
async fn restricted_policy_reports_refused_delegation_probes() {
    let zone = "example.test.";
    let ns1 = FakeDns::start(vec![soa(zone, 1), ns(zone, "ns1.example.test.")], vec![]).await;
    let api = MockServer::start().await;
    mock_zone(
        &api,
        ZONE_ID,
        zone,
        vec![rs("n1", zone, "NS", 300, json!([{ "nsdname": "ns1.example.test." }]))],
    )
    .await;
    let args = json!({ "zone_id": zone, "nameserver_addresses": { "ns1.example.test.": [ns1.addr.to_string()] } });

    let off = restricted_client(&api, false, &[]).await;
    let out = call(&off, "check_delegations", args.clone()).await;
    assert_eq!(out.is_error, Some(true));
    assert!(text(&out).contains("refused_by_policy"), "{}", text(&out));

    let on = restricted_client(&api, true, &[]).await;
    let out = json_of(&call(&on, "check_delegations", args).await);
    let apex = &out["delegations"][0];
    assert!(
        issues_of(apex).contains(&("refused_by_policy".into(), "ns1.example.test.".into())),
        "{out:#}"
    );
    assert_eq!(ns1.query_count(), 0, "no packet may be sent");
}

#[tokio::test]
async fn restricted_policy_treats_overrides_as_caller_targets() {
    // A private address is fine for a discovered nameserver but not for one
    // the caller names: it must be refused, not probed (and then unreachable).
    let zone = "example.test.";
    let api = MockServer::start().await;
    mock_zone(
        &api,
        ZONE_ID,
        zone,
        vec![rs("n1", zone, "NS", 300, json!([{ "nsdname": "ns1.example.test." }]))],
    )
    .await;
    let client = restricted_client(&api, true, &[]).await;
    let out = json_of(
        &call(
            &client,
            "check_delegations",
            json!({ "zone_id": zone, "nameserver_addresses": { "ns1.example.test.": ["10.255.255.1"] } }),
        )
        .await,
    );
    let issues = issues_of(&out["delegations"][0]);
    assert!(
        issues.contains(&("refused_by_policy".into(), "ns1.example.test.".into())),
        "{out:#}"
    );
}

#[tokio::test]
async fn restricted_policy_refuses_planted_glue() {
    // VinylDNS glue for an in-zone nameserver points at loopback. The glue is
    // a discovered address, and loopback is always denied.
    let zone = "example.test.";
    let api = MockServer::start().await;
    mock_zone(
        &api,
        ZONE_ID,
        zone,
        vec![
            rs("n1", "deep", "NS", 300, json!([{ "nsdname": "ns.deep.example.test." }])),
            rs("g1", "ns.deep", "A", 300, json!([{ "address": "127.0.0.1" }])),
        ],
    )
    .await;
    let client = restricted_client(&api, false, &[]).await;
    let out = json_of(&call(&client, "check_delegations", json!({ "zone_id": zone })).await);
    let deep = out["delegations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["name"] == "deep.example.test.")
        .unwrap_or_else(|| panic!("no deep delegation: {out:#}"));
    assert!(
        issues_of(deep).contains(&("refused_by_policy".into(), "ns.deep.example.test.".into())),
        "{out:#}"
    );
}
