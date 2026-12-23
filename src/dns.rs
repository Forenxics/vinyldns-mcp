//! Direct DNS queries used to cross-check VinylDNS against live DNS.
//!
//! Queries go straight to a zone's authoritative nameservers (non-recursive,
//! no cache), so the answer is what the DNS server holds right now. Records
//! from both sides are reduced to one canonical text form per type, and then
//! compared as sets.

use std::cmp::Ordering;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Edns, Message, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::Resolver;
use serde::Serialize;
use serde_json::{Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::dns_policy::Target;

/// SPF has no dedicated variant in hickory; it is RR type 99.
const SPF_CODE: u16 = 99;
/// Upper bound on nameservers discovered from NS records.
pub const MAX_DISCOVERED_NAMESERVERS: usize = 4;

/// Parses a VinylDNS record type name into a DNS record type.
pub fn record_type(name: &str) -> Option<RecordType> {
    let rt = match name.to_ascii_uppercase().as_str() {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        "CNAME" => RecordType::CNAME,
        "DS" => RecordType::DS,
        "MX" => RecordType::MX,
        "NAPTR" => RecordType::NAPTR,
        "NS" => RecordType::NS,
        "PTR" => RecordType::PTR,
        "SOA" => RecordType::SOA,
        "SPF" => RecordType::Unknown(SPF_CODE),
        "SRV" => RecordType::SRV,
        "SSHFP" => RecordType::SSHFP,
        "TXT" => RecordType::TXT,
        _ => return None,
    };
    Some(rt)
}

/// Lower-cased absolute domain name with exactly one trailing dot.
pub fn canonical_name(name: &str) -> String {
    format!("{}.", name.trim().trim_end_matches('.').to_ascii_lowercase())
}

fn canonical_ip(s: &str) -> String {
    s.trim()
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| s.trim().to_string())
}

/// Canonical text for one VinylDNS record data object, or `None` for types
/// that are not compared (SOA, whose serial always moves) or malformed data.
pub fn canonical_vinyldns(record_type: &str, data: &Map<String, Value>) -> Option<String> {
    let s = |k: &str| data.get(k).and_then(Value::as_str).map(str::to_string);
    let n = |k: &str| data.get(k).and_then(Value::as_u64);
    Some(match record_type.to_ascii_uppercase().as_str() {
        "A" | "AAAA" => canonical_ip(&s("address")?),
        "CNAME" => canonical_name(&s("cname")?),
        "PTR" => canonical_name(&s("ptrdname")?),
        "NS" => canonical_name(&s("nsdname")?),
        "TXT" | "SPF" => s("text")?,
        "MX" => format!("{} {}", n("preference")?, canonical_name(&s("exchange")?)),
        "SRV" => format!(
            "{} {} {} {}",
            n("priority")?,
            n("weight")?,
            n("port")?,
            canonical_name(&s("target")?)
        ),
        "NAPTR" => format!(
            "{} {} \"{}\" \"{}\" \"{}\" {}",
            n("order")?,
            n("preference")?,
            s("flags")?.to_ascii_lowercase(),
            s("service")?,
            s("regexp")?,
            canonical_name(&s("replacement")?)
        ),
        "SSHFP" => format!(
            "{} {} {}",
            n("algorithm")?,
            n("type")?,
            s("fingerprint")?.to_ascii_lowercase()
        ),
        "DS" => format!(
            "{} {} {} {}",
            n("keytag")?,
            n("algorithm")?,
            n("digesttype")?,
            s("digest")?.to_ascii_lowercase()
        ),
        _ => return None,
    })
}

/// Splits DNS <character-string>s (length-prefixed) and joins them.
fn character_strings(bytes: &[u8]) -> String {
    let mut out = Vec::new();
    let mut rest = bytes;
    while let Some((&len, tail)) = rest.split_first() {
        let len = usize::from(len).min(tail.len());
        out.extend_from_slice(&tail[..len]);
        rest = &tail[len..];
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Canonical text for one DNS answer record, matching [`canonical_vinyldns`].
pub fn canonical_rdata(data: &RData) -> Option<String> {
    Some(match data {
        RData::A(a) => a.0.to_string(),
        RData::AAAA(a) => a.0.to_string(),
        RData::CNAME(n) => name_text(&n.0),
        RData::NS(n) => name_text(&n.0),
        RData::PTR(n) => name_text(&n.0),
        RData::TXT(t) => t
            .txt_data
            .iter()
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<String>(),
        RData::MX(mx) => format!("{} {}", mx.preference, name_text(&mx.exchange)),
        RData::SRV(srv) => format!(
            "{} {} {} {}",
            srv.priority,
            srv.weight,
            srv.port,
            name_text(&srv.target)
        ),
        RData::NAPTR(n) => format!(
            "{} {} \"{}\" \"{}\" \"{}\" {}",
            n.order,
            n.preference,
            String::from_utf8_lossy(&n.flags).to_ascii_lowercase(),
            String::from_utf8_lossy(&n.services),
            String::from_utf8_lossy(&n.regexp),
            name_text(&n.replacement)
        ),
        RData::SSHFP(s) => format!(
            "{} {} {}",
            u8::from(s.algorithm),
            u8::from(s.fingerprint_type),
            hex::encode(&s.fingerprint)
        ),
        RData::Unknown { code, rdata } => match u16::from(*code) {
            SPF_CODE => character_strings(&rdata.anything),
            // DS without hickory's DNSSEC feature: keytag(2) algorithm(1) digest type(1) digest.
            43 if rdata.anything.len() > 4 => {
                let b = &rdata.anything;
                format!(
                    "{} {} {} {}",
                    u16::from_be_bytes([b[0], b[1]]),
                    b[2],
                    b[3],
                    hex::encode(&b[4..])
                )
            }
            _ => return None,
        },
        _ => return None,
    })
}

/// What one nameserver answered for one name and type.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct DnsAnswer {
    pub rcode: String,
    /// The AA bit: whether the server answered as an authority for the zone.
    pub authoritative: bool,
    /// Smallest TTL among the matching records.
    pub ttl: Option<u32>,
    /// Canonical record texts, sorted.
    pub records: Vec<String>,
    /// The UDP answer was truncated and the query was repeated over TCP.
    pub via_tcp: bool,
}

/// Why a query got no usable answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryError {
    /// No answer at all: a timeout, or the network, host or port is unreachable.
    Unreachable(String),
    /// Anything else, such as a malformed answer.
    Failed(String),
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable(m) | Self::Failed(m) => f.write_str(m),
        }
    }
}

/// A socket error means no usable answer arrived (or nothing was even sent:
/// no IPv6 on this host, a local firewall), so it is `Unreachable` and treated
/// like a timeout. `Failed` is kept for answers that arrived but were unusable.
fn io_error(what: &str, e: &io::Error) -> QueryError {
    QueryError::Unreachable(format!("{what} failed: {e}"))
}

/// A decoded DNS answer with all sections, for any response code.
#[derive(Debug, Clone)]
pub struct RawAnswer {
    pub rcode: ResponseCode,
    /// The AA bit: whether the server answered as an authority for the zone.
    pub authoritative: bool,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
    /// The UDP answer was truncated and the query was repeated over TCP.
    pub via_tcp: bool,
}

/// Parses a domain name for a query. Names that hickory's text parser
/// refuses, such as RFC 2317 classless names (`10.0/25.2.0.192.in-addr.arpa.`),
/// are built from their raw labels instead.
pub fn dns_name(name: &str) -> Result<Name, String> {
    let canonical = canonical_name(name);
    if let Ok(n) = Name::from_ascii(&canonical) {
        return Ok(n);
    }
    let labels: Vec<&[u8]> = canonical.trim_end_matches('.').split('.').map(str::as_bytes).collect();
    let mut n = Name::from_labels(labels).map_err(|e| e.to_string())?;
    n.set_fqdn(true);
    Ok(n)
}

/// Sends one non-recursive query to `server` and returns the whole answer,
/// whatever its response code. Falls back to TCP when the UDP answer is
/// truncated. `edns` adds an EDNS(0) OPT record (1232-byte payload).
///
/// `server` is a [`Target`]: the outbound address policy must have admitted it.
pub async fn query_message(
    server: Target,
    name: &str,
    rtype: RecordType,
    timeout: Duration,
    edns: bool,
) -> Result<RawAnswer, QueryError> {
    let qname = dns_name(name).map_err(|e| QueryError::Failed(format!("invalid name '{name}': {e}")))?;
    let mut msg = Message::query();
    msg.metadata.recursion_desired = false;
    msg.add_query(Query::query(qname, rtype));
    if edns {
        let mut opt = Edns::new();
        opt.set_max_payload(1232);
        msg.set_edns(opt);
    }
    let id = msg.metadata.id;
    let server = server.addr();
    let wire = msg
        .to_vec()
        .map_err(|e| QueryError::Failed(format!("could not encode query: {e}")))?;

    let mut response = tokio::time::timeout(timeout, query_udp(server, &wire, id))
        .await
        .map_err(|_| QueryError::Unreachable(format!("timed out after {}s (UDP)", timeout.as_secs_f32())))??;
    let mut via_tcp = false;
    if response.metadata.truncation {
        response = tokio::time::timeout(timeout, query_tcp(server, &wire, id))
            .await
            .map_err(|_| QueryError::Unreachable(format!("timed out after {}s (TCP)", timeout.as_secs_f32())))??;
        via_tcp = true;
    }
    Ok(RawAnswer {
        rcode: response.metadata.response_code,
        authoritative: response.metadata.authoritative,
        answers: response.answers,
        authority: response.authorities,
        additional: response.additionals,
        via_tcp,
    })
}

/// Sends one non-recursive query to `server`, falling back to TCP when the
/// UDP answer is truncated. Only NOERROR and NXDOMAIN count as answers.
pub async fn query(server: Target, name: &str, rtype: RecordType, timeout: Duration) -> Result<DnsAnswer, String> {
    let raw = query_message(server, name, rtype, timeout, true)
        .await
        .map_err(|e| e.to_string())?;
    if !matches!(raw.rcode, ResponseCode::NoError | ResponseCode::NXDomain) {
        return Err(format!("server answered {}", raw.rcode));
    }
    let records = matching_records(&raw.answers, name, rtype);
    let ttl = raw
        .answers
        .iter()
        .filter(|r| r.record_type() == rtype && same_name(&r.name, name))
        .map(|r| r.ttl)
        .min();
    Ok(DnsAnswer {
        rcode: raw.rcode.to_string(),
        authoritative: raw.authoritative,
        ttl,
        records,
        via_tcp: raw.via_tcp,
    })
}

/// True when a record's owner is `name` (case-insensitive, trailing dot optional).
pub fn same_name(owner: &Name, name: &str) -> bool {
    name_text(owner) == canonical_name(name)
}

/// The lower-case text of a name with its raw labels, so that characters
/// such as the `/` of RFC 2317 names stay as they are (`to_ascii` escapes them).
pub fn name_text(name: &Name) -> String {
    let labels: Vec<String> = name
        .iter()
        .map(|l| String::from_utf8_lossy(l).to_ascii_lowercase())
        .collect();
    format!("{}.", labels.join("."))
}

/// Canonical, sorted, de-duplicated texts of the `rtype` records owned by `name`.
pub fn matching_records(records: &[Record], name: &str, rtype: RecordType) -> Vec<String> {
    let mut out: Vec<String> = records
        .iter()
        .filter(|r| r.record_type() == rtype && same_name(&r.name, name))
        .filter_map(|r| canonical_rdata(&r.data))
        .collect();
    out.sort();
    out.dedup();
    out
}

async fn query_udp(server: SocketAddr, wire: &[u8], id: u16) -> Result<Message, QueryError> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().expect("valid literal")
    } else {
        "[::]:0".parse().expect("valid literal")
    };
    let socket = UdpSocket::bind(bind).await.map_err(|e| io_error("UDP bind", &e))?;
    socket.connect(server).await.map_err(|e| io_error("UDP connect", &e))?;
    socket.send(wire).await.map_err(|e| io_error("UDP send", &e))?;
    let mut buf = vec![0u8; 65535];
    loop {
        let n = socket.recv(&mut buf).await.map_err(|e| io_error("UDP receive", &e))?;
        // Ignore stray datagrams that are not the answer to this query.
        if let Ok(msg) = Message::from_vec(&buf[..n])
            && msg.metadata.id == id
        {
            return Ok(msg);
        }
    }
}

async fn query_tcp(server: SocketAddr, wire: &[u8], id: u16) -> Result<Message, QueryError> {
    let mut stream = TcpStream::connect(server)
        .await
        .map_err(|e| io_error("TCP connect", &e))?;
    let len = u16::try_from(wire.len()).map_err(|_| QueryError::Failed("query too large".into()))?;
    let mut framed = Vec::with_capacity(wire.len() + 2);
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(wire);
    stream.write_all(&framed).await.map_err(|e| io_error("TCP send", &e))?;
    let resp_len = stream.read_u16().await.map_err(|e| io_error("TCP receive", &e))?;
    let mut buf = vec![0u8; usize::from(resp_len)];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| io_error("TCP receive", &e))?;
    let msg = Message::from_vec(&buf).map_err(|e| QueryError::Failed(format!("could not decode answer: {e}")))?;
    if msg.metadata.id != id {
        return Err(QueryError::Failed("TCP answer had a different query ID".into()));
    }
    Ok(msg)
}

/// The reverse-lookup name of an IP address: `d.c.b.a.in-addr.arpa.` or the
/// 32-nibble `ip6.arpa.` name.
pub fn ptr_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let hex: String = v6.octets().iter().map(|b| format!("{b:02x}")).collect();
            let nibbles: Vec<String> = hex.chars().rev().map(String::from).collect();
            format!("{}.ip6.arpa.", nibbles.join("."))
        }
    }
}

/// The IP address a reverse-lookup name stands for, or `None` when the name
/// is not a full address (e.g. a /16 network name). An RFC 2317 classless
/// label such as `0/25` is dropped, as VinylDNS does.
pub fn ip_from_ptr_name(name: &str) -> Option<IpAddr> {
    let name = canonical_name(name);
    if let Some(prefix) = name.strip_suffix(".in-addr.arpa.") {
        let octets: Vec<u8> = prefix
            .split('.')
            .filter(|l| !l.contains('/'))
            .map(|l| {
                // Reject leading zeros and signs, which parse() would accept.
                if l.is_empty() || (l.len() > 1 && l.starts_with('0')) || !l.bytes().all(|b| b.is_ascii_digit()) {
                    None
                } else {
                    l.parse::<u8>().ok()
                }
            })
            .collect::<Option<Vec<u8>>>()?;
        if octets.len() != 4 {
            return None;
        }
        return Some(IpAddr::V4(Ipv4Addr::new(octets[3], octets[2], octets[1], octets[0])));
    }
    if let Some(prefix) = name.strip_suffix(".ip6.arpa.") {
        let nibbles: Vec<&str> = prefix.split('.').collect();
        if nibbles.len() != 32
            || !nibbles
                .iter()
                .all(|n| n.len() == 1 && n.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return None;
        }
        let hex: String = nibbles.iter().rev().copied().collect();
        let value = u128::from_str_radix(&hex, 16).ok()?;
        return Some(IpAddr::V6(Ipv6Addr::from(value)));
    }
    None
}

/// True for names in the reverse-lookup trees (`in-addr.arpa.`, `ip6.arpa.`).
pub fn is_reverse_name(name: &str) -> bool {
    let name = canonical_name(name);
    name.ends_with(".in-addr.arpa.") || name.ends_with(".ip6.arpa.") || name == "in-addr.arpa." || name == "ip6.arpa."
}

/// Compares two SOA serials with RFC 1982 serial number arithmetic. `None`
/// when they are exactly 2^31 apart, where the order is undefined.
pub fn serial_cmp(a: u32, b: u32) -> Option<Ordering> {
    const HALF: u32 = 1 << 31;
    if a == b {
        return Some(Ordering::Equal);
    }
    let forward = b.wrapping_sub(a); // how far b is ahead of a
    match forward.cmp(&HALF) {
        Ordering::Less => Some(Ordering::Less),
        Ordering::Greater => Some(Ordering::Greater),
        Ordering::Equal => None,
    }
}

/// All addresses of a host name (A and AAAA), from the system resolver. A name
/// that doesn't exist or has no addresses gives an empty list.
pub async fn lookup_addresses(host: &str) -> Result<Vec<IpAddr>, String> {
    lookup_addresses_with(&system_resolver()?, host).await
}

/// [`lookup_addresses`] with a given resolver, so one call's lookups share its cache.
pub async fn lookup_addresses_with(resolver: &SystemResolver, host: &str) -> Result<Vec<IpAddr>, String> {
    match resolver.lookup_ip(canonical_name(host)).await {
        Ok(ips) => {
            let mut out: Vec<IpAddr> = ips.iter().collect();
            out.sort();
            out.dedup();
            Ok(out)
        }
        Err(e) if e.is_nx_domain() || e.is_no_records_found() => Ok(Vec::new()),
        Err(e) => Err(format!("could not resolve {host}: {e}")),
    }
}

/// The zone that `name` belongs to in live DNS: the closest enclosing name
/// (itself included) that has NS records, found with the system resolver.
/// Returns the zone name and its NS host names.
pub async fn find_zone_cut(name: &str) -> Result<(String, Vec<String>), String> {
    find_cut(name, false).await
}

/// Like [`find_zone_cut`], but ends at the root zone instead of failing there:
/// the parent of a top-level zone is the root.
pub async fn find_parent_zone_cut(name: &str) -> Result<(String, Vec<String>), String> {
    find_cut(name, true).await
}

async fn find_cut(name: &str, include_root: bool) -> Result<(String, Vec<String>), String> {
    let resolver = system_resolver()?;
    let mut candidate = canonical_name(name);
    loop {
        if candidate == "." && !include_root {
            return Err(format!("no enclosing zone with NS records found for {name}"));
        }
        if let Some(hosts) = ns_hosts_at(&resolver, &candidate).await? {
            return Ok((candidate, hosts));
        }
        if candidate == "." {
            return Err(format!("no enclosing zone with NS records found for {name}"));
        }
        candidate = parent_name(&candidate);
    }
}

/// The NS hosts of `name` if it is a zone cut (has NS records), else `None`.
/// One step of a zone-cut walk, so callers can cache each name they visit.
pub async fn ns_hosts_at(resolver: &SystemResolver, name: &str) -> Result<Option<Vec<String>>, String> {
    let qname = dns_name(name)?;
    match resolver.lookup(qname, RecordType::NS).await {
        Ok(found) => {
            let mut hosts: Vec<String> = found
                .answers()
                .iter()
                .filter(|r| same_name(&r.name, name))
                .filter_map(|r| match &r.data {
                    RData::NS(n) => Some(name_text(&n.0)),
                    _ => None,
                })
                .collect();
            hosts.sort();
            hosts.dedup();
            Ok((!hosts.is_empty()).then_some(hosts))
        }
        Err(e) if e.is_nx_domain() || e.is_no_records_found() => Ok(None),
        Err(e) => Err(format!("NS lookup for {name} failed: {e}")),
    }
}

/// The name one label up: `a.b.c.` → `b.c.`, `c.` → `.`.
pub fn parent_name(name: &str) -> String {
    let name = canonical_name(name);
    match name.split_once('.') {
        Some((_, rest)) if !rest.is_empty() => rest.to_string(),
        _ => ".".to_string(),
    }
}

/// Parses `ip`, `ip:port`, `[v6]:port`, `host` or `host:port` into socket
/// addresses (port 53 by default); host names go through the system resolver.
pub async fn resolve_nameserver(spec: &str) -> Result<Vec<SocketAddr>, String> {
    let spec = spec.trim();
    if let Ok(addr) = spec.parse::<SocketAddr>() {
        return Ok(vec![addr]);
    }
    if let Ok(ip) = spec.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, 53)]);
    }
    let (host, port) = match spec.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, p.parse::<u16>().map_err(|_| format!("invalid port in '{spec}'"))?),
        _ => (spec, 53),
    };
    let resolver = system_resolver()?;
    let ips = resolver
        .lookup_ip(host)
        .await
        .map_err(|e| format!("could not resolve nameserver '{host}': {e}"))?;
    preferred_ip(ips.iter())
        .map(|ip| vec![SocketAddr::new(ip, port)])
        .ok_or_else(|| format!("nameserver '{host}' has no addresses"))
}

/// Picks one address per nameserver, preferring IPv4: IPv4 works almost
/// everywhere, while many hosts have no IPv6 route.
fn preferred_ip(ips: impl Iterator<Item = IpAddr>) -> Option<IpAddr> {
    let ips: Vec<IpAddr> = ips.collect();
    ips.iter().find(|ip| ip.is_ipv4()).or_else(|| ips.first()).copied()
}

/// Finds a zone's authoritative nameservers through its NS records, using
/// the system resolver. Returns `(ns host name, address)` pairs.
pub async fn discover_nameservers(zone: &str) -> Result<Vec<(String, SocketAddr)>, String> {
    let resolver = system_resolver()?;
    let ns = resolver
        .lookup(dns_name(zone)?, RecordType::NS)
        .await
        .map_err(|e| format!("NS lookup for {zone} failed: {e}"))?;
    let mut hosts: Vec<String> = ns
        .answers()
        .iter()
        .filter_map(|r| match &r.data {
            RData::NS(n) => Some(name_text(&n.0)),
            _ => None,
        })
        .collect();
    hosts.sort();
    hosts.dedup();
    let mut out = Vec::new();
    for host in hosts.into_iter().take(MAX_DISCOVERED_NAMESERVERS) {
        match resolver.lookup_ip(host.as_str()).await {
            Ok(ips) => {
                if let Some(ip) = preferred_ip(ips.iter()) {
                    out.push((host, SocketAddr::new(ip, 53)));
                }
            }
            Err(e) => tracing::warn!(%host, error = %e, "could not resolve nameserver"),
        }
    }
    if out.is_empty() {
        return Err(format!("no reachable nameservers found for {zone}"));
    }
    Ok(out)
}

/// The resolver built from the system's DNS configuration.
pub type SystemResolver = Resolver<hickory_resolver::net::runtime::TokioRuntimeProvider>;

/// A system resolver whose queries give up after `timeout`, with one retry.
pub fn system_resolver_with_timeout(timeout: Duration) -> Result<SystemResolver, String> {
    let mut builder =
        Resolver::builder_tokio().map_err(|e| format!("could not load the system DNS configuration: {e}"))?;
    builder.options_mut().timeout = timeout;
    builder.options_mut().attempts = 1;
    builder
        .build()
        .map_err(|e| format!("could not load the system DNS configuration: {e}"))
}

pub fn system_resolver() -> Result<SystemResolver, String> {
    Resolver::builder_tokio()
        .and_then(|b| b.build())
        .map_err(|e| format!("could not load the system DNS configuration: {e}"))
}

/// Result of comparing VinylDNS's view of a record set with one nameserver.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SyncStatus {
    InSync,
    TtlMismatch,
    Mismatch,
    MissingInDns,
    Error,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Comparison {
    pub status: SyncStatus,
    pub only_in_vinyldns: Vec<String>,
    pub only_in_dns: Vec<String>,
}

/// Compares expected records/TTL with a DNS answer. TTLs are only compared
/// for authoritative answers, since caches count TTLs down.
pub fn compare(expected: &[String], expected_ttl: Option<u32>, answer: &DnsAnswer) -> Comparison {
    let only_in_vinyldns: Vec<String> = expected
        .iter()
        .filter(|r| !answer.records.contains(r))
        .cloned()
        .collect();
    let only_in_dns: Vec<String> = answer
        .records
        .iter()
        .filter(|r| !expected.contains(r))
        .cloned()
        .collect();
    let status = if answer.records.is_empty() && !expected.is_empty() {
        SyncStatus::MissingInDns
    } else if !only_in_vinyldns.is_empty() || !only_in_dns.is_empty() {
        SyncStatus::Mismatch
    } else if answer.authoritative && expected_ttl.is_some() && answer.ttl.is_some() && expected_ttl != answer.ttl {
        SyncStatus::TtlMismatch
    } else {
        SyncStatus::InSync
    };
    Comparison {
        status,
        only_in_vinyldns,
        only_in_dns,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{A, CNAME, MX, SRV, TXT};
    use serde_json::json;

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn both_sides_canonicalize_identically() {
        let name = |s: &str| Name::from_ascii(s).unwrap();
        let cases: Vec<(&str, Value, RData)> = vec![
            (
                "A",
                json!({"address": "10.0.0.5"}),
                RData::A(A("10.0.0.5".parse().unwrap())),
            ),
            (
                "CNAME",
                json!({"cname": "Target.Example.com"}),
                RData::CNAME(CNAME(name("target.example.com."))),
            ),
            (
                "MX",
                json!({"preference": 10, "exchange": "mx.example.com."}),
                RData::MX(MX::new(10, name("MX.example.com."))),
            ),
            (
                "SRV",
                json!({"priority": 1, "weight": 2, "port": 443, "target": "svc.example.com."}),
                RData::SRV(SRV::new(1, 2, 443, name("svc.example.com."))),
            ),
            (
                "TXT",
                json!({"text": "v=spf1 -all"}),
                RData::TXT(TXT::try_new(["v=spf1 ", "-all"].into_iter().map(|s| s.as_bytes().to_vec())).unwrap()),
            ),
        ];
        for (t, vinyl, rdata) in cases {
            assert_eq!(
                canonical_vinyldns(t, &obj(vinyl)),
                canonical_rdata(&rdata),
                "type {t} canonicalizes differently"
            );
        }
    }

    #[test]
    fn ipv6_is_canonicalized() {
        assert_eq!(
            canonical_vinyldns("AAAA", &obj(json!({"address": "2001:DB8:0:0::1"}))).unwrap(),
            "2001:db8::1"
        );
    }

    #[test]
    fn soa_and_unknown_types_are_not_compared() {
        assert_eq!(canonical_vinyldns("SOA", &obj(json!({"mname": "a."}))), None);
        assert_eq!(record_type("BOGUS"), None);
        assert_eq!(record_type("spf"), Some(RecordType::Unknown(SPF_CODE)));
    }

    #[test]
    fn reverse_names_round_trip() {
        for ip in [
            "192.0.2.10",
            "10.10.1.5",
            "0.0.0.0",
            "fd69:27cc:fe91::1",
            "2001:db8::abcd",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(ip_from_ptr_name(&ptr_name(ip)), Some(ip), "{ip}");
        }
        assert_eq!(ptr_name("192.0.2.10".parse().unwrap()), "10.2.0.192.in-addr.arpa.");
        // A classless label is dropped, as VinylDNS does; case and the trailing dot don't matter.
        assert_eq!(
            ip_from_ptr_name("10.0/25.2.0.192.IN-ADDR.ARPA"),
            Some("192.0.2.10".parse().unwrap())
        );
        // Not a single address.
        for name in [
            "2.0.192.in-addr.arpa.",
            "1.2.0.192.in-addr.arpa.x.",
            "300.2.0.192.in-addr.arpa.",
            "01.2.0.192.in-addr.arpa.",
            "a.b.ip6.arpa.",
            "www.ok.",
        ] {
            assert_eq!(ip_from_ptr_name(name), None, "{name}");
        }
        assert!(is_reverse_name("2.0.192.in-addr.arpa"));
        assert!(is_reverse_name("0/25.2.0.192.in-addr.arpa."));
        assert!(!is_reverse_name("ok."));
        // Classless names survive hickory's name parser.
        let n = dns_name("10.0/25.2.0.192.in-addr.arpa.").unwrap();
        assert!(n.is_fqdn());
        assert!(same_name(&n, "10.0/25.2.0.192.in-addr.arpa"));
        assert_eq!(n.num_labels(), 7);
    }

    #[test]
    fn serial_arithmetic() {
        use std::cmp::Ordering::*;
        assert_eq!(serial_cmp(1, 1), Some(Equal));
        assert_eq!(serial_cmp(1, 2), Some(Less));
        assert_eq!(serial_cmp(2, 1), Some(Greater));
        assert_eq!(serial_cmp(u32::MAX, 0), Some(Less)); // wraps around
        assert_eq!(serial_cmp(0, u32::MAX), Some(Greater));
        assert_eq!(serial_cmp(0, 1 << 31), None);
        assert_eq!(serial_cmp(5, 5 + (1 << 31) - 1), Some(Less));
    }

    #[test]
    fn parent_names() {
        assert_eq!(parent_name("a.b.c."), "b.c.");
        assert_eq!(parent_name("C"), ".");
        assert_eq!(parent_name("."), ".");
    }

    #[test]
    fn ipv4_is_preferred() {
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(preferred_ip([v6, v4].into_iter()), Some(v4));
        assert_eq!(preferred_ip([v6].into_iter()), Some(v6));
        assert_eq!(preferred_ip(std::iter::empty()), None);
    }

    #[test]
    fn character_strings_are_joined() {
        assert_eq!(character_strings(b"\x03abc\x02de"), "abcde");
        assert_eq!(character_strings(b"\x05ab"), "ab", "truncated input must not panic");
    }

    fn answer(records: &[&str], ttl: u32, authoritative: bool) -> DnsAnswer {
        DnsAnswer {
            rcode: "No Error".into(),
            authoritative,
            ttl: (!records.is_empty()).then_some(ttl),
            records: records.iter().map(|s| s.to_string()).collect(),
            via_tcp: false,
        }
    }

    #[test]
    fn comparison_statuses() {
        let expected = vec!["10.0.0.1".to_string()];
        assert_eq!(
            compare(&expected, Some(300), &answer(&["10.0.0.1"], 300, true)).status,
            SyncStatus::InSync
        );
        assert_eq!(
            compare(&expected, Some(300), &answer(&["10.0.0.1"], 600, true)).status,
            SyncStatus::TtlMismatch
        );
        // Caches count TTLs down, so non-authoritative TTLs are not compared.
        assert_eq!(
            compare(&expected, Some(300), &answer(&["10.0.0.1"], 17, false)).status,
            SyncStatus::InSync
        );
        assert_eq!(
            compare(&expected, Some(300), &answer(&[], 0, true)).status,
            SyncStatus::MissingInDns
        );
        let c = compare(&expected, Some(300), &answer(&["10.0.0.2"], 300, true));
        assert_eq!(c.status, SyncStatus::Mismatch);
        assert_eq!(c.only_in_vinyldns, vec!["10.0.0.1"]);
        assert_eq!(c.only_in_dns, vec!["10.0.0.2"]);
    }

    /// Needs Internet DNS access; run with `cargo test -- --ignored`.
    #[tokio::test]
    #[ignore = "requires network access to public DNS"]
    async fn discovers_and_queries_public_nameservers() {
        let servers = discover_nameservers("example.com").await.unwrap();
        assert!(!servers.is_empty());
        for (host, addr) in servers {
            let target = crate::dns_policy::AddressPolicy::Unrestricted
                .admit(addr, crate::dns_policy::Origin::Discovered)
                .unwrap();
            let answer = query(target, "example.com.", RecordType::NS, Duration::from_secs(5))
                .await
                .unwrap();
            assert!(!answer.records.is_empty(), "{host} ({addr}) returned no NS records");
            if !answer.authoritative {
                // Some networks intercept all outbound DNS and answer from a resolver.
                eprintln!("warning: {host} ({addr}) answered without AA; outbound DNS may be intercepted");
            }
        }
    }

    #[tokio::test]
    async fn nameserver_specs_parse() {
        assert_eq!(
            resolve_nameserver("127.0.0.1:5353").await.unwrap(),
            vec!["127.0.0.1:5353".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolve_nameserver("10.0.0.53").await.unwrap(),
            vec!["10.0.0.53:53".parse::<SocketAddr>().unwrap()]
        );
        assert_eq!(
            resolve_nameserver("[2001:db8::1]:5300").await.unwrap(),
            vec!["[2001:db8::1]:5300".parse::<SocketAddr>().unwrap()]
        );
        assert!(resolve_nameserver("host:notaport").await.is_err());
    }
}
