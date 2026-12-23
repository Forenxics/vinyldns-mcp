//! `check_delegations`: are a zone's nameservers (and those of its subzones)
//! authoritative, reachable, in agreement about the NS set and the SOA serial?

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

use futures_util::{StreamExt, stream};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{RData, Record, RecordType};
use serde_json::{Map, Value, json};

use super::VinylDnsServer;
use super::dns_check::CONCURRENCY;
use super::lookup::{LookupCache, LookupError, ManagedZone, records, relative_name};
use crate::dns::{self, QueryError};
use crate::dns_policy::{AddressPolicy, Origin, Refused, Target};

/// What one nameserver address said about a delegated name.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Probe {
    /// Authoritative SOA answer.
    Ok { serial: u32 },
    /// Answered, but not as an authority for the name.
    Lame(String),
    /// No answer: timeout or unreachable.
    Unreachable(String),
    /// Not queried: the DNS address policy refused the address.
    Refused(String),
}

/// Classifies the answer to a non-recursive `SOA` query for `name`.
pub(super) fn classify(
    name: &str,
    rcode: ResponseCode,
    authoritative: bool,
    answers: &[Record],
    authority: &[Record],
) -> Probe {
    if rcode != ResponseCode::NoError {
        return Probe::Lame(format!("answered {rcode}"));
    }
    let soa = answers.iter().find_map(|r| match &r.data {
        RData::SOA(s) if dns::same_name(&r.name, name) => Some(s.serial),
        _ => None,
    });
    if let Some(serial) = soa
        && authoritative
    {
        return Probe::Ok { serial };
    }
    let referral = authority.iter().find_map(|r| match &r.data {
        RData::NS(_) => Some(dns::name_text(&r.name)),
        _ => None,
    });
    let target = dns::canonical_name(name);
    match referral {
        Some(owner) if owner == target || owner.ends_with(&format!(".{target}")) => {
            Probe::Lame(format!("referral to {owner} instead of an authoritative answer"))
        }
        Some(owner) => Probe::Lame(format!("upward referral to {owner}")),
        None if soa.is_some() => Probe::Lame("SOA answer without the authoritative flag".into()),
        None if authoritative => {
            Probe::Lame("authoritative answer without the zone's SOA (serves a parent zone?)".into())
        }
        None => Probe::Lame("answer not authoritative".into()),
    }
}

/// Compares serials against the most common one (RFC 1982 arithmetic). Returns
/// the reference and, per server label, `behind`, `ahead` or `incomparable`.
pub(super) fn serial_report(serials: &BTreeMap<String, u32>) -> Option<(u32, BTreeMap<String, &'static str>)> {
    let mut freq: BTreeMap<u32, usize> = BTreeMap::new();
    for s in serials.values() {
        *freq.entry(*s).or_default() += 1;
    }
    if freq.len() < 2 {
        return None;
    }
    // Most common serial; ties go to the newest by serial arithmetic.
    let reference = freq
        .iter()
        .max_by(|(a, na), (b, nb)| {
            na.cmp(nb)
                .then_with(|| dns::serial_cmp(**a, **b).unwrap_or(std::cmp::Ordering::Equal))
        })
        .map(|(s, _)| *s)?;
    let diffs = serials
        .iter()
        .filter(|(_, s)| **s != reference)
        .map(|(k, s)| {
            let rel = match dns::serial_cmp(*s, reference) {
                Some(std::cmp::Ordering::Less) => "behind",
                Some(std::cmp::Ordering::Greater) => "ahead",
                _ => "incomparable",
            };
            (k.clone(), rel)
        })
        .collect();
    Some((reference, diffs))
}

/// Per-call state for `check_delegations`.
pub(super) struct DelegationCtx {
    pub lookups: LookupCache,
    probes: Mutex<HashMap<(SocketAddr, String), Probe>>,
    /// Addresses to use for nameserver host names, before the system resolver.
    overrides: HashMap<String, Vec<SocketAddr>>,
    /// Which addresses may be queried.
    policy: Arc<AddressPolicy>,
    /// Whether any IPv6 nameserver address answered at all during this call.
    pub v6_answered: AtomicBool,
}

impl DelegationCtx {
    pub fn new(
        overrides: HashMap<String, Vec<SocketAddr>>,
        dns_timeout: std::time::Duration,
        policy: Arc<AddressPolicy>,
    ) -> Self {
        Self {
            lookups: LookupCache::new(dns_timeout),
            probes: Mutex::default(),
            overrides,
            policy,
            v6_answered: AtomicBool::new(false),
        }
    }

    /// Checks an address against the policy. Addresses the caller supplied in
    /// `nameserver_addresses` are caller targets; everything else here came
    /// from DNS or VinylDNS (NS records, glue).
    fn admit(&self, addr: SocketAddr) -> Result<Target, Refused> {
        let origin = if self.overrides.values().flatten().any(|a| *a == addr) {
            Origin::Caller
        } else {
            Origin::Discovered
        };
        self.policy.admit(addr, origin)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What probing a delegation's nameservers found.
#[derive(Default)]
struct Probed {
    resolved: HashMap<String, Vec<IpAddr>>,
    servers: BTreeMap<String, Vec<String>>,
    serials: BTreeMap<String, u32>,
    first_ok: Option<SocketAddr>,
}

/// One delegation to check.
pub(super) struct Delegation {
    pub name: String,
    pub kind: &'static str,
    /// NS host names per source (`vinyldns`, `parent`, `vinyldns_parent`, `child`).
    pub sources: BTreeMap<&'static str, BTreeSet<String>>,
    /// Glue addresses per host, when known.
    pub glue: HashMap<String, Vec<IpAddr>>,
    /// Problems found before probing (e.g. the parent couldn't be asked).
    pub issues: Vec<Value>,
}

impl Delegation {
    fn new(name: String, kind: &'static str) -> Self {
        Self {
            name,
            kind,
            sources: BTreeMap::new(),
            glue: HashMap::new(),
            issues: Vec::new(),
        }
    }
}

fn issue(kind: &str, detail: impl Into<String>) -> Value {
    json!({ "issue": kind, "detail": detail.into() })
}

fn ns_names(sets: &[Value]) -> BTreeSet<String> {
    sets.iter()
        .flat_map(records)
        .filter_map(|r| r.get("nsdname").and_then(Value::as_str))
        .map(dns::canonical_name)
        .collect()
}

fn ns_in(records: &[Record], owner: &str) -> BTreeSet<String> {
    records
        .iter()
        .filter(|r| dns::same_name(&r.name, owner))
        .filter_map(|r| match &r.data {
            RData::NS(n) => Some(dns::name_text(&n.0)),
            _ => None,
        })
        .collect()
}

impl VinylDnsServer {
    /// Non-recursive SOA probe of `name` at one address, cached. Retries once
    /// without EDNS when the server answers FORMERR.
    async fn probe(&self, addr: SocketAddr, name: &str, ctx: &DelegationCtx) -> Probe {
        let key = (addr, dns::canonical_name(name));
        if let Some(p) = lock(&ctx.probes).get(&key) {
            return p.clone();
        }
        let target = match ctx.admit(addr) {
            Ok(t) => t,
            Err(refused) => {
                let probe = Probe::Refused(refused.0);
                lock(&ctx.probes).insert(key, probe.clone());
                return probe;
            }
        };
        let mut result = dns::query_message(target, name, RecordType::SOA, self.dns_timeout, true).await;
        if matches!(&result, Ok(raw) if raw.rcode == ResponseCode::FormErr) {
            result = dns::query_message(target, name, RecordType::SOA, self.dns_timeout, false).await;
        }
        let probe = match result {
            Ok(raw) => {
                if addr.is_ipv6() {
                    ctx.v6_answered.store(true, AtomicOrdering::Relaxed);
                }
                classify(name, raw.rcode, raw.authoritative, &raw.answers, &raw.authority)
            }
            Err(QueryError::Unreachable(e)) => Probe::Unreachable(e),
            Err(QueryError::Failed(e)) => Probe::Lame(e),
        };
        lock(&ctx.probes).insert(key, probe.clone());
        probe
    }

    /// The addresses to probe for a nameserver host: overrides, then the
    /// system resolver, then glue.
    async fn ns_addresses(
        &self,
        host: &str,
        glue: Option<&Vec<IpAddr>>,
        ctx: &DelegationCtx,
    ) -> Result<Vec<SocketAddr>, String> {
        let host = dns::canonical_name(host);
        if let Some(addrs) = ctx.overrides.get(&host) {
            return Ok(addrs.clone());
        }
        let found = self.host_addresses(&host, &ctx.lookups).await?;
        let ips = if found.is_empty() {
            glue.cloned().unwrap_or_default()
        } else {
            found
        };
        Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 53)).collect())
    }

    /// The parent's view of the zone apex in live DNS: its NS set and glue.
    async fn live_parent(&self, zone: &str, d: &mut Delegation, ctx: &DelegationCtx) {
        if zone == "." {
            return;
        }
        let (parent_zone, hosts) = match dns::find_parent_zone_cut(&dns::parent_name(zone)).await {
            Ok(cut) => cut,
            Err(e) => {
                d.issues.push(issue(
                    "parent_unchecked",
                    format!("the parent zone could not be found in live DNS: {e}"),
                ));
                return;
            }
        };
        let mut last_error = String::from("no parent nameserver could be resolved");
        for host in hosts.iter().take(dns::MAX_DISCOVERED_NAMESERVERS) {
            let addrs = match self.ns_addresses(host, None, ctx).await {
                Ok(a) => a,
                Err(e) => {
                    last_error = e;
                    continue;
                }
            };
            for addr in addrs {
                let target = match ctx.admit(addr) {
                    Ok(t) => t,
                    Err(refused) => {
                        last_error = format!("{host} ({addr}): refused_by_policy: {}", refused.0);
                        continue;
                    }
                };
                match dns::query_message(target, zone, RecordType::NS, self.dns_timeout, true).await {
                    Ok(raw) if raw.rcode == ResponseCode::NXDomain => {
                        d.issues.push(issue(
                            "not_delegated",
                            format!(
                                "{parent_zone} ({host}) says {zone} does not exist: it is not delegated in live DNS"
                            ),
                        ));
                        return;
                    }
                    Ok(raw) if raw.rcode == ResponseCode::NoError => {
                        let mut ns = ns_in(&raw.answers, zone);
                        ns.extend(ns_in(&raw.authority, zone));
                        for r in &raw.additional {
                            let ip = match &r.data {
                                RData::A(a) => IpAddr::V4(a.0),
                                RData::AAAA(a) => IpAddr::V6(a.0),
                                _ => continue,
                            };
                            d.glue.entry(dns::name_text(&r.name)).or_default().push(ip);
                        }
                        if ns.is_empty() {
                            d.issues.push(issue(
                                "not_delegated",
                                format!("{parent_zone} ({host}) has no NS records for {zone}"),
                            ));
                        } else {
                            d.sources.insert("parent", ns);
                        }
                        return;
                    }
                    Ok(raw) => last_error = format!("{host} ({addr}) answered {}", raw.rcode),
                    Err(e) => last_error = format!("{host} ({addr}): {e}"),
                }
            }
        }
        d.issues.push(issue(
            "parent_unchecked",
            format!("no nameserver of {parent_zone} answered: {last_error}"),
        ));
    }

    /// The delegations of a zone: the apex (with the parent's views) and,
    /// optionally, up to `max` NS record sets below the apex.
    pub(super) async fn delegations(
        &self,
        zone_id: &str,
        zone: &str,
        include_subzones: bool,
        max: usize,
        ctx: &DelegationCtx,
    ) -> Result<(Vec<Delegation>, bool), crate::client::ApiError> {
        let (ns_sets, mut truncated) = self
            .collect_record_sets(zone_id, None, Some("NS".into()), super::dns_check::MAX_ZONE_LIMIT)
            .await?;
        let mut apex = Delegation::new(zone.to_string(), "apex");
        let mut subs: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for rs in ns_sets {
            let name = rs.get("name").and_then(Value::as_str).unwrap_or_default();
            let fqdn = if name == "@" || dns::canonical_name(name) == zone {
                zone.to_string()
            } else if name.ends_with('.') {
                dns::canonical_name(name)
            } else {
                dns::canonical_name(&format!("{name}.{zone}"))
            };
            if fqdn == zone {
                apex.sources
                    .entry("vinyldns")
                    .or_default()
                    .extend(ns_names(std::slice::from_ref(&rs)));
            } else {
                subs.entry(fqdn).or_default().push(rs);
            }
        }
        self.live_parent(zone, &mut apex, ctx).await;
        // The parent zone may itself be in VinylDNS.
        let parent = dns::parent_name(zone);
        if parent != "."
            && let Ok(Some(pz)) = self.forward_zone_for(&parent, &ctx.lookups).await
        {
            let rel = relative_name(zone, &pz.name);
            match self.record_sets_named(&pz, &rel, "NS", &ctx.lookups).await {
                Ok(sets) if !sets.is_empty() => {
                    apex.sources.insert("vinyldns_parent", ns_names(&sets));
                }
                Ok(_) => apex.issues.push(issue(
                    "not_delegated",
                    format!(
                        "the parent zone {} is in VinylDNS but has no NS records for {zone}",
                        pz.name
                    ),
                )),
                Err(LookupError::NoAccess(_)) => {}
                Err(LookupError::Failed(e)) => apex.issues.push(issue("parent_unchecked", e)),
            }
        }
        let mut out = vec![apex];
        if include_subzones {
            if subs.len() > max {
                truncated = true;
            }
            let managed = ManagedZone {
                id: zone_id.to_string(),
                name: zone.to_string(),
                readable: true,
            };
            for (name, sets) in subs.into_iter().take(max) {
                let mut d = Delegation::new(name, "subzone");
                d.sources.insert("vinyldns", ns_names(&sets));
                self.subzone_glue(&managed, &mut d, ctx).await;
                out.push(d);
            }
        }
        Ok((out, truncated))
    }

    /// Glue in VinylDNS for in-bailiwick nameservers of a subzone: the A/AAAA
    /// records of those host names in the parent zone.
    async fn subzone_glue(&self, zone: &ManagedZone, d: &mut Delegation, ctx: &DelegationCtx) {
        let Some(hosts) = d.sources.get("vinyldns").cloned() else {
            return;
        };
        let suffix = format!(".{}", d.name);
        for host in hosts.iter().filter(|h| **h == d.name || h.ends_with(&suffix)) {
            let rel = relative_name(host, &zone.name);
            match self.record_sets_named(zone, &rel, "A,AAAA", &ctx.lookups).await {
                Ok(sets) => {
                    let glue: Vec<IpAddr> = sets
                        .iter()
                        .flat_map(records)
                        .filter_map(|r| r.get("address").and_then(Value::as_str))
                        .filter_map(|a| a.trim().parse().ok())
                        .collect();
                    if glue.is_empty() {
                        d.issues.push(json!({
                            "issue": "missing_glue",
                            "host": host,
                            "detail": format!("{host} is inside {} but {} has no A/AAAA record for it", d.name, zone.name),
                        }));
                    } else {
                        d.glue.insert(host.clone(), glue);
                    }
                }
                Err(LookupError::NoAccess(z)) => d.issues.push(issue("error", format!("no access to {z}"))),
                Err(LookupError::Failed(e)) => d.issues.push(issue("error", e)),
            }
        }
    }

    /// Probes every nameserver address of one delegation and reports issues.
    /// Resolves `hosts` and probes each of their addresses, recording issues in
    /// `d` and authoritative answers in `probed`.
    async fn probe_hosts(
        &self,
        hosts: &BTreeSet<String>,
        d: &mut Delegation,
        probed: &mut Probed,
        ctx: &DelegationCtx,
    ) {
        let mut targets: Vec<(String, SocketAddr)> = Vec::new();
        for host in hosts {
            match self.ns_addresses(host, d.glue.get(host), ctx).await {
                Ok(addrs) if addrs.is_empty() => d.issues.push(json!({
                    "issue": "no_address",
                    "host": host,
                    "detail": format!("{host} has no A or AAAA record"),
                })),
                Ok(addrs) => {
                    probed
                        .resolved
                        .insert(host.clone(), addrs.iter().map(SocketAddr::ip).collect());
                    targets.extend(addrs.into_iter().map(|a| (host.clone(), a)));
                }
                Err(e) => d
                    .issues
                    .push(json!({ "issue": "no_address", "host": host, "detail": e })),
            }
        }
        let name = d.name.clone();
        let futures: Vec<_> = targets.iter().map(|(_, addr)| self.probe(*addr, &name, ctx)).collect();
        let probes: Vec<Probe> = stream::iter(futures).buffered(CONCURRENCY).collect().await;
        for ((host, addr), probe) in targets.iter().zip(probes) {
            match probe {
                Probe::Ok { serial } => {
                    probed.first_ok.get_or_insert(*addr);
                    probed.serials.insert(format!("{host} ({addr})"), serial);
                    probed.servers.entry(host.clone()).or_default().push(addr.to_string());
                }
                Probe::Lame(why) => d.issues.push(json!({
                    "issue": "lame",
                    "host": host,
                    "address": addr.to_string(),
                    "detail": why,
                })),
                Probe::Refused(why) => d.issues.push(json!({
                    "issue": "refused_by_policy",
                    "host": host,
                    "address": addr.to_string(),
                    "detail": why,
                })),
                Probe::Unreachable(why) => d.issues.push(json!({
                    "issue": "unreachable",
                    "host": host,
                    "address": addr.to_string(),
                    "ipv6": addr.is_ipv6(),
                    "detail": why,
                })),
            }
        }
    }

    /// Probes every nameserver address of one delegation and reports issues.
    pub(super) async fn check_delegation(&self, mut d: Delegation, ctx: &DelegationCtx) -> Value {
        let hosts: BTreeSet<String> = d.sources.values().flatten().cloned().collect();
        let mut probed = Probed::default();
        self.probe_hosts(&hosts, &mut d, &mut probed, ctx).await;

        // The zone's own NS set, from the first authoritative server. Hosts
        // that only the zone itself lists are probed too.
        let name = d.name.clone();
        if let Some(addr) = probed.first_ok
            && let Ok(target) = ctx.admit(addr)
            && let Ok(raw) = dns::query_message(target, &name, RecordType::NS, self.dns_timeout, true).await
            && raw.authoritative
        {
            let ns = ns_in(&raw.answers, &name);
            if !ns.is_empty() {
                let new: BTreeSet<String> = ns.difference(&hosts).cloned().collect();
                d.sources.insert("child", ns);
                if !new.is_empty() {
                    self.probe_hosts(&new, &mut d, &mut probed, ctx).await;
                }
            }
        }

        // Stale glue: addresses that the parent hands out for a nameserver
        // inside the delegated zone, but the nameserver no longer has. Glue for
        // only one address family is normal (registries, truncated referrals).
        let suffix = format!(".{name}");
        let mut glue_hosts: Vec<&String> = d.glue.keys().collect();
        glue_hosts.sort();
        let mut glue_issues = Vec::new();
        for host in glue_hosts {
            let in_zone = *host == name || host.ends_with(&suffix);
            if let Some(real) = probed.resolved.get(host)
                && in_zone
                && !ctx.overrides.contains_key(host)
            {
                let stale: Vec<&IpAddr> = d.glue[host].iter().filter(|ip| !real.contains(ip)).collect();
                if !stale.is_empty() {
                    glue_issues.push(json!({
                        "issue": "glue_mismatch",
                        "host": host,
                        "stale_glue": stale,
                        "addresses": real,
                        "detail": format!("the glue for {host} holds addresses it no longer has"),
                    }));
                }
            }
        }
        d.issues.extend(glue_issues);
        let Probed { servers, serials, .. } = probed;

        // NS sets that disagree between sources.
        let distinct: BTreeSet<&BTreeSet<String>> = d.sources.values().collect();
        if distinct.len() > 1 {
            let all: BTreeSet<String> = d.sources.values().flatten().cloned().collect();
            let missing: Map<String, Value> = d
                .sources
                .iter()
                .map(|(src, set)| ((*src).to_string(), all.difference(set).cloned().collect::<Vec<_>>()))
                .filter(|(_, v)| !v.is_empty())
                .map(|(k, v)| (k, json!(v)))
                .collect();
            d.issues.push(json!({
                "issue": "ns_mismatch",
                "missing_from": missing,
                "detail": "the NS sets differ between the parent, VinylDNS and the zone's own nameservers",
            }));
        }
        let mut out = json!({
            "name": d.name,
            "kind": d.kind,
            "ns": d.sources.iter().map(|(k, v)| ((*k).to_string(), json!(v))).collect::<Map<_, _>>(),
            "authoritative_servers": servers,
        });
        if let Some((reference, diffs)) = serial_report(&serials) {
            d.issues.push(json!({
                "issue": "serial_inconsistent",
                "reference": reference,
                "serials": serials,
                "differs": diffs,
                "detail": "the nameservers report different SOA serials (a secondary may not be updating)",
            }));
        } else if let Some(s) = serials.values().next() {
            out["serial"] = json!(s);
        }
        out["issues"] = json!(d.issues);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::Name;
    use hickory_proto::rr::rdata::{NS, SOA};

    fn soa(owner: &str, serial: u32) -> Record {
        let n = Name::from_ascii(owner).unwrap();
        Record::from_rdata(n.clone(), 300, RData::SOA(SOA::new(n.clone(), n, serial, 1, 1, 1, 1)))
    }

    fn ns(owner: &str, host: &str) -> Record {
        Record::from_rdata(
            Name::from_ascii(owner).unwrap(),
            300,
            RData::NS(NS(Name::from_ascii(host).unwrap())),
        )
    }

    fn lame_reason(p: Probe) -> String {
        match p {
            Probe::Lame(w) => w,
            other => panic!("expected lame, got {other:?}"),
        }
    }

    #[test]
    fn classifies_answers() {
        assert_eq!(
            classify("ok.", ResponseCode::NoError, true, &[soa("ok.", 7)], &[]),
            Probe::Ok { serial: 7 }
        );
        assert!(lame_reason(classify("ok.", ResponseCode::Refused, false, &[], &[])).contains("answered"));
        assert!(
            lame_reason(classify("ok.", ResponseCode::NoError, false, &[soa("ok.", 7)], &[]))
                .contains("without the authoritative")
        );
        assert!(
            lame_reason(classify(
                "sub.ok.",
                ResponseCode::NoError,
                false,
                &[],
                &[ns("sub.ok.", "ns.x.")]
            ))
            .contains("referral to sub.ok.")
        );
        assert!(
            lame_reason(classify(
                "sub.ok.",
                ResponseCode::NoError,
                false,
                &[],
                &[ns(".", "a.root-servers.net.")]
            ))
            .contains("upward")
        );
        assert!(
            lame_reason(classify("sub.ok.", ResponseCode::NoError, true, &[], &[soa("ok.", 1)]))
                .contains("parent zone")
        );
        // An SOA for another name does not count.
        assert!(matches!(
            classify("sub.ok.", ResponseCode::NoError, true, &[soa("ok.", 1)], &[]),
            Probe::Lame(_)
        ));
    }

    #[test]
    fn serial_reference_is_the_most_common() {
        let s = |v: &[(&str, u32)]| {
            v.iter()
                .map(|(k, s)| ((*k).to_string(), *s))
                .collect::<BTreeMap<_, _>>()
        };
        assert!(serial_report(&s(&[("a", 5), ("b", 5)])).is_none());
        let (reference, diffs) = serial_report(&s(&[("a", 5), ("b", 5), ("c", 4)])).unwrap();
        assert_eq!(reference, 5);
        assert_eq!(diffs["c"], "behind");
        // Wrap-around: 1 is ahead of 4294967295.
        let (reference, diffs) = serial_report(&s(&[("a", 4_294_967_295), ("b", 1), ("c", 1)])).unwrap();
        assert_eq!(reference, 1);
        assert_eq!(diffs["a"], "behind");
        // A tie goes to the newer serial.
        let (reference, diffs) = serial_report(&s(&[("a", 9), ("b", 10)])).unwrap();
        assert_eq!(reference, 10);
        assert_eq!(diffs["a"], "behind");
        let (_, diffs) = serial_report(&s(&[("a", 0), ("b", 0), ("c", 1 << 31)])).unwrap();
        assert_eq!(diffs["c"], "incomparable");
    }
}
