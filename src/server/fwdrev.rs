//! `check_forward_reverse`: do A/AAAA records and PTR records agree?
//!
//! VinylDNS is asked first; when the matching zone isn't in VinylDNS (or
//! the user can't read it), live DNS is asked and the result says so.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::OnceCell;

use futures_util::{StreamExt, stream};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{RData, RecordType};
use serde_json::{Map, Value, json};

use super::VinylDnsServer;
use super::dns_check::{CONCURRENCY, MAX_DETAILED_PROBLEMS};
use super::lookup::{LookupCache, LookupError, ManagedZone, records, relative_name, wildcard_for};
use crate::dns;
use crate::dns_policy::Origin;

/// The PTR targets found for one address.
#[derive(Debug, Clone, Default)]
pub(super) struct PtrLookup {
    pub targets: Vec<String>,
    /// `vinyldns` or `live_dns`.
    pub source: &'static str,
    /// The zone the PTR was looked for in (VinylDNS zone or live zone cut).
    pub zone: Option<String>,
    /// The RFC 2317 CNAME that was followed, if any.
    pub via_cname: Option<String>,
    /// Why live DNS was used.
    pub reason: Option<String>,
    pub error: Option<String>,
}

/// The addresses found for one forward name.
#[derive(Debug, Clone, Default)]
pub(super) struct AddressLookup {
    pub addresses: Vec<IpAddr>,
    pub source: &'static str,
    /// The name is a CNAME (to this target) rather than having addresses itself.
    pub cname: Option<String>,
    /// Only a wildcard record (`*.…`) covers the name.
    pub wildcard: bool,
    pub error: Option<String>,
}

/// Overall time budget for one `check_forward_reverse` call.
pub(super) const FWDREV_BUDGET: Duration = Duration::from_secs(60);

/// Per-call state for `check_forward_reverse`.
pub(super) struct FwdRevCtx {
    pub lookups: LookupCache,
    targets: Mutex<HashMap<String, Arc<OnceCell<AddressLookup>>>>,
    /// Live nameserver addresses that didn't answer once: not asked again.
    dead: Mutex<HashSet<SocketAddr>>,
}

impl FwdRevCtx {
    pub fn new(dns_timeout: Duration) -> Self {
        Self {
            lookups: LookupCache::new(dns_timeout),
            targets: Mutex::default(),
            dead: Mutex::default(),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn field<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// The relative record name of a PTR in a reverse zone: in a classless zone
/// it is the last octet (VinylDNS `convertPTRtoIPv4`), otherwise the PTR name
/// minus the zone.
fn ptr_record_name(ip: IpAddr, ptr: &str, zone: &str) -> String {
    match ip {
        IpAddr::V4(v4) if zone.contains('/') => v4.octets()[3].to_string(),
        _ => relative_name(ptr, zone),
    }
}

impl VinylDnsServer {
    /// PTR targets for `ip`: VinylDNS first, then live DNS.
    pub(super) async fn ptr_lookup(&self, ip: IpAddr, ctx: &FwdRevCtx) -> PtrLookup {
        let ptr = dns::ptr_name(ip);
        let zone = match self.reverse_zone_for(ip, &ctx.lookups).await {
            Ok(z) => z,
            Err(e) => {
                return PtrLookup {
                    error: Some(e),
                    ..Default::default()
                };
            }
        };
        let reason = match &zone {
            Some(z) => match self.delegated_or_ptr(ip, &ptr, z, ctx).await {
                Ok(Ok(found)) => return found,
                Ok(Err(reason)) => reason,
                Err(LookupError::NoAccess(name)) => format!("no access to {name} in VinylDNS"),
                Err(LookupError::Failed(e)) => {
                    return PtrLookup {
                        source: "vinyldns",
                        zone: Some(z.name.clone()),
                        error: Some(e),
                        ..Default::default()
                    };
                }
            },
            None => "no VinylDNS zone holds this reverse name".to_string(),
        };
        let mut found = self.live_ptr(&ptr, ctx).await;
        found.reason = Some(reason);
        found
    }

    /// The PTR from VinylDNS, or (as `Err`) the reason to ask live DNS when the
    /// name is delegated out of the zone by NS records.
    async fn delegated_or_ptr(
        &self,
        ip: IpAddr,
        ptr: &str,
        zone: &ManagedZone,
        ctx: &FwdRevCtx,
    ) -> Result<Result<PtrLookup, String>, LookupError> {
        if let Some(cut) = self.delegation_cut(zone, ptr, &ctx.lookups).await? {
            return Ok(Err(format!("{} delegates {cut} to other nameservers", zone.name)));
        }
        self.vinyldns_ptr(ip, ptr, zone, ctx).await.map(Ok)
    }

    async fn vinyldns_ptr(
        &self,
        ip: IpAddr,
        ptr: &str,
        zone: &ManagedZone,
        ctx: &FwdRevCtx,
    ) -> Result<PtrLookup, LookupError> {
        let rel = ptr_record_name(ip, ptr, &zone.name);
        let sets = self.record_sets_named(zone, &rel, "PTR,CNAME", &ctx.lookups).await?;
        let mut out = PtrLookup {
            source: "vinyldns",
            zone: Some(zone.name.clone()),
            ..Default::default()
        };
        let mut cname = None;
        for rs in &sets {
            match field(rs, "type") {
                Some("PTR") => out.targets.extend(
                    records(rs)
                        .filter_map(|r| field(r, "ptrdname"))
                        .map(dns::canonical_name),
                ),
                Some("CNAME") => cname = records(rs).find_map(|r| field(r, "cname")).map(dns::canonical_name),
                _ => {}
            }
        }
        if out.targets.is_empty()
            && let Some(alias) = cname
        {
            // RFC 2317: the /24 zone points the address at a name in a
            // classless zone. Follow that one hop.
            let followed = self.ptr_at_name(&alias, ctx).await;
            out.targets = followed.targets;
            out.error = followed.error;
            // Report the zone the PTR actually came from.
            if followed.zone.is_some() {
                out.zone = followed.zone;
            }
            if followed.source == "live_dns" {
                out.source = "live_dns";
                out.reason = followed.reason;
            }
            out.via_cname = Some(alias);
        }
        out.targets.sort();
        out.targets.dedup();
        Ok(out)
    }

    /// PTR records at an arbitrary reverse name (the target of an RFC 2317
    /// CNAME): VinylDNS if the enclosing zone is managed, else live DNS.
    async fn ptr_at_name(&self, name: &str, ctx: &FwdRevCtx) -> PtrLookup {
        let parent = dns::parent_name(name);
        let reason = match self.managed_zone(&parent, &ctx.lookups).await {
            Ok(Some(zone)) => {
                let rel = relative_name(name, &zone.name);
                match self.record_sets_named(&zone, &rel, "PTR", &ctx.lookups).await {
                    Ok(sets) => {
                        let mut targets: Vec<String> = sets
                            .iter()
                            .flat_map(records)
                            .filter_map(|r| field(r, "ptrdname"))
                            .map(dns::canonical_name)
                            .collect();
                        targets.sort();
                        targets.dedup();
                        return PtrLookup {
                            targets,
                            source: "vinyldns",
                            zone: Some(zone.name),
                            ..Default::default()
                        };
                    }
                    Err(LookupError::NoAccess(z)) => format!("no access to {z} in VinylDNS"),
                    Err(LookupError::Failed(e)) => {
                        return PtrLookup {
                            source: "vinyldns",
                            error: Some(e),
                            ..Default::default()
                        };
                    }
                }
            }
            Ok(None) => "no VinylDNS zone holds this reverse name".to_string(),
            Err(e) => {
                return PtrLookup {
                    error: Some(e),
                    ..Default::default()
                };
            }
        };
        let mut found = self.live_ptr(name, ctx).await;
        found.reason = Some(reason);
        found
    }

    /// PTR targets from the live authoritative nameservers, following one CNAME.
    async fn live_ptr(&self, ptr: &str, ctx: &FwdRevCtx) -> PtrLookup {
        let mut out = PtrLookup {
            source: "live_dns",
            ..Default::default()
        };
        let mut name = dns::canonical_name(ptr);
        for hop in 0..2 {
            let live = match self.live_zone(&name, &ctx.lookups).await {
                Ok(l) => l,
                Err(e) => {
                    out.error = Some(e);
                    return out;
                }
            };
            out.zone = Some(live.zone.clone());
            let mut last_error = None;
            let mut answer = None;
            for (label, addr) in &live.servers {
                if lock(&ctx.dead).contains(addr) {
                    last_error = Some(format!("{label} ({addr}) did not answer earlier in this check"));
                    continue;
                }
                // The live zone's nameservers come from the NS walk.
                let target = match self.dns_policy.admit(*addr, Origin::Discovered) {
                    Ok(t) => t,
                    Err(refused) => {
                        last_error = Some(format!("{label}: {refused}"));
                        continue;
                    }
                };
                match dns::query_message(target, &name, RecordType::PTR, self.dns_timeout, true).await {
                    Ok(raw) if matches!(raw.rcode, ResponseCode::NoError | ResponseCode::NXDomain) => {
                        answer = Some(raw);
                        break;
                    }
                    Ok(raw) => last_error = Some(format!("{label} answered {}", raw.rcode)),
                    Err(e) => {
                        if matches!(e, dns::QueryError::Unreachable(_)) {
                            lock(&ctx.dead).insert(*addr);
                        }
                        last_error = Some(format!("{label}: {e}"));
                    }
                }
            }
            let Some(raw) = answer else {
                out.error = last_error.or_else(|| Some("no nameserver answered".into()));
                return out;
            };
            out.targets = dns::matching_records(&raw.answers, &name, RecordType::PTR)
                .into_iter()
                .map(|t| dns::canonical_name(&t))
                .collect();
            if !out.targets.is_empty() || hop == 1 {
                return out;
            }
            let alias = raw.answers.iter().find_map(|r| match &r.data {
                RData::CNAME(c) if dns::same_name(&r.name, &name) => Some(dns::name_text(&c.0)),
                _ => None,
            });
            match alias {
                Some(a) => {
                    out.via_cname = Some(a.clone());
                    // The answer may already hold the target's PTR.
                    let inline = dns::matching_records(&raw.answers, &a, RecordType::PTR);
                    if !inline.is_empty() {
                        out.targets = inline.into_iter().map(|t| dns::canonical_name(&t)).collect();
                        return out;
                    }
                    name = a;
                }
                None => return out,
            }
        }
        out
    }

    /// The addresses of a forward name: VinylDNS first (a managed zone's
    /// answer is final), then the system resolver. Cached per name.
    pub(super) async fn address_lookup(&self, name: &str, ctx: &FwdRevCtx) -> AddressLookup {
        let name = dns::canonical_name(name);
        let cell = lock(&ctx.targets).entry(name.clone()).or_default().clone();
        cell.get_or_init(|| self.address_lookup_uncached(&name, ctx))
            .await
            .clone()
    }

    async fn address_lookup_uncached(&self, name: &str, ctx: &FwdRevCtx) -> AddressLookup {
        match self.forward_zone_for(name, &ctx.lookups).await {
            Ok(Some(zone)) => match self.delegation_cut(&zone, name, &ctx.lookups).await {
                // Delegated away from the VinylDNS zone: live DNS has the answer.
                Ok(Some(_)) | Err(LookupError::NoAccess(_)) => {}
                Err(LookupError::Failed(e)) => {
                    return AddressLookup {
                        source: "vinyldns",
                        error: Some(e),
                        ..Default::default()
                    };
                }
                Ok(None) => match self.vinyldns_addresses(name, &zone, ctx).await {
                    Ok(found) => return found,
                    Err(LookupError::NoAccess(_)) => {}
                    Err(LookupError::Failed(e)) => {
                        return AddressLookup {
                            source: "vinyldns",
                            error: Some(e),
                            ..Default::default()
                        };
                    }
                },
            },
            Ok(None) => {}
            Err(e) => {
                return AddressLookup {
                    error: Some(e),
                    ..Default::default()
                };
            }
        }
        match self.host_addresses(name, &ctx.lookups).await {
            Ok(addresses) => AddressLookup {
                addresses,
                source: "live_dns",
                ..Default::default()
            },
            Err(e) => AddressLookup {
                source: "live_dns",
                error: Some(e),
                ..Default::default()
            },
        }
    }

    async fn vinyldns_addresses(
        &self,
        name: &str,
        zone: &ManagedZone,
        ctx: &FwdRevCtx,
    ) -> Result<AddressLookup, LookupError> {
        let rel = relative_name(name, &zone.name);
        let sets = self.record_sets_named(zone, &rel, "A,AAAA,CNAME", &ctx.lookups).await?;
        let mut out = AddressLookup {
            source: "vinyldns",
            ..Default::default()
        };
        collect_addresses(&sets, &mut out);
        if sets.is_empty() && rel != "@" {
            // RFC 4592: a wildcard at the closest encloser answers for a name
            // that doesn't exist. In zones too large to index with all types,
            // only the wildcard one level up is checked.
            let wild = match self.zone_names(zone, &ctx.lookups).await? {
                Some(existing) => wildcard_for(&rel, &existing),
                None => Some(match rel.split_once('.') {
                    Some((_, rest)) => format!("*.{rest}"),
                    None => "*".to_string(),
                }),
            };
            if let Some(wild) = wild {
                let sets = self
                    .record_sets_named(zone, &wild, "A,AAAA,CNAME", &ctx.lookups)
                    .await?;
                if !sets.is_empty() {
                    out.wildcard = true;
                    collect_addresses(&sets, &mut out);
                }
            }
        }
        out.addresses.sort();
        out.addresses.dedup();
        Ok(out)
    }
}

fn collect_addresses(sets: &[Value], out: &mut AddressLookup) {
    for rs in sets {
        match field(rs, "type") {
            Some("A" | "AAAA") => out.addresses.extend(
                records(rs)
                    .filter_map(|r| field(r, "address"))
                    .filter_map(|a| a.trim().parse::<IpAddr>().ok()),
            ),
            Some("CNAME") => out.cname = records(rs).find_map(|r| field(r, "cname")).map(dns::canonical_name),
            _ => {}
        }
    }
}

/// Statuses that need fixing; everything else is fine or a note.
const PROBLEMS: &[&str] = &["missing_ptr", "ptr_mismatch", "ptr_dangling", "error"];
/// Statuses that are worth knowing about but are not wrong.
const NOTES: &[&str] = &["ptr_names_other_host", "target_is_cname", "ok_via_wildcard"];

/// The absolute name of a record set, matching the zone apex without regard to case.
fn record_fqdn(name: &str, zone: &str) -> String {
    let zone = dns::canonical_name(zone);
    let n = name.trim();
    if n == "@" || dns::canonical_name(n) == zone {
        zone
    } else if n.ends_with('.') {
        dns::canonical_name(n)
    } else {
        dns::canonical_name(&format!("{n}.{zone}"))
    }
}

fn ptr_json(p: &PtrLookup) -> Value {
    let mut v = json!({ "targets": p.targets, "source": p.source });
    for (k, val) in [
        ("zone", &p.zone),
        ("via_cname", &p.via_cname),
        ("reason", &p.reason),
        ("error", &p.error),
    ] {
        if let Some(x) = val {
            v[k] = json!(x);
        }
    }
    v
}

fn address_json(name: &str, a: &AddressLookup) -> Value {
    let mut v = json!({ "name": name, "addresses": a.addresses, "source": a.source });
    if let Some(c) = &a.cname {
        v["cname"] = json!(c);
    }
    if a.wildcard {
        v["wildcard"] = json!(true);
    }
    if let Some(e) = &a.error {
        v["error"] = json!(e);
    }
    v
}

impl VinylDnsServer {
    /// Forward mode: does the PTR for `ip` name `host` (or another host of `ip`)?
    async fn check_forward(&self, host: String, ip: IpAddr, ctx: &FwdRevCtx) -> Value {
        let ptr = self.ptr_lookup(ip, ctx).await;
        let mut v =
            json!({ "name": host, "address": ip.to_string(), "ptr_name": dns::ptr_name(ip), "ptr": ptr_json(&ptr) });
        let status = if let Some(e) = &ptr.error {
            v["error"] = json!(e);
            "error"
        } else if ptr.targets.is_empty() {
            "missing_ptr"
        } else if ptr.targets.contains(&host) {
            "ok"
        } else {
            let mut others = Vec::new();
            let mut back = false;
            for t in &ptr.targets {
                let a = self.address_lookup(t, ctx).await;
                back |= a.addresses.contains(&ip);
                others.push(address_json(t, &a));
            }
            v["ptr_targets"] = json!(others);
            if back { "ptr_names_other_host" } else { "ptr_mismatch" }
        };
        v["status"] = json!(status);
        v
    }

    /// Reverse mode: does `target` resolve back to `ip`?
    async fn check_reverse(&self, ptr_name: String, ip: IpAddr, target: String, ctx: &FwdRevCtx) -> Value {
        let a = self.address_lookup(&target, ctx).await;
        let status = if a.error.is_some() {
            "error"
        } else if a.addresses.contains(&ip) {
            if a.wildcard { "ok_via_wildcard" } else { "ok" }
        } else if a.cname.is_some() {
            "target_is_cname"
        } else if a.addresses.is_empty() {
            "ptr_dangling"
        } else {
            "ptr_mismatch"
        };
        json!({
            "name": ptr_name,
            "address": ip.to_string(),
            "target": address_json(&target, &a),
            "status": status,
        })
    }

    /// Runs the check over a zone's A/AAAA (forward) or PTR (reverse) record
    /// sets and summarizes the results.
    pub(super) async fn forward_reverse_report(
        &self,
        zone_name: &str,
        reverse: bool,
        record_sets: &[Value],
        include_ok: bool,
    ) -> Value {
        let ctx = FwdRevCtx::new(self.dns_timeout);
        let deadline = tokio::time::Instant::now() + FWDREV_BUDGET;
        let started = Instant::now();
        let mut skipped = Vec::new();
        // Build the futures first: a closure inside the stream would hit
        // rustc's higher-ranked lifetime limitation for `Send` futures.
        let mut futures = Vec::new();
        let mut forward_items = Vec::new();
        let mut reverse_items = Vec::new();
        for rs in record_sets {
            let name = record_fqdn(field(rs, "name").unwrap_or_default(), zone_name);
            if reverse {
                let Some(ip) = dns::ip_from_ptr_name(&name) else {
                    skipped.push(json!({ "name": name, "reason": "not the reverse name of a single address" }));
                    continue;
                };
                for target in records(rs).filter_map(|r| field(r, "ptrdname")) {
                    reverse_items.push((name.clone(), ip, dns::canonical_name(target)));
                }
            } else {
                if name.starts_with("*.") {
                    skipped.push(json!({ "name": name, "reason": "a wildcard name, which no PTR can name" }));
                    continue;
                }
                for addr in records(rs).filter_map(|r| field(r, "address")) {
                    match addr.trim().parse::<IpAddr>() {
                        Ok(ip) => forward_items.push((name.clone(), ip)),
                        Err(_) => {
                            skipped.push(json!({ "name": name, "reason": format!("'{addr}' is not an IP address") }))
                        }
                    }
                }
            }
        }
        // Each item gets what is left of the call's time budget; items still
        // running when it ends are reported as `unchecked`.
        let unchecked =
            |name: String, ip: IpAddr| json!({ "name": name, "address": ip.to_string(), "status": "unchecked" });
        let results: Vec<Value> = if reverse {
            futures.extend(reverse_items.into_iter().map(|(n, ip, t)| {
                let ctx = &ctx;
                Box::pin(async move {
                    match tokio::time::timeout_at(deadline, self.check_reverse(n.clone(), ip, t, ctx)).await {
                        Ok(v) => v,
                        Err(_) => unchecked(n, ip),
                    }
                }) as std::pin::Pin<Box<dyn std::future::Future<Output = Value> + Send + '_>>
            }));
            stream::iter(futures).buffer_unordered(CONCURRENCY).collect().await
        } else {
            futures.extend(forward_items.into_iter().map(|(n, ip)| {
                let ctx = &ctx;
                Box::pin(async move {
                    match tokio::time::timeout_at(deadline, self.check_forward(n.clone(), ip, ctx)).await {
                        Ok(v) => v,
                        Err(_) => unchecked(n, ip),
                    }
                }) as std::pin::Pin<Box<dyn std::future::Future<Output = Value> + Send + '_>>
            }));
            stream::iter(futures).buffer_unordered(CONCURRENCY).collect().await
        };
        tracing::debug!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            "forward/reverse check done"
        );
        summarize(zone_name, reverse, record_sets.len(), results, skipped, include_ok)
    }
}

fn summarize(
    zone: &str,
    reverse: bool,
    checked: usize,
    mut results: Vec<Value>,
    skipped: Vec<Value>,
    include_ok: bool,
) -> Value {
    results
        .sort_by(|a, b| (a["name"].as_str(), a["address"].as_str()).cmp(&(b["name"].as_str(), b["address"].as_str())));
    let mut counts: Map<String, Value> = Map::new();
    let (mut problems, mut notes, mut ok) = (Vec::new(), Vec::new(), Vec::new());
    let mut unchecked: Vec<String> = Vec::new();
    for r in results {
        let status = r["status"].as_str().unwrap_or("error").to_string();
        let n = counts.get(&status).and_then(Value::as_u64).unwrap_or(0) + 1;
        counts.insert(status.clone(), json!(n));
        if status == "unchecked" {
            unchecked.push(format!(
                "{} {}",
                r["name"].as_str().unwrap_or("?"),
                r["address"].as_str().unwrap_or("?")
            ));
        } else if PROBLEMS.contains(&status.as_str()) {
            problems.push(r);
        } else if NOTES.contains(&status.as_str()) {
            notes.push(r);
        } else {
            ok.push(format!(
                "{} {}",
                r["name"].as_str().unwrap_or("?"),
                r["address"].as_str().unwrap_or("?")
            ));
        }
    }
    if !skipped.is_empty() {
        counts.insert("skipped".into(), json!(skipped.len()));
    }
    let overflow = |list: &mut Vec<Value>| -> Vec<String> {
        let more = list
            .iter()
            .skip(MAX_DETAILED_PROBLEMS)
            .map(|c| {
                format!(
                    "{} {} ({})",
                    c["name"].as_str().unwrap_or("?"),
                    c["address"].as_str().unwrap_or("?"),
                    c["status"].as_str().unwrap_or("?")
                )
            })
            .collect();
        list.truncate(MAX_DETAILED_PROBLEMS);
        more
    };
    let more_problems = overflow(&mut problems);
    let more_notes = overflow(&mut notes);
    let mut out = json!({
        "zone": zone,
        "mode": if reverse { "reverse" } else { "forward" },
        "checked": checked,
        "counts": counts,
        "problems": problems,
        "notes": notes,
    });
    if !more_problems.is_empty() {
        out["more_problems"] = json!(more_problems);
    }
    if !more_notes.is_empty() {
        out["more_notes"] = json!(more_notes);
    }
    if !skipped.is_empty() {
        out["skipped"] = json!(skipped);
    }
    if include_ok {
        out["ok"] = json!(ok);
    }
    if !unchecked.is_empty() {
        out["unchecked"] = json!(unchecked);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_names() {
        assert_eq!(record_fqdn("www", "OK."), "www.ok.");
        assert_eq!(record_fqdn("Ok.", "ok."), "ok.");
        assert_eq!(record_fqdn("@", "ok"), "ok.");
        assert_eq!(
            record_fqdn("10", "0/25.2.0.192.in-addr.arpa."),
            "10.0/25.2.0.192.in-addr.arpa."
        );
    }

    #[test]
    fn summary_splits_problems_notes_and_ok() {
        let r = |name: &str, status: &str| json!({ "name": name, "address": "192.0.2.1", "status": status });
        let out = summarize(
            "ok.",
            false,
            4,
            vec![
                r("a.ok.", "ok"),
                r("b.ok.", "missing_ptr"),
                r("c.ok.", "ptr_names_other_host"),
                r("d.ok.", "error"),
            ],
            vec![],
            true,
        );
        assert_eq!(out["counts"]["ok"], 1);
        assert_eq!(out["problems"].as_array().unwrap().len(), 2);
        assert_eq!(out["notes"][0]["name"], "c.ok.");
        assert_eq!(out["ok"][0], "a.ok. 192.0.2.1");
    }

    #[test]
    fn ptr_record_names() {
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let ptr = dns::ptr_name(ip);
        assert_eq!(ptr_record_name(ip, &ptr, "2.0.192.in-addr.arpa."), "10");
        assert_eq!(ptr_record_name(ip, &ptr, "0/25.2.0.192.in-addr.arpa."), "10");
        assert_eq!(ptr_record_name(ip, &ptr, "0.192.in-addr.arpa."), "10.2");
        let v6: IpAddr = "fd69:27cc:fe91::1".parse().unwrap();
        let ptr6 = dns::ptr_name(v6);
        let expected = format!("1{}", ".0".repeat(19));
        assert_eq!(
            ptr_record_name(v6, &ptr6, "1.9.e.f.c.c.7.2.9.6.d.f.ip6.arpa."),
            expected
        );
    }
}
