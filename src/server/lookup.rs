//! Shared lookups for the read-only DNS consistency tools: which VinylDNS
//! zone holds a name, the record sets with a given name, and the live
//! nameservers of a name's zone. Everything is cached for one tool call.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::sync::OnceCell;

use serde_json::Value;

use super::VinylDnsServer;
use crate::client::segment;
use crate::dns;
use crate::policy::{forward_candidates, v6_candidates};

/// Record sets fetched per zone for an in-memory index before falling back
/// to one request per name.
const MAX_INDEX_PAGES: usize = 20;
/// Pages (of 100) of `ip6.arpa` zones listed once per call; with more, IPv6
/// reverse zones are looked up one candidate name at a time.
const MAX_IP6_ZONE_PAGES: usize = 10;

/// A VinylDNS zone that holds a name.
#[derive(Debug, Clone)]
pub(super) struct ManagedZone {
    pub id: String,
    /// Lower-case, with the trailing dot.
    pub name: String,
    /// False when the user's access level is `NoAccess`.
    pub readable: bool,
}

/// Why a VinylDNS lookup could not be used.
#[derive(Debug, Clone)]
pub(super) enum LookupError {
    /// The zone exists, but this user can't read its records.
    NoAccess(String),
    Failed(String),
}

/// Record sets of one zone, keyed by lower-case record name.
#[derive(Debug, Clone)]
enum ZoneIndex {
    Loaded(HashMap<String, Vec<Value>>),
    /// The zone is too large to index; look names up one at a time.
    PerName,
}

/// The live nameservers of a zone in DNS.
#[derive(Debug, Clone)]
pub(super) struct LiveZone {
    pub zone: String,
    pub servers: Vec<(String, SocketAddr)>,
}

/// A cache entry that is computed once even when several tasks ask for it at
/// the same time: the first one computes it, the others wait for its result.
type Slot<T> = Arc<OnceCell<T>>;
type Slots<K, T> = Mutex<HashMap<K, Slot<T>>>;

/// Per-call caches. The std mutexes only guard the maps and are never held
/// across an await; waiting happens on the per-key `OnceCell`.
pub(super) struct LookupCache {
    zones: Slots<String, Result<Option<ManagedZone>, String>>,
    children: Slots<String, Result<Vec<ManagedZone>, String>>,
    ip6_zones: OnceCell<Result<Option<Vec<ManagedZone>>, String>>,
    indexes: Slots<(String, String), Result<ZoneIndex, LookupError>>,
    /// Per name: its NS hosts if it is a zone cut, else `None`.
    cuts: Slots<String, Result<Option<Vec<String>>, String>>,
    live: Slots<String, Result<LiveZone, String>>,
    addresses: Slots<String, Result<Vec<IpAddr>, String>>,
    resolver: OnceLock<Result<Arc<dns::SystemResolver>, String>>,
    dns_timeout: Duration,
}

impl LookupCache {
    /// `dns_timeout` also bounds each system-resolver query of this call.
    pub fn new(dns_timeout: Duration) -> Self {
        Self {
            zones: Mutex::default(),
            children: Mutex::default(),
            ip6_zones: OnceCell::new(),
            indexes: Mutex::default(),
            cuts: Mutex::default(),
            live: Mutex::default(),
            addresses: Mutex::default(),
            resolver: OnceLock::new(),
            dns_timeout,
        }
    }

    /// One system resolver per call, so its own cache is shared by all lookups.
    fn resolver(&self) -> Result<Arc<dns::SystemResolver>, String> {
        self.resolver
            .get_or_init(|| dns::system_resolver_with_timeout(self.dns_timeout).map(Arc::new))
            .clone()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn slot<K: Eq + Hash + Clone, T>(map: &Slots<K, T>, key: &K) -> Slot<T> {
    lock(map).entry(key.clone()).or_default().clone()
}

/// Every name that exists in a zone index: the record names and all their
/// ancestors inside the zone (empty non-terminals exist too, RFC 4592).
fn existing_names(index: &HashMap<String, Vec<Value>>) -> HashSet<String> {
    let mut out = HashSet::from(["@".to_string()]);
    for name in index.keys() {
        let mut rest = name.as_str();
        out.insert(rest.to_string());
        while let Some((_, parent)) = rest.split_once('.') {
            out.insert(parent.to_string());
            rest = parent;
        }
    }
    out
}

/// The wildcard name that would answer for `rel` (RFC 4592): `*.` plus the
/// closest encloser, the longest ancestor that exists. `None` when `rel` exists.
pub(super) fn wildcard_for(rel: &str, existing: &HashSet<String>) -> Option<String> {
    if existing.contains(rel) || rel == "@" {
        return None;
    }
    let mut rest = rel;
    while let Some((_, parent)) = rest.split_once('.') {
        if existing.contains(parent) {
            return Some(format!("*.{parent}"));
        }
        rest = parent;
    }
    Some("*".into())
}

fn zone_from(v: &Value) -> Option<ManagedZone> {
    Some(ManagedZone {
        id: v.get("id")?.as_str()?.to_string(),
        name: dns::canonical_name(v.get("name")?.as_str()?),
        readable: v.get("accessLevel").and_then(Value::as_str) != Some("NoAccess"),
    })
}

/// A record set's name relative to its zone, for matching: the apex is
/// stored as the zone name (from zone sync) or `@`.
pub(super) fn relative_name(fqdn: &str, zone: &str) -> String {
    let fqdn = dns::canonical_name(fqdn);
    let zone = dns::canonical_name(zone);
    if fqdn == zone {
        return "@".into();
    }
    fqdn.strip_suffix(&format!(".{zone}"))
        .map(str::to_string)
        .unwrap_or(fqdn)
}

/// The lower-case key a VinylDNS record set name is indexed under.
fn index_key(rs_name: &str, zone: &str) -> String {
    let n = rs_name.trim().to_ascii_lowercase();
    if n == "@" || dns::canonical_name(&n) == dns::canonical_name(zone) {
        "@".into()
    } else {
        n.trim_end_matches('.').to_string()
    }
}

/// The record data objects of a record set.
pub(super) fn records(rs: &Value) -> impl Iterator<Item = &Value> {
    rs.get("records").and_then(Value::as_array).into_iter().flatten()
}

/// Whether a /24 classless child zone (`A/B.c.b.a.in-addr.arpa.`) covers `octet`.
fn classless_covers(zone_name: &str, octet: u8) -> bool {
    let Some(first) = zone_name.split('.').next() else {
        return false;
    };
    let Some((start, bits)) = first.split_once('/') else {
        return false;
    };
    let (Ok(start), Ok(bits)) = (start.parse::<u32>(), bits.parse::<u32>()) else {
        return false;
    };
    if !(24..=32).contains(&bits) || start > 255 {
        return false;
    }
    let size = 1u32 << (32 - bits);
    let base = start - start % size;
    (base..base + size).contains(&u32::from(octet))
}

impl VinylDnsServer {
    /// The VinylDNS zone with exactly this name, if any (across all users).
    pub(super) async fn managed_zone(&self, name: &str, cache: &LookupCache) -> Result<Option<ManagedZone>, String> {
        let name = dns::canonical_name(name);
        slot(&cache.zones, &name)
            .get_or_init(|| self.managed_zone_uncached(&name))
            .await
            .clone()
    }

    async fn managed_zone_uncached(&self, name: &str) -> Result<Option<ManagedZone>, String> {
        let name = name.to_string();
        let found = if name.contains('/') {
            // Classless names go through the zone list, not /zones/name/.
            let page = self
                .client
                .get(
                    "zones",
                    &[
                        ("nameFilter", Some(name.clone())),
                        ("ignoreAccess", Some("true".into())),
                        ("maxItems", Some("100".into())),
                    ],
                )
                .await
                .map_err(|e| format!("could not look up zone {name}: {e}"))?;
            page.get("zones")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(zone_from)
                .find(|z| z.name == name)
        } else {
            match self.client.get(&format!("zones/name/{}", segment(&name)), &[]).await {
                Ok(v) => v.get("zone").and_then(zone_from),
                Err(e) if e.status().map(|s| s.as_u16()) == Some(404) => None,
                Err(e) => return Err(format!("could not look up zone {name}: {e}")),
            }
        };
        Ok(found)
    }

    /// Classless reverse zones below an IPv4 /24 zone name.
    async fn classless_zones(&self, base: &str, cache: &LookupCache) -> Result<Vec<ManagedZone>, String> {
        slot(&cache.children, &base.to_string())
            .get_or_init(|| self.classless_zones_uncached(base))
            .await
            .clone()
    }

    async fn classless_zones_uncached(&self, base: &str) -> Result<Vec<ManagedZone>, String> {
        let suffix = format!(".{base}");
        let page = self
            .client
            .get(
                "zones",
                &[
                    ("nameFilter", Some(format!("*.{}", base.trim_end_matches('.')))),
                    ("ignoreAccess", Some("true".into())),
                    ("maxItems", Some("100".into())),
                ],
            )
            .await
            .map_err(|e| format!("could not list reverse zones below {base}: {e}"))?;
        let found: Vec<ManagedZone> = page
            .get("zones")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(zone_from)
            .filter(|z| z.name.ends_with(&suffix) && z.name.contains('/'))
            .collect();
        Ok(found)
    }

    /// All `ip6.arpa` zones (any user's), listed once per call; `None` when
    /// there are too many to list.
    async fn ip6_zones(&self, cache: &LookupCache) -> Result<Option<Vec<ManagedZone>>, String> {
        cache
            .ip6_zones
            .get_or_init(|| async {
                let mut out = Vec::new();
                let mut start_from: Option<String> = None;
                for _ in 0..MAX_IP6_ZONE_PAGES {
                    let page = self
                        .client
                        .get(
                            "zones",
                            &[
                                ("nameFilter", Some("*ip6.arpa.".into())),
                                ("ignoreAccess", Some("true".into())),
                                ("maxItems", Some("100".into())),
                                ("startFrom", start_from.take()),
                            ],
                        )
                        .await
                        .map_err(|e| format!("could not list ip6.arpa zones: {e}"))?;
                    out.extend(
                        page.get("zones")
                            .and_then(Value::as_array)
                            .into_iter()
                            .flatten()
                            .filter_map(zone_from)
                            .filter(|z| z.name.ends_with(".ip6.arpa.")),
                    );
                    match page.get("nextId").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        Some(n) => start_from = Some(n.to_string()),
                        None => return Ok(Some(out)),
                    }
                }
                Ok(None)
            })
            .await
            .clone()
    }

    /// The VinylDNS zone that holds the PTR for `ip`, the way VinylDNS picks
    /// it: for IPv4 a classless zone covering the address, then the /24, /16
    /// and /8 zones; for IPv6 the longest matching zone.
    pub(super) async fn reverse_zone_for(
        &self,
        ip: IpAddr,
        cache: &LookupCache,
    ) -> Result<Option<ManagedZone>, String> {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                let base = format!("{}.{}.{}.in-addr.arpa.", o[2], o[1], o[0]);
                if let Some(z) = self
                    .classless_zones(&base, cache)
                    .await?
                    .into_iter()
                    .find(|z| classless_covers(&z.name, o[3]))
                {
                    return Ok(Some(z));
                }
                for candidate in [
                    base,
                    format!("{}.{}.in-addr.arpa.", o[1], o[0]),
                    format!("{}.in-addr.arpa.", o[0]),
                ] {
                    if let Some(z) = self.managed_zone(&candidate, cache).await? {
                        return Ok(Some(z));
                    }
                }
                Ok(None)
            }
            IpAddr::V6(_) => {
                let ptr = dns::ptr_name(ip);
                if let Some(zones) = self.ip6_zones(cache).await? {
                    // The longest zone whose name is a suffix of the PTR name.
                    return Ok(zones
                        .into_iter()
                        .filter(|z| ptr.ends_with(&format!(".{}", z.name)))
                        .max_by_key(|z| z.name.len()));
                }
                for candidate in v6_candidates(&ptr) {
                    if let Some(z) = self.managed_zone(&candidate, cache).await? {
                        return Ok(Some(z));
                    }
                }
                Ok(None)
            }
        }
    }

    /// The VinylDNS zone that holds a forward name: the longest existing suffix.
    pub(super) async fn forward_zone_for(
        &self,
        name: &str,
        cache: &LookupCache,
    ) -> Result<Option<ManagedZone>, String> {
        for candidate in forward_candidates(name) {
            if let Some(z) = self.managed_zone(&candidate, cache).await? {
                return Ok(Some(z));
            }
        }
        Ok(None)
    }

    /// Record sets named `rel` (relative name, `@` for the apex) with one of
    /// `types` (comma-separated) in a zone. Small zones are fetched once and
    /// indexed; larger ones are queried by name.
    pub(super) async fn record_sets_named(
        &self,
        zone: &ManagedZone,
        rel: &str,
        types: &str,
        cache: &LookupCache,
    ) -> Result<Vec<Value>, LookupError> {
        if !zone.readable {
            return Err(LookupError::NoAccess(zone.name.clone()));
        }
        let rel = rel.to_ascii_lowercase();
        match self.index(zone, types, cache).await? {
            ZoneIndex::Loaded(map) => Ok(map.get(&rel).cloned().unwrap_or_default()),
            ZoneIndex::PerName => {
                // The apex is stored as the zone name (zone sync) or as `@`.
                let filters = if rel == "@" {
                    vec![zone.name.clone(), "@".into()]
                } else {
                    vec![rel.clone()]
                };
                let mut out = Vec::new();
                for filter in filters {
                    let page = self
                        .zone_record_page(zone, &type_filter(types, Some(filter)), None)
                        .await?;
                    out.extend(page.0.into_iter().filter(|rs| has_type(rs, types)).filter(|rs| {
                        index_key(rs.get("name").and_then(Value::as_str).unwrap_or_default(), &zone.name) == rel
                    }));
                }
                Ok(out)
            }
        }
    }

    async fn index(&self, zone: &ManagedZone, types: &str, cache: &LookupCache) -> Result<ZoneIndex, LookupError> {
        slot(&cache.indexes, &(zone.id.clone(), types.to_string()))
            .get_or_init(|| self.build_index(zone, types))
            .await
            .clone()
    }

    /// The names that exist in a zone (with ancestors), when the zone is small
    /// enough to index with all record types; `None` otherwise.
    pub(super) async fn zone_names(
        &self,
        zone: &ManagedZone,
        cache: &LookupCache,
    ) -> Result<Option<HashSet<String>>, LookupError> {
        if !zone.readable {
            return Err(LookupError::NoAccess(zone.name.clone()));
        }
        Ok(match self.index(zone, "", cache).await? {
            ZoneIndex::Loaded(map) => Some(existing_names(&map)),
            ZoneIndex::PerName => None,
        })
    }

    /// The name at which `name` is delegated away from `zone` by an NS record
    /// set below the apex (the name itself or an ancestor), if any. Records at
    /// or below that cut are served by the delegated zone's servers, not `zone`.
    pub(super) async fn delegation_cut(
        &self,
        zone: &ManagedZone,
        name: &str,
        cache: &LookupCache,
    ) -> Result<Option<String>, LookupError> {
        let zone_name = dns::canonical_name(&zone.name);
        let mut candidate = dns::canonical_name(name);
        while candidate != zone_name && candidate.ends_with(&format!(".{zone_name}")) {
            let rel = relative_name(&candidate, &zone_name);
            if !self.record_sets_named(zone, &rel, "NS", cache).await?.is_empty() {
                return Ok(Some(candidate));
            }
            candidate = dns::parent_name(&candidate);
        }
        Ok(None)
    }

    async fn build_index(&self, zone: &ManagedZone, types: &str) -> Result<ZoneIndex, LookupError> {
        let mut map: HashMap<String, Vec<Value>> = HashMap::new();
        let mut start_from: Option<String> = None;
        for _ in 0..MAX_INDEX_PAGES {
            let (sets, next) = self
                .zone_record_page(zone, &type_filter(types, None), start_from.take())
                .await?;
            for rs in sets.into_iter().filter(|rs| has_type(rs, types)) {
                let k = index_key(rs.get("name").and_then(Value::as_str).unwrap_or_default(), &zone.name);
                map.entry(k).or_default().push(rs);
            }
            match next {
                Some(n) => start_from = Some(n),
                None => return Ok(ZoneIndex::Loaded(map)),
            }
        }
        Ok(ZoneIndex::PerName)
    }

    /// One page (100) of a zone's record sets, and the next page's key.
    async fn zone_record_page(
        &self,
        zone: &ManagedZone,
        filters: &[(&str, Option<String>)],
        start_from: Option<String>,
    ) -> Result<(Vec<Value>, Option<String>), LookupError> {
        let mut query: Vec<(&str, Option<String>)> = filters.to_vec();
        query.push(("maxItems", Some("100".into())));
        query.push(("startFrom", start_from));
        let page = match self
            .client
            .get(&format!("zones/{}/recordsets", segment(&zone.id)), &query)
            .await
        {
            Ok(p) => p,
            Err(e) if e.status().map(|s| s.as_u16()) == Some(403) => {
                return Err(LookupError::NoAccess(zone.name.clone()));
            }
            Err(e) => {
                return Err(LookupError::Failed(format!(
                    "could not list record sets in {}: {e}",
                    zone.name
                )));
            }
        };
        let sets = page
            .get("recordSets")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let next = page.get("nextId").and_then(|v| match v {
            Value::String(s) if !s.is_empty() => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        });
        Ok((sets, next))
    }

    /// The live nameservers of the zone `name` belongs to. The zone cut is
    /// found by walking up from `name` with NS queries; every name visited is
    /// cached, so other names in the same zone stop at the cached results.
    pub(super) async fn live_zone(&self, name: &str, cache: &LookupCache) -> Result<LiveZone, String> {
        let resolver = cache.resolver()?;
        let mut candidate = dns::canonical_name(name);
        let (zone, hosts) = loop {
            if candidate == "." {
                return Err(format!("no enclosing zone with NS records found for {name}"));
            }
            let found = slot(&cache.cuts, &candidate)
                .get_or_init(|| dns::ns_hosts_at(&resolver, &candidate))
                .await
                .clone()?;
            if let Some(hosts) = found {
                break (candidate, hosts);
            }
            candidate = dns::parent_name(&candidate);
        };
        slot(&cache.live, &zone)
            .get_or_init(|| async {
                let mut servers = Vec::new();
                for host in hosts.into_iter().take(dns::MAX_DISCOVERED_NAMESERVERS) {
                    match dns::resolve_nameserver(&host).await {
                        Ok(addrs) => servers.extend(addrs.into_iter().map(|a| (host.clone(), a))),
                        Err(e) => tracing::warn!(%host, error = %e, "could not resolve nameserver"),
                    }
                }
                if servers.is_empty() {
                    return Err(format!("no reachable nameservers found for {zone}"));
                }
                Ok(LiveZone {
                    zone: zone.clone(),
                    servers,
                })
            })
            .await
            .clone()
    }

    /// All addresses of a host from the system resolver, cached.
    pub(super) async fn host_addresses(&self, host: &str, cache: &LookupCache) -> Result<Vec<IpAddr>, String> {
        let key = dns::canonical_name(host);
        let resolver = cache.resolver()?;
        slot(&cache.addresses, &key)
            .get_or_init(|| dns::lookup_addresses_with(&resolver, &key))
            .await
            .clone()
    }
}

/// Whether a record set has one of `types` (comma-separated; empty means any).
/// Checked here as well as by VinylDNS's `recordTypeFilter`.
fn has_type(rs: &Value, types: &str) -> bool {
    types.is_empty()
        || rs
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| types.split(',').any(|want| want.trim().eq_ignore_ascii_case(t)))
}

/// Query filters for a record listing: `types` empty means all types.
fn type_filter(types: &str, name: Option<String>) -> Vec<(&'static str, Option<String>)> {
    let mut out = Vec::new();
    if let Some(n) = name {
        out.push(("recordNameFilter", Some(n)));
    }
    if !types.is_empty() {
        out.push(("recordTypeFilter", Some(types.to_string())));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards_match_at_the_closest_encloser() {
        let index: HashMap<String, Vec<Value>> = ["a.b", "txt-only", "*", "*.b"]
            .into_iter()
            .map(|n| (n.to_string(), vec![]))
            .collect();
        let existing = existing_names(&index);
        // b exists as an empty non-terminal, so x.b uses *.b.
        assert_eq!(wildcard_for("x.b", &existing).as_deref(), Some("*.b"));
        assert_eq!(wildcard_for("c.d", &existing).as_deref(), Some("*"));
        assert_eq!(wildcard_for("y.a.b", &existing).as_deref(), Some("*.a.b"));
        // A name with records of other types is not covered by a wildcard.
        assert_eq!(wildcard_for("txt-only", &existing), None);
        assert_eq!(wildcard_for("@", &existing), None);
    }

    #[test]
    fn relative_names() {
        assert_eq!(relative_name("www.ok.", "ok."), "www");
        assert_eq!(relative_name("OK", "ok."), "@");
        assert_eq!(relative_name("5.1.10.10.in-addr.arpa.", "10.10.in-addr.arpa."), "5.1");
        assert_eq!(index_key("ok.", "ok."), "@");
        assert_eq!(index_key("@", "ok."), "@");
        assert_eq!(index_key("WWW", "ok."), "www");
    }

    #[test]
    fn classless_ranges() {
        assert!(classless_covers("0/25.2.0.192.in-addr.arpa.", 0));
        assert!(classless_covers("0/25.2.0.192.in-addr.arpa.", 127));
        assert!(!classless_covers("0/25.2.0.192.in-addr.arpa.", 128));
        assert!(classless_covers("128/26.2.0.192.in-addr.arpa.", 191));
        assert!(!classless_covers("128/26.2.0.192.in-addr.arpa.", 192));
        assert!(!classless_covers("2.0.192.in-addr.arpa.", 5));
        assert!(!classless_covers("0/16.2.0.192.in-addr.arpa.", 5));
    }
}
