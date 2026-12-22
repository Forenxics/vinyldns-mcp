//! Shared lookups for the read-only DNS consistency tools: which VinylDNS
//! zone holds a name, the record sets with a given name, and the live
//! nameservers of a name's zone. Everything is cached for one tool call.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

use serde_json::Value;

use super::VinylDnsServer;
use crate::client::segment;
use crate::dns;
use crate::policy::{forward_candidates, v6_candidates};

/// Record sets fetched per zone for an in-memory index before falling back
/// to one request per name.
const MAX_INDEX_PAGES: usize = 20;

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

/// Per-call caches. Plain mutexes: they are never held across an await.
#[derive(Default)]
pub(super) struct LookupCache {
    zones: Mutex<HashMap<String, Option<ManagedZone>>>,
    children: Mutex<HashMap<String, Vec<ManagedZone>>>,
    indexes: Mutex<HashMap<(String, String), ZoneIndex>>,
    live: Mutex<HashMap<String, Result<LiveZone, String>>>,
    addresses: Mutex<HashMap<String, Result<Vec<IpAddr>, String>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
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
        if let Some(found) = lock(&cache.zones).get(&name) {
            return Ok(found.clone());
        }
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
        lock(&cache.zones).insert(name, found.clone());
        Ok(found)
    }

    /// Classless reverse zones below an IPv4 /24 zone name.
    async fn classless_zones(&self, base: &str, cache: &LookupCache) -> Result<Vec<ManagedZone>, String> {
        if let Some(found) = lock(&cache.children).get(base) {
            return Ok(found.clone());
        }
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
        lock(&cache.children).insert(base.to_string(), found.clone());
        Ok(found)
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
                for candidate in v6_candidates(&dns::ptr_name(ip)) {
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
        let key = (zone.id.clone(), types.to_string());
        let rel = rel.to_ascii_lowercase();
        let index = lock(&cache.indexes).get(&key).cloned();
        let index = match index {
            Some(i) => i,
            None => {
                let built = self.build_index(zone, types).await?;
                lock(&cache.indexes).insert(key, built.clone());
                built
            }
        };
        match index {
            ZoneIndex::Loaded(map) => Ok(map.get(&rel).cloned().unwrap_or_default()),
            ZoneIndex::PerName => {
                let filter = if rel == "@" { zone.name.clone() } else { rel.clone() };
                let page = self
                    .zone_record_page(
                        zone,
                        &[
                            ("recordNameFilter", Some(filter)),
                            ("recordTypeFilter", Some(types.into())),
                        ],
                        None,
                    )
                    .await?;
                Ok(page
                    .0
                    .into_iter()
                    .filter(|rs| {
                        index_key(rs.get("name").and_then(Value::as_str).unwrap_or_default(), &zone.name) == rel
                    })
                    .collect())
            }
        }
    }

    async fn build_index(&self, zone: &ManagedZone, types: &str) -> Result<ZoneIndex, LookupError> {
        let mut map: HashMap<String, Vec<Value>> = HashMap::new();
        let mut start_from: Option<String> = None;
        for _ in 0..MAX_INDEX_PAGES {
            let (sets, next) = self
                .zone_record_page(zone, &[("recordTypeFilter", Some(types.into()))], start_from.take())
                .await?;
            for rs in sets {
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

    /// The live nameservers of the zone `name` belongs to (cached per zone cut
    /// of `name`'s parent, so all addresses in one network share a lookup).
    pub(super) async fn live_zone(&self, name: &str, cache: &LookupCache) -> Result<LiveZone, String> {
        let key = dns::parent_name(name);
        if let Some(found) = lock(&cache.live).get(&key) {
            return found.clone();
        }
        let result = async {
            let (zone, hosts) = dns::find_zone_cut(name).await?;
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
            Ok(LiveZone { zone, servers })
        }
        .await;
        lock(&cache.live).insert(key, result.clone());
        result
    }

    /// All addresses of a host from the system resolver, cached.
    pub(super) async fn host_addresses(&self, host: &str, cache: &LookupCache) -> Result<Vec<IpAddr>, String> {
        let key = dns::canonical_name(host);
        if let Some(found) = lock(&cache.addresses).get(&key) {
            return found.clone();
        }
        let result = dns::lookup_addresses(&key).await;
        lock(&cache.addresses).insert(key, result.clone());
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
