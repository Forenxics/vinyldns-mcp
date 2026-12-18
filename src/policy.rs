//! Local write policy (`VINYLDNS_MCP_POLICY_FILE`).
//!
//! The policy narrows what the server will plan and apply on top of VinylDNS's
//! own permissions: which zones may be written, which record types, TTL bounds
//! and the size of a batch change. It never widens access.
//!
//! Enforcement is built so that a plan cannot skip it:
//! - every `plan_*` tool gathers [`Facts`] about the change (the zones it can
//!   land in, record types, TTLs being set, batch size);
//! - [`Policy::approve`] checks them and returns an [`Approved`] value, which is
//!   the only thing `store_plan` accepts. It matches every [`PlannedAction`]
//!   variant, so a new kind of write does not compile until the policy handles it;
//! - `apply` checks the stored facts again before anything is sent.
//!
//! See `docs/POLICY.md` for the file format and semantics.

use std::collections::BTreeSet;
use std::path::Path;

use serde::Deserialize;

use crate::pending::PlannedAction;

/// Record types VinylDNS can manage through the record set API.
pub const SUPPORTED_TYPES: &[&str] = &[
    "A", "AAAA", "CNAME", "DS", "MX", "NAPTR", "NS", "PTR", "SPF", "SRV", "SSHFP", "TXT",
];
/// Record types the batch change API accepts (a subset of [`SUPPORTED_TYPES`]).
pub const BATCH_TYPES: &[&str] = &["A", "AAAA", "CNAME", "MX", "NAPTR", "NS", "PTR", "SRV", "TXT"];
/// The server's own TTL floor; a policy minimum below it has no effect.
pub const MIN_TTL: i64 = 30;

// ---------------------------------------------------------------------------
// File format
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    zones: ZonesSection,
    #[serde(default)]
    records: RecordsSection,
    #[serde(default)]
    changes: ChangesSection,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ZonesSection {
    writable: Option<Vec<String>>,
    #[serde(default)]
    read_only: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordsSection {
    allowed_types: Option<Vec<String>>,
    min_ttl: Option<i64>,
    max_ttl: Option<i64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangesSection {
    max_per_confirmation: Option<usize>,
}

// ---------------------------------------------------------------------------
// Parsed policy
// ---------------------------------------------------------------------------

/// A zone pattern: an exact zone name, or `*.suffix` for zones strictly below it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZonePattern {
    Exact(String),
    Below(String),
}

impl ZonePattern {
    fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        let (below, name) = match s.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, s),
        };
        if !name.is_ascii() {
            return Err(format!(
                "invalid zone pattern '{raw}': VinylDNS zone names are ASCII; write internationalized names in punycode (xn--...)"
            ));
        }
        let labels_ok = name.trim_end_matches('.').split('.').all(|l| {
            !l.is_empty() && !l.contains('*') && !l.contains(|c: char| c.is_ascii_whitespace() || c.is_ascii_control())
        });
        if name.is_empty() || name == "." || !labels_ok {
            return Err(format!(
                "invalid zone pattern '{raw}': use a zone name such as example.com. or *.example.com."
            ));
        }
        let name = normalize(name);
        Ok(if below { Self::Below(name) } else { Self::Exact(name) })
    }

    fn matches(&self, zone: &str) -> bool {
        match self {
            Self::Exact(n) => zone == n,
            Self::Below(n) => {
                zone.len() > n.len() && zone.ends_with(n.as_str()) && zone[..zone.len() - n.len()].ends_with('.')
            }
        }
    }
}

impl std::fmt::Display for ZonePattern {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exact(n) => write!(f, "{n}"),
            Self::Below(n) => write!(f, "*.{n}"),
        }
    }
}

/// Lower-cases a zone name and gives it a trailing dot.
pub fn normalize(name: &str) -> String {
    format!("{}.", name.trim().trim_end_matches('.').to_ascii_lowercase())
}

/// The active write policy. `Policy::default()` has no rules.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    writable: Option<Vec<ZonePattern>>,
    read_only: Vec<ZonePattern>,
    allowed_types: Option<BTreeSet<String>>,
    min_ttl: Option<i64>,
    max_ttl: Option<i64>,
    max_changes: Option<usize>,
}

impl Policy {
    /// Reads and validates a policy file.
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Parses and validates policy TOML.
    pub fn parse(text: &str) -> Result<Self, String> {
        let file: PolicyFile = toml::from_str(text).map_err(|e| e.to_string())?;
        let patterns = |list: &[String]| {
            list.iter()
                .map(|p| ZonePattern::parse(p))
                .collect::<Result<Vec<_>, _>>()
        };

        let writable = file.zones.writable.as_deref().map(patterns).transpose()?;
        let read_only = patterns(&file.zones.read_only)?;

        let allowed_types = match file.records.allowed_types {
            None => None,
            Some(list) => {
                let mut set = BTreeSet::new();
                for t in list {
                    let t = t.trim().to_ascii_uppercase();
                    if !SUPPORTED_TYPES.contains(&t.as_str()) {
                        return Err(format!(
                            "records.allowed_types: unknown record type '{t}'; supported: {}",
                            SUPPORTED_TYPES.join(", ")
                        ));
                    }
                    set.insert(t);
                }
                Some(set)
            }
        };

        let ttl = |name: &str, v: Option<i64>| -> Result<Option<i64>, String> {
            match v {
                Some(n) if n < MIN_TTL => Err(format!(
                    "records.{name} = {n} is below the server's own minimum TTL of {MIN_TTL}, so it would have no effect"
                )),
                Some(n) if n > i64::from(i32::MAX) => {
                    Err(format!("records.{name} = {n} is larger than VinylDNS allows"))
                }
                other => Ok(other),
            }
        };
        let min_ttl = ttl("min_ttl", file.records.min_ttl)?;
        let max_ttl = ttl("max_ttl", file.records.max_ttl)?;
        if let (Some(lo), Some(hi)) = (min_ttl, max_ttl)
            && lo > hi
        {
            return Err(format!("records.min_ttl ({lo}) is greater than records.max_ttl ({hi})"));
        }
        if file.changes.max_per_confirmation == Some(0) {
            return Err("changes.max_per_confirmation must be at least 1".into());
        }

        Ok(Self {
            writable,
            read_only,
            allowed_types,
            min_ttl,
            max_ttl,
            max_changes: file.changes.max_per_confirmation,
        })
    }

    /// True when the policy has no rules at all.
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// True when zone rules exist, so plan tools must find out which zones a change lands in.
    pub fn has_zone_rules(&self) -> bool {
        self.writable.is_some() || !self.read_only.is_empty()
    }

    /// True when TTL bounds exist.
    pub fn has_ttl_bounds(&self) -> bool {
        self.min_ttl.is_some() || self.max_ttl.is_some()
    }

    /// Allowed types that the batch change API cannot use, for a startup warning.
    pub fn types_unusable_in_batches(&self) -> Vec<String> {
        self.allowed_types
            .iter()
            .flatten()
            .filter(|t| !BATCH_TYPES.contains(&t.as_str()))
            .cloned()
            .collect()
    }

    /// Checks one zone name against the zone rules.
    pub fn check_zone(&self, zone: &str) -> Result<(), String> {
        if !self.has_zone_rules() {
            return Ok(());
        }
        let zone = zone.trim();
        if zone.is_empty() || zone == "?" || zone == "." {
            return Err("policy: the zone's name could not be determined, so the change is refused".into());
        }
        let zone = normalize(zone);
        if let Some(p) = self.read_only.iter().find(|p| p.matches(&zone)) {
            return Err(format!(
                "policy: zone {zone} is read-only (matches read_only entry {p})"
            ));
        }
        if let Some(w) = &self.writable
            && !w.iter().any(|p| p.matches(&zone))
        {
            return Err(format!("policy: zone {zone} is not in the writable zone list"));
        }
        Ok(())
    }

    /// Checks gathered facts against every rule.
    pub fn check(&self, facts: &Facts) -> Result<(), String> {
        if let (Some(max), Some(n)) = (self.max_changes, facts.batch_size)
            && n > max
        {
            return Err(format!(
                "policy: this batch has {n} changes; the limit is {max} per confirmation (changes.max_per_confirmation)"
            ));
        }
        for c in &facts.changes {
            let ctx = |e: String| {
                if c.label.is_empty() {
                    e
                } else {
                    format!("{}: {e}", c.label)
                }
            };
            if self.has_zone_rules() {
                if c.zones.is_empty() {
                    return Err(ctx(
                        "policy: the zone this change lands in could not be determined".into()
                    ));
                }
                for z in &c.zones {
                    self.check_zone(z).map_err(ctx)?;
                }
            }
            if let (Some(_), Some(t)) = (&self.allowed_types, &c.record_type)
                && t.trim().is_empty()
            {
                return Err(ctx(
                    "policy: the record type could not be determined, so the change is refused".into(),
                ));
            }
            if let (Some(allowed), Some(t)) = (&self.allowed_types, &c.record_type)
                && !allowed.contains(&t.to_ascii_uppercase())
            {
                return Err(ctx(format!(
                    "policy: record type {t} is not allowed (allowed: {})",
                    allowed.iter().cloned().collect::<Vec<_>>().join(", ")
                )));
            }
            match c.ttl {
                TtlFact::Set(ttl) => {
                    if let Some(lo) = self.min_ttl
                        && ttl < lo
                    {
                        return Err(ctx(format!("policy: TTL {ttl} is below the minimum of {lo}")));
                    }
                    if let Some(hi) = self.max_ttl
                        && ttl > hi
                    {
                        return Err(ctx(format!("policy: TTL {ttl} is above the maximum of {hi}")));
                    }
                }
                TtlFact::Unspecified if self.has_ttl_bounds() => {
                    return Err(ctx(
                        "policy: set ttl explicitly; the policy has TTL bounds, and without a ttl VinylDNS uses the \
                         existing record set's TTL or its own default, which cannot be checked here"
                            .into(),
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Checks `facts` and ties the result to `action`. The only way to build an [`Approved`].
    pub fn approve(&self, action: PlannedAction, facts: Facts) -> Result<Approved, String> {
        self.verify(&action, &facts)?;
        Ok(Approved { action, facts })
    }

    /// The full check for an action and its facts: used when a plan is made
    /// ([`Policy::approve`]) and again before it is applied.
    pub fn verify(&self, action: &PlannedAction, facts: &Facts) -> Result<(), String> {
        // Every variant is listed so a new kind of write must decide here what it needs.
        let needs_facts = match action {
            PlannedAction::CreateRecordSet { .. }
            | PlannedAction::UpdateRecordSet { .. }
            | PlannedAction::DeleteRecordSet { .. }
            | PlannedAction::SubmitBatchChange { .. }
            | PlannedAction::ApproveBatchChange { .. }
            | PlannedAction::ConnectZone { .. }
            | PlannedAction::UpdateZone { .. }
            | PlannedAction::SyncZone { .. }
            | PlannedAction::DeleteZone { .. }
            | PlannedAction::AddZoneAclRule { .. }
            | PlannedAction::DeleteZoneAclRule { .. } => true,
            // These never change DNS: the batch is dropped without being applied.
            PlannedAction::CancelBatchChange { .. } | PlannedAction::RejectBatchChange { .. } => false,
        };
        if needs_facts && facts.changes.is_empty() {
            return Err(format!(
                "internal error: no policy facts were gathered for {}; refusing to plan it",
                action.kind()
            ));
        }
        self.check(facts)
    }

    /// A short description for the server instructions, or `None` without rules.
    pub fn summary(&self) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let join = |v: &[ZonePattern]| v.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
        let mut parts = Vec::new();
        if let Some(w) = &self.writable {
            parts.push(format!(
                "writes only to zones {}",
                if w.is_empty() { "(none)".into() } else { join(w) }
            ));
        }
        if !self.read_only.is_empty() {
            parts.push(format!("never to zones {}", join(&self.read_only)));
        }
        if let Some(t) = &self.allowed_types {
            parts.push(format!(
                "record types {}",
                t.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
        match (self.min_ttl, self.max_ttl) {
            (Some(lo), Some(hi)) => parts.push(format!("TTL {lo}..{hi} (always set ttl explicitly)")),
            (Some(lo), None) => parts.push(format!("TTL at least {lo} (always set ttl explicitly)")),
            (None, Some(hi)) => parts.push(format!("TTL at most {hi} (always set ttl explicitly)")),
            (None, None) => {}
        }
        if let Some(n) = self.max_changes {
            parts.push(format!("at most {n} changes per batch change"));
        }
        Some(format!(
            "A local policy limits writes: {}. Plans that break it are refused with a 'policy:' error.",
            parts.join("; ")
        ))
    }
}

// ---------------------------------------------------------------------------
// Facts and approvals
// ---------------------------------------------------------------------------

/// The TTL a change sets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtlFact {
    /// The change does not set a TTL (deletes, zone operations, unchanged TTL on update).
    NotSet,
    /// The change sets this TTL.
    Set(i64),
    /// A record is added without a TTL, so VinylDNS picks one.
    Unspecified,
}

/// What the policy needs to know about one change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeFacts {
    /// Shown before the error, e.g. "change 3 (www.example.com.)". May be empty.
    pub label: String,
    /// Every zone the change could land in; all of them must pass.
    pub zones: Vec<String>,
    pub record_type: Option<String>,
    pub ttl: TtlFact,
}

impl ChangeFacts {
    /// A change to a whole zone (connect, update, sync, delete, ACL).
    pub fn zone(zone_name: &str) -> Self {
        Self {
            label: String::new(),
            zones: vec![zone_name.to_string()],
            record_type: None,
            ttl: TtlFact::NotSet,
        }
    }
}

/// Everything the policy checks for one plan.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub changes: Vec<ChangeFacts>,
    /// Number of changes in a batch change; `None` for single operations.
    pub batch_size: Option<usize>,
}

impl Facts {
    pub fn single(change: ChangeFacts) -> Self {
        Self {
            changes: vec![change],
            batch_size: None,
        }
    }
}

/// A planned action that passed the policy. Only [`Policy::approve`] creates one.
#[derive(Debug)]
pub struct Approved {
    action: PlannedAction,
    facts: Facts,
}

impl Approved {
    pub fn into_parts(self) -> (PlannedAction, Facts) {
        (self.action, self.facts)
    }
}

// ---------------------------------------------------------------------------
// Reverse names for PTR inputs
// ---------------------------------------------------------------------------

/// What a batch PTR input name is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtrTarget {
    /// The /24 reverse zone name VinylDNS looks in, e.g. `2.0.192.in-addr.arpa.`.
    V4Base(String),
    /// The full 32-nibble reverse name, e.g. `1.0.0.0....ip6.arpa.`.
    V6Full(String),
}

/// Parses a batch PTR input (an IP address) the way VinylDNS does.
pub fn ptr_target(input: &str) -> Option<PtrTarget> {
    match input.trim().parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            Some(PtrTarget::V4Base(format!("{}.{}.{}.in-addr.arpa.", o[2], o[1], o[0])))
        }
        std::net::IpAddr::V6(v6) => {
            let hex: String = v6.octets().iter().map(|b| format!("{b:02x}")).collect();
            let nibbles: Vec<String> = hex.chars().rev().map(|c| c.to_string()).collect();
            Some(PtrTarget::V6Full(format!("{}.ip6.arpa.", nibbles.join("."))))
        }
    }
}

/// Every suffix of a reverse IPv6 name with 1 to 32 nibbles, longest first.
pub fn v6_candidates(full: &str) -> Vec<String> {
    let labels: Vec<&str> = full.trim_end_matches('.').split('.').collect();
    // 32 nibbles followed by "ip6" and "arpa".
    (0..32).map(|skip| format!("{}.", labels[skip..].join("."))).collect()
}

/// Every suffix of a forward name, longest first, as VinylDNS builds them.
pub fn forward_candidates(name: &str) -> Vec<String> {
    let n = normalize(name);
    let labels: Vec<&str> = n.trim_end_matches('.').split('.').collect();
    (0..labels.len())
        .map(|i| format!("{}.", labels[i..].join(".")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn change(zones: &[&str], t: Option<&str>, ttl: TtlFact) -> Facts {
        Facts::single(ChangeFacts {
            label: String::new(),
            zones: zones.iter().map(|z| z.to_string()).collect(),
            record_type: t.map(String::from),
            ttl,
        })
    }

    #[test]
    fn empty_policy_allows_everything() {
        let p = Policy::parse("").unwrap();
        assert!(p.is_empty() && p.summary().is_none());
        p.check(&change(&[], Some("SSHFP"), TtlFact::Unspecified)).unwrap();
    }

    #[test]
    fn zone_patterns() {
        let exact = ZonePattern::parse("Example.COM").unwrap();
        assert!(exact.matches("example.com."));
        assert!(!exact.matches("a.example.com."));
        let below = ZonePattern::parse("*.example.com.").unwrap();
        assert!(below.matches("a.example.com."));
        assert!(below.matches("b.a.example.com."));
        assert!(!below.matches("example.com."));
        assert!(!below.matches("badexample.com."));
        assert!(ZonePattern::parse("192/30.1.0.192.in-addr.arpa.").is_ok());
        for bad in [
            "",
            "*.",
            "a.*.com",
            "*example.com",
            "a b.com",
            ".example.com",
            "a..com",
            "bücher.example",
        ] {
            assert!(ZonePattern::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn read_only_wins_over_writable() {
        let p = Policy::parse(
            r#"[zones]
               writable = ["*.example.com.", "example.com."]
               read_only = ["prod.example.com"]"#,
        )
        .unwrap();
        p.check_zone("example.com.").unwrap();
        p.check_zone("dev.example.com").unwrap();
        assert!(p.check_zone("prod.example.com.").unwrap_err().contains("read-only"));
        assert!(p.check_zone("other.org.").unwrap_err().contains("not in the writable"));
        assert!(p.check_zone("").unwrap_err().contains("could not be determined"));
        assert!(p.check_zone("?").is_err());
    }

    #[test]
    fn every_candidate_zone_must_pass() {
        let p = Policy::parse("[zones]\nread_only = [\"0/25.2.0.192.in-addr.arpa.\"]").unwrap();
        let f = change(
            &["2.0.192.in-addr.arpa.", "0/25.2.0.192.in-addr.arpa."],
            Some("PTR"),
            TtlFact::Set(300),
        );
        assert!(p.check(&f).unwrap_err().contains("read-only"));
        assert!(p.check(&change(&[], Some("A"), TtlFact::NotSet)).is_err());
    }

    #[test]
    fn types_and_ttls() {
        let p = Policy::parse(
            r#"[records]
               allowed_types = ["a", "TXT"]
               min_ttl = 300
               max_ttl = 3600"#,
        )
        .unwrap();
        p.check(&change(&[], Some("A"), TtlFact::Set(300))).unwrap();
        p.check(&change(&[], Some("txt"), TtlFact::NotSet)).unwrap();
        assert!(
            p.check(&change(&[], Some("CNAME"), TtlFact::Set(300)))
                .unwrap_err()
                .contains("not allowed")
        );
        assert!(
            p.check(&change(&[], Some("A"), TtlFact::Set(299)))
                .unwrap_err()
                .contains("below")
        );
        assert!(
            p.check(&change(&[], Some("A"), TtlFact::Set(3601)))
                .unwrap_err()
                .contains("above")
        );
        assert!(
            p.check(&change(&[], Some("A"), TtlFact::Unspecified))
                .unwrap_err()
                .contains("explicitly")
        );
    }

    #[test]
    fn batch_size_limit() {
        let p = Policy::parse("[changes]\nmax_per_confirmation = 2").unwrap();
        let mut f = Facts {
            changes: vec![],
            batch_size: Some(3),
        };
        assert!(p.check(&f).unwrap_err().contains("limit is 2"));
        f.batch_size = Some(2);
        p.check(&f).unwrap();
    }

    #[test]
    fn invalid_files_are_rejected() {
        for (text, needle) in [
            ("[zone]\nwritable=[]", "unknown field"),
            ("[records]\nallowed_types=[\"SOA\"]", "unknown record type"),
            ("[records]\nmin_ttl=10", "below the server's own minimum"),
            ("[records]\nmax_ttl=0", "below the server's own minimum"),
            ("[records]\nmin_ttl=600\nmax_ttl=300", "greater than"),
            ("[records]\nmax_ttl=99999999999", "larger than"),
            ("[changes]\nmax_per_confirmation=0", "at least 1"),
            ("[zones]\nread_only=[\"*\"]", "invalid zone pattern"),
            ("not toml", ""),
        ] {
            let e = Policy::parse(text).unwrap_err();
            assert!(e.contains(needle), "{text}: {e}");
        }
    }

    #[test]
    fn approval_requires_facts_for_writes() {
        let p = Policy::default();
        let e = p
            .approve(PlannedAction::SyncZone { zone_id: "z".into() }, Facts::default())
            .unwrap_err();
        assert!(e.contains("internal error"));
        // The same rule holds when a stored plan is applied.
        assert!(
            p.verify(&PlannedAction::SyncZone { zone_id: "z".into() }, &Facts::default())
                .is_err()
        );
        let strict = Policy::parse("[records]\nallowed_types = [\"A\"]").unwrap();
        let f = change(&[], Some(""), TtlFact::NotSet);
        assert!(strict.check(&f).unwrap_err().contains("could not be determined"));
        p.approve(
            PlannedAction::CancelBatchChange {
                batch_change_id: "b".into(),
            },
            Facts::default(),
        )
        .unwrap();
    }

    #[test]
    fn ptr_names() {
        assert_eq!(
            ptr_target("192.0.2.10"),
            Some(PtrTarget::V4Base("2.0.192.in-addr.arpa.".into()))
        );
        let Some(PtrTarget::V6Full(full)) = ptr_target("2001:db8::1") else {
            panic!()
        };
        assert_eq!(
            full,
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
        );
        let c = v6_candidates(&full);
        assert_eq!(c.len(), 32);
        assert_eq!(c[0], full);
        assert_eq!(c[31], "2.ip6.arpa.");
        assert_eq!(c[24], "8.b.d.0.1.0.0.2.ip6.arpa.");
        assert!(ptr_target("www.example.com").is_none());
    }

    #[test]
    fn forward_names() {
        assert_eq!(
            forward_candidates("WWW.Example.com"),
            vec!["www.example.com.", "example.com.", "com."]
        );
    }

    #[test]
    fn summary_mentions_rules() {
        let p = Policy::parse(
            "[zones]\nwritable=[\"example.com.\"]\n[records]\nmin_ttl=300\n[changes]\nmax_per_confirmation=5",
        )
        .unwrap();
        let s = p.summary().unwrap();
        assert!(s.contains("example.com.") && s.contains("at least 300") && s.contains("at most 5"));
    }
}
