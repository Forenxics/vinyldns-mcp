//! In-memory store of planned (not yet applied) write operations.
//!
//! Every write goes through two steps: a `plan_*` tool validates the input,
//! looks up current state, and stores a [`PendingChange`] under a random
//! token; `confirm_change` later applies it. Tokens are single-use and expire.
//!
//! Every plan belongs to an [`Owner`]. Only its owner can see, confirm or
//! discard it; to anyone else it does not exist. On stdio there is one owner
//! ([`Owner::local`]), so this changes nothing there. A shared server (the
//! HTTP transport) gives each user, and each session, its own owner.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

use crate::policy::{Approved, Facts};

/// Upper bound on outstanding plans on stdio, so a looping client cannot grow memory without limit.
pub const MAX_PENDING: usize = 100;

/// Who a plan belongs to. The whole value is compared: a plan made in one
/// session cannot be used from another session of the same user.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Owner {
    pub principal: PrincipalId,
    /// The transport session the plan was made in, where there is one.
    pub session: Option<String>,
}

impl Owner {
    /// The single user of a stdio server.
    pub fn local() -> Self {
        Self {
            principal: PrincipalId::Local,
            session: None,
        }
    }
}

impl std::fmt::Debug for Owner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Session IDs are bearer values: never print them.
        f.debug_struct("Owner")
            .field("principal", &self.principal)
            .field("session", &self.session.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// The authenticated identity behind a request.
#[derive(Clone, PartialEq, Eq, Hash)]
pub enum PrincipalId {
    /// The user of a stdio server, whose keys come from the environment.
    Local,
    /// An HTTP caller, identified by a keyed hash of their VinylDNS key pair.
    Keys([u8; 32]),
}

impl std::fmt::Debug for PrincipalId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local => f.write_str("Local"),
            // A short prefix is enough to tell callers apart in logs.
            Self::Keys(fp) => write!(f, "Keys({})", hex::encode(&fp[..4])),
        }
    }
}

/// How many plans may be outstanding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingLimits {
    pub per_owner: usize,
    pub total: usize,
}

impl PendingLimits {
    /// stdio: one owner, the historical limit.
    pub const STDIO: Self = Self {
        per_owner: MAX_PENDING,
        total: MAX_PENDING,
    };
    /// A shared server: each user's plans, and everyone's together.
    pub const SHARED: Self = Self {
        per_owner: 20,
        total: 1000,
    };
}

/// The API call a confirmed change will make.
#[derive(Debug, Clone, PartialEq)]
pub enum PlannedAction {
    CreateRecordSet {
        zone_id: String,
        body: Value,
    },
    UpdateRecordSet {
        zone_id: String,
        record_set_id: String,
        body: Value,
    },
    DeleteRecordSet {
        zone_id: String,
        record_set_id: String,
    },
    SubmitBatchChange {
        body: Value,
        allow_manual_review: bool,
    },
    CancelBatchChange {
        batch_change_id: String,
    },
    ApproveBatchChange {
        batch_change_id: String,
        body: Value,
    },
    RejectBatchChange {
        batch_change_id: String,
        body: Value,
    },
    ConnectZone {
        body: Value,
    },
    UpdateZone {
        zone_id: String,
        body: Value,
    },
    SyncZone {
        zone_id: String,
    },
    DeleteZone {
        zone_id: String,
    },
    AddZoneAclRule {
        zone_id: String,
        body: Value,
    },
    DeleteZoneAclRule {
        zone_id: String,
        body: Value,
    },
}

impl PlannedAction {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::CreateRecordSet { .. } => "create_record_set",
            Self::UpdateRecordSet { .. } => "update_record_set",
            Self::DeleteRecordSet { .. } => "delete_record_set",
            Self::SubmitBatchChange { .. } => "submit_batch_change",
            Self::CancelBatchChange { .. } => "cancel_batch_change",
            Self::ApproveBatchChange { .. } => "approve_batch_change",
            Self::RejectBatchChange { .. } => "reject_batch_change",
            Self::ConnectZone { .. } => "connect_zone",
            Self::UpdateZone { .. } => "update_zone",
            Self::SyncZone { .. } => "sync_zone",
            Self::DeleteZone { .. } => "delete_zone",
            Self::AddZoneAclRule { .. } => "add_zone_acl_rule",
            Self::DeleteZoneAclRule { .. } => "delete_zone_acl_rule",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PendingChange {
    pub token: String,
    pub action: PlannedAction,
    /// One-line human-readable description shown in confirmations.
    pub summary: String,
    /// Structured preview (request body, current state, diff, warnings).
    pub preview: Value,
    /// What the policy checked at plan time; checked again before applying.
    pub facts: Facts,
    pub created: Instant,
    pub owner: Owner,
}

/// Serializable view of a pending change for `list_pending_changes`.
#[derive(Debug, Serialize)]
pub struct PendingSummary {
    pub token: String,
    pub kind: &'static str,
    pub summary: String,
    pub expires_in_seconds: u64,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PendingError {
    #[error("no pending change with token '{0}' (it may have been applied, discarded, or never existed)")]
    NotFound(String),
    #[error("pending change '{0}' expired; plan it again")]
    Expired(String),
    #[error("too many pending changes ({0}); confirm or discard some first")]
    Full(usize),
}

#[derive(Debug)]
pub struct PendingStore {
    ttl: Duration,
    limits: PendingLimits,
    inner: Mutex<HashMap<String, PendingChange>>,
}

impl PendingStore {
    /// A store with the stdio limits.
    pub fn new(ttl: Duration) -> Self {
        Self::with_limits(ttl, PendingLimits::STDIO)
    }

    pub fn with_limits(ttl: Duration, limits: PendingLimits) -> Self {
        Self {
            ttl,
            limits,
            inner: Mutex::new(HashMap::new()),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, PendingChange>> {
        // A panic while holding this lock cannot leave the map half-updated,
        // so recovering from poisoning is safe.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn is_expired(&self, change: &PendingChange, now: Instant) -> bool {
        now.saturating_duration_since(change.created) >= self.ttl
    }

    /// Stores a new plan for `owner` and returns it (including its token).
    pub fn insert(
        &self,
        owner: &Owner,
        approved: Approved,
        summary: String,
        preview: Value,
    ) -> Result<PendingChange, PendingError> {
        let (action, facts) = approved.into_parts();
        let now = Instant::now();
        let mut map = self.lock();
        map.retain(|_, c| !self.is_expired(c, now));
        if map.values().filter(|c| c.owner == *owner).count() >= self.limits.per_owner {
            return Err(PendingError::Full(self.limits.per_owner));
        }
        if map.len() >= self.limits.total {
            return Err(PendingError::Full(self.limits.total));
        }
        let change = PendingChange {
            token: uuid::Uuid::new_v4().to_string(),
            action,
            summary,
            preview,
            facts,
            created: now,
            owner: owner.clone(),
        };
        map.insert(change.token.clone(), change.clone());
        Ok(change)
    }

    /// Returns a copy of one of `owner`'s live plans without consuming it.
    /// Another owner's plan is reported exactly like a missing one.
    pub fn peek(&self, owner: &Owner, token: &str) -> Result<PendingChange, PendingError> {
        let map = self.lock();
        let change = map
            .get(token)
            .filter(|c| c.owner == *owner)
            .ok_or_else(|| PendingError::NotFound(token.into()))?;
        if self.is_expired(change, Instant::now()) {
            return Err(PendingError::Expired(token.into()));
        }
        Ok(change.clone())
    }

    /// Removes and returns one of `owner`'s live plans. Each token can be
    /// taken only once. Another owner's plan stays pending.
    pub fn take(&self, owner: &Owner, token: &str) -> Result<PendingChange, PendingError> {
        let mut map = self.lock();
        if map.get(token).is_none_or(|c| c.owner != *owner) {
            return Err(PendingError::NotFound(token.into()));
        }
        let change = map.remove(token).ok_or_else(|| PendingError::NotFound(token.into()))?;
        if self.is_expired(&change, Instant::now()) {
            return Err(PendingError::Expired(token.into()));
        }
        Ok(change)
    }

    /// Discards one of `owner`'s plans; returns whether it existed.
    pub fn discard(&self, owner: &Owner, token: &str) -> bool {
        let mut map = self.lock();
        if map.get(token).is_some_and(|c| c.owner == *owner) {
            map.remove(token);
            true
        } else {
            false
        }
    }

    /// Drops every plan made in transport session `session`, when the
    /// session ends. Returns how many were dropped.
    pub fn purge_session(&self, session: &str) -> usize {
        let mut map = self.lock();
        let before = map.len();
        map.retain(|_, c| c.owner.session.as_deref() != Some(session));
        before - map.len()
    }

    /// `owner`'s live plans, longest remaining first.
    pub fn list(&self, owner: &Owner) -> Vec<PendingSummary> {
        let now = Instant::now();
        let mut map = self.lock();
        map.retain(|_, c| !self.is_expired(c, now));
        let mut out: Vec<_> = map
            .values()
            .filter(|c| c.owner == *owner)
            .map(|c| PendingSummary {
                token: c.token.clone(),
                kind: c.action.kind(),
                summary: c.summary.clone(),
                expires_in_seconds: self
                    .ttl
                    .saturating_sub(now.saturating_duration_since(c.created))
                    .as_secs(),
            })
            .collect();
        out.sort_by_key(|s| std::cmp::Reverse(s.expires_in_seconds));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Policy;
    use serde_json::json;

    fn action() -> PlannedAction {
        PlannedAction::CancelBatchChange {
            batch_change_id: "b1".into(),
        }
    }

    fn approved() -> Approved {
        Policy::default().approve(action(), Facts::default()).unwrap()
    }

    fn me() -> Owner {
        Owner::local()
    }

    fn user(n: u8, session: Option<&str>) -> Owner {
        Owner {
            principal: PrincipalId::Keys([n; 32]),
            session: session.map(str::to_string),
        }
    }

    #[test]
    fn tokens_are_single_use() {
        let store = PendingStore::new(Duration::from_secs(60));
        let c = store.insert(&me(), approved(), "cancel b1".into(), json!({})).unwrap();
        assert_eq!(store.peek(&me(), &c.token).unwrap().action, action());
        assert_eq!(store.take(&me(), &c.token).unwrap().summary, "cancel b1");
        assert_eq!(
            store.take(&me(), &c.token).unwrap_err(),
            PendingError::NotFound(c.token.clone())
        );
    }

    #[test]
    fn expired_plans_cannot_be_applied() {
        let store = PendingStore::new(Duration::ZERO);
        let c = store.insert(&me(), approved(), "x".into(), json!({})).unwrap();
        assert_eq!(
            store.peek(&me(), &c.token).unwrap_err(),
            PendingError::Expired(c.token.clone())
        );
        assert_eq!(
            store.take(&me(), &c.token).unwrap_err(),
            PendingError::Expired(c.token.clone())
        );
        assert!(store.list(&me()).is_empty());
    }

    #[test]
    fn discard_and_list() {
        let store = PendingStore::new(Duration::from_secs(60));
        let a = store.insert(&me(), approved(), "a".into(), json!({})).unwrap();
        let _b = store.insert(&me(), approved(), "b".into(), json!({})).unwrap();
        assert_eq!(store.list(&me()).len(), 2);
        assert!(store.discard(&me(), &a.token));
        assert!(!store.discard(&me(), &a.token));
        assert_eq!(store.list(&me()).len(), 1);
    }

    #[test]
    fn store_is_bounded() {
        let store = PendingStore::new(Duration::from_secs(60));
        for _ in 0..MAX_PENDING {
            store.insert(&me(), approved(), "x".into(), json!({})).unwrap();
        }
        assert_eq!(
            store.insert(&me(), approved(), "x".into(), json!({})).unwrap_err(),
            PendingError::Full(MAX_PENDING)
        );
    }

    #[test]
    fn other_owners_cannot_see_confirm_or_discard_a_plan() {
        let store = PendingStore::with_limits(Duration::from_secs(60), PendingLimits::SHARED);
        let alice = user(1, Some("s1"));
        let c = store.insert(&alice, approved(), "a".into(), json!({})).unwrap();
        let not_found = PendingError::NotFound(c.token.clone());
        for other in [user(2, Some("s1")), user(1, Some("s2")), user(1, None), Owner::local()] {
            assert_eq!(store.peek(&other, &c.token).unwrap_err(), not_found, "{other:?}");
            assert_eq!(store.take(&other, &c.token).unwrap_err(), not_found, "{other:?}");
            assert!(!store.discard(&other, &c.token), "{other:?}");
            assert!(store.list(&other).is_empty(), "{other:?}");
        }
        // Still pending for its owner.
        assert_eq!(store.take(&alice, &c.token).unwrap().summary, "a");
    }

    #[test]
    fn closing_a_session_purges_only_its_plans() {
        let store = PendingStore::with_limits(Duration::from_secs(60), PendingLimits::SHARED);
        let a = store
            .insert(&user(1, Some("s1")), approved(), "a".into(), json!({}))
            .unwrap();
        let b = store
            .insert(&user(1, Some("s1")), approved(), "b".into(), json!({}))
            .unwrap();
        let c = store
            .insert(&user(1, Some("s2")), approved(), "c".into(), json!({}))
            .unwrap();
        let d = store.insert(&user(1, None), approved(), "d".into(), json!({})).unwrap();
        assert_eq!(store.purge_session("s1"), 2);
        assert!(store.peek(&user(1, Some("s1")), &a.token).is_err());
        assert!(store.peek(&user(1, Some("s1")), &b.token).is_err());
        assert!(store.peek(&user(1, Some("s2")), &c.token).is_ok());
        assert!(store.peek(&user(1, None), &d.token).is_ok());
        assert_eq!(store.purge_session("s1"), 0);
    }

    #[test]
    fn shared_limits_apply_per_owner_and_in_total() {
        let limits = PendingLimits { per_owner: 2, total: 3 };
        let store = PendingStore::with_limits(Duration::from_secs(60), limits);
        let (a, b, c) = (user(1, None), user(2, None), user(3, None));
        store.insert(&a, approved(), "x".into(), json!({})).unwrap();
        store.insert(&a, approved(), "x".into(), json!({})).unwrap();
        assert_eq!(
            store.insert(&a, approved(), "x".into(), json!({})).unwrap_err(),
            PendingError::Full(2)
        );
        store.insert(&b, approved(), "x".into(), json!({})).unwrap();
        assert_eq!(
            store.insert(&c, approved(), "x".into(), json!({})).unwrap_err(),
            PendingError::Full(3)
        );
    }

    #[test]
    fn owner_debug_does_not_print_the_session_id() {
        let shown = format!("{:?}", user(1, Some("secret-session-id")));
        assert!(!shown.contains("secret-session-id"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    #[test]
    fn principal_debug_does_not_print_the_whole_fingerprint() {
        let shown = format!("{:?}", PrincipalId::Keys([0xab; 32]));
        assert_eq!(shown, "Keys(abababab)");
    }
}
