//! MCP sessions over HTTP: each session belongs to the principal that
//! created it (design §2.3), with caps on sessions in total and per
//! principal.
//!
//! The binding is made inside [`BoundedSessionManager::create_session`], in
//! the same step that creates the session, so there is no moment when a
//! session exists without an owner. The gate passes the principal in through
//! a task-local ([`GateContext`]); rmcp calls `create_session` from the task
//! that handles the request.

use std::cell::Cell;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use futures_util::Stream;
use rmcp::model::{ClientJsonRpcMessage, ServerJsonRpcMessage};
use rmcp::transport::common::server_side_http::ServerSseMessage;
use rmcp::transport::streamable_http_server::SessionId;
use rmcp::transport::streamable_http_server::session::SessionManager;
use rmcp::transport::streamable_http_server::session::local::{LocalSessionManager, LocalSessionManagerError};

use crate::pending::{PendingStore, PrincipalId};

/// Sessions one principal may hold at once.
pub const SESSIONS_PER_PRINCIPAL: usize = 10;

/// What the gate tells the session manager about the current request.
pub struct GateContext {
    pub principal: PrincipalId,
    /// Set by the manager when it refused a session because a cap was hit,
    /// so the gate can answer 503 instead of rmcp's 500.
    pub sessions_full: Cell<bool>,
}

tokio::task_local! {
    pub static GATE: GateContext;
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Which principal owns each live session.
#[derive(Debug)]
pub struct SessionRegistry {
    max_total: usize,
    per_principal: usize,
    owners: Mutex<HashMap<SessionId, PrincipalId>>,
}

impl SessionRegistry {
    pub fn new(max_total: usize) -> Self {
        Self {
            max_total,
            per_principal: SESSIONS_PER_PRINCIPAL.min(max_total),
            owners: Mutex::default(),
        }
    }

    /// The owner of a live session.
    pub fn owner(&self, id: &str) -> Option<PrincipalId> {
        lock(&self.owners).get(id).cloned()
    }

    /// Whether `principal` may open another session now.
    pub fn has_room(&self, principal: &PrincipalId) -> bool {
        let owners = lock(&self.owners);
        owners.len() < self.max_total && owners.values().filter(|p| *p == principal).count() < self.per_principal
    }

    /// Records a new session; false if a cap is reached.
    fn bind(&self, id: SessionId, principal: PrincipalId) -> bool {
        let mut owners = lock(&self.owners);
        if owners.len() >= self.max_total || owners.values().filter(|p| **p == principal).count() >= self.per_principal
        {
            return false;
        }
        owners.insert(id, principal);
        true
    }

    fn unbind(&self, id: &SessionId) {
        lock(&self.owners).remove(id);
    }

    pub fn len(&self) -> usize {
        lock(&self.owners).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BoundedError {
    #[error("session limit reached")]
    Full,
    #[error("session requested outside an authenticated request")]
    NoPrincipal,
    #[error(transparent)]
    Inner(#[from] LocalSessionManagerError),
}

/// rmcp's in-memory session manager, plus ownership, caps and plan clean-up.
pub struct BoundedSessionManager {
    inner: LocalSessionManager,
    registry: Arc<SessionRegistry>,
    pending: Arc<PendingStore>,
}

impl BoundedSessionManager {
    pub fn new(inner: LocalSessionManager, registry: Arc<SessionRegistry>, pending: Arc<PendingStore>) -> Self {
        Self {
            inner,
            registry,
            pending,
        }
    }
}

impl SessionManager for BoundedSessionManager {
    type Error = BoundedError;
    type Transport = <LocalSessionManager as SessionManager>::Transport;

    async fn create_session(&self) -> Result<(SessionId, Self::Transport), Self::Error> {
        let principal = GATE
            .try_with(|g| g.principal.clone())
            .map_err(|_| BoundedError::NoPrincipal)?;
        if !self.registry.has_room(&principal) {
            let _ = GATE.try_with(|g| g.sessions_full.set(true));
            return Err(BoundedError::Full);
        }
        let (id, transport) = self.inner.create_session().await?;
        if !self.registry.bind(id.clone(), principal) {
            // Lost a race for the last slot.
            let _ = self.inner.close_session(&id).await;
            let _ = GATE.try_with(|g| g.sessions_full.set(true));
            return Err(BoundedError::Full);
        }
        Ok((id, transport))
    }

    async fn initialize_session(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<ServerJsonRpcMessage, Self::Error> {
        Ok(self.inner.initialize_session(id, message).await?)
    }

    async fn has_session(&self, id: &SessionId) -> Result<bool, Self::Error> {
        Ok(self.inner.has_session(id).await?)
    }

    /// Runs on DELETE and whenever a session ends by itself (idle timeout,
    /// closed transport): the binding and the session's plans go with it.
    async fn close_session(&self, id: &SessionId) -> Result<(), Self::Error> {
        self.registry.unbind(id);
        let purged = self.pending.purge_session(id);
        if purged > 0 {
            tracing::debug!(plans = purged, "dropped the plans of a closed session");
        }
        Ok(self.inner.close_session(id).await?)
    }

    async fn create_stream(
        &self,
        id: &SessionId,
        message: ClientJsonRpcMessage,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + 'static, Self::Error> {
        Ok(self.inner.create_stream(id, message).await?)
    }

    async fn accept_message(&self, id: &SessionId, message: ClientJsonRpcMessage) -> Result<(), Self::Error> {
        Ok(self.inner.accept_message(id, message).await?)
    }

    async fn create_standalone_stream(
        &self,
        id: &SessionId,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + 'static, Self::Error> {
        Ok(self.inner.create_standalone_stream(id).await?)
    }

    async fn resume(
        &self,
        id: &SessionId,
        last_event_id: String,
    ) -> Result<impl Stream<Item = ServerSseMessage> + Send + 'static, Self::Error> {
        Ok(self.inner.resume(id, last_event_id).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn p(n: u8) -> PrincipalId {
        PrincipalId::Keys([n; 32])
    }

    fn manager(max: usize) -> (BoundedSessionManager, Arc<SessionRegistry>) {
        let registry = Arc::new(SessionRegistry::new(max));
        let pending = Arc::new(PendingStore::new(Duration::from_secs(60)));
        (
            BoundedSessionManager::new(LocalSessionManager::default(), registry.clone(), pending),
            registry,
        )
    }

    async fn create(m: &BoundedSessionManager, principal: PrincipalId) -> (Result<SessionId, BoundedError>, bool) {
        let ctx = GateContext {
            principal,
            sessions_full: Cell::new(false),
        };
        GATE.scope(ctx, async {
            let r = m.create_session().await.map(|(id, _)| id);
            (r, GATE.with(|g| g.sessions_full.get()))
        })
        .await
    }

    #[tokio::test]
    async fn sessions_are_bound_and_capped() {
        let (m, registry) = manager(12);
        let mut ids = Vec::new();
        for _ in 0..SESSIONS_PER_PRINCIPAL {
            let (id, full) = create(&m, p(1)).await;
            assert!(!full);
            ids.push(id.unwrap());
        }
        assert_eq!(registry.owner(&ids[0]), Some(p(1)));
        let (r, full) = create(&m, p(1)).await;
        assert!(matches!(r, Err(BoundedError::Full)) && full, "per-principal cap");
        create(&m, p(2)).await.0.unwrap();
        create(&m, p(2)).await.0.unwrap();
        let (r, full) = create(&m, p(3)).await;
        assert!(matches!(r, Err(BoundedError::Full)) && full, "total cap");
        m.close_session(&ids[0]).await.unwrap();
        assert_eq!(registry.owner(&ids[0]), None);
        create(&m, p(3)).await.0.unwrap();
    }

    #[tokio::test]
    async fn no_session_without_a_principal() {
        let (m, registry) = manager(5);
        assert!(matches!(m.create_session().await, Err(BoundedError::NoPrincipal)));
        assert!(registry.is_empty());
    }
}
