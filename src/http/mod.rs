//! The streamable HTTP transport (task 22): many MCP clients, each sending its
//! own VinylDNS credentials. See `docs/design/http-transport/design-final.md`.
//!
//! - [`gate`]: routing, Host/Origin checks, authentication, rate limits and
//!   session ownership, in front of rmcp's streamable HTTP service.
//! - [`keys`]: keys-mode credentials, validation cache and failure limiter.
//! - [`limits`]: token buckets and permits.
//! - [`sessions`]: the session registry and capped session manager.
//! - [`handler`]: the per-caller MCP handler.

pub mod gate;
pub mod handler;
pub mod keys;
pub mod limits;
pub mod sessions;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls;
use tokio_util::sync::CancellationToken;

use crate::client::VinylDnsClient;
use crate::config::{Config, ConfirmationMode, HttpConfig, TlsFiles};
use crate::dns_policy::{AddressPolicy, Restricted};
use crate::pending::{PendingLimits, PendingStore};
use crate::server::VinylDnsServer;

use gate::{ConnectionCount, Gate};
use handler::{HttpServer, HttpState};
use keys::KeysResolver;
use sessions::{BoundedSessionManager, SessionRegistry};

/// Time allowed for a client to send its request headers (also bounds idle
/// HTTP/1.1 keep-alive connections) and to finish the TLS handshake.
pub const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// Largest HTTP/2 header list accepted.
pub const MAX_HEADER_LIST: u32 = 16 * 1024;
/// HTTP/2 keep-alive pings close dead connections.
pub const H2_PING: Duration = Duration::from_secs(30);
/// Open connections at once. A guard against connection floods.
pub const MAX_CONNECTIONS: usize = 1024;
/// How long shutdown waits for requests in progress.
pub const DRAIN: Duration = Duration::from_secs(10);
/// How long a new session has to send `initialize`.
pub const INIT_TIMEOUT: Duration = Duration::from_secs(60);
/// SSE keep-alive comments.
pub const SSE_KEEP_ALIVE: Duration = Duration::from_secs(15);

/// Everything the HTTP transport builds from the configuration, before it
/// listens. Separate from [`serve`] so tests can drive it.
pub struct Prepared {
    pub gate: Arc<Gate>,
    pub cancel: CancellationToken,
    pub http: HttpConfig,
}

/// Builds the gate and the rmcp service from `config` (HTTP mode).
pub fn prepare(config: &Config) -> anyhow::Result<Prepared> {
    let http = config.http.clone().context("HTTP settings are missing")?;
    // No keys configured: an unauthenticated client that refuses redirects.
    let client = VinylDnsClient::new(config).context("failed to build HTTP client")?;
    let pending = Arc::new(PendingStore::with_limits(
        config.pending_ttl,
        PendingLimits {
            per_owner: PendingLimits::SHARED.per_owner,
            total: http.max_pending,
        },
    ));
    let policy = AddressPolicy::Restricted(Restricted::for_server(
        http.dns_caller_targets,
        config.dns_allowed_nets.clone(),
        Some(http.bind.ip()),
    ));
    let template = VinylDnsServer::new(config, client.clone())
        .map_err(anyhow::Error::msg)?
        .with_pending_store(Arc::clone(&pending))
        .with_dns_policy(policy);
    if config.enable_writes && config.confirmation == ConfirmationMode::Auto {
        tracing::warn!(
            "VINYLDNS_MCP_CONFIRMATION=auto on a shared server: clients without elicitation confirm writes with a \
             tool call alone. Consider elicit."
        );
    }
    if config.enable_writes && config.confirmation == ConfirmationMode::Token {
        tracing::warn!("token confirmation is enabled over HTTP (VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION=unsafe)");
    }

    let resolver = Arc::new(KeysResolver::new(config, client.clone()));
    let state = Arc::new(HttpState::new(
        template,
        client.clone(),
        Arc::clone(&resolver),
        config.confirmation == ConfirmationMode::Elicit,
    ));
    let registry = Arc::new(SessionRegistry::new(http.max_sessions));
    let mut local = LocalSessionManager::default();
    local.session_config.keep_alive = Some(http.session_idle);
    local.session_config.init_timeout = Some(INIT_TIMEOUT);
    let manager = Arc::new(BoundedSessionManager::new(local, Arc::clone(&registry), pending));

    let cancel = CancellationToken::new();
    let rmcp_config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(http.allowed_hosts.clone())
        .with_allowed_origins(http.allowed_origins.clone())
        .enforce_origin_validation()
        .with_max_request_body_bytes(http.max_body_bytes)
        .with_sse_keep_alive(Some(SSE_KEEP_ALIVE))
        .with_cancellation_token(cancel.child_token());
    let mcp = StreamableHttpService::new(move || Ok(HttpServer::new(Arc::clone(&state))), manager, rmcp_config);
    let gate = Arc::new(Gate::new(&http, resolver, registry, mcp, client));
    Ok(Prepared { gate, cancel, http })
}

/// Runs the HTTP transport until SIGINT or SIGTERM.
pub async fn serve(config: Config) -> anyhow::Result<()> {
    harden();
    let Prepared { gate, cancel, http } = prepare(&config)?;
    let tls = http.tls.as_ref().map(load_tls).transpose()?;
    let listener = TcpListener::bind(http.bind)
        .await
        .with_context(|| format!("cannot listen on {}", http.bind))?;
    tracing::info!(
        bind = %http.bind,
        tls = tls.is_some(),
        url = %config.api_url,
        writes_enabled = config.enable_writes,
        admin_enabled = config.enable_admin,
        confirmation = ?config.confirmation,
        "vinyldns-mcp {} listening for MCP over HTTP at {}://{}/mcp",
        env!("CARGO_PKG_VERSION"),
        if tls.is_some() { "https" } else { "http" },
        http.bind,
    );
    run(listener, tls, gate, cancel, shutdown_signal()).await
}

/// Accepts connections until `shutdown` completes, then drains.
pub async fn run(
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    gate: Arc<Gate>,
    cancel: CancellationToken,
    shutdown: impl std::future::Future<Output = ()>,
) -> anyhow::Result<()> {
    let graceful = GracefulShutdown::new();
    let connections = Arc::new(ConnectionCount::default());
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_header_list_size(MAX_HEADER_LIST)
        .keep_alive_interval(Some(H2_PING))
        .keep_alive_timeout(Duration::from_secs(20));
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(a) => a,
                Err(e) => {
                    // Usually out of file descriptors; back off instead of spinning.
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let Some(guard) = connections.try_open(MAX_CONNECTIONS) else {
            tracing::warn!(%peer, "too many open connections; refusing one");
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let gate = Arc::clone(&gate);
        let service = service_fn(move |req| {
            let gate = Arc::clone(&gate);
            async move { Ok::<_, std::convert::Infallible>(gate.handle(req, peer).await) }
        });
        let builder = builder.clone();
        let watcher = graceful.watcher();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let result = match tls {
                None => {
                    let conn = builder.serve_connection(TokioIo::new(stream), service);
                    watcher.watch(conn.into_owned()).await
                }
                Some(acceptor) => match tokio::time::timeout(HEADER_TIMEOUT, acceptor.accept(stream)).await {
                    Ok(Ok(tls_stream)) => {
                        let conn = builder.serve_connection(TokioIo::new(tls_stream), service);
                        watcher.watch(conn.into_owned()).await
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(%peer, error = %e, "TLS handshake failed");
                        return;
                    }
                    Err(_) => {
                        tracing::debug!(%peer, "TLS handshake timed out");
                        return;
                    }
                },
            };
            if let Err(e) = result {
                tracing::debug!(%peer, error = %e, "connection ended with an error");
            }
        });
    }
    tracing::info!(
        "shutting down: closing sessions and waiting up to {}s for requests",
        DRAIN.as_secs()
    );
    drop(listener);
    cancel.cancel();
    if tokio::time::timeout(DRAIN, graceful.shutdown()).await.is_err() {
        tracing::warn!(
            "some connections were still open after {}s; closing them",
            DRAIN.as_secs()
        );
    }
    Ok(())
}

/// Completes on SIGINT (Ctrl-C) or, on Unix, SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "cannot listen for Ctrl-C");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::warn!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
}

/// Loads the certificate chain and key for in-process TLS (TLS 1.2+,
/// ALPN h2 and http/1.1).
pub fn load_tls(files: &TlsFiles) -> anyhow::Result<TlsAcceptor> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    warn_if_readable_by_others(&files.key);
    let certs = CertificateDer::pem_file_iter(&files.cert)
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
        .with_context(|| format!("cannot read the certificate chain {}", files.cert.display()))?;
    anyhow::ensure!(!certs.is_empty(), "{} holds no certificate", files.cert.display());
    let key = PrivateKeyDer::from_pem_file(&files.key)
        .with_context(|| format!("cannot read the private key {}", files.key.display()))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .context("TLS setup")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("the certificate and private key do not form a valid pair")?;
    server.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server)))
}

#[cfg(unix)]
fn warn_if_readable_by_others(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path)
        && meta.permissions().mode() & 0o077 != 0
    {
        tracing::warn!(
            path = %path.display(),
            "the TLS private key can be read by other users; restrict it with chmod 600"
        );
    }
}

#[cfg(not(unix))]
fn warn_if_readable_by_others(_path: &Path) {}

/// Keeps secrets out of core dumps: no core files and, on Linux, no ptrace
/// attach or `/proc/<pid>/mem` access by other processes of the same user.
pub fn harden() {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        let none = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        if let Err(e) = setrlimit(Resource::Core, none) {
            tracing::warn!(error = %e, "cannot disable core dumps");
        }
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        if let Err(e) = set_dumpable_behavior(DumpableBehavior::NotDumpable) {
            tracing::warn!(error = %e, "cannot mark the process non-dumpable");
        }
    }
}
