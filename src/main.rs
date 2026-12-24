use anyhow::Context;
use rmcp::{ServiceExt, transport::stdio};
use tracing_subscriber::EnvFilter;

use vinyldns_mcp::{
    client::VinylDnsClient,
    config::{Config, Transport},
    server::VinylDnsServer,
};

const HELP: &str = "\
vinyldns-mcp — Model Context Protocol server for the VinylDNS API

USAGE:
    vinyldns-mcp            Run the server (stdio by default; see VINYLDNS_MCP_TRANSPORT)
    vinyldns-mcp --help     Show this help
    vinyldns-mcp --version  Show the version

REQUIRED ENVIRONMENT:
    VINYLDNS_API_URL        Base URL of the VinylDNS API, e.g. https://vinyldns-api.example.com
    VINYLDNS_ACCESS_KEY     VinylDNS access key (stdio only)
    VINYLDNS_SECRET_KEY     VinylDNS secret key (stdio only)

OPTIONAL ENVIRONMENT:
    VINYLDNS_MCP_ENABLE_WRITES     true to enable the plan/confirm write tools (default false)
    VINYLDNS_MCP_ENABLE_ADMIN      true to also enable zone management and batch review tools
    VINYLDNS_MCP_CONFIRMATION      auto | elicit | token (default auto)
    VINYLDNS_MCP_PENDING_TTL_SECS  seconds a planned change stays confirmable (default 600)
    VINYLDNS_HTTP_TIMEOUT_SECS     API request timeout (default 30)
    VINYLDNS_MCP_DNS_NAMESERVERS   nameservers for the DNS cross-check (default: from NS records)
    VINYLDNS_MCP_DNS_TIMEOUT_SECS  timeout per DNS query (default 3)
    VINYLDNS_MCP_TOOLS             tools to register: names and/or groups all, read, write, admin, dns, wait
    VINYLDNS_MCP_POLICY_FILE       TOML file limiting writes by zone, record type, TTL and batch size
    VINYLDNS_MCP_DNS_ALLOWED_NETS  cidr[:port] list the DNS tools may query (enforced over HTTP only)
    VINYLDNS_MCP_LOG               log filter, logs go to stderr (default info; info,rmcp=warn over HTTP)
    VINYLDNS_MCP_TRANSPORT         stdio | http (default stdio)

HTTP TRANSPORT (VINYLDNS_MCP_TRANSPORT=http; each client sends its own keys in the
X-VinylDNS-Access-Key and X-VinylDNS-Secret-Key headers):
    VINYLDNS_MCP_HTTP_BIND                 listen address (default 127.0.0.1:8765)
    VINYLDNS_MCP_HTTP_TLS_CERT / _TLS_KEY  PEM files; required unless the bind address is loopback
    VINYLDNS_MCP_HTTP_ALLOWED_HOSTS        accepted Host values; required unless loopback
    VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS      accepted Origin values (default none: any Origin is refused)
    VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS  only these access keys may connect
    VINYLDNS_MCP_HTTP_TRUSTED_PROXIES      CIDRs whose X-Forwarded-For is trusted
    VINYLDNS_MCP_HTTP_AUTH                 keys (the only mode)
    VINYLDNS_MCP_HTTP_MAX_BODY_BYTES       request body limit (default and maximum 1048576)
    VINYLDNS_MCP_HTTP_MAX_SESSIONS         sessions in total, 10 per user (default 100)
    VINYLDNS_MCP_HTTP_SESSION_IDLE_SECS    idle session timeout (default 900)
    VINYLDNS_MCP_HTTP_RATE_LIMIT           requests per second per user (default 20)
    VINYLDNS_MCP_HTTP_AUTH_CACHE_SECS      how long accepted keys are trusted (default 60; 0 = always ask)
    VINYLDNS_MCP_HTTP_MAX_PENDING          planned changes in total, 20 per user (default 1000)
    VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS   true to let callers name nameservers (default false)
    VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION  unsafe: allow token confirmation with writes

Documentation: docs/CONFIGURATION.md and docs/TOOLS.md in the source repository.";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if let Some(arg) = std::env::args().nth(1) {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("vinyldns-mcp {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!("{HELP}");
                return Ok(());
            }
            other => {
                eprintln!("error: unknown argument '{other}'; see vinyldns-mcp --help");
                std::process::exit(2);
            }
        }
    }

    // rmcp logs whole messages at trace level, which can include TSIG keys;
    // a shared server keeps it quiet unless VINYLDNS_MCP_LOG says otherwise.
    let http_mode = std::env::var("VINYLDNS_MCP_TRANSPORT").is_ok_and(|t| t.trim().eq_ignore_ascii_case("http"));
    let default_filter = if http_mode { "info,rmcp=warn" } else { "info" };
    // stdout carries the MCP protocol on stdio, so all logging goes to stderr.
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_env("VINYLDNS_MCP_LOG").unwrap_or_else(|_| EnvFilter::new(default_filter)))
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .init();

    let config = Config::from_env().context("invalid configuration (see docs/CONFIGURATION.md)")?;
    if config.transport == Transport::Http {
        return vinyldns_mcp::http::serve(config).await;
    }
    if config.is_insecure_remote() {
        tracing::warn!(url = %config.api_url, "VINYLDNS_API_URL uses plain http to a non-local host; requests are signed but not encrypted");
    }
    tracing::info!(
        url = %config.api_url,
        writes_enabled = config.enable_writes,
        admin_enabled = config.enable_admin,
        confirmation = ?config.confirmation,
        "starting vinyldns-mcp {}",
        env!("CARGO_PKG_VERSION")
    );

    let client = VinylDnsClient::new(&config).context("failed to build HTTP client")?;
    let server = VinylDnsServer::new(&config, client).map_err(anyhow::Error::msg)?;
    let service = server.serve(stdio()).await.context("MCP handshake failed")?;
    service.waiting().await?;
    Ok(())
}
