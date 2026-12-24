//! Runtime configuration, read from environment variables.
//!
//! See `docs/CONFIGURATION.md` for the full reference.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use url::Url;

use crate::dns_policy::{Cidr, NetRule};
use crate::policy::Policy;

/// Default address of the HTTP transport.
pub const DEFAULT_HTTP_BIND: &str = "127.0.0.1:8765";
/// Upper bound (and default) for `VINYLDNS_MCP_HTTP_MAX_BODY_BYTES`.
pub const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;

/// Every `VINYLDNS_MCP_HTTP_*` variable. Setting one in stdio mode is an error,
/// and an unknown one (a typo) is an error in either mode.
pub const HTTP_VARIABLES: &[&str] = &[
    "VINYLDNS_MCP_HTTP_AUTH",
    "VINYLDNS_MCP_HTTP_BIND",
    "VINYLDNS_MCP_HTTP_TLS_CERT",
    "VINYLDNS_MCP_HTTP_TLS_KEY",
    "VINYLDNS_MCP_HTTP_ALLOWED_HOSTS",
    "VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS",
    "VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS",
    "VINYLDNS_MCP_HTTP_TRUSTED_PROXIES",
    "VINYLDNS_MCP_HTTP_MAX_BODY_BYTES",
    "VINYLDNS_MCP_HTTP_MAX_SESSIONS",
    "VINYLDNS_MCP_HTTP_SESSION_IDLE_SECS",
    "VINYLDNS_MCP_HTTP_RATE_LIMIT",
    "VINYLDNS_MCP_HTTP_AUTH_CACHE_SECS",
    "VINYLDNS_MCP_HTTP_MAX_PENDING",
    "VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS",
    "VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION",
];

/// Whether `key` has the shape of a VinylDNS access key: 8 to 128 ASCII
/// letters and digits. (VinylDNS generates 20; the quickstart's has 11.)
pub fn valid_access_key(key: &str) -> bool {
    (8..=128).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// How MCP clients reach the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// One client, over stdin/stdout, with the keys from the environment.
    Stdio,
    /// Streamable HTTP for many clients, each sending its own keys.
    Http,
}

/// How HTTP callers authenticate. Only `keys` exists in v0.4.0; `oauth` is
/// reserved for a later release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpAuth {
    /// Each request carries the caller's VinylDNS access key and secret key.
    Keys,
}

/// PEM certificate chain and private key for in-process TLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// Settings of the HTTP transport (`VINYLDNS_MCP_HTTP_*`).
#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub auth: HttpAuth,
    pub bind: SocketAddr,
    /// Required unless `bind` is a loopback address.
    pub tls: Option<TlsFiles>,
    /// Accepted `Host` values (`host` or `host:port`).
    pub allowed_hosts: Vec<String>,
    /// Accepted `Origin` values; any other `Origin` gets 403.
    pub allowed_origins: Vec<String>,
    /// If set, only these access keys may connect.
    pub allowed_access_keys: Option<HashSet<String>>,
    /// Proxies whose `X-Forwarded-For` is trusted for the client address.
    pub trusted_proxies: Vec<Cidr>,
    pub max_body_bytes: usize,
    /// Sessions in total (each principal gets at most 10).
    pub max_sessions: usize,
    pub session_idle: Duration,
    /// Requests per second per principal (burst twice that).
    pub rate_limit: u32,
    /// How long a validated key pair is trusted before VinylDNS is asked
    /// again; zero means on every request.
    pub auth_cache: Duration,
    /// Planned changes in total (each owner gets at most 20).
    pub max_pending: usize,
    /// Whether callers may name their own nameservers in the DNS tools.
    pub dns_caller_targets: bool,
    /// `token` confirmation with writes enabled (`=unsafe`).
    pub allow_token_confirmation: bool,
}

/// How write operations are confirmed before they are sent to VinylDNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmationMode {
    /// Ask the human through MCP elicitation when the client supports it;
    /// otherwise rely on the client's own tool-call approval for `confirm_change`.
    Auto,
    /// Always require an elicitation answer. Clients without elicitation
    /// support cannot apply changes.
    Elicit,
    /// Never elicit; the `confirm_change` call itself is the confirmation.
    Token,
}

impl std::str::FromStr for ConfirmationMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "elicit" => Ok(Self::Elicit),
            "token" => Ok(Self::Token),
            other => Err(format!("expected one of auto, elicit, token; got '{other}'")),
        }
    }
}

#[derive(Clone)]
pub struct Config {
    /// Base URL of the VinylDNS API, e.g. `https://vinyldns.example.com:9443`.
    pub api_url: Url,
    pub transport: Transport,
    /// HTTP transport settings; `Some` exactly when `transport` is `Http`.
    pub http: Option<HttpConfig>,
    /// stdio only. In HTTP mode every request brings its own keys.
    pub access_key: Option<String>,
    /// stdio only.
    pub secret_key: Option<String>,
    /// Credential-scope region; VinylDNS does not check it.
    pub signing_region: String,
    /// Credential-scope service name; VinylDNS does not check it.
    pub signing_service: String,
    pub http_timeout: Duration,
    /// Write tools are only registered when this is true.
    pub enable_writes: bool,
    /// Zone management and batch review tools are only registered when this
    /// is true. Requires `enable_writes`.
    pub enable_admin: bool,
    pub confirmation: ConfirmationMode,
    /// How long a planned change stays confirmable.
    pub pending_ttl: Duration,
    /// Nameservers the DNS cross-check queries instead of discovering them
    /// from NS records (`ip`, `ip:port` or `host[:port]`).
    pub dns_nameservers: Vec<String>,
    /// Timeout for each DNS query made by the cross-check.
    pub dns_timeout: Duration,
    /// `VINYLDNS_MCP_TOOLS`: tool names and groups to register; `None` means all
    /// tools the write and admin settings allow.
    pub tools: Option<Vec<String>>,
    /// `VINYLDNS_MCP_POLICY_FILE`, if set.
    pub policy_file: Option<PathBuf>,
    /// The loaded write policy (no rules when no file is set).
    pub policy: Arc<Policy>,
    /// `VINYLDNS_MCP_DNS_ALLOWED_NETS`: accepted on stdio, enforced over HTTP.
    pub dns_allowed_nets: Vec<NetRule>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("api_url", &self.api_url.as_str())
            .field("transport", &self.transport)
            .field("http", &self.http)
            .field("access_key", &self.access_key)
            .field("secret_key", &self.secret_key.as_ref().map(|_| "<redacted>"))
            .field("signing_region", &self.signing_region)
            .field("signing_service", &self.signing_service)
            .field("http_timeout", &self.http_timeout)
            .field("enable_writes", &self.enable_writes)
            .field("enable_admin", &self.enable_admin)
            .field("confirmation", &self.confirmation)
            .field("pending_ttl", &self.pending_ttl)
            .field("dns_nameservers", &self.dns_nameservers)
            .field("dns_timeout", &self.dns_timeout)
            .field("tools", &self.tools)
            .field("policy_file", &self.policy_file)
            .field("policy", &self.policy)
            .field("dns_allowed_nets", &self.dns_allowed_nets)
            .finish()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("required environment variable {0} is not set")]
    Missing(&'static str),
    #[error("environment variable {name} is invalid: {reason}")]
    Invalid { name: &'static str, reason: String },
    #[error("unknown environment variable {0} (see docs/CONFIGURATION.md for the HTTP settings)")]
    Unknown(String),
}

impl Config {
    /// Reads configuration from the process environment. Also rejects
    /// unknown `VINYLDNS_MCP_HTTP_*` variables, which are most likely typos.
    pub fn from_env() -> Result<Self, ConfigError> {
        for (name, _) in std::env::vars_os() {
            let name = name.to_string_lossy();
            if name.starts_with("VINYLDNS_MCP_HTTP_") && !HTTP_VARIABLES.contains(&name.as_ref()) {
                return Err(ConfigError::Unknown(name.into_owned()));
            }
        }
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads configuration through `lookup`, which makes it testable without
    /// touching the process environment.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let get = |name: &str| lookup(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        // For settings that narrow access, a variable that is set but empty is a
        // mistake (e.g. a template that expanded to nothing), not "no restriction".
        let set_but_empty = |name: &'static str| -> Result<(), ConfigError> {
            match lookup(name) {
                Some(v) if v.trim().is_empty() => Err(ConfigError::Invalid {
                    name,
                    reason: "is set but empty; unset it to remove the restriction".into(),
                }),
                _ => Ok(()),
            }
        };
        let required = |name: &'static str| get(name).ok_or(ConfigError::Missing(name));

        let raw_url = required("VINYLDNS_API_URL")?;
        let api_url = Url::parse(&raw_url).map_err(|e| ConfigError::Invalid {
            name: "VINYLDNS_API_URL",
            reason: e.to_string(),
        })?;
        if !matches!(api_url.scheme(), "http" | "https") {
            return Err(ConfigError::Invalid {
                name: "VINYLDNS_API_URL",
                reason: "scheme must be http or https".into(),
            });
        }

        let parse_bool = |name: &'static str, default: bool| -> Result<bool, ConfigError> {
            match get(name) {
                None => Ok(default),
                Some(v) => match v.to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" | "on" => Ok(true),
                    "0" | "false" | "no" | "off" => Ok(false),
                    _ => Err(ConfigError::Invalid {
                        name,
                        reason: format!("expected true/false, got '{v}'"),
                    }),
                },
            }
        };
        let parse_secs = |name: &'static str, default: u64| -> Result<Duration, ConfigError> {
            match get(name) {
                None => Ok(Duration::from_secs(default)),
                Some(v) => match v.parse::<u64>() {
                    Ok(n) if n > 0 => Ok(Duration::from_secs(n)),
                    _ => Err(ConfigError::Invalid {
                        name,
                        reason: format!("expected a positive integer, got '{v}'"),
                    }),
                },
            }
        };

        let confirmation = match get("VINYLDNS_MCP_CONFIRMATION") {
            None => ConfirmationMode::Auto,
            Some(v) => v.parse().map_err(|reason| ConfigError::Invalid {
                name: "VINYLDNS_MCP_CONFIRMATION",
                reason,
            })?,
        };

        let enable_writes = parse_bool("VINYLDNS_MCP_ENABLE_WRITES", false)?;
        let enable_admin = parse_bool("VINYLDNS_MCP_ENABLE_ADMIN", false)?;
        if enable_admin && !enable_writes {
            return Err(ConfigError::Invalid {
                name: "VINYLDNS_MCP_ENABLE_ADMIN",
                reason: "admin tools also need VINYLDNS_MCP_ENABLE_WRITES=true".into(),
            });
        }

        set_but_empty("VINYLDNS_MCP_TOOLS")?;
        let tools = match get("VINYLDNS_MCP_TOOLS") {
            None => None,
            Some(v) => {
                let list: Vec<String> = v
                    .split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
                if list.is_empty() {
                    return Err(ConfigError::Invalid {
                        name: "VINYLDNS_MCP_TOOLS",
                        reason: format!("'{v}' names no tools"),
                    });
                }
                Some(list)
            }
        };

        set_but_empty("VINYLDNS_MCP_POLICY_FILE")?;
        let policy_file = get("VINYLDNS_MCP_POLICY_FILE").map(PathBuf::from);
        let policy = match &policy_file {
            None => Policy::default(),
            Some(path) => Policy::load(path).map_err(|reason| ConfigError::Invalid {
                name: "VINYLDNS_MCP_POLICY_FILE",
                reason,
            })?,
        };

        set_but_empty("VINYLDNS_MCP_DNS_ALLOWED_NETS")?;
        let dns_allowed_nets = match get("VINYLDNS_MCP_DNS_ALLOWED_NETS") {
            None => Vec::new(),
            Some(v) => non_empty_list("VINYLDNS_MCP_DNS_ALLOWED_NETS", &v)?,
        }
        .iter()
        .map(|s| NetRule::parse(s))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|reason| ConfigError::Invalid {
            name: "VINYLDNS_MCP_DNS_ALLOWED_NETS",
            reason,
        })?;

        let transport = match get("VINYLDNS_MCP_TRANSPORT").map(|v| v.to_ascii_lowercase()).as_deref() {
            None | Some("stdio") => Transport::Stdio,
            Some("http") => Transport::Http,
            Some(other) => {
                return Err(ConfigError::Invalid {
                    name: "VINYLDNS_MCP_TRANSPORT",
                    reason: format!("expected stdio or http, got '{other}'"),
                });
            }
        };
        let (access_key, secret_key, http) = match transport {
            Transport::Stdio => {
                if let Some(name) = HTTP_VARIABLES.iter().find(|n| lookup(n).is_some()) {
                    return Err(ConfigError::Invalid {
                        name,
                        reason: "is an HTTP setting, but VINYLDNS_MCP_TRANSPORT is stdio".into(),
                    });
                }
                (
                    Some(required("VINYLDNS_ACCESS_KEY")?),
                    Some(required("VINYLDNS_SECRET_KEY")?),
                    None,
                )
            }
            Transport::Http => {
                for name in ["VINYLDNS_ACCESS_KEY", "VINYLDNS_SECRET_KEY"] {
                    if lookup(name).is_some() {
                        return Err(ConfigError::Invalid {
                            name,
                            reason: "must not be set in HTTP mode: every request brings the caller's own keys, \
                                     and the server has no credential of its own"
                                .into(),
                        });
                    }
                }
                let http = http_config(&lookup, enable_writes, confirmation)?;
                let api_host_is_loopback = match api_url.host() {
                    Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                    Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                    Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                    None => false,
                };
                if api_url.scheme() == "http" && !api_host_is_loopback {
                    return Err(ConfigError::Invalid {
                        name: "VINYLDNS_API_URL",
                        reason: "must use https in HTTP mode unless it is a loopback address: callers' keys \
                                 sign every request"
                            .into(),
                    });
                }
                (None, None, Some(http))
            }
        };

        Ok(Self {
            api_url,
            transport,
            http,
            access_key,
            secret_key,
            signing_region: get("VINYLDNS_SIGNING_REGION").unwrap_or_else(|| "us-east-1".into()),
            signing_service: get("VINYLDNS_SIGNING_SERVICE").unwrap_or_else(|| "VinylDNS".into()),
            http_timeout: parse_secs("VINYLDNS_HTTP_TIMEOUT_SECS", 30)?,
            enable_writes,
            enable_admin,
            confirmation,
            pending_ttl: parse_secs("VINYLDNS_MCP_PENDING_TTL_SECS", 600)?,
            dns_nameservers: get("VINYLDNS_MCP_DNS_NAMESERVERS")
                .map(|v| {
                    v.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default(),
            dns_timeout: parse_secs("VINYLDNS_MCP_DNS_TIMEOUT_SECS", 3)?,
            tools,
            policy_file,
            policy: Arc::new(policy),
            dns_allowed_nets,
        })
    }

    /// True when credentials would cross the network unencrypted.
    pub fn is_insecure_remote(&self) -> bool {
        self.api_url.scheme() == "http"
            && !matches!(
                self.api_url.host_str(),
                Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
            )
    }
}

/// Splits a comma-separated list, dropping empty entries.
fn split_list(value: Option<String>) -> Vec<String> {
    value
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

/// Splits a list setting that is set; a value with no entries (such as `,`)
/// is a mistake, not "no restriction".
fn non_empty_list(name: &'static str, value: &str) -> Result<Vec<String>, ConfigError> {
    let list = split_list(Some(value.to_string()));
    if list.is_empty() {
        return Err(ConfigError::Invalid {
            name,
            reason: format!("'{value}' has no entries; unset it instead"),
        });
    }
    Ok(list)
}

/// Reads and checks the `VINYLDNS_MCP_HTTP_*` settings.
fn http_config(
    lookup: &impl Fn(&str) -> Option<String>,
    enable_writes: bool,
    confirmation: ConfirmationMode,
) -> Result<HttpConfig, ConfigError> {
    let get = |name: &str| lookup(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let invalid = |name: &'static str, reason: String| ConfigError::Invalid { name, reason };
    let set_but_empty = |name: &'static str| -> Result<(), ConfigError> {
        match lookup(name) {
            Some(v) if v.trim().is_empty() => Err(invalid(name, "is set but empty".into())),
            _ => Ok(()),
        }
    };
    let number = |name: &'static str, default: u64, min: u64, max: u64| -> Result<u64, ConfigError> {
        match get(name) {
            None => Ok(default),
            Some(v) => match v.parse::<u64>() {
                Ok(n) if (min..=max).contains(&n) => Ok(n),
                _ => Err(invalid(
                    name,
                    format!("expected an integer from {min} to {max}, got '{v}'"),
                )),
            },
        }
    };

    let auth = match get("VINYLDNS_MCP_HTTP_AUTH").map(|v| v.to_ascii_lowercase()).as_deref() {
        None | Some("keys") => HttpAuth::Keys,
        Some("oauth") => {
            return Err(invalid(
                "VINYLDNS_MCP_HTTP_AUTH",
                "oauth is reserved for a later release; only keys is available".into(),
            ));
        }
        Some(other) => {
            return Err(invalid(
                "VINYLDNS_MCP_HTTP_AUTH",
                format!("expected keys, got '{other}'"),
            ));
        }
    };

    let bind_raw = get("VINYLDNS_MCP_HTTP_BIND").unwrap_or_else(|| DEFAULT_HTTP_BIND.into());
    let bind: SocketAddr = bind_raw
        .parse()
        .map_err(|_| invalid("VINYLDNS_MCP_HTTP_BIND", format!("'{bind_raw}' is not ip:port")))?;
    let loopback = bind.ip().is_loopback();

    let tls = match (get("VINYLDNS_MCP_HTTP_TLS_CERT"), get("VINYLDNS_MCP_HTTP_TLS_KEY")) {
        (Some(cert), Some(key)) => Some(TlsFiles {
            cert: PathBuf::from(cert),
            key: PathBuf::from(key),
        }),
        (None, None) => None,
        (Some(_), None) => {
            return Err(invalid(
                "VINYLDNS_MCP_HTTP_TLS_KEY",
                "is required with VINYLDNS_MCP_HTTP_TLS_CERT".into(),
            ));
        }
        (None, Some(_)) => {
            return Err(invalid(
                "VINYLDNS_MCP_HTTP_TLS_CERT",
                "is required with VINYLDNS_MCP_HTTP_TLS_KEY".into(),
            ));
        }
    };
    if tls.is_none() && !loopback {
        return Err(invalid(
            "VINYLDNS_MCP_HTTP_BIND",
            format!(
                "{bind} is not a loopback address, so TLS is required: set VINYLDNS_MCP_HTTP_TLS_CERT and \
                 VINYLDNS_MCP_HTTP_TLS_KEY (callers send their secret key with every request)"
            ),
        ));
    }

    set_but_empty("VINYLDNS_MCP_HTTP_ALLOWED_HOSTS")?;
    let allowed_hosts = match get("VINYLDNS_MCP_HTTP_ALLOWED_HOSTS") {
        Some(v) => {
            let hosts: Vec<String> = non_empty_list("VINYLDNS_MCP_HTTP_ALLOWED_HOSTS", &v)?
                .into_iter()
                .map(|h| h.to_ascii_lowercase())
                .collect();
            if let Some(bad) = hosts.iter().find(|h| crate::http::gate::split_authority(h).is_none()) {
                return Err(invalid(
                    "VINYLDNS_MCP_HTTP_ALLOWED_HOSTS",
                    format!("'{bad}' is not host or host:port"),
                ));
            }
            hosts
        }
        None if loopback => vec!["localhost".into(), "127.0.0.1".into(), "::1".into()],
        None => {
            return Err(invalid(
                "VINYLDNS_MCP_HTTP_ALLOWED_HOSTS",
                format!("is required when binding to {bind}: list the host names clients use to reach the server"),
            ));
        }
    };

    set_but_empty("VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS")?;
    let allowed_origins: Vec<String> = match get("VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS") {
        None => Vec::new(),
        Some(v) => non_empty_list("VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS", &v)?
            .into_iter()
            .map(|o| o.trim_end_matches('/').to_ascii_lowercase())
            .collect(),
    };
    for o in &allowed_origins {
        if crate::http::gate::normalize_origin(o).is_none() {
            return Err(invalid(
                "VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS",
                format!("'{o}' must be http(s)://host[:port] or null"),
            ));
        }
    }

    set_but_empty("VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS")?;
    let allowed_access_keys = match get("VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS") {
        None => None,
        Some(v) => {
            let keys: HashSet<String> = non_empty_list("VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS", &v)?
                .into_iter()
                .collect();
            if let Some(bad) = keys.iter().find(|k| !valid_access_key(k)) {
                return Err(invalid(
                    "VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS",
                    format!("'{bad}' is not an access key (8 to 128 letters and digits)"),
                ));
            }
            Some(keys)
        }
    };

    set_but_empty("VINYLDNS_MCP_HTTP_TRUSTED_PROXIES")?;
    let trusted_proxies = match get("VINYLDNS_MCP_HTTP_TRUSTED_PROXIES") {
        None => Vec::new(),
        Some(v) => non_empty_list("VINYLDNS_MCP_HTTP_TRUSTED_PROXIES", &v)?,
    }
    .iter()
    .map(|s| Cidr::parse(s))
    .collect::<Result<Vec<_>, _>>()
    .map_err(|reason| invalid("VINYLDNS_MCP_HTTP_TRUSTED_PROXIES", reason))?;

    let allow_token_confirmation = match get("VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION").as_deref() {
        None => false,
        Some("unsafe") => true,
        Some(other) => {
            return Err(invalid(
                "VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION",
                format!("the only accepted value is 'unsafe', got '{other}'"),
            ));
        }
    };
    if enable_writes && confirmation == ConfirmationMode::Token && !allow_token_confirmation {
        return Err(invalid(
            "VINYLDNS_MCP_CONFIRMATION",
            "token confirmation over HTTP lets a prompt-injected agent write without a human; use elicit, or set \
             VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION=unsafe"
                .into(),
        ));
    }

    let dns_caller_targets = match get("VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS").map(|v| v.to_ascii_lowercase()) {
        None => false,
        Some(v) => match v.as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => {
                return Err(invalid(
                    "VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS",
                    format!("expected true/false, got '{v}'"),
                ));
            }
        },
    };

    Ok(HttpConfig {
        auth,
        bind,
        tls,
        allowed_hosts,
        allowed_origins,
        allowed_access_keys,
        trusted_proxies,
        max_body_bytes: number(
            "VINYLDNS_MCP_HTTP_MAX_BODY_BYTES",
            MAX_HTTP_BODY_BYTES as u64,
            1024,
            MAX_HTTP_BODY_BYTES as u64,
        )? as usize,
        max_sessions: number("VINYLDNS_MCP_HTTP_MAX_SESSIONS", 100, 1, 10_000)? as usize,
        session_idle: Duration::from_secs(number("VINYLDNS_MCP_HTTP_SESSION_IDLE_SECS", 900, 30, 86_400)?),
        rate_limit: number("VINYLDNS_MCP_HTTP_RATE_LIMIT", 20, 1, 10_000)? as u32,
        auth_cache: Duration::from_secs(number("VINYLDNS_MCP_HTTP_AUTH_CACHE_SECS", 60, 0, 3_600)?),
        max_pending: number("VINYLDNS_MCP_HTTP_MAX_PENDING", 1000, 20, 100_000)? as usize,
        dns_caller_targets,
        allow_token_confirmation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k| map.get(k).cloned()
    }

    const BASE: &[(&str, &str)] = &[
        ("VINYLDNS_API_URL", "http://localhost:9000"),
        ("VINYLDNS_ACCESS_KEY", "ak"),
        ("VINYLDNS_SECRET_KEY", "sk"),
    ];

    #[test]
    fn defaults_are_read_only_and_auto_confirmation() {
        let cfg = Config::from_lookup(env(BASE)).unwrap();
        assert!(!cfg.enable_writes);
        assert!(!cfg.enable_admin);
        assert!(cfg.dns_nameservers.is_empty());
        assert_eq!(cfg.dns_timeout, Duration::from_secs(3));
        assert_eq!(cfg.confirmation, ConfirmationMode::Auto);
        assert_eq!(cfg.pending_ttl, Duration::from_secs(600));
        assert_eq!(cfg.signing_service, "VinylDNS");
        assert!(!cfg.is_insecure_remote());
    }

    #[test]
    fn missing_credentials_are_reported() {
        let err = Config::from_lookup(env(&[("VINYLDNS_API_URL", "http://x")])).unwrap_err();
        assert_eq!(err, ConfigError::Missing("VINYLDNS_ACCESS_KEY"));
    }

    #[test]
    fn parses_overrides_and_rejects_bad_values() {
        let mut pairs = BASE.to_vec();
        pairs.extend([
            ("VINYLDNS_MCP_ENABLE_WRITES", "true"),
            ("VINYLDNS_MCP_CONFIRMATION", "elicit"),
            ("VINYLDNS_API_URL", "http://dns.internal:9000"),
        ]);
        let cfg = Config::from_lookup(env(&pairs)).unwrap();
        assert!(cfg.enable_writes);
        assert_eq!(cfg.confirmation, ConfirmationMode::Elicit);
        assert!(cfg.is_insecure_remote());

        pairs.push(("VINYLDNS_MCP_PENDING_TTL_SECS", "0"));
        assert!(matches!(
            Config::from_lookup(env(&pairs)),
            Err(ConfigError::Invalid {
                name: "VINYLDNS_MCP_PENDING_TTL_SECS",
                ..
            })
        ));
    }

    #[test]
    fn dns_nameservers_are_split() {
        let mut pairs = BASE.to_vec();
        pairs.push(("VINYLDNS_MCP_DNS_NAMESERVERS", " 10.0.0.53 , ns2.example.com:5300,, "));
        let cfg = Config::from_lookup(env(&pairs)).unwrap();
        assert_eq!(cfg.dns_nameservers, vec!["10.0.0.53", "ns2.example.com:5300"]);
    }

    #[test]
    fn tools_and_policy_file() {
        let mut pairs = BASE.to_vec();
        pairs.push(("VINYLDNS_MCP_TOOLS", " Read, wait ,,"));
        let cfg = Config::from_lookup(env(&pairs)).unwrap();
        assert_eq!(cfg.tools, Some(vec!["read".to_string(), "wait".to_string()]));
        assert!(cfg.policy.is_empty() && cfg.policy_file.is_none());

        for bad in ["", "  ", ",,"] {
            let mut p = BASE.to_vec();
            p.push(("VINYLDNS_MCP_TOOLS", bad));
            assert!(
                matches!(
                    Config::from_lookup(env(&p)),
                    Err(ConfigError::Invalid {
                        name: "VINYLDNS_MCP_TOOLS",
                        ..
                    })
                ),
                "{bad:?}"
            );
        }

        let dir = std::env::temp_dir().join(format!("vinyldns-mcp-policy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.toml");
        std::fs::write(&good, "[changes]\nmax_per_confirmation = 3\n").unwrap();
        let bad = dir.join("bad.toml");
        std::fs::write(&bad, "[changes]\nmax = 3\n").unwrap();
        let good_s = good.to_string_lossy().to_string();
        let bad_s = bad.to_string_lossy().to_string();
        let missing_s = dir.join("missing.toml").to_string_lossy().to_string();

        let mut p = BASE.to_vec();
        p.push(("VINYLDNS_MCP_POLICY_FILE", good_s.as_str()));
        let cfg = Config::from_lookup(env(&p)).unwrap();
        assert!(!cfg.policy.is_empty());
        for path in [bad_s.as_str(), missing_s.as_str(), " "] {
            let mut p = BASE.to_vec();
            p.push(("VINYLDNS_MCP_POLICY_FILE", path));
            assert!(
                matches!(
                    Config::from_lookup(env(&p)),
                    Err(ConfigError::Invalid {
                        name: "VINYLDNS_MCP_POLICY_FILE",
                        ..
                    })
                ),
                "{path}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn admin_requires_writes() {
        let mut pairs = BASE.to_vec();
        pairs.push(("VINYLDNS_MCP_ENABLE_ADMIN", "true"));
        assert!(matches!(
            Config::from_lookup(env(&pairs)),
            Err(ConfigError::Invalid {
                name: "VINYLDNS_MCP_ENABLE_ADMIN",
                ..
            })
        ));
        pairs.push(("VINYLDNS_MCP_ENABLE_WRITES", "true"));
        let cfg = Config::from_lookup(env(&pairs)).unwrap();
        assert!(cfg.enable_writes && cfg.enable_admin);
    }

    #[test]
    fn debug_redacts_secret() {
        let cfg = Config::from_lookup(env(BASE)).unwrap();
        assert!(!format!("{cfg:?}").contains("\"sk\""));
    }

    // ----- HTTP transport (task 22c) ---------------------------------------

    const HTTP: &[(&str, &str)] = &[
        ("VINYLDNS_API_URL", "http://localhost:9000"),
        ("VINYLDNS_MCP_TRANSPORT", "http"),
    ];

    fn http_with(extra: &[(&'static str, &'static str)]) -> Result<Config, ConfigError> {
        let mut pairs = HTTP.to_vec();
        pairs.extend_from_slice(extra);
        Config::from_lookup(env(&pairs))
    }

    fn invalid_name(err: ConfigError) -> &'static str {
        match err {
            ConfigError::Invalid { name, .. } => name,
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn stdio_is_the_default_and_keeps_its_keys() {
        let cfg = Config::from_lookup(env(BASE)).unwrap();
        assert_eq!(cfg.transport, Transport::Stdio);
        assert!(cfg.http.is_none());
        assert_eq!(cfg.access_key.as_deref(), Some("ak"));
    }

    #[test]
    fn http_defaults() {
        let cfg = http_with(&[]).unwrap();
        assert_eq!(cfg.transport, Transport::Http);
        assert!(cfg.access_key.is_none() && cfg.secret_key.is_none());
        let h = cfg.http.unwrap();
        assert_eq!(h.auth, HttpAuth::Keys);
        assert_eq!(h.bind, DEFAULT_HTTP_BIND.parse().unwrap());
        assert!(h.tls.is_none());
        assert_eq!(h.allowed_hosts, ["localhost", "127.0.0.1", "::1"]);
        assert!(h.allowed_origins.is_empty());
        assert!(h.allowed_access_keys.is_none());
        assert_eq!(h.max_body_bytes, MAX_HTTP_BODY_BYTES);
        assert_eq!(h.max_sessions, 100);
        assert_eq!(h.session_idle, Duration::from_secs(900));
        assert_eq!(h.rate_limit, 20);
        assert_eq!(h.auth_cache, Duration::from_secs(60));
        assert_eq!(h.max_pending, 1000);
        assert!(!h.dns_caller_targets);
        assert!(!h.allow_token_confirmation);
    }

    #[test]
    fn http_forbids_server_keys() {
        for key in ["VINYLDNS_ACCESS_KEY", "VINYLDNS_SECRET_KEY"] {
            assert_eq!(invalid_name(http_with(&[(key, "x")]).unwrap_err()), key);
        }
    }

    #[test]
    fn http_settings_are_refused_in_stdio_mode() {
        let mut pairs = BASE.to_vec();
        pairs.push(("VINYLDNS_MCP_HTTP_BIND", "127.0.0.1:9999"));
        let err = Config::from_lookup(env(&pairs)).unwrap_err();
        assert_eq!(invalid_name(err), "VINYLDNS_MCP_HTTP_BIND");
    }

    #[test]
    fn non_loopback_bind_needs_tls_and_allowed_hosts() {
        let err = http_with(&[("VINYLDNS_MCP_HTTP_BIND", "0.0.0.0:8765")]).unwrap_err();
        assert_eq!(invalid_name(err), "VINYLDNS_MCP_HTTP_BIND");
        let tls = [
            ("VINYLDNS_MCP_HTTP_BIND", "0.0.0.0:8765"),
            ("VINYLDNS_MCP_HTTP_TLS_CERT", "/c.pem"),
            ("VINYLDNS_MCP_HTTP_TLS_KEY", "/k.pem"),
        ];
        assert_eq!(
            invalid_name(http_with(&tls).unwrap_err()),
            "VINYLDNS_MCP_HTTP_ALLOWED_HOSTS"
        );
        let mut ok = tls.to_vec();
        ok.push((
            "VINYLDNS_MCP_HTTP_ALLOWED_HOSTS",
            "MCP.example.com, mcp.example.com:8765",
        ));
        let h = http_with(&ok).unwrap().http.unwrap();
        assert_eq!(h.allowed_hosts, ["mcp.example.com", "mcp.example.com:8765"]);
        assert!(h.tls.is_some());
        // `::` is not loopback either.
        let err = http_with(&[("VINYLDNS_MCP_HTTP_BIND", "[::]:8765")]).unwrap_err();
        assert_eq!(invalid_name(err), "VINYLDNS_MCP_HTTP_BIND");
    }

    #[test]
    fn tls_needs_both_files() {
        let err = http_with(&[("VINYLDNS_MCP_HTTP_TLS_CERT", "/c.pem")]).unwrap_err();
        assert_eq!(invalid_name(err), "VINYLDNS_MCP_HTTP_TLS_KEY");
        let err = http_with(&[("VINYLDNS_MCP_HTTP_TLS_KEY", "/k.pem")]).unwrap_err();
        assert_eq!(invalid_name(err), "VINYLDNS_MCP_HTTP_TLS_CERT");
    }

    #[test]
    fn http_needs_an_encrypted_or_local_api_url() {
        let pairs = [
            ("VINYLDNS_API_URL", "http://vinyldns.example.com"),
            ("VINYLDNS_MCP_TRANSPORT", "http"),
        ];
        let err = Config::from_lookup(env(&pairs)).unwrap_err();
        assert_eq!(invalid_name(err), "VINYLDNS_API_URL");
        for url in [
            "https://vinyldns.example.com",
            "http://127.0.0.1:9000",
            "http://[::1]:9000",
        ] {
            let pairs = [("VINYLDNS_API_URL", url), ("VINYLDNS_MCP_TRANSPORT", "http")];
            assert!(Config::from_lookup(env(&pairs)).is_ok(), "{url}");
        }
    }

    #[test]
    fn only_keys_auth_exists() {
        assert_eq!(
            invalid_name(http_with(&[("VINYLDNS_MCP_HTTP_AUTH", "oauth")]).unwrap_err()),
            "VINYLDNS_MCP_HTTP_AUTH"
        );
        assert!(http_with(&[("VINYLDNS_MCP_HTTP_AUTH", "KEYS")]).is_ok());
    }

    #[test]
    fn token_confirmation_with_writes_needs_the_unsafe_override() {
        let base = [
            ("VINYLDNS_MCP_ENABLE_WRITES", "true"),
            ("VINYLDNS_MCP_CONFIRMATION", "token"),
        ];
        assert_eq!(invalid_name(http_with(&base).unwrap_err()), "VINYLDNS_MCP_CONFIRMATION");
        let mut yes = base.to_vec();
        yes.push(("VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION", "unsafe"));
        assert!(http_with(&yes).unwrap().http.unwrap().allow_token_confirmation);
        let mut wrong = base.to_vec();
        wrong.push(("VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION", "true"));
        assert_eq!(
            invalid_name(http_with(&wrong).unwrap_err()),
            "VINYLDNS_MCP_HTTP_ALLOW_TOKEN_CONFIRMATION"
        );
        // Read-only servers have nothing to confirm.
        assert!(http_with(&[("VINYLDNS_MCP_CONFIRMATION", "token")]).is_ok());
    }

    #[test]
    fn access_key_allowlist() {
        let h = http_with(&[("VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS", "okAccessKey, otherKey123")])
            .unwrap()
            .http
            .unwrap();
        assert_eq!(h.allowed_access_keys.unwrap().len(), 2);
        for bad in ["", "short", "has-dash1"] {
            let err = http_with(&[("VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS", bad)]).unwrap_err();
            assert_eq!(invalid_name(err), "VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS", "{bad:?}");
        }
    }

    #[test]
    fn numeric_limits_are_bounded() {
        for (name, bad) in [
            ("VINYLDNS_MCP_HTTP_MAX_BODY_BYTES", "2000000"),
            ("VINYLDNS_MCP_HTTP_MAX_SESSIONS", "0"),
            ("VINYLDNS_MCP_HTTP_RATE_LIMIT", "x"),
            ("VINYLDNS_MCP_HTTP_MAX_PENDING", "5"),
        ] {
            assert_eq!(invalid_name(http_with(&[(name, bad)]).unwrap_err()), name);
        }
        let h = http_with(&[("VINYLDNS_MCP_HTTP_AUTH_CACHE_SECS", "0")])
            .unwrap()
            .http
            .unwrap();
        assert_eq!(h.auth_cache, Duration::ZERO);
    }

    #[test]
    fn origins_proxies_and_dns_settings() {
        let h = http_with(&[
            ("VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS", "https://App.example.com/"),
            ("VINYLDNS_MCP_HTTP_TRUSTED_PROXIES", "10.0.0.0/8, 192.0.2.1"),
            ("VINYLDNS_MCP_HTTP_DNS_CALLER_TARGETS", "true"),
        ])
        .unwrap()
        .http
        .unwrap();
        assert_eq!(h.allowed_origins, ["https://app.example.com"]);
        assert_eq!(h.trusted_proxies.len(), 2);
        assert!(h.dns_caller_targets);
        assert_eq!(
            invalid_name(http_with(&[("VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS", "app.example.com")]).unwrap_err()),
            "VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS"
        );
        assert_eq!(
            invalid_name(http_with(&[("VINYLDNS_MCP_HTTP_TRUSTED_PROXIES", "10.0.0.1/8")]).unwrap_err()),
            "VINYLDNS_MCP_HTTP_TRUSTED_PROXIES"
        );
        // ALLOWED_NETS is accepted in both modes.
        let mut pairs = BASE.to_vec();
        pairs.push(("VINYLDNS_MCP_DNS_ALLOWED_NETS", "127.0.0.1/32:19001"));
        assert_eq!(Config::from_lookup(env(&pairs)).unwrap().dns_allowed_nets.len(), 1);
        let mut bad = BASE.to_vec();
        bad.push(("VINYLDNS_MCP_DNS_ALLOWED_NETS", "bogus"));
        assert_eq!(
            invalid_name(Config::from_lookup(env(&bad)).unwrap_err()),
            "VINYLDNS_MCP_DNS_ALLOWED_NETS"
        );
    }

    #[test]
    fn comma_only_lists_and_unparsable_entries_are_refused() {
        for name in [
            "VINYLDNS_MCP_HTTP_ALLOWED_HOSTS",
            "VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS",
            "VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS",
            "VINYLDNS_MCP_HTTP_TRUSTED_PROXIES",
            "VINYLDNS_MCP_DNS_ALLOWED_NETS",
        ] {
            assert_eq!(invalid_name(http_with(&[(name, " , ,")]).unwrap_err()), name);
        }
        for (name, bad) in [
            ("VINYLDNS_MCP_HTTP_ALLOWED_HOSTS", "h:abc"),
            ("VINYLDNS_MCP_HTTP_ALLOWED_HOSTS", "host/path"),
            ("VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS", "https://x/path"),
            ("VINYLDNS_MCP_HTTP_ALLOWED_ORIGINS", "ftp://x"),
        ] {
            assert_eq!(invalid_name(http_with(&[(name, bad)]).unwrap_err()), name, "{bad}");
        }
    }

    #[test]
    fn more_http_bounds_and_loopback_forms() {
        for (name, bad) in [
            ("VINYLDNS_MCP_HTTP_SESSION_IDLE_SECS", "29"),
            ("VINYLDNS_MCP_HTTP_SESSION_IDLE_SECS", "86401"),
            ("VINYLDNS_MCP_HTTP_AUTH_CACHE_SECS", "3601"),
        ] {
            assert_eq!(invalid_name(http_with(&[(name, bad)]).unwrap_err()), name);
        }
        // A loopback IPv6 bind needs neither TLS nor allowed hosts.
        assert!(http_with(&[("VINYLDNS_MCP_HTTP_BIND", "[::1]:8765")]).is_ok());
        // An HTTP setting that is set but empty still counts as set on stdio.
        let mut stdio = BASE.to_vec();
        stdio.push(("VINYLDNS_MCP_HTTP_RATE_LIMIT", ""));
        assert_eq!(
            invalid_name(Config::from_lookup(env(&stdio)).unwrap_err()),
            "VINYLDNS_MCP_HTTP_RATE_LIMIT"
        );
    }

    #[test]
    fn unknown_transport_is_refused() {
        let mut pairs = BASE.to_vec();
        pairs.push(("VINYLDNS_MCP_TRANSPORT", "websocket"));
        assert_eq!(
            invalid_name(Config::from_lookup(env(&pairs)).unwrap_err()),
            "VINYLDNS_MCP_TRANSPORT"
        );
    }

    #[test]
    fn access_key_shape() {
        assert!(valid_access_key("okAccessKey"));
        assert!(valid_access_key(&"a".repeat(8)));
        assert!(valid_access_key(&"a".repeat(128)));
        assert!(!valid_access_key(&"a".repeat(7)));
        assert!(!valid_access_key(&"a".repeat(129)));
        assert!(!valid_access_key("okAccess/Key"));
    }
}
