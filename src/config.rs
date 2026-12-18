//! Runtime configuration, read from environment variables.
//!
//! See `docs/CONFIGURATION.md` for the full reference.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use thiserror::Error;
use url::Url;

use crate::policy::Policy;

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
    pub access_key: String,
    pub secret_key: String,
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
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("api_url", &self.api_url.as_str())
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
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
            .finish()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("required environment variable {0} is not set")]
    Missing(&'static str),
    #[error("environment variable {name} is invalid: {reason}")]
    Invalid { name: &'static str, reason: String },
}

impl Config {
    /// Reads configuration from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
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

        Ok(Self {
            api_url,
            access_key: required("VINYLDNS_ACCESS_KEY")?,
            secret_key: required("VINYLDNS_SECRET_KEY")?,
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
}
