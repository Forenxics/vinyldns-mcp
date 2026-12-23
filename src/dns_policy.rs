//! Outbound address policy for the DNS check tools.
//!
//! The DNS tools send queries to nameservers named by the caller, found in
//! NS records and glue, or configured by the operator. On a shared server
//! that would let any user aim UDP/TCP packets at addresses the server can
//! reach. Every query therefore goes to a [`Target`], and the only way to get
//! one is [`AddressPolicy::admit`]: a call site that skips the check does not
//! compile.
//!
//! stdio uses [`AddressPolicy::Unrestricted`], which admits everything, as
//! before. The HTTP transport (task 22) uses [`AddressPolicy::Restricted`]:
//!
//! - operator-configured nameservers are trusted;
//! - an explicit `allowed_nets` entry admits its range and port, even inside
//!   the always-deny set (e.g. `127.0.0.1/32:19001` for a local test server);
//! - otherwise loopback, unspecified, link-local, cloud metadata, multicast,
//!   broadcast and the server's own addresses are always refused;
//! - only port 53 is allowed;
//! - caller-supplied targets are off unless enabled, and never reach private
//!   ranges (RFC 1918, CGNAT, ULA) unless an `allowed_nets` entry covers them;
//! - discovered nameservers and glue may be private (internal primaries are
//!   the normal VinylDNS deployment);
//! - setting `allowed_nets` turns on strict mode: every non-operator target
//!   must match an entry.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Most caller-supplied nameserver entries, and resolved addresses, one call
/// may use under a restricted policy.
pub const MAX_CALLER_TARGETS: usize = 10;

/// Where a nameserver address came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Named by the caller (`nameservers`, `nameserver_addresses`).
    Caller,
    /// Found in DNS or VinylDNS: NS records, glue, the live zone walk.
    Discovered,
    /// Configured by the operator (`VINYLDNS_MCP_DNS_NAMESERVERS`).
    Operator,
}

/// An address the policy allowed a DNS query to be sent to.
///
/// It can only be built by [`AddressPolicy::admit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Target(SocketAddr);

impl Target {
    pub fn addr(self) -> SocketAddr {
        self.0
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A refusal. The text is safe to show to the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused(pub String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "refused_by_policy: {}", self.0)
    }
}

/// An address range with the port it allows. A rule written without a port
/// allows port 53 only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRule {
    network: IpAddr,
    prefix: u8,
    port: u16,
}

impl NetRule {
    /// Parses `cidr`, `cidr:port`, or for IPv6 `[cidr]:port`. A bare address
    /// is a single-host range.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let spec = spec.trim();
        let bad = || format!("'{spec}' is not a CIDR range (cidr, cidr:port, or [ipv6-cidr]:port)");
        let (net, port) = if let Some(rest) = spec.strip_prefix('[') {
            let (net, after) = rest.split_once(']').ok_or_else(bad)?;
            let port = match after {
                "" => 53,
                p => p.strip_prefix(':').and_then(|p| p.parse().ok()).ok_or_else(bad)?,
            };
            (net, port)
        } else if spec.matches(':').count() == 1 {
            let (net, port) = spec.split_once(':').ok_or_else(bad)?;
            (net, port.parse().map_err(|_| bad())?)
        } else {
            (spec, 53)
        };
        if port == 0 {
            return Err(bad());
        }
        let (addr, prefix) = match net.split_once('/') {
            Some((a, p)) => (a, Some(p.parse::<u8>().map_err(|_| bad())?)),
            None => (net, None),
        };
        let network: IpAddr = addr.parse().map_err(|_| bad())?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(max);
        if prefix > max {
            return Err(bad());
        }
        Ok(Self {
            network: normalize(network),
            prefix,
            port,
        })
    }

    fn matches(&self, ip: IpAddr, port: u16) -> bool {
        port == self.port && in_net(ip, self.network, self.prefix)
    }
}

/// Settings of a restricted policy.
#[derive(Debug, Clone, Default)]
pub struct Restricted {
    /// Whether callers may name their own nameservers.
    pub caller_targets: bool,
    /// Explicitly allowed ranges. Non-empty means strict mode.
    pub allowed_nets: Vec<NetRule>,
    /// The server's own addresses (interfaces and bind address), always refused.
    pub local: Vec<IpAddr>,
}

impl Restricted {
    /// Settings for a shared server bound to `bind`: the server's own
    /// interface addresses and the bind address are added to [`Self::local`].
    pub fn for_server(caller_targets: bool, allowed_nets: Vec<NetRule>, bind: Option<IpAddr>) -> Self {
        let mut local = local_addresses();
        local.extend(bind.filter(|ip| !ip.is_unspecified()));
        local.sort();
        local.dedup();
        Self {
            caller_targets,
            allowed_nets,
            local,
        }
    }
}

/// Addresses of this machine's network interfaces. Empty (with a warning)
/// if they cannot be read; the fixed deny ranges still apply then.
pub fn local_addresses() -> Vec<IpAddr> {
    match if_addrs::get_if_addrs() {
        Ok(ifs) => ifs.into_iter().map(|i| i.ip()).collect(),
        Err(e) => {
            tracing::warn!(error = %e, "could not list network interfaces; their addresses are not denied by address");
            Vec::new()
        }
    }
}

#[derive(Debug, Clone, Default)]
pub enum AddressPolicy {
    /// Everything is admitted (stdio).
    #[default]
    Unrestricted,
    /// The shared-server rules described in the module documentation.
    Restricted(Restricted),
}

impl AddressPolicy {
    /// Checks one address. Refused addresses get no packet.
    pub fn admit(&self, addr: SocketAddr, origin: Origin) -> Result<Target, Refused> {
        let rules = match self {
            Self::Unrestricted => return Ok(Target(addr)),
            Self::Restricted(r) => r,
        };
        if origin == Origin::Operator {
            return Ok(Target(addr));
        }
        if origin == Origin::Caller && !rules.caller_targets {
            return Err(Refused(
                "this server does not accept caller-supplied nameservers".into(),
            ));
        }
        let ip = normalize(addr.ip());
        let port = addr.port();
        if rules.allowed_nets.iter().any(|r| r.matches(ip, port)) {
            return Ok(Target(addr));
        }
        if !rules.allowed_nets.is_empty() {
            return Err(Refused(format!("{addr} is outside the server's allowed networks")));
        }
        if always_denied(ip) || rules.local.iter().any(|l| normalize(*l) == ip) {
            return Err(Refused(format!(
                "{addr} is a local, loopback, link-local, metadata or multicast address"
            )));
        }
        if port != 53 {
            return Err(Refused(format!("{addr}: only port 53 is allowed")));
        }
        if origin == Origin::Caller && is_private(ip) {
            return Err(Refused(format!(
                "{addr} is a private address; caller-supplied nameservers must be public"
            )));
        }
        Ok(Target(addr))
    }

    /// Checks how many caller-supplied entries (or resolved addresses) one
    /// call uses, before any are resolved or queried.
    pub fn check_caller_count(&self, count: usize) -> Result<(), Refused> {
        match self {
            Self::Unrestricted => Ok(()),
            Self::Restricted(r) if !r.caller_targets && count > 0 => Err(Refused(
                "this server does not accept caller-supplied nameservers".into(),
            )),
            Self::Restricted(_) if count > MAX_CALLER_TARGETS => Err(Refused(format!(
                "at most {MAX_CALLER_TARGETS} caller-supplied nameserver addresses per call"
            ))),
            Self::Restricted(_) => Ok(()),
        }
    }
}

/// Maps IPv4-mapped (`::ffff:a.b.c.d`) and NAT64 (`64:ff9b::/96`) addresses
/// to the IPv4 address they carry, so they get the IPv4 rules.
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return IpAddr::V4(v4);
            }
            let s = v6.segments();
            if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [a, b] = s[6].to_be_bytes();
                let [c, d] = s[7].to_be_bytes();
                return IpAddr::V4(Ipv4Addr::new(a, b, c, d));
            }
            IpAddr::V6(v6)
        }
        v4 => v4,
    }
}

fn in_net(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

fn v6(s: [u16; 8]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]))
}

/// Loopback, unspecified, link-local, cloud metadata, multicast, broadcast.
fn always_denied(ip: IpAddr) -> bool {
    let nets: [(IpAddr, u8); 11] = [
        (v4(127, 0, 0, 0), 8),
        (v4(0, 0, 0, 0), 8),
        (v4(169, 254, 0, 0), 16),
        (v4(100, 100, 100, 200), 32),
        (v4(224, 0, 0, 0), 4),
        (v4(255, 255, 255, 255), 32),
        (v6([0, 0, 0, 0, 0, 0, 0, 1]), 128),
        (v6([0; 8]), 128),
        (v6([0xfe80, 0, 0, 0, 0, 0, 0, 0]), 10),
        (v6([0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254]), 128),
        (v6([0xff00, 0, 0, 0, 0, 0, 0, 0]), 8),
    ];
    nets.iter().any(|(n, p)| in_net(ip, *n, *p))
}

/// RFC 1918, CGNAT (RFC 6598) and unique local IPv6 (RFC 4193).
fn is_private(ip: IpAddr) -> bool {
    let nets: [(IpAddr, u8); 5] = [
        (v4(10, 0, 0, 0), 8),
        (v4(172, 16, 0, 0), 12),
        (v4(192, 168, 0, 0), 16),
        (v4(100, 64, 0, 0), 10),
        (v6([0xfc00, 0, 0, 0, 0, 0, 0, 0]), 7),
    ];
    nets.iter().any(|(n, p)| in_net(ip, *n, *p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn restricted(caller_targets: bool, nets: &[&str]) -> AddressPolicy {
        AddressPolicy::Restricted(Restricted {
            caller_targets,
            allowed_nets: nets.iter().map(|n| NetRule::parse(n).unwrap()).collect(),
            local: vec!["192.0.2.10".parse().unwrap()],
        })
    }

    #[test]
    fn unrestricted_admits_everything() {
        let p = AddressPolicy::Unrestricted;
        for a in ["127.0.0.1:19001", "169.254.169.254:80", "10.0.0.5:6379"] {
            assert_eq!(p.admit(sa(a), Origin::Caller).unwrap().addr(), sa(a));
        }
        assert!(p.check_caller_count(1000).is_ok());
    }

    #[test]
    fn operator_targets_are_trusted() {
        let p = restricted(false, &["198.51.100.0/24"]);
        assert!(p.admit(sa("127.0.0.1:5353"), Origin::Operator).is_ok());
    }

    #[test]
    fn always_denied_ranges_are_refused_for_every_non_operator_origin() {
        let p = restricted(true, &[]);
        for a in [
            "127.0.0.1:53",
            "0.0.0.0:53",
            "169.254.169.254:53",
            "100.100.100.200:53",
            "224.0.0.251:53",
            "255.255.255.255:53",
            "[::1]:53",
            "[::]:53",
            "[fe80::1]:53",
            "[fd00:ec2::254]:53",
            "[ff02::fb]:53",
            "192.0.2.10:53",
        ] {
            for origin in [Origin::Caller, Origin::Discovered] {
                assert!(p.admit(sa(a), origin).is_err(), "{a} {origin:?}");
            }
        }
    }

    #[test]
    fn mapped_and_nat64_addresses_get_the_ipv4_rules() {
        let p = restricted(true, &[]);
        for a in [
            "[::ffff:127.0.0.1]:53",
            "[64:ff9b::a9fe:a9fe]:53",
            "[::ffff:10.0.0.5]:53",
        ] {
            assert!(p.admit(sa(a), Origin::Caller).is_err(), "{a}");
        }
        assert!(p.admit(sa("[::ffff:10.0.0.5]:53"), Origin::Discovered).is_ok());
    }

    #[test]
    fn only_port_53() {
        let p = restricted(true, &[]);
        assert!(p.admit(sa("198.51.100.1:5353"), Origin::Caller).is_err());
        assert!(p.admit(sa("10.0.0.5:6379"), Origin::Discovered).is_err());
        assert!(p.admit(sa("198.51.100.1:53"), Origin::Caller).is_ok());
    }

    #[test]
    fn private_ranges_are_for_discovered_nameservers_only() {
        let p = restricted(true, &[]);
        for a in [
            "10.0.0.5:53",
            "172.16.1.1:53",
            "192.168.1.1:53",
            "100.64.0.1:53",
            "[fd12::1]:53",
        ] {
            assert!(p.admit(sa(a), Origin::Caller).is_err(), "{a}");
            assert!(p.admit(sa(a), Origin::Discovered).is_ok(), "{a}");
        }
    }

    #[test]
    fn caller_targets_are_off_unless_enabled() {
        let p = restricted(false, &[]);
        assert!(p.admit(sa("198.51.100.1:53"), Origin::Caller).is_err());
        assert!(p.admit(sa("198.51.100.1:53"), Origin::Discovered).is_ok());
        assert!(p.check_caller_count(0).is_ok());
        assert!(p.check_caller_count(1).is_err());
    }

    #[test]
    fn caller_count_is_capped() {
        let p = restricted(true, &[]);
        assert!(p.check_caller_count(MAX_CALLER_TARGETS).is_ok());
        assert!(p.check_caller_count(MAX_CALLER_TARGETS + 1).is_err());
    }

    #[test]
    fn strict_mode_admits_only_allowed_networks() {
        let p = restricted(true, &["198.51.100.0/24", "127.0.0.1/32:19001", "[2001:db8::/32]:5353"]);
        assert!(p.admit(sa("198.51.100.7:53"), Origin::Caller).is_ok());
        assert!(
            p.admit(sa("198.51.100.7:5353"), Origin::Caller).is_err(),
            "portless rule means 53"
        );
        assert!(p.admit(sa("203.0.113.1:53"), Origin::Discovered).is_err());
        assert!(p.admit(sa("10.0.0.5:53"), Origin::Discovered).is_err());
        assert!(
            p.admit(sa("127.0.0.1:19001"), Origin::Discovered).is_ok(),
            "explicit re-allow"
        );
        assert!(p.admit(sa("127.0.0.1:53"), Origin::Discovered).is_err());
        assert!(p.admit(sa("[2001:db8::1]:5353"), Origin::Caller).is_ok());
    }

    #[test]
    fn allowed_nets_can_admit_private_caller_targets() {
        let p = restricted(true, &["10.1.0.0/16"]);
        assert!(p.admit(sa("10.1.2.3:53"), Origin::Caller).is_ok());
        assert!(p.admit(sa("10.2.0.1:53"), Origin::Caller).is_err());
    }

    #[test]
    fn rule_parsing() {
        assert!(NetRule::parse("10.0.0.0/8").is_ok());
        assert!(NetRule::parse("10.0.0.1").is_ok());
        assert!(NetRule::parse("10.0.0.0/8:5353").is_ok());
        assert!(NetRule::parse("2001:db8::/32").is_ok());
        assert!(NetRule::parse("[2001:db8::/32]:53").is_ok());
        assert!(NetRule::parse("[2001:db8::1]").is_ok());
        for bad in [
            "10.0.0.0/33",
            "10.0.0.0/8:0",
            "10.0.0.0/8:x",
            "nope",
            "[2001:db8::/32",
            "::/129",
        ] {
            assert!(NetRule::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_servers_own_addresses_are_denied() {
        let bind: IpAddr = "198.51.100.77".parse().unwrap();
        let p = AddressPolicy::Restricted(Restricted::for_server(true, Vec::new(), Some(bind)));
        assert!(p.admit(sa("198.51.100.77:53"), Origin::Discovered).is_err());
        if let Some(ip) = local_addresses().into_iter().find(|ip| !ip.is_loopback()) {
            assert!(p.admit(SocketAddr::new(ip, 53), Origin::Discovered).is_err(), "{ip}");
        }
    }

    #[test]
    fn refusals_name_the_policy() {
        let p = restricted(false, &[]);
        let e = p.admit(sa("198.51.100.1:53"), Origin::Caller).unwrap_err();
        assert!(e.to_string().starts_with("refused_by_policy: "));
    }
}
