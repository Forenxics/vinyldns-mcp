//! Keys mode: every request carries the caller's own VinylDNS access key and
//! secret key in `X-VinylDNS-Access-Key` and `X-VinylDNS-Secret-Key`
//! (design §2.2).
//!
//! The headers are removed from the request before rmcp sees it. What the
//! server keeps about a key pair is two keyed hashes, never the secret:
//! `fp = HMAC(k_proc, access ‖ 0 ‖ secret)` identifies the principal, and
//! `ak_tag = HMAC(k_proc, access)[..8]` counts failures per access key.
//! `k_proc` is random per process.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use hmac::{Hmac, KeyInit, Mac};
use http::HeaderMap;
use http::request::Parts;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::limits::{FailureLimiter, Refusal};
use crate::client::{ApiError, VinylDnsClient};
use crate::config::{Config, valid_access_key};
use crate::pending::PrincipalId;
use crate::signer::Signer;

pub const ACCESS_HEADER: &str = "x-vinyldns-access-key";
pub const SECRET_HEADER: &str = "x-vinyldns-secret-key";
const HEADER_PREFIX: &str = "x-vinyldns-";

/// Entries in the validation cache and the known-good set.
const MAX_ENTRIES: usize = 10_000;
/// How long a key pair stays known-good after VinylDNS last accepted it.
pub const KNOWN_GOOD_TTL: Duration = Duration::from_secs(24 * 3600);

/// Which tools a caller may use. Keys mode has no ceiling of its own (VinylDNS
/// decides per call); it is the seam for scoped OAuth tokens later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolCeiling {
    All,
}

impl ToolCeiling {
    pub fn allows(&self, _tool: &str) -> bool {
        match self {
            Self::All => true,
        }
    }
}

/// An authenticated caller, put into the request's extensions by the gate.
#[derive(Clone)]
pub struct Caller {
    pub principal: PrincipalId,
    /// The access key, only once VinylDNS has accepted it. Used in audit logs.
    pub label: String,
    pub signer: Signer,
    pub ceiling: ToolCeiling,
    /// The client address, when known (§2.4). For audit logs.
    pub ip: Option<IpAddr>,
}

impl std::fmt::Debug for Caller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Caller")
            .field("principal", &self.principal)
            .field("label", &self.label)
            .field("ceiling", &self.ceiling)
            .field("ip", &self.ip)
            .finish_non_exhaustive()
    }
}

/// Why a request was not authenticated. The response for every
/// [`AuthReject::Invalid`] is the same, whatever the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthReject {
    /// 400: a Bearer token together with `X-VinylDNS-*` headers.
    Mixed,
    /// 401, with a reason class for the audit log only.
    Invalid(FailClass),
    /// 429: too many failures for this access key or client address.
    TooMany(Duration),
    /// 503: VinylDNS could not be asked (network, 5xx, or the probe limit).
    Unavailable(Duration),
}

/// Audit-log reason for a 401. Never sent to the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailClass {
    Bearer,
    Missing,
    Duplicate,
    Malformed,
    NotAllowed,
    Rejected,
}

impl FailClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::Missing => "missing",
            Self::Duplicate => "duplicate",
            Self::Malformed => "malformed",
            Self::NotAllowed => "not_allowed",
            Self::Rejected => "rejected",
        }
    }
}

/// Turns a request into a [`Caller`]. Keys mode is the only implementation;
/// OAuth will be another.
pub trait CredentialResolver: Send + Sync + 'static {
    /// Authenticates the request, removing its credential headers from
    /// `parts`. `ip` is the client address, when it is known (§2.4).
    fn resolve(&self, parts: &mut Parts, ip: Option<IpAddr>)
    -> impl Future<Output = Result<Caller, AuthReject>> + Send;

    /// Stops trusting a principal, after VinylDNS rejected its credentials.
    fn evict(&self, principal: &PrincipalId);

    /// Whether the principal is still trusted (for long-lived streams).
    fn is_trusted(&self, principal: &PrincipalId) -> bool;
}

/// A key pair taken out of the request headers.
pub struct Credentials {
    pub access: String,
    pub secret: Zeroizing<String>,
}

fn valid_secret(secret: &[u8]) -> bool {
    (8..=128).contains(&secret.len()) && secret.iter().all(|b| (0x21..=0x7e).contains(b))
}

/// Removes the credential headers from `headers` and checks their format
/// (steps 2, 3 and 5 of §2.2). The headers are removed even when the
/// request is then refused.
pub fn take_credentials(headers: &mut HeaderMap) -> Result<Credentials, AuthReject> {
    let bearer = headers.get_all(http::header::AUTHORIZATION).iter().any(|v| {
        v.as_bytes()
            .get(..7)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case(b"bearer "))
    });
    let has_keys = headers.keys().any(|k| k.as_str().starts_with(HEADER_PREFIX));
    let access_count = headers.get_all(ACCESS_HEADER).iter().count();
    let secret_count = headers.get_all(SECRET_HEADER).iter().count();
    let access = headers.remove(ACCESS_HEADER);
    // Copy the secret into memory that is wiped on drop. The header's own
    // buffer is freed with the header map; it cannot be wiped in safe Rust.
    let secret = headers
        .remove(SECRET_HEADER)
        .map(|v| Zeroizing::new(v.as_bytes().to_vec()));

    if bearer && has_keys {
        return Err(AuthReject::Mixed);
    }
    if bearer && access.is_none() && secret.is_none() {
        return Err(AuthReject::Invalid(FailClass::Bearer));
    }
    let (Some(access), Some(secret)) = (access, secret) else {
        return Err(AuthReject::Invalid(FailClass::Missing));
    };
    if access_count != 1 || secret_count != 1 {
        return Err(AuthReject::Invalid(FailClass::Duplicate));
    }
    let access = match access.to_str() {
        Ok(a) if valid_access_key(a) => a.to_string(),
        _ => return Err(AuthReject::Invalid(FailClass::Malformed)),
    };
    if !valid_secret(&secret) {
        return Err(AuthReject::Invalid(FailClass::Malformed));
    }
    // valid_secret checked that every byte is printable ASCII.
    let secret = Zeroizing::new(String::from_utf8_lossy(&secret).into_owned());
    Ok(Credentials { access, secret })
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A map of fingerprints to times, holding at most [`MAX_ENTRIES`].
#[derive(Debug, Default)]
struct TimeMap(HashMap<[u8; 32], Instant>);

impl TimeMap {
    /// Inserts `fp → until`; when full, expired entries go first, then the
    /// one that expires soonest.
    fn insert(&mut self, fp: [u8; 32], until: Instant, now: Instant) {
        if !self.0.contains_key(&fp) && self.0.len() >= MAX_ENTRIES {
            self.0.retain(|_, t| *t > now);
            if self.0.len() >= MAX_ENTRIES
                && let Some(k) = self.0.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k)
            {
                self.0.remove(&k);
            }
        }
        self.0.insert(fp, until);
    }

    fn live(&self, fp: &[u8; 32], now: Instant) -> bool {
        self.0.get(fp).is_some_and(|t| *t > now)
    }
}

/// The keys-mode resolver: header checks, validation cache, known-good set,
/// failure limiter and probes (§2.2-2.4).
pub struct KeysResolver {
    k_proc: Zeroizing<[u8; 32]>,
    allowed: Option<HashSet<String>>,
    cache_ttl: Duration,
    /// `fp → valid until`.
    cache: Mutex<TimeMap>,
    /// `fp → known-good until`.
    known_good: Mutex<TimeMap>,
    /// One probe at a time per fingerprint.
    in_flight: Mutex<HashMap<[u8; 32], Weak<tokio::sync::Mutex<()>>>>,
    limiter: FailureLimiter,
    /// The unauthenticated template client; probes use it with the caller's signer.
    client: VinylDnsClient,
    region: String,
    service: String,
}

impl KeysResolver {
    /// `client` must be the unauthenticated template client.
    pub fn new(config: &Config, client: VinylDnsClient) -> Self {
        let http = config.http.as_ref();
        let mut k_proc = Zeroizing::new([0u8; 32]);
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
            .secure_random
            .fill(k_proc.as_mut())
            .expect("the system random number generator is available");
        Self {
            k_proc,
            allowed: http.and_then(|h| h.allowed_access_keys.clone()),
            cache_ttl: http.map_or(Duration::from_secs(60), |h| h.auth_cache),
            cache: Mutex::default(),
            known_good: Mutex::default(),
            in_flight: Mutex::default(),
            limiter: FailureLimiter::default(),
            client,
            region: config.signing_region.clone(),
            service: config.signing_service.clone(),
        }
    }

    fn mac(&self) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(self.k_proc.as_ref()).expect("HMAC accepts keys of any length")
    }

    /// The principal fingerprint of a key pair.
    pub fn fingerprint(&self, creds: &Credentials) -> [u8; 32] {
        let mut mac = self.mac();
        mac.update(creds.access.as_bytes());
        mac.update(&[0]);
        mac.update(creds.secret.as_bytes());
        mac.finalize().into_bytes().into()
    }

    /// The per-access-key tag the failure limiter counts by.
    pub fn ak_tag(&self, access: &str) -> [u8; 8] {
        let mut mac = self.mac();
        mac.update(access.as_bytes());
        let full: [u8; 32] = mac.finalize().into_bytes().into();
        full[..8].try_into().expect("8 of 32 bytes")
    }

    fn single_flight(&self, fp: [u8; 32]) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = lock(&self.in_flight);
        if let Some(m) = map.get(&fp).and_then(Weak::upgrade) {
            return m;
        }
        if map.len() >= MAX_ENTRIES {
            map.retain(|_, w| w.strong_count() > 0);
        }
        let m = Arc::new(tokio::sync::Mutex::new(()));
        map.insert(fp, Arc::downgrade(&m));
        m
    }

    fn audit_fail(class: FailClass, ak_tag: Option<[u8; 8]>, ip: Option<IpAddr>) {
        tracing::info!(
            target: "vinyldns_mcp::audit",
            event = "auth_fail",
            reason_class = class.as_str(),
            ak_tag = ak_tag.map(hex::encode).as_deref(),
            ip = ip.map(tracing::field::display),
        );
    }

    async fn resolve_inner(&self, parts: &mut Parts, ip: Option<IpAddr>) -> Result<Caller, AuthReject> {
        let creds = take_credentials(&mut parts.headers).inspect_err(|e| {
            if let AuthReject::Invalid(class) = e {
                Self::audit_fail(*class, None, ip);
            }
        })?;
        let ak_tag = self.ak_tag(&creds.access);
        if let Some(allowed) = &self.allowed
            && !allowed.contains(&creds.access)
        {
            Self::audit_fail(FailClass::NotAllowed, Some(ak_tag), ip);
            return Err(AuthReject::Invalid(FailClass::NotAllowed));
        }
        let fp = self.fingerprint(&creds);
        let signer = Signer::new(&creds.access, creds.secret.as_str(), &self.region, &self.service);
        let caller = Caller {
            principal: PrincipalId::Keys(fp),
            label: creds.access.clone(),
            signer: signer.clone(),
            ceiling: ToolCeiling::All,
            ip,
        };
        drop(creds);

        if lock(&self.cache).live(&fp, Instant::now()) {
            return Ok(caller);
        }
        let flight = self.single_flight(fp);
        let _turn = flight.lock().await;
        let now = Instant::now();
        // Another request may have validated the same pair while this one waited.
        if lock(&self.cache).live(&fp, now) {
            return Ok(caller);
        }
        let known_good = lock(&self.known_good).live(&fp, now);
        if !known_good {
            self.limiter.check_unknown(ak_tag, ip, now).map_err(refusal)?;
        }
        let _permit = self.limiter.probe_permit(known_good, now).map_err(refusal)?;

        let probe = self
            .client
            .with_signer(signer)
            .get("groups", &[("maxItems", Some("1".into()))])
            .await;
        let now = Instant::now();
        match probe {
            Ok(_) => {
                if !self.cache_ttl.is_zero() {
                    lock(&self.cache).insert(fp, now + self.cache_ttl, now);
                }
                lock(&self.known_good).insert(fp, now + KNOWN_GOOD_TTL, now);
                Ok(caller)
            }
            Err(ApiError::Status { status, message }) if crate::client::is_auth_failure(status, &message) => {
                self.evict(&caller.principal);
                self.limiter.record_failure(ak_tag, ip, now);
                Self::audit_fail(FailClass::Rejected, Some(ak_tag), ip);
                Err(AuthReject::Invalid(FailClass::Rejected))
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not validate credentials with VinylDNS");
                Err(AuthReject::Unavailable(Duration::from_secs(5)))
            }
        }
    }
}

fn refusal(r: Refusal) -> AuthReject {
    match r {
        Refusal::TooMany(d) => AuthReject::TooMany(d),
        Refusal::Busy(d) => AuthReject::Unavailable(d),
    }
}

impl CredentialResolver for KeysResolver {
    fn resolve(
        &self,
        parts: &mut Parts,
        ip: Option<IpAddr>,
    ) -> impl Future<Output = Result<Caller, AuthReject>> + Send {
        self.resolve_inner(parts, ip)
    }

    fn evict(&self, principal: &PrincipalId) {
        if let PrincipalId::Keys(fp) = principal {
            lock(&self.cache).0.remove(fp);
            lock(&self.known_good).0.remove(fp);
        }
    }

    fn is_trusted(&self, principal: &PrincipalId) -> bool {
        match principal {
            PrincipalId::Keys(fp) => lock(&self.known_good).live(fp, Instant::now()),
            PrincipalId::Local => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn reject(pairs: &[(&str, &str)]) -> AuthReject {
        take_credentials(&mut headers(pairs)).err().expect("rejected")
    }

    const OK: &[(&str, &str)] = &[(ACCESS_HEADER, "okAccessKey"), (SECRET_HEADER, "okSecretKey")];

    #[test]
    fn accepts_and_strips_well_formed_headers() {
        let mut h = headers(OK);
        h.insert("x-other", HeaderValue::from_static("1"));
        let c = take_credentials(&mut h).unwrap();
        assert_eq!(c.access, "okAccessKey");
        assert_eq!(c.secret.as_str(), "okSecretKey");
        assert!(h.get(ACCESS_HEADER).is_none() && h.get(SECRET_HEADER).is_none());
        assert!(h.get("x-other").is_some());
    }

    #[test]
    fn length_boundaries() {
        for (len, ok) in [(7, false), (8, true), (128, true), (129, false)] {
            let v = "a".repeat(len);
            let access = take_credentials(&mut headers(&[(ACCESS_HEADER, &v), (SECRET_HEADER, "okSecretKey")]));
            assert_eq!(access.is_ok(), ok, "access key of {len}");
            let secret = take_credentials(&mut headers(&[(ACCESS_HEADER, "okAccessKey"), (SECRET_HEADER, &v)]));
            assert_eq!(secret.is_ok(), ok, "secret of {len}");
        }
    }

    #[test]
    fn rejects_bad_shapes() {
        use FailClass::*;
        assert_eq!(reject(&[(ACCESS_HEADER, "okAccessKey")]), AuthReject::Invalid(Missing));
        assert_eq!(reject(&[]), AuthReject::Invalid(Missing));
        let dup = [
            (ACCESS_HEADER, "okAccessKey"),
            (ACCESS_HEADER, "okAccessKey"),
            (SECRET_HEADER, "okSecretKey"),
        ];
        assert_eq!(reject(&dup), AuthReject::Invalid(Duplicate));
        assert_eq!(
            reject(&[(ACCESS_HEADER, "ok-Access-Key"), (SECRET_HEADER, "okSecretKey")]),
            AuthReject::Invalid(Malformed)
        );
        assert_eq!(
            reject(&[(ACCESS_HEADER, "okAccessKey"), (SECRET_HEADER, "has a space")]),
            AuthReject::Invalid(Malformed)
        );
    }

    #[test]
    fn bearer_alone_is_401_and_with_keys_is_400() {
        assert_eq!(
            reject(&[("authorization", "Bearer abc")]),
            AuthReject::Invalid(FailClass::Bearer)
        );
        let mut mixed = OK.to_vec();
        mixed.push(("authorization", "bearer abc"));
        assert_eq!(reject(&mixed), AuthReject::Mixed);
        // Any X-VinylDNS-* header counts, and the keys are still stripped.
        let mut h = headers(&[
            ("authorization", "Bearer abc"),
            ("x-vinyldns-something", "1"),
            (SECRET_HEADER, "s3cretKey!"),
        ]);
        assert_eq!(take_credentials(&mut h).err(), Some(AuthReject::Mixed));
        assert!(h.get(SECRET_HEADER).is_none());
        // Basic auth alongside keys is not a Bearer token.
        let mut basic = OK.to_vec();
        basic.push(("authorization", "Basic abc"));
        assert!(take_credentials(&mut headers(&basic)).is_ok());
    }

    fn resolver(api: &str, cache_secs: u64) -> KeysResolver {
        let lookup = |k: &str| match k {
            "VINYLDNS_API_URL" => Some(api.to_string()),
            "VINYLDNS_MCP_TRANSPORT" => Some("http".into()),
            "VINYLDNS_MCP_HTTP_AUTH_CACHE_SECS" => Some(cache_secs.to_string()),
            _ => None,
        };
        let config = Config::from_lookup(lookup).unwrap();
        KeysResolver::new(&config, VinylDnsClient::new(&config).unwrap())
    }

    #[test]
    fn fingerprints_depend_on_both_keys_and_the_process_key() {
        let r = resolver("http://127.0.0.1:9", 60);
        let c = |a: &str, s: &str| Credentials {
            access: a.into(),
            secret: Zeroizing::new(s.into()),
        };
        let fp = r.fingerprint(&c("okAccessKey", "okSecretKey"));
        assert_eq!(fp, r.fingerprint(&c("okAccessKey", "okSecretKey")));
        assert_ne!(fp, r.fingerprint(&c("okAccessKey", "otherSecret")));
        // The separator keeps `ab|c` and `a|bc` apart.
        assert_ne!(
            r.fingerprint(&c("abcdefghi", "jklmnopq")),
            r.fingerprint(&c("abcdefgh", "ijklmnopq"))
        );
        assert_eq!(r.ak_tag("okAccessKey"), r.ak_tag("okAccessKey"));
        assert_ne!(r.ak_tag("okAccessKey"), r.ak_tag("otherAccessKey"));
        let other = resolver("http://127.0.0.1:9", 60);
        assert_ne!(fp, other.fingerprint(&c("okAccessKey", "okSecretKey")));
    }

    fn parts(pairs: &[(&str, &str)]) -> Parts {
        let mut req = http::Request::builder().uri("/mcp");
        for (k, v) in pairs {
            req = req.header(*k, *v);
        }
        req.body(()).unwrap().into_parts().0
    }

    #[tokio::test]
    async fn probes_once_then_caches_and_evicts_on_rejection() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let api = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/groups"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"groups":[]}"#))
            .up_to_n_times(1)
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .and(path("/groups"))
            .respond_with(ResponseTemplate::new(401).set_body_string("Authentication Failed"))
            .mount(&api)
            .await;
        let r = resolver(&api.uri(), 60);
        let caller = r.resolve(&mut parts(OK), None).await.unwrap();
        assert_eq!(caller.label, "okAccessKey");
        assert!(r.is_trusted(&caller.principal));
        // Cached: no second probe, although the API would now say 401.
        r.resolve(&mut parts(OK), None).await.unwrap();
        assert_eq!(api.received_requests().await.unwrap().len(), 1);
        // A 401 on a later call evicts; the next request probes and is refused.
        r.evict(&caller.principal);
        assert!(!r.is_trusted(&caller.principal));
        assert_eq!(
            r.resolve(&mut parts(OK), None).await.unwrap_err(),
            AuthReject::Invalid(FailClass::Rejected)
        );
    }

    #[tokio::test]
    async fn zero_cache_probes_every_time_and_errors_are_503() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let api = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .up_to_n_times(2)
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&api)
            .await;
        let r = resolver(&api.uri(), 0);
        r.resolve(&mut parts(OK), None).await.unwrap();
        r.resolve(&mut parts(OK), None).await.unwrap();
        assert!(matches!(
            r.resolve(&mut parts(OK), None).await.unwrap_err(),
            AuthReject::Unavailable(_)
        ));
        assert_eq!(api.received_requests().await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn allowlist_refuses_without_probing() {
        let lookup = |k: &str| match k {
            "VINYLDNS_API_URL" => Some("http://127.0.0.1:9".to_string()),
            "VINYLDNS_MCP_TRANSPORT" => Some("http".into()),
            "VINYLDNS_MCP_HTTP_ALLOWED_ACCESS_KEYS" => Some("someOtherKey".into()),
            _ => None,
        };
        let config = Config::from_lookup(lookup).unwrap();
        let r = KeysResolver::new(&config, VinylDnsClient::new(&config).unwrap());
        assert_eq!(
            r.resolve(&mut parts(OK), None).await.unwrap_err(),
            AuthReject::Invalid(FailClass::NotAllowed)
        );
    }

    #[tokio::test]
    async fn a_403_that_is_not_an_auth_failure_is_not_counted() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let api = MockServer::start().await;
        // E.g. a web application firewall in front of VinylDNS.
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(403).set_body_string("Request blocked"))
            .mount(&api)
            .await;
        let r = resolver(&api.uri(), 60);
        assert_eq!(
            r.resolve(&mut parts(OK), None).await.unwrap_err(),
            AuthReject::Unavailable(Duration::from_secs(5))
        );
    }

    #[tokio::test]
    async fn known_good_bypasses_the_limiter_until_revoked() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let api = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .up_to_n_times(1)
            .mount(&api)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(401).set_body_string("Authentication Failed: bad signature"))
            .mount(&api)
            .await;
        let mut r = resolver(&api.uri(), 60);
        // Keep the global probe rate out of the way of what is tested here.
        r.limiter = FailureLimiter::with_probe_rate(1000);
        let good = r.resolve(&mut parts(OK), None).await.unwrap();
        // Someone who knows the access key burns its failure budget.
        for i in 0..=crate::http::limits::AK_FAILURES {
            let secret = format!("wrongSecret{i}");
            let wrong = [(ACCESS_HEADER, "okAccessKey"), (SECRET_HEADER, secret.as_str())];
            assert_eq!(
                r.resolve(&mut parts(&wrong), None).await.unwrap_err(),
                AuthReject::Invalid(FailClass::Rejected)
            );
        }
        // The real owner is not slowed down.
        r.resolve(&mut parts(OK), None).await.unwrap();
        // Once revoked, the pair is unknown again and meets the slow-down.
        r.evict(&good.principal);
        assert_eq!(
            r.resolve(&mut parts(OK), None).await.unwrap_err(),
            AuthReject::Invalid(FailClass::Rejected)
        );
        assert!(matches!(
            r.resolve(&mut parts(OK), None).await.unwrap_err(),
            AuthReject::TooMany(_)
        ));
    }
}
