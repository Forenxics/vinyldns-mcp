//! Rate limits, the failed-authentication limiter and concurrency permits of
//! the HTTP transport. Every map here is bounded, and every per-caller limit
//! is keyed by [`PrincipalId`].

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::pending::PrincipalId;

/// Upper bound on the entries of each per-key map.
const MAX_KEYS: usize = 10_000;
/// The window over which failed authentications are counted.
pub const FAILURE_WINDOW: Duration = Duration::from_secs(300);
/// Failures per access key before its probes are slowed down.
pub const AK_FAILURES: usize = 10;
/// How often a slowed-down access key may be probed.
pub const AK_SLOW_INTERVAL: Duration = Duration::from_secs(2);
/// Failures per client address before it is refused for a while.
pub const IP_FAILURES: usize = 20;
/// Concurrent probes of VinylDNS in total, of which [`RESERVED_PROBES`] are
/// kept for known-good callers.
pub const MAX_PROBES: usize = 4;
pub const RESERVED_PROBES: usize = 2;
/// Probes per second in total.
pub const PROBES_PER_SEC: u32 = 10;
/// How long a tool call waits for a permit before "server busy".
pub const PERMIT_WAIT: Duration = Duration::from_secs(5);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every critical section leaves the maps consistent, so a poisoned lock is safe to reuse.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Inserts into a map that may hold at most [`MAX_KEYS`] entries: when it is
/// full, entries `stale` says are no longer needed go first, then the one
/// `age` ranks oldest.
fn bounded_entry<'a, K: Eq + Hash + Clone, V>(
    map: &'a mut HashMap<K, V>,
    key: &K,
    new: impl FnOnce() -> V,
    stale: impl Fn(&V) -> bool,
    age: impl Fn(&V) -> Instant,
) -> &'a mut V {
    if !map.contains_key(key) && map.len() >= MAX_KEYS {
        map.retain(|_, v| !stale(v));
        if map.len() >= MAX_KEYS
            && let Some(oldest) = map.iter().min_by_key(|(_, v)| age(v)).map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
    map.entry(key.clone()).or_insert_with(new)
}

/// The key per-client limits count by: an IPv4 address (also when written
/// IPv4-mapped), or an IPv6 /64, since one host usually controls a whole /64.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & !((1u128 << 64) - 1))),
        },
    }
}

/// A token bucket: `rate` tokens per second, holding at most `burst`.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    rate: f64,
    burst: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(rate: u32, burst: u32, now: Instant) -> Self {
        Self {
            rate: f64::from(rate),
            burst: f64::from(burst),
            tokens: f64::from(burst),
            last: now,
        }
    }

    /// Takes a token, or says how long until one is available.
    pub fn take(&mut self, now: Instant) -> Result<(), Duration> {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            Err(Duration::from_secs_f64((1.0 - self.tokens) / self.rate))
        }
    }

    fn is_full(&self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens + elapsed * self.rate >= self.burst
    }
}

/// Why the failure limiter refused a probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// 429: this access key or address failed too often; retry after this long.
    TooMany(Duration),
    /// 503: the server is probing VinylDNS as fast as it allows.
    Busy(Duration),
}

#[derive(Debug, Default)]
struct Failures {
    times: VecDeque<Instant>,
    /// When a slowed-down access key may next be probed.
    next_probe: Option<Instant>,
}

impl Failures {
    fn prune(&mut self, now: Instant) {
        while self
            .times
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= FAILURE_WINDOW)
        {
            self.times.pop_front();
        }
    }

    fn last(&self) -> Instant {
        self.times.back().copied().unwrap_or_else(Instant::now)
    }

    fn record(&mut self, now: Instant, cap: usize) {
        self.prune(now);
        if self.times.len() >= cap * 2 {
            // Enough to decide; do not grow without bound under attack.
            self.times.pop_front();
        }
        self.times.push_back(now);
    }
}

/// Limits on probing VinylDNS with credentials that are not known to be
/// good (design §2.4). Callers whose key pair is cached or known-good skip
/// the per-key and per-address limits.
#[derive(Debug)]
pub struct FailureLimiter {
    by_key: Mutex<HashMap<[u8; 8], Failures>>,
    by_ip: Mutex<HashMap<IpAddr, Failures>>,
    rate: Mutex<TokenBucket>,
    general: Arc<Semaphore>,
    reserved: Arc<Semaphore>,
}

impl Default for FailureLimiter {
    fn default() -> Self {
        Self::with_probe_rate(PROBES_PER_SEC)
    }
}

impl FailureLimiter {
    /// A limiter allowing `rate` probes per second in total (tests raise it).
    pub fn with_probe_rate(rate: u32) -> Self {
        Self {
            by_key: Mutex::default(),
            by_ip: Mutex::default(),
            rate: Mutex::new(TokenBucket::new(rate, rate, Instant::now())),
            general: Arc::new(Semaphore::new(MAX_PROBES - RESERVED_PROBES)),
            reserved: Arc::new(Semaphore::new(RESERVED_PROBES)),
        }
    }

    /// Whether an unknown key pair for access key `ak_tag`, sent from `ip`,
    /// may be probed now. A slowed-down access key gets one probe every
    /// [`AK_SLOW_INTERVAL`]: it is delayed, never locked out.
    pub fn check_unknown(&self, ak_tag: [u8; 8], ip: Option<IpAddr>, now: Instant) -> Result<(), Refusal> {
        if let Some(ip) = ip.map(client_key) {
            let mut by_ip = lock(&self.by_ip);
            if let Some(f) = by_ip.get_mut(&ip) {
                f.prune(now);
                if f.times.len() >= IP_FAILURES {
                    let oldest = f.times[f.times.len() - IP_FAILURES];
                    return Err(Refusal::TooMany(
                        FAILURE_WINDOW.saturating_sub(now.saturating_duration_since(oldest)),
                    ));
                }
            }
        }
        let mut by_key = lock(&self.by_key);
        if let Some(f) = by_key.get_mut(&ak_tag) {
            f.prune(now);
            if f.times.len() > AK_FAILURES {
                match f.next_probe {
                    Some(at) if at > now => return Err(Refusal::TooMany(at.saturating_duration_since(now))),
                    _ => f.next_probe = Some(now + AK_SLOW_INTERVAL),
                }
            }
        }
        Ok(())
    }

    /// Records a rejected key pair.
    pub fn record_failure(&self, ak_tag: [u8; 8], ip: Option<IpAddr>, now: Instant) {
        let ip = ip.map(client_key);
        let stale = |f: &Failures| {
            f.times
                .back()
                .is_none_or(|t| now.saturating_duration_since(*t) >= FAILURE_WINDOW)
        };
        bounded_entry(
            &mut lock(&self.by_key),
            &ak_tag,
            Failures::default,
            stale,
            Failures::last,
        )
        .record(now, AK_FAILURES);
        if let Some(ip) = ip {
            bounded_entry(&mut lock(&self.by_ip), &ip, Failures::default, stale, Failures::last)
                .record(now, IP_FAILURES);
        }
    }

    /// A permit to probe VinylDNS. Known-good callers may also use the
    /// reserved permits, so a flood of bad keys cannot lock real users out.
    pub fn probe_permit(&self, known_good: bool, now: Instant) -> Result<OwnedSemaphorePermit, Refusal> {
        let busy = Refusal::Busy(Duration::from_secs(1));
        let permit = Arc::clone(&self.general).try_acquire_owned().or_else(|_| {
            if known_good {
                Arc::clone(&self.reserved).try_acquire_owned().map_err(|_| busy)
            } else {
                Err(busy)
            }
        })?;
        // Known-good callers are real users re-validating (at most once per
        // cache period each), so a flood of unknown keys must not use up
        // their rate: only unknown keys draw on the shared bucket.
        if !known_good {
            lock(&self.rate).take(now).map_err(Refusal::Busy)?;
        }
        Ok(permit)
    }
}

/// Requests per second per principal (design §1.7).
#[derive(Debug)]
pub struct RequestRates {
    rate: u32,
    buckets: Mutex<HashMap<PrincipalId, TokenBucket>>,
}

impl RequestRates {
    /// `rate` requests per second per principal, with a burst of twice that.
    pub fn new(rate: u32) -> Self {
        Self {
            rate,
            buckets: Mutex::default(),
        }
    }

    pub fn check(&self, principal: &PrincipalId, now: Instant) -> Result<(), Duration> {
        let rate = self.rate;
        let mut buckets = lock(&self.buckets);
        bounded_entry(
            &mut buckets,
            principal,
            || TokenBucket::new(rate, rate.saturating_mul(2), now),
            |b| b.is_full(now),
            |b| b.last,
        )
        .take(now)
    }
}

/// A pool of permits with a per-principal share: at most `total` holders,
/// and at most `per_principal` of them for one principal.
#[derive(Debug)]
pub struct SharedPermits {
    total: Arc<Semaphore>,
    per_principal: usize,
    held: Arc<Mutex<HashMap<PrincipalId, usize>>>,
}

/// One unit of a principal's share; dropping it gives the unit back.
#[derive(Debug)]
struct Share {
    principal: PrincipalId,
    held: Arc<Mutex<HashMap<PrincipalId, usize>>>,
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut held = lock(&self.held);
        if let Some(n) = held.get_mut(&self.principal) {
            *n -= 1;
            if *n == 0 {
                held.remove(&self.principal);
            }
        }
    }
}

/// Held while the work runs; dropping it gives the permit back.
#[derive(Debug)]
pub struct Permit {
    _total: OwnedSemaphorePermit,
    _share: Share,
}

impl SharedPermits {
    pub fn new(total: usize, per_principal: usize) -> Self {
        Self {
            total: Arc::new(Semaphore::new(total)),
            per_principal,
            held: Arc::default(),
        }
    }

    fn try_share(&self, principal: &PrincipalId) -> Option<Share> {
        let mut held = lock(&self.held);
        let n = held.entry(principal.clone()).or_insert(0);
        if *n < self.per_principal {
            *n += 1;
            Some(Share {
                principal: principal.clone(),
                held: Arc::clone(&self.held),
            })
        } else {
            if *n == 0 {
                held.remove(principal);
            }
            None
        }
    }

    /// Waits up to `wait` for a permit. `None` means the server is busy.
    /// Cancel-safe: if this future is dropped, nothing stays taken.
    pub async fn acquire(&self, principal: &PrincipalId, wait: Duration) -> Option<Permit> {
        let deadline = tokio::time::Instant::now() + wait;
        // The per-principal share comes first, so one caller queuing many
        // calls cannot hold the shared permits while it waits.
        let share = loop {
            if let Some(share) = self.try_share(principal) {
                break share;
            }
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let total = tokio::time::timeout_at(deadline, Arc::clone(&self.total).acquire_owned())
            .await
            .ok()?
            .ok()?;
        Some(Permit {
            _total: total,
            _share: share,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(n: u8) -> PrincipalId {
        PrincipalId::Keys([n; 32])
    }

    #[test]
    fn token_bucket_refills() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(2, 2, t0);
        assert!(b.take(t0).is_ok());
        assert!(b.take(t0).is_ok());
        let wait = b.take(t0).unwrap_err();
        assert!(wait <= Duration::from_millis(500) && wait > Duration::ZERO);
        assert!(b.take(t0 + Duration::from_millis(500)).is_ok());
    }

    #[test]
    fn request_rate_is_per_principal() {
        let rates = RequestRates::new(1);
        let now = Instant::now();
        assert!(rates.check(&p(1), now).is_ok());
        assert!(rates.check(&p(1), now).is_ok()); // burst 2
        assert!(rates.check(&p(1), now).is_err());
        assert!(rates.check(&p(2), now).is_ok());
    }

    #[test]
    fn access_key_is_slowed_not_locked_out() {
        let l = FailureLimiter::default();
        let t0 = Instant::now();
        let ak = [7; 8];
        for _ in 0..=AK_FAILURES {
            assert!(l.check_unknown(ak, None, t0).is_ok());
            l.record_failure(ak, None, t0);
        }
        // Over the threshold: one probe now, then one per interval.
        assert!(l.check_unknown(ak, None, t0).is_ok());
        assert!(matches!(l.check_unknown(ak, None, t0), Err(Refusal::TooMany(_))));
        assert!(l.check_unknown(ak, None, t0 + AK_SLOW_INTERVAL).is_ok());
        // Another access key is unaffected.
        assert!(l.check_unknown([8; 8], None, t0).is_ok());
        // The window passes.
        assert!(l.check_unknown(ak, None, t0 + FAILURE_WINDOW).is_ok());
        assert!(l.check_unknown(ak, None, t0 + FAILURE_WINDOW).is_ok());
    }

    #[test]
    fn address_is_refused_after_too_many_failures() {
        let l = FailureLimiter::default();
        let t0 = Instant::now();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for i in 0..IP_FAILURES {
            l.record_failure([i as u8; 8], Some(ip), t0);
        }
        assert!(matches!(
            l.check_unknown([99; 8], Some(ip), t0),
            Err(Refusal::TooMany(_))
        ));
        assert!(l.check_unknown([99; 8], Some("192.0.2.2".parse().unwrap()), t0).is_ok());
        assert!(l.check_unknown([99; 8], None, t0).is_ok());
        assert!(l.check_unknown([99; 8], Some(ip), t0 + FAILURE_WINDOW).is_ok());
    }

    #[test]
    fn probe_permits_reserve_some_for_known_good() {
        let l = FailureLimiter::default();
        let now = Instant::now();
        let a = l.probe_permit(false, now).unwrap();
        let b = l.probe_permit(false, now).unwrap();
        assert!(matches!(l.probe_permit(false, now), Err(Refusal::Busy(_))));
        let c = l.probe_permit(true, now).unwrap();
        let d = l.probe_permit(true, now).unwrap();
        assert!(l.probe_permit(true, now).is_err());
        drop((a, b, c, d));
        assert!(l.probe_permit(false, now).is_ok());
    }

    #[test]
    fn probe_rate_limits_unknown_keys_only() {
        let l = FailureLimiter::default();
        let now = Instant::now();
        for _ in 0..PROBES_PER_SEC {
            drop(l.probe_permit(false, now).unwrap());
        }
        assert!(matches!(l.probe_permit(false, now), Err(Refusal::Busy(_))));
        // A flood of unknown keys does not lock out known-good users.
        assert!(l.probe_permit(true, now).is_ok());
    }

    #[test]
    fn clients_are_keyed_by_ipv4_or_ipv6_64() {
        let k = |s: &str| client_key(s.parse().unwrap());
        assert_eq!(k("192.0.2.1"), k("::ffff:192.0.2.1"));
        assert_eq!(k("2001:db8:1:2::1"), k("2001:db8:1:2:ffff::9"));
        assert_ne!(k("2001:db8:1:2::1"), k("2001:db8:1:3::1"));
    }

    #[test]
    fn rotating_ipv6_addresses_in_one_64_share_a_bucket() {
        let l = FailureLimiter::default();
        let t0 = Instant::now();
        for i in 0..IP_FAILURES {
            let ip: IpAddr = format!("2001:db8::{:x}", i + 1).parse().unwrap();
            l.record_failure([i as u8; 8], Some(ip), t0);
        }
        let fresh: IpAddr = "2001:db8::ffff".parse().unwrap();
        assert!(matches!(
            l.check_unknown([99; 8], Some(fresh), t0),
            Err(Refusal::TooMany(_))
        ));
    }

    #[test]
    fn bounded_maps_stay_bounded() {
        let l = FailureLimiter::default();
        let now = Instant::now();
        for i in 0..(MAX_KEYS as u32 + 50) {
            let b = i.to_be_bytes();
            l.record_failure([b[0], b[1], b[2], b[3], 0, 0, 0, 0], None, now);
        }
        assert_eq!(lock(&l.by_key).len(), MAX_KEYS);
    }

    #[tokio::test]
    async fn shared_permits_cap_total_and_per_principal() {
        let permits = SharedPermits::new(3, 2);
        let wait = Duration::from_millis(100);
        let a1 = permits.acquire(&p(1), wait).await.unwrap();
        let _a2 = permits.acquire(&p(1), wait).await.unwrap();
        assert!(permits.acquire(&p(1), wait).await.is_none(), "per-principal share");
        let _b1 = permits.acquire(&p(2), wait).await.unwrap();
        assert!(permits.acquire(&p(2), wait).await.is_none(), "total");
        drop(a1);
        assert!(permits.acquire(&p(2), wait).await.is_some());
        assert!(lock(&permits.held).get(&p(1)).is_some());
    }

    #[tokio::test]
    async fn cancelled_waits_give_their_share_back() {
        let permits = SharedPermits::new(1, 2);
        let _hold = permits.acquire(&p(9), Duration::from_millis(10)).await.unwrap();
        // p(1) gets its share, then waits for the total; drop that wait.
        for _ in 0..5 {
            let who = p(1);
            let wait = permits.acquire(&who, Duration::from_secs(10));
            assert!(tokio::time::timeout(Duration::from_millis(20), wait).await.is_err());
        }
        assert!(lock(&permits.held).get(&p(1)).is_none(), "no share leaked");
    }
}
