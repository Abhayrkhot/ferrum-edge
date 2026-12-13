//! Token-bucket rate limiting with the generic cell rate algorithm (GCRA).
//!
//! GCRA stores one number per key, the theoretical arrival time (TAT) of the next request, which
//! makes it equivalent to a token bucket of `burst` tokens refilled at `rate` per second while
//! needing no refill timer. The route-wide key is a single atomic updated with compare-and-swap.
//! Per-client and per-header keys live in a sharded map; idle entries are swept, and when a shard
//! is full of active clients the limiter fails open and counts it, rather than growing without
//! bound or blocking traffic.

use std::{
    collections::HashMap,
    hash::{BuildHasher, Hash},
    net::IpAddr,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use http::HeaderMap;

use crate::config::{RateLimitKey, RateLimitSpec};

const SHARDS: usize = 64;
const MAX_KEYS_PER_SHARD: usize = 4_096;

#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum Key {
    Ip(IpAddr),
    Text(Box<str>),
}

pub(crate) struct RateLimiter {
    spec: RateLimitSpec,
    interval_ns: u64,
    tolerance_ns: u64,
    route_tat: AtomicU64,
    shards: Box<[Mutex<HashMap<Key, u64>>]>,
    hasher: std::collections::hash_map::RandomState,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Allow,
    /// Rejected; the caller may retry after this long.
    Deny(Duration),
    /// The key table is full; allowed without being counted.
    AllowUntracked,
}

impl RateLimiter {
    pub fn new(spec: RateLimitSpec) -> Self {
        let interval_ns = (1e9 / spec.requests_per_second).max(1.0) as u64;
        Self {
            interval_ns,
            tolerance_ns: interval_ns.saturating_mul(u64::from(spec.burst)),
            spec,
            route_tat: AtomicU64::new(0),
            shards: (0..SHARDS).map(|_| Mutex::new(HashMap::new())).collect(),
            hasher: Default::default(),
        }
    }

    pub fn check(&self, headers: &HeaderMap, client: IpAddr, now_ns: u64) -> Decision {
        let key = match &self.spec.key {
            RateLimitKey::Route => return self.check_route(now_ns),
            RateLimitKey::ClientIp => Key::Ip(client),
            RateLimitKey::Header(name) => Key::Text(
                headers
                    .get(name)
                    .map(|value| String::from_utf8_lossy(value.as_bytes()).into())
                    .unwrap_or_else(|| "".into()),
            ),
        };
        let shard = &self.shards[self.hasher.hash_one(&key) as usize % SHARDS];
        let mut table = shard.lock().unwrap_or_else(|e| e.into_inner());
        if !table.contains_key(&key) && table.len() >= MAX_KEYS_PER_SHARD {
            table.retain(|_, tat| *tat > now_ns);
            if table.len() >= MAX_KEYS_PER_SHARD {
                return Decision::AllowUntracked;
            }
        }
        let tat = table.entry(key).or_insert(0);
        match self.gcra(*tat, now_ns) {
            Ok(next) => {
                *tat = next;
                Decision::Allow
            }
            Err(wait) => Decision::Deny(wait),
        }
    }

    fn check_route(&self, now_ns: u64) -> Decision {
        let mut current = self.route_tat.load(Ordering::Acquire);
        loop {
            match self.gcra(current, now_ns) {
                Err(wait) => return Decision::Deny(wait),
                Ok(next) => match self.route_tat.compare_exchange_weak(
                    current,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Decision::Allow,
                    Err(actual) => current = actual,
                },
            }
        }
    }

    /// Returns the new TAT if a request at `now` conforms, else how long until it would.
    fn gcra(&self, tat: u64, now: u64) -> Result<u64, Duration> {
        let next = tat.max(now).saturating_add(self.interval_ns);
        let allowed_at = next.saturating_sub(self.tolerance_ns);
        if now < allowed_at {
            Err(Duration::from_nanos(allowed_at - now))
        } else {
            Ok(next)
        }
    }

    /// Drops entries whose bucket has fully refilled; they carry no information.
    pub fn sweep(&self, now_ns: u64) {
        for shard in self.shards.iter() {
            shard
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|_, tat| *tat > now_ns);
        }
    }

    #[cfg(test)]
    fn tracked_keys(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| shard.lock().unwrap().len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderName, HeaderValue};

    const SECOND: u64 = 1_000_000_000;

    fn limiter(rps: f64, burst: u32, key: RateLimitKey) -> RateLimiter {
        RateLimiter::new(RateLimitSpec {
            requests_per_second: rps,
            burst,
            key,
        })
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    #[test]
    fn allows_a_burst_then_the_sustained_rate() {
        let limiter = limiter(10.0, 5, RateLimitKey::ClientIp);
        let headers = HeaderMap::new();
        let t0 = 100 * SECOND;
        for _ in 0..5 {
            assert_eq!(limiter.check(&headers, ip(1), t0), Decision::Allow);
        }
        match limiter.check(&headers, ip(1), t0) {
            Decision::Deny(wait) => assert_eq!(wait, Duration::from_millis(100)),
            other => panic!("expected deny, got {other:?}"),
        }
        assert_eq!(
            limiter.check(&headers, ip(1), t0 + SECOND / 10),
            Decision::Allow
        );
        // Over ten seconds exactly the rate (plus the burst already spent) is admitted.
        let mut allowed = 0;
        for step in 0..1_000 {
            let now = t0 + SECOND / 10 + step * (10 * SECOND / 1_000);
            if limiter.check(&headers, ip(1), now) == Decision::Allow {
                allowed += 1;
            }
        }
        assert!((99..=101).contains(&allowed), "{allowed}");
    }

    #[test]
    fn clients_have_independent_buckets() {
        let limiter = limiter(1.0, 1, RateLimitKey::ClientIp);
        let headers = HeaderMap::new();
        assert_eq!(limiter.check(&headers, ip(1), SECOND), Decision::Allow);
        assert!(matches!(
            limiter.check(&headers, ip(1), SECOND),
            Decision::Deny(_)
        ));
        assert_eq!(limiter.check(&headers, ip(2), SECOND), Decision::Allow);
    }

    #[test]
    fn header_keys_share_a_bucket_per_value() {
        let name = HeaderName::from_static("x-api-key");
        let limiter = limiter(1.0, 1, RateLimitKey::Header(name.clone()));
        let mut a = HeaderMap::new();
        a.insert(&name, HeaderValue::from_static("alpha"));
        let mut b = HeaderMap::new();
        b.insert(&name, HeaderValue::from_static("beta"));
        assert_eq!(limiter.check(&a, ip(1), SECOND), Decision::Allow);
        assert!(matches!(
            limiter.check(&a, ip(2), SECOND),
            Decision::Deny(_)
        ));
        assert_eq!(limiter.check(&b, ip(1), SECOND), Decision::Allow);
        let anonymous = HeaderMap::new();
        assert_eq!(limiter.check(&anonymous, ip(3), SECOND), Decision::Allow);
        assert!(matches!(
            limiter.check(&anonymous, ip(4), SECOND),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn route_key_is_shared_and_lock_free() {
        let limiter = std::sync::Arc::new(limiter(1_000.0, 100, RateLimitKey::Route));
        let allowed = std::sync::Arc::new(AtomicU64::new(0));
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let (limiter, allowed) = (limiter.clone(), allowed.clone());
                std::thread::spawn(move || {
                    for _ in 0..1_000 {
                        if limiter.check(&HeaderMap::new(), ip(i), SECOND) == Decision::Allow {
                            allowed.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(
            allowed.load(Ordering::Relaxed),
            100,
            "exactly the burst at one instant"
        );
    }

    #[test]
    fn idle_entries_are_swept() {
        let limiter = limiter(10.0, 1, RateLimitKey::ClientIp);
        for last in 0..50 {
            limiter.check(&HeaderMap::new(), ip(last), SECOND);
        }
        assert_eq!(limiter.tracked_keys(), 50);
        limiter.sweep(SECOND + SECOND / 20);
        assert_eq!(
            limiter.tracked_keys(),
            50,
            "buckets still refilling are kept"
        );
        limiter.sweep(2 * SECOND);
        assert_eq!(limiter.tracked_keys(), 0);
    }
}
