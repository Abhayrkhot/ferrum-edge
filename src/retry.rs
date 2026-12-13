//! Retry policy: which failures are retryable, a retry budget, and jittered backoff.
//!
//! Retries are what turn a backend crash into zero client-visible errors, and also what turn a
//! partial outage into a full one when every client multiplies its load. Two rules prevent the
//! second outcome:
//!
//! * A retry budget caps retries at `budget_ratio` of original requests, plus a small per-second
//!   floor so low-volume pools can still retry. When the budget is spent, the original failure is
//!   returned instead of retrying.
//! * Only failures that are safe to repeat are retried: a connect failure (the request was never
//!   sent) for any method, and resets, timeouts and gateway errors only for idempotent methods.
//!
//! Retries always go to a backend that has not been tried yet for that request.

use std::{
    sync::atomic::{AtomicI64, AtomicU64, Ordering},
    time::Duration,
};

use http::Method;

use crate::config::RetrySettings;

const MILLI: i64 = 1_000;
/// Upper bound on banked retries, so a long quiet period cannot fund a retry storm.
const MAX_BANKED_RETRIES: i64 = 1_000;

/// Sentinel for "never refilled": the first refill grants one second of the floor, so a fresh
/// pool can retry immediately.
const NEVER: u64 = u64::MAX;

pub(crate) struct RetryBudget {
    /// Banked retries in thousandths.
    tokens: AtomicI64,
    last_refill_ms: AtomicU64,
}

impl Default for RetryBudget {
    fn default() -> Self {
        Self {
            tokens: AtomicI64::new(0),
            last_refill_ms: AtomicU64::new(NEVER),
        }
    }
}

impl RetryBudget {
    /// Credits `budget_ratio` of a retry for an original request.
    ///
    /// Deposits a whole retry with probability `budget_ratio` instead of a fraction every time:
    /// the expected credit is identical, and the shared counter is written on one request in five
    /// (at the default ratio) instead of on every request.
    pub fn deposit(&self, settings: &RetrySettings) {
        if settings.budget_ratio > 0.0 && fastrand::f64() < settings.budget_ratio {
            self.add(MILLI);
        }
    }

    /// Takes one retry from the budget if one is available.
    pub fn try_withdraw(&self, settings: &RetrySettings, now_ms: u64) -> bool {
        self.refill(settings, now_ms);
        let mut tokens = self.tokens.load(Ordering::Acquire);
        while tokens >= MILLI {
            match self.tokens.compare_exchange_weak(
                tokens,
                tokens - MILLI,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => tokens = actual,
            }
        }
        false
    }

    fn refill(&self, settings: &RetrySettings, now_ms: u64) {
        if settings.budget_min_per_second == 0 {
            return;
        }
        let last = self.last_refill_ms.load(Ordering::Acquire);
        let elapsed = if last == NEVER {
            1_000
        } else {
            now_ms.saturating_sub(last)
        };
        if elapsed == 0 {
            return;
        }
        if self
            .last_refill_ms
            .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            // min_per_second retries per 1000 ms is min_per_second milli-retries per ms.
            let credit = (elapsed.min(10_000) as i64) * i64::from(settings.budget_min_per_second);
            self.add(credit);
        }
    }

    fn add(&self, credit: i64) {
        let mut tokens = self.tokens.load(Ordering::Acquire);
        loop {
            let next = (tokens + credit).min(MAX_BANKED_RETRIES * MILLI);
            match self.tokens.compare_exchange_weak(
                tokens,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => tokens = actual,
            }
        }
    }
}

/// RFC 9110 section 9.2.2.
pub(crate) fn is_idempotent(method: &Method) -> bool {
    matches!(
        *method,
        Method::GET | Method::HEAD | Method::OPTIONS | Method::TRACE | Method::PUT | Method::DELETE
    )
}

/// Full-jitter exponential backoff: uniform in `[0, min(max, base * 2^(retry - 1))]`.
pub(crate) fn backoff(retry: u32, settings: &RetrySettings) -> Duration {
    let ceiling = settings
        .backoff_base
        .saturating_mul(1 << retry.saturating_sub(1).min(16))
        .min(settings.backoff_max);
    let ceiling_us = ceiling.as_micros() as u64;
    if ceiling_us == 0 {
        return Duration::ZERO;
    }
    Duration::from_micros(fastrand::u64(0..=ceiling_us))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RetryOn, RetryOnSet};

    fn settings(ratio: f64, floor: u32) -> RetrySettings {
        RetrySettings {
            attempts: 2,
            on: RetryOnSet::from_slice(&[RetryOn::ConnectFailure]),
            budget_ratio: ratio,
            budget_min_per_second: floor,
            backoff_base: Duration::from_millis(10),
            backoff_max: Duration::from_millis(100),
            max_replay_body_bytes: 1024,
        }
    }

    #[test]
    fn budget_allows_the_configured_fraction_of_requests() {
        let s = settings(0.2, 0);
        let budget = RetryBudget::default();
        for _ in 0..4_000 {
            budget.deposit(&s);
        }
        let retries = (0..4_000).filter(|_| budget.try_withdraw(&s, 0)).count();
        // Binomial(4000, 0.2): mean 800, standard deviation about 25.
        assert!((700..=900).contains(&retries), "{retries}");
        let none = settings(0.0, 0);
        let empty = RetryBudget::default();
        for _ in 0..1_000 {
            empty.deposit(&none);
        }
        assert!(!empty.try_withdraw(&none, 0));
    }

    #[test]
    fn floor_refills_over_time_without_traffic() {
        let s = settings(0.0, 10);
        let budget = RetryBudget::default();
        let at_start = (0..20).filter(|_| budget.try_withdraw(&s, 0)).count();
        assert_eq!(
            at_start, 10,
            "a fresh pool starts with one second of the floor"
        );
        assert!(
            budget.try_withdraw(&s, 100),
            "10/s gives one retry per 100 ms"
        );
        assert!(!budget.try_withdraw(&s, 100));
        let after_a_second = (0..20).filter(|_| budget.try_withdraw(&s, 1_100)).count();
        assert_eq!(after_a_second, 10);
    }

    #[test]
    fn banked_retries_are_capped() {
        let s = settings(1.0, 0);
        let budget = RetryBudget::default();
        for _ in 0..5_000 {
            budget.deposit(&s);
        }
        let retries = (0..5_000).filter(|_| budget.try_withdraw(&s, 0)).count();
        assert_eq!(retries as i64, MAX_BANKED_RETRIES);
    }

    #[test]
    fn idempotency_follows_rfc_9110() {
        for method in [
            Method::GET,
            Method::HEAD,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ] {
            assert!(is_idempotent(&method), "{method}");
        }
        for method in [Method::POST, Method::PATCH, Method::CONNECT] {
            assert!(!is_idempotent(&method), "{method}");
        }
    }

    #[test]
    fn backoff_is_bounded_by_the_exponential_ceiling() {
        let s = settings(0.2, 10);
        for _ in 0..1_000 {
            assert!(backoff(1, &s) <= Duration::from_millis(10));
            assert!(backoff(2, &s) <= Duration::from_millis(20));
            assert!(backoff(9, &s) <= Duration::from_millis(100));
        }
    }
}
