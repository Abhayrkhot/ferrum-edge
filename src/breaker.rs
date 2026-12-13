//! Passive circuit breaker: closed, open and half-open states.
//!
//! The closed state, which carries almost all traffic, is a single atomic load on the hot path.
//! Open and half-open transitions take a per-backend mutex; they only happen while a backend is
//! failing, so the lock is never contended by healthy traffic.
//!
//! State and a generation counter share one atomic word. Every transition bumps the generation,
//! and each admitted request carries the generation it was admitted under. Outcomes from an older
//! generation are ignored, so a slow request that was admitted before the circuit opened cannot
//! close it again when it finally succeeds, and a stale failure cannot re-open a circuit that has
//! since recovered.

use std::sync::{
    Mutex,
    atomic::{AtomicU32, AtomicU64, Ordering},
};
use std::time::Duration;

use crate::config::BreakerSettings;

const CLOSED: u64 = 0;
const OPEN: u64 = 1;
const HALF_OPEN: u64 = 2;
const STATE_MASK: u64 = 0b11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

impl BreakerState {
    pub fn as_gauge(self) -> u64 {
        match self {
            Self::Closed => 0,
            Self::Open => 1,
            Self::HalfOpen => 2,
        }
    }
}

/// Proof that a request was admitted, and under which generation.
#[derive(Debug)]
pub(crate) struct Ticket {
    word: u64,
    probe: bool,
}

impl Ticket {
    #[cfg(test)]
    pub fn is_probe(&self) -> bool {
        self.probe
    }
}

#[derive(Default)]
struct Slow {
    /// Consecutive trips without a successful recovery; drives exponential cooldown.
    trips: u32,
    probe_successes: u32,
}

#[derive(Default)]
pub(crate) struct Breaker {
    /// `generation << 2 | state`.
    word: AtomicU64,
    open_until_ms: AtomicU64,
    consecutive_failures: AtomicU32,
    /// Probes currently admitted in half-open; written under `slow`, read lock-free.
    probes_inflight: AtomicU32,
    slow: Mutex<Slow>,
}

fn state_of(word: u64) -> u64 {
    word & STATE_MASK
}

fn next(word: u64, state: u64) -> u64 {
    ((word >> 2).wrapping_add(1) << 2) | state
}

impl Breaker {
    pub fn state(&self, now_ms: u64) -> BreakerState {
        match state_of(self.word.load(Ordering::Acquire)) {
            CLOSED => BreakerState::Closed,
            OPEN if now_ms >= self.open_until_ms.load(Ordering::Acquire) => BreakerState::HalfOpen,
            OPEN => BreakerState::Open,
            _ => BreakerState::HalfOpen,
        }
    }

    /// Cheap pre-filter used while choosing a backend; [`Breaker::admit`] has the final say.
    pub fn is_selectable(&self, now_ms: u64, settings: &BreakerSettings) -> bool {
        match state_of(self.word.load(Ordering::Acquire)) {
            CLOSED => true,
            OPEN => now_ms >= self.open_until_ms.load(Ordering::Acquire),
            _ => self.probes_inflight.load(Ordering::Acquire) < settings.half_open_requests,
        }
    }

    /// Admits a request, possibly as a half-open probe, or refuses it.
    pub fn admit(&self, now_ms: u64, settings: &BreakerSettings) -> Option<Ticket> {
        let word = self.word.load(Ordering::Acquire);
        if state_of(word) == CLOSED {
            return Some(Ticket { word, probe: false });
        }
        let mut slow = self.slow.lock().unwrap_or_else(|e| e.into_inner());
        let mut word = self.word.load(Ordering::Acquire);
        match state_of(word) {
            CLOSED => return Some(Ticket { word, probe: false }),
            OPEN => {
                if now_ms < self.open_until_ms.load(Ordering::Acquire) {
                    return None;
                }
                word = next(word, HALF_OPEN);
                self.probes_inflight.store(0, Ordering::Release);
                slow.probe_successes = 0;
                self.word.store(word, Ordering::Release);
            }
            _ => {}
        }
        let inflight = self.probes_inflight.load(Ordering::Acquire);
        if inflight >= settings.half_open_requests {
            return None;
        }
        self.probes_inflight.store(inflight + 1, Ordering::Release);
        Some(Ticket { word, probe: true })
    }

    pub fn on_success(&self, ticket: Ticket, settings: &BreakerSettings) {
        if !ticket.probe {
            if self.consecutive_failures.load(Ordering::Relaxed) != 0
                && self.word.load(Ordering::Acquire) == ticket.word
            {
                self.consecutive_failures.store(0, Ordering::Relaxed);
            }
            return;
        }
        let mut slow = self.slow.lock().unwrap_or_else(|e| e.into_inner());
        let word = self.word.load(Ordering::Acquire);
        if word != ticket.word {
            return;
        }
        self.release_probe_locked();
        slow.probe_successes += 1;
        if slow.probe_successes >= settings.half_open_requests {
            slow.trips = 0;
            slow.probe_successes = 0;
            self.consecutive_failures.store(0, Ordering::Relaxed);
            self.word.store(next(word, CLOSED), Ordering::Release);
        }
    }

    pub fn on_failure(&self, ticket: Ticket, settings: &BreakerSettings, now_ms: u64) {
        if settings.failure_threshold == 0 {
            if ticket.probe {
                self.release(ticket);
            }
            return;
        }
        if !ticket.probe {
            if self.word.load(Ordering::Acquire) != ticket.word {
                return;
            }
            let failures = self.consecutive_failures.fetch_add(1, Ordering::AcqRel) + 1;
            if failures < settings.failure_threshold {
                return;
            }
        }
        let mut slow = self.slow.lock().unwrap_or_else(|e| e.into_inner());
        let word = self.word.load(Ordering::Acquire);
        if word != ticket.word {
            return;
        }
        if ticket.probe {
            self.release_probe_locked();
        }
        slow.trips = slow.trips.saturating_add(1);
        let cooldown = cooldown_for(slow.trips, settings);
        self.open_until_ms.store(
            now_ms.saturating_add(cooldown.as_millis() as u64),
            Ordering::Release,
        );
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.word.store(next(word, OPEN), Ordering::Release);
    }

    /// Returns a probe slot without recording an outcome, e.g. when the client went away.
    pub fn release(&self, ticket: Ticket) {
        if !ticket.probe {
            return;
        }
        let _slow = self.slow.lock().unwrap_or_else(|e| e.into_inner());
        if self.word.load(Ordering::Acquire) == ticket.word {
            self.release_probe_locked();
        }
    }

    fn release_probe_locked(&self) {
        let inflight = self.probes_inflight.load(Ordering::Acquire);
        self.probes_inflight
            .store(inflight.saturating_sub(1), Ordering::Release);
    }
}

/// `cooldown * 2^(trips - 1)`, capped at `max_cooldown`.
fn cooldown_for(trips: u32, settings: &BreakerSettings) -> Duration {
    let factor = 1u32 << trips.saturating_sub(1).min(16);
    settings
        .cooldown
        .saturating_mul(factor)
        .min(settings.max_cooldown)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(threshold: u32, probes: u32) -> BreakerSettings {
        BreakerSettings {
            failure_threshold: threshold,
            cooldown: Duration::from_millis(100),
            max_cooldown: Duration::from_millis(400),
            half_open_requests: probes,
        }
    }

    fn fail(breaker: &Breaker, s: &BreakerSettings, now: u64) {
        let ticket = breaker.admit(now, s).expect("admitted");
        breaker.on_failure(ticket, s, now);
    }

    #[test]
    fn opens_after_threshold_consecutive_failures() {
        let s = settings(2, 1);
        let b = Breaker::default();
        fail(&b, &s, 0);
        assert_eq!(b.state(0), BreakerState::Closed);
        fail(&b, &s, 0);
        assert_eq!(b.state(0), BreakerState::Open);
        assert!(b.admit(50, &s).is_none());
        assert!(!b.is_selectable(50, &s));
    }

    #[test]
    fn success_resets_the_consecutive_count() {
        let s = settings(2, 1);
        let b = Breaker::default();
        fail(&b, &s, 0);
        let t = b.admit(0, &s).unwrap();
        b.on_success(t, &s);
        fail(&b, &s, 0);
        assert_eq!(b.state(0), BreakerState::Closed);
    }

    #[test]
    fn half_open_admits_limited_probes_and_closes_on_success() {
        let s = settings(1, 2);
        let b = Breaker::default();
        fail(&b, &s, 0);
        assert!(b.admit(99, &s).is_none());
        let p1 = b.admit(100, &s).expect("first probe");
        let p2 = b.admit(100, &s).expect("second probe");
        assert!(p1.is_probe() && p2.is_probe());
        assert!(b.admit(100, &s).is_none(), "probe budget exhausted");
        b.on_success(p1, &s);
        assert_eq!(b.state(100), BreakerState::HalfOpen);
        b.on_success(p2, &s);
        assert_eq!(b.state(100), BreakerState::Closed);
        assert!(!b.admit(100, &s).unwrap().is_probe());
    }

    #[test]
    fn probe_failure_reopens_with_exponential_cooldown() {
        let s = settings(1, 1);
        let b = Breaker::default();
        fail(&b, &s, 0); // open until 100
        let probe = b.admit(100, &s).unwrap();
        b.on_failure(probe, &s, 100); // trip 2: open until 300
        assert!(b.admit(299, &s).is_none());
        let probe = b.admit(300, &s).unwrap();
        b.on_failure(probe, &s, 300); // trip 3: 400ms, capped at max
        assert!(b.admit(699, &s).is_none());
        let probe = b.admit(700, &s).unwrap();
        b.on_failure(probe, &s, 700); // trip 4: still capped at 400
        assert!(b.admit(1_099, &s).is_none());
        assert!(b.admit(1_100, &s).is_some());
    }

    #[test]
    fn recovery_resets_the_cooldown_multiplier() {
        let s = settings(1, 1);
        let b = Breaker::default();
        fail(&b, &s, 0);
        let probe = b.admit(100, &s).unwrap();
        b.on_failure(probe, &s, 100); // 200ms cooldown
        let probe = b.admit(300, &s).unwrap();
        b.on_success(probe, &s);
        fail(&b, &s, 1_000); // back to the base 100ms
        assert!(b.admit(1_100, &s).is_some());
    }

    #[test]
    fn late_success_from_a_previous_generation_does_not_close_the_circuit() {
        let s = settings(1, 1);
        let b = Breaker::default();
        let slow_request = b.admit(0, &s).unwrap();
        fail(&b, &s, 0);
        assert_eq!(b.state(0), BreakerState::Open);
        b.on_success(slow_request, &s);
        assert_eq!(b.state(0), BreakerState::Open);
        assert!(b.admit(10, &s).is_none());
    }

    #[test]
    fn stale_failure_does_not_reopen_a_recovered_circuit() {
        let s = settings(1, 1);
        let b = Breaker::default();
        let stale = b.admit(0, &s).unwrap();
        fail(&b, &s, 0);
        let probe = b.admit(100, &s).unwrap();
        b.on_success(probe, &s);
        assert_eq!(b.state(100), BreakerState::Closed);
        b.on_failure(stale, &s, 100);
        assert_eq!(b.state(100), BreakerState::Closed);
    }

    #[test]
    fn released_probe_frees_its_slot() {
        let s = settings(1, 1);
        let b = Breaker::default();
        fail(&b, &s, 0);
        let probe = b.admit(100, &s).unwrap();
        assert!(b.admit(100, &s).is_none());
        b.release(probe);
        assert!(b.admit(100, &s).is_some());
    }

    #[test]
    fn zero_threshold_disables_opening() {
        let s = settings(0, 1);
        let b = Breaker::default();
        for _ in 0..100 {
            fail(&b, &s, 0);
        }
        assert_eq!(b.state(0), BreakerState::Closed);
    }

    #[test]
    fn concurrent_outcomes_keep_probe_accounting_consistent() {
        use std::sync::Arc;
        let s = Arc::new(settings(1, 4));
        let b = Arc::new(Breaker::default());
        fail(&b, &s, 0);
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let (b, s) = (b.clone(), s.clone());
                std::thread::spawn(move || {
                    for round in 0..1_000u64 {
                        let now = 100 + round;
                        if let Some(t) = b.admit(now, &s) {
                            if (i + round) % 3 == 0 {
                                b.on_failure(t, &s, now);
                            } else if (i + round) % 3 == 1 {
                                b.on_success(t, &s);
                            } else {
                                b.release(t);
                            }
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(b.probes_inflight.load(Ordering::Acquire) <= s.half_open_requests);
    }
}
