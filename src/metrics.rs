//! Lock-free, per-CPU sharded counters and histograms, encoded in the Prometheus text format.
//!
//! Every request updates several counters that all cores share (route status classes, latency
//! histograms, backend outcomes). A single atomic per counter would bounce its cache line between
//! cores on every request, so each counter is split into cache-line-padded shards and a thread
//! always writes its own shard. Reads (scrapes) sum the shards. Encoding walks the current
//! snapshot, so scraping never blocks traffic.

use std::{
    cell::Cell,
    fmt::Write as _,
    sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering},
    time::Duration,
};

const SHARDS: usize = 16;

/// Keeps each shard on its own pair of cache lines (adjacent-line prefetch pulls in two).
#[repr(align(128))]
#[derive(Default)]
struct Padded<T>(T);

pub(crate) fn shard() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static INDEX: Cell<usize> = const { Cell::new(usize::MAX) };
    }
    INDEX.with(|index| {
        let mut value = index.get();
        if value == usize::MAX {
            value = NEXT.fetch_add(1, Ordering::Relaxed) % SHARDS;
            index.set(value);
        }
        value
    })
}

/// `N` counters sharded per thread.
pub(crate) struct Sharded<const N: usize> {
    shards: [Padded<[AtomicU64; N]>; SHARDS],
}

impl<const N: usize> Default for Sharded<N> {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| Padded(std::array::from_fn(|_| AtomicU64::new(0)))),
        }
    }
}

impl<const N: usize> Sharded<N> {
    #[inline]
    pub fn add(&self, index: usize, value: u64) {
        self.shards[shard()].0[index].fetch_add(value, Ordering::Relaxed);
    }

    #[inline]
    pub fn inc(&self, index: usize) {
        self.add(index, 1);
    }

    pub fn get(&self, index: usize) -> u64 {
        self.shards
            .iter()
            .map(|shard| shard.0[index].load(Ordering::Relaxed))
            .sum()
    }
}

pub(crate) type Counter = Sharded<1>;

/// Upper bounds of the latency buckets, in microseconds (0.5 ms to 10 s).
pub(crate) const LATENCY_BOUNDS_US: [u64; 14] = [
    500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000,
    2_500_000, 5_000_000, 10_000_000,
];
const BUCKETS: usize = LATENCY_BOUNDS_US.len();
/// Per shard: one slot per bucket, then the overflow count, then the sum in microseconds.
const SLOTS: usize = BUCKETS + 2;

#[derive(Default)]
pub(crate) struct Histogram(Sharded<SLOTS>);

impl Histogram {
    pub fn observe(&self, duration: Duration) {
        let us = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        let index = LATENCY_BOUNDS_US
            .iter()
            .position(|&bound| us <= bound)
            .unwrap_or(BUCKETS);
        let shard = &self.0.shards[shard()].0;
        shard[index].fetch_add(1, Ordering::Relaxed);
        shard[SLOTS - 1].fetch_add(us, Ordering::Relaxed);
    }

    pub fn encode(&self, out: &mut String, name: &str, labels: &str) {
        let sep = if labels.is_empty() { "" } else { "," };
        let mut cumulative = 0;
        for (index, bound) in LATENCY_BOUNDS_US.iter().enumerate() {
            cumulative += self.0.get(index);
            let _ = writeln!(
                out,
                "{name}_bucket{{{labels}{sep}le=\"{}\"}} {cumulative}",
                *bound as f64 / 1e6
            );
        }
        let count = cumulative + self.0.get(BUCKETS);
        let _ = writeln!(out, "{name}_bucket{{{labels}{sep}le=\"+Inf\"}} {count}");
        let sum = self.0.get(SLOTS - 1) as f64 / 1e6;
        let braces = if labels.is_empty() {
            String::new()
        } else {
            format!("{{{labels}}}")
        };
        let _ = writeln!(out, "{name}_sum{braces} {sum}");
        let _ = writeln!(out, "{name}_count{braces} {count}");
    }

    /// Estimates the `q`-th quantile in microseconds from bucket counts, or `None` if empty.
    pub fn quantile_us(&self, q: f64) -> Option<u64> {
        let mut counts = [0u64; BUCKETS + 1];
        let mut total = 0u64;
        for (idx, slot) in counts.iter_mut().enumerate() {
            let v = self.0.get(idx);
            *slot = v;
            total += v;
        }
        if total == 0 {
            return None;
        }
        let target = ((total as f64) * q).ceil().max(1.0) as u64;
        let mut cumulative = 0u64;
        for (idx, &count) in counts.iter().enumerate() {
            cumulative += count;
            if cumulative >= target {
                return Some(
                    LATENCY_BOUNDS_US
                        .get(idx)
                        .copied()
                        .unwrap_or(LATENCY_BOUNDS_US[BUCKETS - 1]),
                );
            }
        }
        Some(LATENCY_BOUNDS_US[BUCKETS - 1])
    }
}

/// Responses by status class (1xx to 5xx).
#[derive(Default)]
pub(crate) struct StatusCounters(Sharded<5>);

impl StatusCounters {
    pub fn record(&self, status: u16) {
        self.0.inc(usize::from(status / 100).clamp(1, 5) - 1);
    }

    pub fn get(&self, class: usize) -> u64 {
        self.0.get(class - 1)
    }
}

#[derive(Default)]
pub(crate) struct RouteMetrics {
    pub responses: StatusCounters,
    pub duration: Histogram,
    pub jwks_refreshes_ok: AtomicU64,
    pub jwks_refreshes_failed: AtomicU64,
}

/// Why a retry was attempted.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RetryReason {
    ConnectFailure = 0,
    Reset = 1,
    Timeout = 2,
    GatewayError = 3,
    GrpcUnavailable = 4,
}

impl RetryReason {
    pub const ALL: [(Self, &'static str); 5] = [
        (Self::ConnectFailure, "connect_failure"),
        (Self::Reset, "reset"),
        (Self::Timeout, "timeout"),
        (Self::GatewayError, "gateway_error"),
        (Self::GrpcUnavailable, "grpc_unavailable"),
    ];
}

/// Pool counters only move on failures/hedges, so plain atomics are enough.
#[derive(Default)]
pub(crate) struct PoolMetrics {
    pub retries: [AtomicU64; 5],
    pub retry_budget_exhausted: AtomicU64,
    pub hedges: AtomicU64,
    pub hedge_wins: AtomicU64,
    pub hedge_budget_exhausted: AtomicU64,
    pub no_healthy_backend: AtomicU64,
    pub queue_full: AtomicU64,
    pub queue_timeout: AtomicU64,
    pub discovery_refreshes_ok: AtomicU64,
    pub discovery_refreshes_failed: AtomicU64,
}

impl PoolMetrics {
    pub fn retry(&self, reason: RetryReason) {
        self.retries[reason as usize].fetch_add(1, Ordering::Relaxed);
    }
}

/// Result of one upstream attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Success = 0,
    Http5xx = 1,
    ConnectError = 2,
    Reset = 3,
    Timeout = 4,
}

impl Outcome {
    pub const ALL: [(Self, &'static str); 5] = [
        (Self::Success, "success"),
        (Self::Http5xx, "http_5xx"),
        (Self::ConnectError, "connect_error"),
        (Self::Reset, "reset"),
        (Self::Timeout, "timeout"),
    ];
}

#[derive(Default)]
pub(crate) struct BackendMetrics {
    outcomes: Sharded<5>,
    /// Time from sending the request to receiving response headers.
    pub response_time: Histogram,
}

impl BackendMetrics {
    pub fn record(&self, outcome: Outcome) {
        self.outcomes.inc(outcome as usize);
    }

    pub fn outcome(&self, outcome: Outcome) -> u64 {
        self.outcomes.get(outcome as usize)
    }

    pub fn total(&self) -> u64 {
        (0..5).map(|index| self.outcomes.get(index)).sum()
    }

    pub fn failures(&self) -> u64 {
        self.total() - self.outcome(Outcome::Success)
    }
}

/// Why the proxy answered a request itself instead of forwarding it.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Reject {
    GlobalOverload = 0,
    PoolQueueFull = 1,
    PoolQueueTimeout = 2,
    RateLimited = 3,
    NoRoute = 4,
    NoHealthyBackend = 5,
    BadRequest = 6,
    Forbidden = 7,
    Unauthorized = 8,
    PayloadTooLarge = 9,
}

impl Reject {
    pub const ALL: [(Self, &'static str); 10] = [
        (Self::GlobalOverload, "global_overload"),
        (Self::PoolQueueFull, "pool_queue_full"),
        (Self::PoolQueueTimeout, "pool_queue_timeout"),
        (Self::RateLimited, "rate_limited"),
        (Self::NoRoute, "no_route"),
        (Self::NoHealthyBackend, "no_healthy_backend"),
        (Self::BadRequest, "bad_request"),
        (Self::Forbidden, "forbidden"),
        (Self::Unauthorized, "unauthorized"),
        (Self::PayloadTooLarge, "payload_too_large"),
    ];
}

/// HTTP response cache decision counters.
#[derive(Clone, Copy, Debug)]
pub(crate) enum CacheOutcome {
    Hit = 0,
    Miss = 1,
    Bypass = 2,
    Revalidated = 3,
}

impl CacheOutcome {
    pub const ALL: [(Self, &'static str); 4] = [
        (Self::Hit, "hit"),
        (Self::Miss, "miss"),
        (Self::Bypass, "bypass"),
        (Self::Revalidated, "revalidated"),
    ];
}

#[derive(Default)]
pub(crate) struct GlobalMetrics {
    pub requests: Counter,
    /// Admitted requests in flight. Also the global admission counter, so it must be exact.
    pub inflight: AtomicI64,
    pub rejected: Sharded<{ Reject::ALL.len() }>,
    pub connections_total: AtomicU64,
    pub connections_active: AtomicI64,
    pub tls_handshake_failures: AtomicU64,
    pub upgrades_total: AtomicU64,
    pub upgrades_active: AtomicI64,
    pub reloads_ok: AtomicU64,
    pub reloads_failed: AtomicU64,
    pub rate_limit_table_full: AtomicU64,
    pub http3_connections_total: AtomicU64,
    pub http3_requests_total: AtomicU64,
    pub h2_connect_ws_total: AtomicU64,
    pub proxy_protocol_errors: AtomicU64,
    pub compressed_responses: Sharded<3>,
    pub cache_outcomes: Sharded<4>,
    pub cache_evictions: AtomicU64,
    pub grpc_responses: Sharded<17>,
    pub otel_spans_queued: AtomicU64,
    pub otel_spans_exported: AtomicU64,
    pub otel_spans_dropped: AtomicU64,
    pub otel_export_errors: AtomicU64,
}

impl GlobalMetrics {
    pub fn reject(&self, reason: Reject) {
        self.rejected.inc(reason as usize);
    }

    #[inline]
    pub fn cache(&self, outcome: CacheOutcome) {
        self.cache_outcomes.inc(outcome as usize);
    }

    #[inline]
    pub fn grpc_status(&self, code: u8) {
        if let Some(slot) = usize::from(code).checked_sub(0).filter(|&idx| idx < 17) {
            self.grpc_responses.inc(slot);
        }
    }

    /// Admits a request if fewer than `max` are in flight.
    #[inline]
    pub fn try_admit(&self, max: usize) -> bool {
        if self.inflight.fetch_add(1, Ordering::AcqRel) < max as i64 {
            true
        } else {
            self.inflight.fetch_sub(1, Ordering::AcqRel);
            false
        }
    }

    #[inline]
    pub fn release(&self) {
        self.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Escapes a Prometheus label value.
pub(crate) fn escape_label(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Writes `# HELP` and `# TYPE` lines.
pub(crate) fn family(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
}

/// Resident set size and open file descriptors, read from `/proc` on Linux.
pub(crate) fn process_stats() -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
        let pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
        let fds = std::fs::read_dir("/proc/self/fd").ok()?.count() as u64;
        Some((pages * 4096, fds))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn histogram_buckets_are_cumulative_and_include_inf() {
        let histogram = Histogram::default();
        histogram.observe(Duration::from_micros(400));
        histogram.observe(Duration::from_millis(3));
        histogram.observe(Duration::from_secs(60));
        let mut out = String::new();
        histogram.encode(&mut out, "h", "route=\"a\"");
        assert!(
            out.contains("h_bucket{route=\"a\",le=\"0.0005\"} 1\n"),
            "{out}"
        );
        assert!(
            out.contains("h_bucket{route=\"a\",le=\"0.005\"} 2\n"),
            "{out}"
        );
        assert!(out.contains("h_bucket{route=\"a\",le=\"10\"} 2\n"), "{out}");
        assert!(
            out.contains("h_bucket{route=\"a\",le=\"+Inf\"} 3\n"),
            "{out}"
        );
        assert!(out.contains("h_count{route=\"a\"} 3\n"), "{out}");
        assert!(out.contains("h_sum{route=\"a\"} 60.0034\n"), "{out}");
    }

    #[test]
    fn unlabeled_histogram_has_no_empty_braces() {
        let histogram = Histogram::default();
        histogram.observe(Duration::from_millis(1));
        let mut out = String::new();
        histogram.encode(&mut out, "h", "");
        assert!(out.contains("h_bucket{le=\"0.001\"} 1\n"), "{out}");
        assert!(out.contains("h_count 1\n"), "{out}");
    }

    #[test]
    fn status_classes_are_counted() {
        let counters = StatusCounters::default();
        for status in [101, 200, 204, 302, 404, 503, 599] {
            counters.record(status);
        }
        assert_eq!(
            (1..=5).map(|class| counters.get(class)).collect::<Vec<_>>(),
            vec![1, 2, 1, 1, 2]
        );
    }

    #[test]
    fn sharded_counters_sum_across_threads() {
        let counter = std::sync::Arc::new(Counter::default());
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let counter = counter.clone();
                std::thread::spawn(move || {
                    for _ in 0..10_000 {
                        counter.inc(0);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(counter.get(0), 80_000);
    }

    #[test]
    fn admission_is_exact_at_the_limit() {
        let metrics = GlobalMetrics::default();
        assert!(metrics.try_admit(2));
        assert!(metrics.try_admit(2));
        assert!(!metrics.try_admit(2));
        assert_eq!(metrics.inflight.load(Ordering::Relaxed), 2);
        metrics.release();
        assert!(metrics.try_admit(2));
    }

    #[test]
    fn label_values_are_escaped() {
        assert_eq!(escape_label("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }

    #[test]
    fn histogram_quantile_estimates_percentiles() {
        let histogram = Histogram::default();
        assert_eq!(histogram.quantile_us(0.95), None);
        for _ in 0..95 {
            histogram.observe(Duration::from_millis(2));
        }
        for _ in 0..5 {
            histogram.observe(Duration::from_millis(80));
        }
        assert_eq!(histogram.quantile_us(0.50), Some(2_500));
        assert_eq!(histogram.quantile_us(0.95), Some(2_500));
        assert_eq!(histogram.quantile_us(0.99), Some(100_000));
    }
}
