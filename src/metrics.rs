//! Lock-free counters and histograms, encoded in the Prometheus text format.
//!
//! Everything on the request path is a relaxed atomic add. Encoding walks the current snapshot,
//! so scraping never blocks traffic.

use std::{
    fmt::Write as _,
    sync::atomic::{AtomicI64, AtomicU64, Ordering},
    time::Duration,
};

/// Upper bounds of the latency buckets, in microseconds (0.5 ms to 10 s).
pub(crate) const LATENCY_BOUNDS_US: [u64; 14] = [
    500, 1_000, 2_500, 5_000, 10_000, 25_000, 50_000, 100_000, 250_000, 500_000, 1_000_000,
    2_500_000, 5_000_000, 10_000_000,
];

#[derive(Default)]
pub(crate) struct Histogram {
    buckets: [AtomicU64; LATENCY_BOUNDS_US.len()],
    count: AtomicU64,
    sum_us: AtomicU64,
}

impl Histogram {
    pub fn observe(&self, duration: Duration) {
        let us = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        if let Some(index) = LATENCY_BOUNDS_US.iter().position(|&bound| us <= bound) {
            self.buckets[index].fetch_add(1, Ordering::Relaxed);
        }
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(us, Ordering::Relaxed);
    }

    pub fn encode(&self, out: &mut String, name: &str, labels: &str) {
        let sep = if labels.is_empty() { "" } else { "," };
        let mut cumulative = 0;
        for (bound, bucket) in LATENCY_BOUNDS_US.iter().zip(&self.buckets) {
            cumulative += bucket.load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "{name}_bucket{{{labels}{sep}le=\"{}\"}} {cumulative}",
                *bound as f64 / 1e6
            );
        }
        let count = self.count.load(Ordering::Relaxed);
        let _ = writeln!(out, "{name}_bucket{{{labels}{sep}le=\"+Inf\"}} {count}");
        let sum = self.sum_us.load(Ordering::Relaxed) as f64 / 1e6;
        let braces = |labels: &str| {
            if labels.is_empty() {
                String::new()
            } else {
                format!("{{{labels}}}")
            }
        };
        let _ = writeln!(out, "{name}_sum{} {sum}", braces(labels));
        let _ = writeln!(out, "{name}_count{} {count}", braces(labels));
    }
}

/// Responses by status class (1xx to 5xx).
#[derive(Default)]
pub(crate) struct StatusCounters([AtomicU64; 5]);

impl StatusCounters {
    pub fn record(&self, status: u16) {
        let class = usize::from(status / 100).clamp(1, 5) - 1;
        self.0[class].fetch_add(1, Ordering::Relaxed);
    }

    pub fn get(&self, class: usize) -> u64 {
        self.0[class - 1].load(Ordering::Relaxed)
    }
}

#[derive(Default)]
pub(crate) struct RouteMetrics {
    pub responses: StatusCounters,
    pub duration: Histogram,
}

/// Why a retry was attempted.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RetryReason {
    ConnectFailure = 0,
    Reset = 1,
    Timeout = 2,
    GatewayError = 3,
}

impl RetryReason {
    pub const ALL: [(Self, &'static str); 4] = [
        (Self::ConnectFailure, "connect_failure"),
        (Self::Reset, "reset"),
        (Self::Timeout, "timeout"),
        (Self::GatewayError, "gateway_error"),
    ];
}

#[derive(Default)]
pub(crate) struct PoolMetrics {
    pub retries: [AtomicU64; 4],
    pub retry_budget_exhausted: AtomicU64,
    pub no_healthy_backend: AtomicU64,
    pub queue_full: AtomicU64,
    pub queue_timeout: AtomicU64,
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
    pub outcomes: [AtomicU64; 5],
    /// Time from sending the request to receiving response headers.
    pub response_time: Histogram,
}

impl BackendMetrics {
    pub fn record(&self, outcome: Outcome) {
        self.outcomes[outcome as usize].fetch_add(1, Ordering::Relaxed);
    }

    pub fn total(&self) -> u64 {
        self.outcomes
            .iter()
            .map(|count| count.load(Ordering::Relaxed))
            .sum()
    }

    pub fn failures(&self) -> u64 {
        self.total() - self.outcomes[Outcome::Success as usize].load(Ordering::Relaxed)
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
}

impl Reject {
    pub const ALL: [(Self, &'static str); 7] = [
        (Self::GlobalOverload, "global_overload"),
        (Self::PoolQueueFull, "pool_queue_full"),
        (Self::PoolQueueTimeout, "pool_queue_timeout"),
        (Self::RateLimited, "rate_limited"),
        (Self::NoRoute, "no_route"),
        (Self::NoHealthyBackend, "no_healthy_backend"),
        (Self::BadRequest, "bad_request"),
    ];
}

#[derive(Default)]
pub(crate) struct GlobalMetrics {
    pub requests: AtomicU64,
    pub inflight: AtomicI64,
    pub rejected: [AtomicU64; 7],
    pub connections_total: AtomicU64,
    pub connections_active: AtomicI64,
    pub tls_handshake_failures: AtomicU64,
    pub upgrades_total: AtomicU64,
    pub upgrades_active: AtomicI64,
    pub reloads_ok: AtomicU64,
    pub reloads_failed: AtomicU64,
    pub rate_limit_table_full: AtomicU64,
}

impl GlobalMetrics {
    pub fn reject(&self, reason: Reject) {
        self.rejected[reason as usize].fetch_add(1, Ordering::Relaxed);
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
    fn label_values_are_escaped() {
        assert_eq!(escape_label("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }
}
