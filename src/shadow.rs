//! Autonomous Canary Gatekeeper: asynchronous traffic mirroring and drift detection.
//!
//! Sampled requests are mirrored to a shadow pool in a background task without ever blocking or
//! delaying the primary response. Concurrency is strictly bounded (`max_inflight`) so an
//! overloaded shadow pool drops excess mirrors instead of exhausting sockets or memory.
//!
//! Each mirrored request compares the shadow outcome (status code, status class, and latency)
//! against the primary response. If the shadow pool's 5xx error delta or latency ratio crosses
//! the configured threshold after `auto_halt_min_samples`, the gatekeeper atomically halts
//! further mirroring for that route until reset via `/_proxy/shadow/reset` or config reload.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Uri,
    header::HOST,
    uri::{self, PathAndQuery},
};
use http_body_util::BodyExt;
use tokio::{sync::oneshot, time};
use tracing::{debug, warn};

use crate::{
    body::{empty, full},
    config::{ShadowSpec, UpstreamProtocol},
    runtime::{Clock, Pool},
};

pub(crate) static X_FERRUM_SHADOW: HeaderName = HeaderName::from_static("x-ferrum-shadow");

#[derive(Clone, Copy, Debug)]
pub(crate) struct PrimaryOutcome {
    pub status: u16,
    pub latency_us: u64,
}

#[derive(Default)]
pub(crate) struct ShadowState {
    pub inflight: AtomicUsize,
    pub halted: AtomicBool,
    pub halt_reason: Mutex<Option<String>>,
    pub sent_ok: AtomicU64,
    pub sent_error: AtomicU64,
    pub sent_timeout: AtomicU64,
    pub dropped: AtomicU64,
    pub halted_skipped: AtomicU64,
    pub comparisons: AtomicU64,
    pub primary_5xx: AtomicU64,
    pub shadow_5xx: AtomicU64,
    pub status_mismatches: AtomicU64,
    pub status_class_mismatches: AtomicU64,
    pub latency_spikes: AtomicU64,
    pub primary_latency_sum_us: AtomicU64,
    pub shadow_latency_sum_us: AtomicU64,
}

pub(crate) struct ShadowPermit(Arc<ShadowState>);

impl Drop for ShadowPermit {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ShadowState {
    pub fn is_halted(&self) -> bool {
        self.halted.load(Ordering::Acquire)
    }

    pub fn try_acquire(self: &Arc<Self>, max_inflight: usize) -> Option<ShadowPermit> {
        let mut current = self.inflight.load(Ordering::Acquire);
        loop {
            if current >= max_inflight {
                return None;
            }
            match self.inflight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(ShadowPermit(self.clone())),
                Err(actual) => current = actual,
            }
        }
    }

    pub fn reset(&self) {
        self.halted.store(false, Ordering::Release);
        *self.halt_reason.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.sent_ok.store(0, Ordering::Relaxed);
        self.sent_error.store(0, Ordering::Relaxed);
        self.sent_timeout.store(0, Ordering::Relaxed);
        self.dropped.store(0, Ordering::Relaxed);
        self.halted_skipped.store(0, Ordering::Relaxed);
        self.comparisons.store(0, Ordering::Relaxed);
        self.primary_5xx.store(0, Ordering::Relaxed);
        self.shadow_5xx.store(0, Ordering::Relaxed);
        self.status_mismatches.store(0, Ordering::Relaxed);
        self.status_class_mismatches.store(0, Ordering::Relaxed);
        self.latency_spikes.store(0, Ordering::Relaxed);
        self.primary_latency_sum_us.store(0, Ordering::Relaxed);
        self.shadow_latency_sum_us.store(0, Ordering::Relaxed);
    }

    pub fn drift_score(&self) -> f64 {
        let comparisons = self.comparisons.load(Ordering::Relaxed);
        if comparisons == 0 {
            return 0.0;
        }
        let mismatches = self.status_mismatches.load(Ordering::Relaxed) as f64;
        mismatches / comparisons as f64
    }

    pub fn halt_reason(&self) -> Option<String> {
        self.halt_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn record_comparison(
        &self,
        route: &str,
        spec: &ShadowSpec,
        primary: PrimaryOutcome,
        shadow_status: Option<u16>,
        shadow_latency_us: u64,
    ) {
        let count = self.comparisons.fetch_add(1, Ordering::Relaxed) + 1;
        let p_5xx = if (500..600).contains(&primary.status) {
            self.primary_5xx.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            self.primary_5xx.load(Ordering::Relaxed)
        };
        let s_is_5xx = shadow_status.is_none_or(|code| (500..600).contains(&code));
        let s_5xx = if s_is_5xx {
            self.shadow_5xx.fetch_add(1, Ordering::Relaxed) + 1
        } else {
            self.shadow_5xx.load(Ordering::Relaxed)
        };

        if shadow_status != Some(primary.status) {
            self.status_mismatches.fetch_add(1, Ordering::Relaxed);
        }
        if shadow_status.map(|code| code / 100) != Some(primary.status / 100) {
            self.status_class_mismatches.fetch_add(1, Ordering::Relaxed);
        }

        let p_lat_sum = self
            .primary_latency_sum_us
            .fetch_add(primary.latency_us, Ordering::Relaxed)
            + primary.latency_us;
        let s_lat_sum = self
            .shadow_latency_sum_us
            .fetch_add(shadow_latency_us, Ordering::Relaxed)
            + shadow_latency_us;

        if primary.latency_us > 0
            && (shadow_latency_us as f64)
                > (primary.latency_us as f64) * spec.auto_halt_latency_ratio
        {
            self.latency_spikes.fetch_add(1, Ordering::Relaxed);
        }

        if spec.auto_halt_min_samples == 0 || count < spec.auto_halt_min_samples || self.is_halted()
        {
            return;
        }

        let p_5xx_rate = p_5xx as f64 / count as f64;
        let s_5xx_rate = s_5xx as f64 / count as f64;
        let p_avg = p_lat_sum as f64 / count as f64;
        let s_avg = s_lat_sum as f64 / count as f64;

        let reason = if s_5xx_rate - p_5xx_rate > spec.auto_halt_5xx_delta {
            Some(format!(
                "5xx rate delta {:.2}% exceeded threshold {:.2}% (shadow {:.2}% vs primary {:.2}% over {count} samples)",
                (s_5xx_rate - p_5xx_rate) * 100.0,
                spec.auto_halt_5xx_delta * 100.0,
                s_5xx_rate * 100.0,
                p_5xx_rate * 100.0,
            ))
        } else if p_avg > 0.0 && s_avg > p_avg * spec.auto_halt_latency_ratio {
            Some(format!(
                "latency ratio {:.2}x exceeded threshold {:.2}x (shadow {:.2}ms vs primary {:.2}ms over {count} samples)",
                s_avg / p_avg,
                spec.auto_halt_latency_ratio,
                s_avg / 1e3,
                p_avg / 1e3,
            ))
        } else {
            None
        };

        if let Some(reason) = reason
            && self
                .halted
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            *self.halt_reason.lock().unwrap_or_else(|e| e.into_inner()) = Some(reason.clone());
            warn!(route, shadow_pool = %spec.pool, %reason, "canary gatekeeper auto-halted shadow mirroring");
        }
    }
}

#[derive(Clone)]
pub(crate) struct ShadowRoute {
    pub spec: ShadowSpec,
    pub pool: Arc<Pool>,
    pub state: Arc<ShadowState>,
}

impl ShadowRoute {
    pub fn matches_method(&self, method: &Method) -> bool {
        self.spec.methods.iter().any(|allowed| allowed == method)
    }
}

pub(crate) struct MirroredRequest {
    pub route_name: Arc<str>,
    pub shadow: ShadowRoute,
    pub permit: ShadowPermit,
    pub clock: Clock,
    pub method: Method,
    pub path_and_query: PathAndQuery,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub primary_rx: oneshot::Receiver<PrimaryOutcome>,
}

pub(crate) fn spawn_mirror(mirrored: MirroredRequest) {
    tokio::spawn(async move {
        let _permit = mirrored.permit;
        let state = &mirrored.shadow.state;
        let spec = &mirrored.shadow.spec;
        let pool = &mirrored.shadow.pool;
        let now_ms = mirrored.clock.now_ms();

        let Some(selection) = pool.select(&[], now_ms) else {
            state.sent_error.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let backend = &pool.members[selection.index].backend;
        backend.active.fetch_add(1, Ordering::Relaxed);

        let mut uri_parts = uri::Parts::default();
        uri_parts.scheme = Some(backend.scheme.clone());
        uri_parts.authority = Some(backend.authority.clone());
        uri_parts.path_and_query = Some(mirrored.path_and_query);
        let uri = Uri::from_parts(uri_parts).expect("validated backend and path_and_query");

        let body = if mirrored.body.is_empty() {
            empty()
        } else {
            full(mirrored.body)
        };
        let mut req = Request::new(body);
        *req.method_mut() = mirrored.method;
        *req.uri_mut() = uri;
        *req.version_mut() = match pool.settings.transport.protocol {
            UpstreamProtocol::Http1 | UpstreamProtocol::Adaptive => http::Version::HTTP_11,
            UpstreamProtocol::Http2 => http::Version::HTTP_2,
        };
        *req.headers_mut() = mirrored.headers;
        req.headers_mut().insert(HOST, backend.host_header.clone());
        req.headers_mut()
            .insert(X_FERRUM_SHADOW.clone(), HeaderValue::from_static("true"));

        let timeout = spec.timeout.unwrap_or(pool.settings.request_timeout);
        let started = Instant::now();
        let response = time::timeout(timeout, pool.client.request(req)).await;
        let shadow_status = match response {
            Ok(Ok(resp)) => {
                let status = resp.status();
                let _ = time::timeout(timeout, resp.into_body().collect()).await;
                if status.is_server_error() {
                    state.sent_error.fetch_add(1, Ordering::Relaxed);
                    backend.breaker.on_failure(
                        selection.ticket,
                        &pool.settings.breaker,
                        mirrored.clock.now_ms(),
                    );
                } else {
                    state.sent_ok.fetch_add(1, Ordering::Relaxed);
                    backend
                        .breaker
                        .on_success(selection.ticket, &pool.settings.breaker);
                }
                Some(status.as_u16())
            }
            Ok(Err(error)) => {
                debug!(route = %mirrored.route_name, upstream = backend.url, %error, "shadow request failed");
                state.sent_error.fetch_add(1, Ordering::Relaxed);
                backend.breaker.on_failure(
                    selection.ticket,
                    &pool.settings.breaker,
                    mirrored.clock.now_ms(),
                );
                None
            }
            Err(_) => {
                debug!(route = %mirrored.route_name, upstream = backend.url, "shadow request timed out");
                state.sent_timeout.fetch_add(1, Ordering::Relaxed);
                backend.breaker.on_failure(
                    selection.ticket,
                    &pool.settings.breaker,
                    mirrored.clock.now_ms(),
                );
                None
            }
        };
        let shadow_latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        backend.active.fetch_sub(1, Ordering::Relaxed);

        if let Ok(primary) = mirrored.primary_rx.await {
            state.record_comparison(
                &mirrored.route_name,
                spec,
                primary,
                shadow_status,
                shadow_latency_us,
            );
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(min_samples: u64, delta: f64, ratio: f64) -> ShadowSpec {
        ShadowSpec {
            pool: "canary".into(),
            sample_rate: 1.0,
            methods: vec![Method::GET],
            max_inflight: 16,
            timeout: None,
            max_body_bytes: 1024,
            auto_halt_min_samples: min_samples,
            auto_halt_5xx_delta: delta,
            auto_halt_latency_ratio: ratio,
        }
    }

    #[test]
    fn shadow_gatekeeper_auto_halts_on_5xx_delta_and_resets() {
        let state = ShadowState::default();
        let cfg = spec(4, 0.25, 10.0);
        for _ in 0..3 {
            state.record_comparison(
                "r",
                &cfg,
                PrimaryOutcome {
                    status: 200,
                    latency_us: 1_000,
                },
                Some(500),
                1_000,
            );
            assert!(!state.is_halted(), "waits for min_samples");
        }
        state.record_comparison(
            "r",
            &cfg,
            PrimaryOutcome {
                status: 200,
                latency_us: 1_000,
            },
            Some(500),
            1_000,
        );
        assert!(state.is_halted());
        assert!(state.halt_reason().unwrap().contains("5xx rate delta"));
        assert_eq!(state.drift_score(), 1.0);
        state.reset();
        assert!(!state.is_halted());
        assert!(state.halt_reason().is_none());
        assert_eq!(state.comparisons.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn shadow_gatekeeper_auto_halts_on_latency_ratio() {
        let state = ShadowState::default();
        let cfg = spec(3, 1.0, 2.0);
        for _ in 0..3 {
            state.record_comparison(
                "r",
                &cfg,
                PrimaryOutcome {
                    status: 200,
                    latency_us: 1_000,
                },
                Some(200),
                5_000,
            );
        }
        assert!(state.is_halted());
        assert!(state.halt_reason().unwrap().contains("latency ratio"));
    }
}
