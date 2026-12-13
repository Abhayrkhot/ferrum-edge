//! Active health checks.
//!
//! Each pool gets one checker task. Every interval it probes all members concurrently, each
//! probe bounded by its own timeout, so one hung backend never delays the others. A backend goes
//! down after `unhealthy_threshold` consecutive failed probes and comes back after
//! `healthy_threshold` consecutive successes. A backend's very first probe sets its state
//! directly, and newly added backends are probed before the snapshot that contains them is
//! published, so they never receive traffic on faith.
//!
//! Active health is independent of the passive circuit breaker: a successful probe does not
//! close an open circuit. The breaker recovers through its own half-open trial requests.

use std::{
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicU32, Ordering},
    },
    time::Duration,
};

use http::{
    Request, Uri,
    header::{HOST, USER_AGENT},
};
use http_body_util::BodyExt;
use tokio::{sync::watch, task::JoinSet, time};
use tracing::info;

use crate::{
    body,
    config::HealthSettings,
    runtime::{Backend, Clock, Pool, stopped},
};

const UNPROBED: u8 = 0;
const HEALTHY: u8 = 1;
const UNHEALTHY: u8 = 2;

#[derive(Default)]
pub(crate) struct HealthState {
    status: AtomicU8,
    successes: AtomicU32,
    failures: AtomicU32,
}

impl HealthState {
    /// Unprobed backends count as up; they only exist briefly or when checks are disabled.
    pub fn is_up(&self) -> bool {
        self.status.load(Ordering::Acquire) != UNHEALTHY
    }

    /// Records a probe result and returns the new up/down state if it changed.
    pub fn record(&self, ok: bool, settings: &HealthSettings) -> Option<bool> {
        let status = self.status.load(Ordering::Acquire);
        if ok {
            self.failures.store(0, Ordering::Relaxed);
            let streak = self.successes.fetch_add(1, Ordering::Relaxed) + 1;
            if status == UNPROBED || (status == UNHEALTHY && streak >= settings.healthy_threshold) {
                self.status.store(HEALTHY, Ordering::Release);
                return (status == UNHEALTHY).then_some(true);
            }
        } else {
            self.successes.store(0, Ordering::Relaxed);
            let streak = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
            if status == UNPROBED || (status == HEALTHY && streak >= settings.unhealthy_threshold) {
                self.status.store(UNHEALTHY, Ordering::Release);
                return Some(false);
            }
        }
        None
    }
}

/// One probe: `GET <path>` must return 2xx and a complete body within the timeout.
pub(crate) async fn probe(pool: &Pool, backend: &Backend) -> bool {
    let settings = &pool.settings.health;
    let Ok(uri) = format!("{}{}", backend.url, settings.path).parse::<Uri>() else {
        return false;
    };
    let request = Request::get(uri)
        .header(HOST, backend.host_header.clone())
        .header(
            USER_AGENT,
            concat!("http-reverse-proxy-health/", env!("CARGO_PKG_VERSION")),
        )
        .version(match pool.settings.transport.protocol {
            crate::config::UpstreamProtocol::Http1 | crate::config::UpstreamProtocol::Adaptive => {
                http::Version::HTTP_11
            }
            crate::config::UpstreamProtocol::Http2 => http::Version::HTTP_2,
        })
        .body(body::empty())
        .expect("static request parts are valid");
    let attempt = async {
        let response = pool.client.request(request).await.ok()?;
        let ok = response.status().is_success();
        response.into_body().collect().await.ok()?;
        Some(ok)
    };
    matches!(
        time::timeout(settings.timeout, attempt).await,
        Ok(Some(true))
    )
}

async fn probe_and_record(pool: Arc<Pool>, backend: Arc<Backend>) {
    let ok = probe(&pool, &backend).await;
    if let Some(up) = backend.health.record(ok, &pool.settings.health) {
        info!(pool = %pool.name, upstream = %backend.url, healthy = up, "upstream health changed");
    }
}

/// Probes newly created backends once, concurrently, before they can receive traffic.
pub(crate) async fn probe_fresh(fresh: &[(Arc<Pool>, Arc<Backend>)]) {
    let mut probes = JoinSet::new();
    for (pool, backend) in fresh {
        if pool.settings.health.enabled {
            probes.spawn(probe_and_record(pool.clone(), backend.clone()));
        }
    }
    while probes.join_next().await.is_some() {}
}

pub(crate) fn spawn_checker(pool: Arc<Pool>, clock: Clock, mut stop: watch::Receiver<bool>) {
    if !pool.settings.health.enabled {
        return;
    }
    tokio::spawn(async move {
        let interval = pool.settings.health.interval;
        // Continue the schedule of the checker this one replaces (reloads restart checkers), so
        // reloading more often than the interval cannot postpone probes indefinitely.
        let now = clock.now_ms().max(1);
        let anchor = match pool.state.last_probe_ms.compare_exchange(
            0,
            now,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            // The first checker for this pool anchors the schedule at its start.
            Ok(_) => now,
            Err(previous) => previous,
        };
        let first = interval.saturating_sub(Duration::from_millis(now.saturating_sub(anchor)));
        let mut ticker = time::interval_at(time::Instant::now() + first, interval);
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = stopped(&mut stop) => break,
                _ = ticker.tick() => {}
            }
            pool.state
                .last_probe_ms
                .store(clock.now_ms().max(1), Ordering::Release);
            let mut probes = JoinSet::new();
            for member in &pool.members {
                probes.spawn(probe_and_record(pool.clone(), member.backend.clone()));
            }
            tokio::select! {
                biased;
                _ = stopped(&mut stop) => break,
                _ = async { while probes.join_next().await.is_some() {} } => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(healthy: u32, unhealthy: u32) -> HealthSettings {
        HealthSettings {
            enabled: true,
            path: "/health".into(),
            interval: Duration::from_millis(10),
            timeout: Duration::from_millis(10),
            healthy_threshold: healthy,
            unhealthy_threshold: unhealthy,
        }
    }

    #[test]
    fn first_probe_sets_state_directly() {
        let s = settings(3, 3);
        let up = HealthState::default();
        assert_eq!(up.record(true, &s), None);
        assert!(up.is_up());
        let down = HealthState::default();
        assert_eq!(down.record(false, &s), Some(false));
        assert!(!down.is_up());
    }

    #[test]
    fn thresholds_debounce_transitions() {
        let s = settings(2, 3);
        let state = HealthState::default();
        state.record(true, &s);
        assert_eq!(state.record(false, &s), None);
        assert_eq!(state.record(false, &s), None);
        assert_eq!(
            state.record(true, &s),
            None,
            "a success resets the failure streak"
        );
        assert_eq!(state.record(false, &s), None);
        assert_eq!(state.record(false, &s), None);
        assert_eq!(state.record(false, &s), Some(false));
        assert!(!state.is_up());
        assert_eq!(state.record(true, &s), None);
        assert!(!state.is_up());
        assert_eq!(state.record(true, &s), Some(true));
        assert!(state.is_up());
    }
}
