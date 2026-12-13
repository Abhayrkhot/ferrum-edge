//! Ignored stress suite: run with `scripts/run_stress.sh [quick|soak]`.
//!
//! Sizes come from `FERRUM_STRESS_REQUESTS` and `FERRUM_STRESS_CONCURRENCY`.

mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use common::*;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use tokio::{sync::Semaphore, task::JoinSet};

fn request_count() -> usize {
    std::env::var("FERRUM_STRESS_REQUESTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5_000)
}

fn client_concurrency() -> usize {
    std::env::var("FERRUM_STRESS_CONCURRENCY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256)
}

/// Runs `total` GETs with bounded concurrency and returns the status of each.
async fn blast(proxy: &TestProxy, total: usize, concurrency: usize, path: &str) -> Vec<StatusCode> {
    let gate = Arc::new(Semaphore::new(concurrency));
    let mut tasks = JoinSet::new();
    for id in 0..total {
        let (client, url, gate) = (
            proxy.client.clone(),
            format!("{}{path}/{id}", proxy.url),
            gate.clone(),
        );
        tasks.spawn(async move {
            let _permit = gate.acquire_owned().await.unwrap();
            let response = client
                .request(Request::get(url).body(empty()).unwrap())
                .await
                .expect("request transport failed");
            let status = response.status();
            response
                .into_body()
                .collect()
                .await
                .expect("response body failed");
            status
        });
    }
    let mut statuses = Vec::with_capacity(total);
    while let Some(result) = tasks.join_next().await {
        statuses.push(result.unwrap());
    }
    statuses
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "stress test; run with scripts/run_stress.sh"]
async fn high_concurrency_balances_without_errors() {
    let (a, a_hits) = named_backend("a", Duration::ZERO).await;
    let (b, b_hits) = named_backend("b", Duration::ZERO).await;
    let proxy = TestProxy::start(&backends(&[&a.url, &b.url])).await;
    let total = request_count();
    let statuses = blast(&proxy, total, client_concurrency(), "/balanced").await;
    assert!(statuses.iter().all(|s| *s == StatusCode::OK));
    let (a, b) = (
        a_hits.load(Ordering::Relaxed),
        b_hits.load(Ordering::Relaxed),
    );
    assert_eq!(a + b, total);
    assert!(a.abs_diff(b) <= 1, "round robin split {a}/{b}");
    proxy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "stress test; run with scripts/run_stress.sh"]
async fn overload_is_shed_instead_of_queued_unboundedly() {
    let (slow, _) = named_backend("slow", Duration::from_millis(20)).await;
    let proxy = TestProxy::start(&format!(
        "max_concurrent_requests = 32\n{}",
        backends(&[&slow.url])
    ))
    .await;
    let total = request_count().min(20_000);
    let statuses = blast(&proxy, total, client_concurrency().max(128), "/overload").await;
    let ok = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    let shed = statuses
        .iter()
        .filter(|s| **s == StatusCode::SERVICE_UNAVAILABLE)
        .count();
    assert_eq!(ok + shed, total);
    assert!(ok > 0 && shed > 0, "ok={ok} shed={shed}");
    let metrics = proxy.metrics().await;
    assert_eq!(
        metric(
            &metrics,
            "ferrum_rejected_total{reason=\"global_overload\"}"
        ) as usize,
        shed
    );
    assert_eq!(metric(&metrics, "ferrum_inflight_requests"), 0.0);
    assert_eq!(metric(&metrics, "ferrum_available_capacity"), 32.0);
    proxy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "stress test; run with scripts/run_stress.sh"]
async fn large_payloads_round_trip_without_corruption() {
    let upstream = server(|req: Request<Incoming>| async move {
        if req.uri().path() == "/health" {
            return text(StatusCode::OK, "ok");
        }
        let body = req.into_body().collect().await.unwrap().to_bytes();
        http::Response::new(full(body))
    })
    .await;
    let proxy = TestProxy::start(&format!(
        "max_concurrent_requests = 256\n{}",
        backends(&[&upstream.url])
    ))
    .await;
    let payload = Bytes::from((0..256 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    let total = (request_count() / 25).max(50);
    let gate = Arc::new(Semaphore::new(client_concurrency().min(128)));
    let mut tasks = JoinSet::new();
    for id in 0..total {
        let (client, payload, gate) = (proxy.client.clone(), payload.clone(), gate.clone());
        let url = format!("{}/payload/{id}", proxy.url);
        tasks.spawn(async move {
            let _permit = gate.acquire_owned().await.unwrap();
            let response = client
                .request(Request::post(url).body(full(payload.clone())).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                payload
            );
        });
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    proxy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "stress test; run with scripts/run_stress.sh"]
async fn health_churn_never_breaks_the_healthy_backend() {
    let flaky = Arc::new(AtomicBool::new(true));
    let state = flaky.clone();
    let flaky_server = server(move |_req: Request<Incoming>| {
        let state = state.clone();
        async move {
            if state.load(Ordering::Relaxed) {
                text(StatusCode::OK, "flaky")
            } else {
                text(StatusCode::SERVICE_UNAVAILABLE, "down")
            }
        }
    })
    .await;
    let (healthy, healthy_hits) = named_backend("healthy", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "health_check_interval_ms = 20\nunhealthy_threshold = 1\npassive_failure_threshold = 2\ncircuit_breaker_cooldown_ms = 50\n{}",
        backends(&[&flaky_server.url, &healthy.url])
    ))
    .await;
    let toggler = tokio::spawn(async move {
        for _ in 0..100 {
            flaky.fetch_xor(true, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    let total = request_count();
    let statuses = blast(&proxy, total, client_concurrency(), "/chaos").await;
    toggler.await.unwrap();
    let ok = statuses.iter().filter(|s| **s == StatusCode::OK).count();
    assert!(
        statuses
            .iter()
            .all(|s| matches!(*s, StatusCode::OK | StatusCode::SERVICE_UNAVAILABLE))
    );
    assert!(ok > total / 2, "ok={ok} of {total}");
    assert!(healthy_hits.load(Ordering::Relaxed) > 0);
    proxy.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "stress test; run with scripts/run_stress.sh"]
async fn crashing_a_backend_under_load_loses_no_requests() {
    let (a, _) = named_backend("a", Duration::from_millis(1)).await;
    let (b, b_hits) = named_backend("b", Duration::from_millis(1)).await;
    let (c, _) = named_backend("c", Duration::from_millis(1)).await;
    let proxy = Arc::new(
        TestProxy::start(&format!(
            "health_check_interval_ms = 100\npassive_failure_threshold = 3\ncircuit_breaker_cooldown_ms = 1000\n{}",
            backends(&[&a.url, &b.url, &c.url])
        ))
        .await,
    );
    let total = request_count();
    let runner = {
        let proxy = proxy.clone();
        tokio::spawn(async move { blast(&proxy, total, client_concurrency(), "/crash").await })
    };
    // Crash b (listener and every open connection) once traffic is flowing.
    let seen = b_hits.clone();
    assert!(
        eventually(Duration::from_secs(10), || async {
            seen.load(Ordering::Relaxed) > 50
        })
        .await
    );
    drop(b);
    let statuses = runner.await.unwrap();
    let failed = statuses.iter().filter(|s| **s != StatusCode::OK).count();
    assert_eq!(failed, 0, "retries and the breaker should hide the crash");
    let metrics = proxy.metrics().await;
    let retried: f64 = ["connect_failure", "reset"]
        .iter()
        .map(|reason| {
            metric(
                &metrics,
                &format!("ferrum_pool_retries_total{{pool=\"default\",reason=\"{reason}\"}}"),
            )
        })
        .sum();
    assert!(retried >= 1.0, "the crash was absorbed by retries");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "stress test; run with scripts/run_stress.sh"]
async fn reload_churn_under_load_keeps_every_request() {
    let (a, _) = named_backend("a", Duration::ZERO).await;
    let (b, _) = named_backend("b", Duration::ZERO).await;
    let configs = [
        format!(
            "[[pools]]\nname = 'p'\nbackends = [{{ url = '{}' }}, {{ url = '{}' }}]\n",
            a.url, b.url
        ),
        format!(
            "[[pools]]\nname = 'p'\nload_balancing = 'least_connections'\nbackends = [{{ url = '{}', weight = 3 }}, {{ url = '{}' }}]\n",
            a.url, b.url
        ),
    ];
    let proxy = Arc::new(TestProxy::start(&configs[0]).await);
    let done = Arc::new(AtomicBool::new(false));
    let reloads = Arc::new(AtomicUsize::new(0));
    let reloader = {
        let (proxy, done, reloads, configs) = (
            proxy.clone(),
            done.clone(),
            reloads.clone(),
            configs.clone(),
        );
        tokio::spawn(async move {
            let mut i = 0;
            while !done.load(Ordering::Relaxed) {
                proxy.reload(&configs[i % 2]).await.unwrap();
                reloads.fetch_add(1, Ordering::Relaxed);
                i += 1;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
    };
    let statuses = blast(&proxy, request_count(), client_concurrency(), "/reload").await;
    done.store(true, Ordering::Relaxed);
    reloader.await.unwrap();
    assert!(statuses.iter().all(|s| *s == StatusCode::OK));
    assert!(reloads.load(Ordering::Relaxed) > 5);
}
