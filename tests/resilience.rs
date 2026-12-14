//! Retries, retry budgets, circuit breaking and overload control.

mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use common::*;
use http::{Request, StatusCode};
use hyper::body::Incoming;
use tokio::{io::AsyncReadExt, net::TcpListener};

/// Accepts connections, reads the request head, then drops the socket without answering.
async fn resetting_backend() -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(AtomicUsize::new(0));
    let counter = seen.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::Relaxed);
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer).await;
            drop(stream);
        }
    });
    (url, seen, task)
}

#[tokio::test]
async fn connect_failures_are_retried_on_another_backend() {
    let dead = dead_url().await;
    let (live, hits) = named_backend("live", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "health_checks = false\npassive_failure_threshold = 0\n{}",
        backends(&[&dead, &live.url])
    ))
    .await;
    for _ in 0..20 {
        assert_eq!(proxy.get("/work").await, (StatusCode::OK, "live".into()));
    }
    // POST is not idempotent, but a connect failure means it was never sent.
    let response = proxy
        .client
        .request(
            Request::post(format!("{}/order", proxy.url))
                .body(full("buy"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(hits.load(Ordering::Relaxed), 21);
    let metrics = proxy.metrics().await;
    assert!(
        metric(
            &metrics,
            "ferrum_pool_retries_total{pool=\"default\",reason=\"connect_failure\"}"
        ) >= 10.0
    );
}

#[tokio::test]
async fn resets_are_retried_for_idempotent_requests_only() {
    let (reset_url, _seen, _task) = resetting_backend().await;
    let (live, _) = named_backend("live", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "health_checks = false\npassive_failure_threshold = 0\nload_balancing = 'round_robin'\n{}",
        backends(&[&reset_url, &live.url])
    ))
    .await;
    for _ in 0..6 {
        assert_eq!(proxy.get("/read").await.0, StatusCode::OK);
    }
    let mut post_statuses = Vec::new();
    for _ in 0..6 {
        let response = proxy
            .client
            .request(
                Request::post(format!("{}/write", proxy.url))
                    .body(full("x"))
                    .unwrap(),
            )
            .await
            .unwrap();
        post_statuses.push(response.status());
    }
    assert!(
        post_statuses.contains(&StatusCode::BAD_GATEWAY),
        "{post_statuses:?}"
    );
    assert!(post_statuses.contains(&StatusCode::OK), "{post_statuses:?}");
}

#[tokio::test]
async fn gateway_errors_are_retried_only_when_enabled() {
    let failing = server(|req: Request<Incoming>| async move {
        if req.uri().path() == "/health" {
            return text(StatusCode::OK, "ok");
        }
        text(StatusCode::SERVICE_UNAVAILABLE, "overloaded")
    })
    .await;
    let (live, _) = named_backend("live", Duration::ZERO).await;
    let pair = backends(&[&failing.url, &live.url]);
    let default = TestProxy::start(&format!("passive_failure_threshold = 0\n{pair}")).await;
    let statuses: Vec<_> = futures_statuses(&default, 4).await;
    assert!(
        statuses.contains(&StatusCode::SERVICE_UNAVAILABLE),
        "off by default: {statuses:?}"
    );

    let retrying = TestProxy::start(&format!(
        "passive_failure_threshold = 0\n[retry]\non = ['gateway_error']\n{pair}"
    ))
    .await;
    assert!(
        futures_statuses(&retrying, 8)
            .await
            .iter()
            .all(|s| *s == StatusCode::OK)
    );
}

async fn futures_statuses(proxy: &TestProxy, n: usize) -> Vec<StatusCode> {
    let mut statuses = Vec::new();
    for _ in 0..n {
        statuses.push(proxy.get("/x").await.0);
    }
    statuses
}

#[tokio::test]
async fn an_exhausted_retry_budget_returns_the_original_failure() {
    let dead = dead_url().await;
    let (live, _) = named_backend("live", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "health_checks = false\npassive_failure_threshold = 0\n[retry]\nbudget_ratio = 0.0\nbudget_min_per_second = 0\n{}",
        backends(&[&dead, &live.url])
    ))
    .await;
    let statuses = futures_statuses(&proxy, 6).await;
    assert_eq!(
        statuses
            .iter()
            .filter(|s| **s == StatusCode::BAD_GATEWAY)
            .count(),
        3,
        "{statuses:?}"
    );
    let metrics = proxy.metrics().await;
    assert_eq!(
        metric(
            &metrics,
            "ferrum_pool_retry_budget_exhausted_total{pool=\"default\"}"
        ),
        3.0
    );
}

#[tokio::test]
async fn large_streaming_bodies_are_not_buffered_for_replay() {
    let dead = dead_url().await;
    let proxy = TestProxy::start(&format!(
        "health_checks = false\npassive_failure_threshold = 0\n[retry]\nmax_replay_body_bytes = 16\n{}",
        backends(&[&dead])
    ))
    .await;
    let response = proxy
        .client
        .request(
            Request::put(format!("{}/blob", proxy.url))
                .body(full(vec![b'x'; 1024]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
    let metrics = proxy.metrics().await;
    assert_eq!(
        metric(
            &metrics,
            "ferrum_pool_retries_total{pool=\"default\",reason=\"connect_failure\"}"
        ),
        0.0,
        "a body that was not buffered cannot be replayed"
    );
}

#[tokio::test]
async fn passive_failures_open_the_circuit_and_probes_do_not_close_it() {
    let bad = server(|req: Request<Incoming>| async move {
        if req.uri().path() == "/health" {
            return text(StatusCode::OK, "ok");
        }
        text(StatusCode::INTERNAL_SERVER_ERROR, "boom")
    })
    .await;
    let (good, _) = named_backend("good", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "passive_failure_threshold = 1\ncircuit_breaker_cooldown_ms = 60000\nhealth_check_interval_ms = 20\n{}",
        backends(&[&bad.url, &good.url])
    ))
    .await;
    assert_eq!(
        proxy.get("/first").await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    // The bad backend keeps passing active probes; that must not close its open circuit.
    tokio::time::sleep(Duration::from_millis(80)).await;
    for _ in 0..10 {
        assert_eq!(proxy.get("/next").await.1, "good");
    }
    let state = format!(
        "ferrum_backend_breaker_state{{pool=\"default\",backend=\"{}\"}}",
        bad.url
    );
    assert_eq!(metric(&proxy.metrics().await, &state), 1.0);
}

#[tokio::test]
async fn half_open_probe_closes_the_circuit_after_recovery() {
    let failing = Arc::new(AtomicBool::new(true));
    let flag = failing.clone();
    let flaky = server(move |req: Request<Incoming>| {
        let flag = flag.clone();
        async move {
            if req.uri().path() == "/health" {
                return text(StatusCode::OK, "ok");
            }
            if flag.load(Ordering::Relaxed) {
                text(StatusCode::BAD_GATEWAY, "broken")
            } else {
                text(StatusCode::OK, "flaky")
            }
        }
    })
    .await;
    let (steady, _) = named_backend("steady", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "passive_failure_threshold = 2\ncircuit_breaker_cooldown_ms = 100\nhealth_checks = false\n{}",
        backends(&[&flaky.url, &steady.url])
    ))
    .await;
    // Two failures open the circuit; everything then goes to the steady backend.
    for _ in 0..4 {
        proxy.get("/x").await;
    }
    for _ in 0..4 {
        assert_eq!(proxy.get("/x").await.1, "steady");
    }
    failing.store(false, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut bodies = Vec::new();
    for _ in 0..6 {
        bodies.push(proxy.get("/x").await.1);
    }
    assert!(bodies.contains(&"flaky".to_owned()), "{bodies:?}");
    let state = format!(
        "ferrum_backend_breaker_state{{pool=\"default\",backend=\"{}\"}}",
        flaky.url
    );
    assert_eq!(metric(&proxy.metrics().await, &state), 0.0);
}

#[tokio::test]
async fn rate_limits_answer_429_with_retry_after() {
    let (upstream, _) = named_backend("ok", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "{}[[routes]]\nrate_limit = {{ requests_per_second = 1.0, burst = 2 }}\n",
        backends(&[&upstream.url])
    ))
    .await;
    assert_eq!(proxy.get("/a").await.0, StatusCode::OK);
    assert_eq!(proxy.get("/a").await.0, StatusCode::OK);
    let response = proxy
        .client
        .request(
            Request::get(format!("{}/a", proxy.url))
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(response.headers()["retry-after"], "1");
    let metrics = proxy.metrics().await;
    assert_eq!(
        metric(&metrics, "ferrum_rejected_total{reason=\"rate_limited\"}"),
        1.0
    );
}

#[tokio::test]
async fn rate_limits_can_key_on_an_api_key_header() {
    let (upstream, _) = named_backend("ok", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "{}[[routes]]\nrate_limit = {{ requests_per_second = 1.0, burst = 1, key = 'header:x-api-key' }}\n",
        backends(&[&upstream.url])
    ))
    .await;
    let send = |key: &'static str| {
        let (client, url) = (proxy.client.clone(), format!("{}/k", proxy.url));
        async move {
            client
                .request(
                    Request::get(url)
                        .header("x-api-key", key)
                        .body(empty())
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
        }
    };
    assert_eq!(send("alpha").await, StatusCode::OK);
    assert_eq!(send("alpha").await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(send("beta").await, StatusCode::OK);
}

#[tokio::test]
async fn pool_queue_bounds_waiting_requests() {
    let (slow, _) = named_backend("slow", Duration::from_millis(200)).await;
    let proxy = TestProxy::start(&format!(
        "[[pools]]\nname = 'p'\nmax_concurrent_requests = 1\nqueue_size = 1\nqueue_timeout_ms = 1000\nbackends = [{{ url = '{}' }}]\n",
        slow.url
    ))
    .await;
    let tasks: Vec<_> = (0..3)
        .map(|i| {
            let (client, url) = (proxy.client.clone(), format!("{}/q/{i}", proxy.url));
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20 * i)).await;
                get(&client, &url).await.0
            })
        })
        .collect();
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(task.await.unwrap());
    }
    statuses.sort();
    assert_eq!(
        statuses,
        [
            StatusCode::OK,
            StatusCode::OK,
            StatusCode::SERVICE_UNAVAILABLE
        ],
        "one served, one queued then served, one shed"
    );
    let metrics = proxy.metrics().await;
    assert_eq!(
        metric(&metrics, "ferrum_pool_queue_full_total{pool=\"p\"}"),
        1.0
    );
}

#[tokio::test]
async fn pool_queue_wait_is_bounded_in_time() {
    let (slow, _) = named_backend("slow", Duration::from_millis(300)).await;
    let proxy = TestProxy::start(&format!(
        "[[pools]]\nname = 'p'\nmax_concurrent_requests = 1\nqueue_size = 8\nqueue_timeout_ms = 30\nbackends = [{{ url = '{}' }}]\n",
        slow.url
    ))
    .await;
    let first = {
        let (client, url) = (proxy.client.clone(), format!("{}/hold", proxy.url));
        tokio::spawn(async move { get(&client, &url).await.0 })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = std::time::Instant::now();
    assert_eq!(proxy.get("/wait").await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(started.elapsed() < Duration::from_millis(250));
    assert_eq!(first.await.unwrap(), StatusCode::OK);
    assert_eq!(
        metric(
            &proxy.metrics().await,
            "ferrum_pool_queue_timeout_total{pool=\"p\"}"
        ),
        1.0
    );
}

/// Echoes the request body after reading all of it, like most servers do.
async fn echo_body_backend() -> Server {
    server(|req: Request<Incoming>| async move {
        if req.uri().path() == "/health" {
            return text(StatusCode::OK, "ok");
        }
        use http_body_util::BodyExt;
        let body = req.into_body().collect().await.unwrap().to_bytes();
        text(StatusCode::OK, body)
    })
    .await
}

fn streamed_body(
    chunks: usize,
    gap: Duration,
    then_stall: bool,
) -> (Body, tokio::task::JoinHandle<()>) {
    let (sender, receiver) =
        tokio::sync::mpsc::channel::<Result<http_body::Frame<bytes::Bytes>, BoxError>>(1);
    let task = tokio::spawn(async move {
        for i in 0..chunks {
            let chunk = bytes::Bytes::from(format!("chunk-{i};"));
            if sender
                .send(Ok(http_body::Frame::data(chunk)))
                .await
                .is_err()
            {
                return;
            }
            tokio::time::sleep(gap).await;
        }
        if then_stall {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    });
    let body = http_body_util::BodyExt::boxed(http_body_util::StreamBody::new(
        tokio_stream::wrappers::ReceiverStream::new(receiver),
    ));
    (body, task)
}

#[tokio::test]
async fn slow_uploads_are_not_cut_off_by_the_upstream_timeout() {
    let upstream = echo_body_backend().await;
    let proxy = TestProxy::start(&format!(
        "request_timeout_ms = 300\npassive_failure_threshold = 1\n{}",
        backends(&[&upstream.url])
    ))
    .await;
    // Six chunks 100 ms apart: the upload alone takes twice the request timeout.
    let (body, _task) = streamed_body(6, Duration::from_millis(100), false);
    let response = proxy
        .client
        .request(
            Request::post(format!("{}/upload", proxy.url))
                .body(body)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    use http_body_util::BodyExt;
    let echoed = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(echoed.len(), "chunk-0;".len() * 6);
    let state = format!(
        "ferrum_backend_breaker_state{{pool=\"default\",backend=\"{}\"}}",
        upstream.url
    );
    assert_eq!(metric(&proxy.metrics().await, &state), 0.0);
}

#[tokio::test]
async fn stalled_uploads_get_408_without_penalizing_the_backend() {
    let upstream = echo_body_backend().await;
    let proxy = TestProxy::start(&format!(
        "request_timeout_ms = 200\npassive_failure_threshold = 1\n{}",
        backends(&[&upstream.url])
    ))
    .await;
    let (body, _task) = streamed_body(1, Duration::ZERO, true);
    let response = proxy
        .client
        .request(
            Request::post(format!("{}/upload", proxy.url))
                .body(body)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    let metrics = proxy.metrics().await;
    let labels = format!("pool=\"default\",backend=\"{}\"", upstream.url);
    assert_eq!(
        metric(
            &metrics,
            &format!("ferrum_backend_breaker_state{{{labels}}}")
        ),
        0.0
    );
    assert_eq!(
        metric(
            &metrics,
            &format!("ferrum_backend_requests_total{{{labels},outcome=\"timeout\"}}")
        ),
        0.0
    );
    assert_eq!(
        proxy.get("/after").await.0,
        StatusCode::OK,
        "the backend is still in rotation"
    );
}

#[tokio::test]
async fn a_single_backend_keeps_its_own_error_response_and_retry_budget() {
    let upstream = server(|req: Request<Incoming>| async move {
        if req.uri().path() == "/health" {
            return text(StatusCode::OK, "ok");
        }
        http::Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header("retry-after", "7")
            .body(full("upstream says wait"))
            .unwrap()
    })
    .await;
    let proxy = TestProxy::start(&format!(
        "passive_failure_threshold = 0\n[retry]\non = ['connect_failure', 'gateway_error']\n{}",
        backends(&[&upstream.url])
    ))
    .await;
    for _ in 0..5 {
        let response = proxy
            .client
            .request(
                Request::get(format!("{}/x", proxy.url))
                    .body(empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["retry-after"], "7");
        use http_body_util::BodyExt;
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body, "upstream says wait");
    }
    let metrics = proxy.metrics().await;
    assert_eq!(
        metric(
            &metrics,
            "ferrum_pool_retries_total{pool=\"default\",reason=\"gateway_error\"}"
        ),
        0.0,
        "no retry is counted when there is nowhere to retry"
    );
    assert_eq!(
        metric(
            &metrics,
            "ferrum_pool_retry_budget_exhausted_total{pool=\"default\"}"
        ),
        0.0
    );
}

#[tokio::test]
async fn peak_ewma_routes_around_a_slow_backend() {
    let (slow, slow_hits) = named_backend("slow", Duration::from_millis(120)).await;
    let (fast, fast_hits) = named_backend("fast", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "load_balancing = 'peak_ewma'\newma_decay_ms = 5000\nhealth_checks = false\n{}",
        backends(&[&slow.url, &fast.url])
    ))
    .await;
    for _ in 0..30 {
        assert_eq!(proxy.get("/ewma").await.0, StatusCode::OK);
    }
    let fast_count = fast_hits.load(Ordering::Relaxed);
    let slow_count = slow_hits.load(Ordering::Relaxed);
    assert!(
        fast_count > slow_count * 3,
        "peak_ewma should strongly prefer fast backend: fast={fast_count} slow={slow_count}"
    );
}

#[tokio::test]
async fn hedged_requests_beat_slow_tail_and_cancel_losers() {
    let (slow, slow_hits) = named_backend("slow", Duration::from_millis(350)).await;
    let (fast, fast_hits) = named_backend("fast", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        r#"
load_balancing = "round_robin"
health_checks = false
passive_failure_threshold = 0
[retry]
attempts = 2
budget_ratio = 1.0
budget_min_per_second = 100
[hedging]
enabled = true
delay_ms = 20
max_attempts = 2
{}
"#,
        backends(&[&slow.url, &fast.url])
    ))
    .await;

    for _ in 0..6 {
        let started = std::time::Instant::now();
        let (status, body) = proxy.get("/hedged").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "fast");
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "hedging should avoid waiting 350ms on slow backend"
        );
    }

    assert!(slow_hits.load(Ordering::Relaxed) >= 1);
    assert_eq!(fast_hits.load(Ordering::Relaxed), 6);
    let metrics = proxy.metrics().await;
    assert!(
        metric(&metrics, "ferrum_pool_hedges_total{pool=\"default\"}") >= 1.0,
        "hedges expected:\n{metrics}"
    );
    assert!(
        metric(&metrics, "ferrum_pool_hedge_wins_total{pool=\"default\"}") >= 1.0,
        "hedge wins expected:\n{metrics}"
    );
    assert!(
        eventually(Duration::from_secs(2), || async {
            let m = proxy.metrics().await;
            let slow_active = metric(
                &m,
                &format!(
                    "ferrum_backend_active_requests{{pool=\"default\",backend=\"{}\"}}",
                    slow.url
                ),
            );
            let fast_active = metric(
                &m,
                &format!(
                    "ferrum_backend_active_requests{{pool=\"default\",backend=\"{}\"}}",
                    fast.url
                ),
            );
            slow_active == 0.0 && fast_active == 0.0
        })
        .await
    );
}

#[tokio::test]
async fn hedged_requests_do_not_fire_for_non_idempotent_methods() {
    let (slow, _) = named_backend("slow", Duration::from_millis(80)).await;
    let (fast, fast_hits) = named_backend("fast", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        r#"
load_balancing = "round_robin"
health_checks = false
passive_failure_threshold = 0
[retry]
budget_ratio = 1.0
budget_min_per_second = 100
[hedging]
enabled = true
delay_ms = 10
max_attempts = 2
{}
"#,
        backends(&[&slow.url, &fast.url])
    ))
    .await;

    let response = proxy
        .client
        .request(
            Request::post(format!("{}/submit", proxy.url))
                .body(full("payload"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let metrics = proxy.metrics().await;
    assert_eq!(
        metric(&metrics, "ferrum_pool_hedges_total{pool=\"default\"}"),
        0.0
    );
    assert_eq!(fast_hits.load(Ordering::Relaxed), 0);
}
