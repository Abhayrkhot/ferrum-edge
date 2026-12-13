//! Atomic configuration reload with state preservation.

mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use common::*;
use http::{Request, StatusCode};
use hyper::body::Incoming;
use tokio::task::JoinSet;

fn pool(urls: &[&str], extra: &str) -> String {
    let backends: Vec<String> = urls.iter().map(|u| format!("{{ url = '{u}' }}")).collect();
    format!(
        "[[pools]]\nname = 'p'\n{extra}\nbackends = [{}]\n",
        backends.join(", ")
    )
}

#[tokio::test]
async fn reload_applies_new_routes_and_keeps_breaker_state() {
    let bad = server(|req: Request<Incoming>| async move {
        if req.uri().path() == "/health" {
            return text(StatusCode::OK, "ok");
        }
        text(StatusCode::INTERNAL_SERVER_ERROR, "bad")
    })
    .await;
    let (good, _) = named_backend("good", Duration::ZERO).await;
    let (extra, _) = named_backend("extra", Duration::ZERO).await;
    let base = format!(
        "passive_failure_threshold = 1\ncircuit_breaker_cooldown_ms = 60000\n{}",
        pool(&[&bad.url, &good.url], "")
    );
    let proxy = TestProxy::start(&base).await;
    assert_eq!(proxy.get("/x").await.0, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(proxy.get("/x").await.1, "good");

    // Same backends (spelled differently), a new pool and route: the open circuit carries over.
    let bad_spelled = format!("{}/", bad.url.replace("http://", "HTTP://"));
    let next = format!(
        "passive_failure_threshold = 1\ncircuit_breaker_cooldown_ms = 60000\n{}[[pools]]\nname = 'extra'\nbackends = [{{ url = '{}' }}]\n[[routes]]\npath_prefix = '/extra'\npool = 'extra'\n[[routes]]\npool = 'p'\n",
        pool(
            &[&bad_spelled, &good.url],
            "load_balancing = 'least_connections'"
        ),
        extra.url
    );
    assert_eq!(proxy.reload(&next).await.unwrap(), 2);
    assert_eq!(proxy.handle.generation(), 2);
    for _ in 0..6 {
        assert_eq!(
            proxy.get("/x").await.1,
            "good",
            "circuit stays open across reload"
        );
    }
    assert_eq!(proxy.get("/extra/y").await.1, "extra");
    let metrics = proxy.metrics().await;
    assert_eq!(metric(&metrics, "proxy_config_generation"), 2.0);
    assert_eq!(
        metric(&metrics, "proxy_config_reloads_total{result=\"success\"}"),
        1.0
    );
    let failures = format!(
        "proxy_backend_requests_total{{pool=\"p\",backend=\"{}\",outcome=\"http_5xx\"}}",
        bad.url
    );
    assert_eq!(
        metric(&metrics, &failures),
        1.0,
        "backend counters carry over"
    );
}

#[tokio::test]
async fn invalid_reloads_are_rejected_and_the_old_config_keeps_serving() {
    let (good, _) = named_backend("good", Duration::ZERO).await;
    let proxy = TestProxy::start(&backends(&[&good.url])).await;
    let invalid = http_reverse_proxy::Config::from_toml_str(&with_listeners(
        "[[backends]]\nurl = 'http://a'\nweight = 0\n",
    ));
    assert!(invalid.is_err());
    // A config that parses but changes a setting that needs a restart.
    let restart_needed = http_reverse_proxy::Config::from_toml_str(&format!(
        "listen = '127.0.0.1:1'\nadmin_listen = '127.0.0.1:0'\naccess_log = false\n{}",
        backends(&[&good.url])
    ))
    .unwrap();
    let error = proxy.handle.reload(&restart_needed).await.unwrap_err();
    assert!(matches!(
        error,
        http_reverse_proxy::ProxyError::NotReloadable { field: "listen" }
    ));
    assert_eq!(proxy.handle.generation(), 1);
    assert_eq!(proxy.get("/still").await.1, "good");
    assert_eq!(
        metric(
            &proxy.metrics().await,
            "proxy_config_reloads_total{result=\"failure\"}"
        ),
        1.0
    );
}

#[tokio::test]
async fn added_backends_are_probed_before_they_receive_traffic() {
    let (good, _) = named_backend("good", Duration::ZERO).await;
    let unready_hits = Arc::new(AtomicUsize::new(0));
    let counter = unready_hits.clone();
    let unready = server(move |req: Request<Incoming>| {
        let counter = counter.clone();
        async move {
            if req.uri().path() == "/health" {
                return text(StatusCode::SERVICE_UNAVAILABLE, "warming up");
            }
            counter.fetch_add(1, Ordering::Relaxed);
            text(StatusCode::OK, "unready")
        }
    })
    .await;
    let proxy = TestProxy::start(&pool(&[&good.url], "")).await;
    proxy
        .reload(&pool(&[&good.url, &unready.url], ""))
        .await
        .unwrap();
    for _ in 0..20 {
        assert_eq!(proxy.get("/x").await.1, "good");
    }
    assert_eq!(unready_hits.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn removed_backends_stop_receiving_new_requests() {
    let (a, a_hits) = named_backend("a", Duration::ZERO).await;
    let (b, _) = named_backend("b", Duration::ZERO).await;
    let proxy = TestProxy::start(&pool(&[&a.url, &b.url], "")).await;
    proxy.get("/x").await;
    proxy.get("/x").await;
    let before = a_hits.load(Ordering::Relaxed);
    proxy.reload(&pool(&[&b.url], "")).await.unwrap();
    for _ in 0..10 {
        assert_eq!(proxy.get("/x").await.1, "b");
    }
    assert_eq!(a_hits.load(Ordering::Relaxed), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reloading_under_load_drops_no_requests() {
    let (a, _) = named_backend("a", Duration::from_millis(2)).await;
    let (b, _) = named_backend("b", Duration::from_millis(2)).await;
    let (c, _) = named_backend("c", Duration::from_millis(2)).await;
    let configs = [
        pool(&[&a.url, &b.url], ""),
        pool(
            &[&a.url, &b.url, &c.url],
            "load_balancing = 'least_connections'",
        ),
        pool(&[&b.url, &c.url], "load_balancing = 'power_of_two_choices'"),
    ];
    let proxy = Arc::new(TestProxy::start(&configs[0]).await);
    let mut load = JoinSet::new();
    for worker in 0..16 {
        let proxy = proxy.clone();
        load.spawn(async move {
            let mut statuses = Vec::new();
            for i in 0..150 {
                statuses.push(proxy.get(&format!("/load/{worker}/{i}")).await.0);
            }
            statuses
        });
    }
    for round in 0..30 {
        proxy
            .reload(&configs[round % configs.len()])
            .await
            .expect("reload succeeds");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut total = 0;
    while let Some(statuses) = load.join_next().await {
        for status in statuses.unwrap() {
            assert_eq!(status, StatusCode::OK);
            total += 1;
        }
    }
    assert_eq!(total, 16 * 150);
    assert_eq!(proxy.handle.generation(), 31);
}

#[tokio::test]
async fn admin_reload_rereads_the_config_file() {
    let (a, _) = named_backend("a", Duration::ZERO).await;
    let (b, _) = named_backend("b", Duration::ZERO).await;
    let path = std::env::temp_dir().join(format!("proxy-reload-{}.toml", std::process::id()));
    std::fs::write(&path, with_listeners(&backends(&[&a.url]))).unwrap();
    let config = http_reverse_proxy::Config::from_file(path.to_str().unwrap()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (data_url, admin_url) = (
        format!("http://{}", listener.local_addr().unwrap()),
        format!("http://{}", admin.local_addr().unwrap()),
    );
    let proxy = http_reverse_proxy::Proxy::new(config)
        .await
        .unwrap()
        .with_config_path(&path);
    let task = tokio::spawn(proxy.run(listener, admin, std::future::pending()));
    let client = client();
    assert_eq!(get(&client, &format!("{data_url}/x")).await.1, "a");

    std::fs::write(&path, with_listeners(&backends(&[&b.url]))).unwrap();
    let response = client
        .request(
            Request::post(format!("{admin_url}/_proxy/reload"))
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(get(&client, &format!("{data_url}/x")).await.1, "b");

    std::fs::write(&path, "not toml [").unwrap();
    let response = client
        .request(
            Request::post(format!("{admin_url}/_proxy/reload"))
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(get(&client, &format!("{data_url}/x")).await.1, "b");
    std::fs::remove_file(&path).unwrap();
    task.abort();
}

#[tokio::test]
async fn disabling_health_checks_by_reload_restores_down_backends() {
    let upstream = server(|req: Request<Incoming>| async move {
        if req.uri().path() == "/health" {
            return text(StatusCode::SERVICE_UNAVAILABLE, "flapping check");
        }
        text(StatusCode::OK, "serving")
    })
    .await;
    let proxy = TestProxy::start(&pool(&[&upstream.url], "")).await;
    assert_eq!(proxy.get("/x").await.0, StatusCode::SERVICE_UNAVAILABLE);
    proxy
        .reload(&pool(&[&upstream.url], "health_checks = false"))
        .await
        .unwrap();
    assert_eq!(proxy.get("/x").await, (StatusCode::OK, "serving".into()));
    assert_eq!(proxy.admin_get("/_proxy/ready").await.0, StatusCode::OK);
}

#[tokio::test]
async fn frequent_reloads_do_not_postpone_health_checks() {
    let healthy = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let state = healthy.clone();
    let upstream = server(move |req: Request<Incoming>| {
        let state = state.clone();
        async move {
            if req.uri().path() == "/health" && !state.load(Ordering::Relaxed) {
                return text(StatusCode::SERVICE_UNAVAILABLE, "down");
            }
            text(StatusCode::OK, "ok")
        }
    })
    .await;
    let config = pool(
        &[&upstream.url],
        "health_check_interval_ms = 200\nunhealthy_threshold = 1",
    );
    let proxy = TestProxy::start(&config).await;
    healthy.store(false, Ordering::Relaxed);
    // Reload every 50 ms, four times per check interval, for a second.
    for _ in 0..20 {
        proxy.reload(&config).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        proxy.get("/x").await.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "the backend was probed and marked down despite constant reloads"
    );
}
