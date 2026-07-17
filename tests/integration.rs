use std::convert::Infallible;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use axum::{
    Router,
    body::{Body, Bytes},
    http::{Request, Response, StatusCode},
    routing::get,
};
use http_body_util::BodyExt;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use rust_proxy::{BackendConfig, Config, Policy};
use tokio::{net::TcpListener, task::JoinHandle, time::sleep};
use tokio_stream::wrappers::ReceiverStream;

async fn backend(name: &'static str, delay: Duration) -> (String, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/health", get(|| async { StatusCode::OK }))
        .fallback(move || async move {
            sleep(delay).await;
            name
        });
    let handle = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{address}"), handle)
}

async fn proxy(
    backends: Vec<String>,
    timeout_ms: u64,
) -> (String, String, Client<HttpConnector, Body>, JoinHandle<()>) {
    proxy_with_policy(backends, timeout_ms, Policy::RoundRobin, 3).await
}

async fn proxy_with_policy(
    backends: Vec<String>,
    timeout_ms: u64,
    policy: Policy,
    failure_threshold: usize,
) -> (String, String, Client<HttpConnector, Body>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let admin_address = admin_listener.local_addr().unwrap();
    let config = Config {
        listen: address.to_string(),
        admin_listen: admin_address.to_string(),
        backends: backends
            .into_iter()
            .map(|url| BackendConfig { url, weight: 1 })
            .collect(),
        load_balancing: policy,
        request_timeout_ms: timeout_ms,
        health_check_interval_ms: 50,
        health_check_path: "/health".into(),
        passive_failure_threshold: failure_threshold,
        circuit_breaker_cooldown_ms: 100,
        max_concurrent_requests: 10_000,
        trust_forwarded_headers: false,
    };
    let handle = tokio::spawn(async move {
        rust_proxy::serve(config, listener, admin_listener)
            .await
            .unwrap()
    });
    let client = Client::builder(TokioExecutor::new()).build_http();
    (
        format!("http://{address}"),
        format!("http://{admin_address}"),
        client,
        handle,
    )
}

async fn weighted_proxy(
    backends: Vec<(String, usize)>,
) -> (String, String, Client<HttpConnector, Body>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let admin_address = admin_listener.local_addr().unwrap();
    let config = Config {
        listen: address.to_string(),
        admin_listen: admin_address.to_string(),
        backends: backends
            .into_iter()
            .map(|(url, weight)| BackendConfig { url, weight })
            .collect(),
        load_balancing: Policy::WeightedRoundRobin,
        request_timeout_ms: 1_000,
        health_check_interval_ms: 50,
        health_check_path: "/health".into(),
        passive_failure_threshold: 3,
        circuit_breaker_cooldown_ms: 100,
        max_concurrent_requests: 10_000,
        trust_forwarded_headers: false,
    };
    let handle = tokio::spawn(async move {
        rust_proxy::serve(config, listener, admin_listener)
            .await
            .unwrap()
    });
    let client = Client::builder(TokioExecutor::new()).build_http();
    (
        format!("http://{address}"),
        format!("http://{admin_address}"),
        client,
        handle,
    )
}

async fn client_get(client: &Client<HttpConnector, Body>, url: &str) -> (StatusCode, String) {
    let req = Request::get(url).body(Body::empty()).unwrap();
    let response = client.request(req).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn round_robin_forwards_path_and_balances() {
    let (a, a_task) = backend("backend-a", Duration::ZERO).await;
    let (b, b_task) = backend("backend-b", Duration::ZERO).await;
    let (proxy, _, client, proxy_task) = proxy(vec![a, b], 1_000).await;

    assert_eq!(
        client_get(&client, &format!("{proxy}/work?id=1")).await.1,
        "backend-a"
    );
    assert_eq!(
        client_get(&client, &format!("{proxy}/work?id=2")).await.1,
        "backend-b"
    );
    assert_eq!(
        client_get(&client, &format!("{proxy}/work?id=3")).await.1,
        "backend-a"
    );

    proxy_task.abort();
    a_task.abort();
    b_task.abort();
}

#[tokio::test]
async fn timeout_and_metrics_are_reported() {
    let (slow, slow_task) = backend("slow", Duration::from_millis(150)).await;
    let (proxy, admin, client, proxy_task) = proxy(vec![slow], 30).await;

    assert_eq!(
        client_get(&client, &format!("{proxy}/slow")).await.0,
        StatusCode::GATEWAY_TIMEOUT
    );
    let (status, metrics) = client_get(&client, &format!("{admin}/_proxy/metrics")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(metrics.contains("proxy_requests_total 1"));
    assert!(metrics.contains("proxy_failures_total 1"));

    proxy_task.abort();
    slow_task.abort();
}

#[tokio::test]
async fn concurrent_clients_all_receive_responses() {
    let (upstream, upstream_task) = backend("ok", Duration::from_millis(5)).await;
    let (proxy, _, client, proxy_task) = proxy(vec![upstream], 1_000).await;
    let tasks: Vec<_> = (0..100)
        .map(|i| {
            let url = format!("{proxy}/concurrent/{i}");
            let client = client.clone();
            tokio::spawn(async move { client_get(&client, &url).await })
        })
        .collect();
    for task in tasks {
        let (status, body) = task.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "ok");
    }
    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn connection_failure_returns_bad_gateway() {
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_url = format!("http://{}", dead_listener.local_addr().unwrap());
    drop(dead_listener);
    let (proxy, _, client, proxy_task) = proxy(vec![dead_url], 100).await;
    let response = client_get(&client, &format!("{proxy}/work")).await;
    assert!(response.0 == StatusCode::BAD_GATEWAY || response.0 == StatusCode::SERVICE_UNAVAILABLE);
    proxy_task.abort();
}

#[tokio::test]
async fn weighted_round_robin_respects_backend_weights() {
    let (a, a_task) = backend("a", Duration::ZERO).await;
    let (b, b_task) = backend("b", Duration::ZERO).await;
    let (proxy, _, client, proxy_task) = weighted_proxy(vec![(a, 2), (b, 1)]).await;
    let mut bodies = Vec::new();
    for _ in 0..6 {
        bodies.push(client_get(&client, &format!("{proxy}/work")).await.1);
    }
    assert_eq!(bodies.iter().filter(|body| *body == "a").count(), 4);
    assert_eq!(bodies.iter().filter(|body| *body == "b").count(), 2);
    proxy_task.abort();
    a_task.abort();
    b_task.abort();
}

#[tokio::test]
async fn passive_failures_open_circuit_and_request_id_is_returned() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_url = format!("http://{}", listener.local_addr().unwrap());
    let bad_task = tokio::spawn(async move {
        let app = Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .fallback(|| async { StatusCode::INTERNAL_SERVER_ERROR });
        axum::serve(listener, app).await.unwrap();
    });
    let (good, good_task) = backend("good", Duration::ZERO).await;
    let (proxy, _, client, proxy_task) =
        proxy_with_policy(vec![bad_url, good], 1_000, Policy::RoundRobin, 1).await;

    assert_eq!(
        client_get(&client, &format!("{proxy}/first")).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    // The bad backend's active probe succeeds, but must not clear its open breaker.
    sleep(Duration::from_millis(60)).await;
    assert_eq!(
        client_get(&client, &format!("{proxy}/second")).await.1,
        "good"
    );
    assert_eq!(
        client_get(&client, &format!("{proxy}/third")).await.1,
        "good"
    );

    let response = client
        .request(
            Request::get(format!("{proxy}/id"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(
        response
            .headers()
            .get("x-request-id")
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("rp-")
    );
    proxy_task.abort();
    bad_task.abort();
    good_task.abort();
}

#[tokio::test]
async fn admin_paths_are_isolated_from_the_data_plane() {
    let (upstream, upstream_task) = backend("upstream-data", Duration::ZERO).await;
    let (data, admin, client, proxy_task) = proxy(vec![upstream], 1_000).await;
    assert_eq!(
        client_get(&client, &format!("{data}/_proxy/live")).await.1,
        "upstream-data"
    );
    assert_eq!(
        client_get(&client, &format!("{admin}/_proxy/live")).await,
        (StatusCode::OK, "live\n".into())
    );
    assert_eq!(
        client_get(&client, &format!("{data}/_proxy/metrics"))
            .await
            .1,
        "upstream-data"
    );
    assert!(
        client_get(&client, &format!("{admin}/_proxy/metrics"))
            .await
            .1
            .contains("proxy_requests_total")
    );
    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn streaming_body_holds_concurrency_permit_until_dropped() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}", upstream_listener.local_addr().unwrap());
    let upstream_task = tokio::spawn(async move {
        let app = Router::new().fallback(|| async {
            let (sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, Infallible>>(1);
            sender.send(Ok(Bytes::from_static(b"first"))).await.unwrap();
            std::mem::forget(sender);
            Body::from_stream(ReceiverStream::new(receiver))
        });
        axum::serve(upstream_listener, app).await.unwrap();
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let admin_address = admin_listener.local_addr().unwrap();
    let config = Config {
        listen: address.to_string(),
        admin_listen: admin_address.to_string(),
        backends: vec![BackendConfig {
            url: upstream_url,
            weight: 1,
        }],
        load_balancing: Policy::RoundRobin,
        request_timeout_ms: 1_000,
        health_check_interval_ms: 10_000,
        health_check_path: "/health".into(),
        passive_failure_threshold: 3,
        circuit_breaker_cooldown_ms: 100,
        max_concurrent_requests: 1,
        trust_forwarded_headers: false,
    };
    let proxy_task = tokio::spawn(async move {
        rust_proxy::serve(config, listener, admin_listener)
            .await
            .unwrap()
    });
    let client: Client<HttpConnector, Body> = Client::builder(TokioExecutor::new()).build_http();
    let first = client
        .request(
            Request::get(format!("http://{address}/first"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let second = client
        .request(
            Request::get(format!("http://{address}/second"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(second.headers()["retry-after"], "1");
    let (_, metrics) = client_get(&client, &format!("http://{admin_address}/_proxy/metrics")).await;
    assert!(metrics.contains("proxy_requests_total 2"));
    assert!(metrics.contains("proxy_failures_total 1"));
    assert!(metrics.contains("proxy_shed_total 1"));
    assert!(metrics.contains("proxy_available_capacity 0"));
    assert!(metrics.contains("proxy_backend_active_requests"));
    assert!(metrics.contains("} 1\n"));
    drop(first);
    sleep(Duration::from_millis(10)).await;
    let (_, metrics) = client_get(&client, &format!("http://{admin_address}/_proxy/metrics")).await;
    assert!(metrics.contains("proxy_available_capacity 1"));
    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn public_serve_rejects_invalid_programmatic_config() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config = Config {
        listen: listener.local_addr().unwrap().to_string(),
        admin_listen: admin_listener.local_addr().unwrap().to_string(),
        backends: vec![BackendConfig {
            url: "http://127.0.0.1:9001".into(),
            weight: 0,
        }],
        load_balancing: Policy::WeightedRoundRobin,
        request_timeout_ms: 1_000,
        health_check_interval_ms: 1_000,
        health_check_path: "/health".into(),
        passive_failure_threshold: 3,
        circuit_breaker_cooldown_ms: 100,
        max_concurrent_requests: 1,
        trust_forwarded_headers: false,
    };
    assert!(
        rust_proxy::serve(config, listener, admin_listener)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn forwards_method_path_query_body_and_sanitized_headers() {
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_address = upstream_listener.local_addr().unwrap();
    let upstream_task = tokio::spawn(async move {
        let app = Router::new().fallback(|request: Request<Body>| async move {
            let method = request.method().clone();
            let target = request.uri().path_and_query().unwrap().to_string();
            let host = request
                .headers()
                .get("host")
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            let xff = request
                .headers()
                .get("x-forwarded-for")
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            let proto = request
                .headers()
                .get("x-forwarded-proto")
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            let body = request.into_body().collect().await.unwrap().to_bytes();
            Response::builder()
                .status(StatusCode::CREATED)
                .header("x-upstream", "yes")
                .body(Body::from(format!(
                    "{method}|{target}|{host}|{xff}|{proto}|{}",
                    String::from_utf8_lossy(&body)
                )))
                .unwrap()
        });
        axum::serve(upstream_listener, app).await.unwrap();
    });
    let (proxy, _, client, proxy_task) =
        proxy(vec![format!("http://{upstream_address}")], 1_000).await;
    let request = Request::post(format!("{proxy}/api/items?limit=2"))
        .header("x-forwarded-for", "spoofed")
        .header("x-request-id", "caller-id")
        .body(Body::from("payload"))
        .unwrap();
    let response = client.request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers()["x-upstream"], "yes");
    assert_eq!(response.headers()["x-request-id"], "caller-id");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert_eq!(
        text,
        format!("POST|/api/items?limit=2|{upstream_address}|127.0.0.1|http|payload")
    );
    proxy_task.abort();
    upstream_task.abort();
}

#[tokio::test]
async fn health_checks_drive_readiness_down_and_back_up() {
    let healthy = Arc::new(AtomicBool::new(false));
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_url = format!("http://{}", upstream_listener.local_addr().unwrap());
    let health_state = healthy.clone();
    let upstream_task = tokio::spawn(async move {
        let app = Router::new()
            .route(
                "/health",
                get(move || {
                    let state = health_state.clone();
                    async move {
                        if state.load(Ordering::Relaxed) {
                            StatusCode::OK
                        } else {
                            StatusCode::SERVICE_UNAVAILABLE
                        }
                    }
                }),
            )
            .fallback(|| async { "ok" });
        axum::serve(upstream_listener, app).await.unwrap();
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let admin_address = admin_listener.local_addr().unwrap();
    let config = Config {
        listen: address.to_string(),
        admin_listen: admin_address.to_string(),
        backends: vec![BackendConfig {
            url: upstream_url,
            weight: 1,
        }],
        load_balancing: Policy::RoundRobin,
        request_timeout_ms: 200,
        health_check_interval_ms: 20,
        health_check_path: "/health".into(),
        passive_failure_threshold: 3,
        circuit_breaker_cooldown_ms: 100,
        max_concurrent_requests: 10,
        trust_forwarded_headers: false,
    };
    let proxy_task = tokio::spawn(async move {
        rust_proxy::serve(config, listener, admin_listener)
            .await
            .unwrap()
    });
    let client: Client<HttpConnector, Body> = Client::builder(TokioExecutor::new()).build_http();
    sleep(Duration::from_millis(60)).await;
    assert_eq!(
        client_get(&client, &format!("http://{admin_address}/_proxy/live"))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        client_get(&client, &format!("http://{admin_address}/_proxy/ready"))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        client_get(&client, &format!("http://{address}/work"))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    healthy.store(true, Ordering::Relaxed);
    sleep(Duration::from_millis(60)).await;
    assert_eq!(
        client_get(&client, &format!("http://{admin_address}/_proxy/ready"))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        client_get(&client, &format!("http://{address}/work"))
            .await
            .1,
        "ok"
    );
    proxy_task.abort();
    upstream_task.abort();
}
