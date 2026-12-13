//! Request and response forwarding, balancing, headers, metrics and admin isolation.

mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use common::*;
use http_reverse_proxy::Config;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;

#[tokio::test]
async fn round_robin_forwards_path_and_balances() {
    let (a, _) = named_backend("backend-a", Duration::ZERO).await;
    let (b, _) = named_backend("backend-b", Duration::ZERO).await;
    let proxy = TestProxy::start(&backends(&[&a.url, &b.url])).await;
    let bodies: Vec<String> = [
        proxy.get("/work?id=1").await.1,
        proxy.get("/work?id=2").await.1,
        proxy.get("/work?id=3").await.1,
    ]
    .into();
    assert_eq!(bodies, ["backend-a", "backend-b", "backend-a"]);
}

#[tokio::test]
async fn weighted_round_robin_respects_backend_weights() {
    let (a, _) = named_backend("a", Duration::ZERO).await;
    let (b, _) = named_backend("b", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "load_balancing = 'weighted_round_robin'\n[[backends]]\nurl = '{}'\nweight = 2\n[[backends]]\nurl = '{}'\n",
        a.url, b.url
    ))
    .await;
    let mut bodies = Vec::new();
    for _ in 0..6 {
        bodies.push(proxy.get("/work").await.1);
    }
    assert_eq!(bodies.iter().filter(|body| *body == "a").count(), 4);
    assert_eq!(bodies.iter().filter(|body| *body == "b").count(), 2);
}

#[tokio::test]
async fn least_connections_avoids_a_busy_backend() {
    let (slow, slow_hits) = named_backend("slow", Duration::from_millis(300)).await;
    let (fast, _) = named_backend("fast", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "load_balancing = 'least_connections'\n{}",
        backends(&[&slow.url, &fast.url])
    ))
    .await;
    // Park requests on the slow backend, then check new traffic flows around it.
    let parked: Vec<_> = (0..4)
        .map(|_| {
            let (client, url) = (proxy.client.clone(), format!("{}/park", proxy.url));
            tokio::spawn(async move { get(&client, &url).await })
        })
        .collect();
    assert!(
        eventually(Duration::from_secs(2), || async {
            slow_hits.load(Ordering::Relaxed) >= 1
        })
        .await
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    for _ in 0..10 {
        assert_eq!(proxy.get("/work").await.1, "fast");
    }
    for task in parked {
        assert_eq!(task.await.unwrap().0, StatusCode::OK);
    }
}

#[tokio::test]
async fn concurrent_clients_all_receive_responses() {
    let (upstream, hits) = named_backend("ok", Duration::from_millis(5)).await;
    let proxy = TestProxy::start(&backends(&[&upstream.url])).await;
    let tasks: Vec<_> = (0..100)
        .map(|i| {
            let (client, url) = (
                proxy.client.clone(),
                format!("{}/concurrent/{i}", proxy.url),
            );
            tokio::spawn(async move { get(&client, &url).await })
        })
        .collect();
    for task in tasks {
        assert_eq!(task.await.unwrap(), (StatusCode::OK, "ok".to_owned()));
    }
    assert_eq!(hits.load(Ordering::Relaxed), 100);
}

#[tokio::test]
async fn timeout_returns_504_and_is_counted() {
    let (slow, _) = named_backend("slow", Duration::from_millis(300)).await;
    let proxy = TestProxy::start(&format!(
        "request_timeout_ms = 50\n{}",
        backends(&[&slow.url])
    ))
    .await;
    assert_eq!(proxy.get("/slow").await.0, StatusCode::GATEWAY_TIMEOUT);
    let metrics = proxy.metrics().await;
    assert_eq!(metric(&metrics, "proxy_requests_total"), 1.0);
    assert_eq!(
        metric(
            &metrics,
            "proxy_route_responses_total{route=\"default\",code=\"5xx\"}"
        ),
        1.0
    );
    let backend = format!(
        "proxy_backend_requests_total{{pool=\"default\",backend=\"{}\",outcome=\"timeout\"}}",
        slow.url
    );
    assert_eq!(metric(&metrics, &backend), 1.0);
}

#[tokio::test]
async fn connection_failure_returns_bad_gateway_when_nothing_else_is_available() {
    let dead = dead_url().await;
    let proxy = TestProxy::start(&format!(
        "health_checks = false\npassive_failure_threshold = 0\n{}",
        backends(&[&dead])
    ))
    .await;
    assert_eq!(proxy.get("/work").await.0, StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn backends_failing_their_first_probe_never_receive_traffic() {
    let dead = dead_url().await;
    let proxy = TestProxy::start(&backends(&[&dead])).await;
    let (status, body) = proxy.get("/work").await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "no healthy upstream\n");
    assert_eq!(
        proxy.admin_get("/_proxy/ready").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

#[tokio::test]
async fn forwards_method_path_query_body_and_sanitized_headers() {
    let upstream = server(|req: Request<Incoming>| async move {
        let header = |name: &str| {
            req.headers()
                .get(name)
                .map(|v| v.to_str().unwrap().to_owned())
                .unwrap_or_else(|| "-".into())
        };
        let summary = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            req.method(),
            req.uri().path_and_query().unwrap(),
            header("host"),
            header("x-forwarded-for"),
            header("x-forwarded-proto"),
            header("x-forwarded-host"),
            header("x-hop-secret"),
            header("keep-alive"),
        );
        let traceparent = header("traceparent");
        let body = req.into_body().collect().await.unwrap().to_bytes();
        http::Response::builder()
            .status(StatusCode::CREATED)
            .header("x-upstream", "yes")
            .header("connection", "x-upstream-hop")
            .header("x-upstream-hop", "must not leak")
            .header("x-traceparent", traceparent)
            .body(full(format!(
                "{summary}|{}",
                String::from_utf8_lossy(&body)
            )))
            .unwrap()
    })
    .await;
    let proxy = TestProxy::start(&backends(&[&upstream.url])).await;
    let request = Request::post(format!("{}/api/items?limit=2", proxy.url))
        .header("host", "shop.example.com")
        .header("x-forwarded-for", "spoofed")
        .header("x-request-id", "caller-id")
        .header("connection", "x-hop-secret")
        .header("x-hop-secret", "drop me")
        .header("keep-alive", "timeout=5")
        .body(full("payload"))
        .unwrap();
    let response = proxy.client.request(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    assert_eq!(response.headers()["x-upstream"], "yes");
    assert_eq!(response.headers()["x-request-id"], "caller-id");
    assert!(!response.headers().contains_key("x-upstream-hop"));
    let traceparent = response.headers()["x-traceparent"]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        traceparent.starts_with("00-") && traceparent.len() == 55,
        "{traceparent}"
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        String::from_utf8(body.to_vec()).unwrap(),
        format!(
            "POST|/api/items?limit=2|{}|127.0.0.1|http|shop.example.com|-|-|payload",
            upstream.address
        )
    );
}

#[tokio::test]
async fn generated_request_ids_are_trace_ids() {
    let (upstream, _) = named_backend("ok", Duration::ZERO).await;
    let proxy = TestProxy::start(&backends(&[&upstream.url])).await;
    let response = proxy
        .client
        .request(
            Request::get(format!("{}/id", proxy.url))
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let id = response.headers()["x-request-id"].to_str().unwrap();
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|b| b.is_ascii_hexdigit()));
}

#[tokio::test]
async fn trace_context_is_joined_and_propagated() {
    let upstream = server(|req: Request<Incoming>| async move {
        let value = req.headers()["traceparent"].to_str().unwrap().to_owned();
        let state = req
            .headers()
            .get("tracestate")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        text(StatusCode::OK, format!("{value}|{state}"))
    })
    .await;
    let proxy = TestProxy::start(&format!(
        "health_checks = false\n{}",
        backends(&[&upstream.url])
    ))
    .await;
    let incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let response = proxy
        .client
        .request(
            Request::get(format!("{}/traced", proxy.url))
                .header("traceparent", incoming)
                .header("tracestate", "vendor=abc")
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.headers()["x-request-id"],
        "4bf92f3577b34da6a3ce929d0e0e4736"
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8(body.to_vec()).unwrap();
    let (forwarded, state) = body.split_once('|').unwrap();
    assert!(forwarded.starts_with("00-4bf92f3577b34da6a3ce929d0e0e4736-"));
    assert!(
        !forwarded.contains("00f067aa0ba902b7"),
        "the proxy adds its own span"
    );
    assert!(forwarded.ends_with("-01"));
    assert_eq!(state, "vendor=abc");
}

#[tokio::test]
async fn admin_paths_are_isolated_from_the_data_plane() {
    let (upstream, _) = named_backend("upstream-data", Duration::ZERO).await;
    let proxy = TestProxy::start(&backends(&[&upstream.url])).await;
    assert_eq!(proxy.get("/_proxy/live").await.1, "upstream-data");
    assert_eq!(proxy.get("/_proxy/metrics").await.1, "upstream-data");
    assert_eq!(
        proxy.admin_get("/_proxy/live").await,
        (StatusCode::OK, "live\n".into())
    );
    assert!(proxy.metrics().await.contains("proxy_requests_total"));
    assert_eq!(proxy.admin_get("/anything").await.0, StatusCode::NOT_FOUND);
    let (status, json) = proxy.admin_get("/_proxy/status").await;
    assert_eq!(status, StatusCode::OK);
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["generation"], 1);
    assert_eq!(json["pools"][0]["backends"][0]["healthy"], true);
}

#[tokio::test]
async fn streaming_body_holds_concurrency_permit_until_dropped() {
    let upstream = server(|req: Request<Incoming>| async move {
        if req.uri().path() == "/health" {
            return text(StatusCode::OK, "ok");
        }
        let (sender, receiver) =
            tokio::sync::mpsc::channel::<Result<http_body::Frame<Bytes>, BoxError>>(1);
        sender
            .send(Ok(http_body::Frame::data(Bytes::from_static(b"first"))))
            .await
            .unwrap();
        // Keep the stream open forever.
        std::mem::forget(sender);
        let body =
            http_body_util::StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(receiver));
        http::Response::new(BodyExt::boxed(body))
    })
    .await;
    let proxy = TestProxy::start(&format!(
        "max_concurrent_requests = 1\n{}",
        backends(&[&upstream.url])
    ))
    .await;
    let first = proxy
        .client
        .request(
            Request::get(format!("{}/first", proxy.url))
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let second = proxy
        .client
        .request(
            Request::get(format!("{}/second", proxy.url))
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(second.headers()["retry-after"], "1");
    let metrics = proxy.metrics().await;
    assert_eq!(metric(&metrics, "proxy_requests_total"), 2.0);
    assert_eq!(
        metric(
            &metrics,
            "proxy_rejected_total{reason=\"global_overload\"}"
        ),
        1.0
    );
    assert_eq!(metric(&metrics, "proxy_available_capacity"), 0.0);
    assert_eq!(metric(&metrics, "proxy_inflight_requests"), 1.0);
    let active = format!(
        "proxy_backend_active_requests{{pool=\"default\",backend=\"{}\"}}",
        upstream.url
    );
    assert_eq!(metric(&metrics, &active), 1.0);
    drop(first);
    assert!(
        eventually(Duration::from_secs(2), || async {
            metric(&proxy.metrics().await, "proxy_available_capacity") == 1.0
        })
        .await
    );
    assert_eq!(metric(&proxy.metrics().await, &active), 0.0);
}

#[tokio::test]
async fn serve_rejects_an_unvalidated_invalid_config() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let config: Config =
        toml::from_str("listen = 'x'\n[[backends]]\nurl = 'http://127.0.0.1:9'\nweight = 0\n")
            .unwrap();
    let result = http_reverse_proxy::serve(config, listener, admin).await;
    assert!(matches!(
        result,
        Err(http_reverse_proxy::ProxyError::ZeroBackendWeight { .. })
    ));
}

#[tokio::test]
async fn health_checks_drive_readiness_down_and_back_up() {
    let healthy = Arc::new(AtomicBool::new(false));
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
    let proxy = TestProxy::start(&format!(
        "health_check_interval_ms = 20\nhealthy_threshold = 1\n{}",
        backends(&[&upstream.url])
    ))
    .await;
    assert_eq!(proxy.admin_get("/_proxy/live").await.0, StatusCode::OK);
    assert_eq!(
        proxy.admin_get("/_proxy/ready").await.0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(proxy.get("/work").await.0, StatusCode::SERVICE_UNAVAILABLE);
    healthy.store(true, Ordering::Relaxed);
    assert!(
        eventually(Duration::from_secs(2), || async {
            proxy.admin_get("/_proxy/ready").await.0 == StatusCode::OK
        })
        .await
    );
    assert_eq!(proxy.get("/work").await.1, "ok");
    healthy.store(false, Ordering::Relaxed);
    assert!(
        eventually(Duration::from_secs(2), || async {
            proxy.get("/work").await.0 == StatusCode::SERVICE_UNAVAILABLE
        })
        .await
    );
}

#[tokio::test]
async fn metrics_expose_histograms_and_backend_state() {
    let (upstream, _) = named_backend("ok", Duration::ZERO).await;
    let proxy = TestProxy::start(&backends(&[&upstream.url])).await;
    for _ in 0..3 {
        proxy.get("/x").await;
    }
    let metrics = proxy.metrics().await;
    assert_eq!(
        metric(
            &metrics,
            "proxy_route_request_duration_seconds_count{route=\"default\"}"
        ),
        3.0
    );
    assert_eq!(
        metric(
            &metrics,
            "proxy_route_request_duration_seconds_bucket{route=\"default\",le=\"+Inf\"}"
        ),
        3.0
    );
    let labels = format!("pool=\"default\",backend=\"{}\"", upstream.url);
    assert_eq!(
        metric(&metrics, &format!("proxy_backend_up{{{labels}}}")),
        1.0
    );
    assert_eq!(
        metric(
            &metrics,
            &format!("proxy_backend_breaker_state{{{labels}}}")
        ),
        0.0
    );
    assert_eq!(
        metric(
            &metrics,
            &format!("proxy_backend_requests_total{{{labels},outcome=\"success\"}}")
        ),
        3.0
    );
    assert_eq!(metric(&metrics, "proxy_config_generation"), 1.0);
    assert!(metrics.contains("# TYPE proxy_backend_response_seconds histogram"));
}

#[tokio::test]
async fn the_request_target_authority_wins_over_the_host_header() {
    let upstream = server(|req: Request<Incoming>| async move {
        let header = |name: &str| {
            req.headers()
                .get(name)
                .map(|v| v.to_str().unwrap().to_owned())
                .unwrap_or_default()
        };
        text(
            StatusCode::OK,
            format!("{}|{}", header("host"), header("x-forwarded-host")),
        )
    })
    .await;
    let proxy = TestProxy::start(&format!(
        "health_checks = false\n[[pools]]\nname = 'p'\nbackends = [{{ url = '{}' }}]\n[[routes]]\nhost = 'public.example'\npreserve_host = true\npool = 'p'\n",
        upstream.url
    ))
    .await;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::net::TcpStream::connect(proxy.url.trim_start_matches("http://"))
        .await
        .unwrap();
    stream
        .write_all(b"GET http://public.example/x HTTP/1.1\r\nhost: internal.example\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.ends_with("public.example|public.example"),
        "the matched host is the one forwarded: {response}"
    );
}

#[tokio::test]
async fn trusted_forwarded_for_keeps_every_header_line() {
    let upstream = server(|req: Request<Incoming>| async move {
        let value = req
            .headers()
            .get("x-forwarded-for")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        text(StatusCode::OK, value)
    })
    .await;
    let proxy = TestProxy::start(&format!(
        "health_checks = false\ntrust_forwarded_headers = true\n{}",
        backends(&[&upstream.url])
    ))
    .await;
    let response = proxy
        .client
        .request(
            Request::get(format!("{}/x", proxy.url))
                .header("x-forwarded-for", "198.51.100.1")
                .header("x-forwarded-for", "203.0.113.7")
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "198.51.100.1, 203.0.113.7, 127.0.0.1");
}
