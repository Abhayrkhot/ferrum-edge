use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::State,
    http::{Request, StatusCode},
    routing::get,
};
use http_body_util::BodyExt;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use rust_proxy::{BackendConfig, Config, Policy};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, oneshot},
    task::{JoinHandle, JoinSet},
    time::sleep,
};

type TestClient = Client<HttpConnector, Body>;

struct RunningProxy {
    data: String,
    admin: String,
    client: TestClient,
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<rust_proxy::ProxyResult<()>>,
}

impl RunningProxy {
    async fn stop(self) {
        let _ = self.shutdown.send(());
        tokio::time::timeout(Duration::from_secs(2), self.task)
            .await
            .expect("proxy did not drain")
            .expect("proxy task panicked")
            .expect("proxy failed");
    }
}

async fn start_proxy(backends: Vec<String>, max_concurrency: usize) -> RunningProxy {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let data_address = listener.local_addr().unwrap();
    let admin_address = admin_listener.local_addr().unwrap();
    let config = Config {
        listen: data_address.to_string(),
        admin_listen: admin_address.to_string(),
        backends: backends
            .into_iter()
            .map(|url| BackendConfig { url, weight: 1 })
            .collect(),
        load_balancing: Policy::RoundRobin,
        request_timeout_ms: 2_000,
        health_check_interval_ms: 20,
        health_check_path: "/health".into(),
        passive_failure_threshold: 2,
        circuit_breaker_cooldown_ms: 50,
        max_concurrent_requests: max_concurrency,
        trust_forwarded_headers: false,
    };
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(rust_proxy::serve_with_shutdown(
        config,
        listener,
        admin_listener,
        async move {
            let _ = shutdown_rx.await;
        },
    ));
    RunningProxy {
        data: format!("http://{data_address}"),
        admin: format!("http://{admin_address}"),
        client: Client::builder(TokioExecutor::new()).build_http(),
        shutdown: shutdown_tx,
        task,
    }
}

async fn counted_backend() -> (String, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let state = count.clone();
    let app = Router::new()
        .route("/health", get(|| async { StatusCode::OK }))
        .fallback(move || {
            let state = state.clone();
            async move {
                state.fetch_add(1, Ordering::Relaxed);
                StatusCode::OK
            }
        });
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{address}"), count, task)
}

async fn execute(client: &TestClient, request: Request<Body>) -> StatusCode {
    let response = client
        .request(request)
        .await
        .expect("request transport failed");
    let status = response.status();
    response
        .into_body()
        .collect()
        .await
        .expect("response body failed");
    status
}

fn request_count() -> usize {
    std::env::var("FERRUM_STRESS_REQUESTS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5_000)
}

fn client_concurrency() -> usize {
    std::env::var("FERRUM_STRESS_CONCURRENCY")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(256)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "stress test; run with scripts/run_stress.sh"]
async fn high_concurrency_balances_without_errors() {
    let (a, a_count, a_task) = counted_backend().await;
    let (b, b_count, b_task) = counted_backend().await;
    let proxy = start_proxy(vec![a, b], 2_000).await;
    let total = request_count();
    let gate = Arc::new(Semaphore::new(client_concurrency()));
    let mut tasks = JoinSet::new();
    for id in 0..total {
        let client = proxy.client.clone();
        let gate = gate.clone();
        let url = format!("{}/stress/{id}", proxy.data);
        tasks.spawn(async move {
            let _permit = gate.acquire_owned().await.unwrap();
            execute(&client, Request::get(url).body(Body::empty()).unwrap()).await
        });
    }
    while let Some(result) = tasks.join_next().await {
        assert_eq!(result.unwrap(), StatusCode::OK);
    }
    let a_requests = a_count.load(Ordering::Relaxed);
    let b_requests = b_count.load(Ordering::Relaxed);
    assert_eq!(a_requests + b_requests, total);
    let allowed_skew = (total / 100).max(1);
    assert!(
        a_requests.abs_diff(b_requests) <= allowed_skew,
        "round-robin skew exceeded 1%: backend-a={a_requests}, backend-b={b_requests}"
    );
    proxy.stop().await;
    a_task.abort();
    b_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "stress test; run with scripts/run_stress.sh"]
async fn overload_is_shed_instead_of_queued_unboundedly() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let upstream = tokio::spawn(async move {
        let app = Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .fallback(|| async {
                sleep(Duration::from_millis(100)).await;
                StatusCode::OK
            });
        axum::serve(listener, app).await.unwrap();
    });
    let proxy = start_proxy(vec![url], 16).await;
    let mut tasks = JoinSet::new();
    for id in 0..256 {
        let client = proxy.client.clone();
        let url = format!("{}/overload/{id}", proxy.data);
        tasks.spawn(async move {
            execute(&client, Request::get(url).body(Body::empty()).unwrap()).await
        });
    }
    let mut ok = 0;
    let mut shed = 0;
    while let Some(result) = tasks.join_next().await {
        match result.unwrap() {
            StatusCode::OK => ok += 1,
            StatusCode::SERVICE_UNAVAILABLE => shed += 1,
            status => panic!("unexpected status {status}"),
        }
    }
    assert!(ok > 0);
    assert!(shed > 0);
    assert_eq!(ok + shed, 256);
    let metrics = proxy
        .client
        .request(
            Request::get(format!("{}/_proxy/metrics", proxy.admin))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert!(String::from_utf8_lossy(&metrics).contains(&format!("proxy_shed_total {shed}")));
    proxy.stop().await;
    upstream.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "stress test; run with scripts/run_stress.sh"]
async fn large_payloads_round_trip_without_corruption() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let upstream = tokio::spawn(async move {
        let app = Router::new()
            .route("/health", get(|| async { StatusCode::OK }))
            .fallback(|request: Request<Body>| async move { request.into_body() });
        axum::serve(listener, app).await.unwrap();
    });
    let proxy = start_proxy(vec![url], 256).await;
    let payload = Bytes::from((0..256 * 1024).map(|i| (i % 251) as u8).collect::<Vec<_>>());
    let total = (request_count() / 25).max(50);
    let gate = Arc::new(Semaphore::new(client_concurrency().min(128)));
    let mut tasks = JoinSet::new();
    for id in 0..total {
        let client = proxy.client.clone();
        let payload = payload.clone();
        let gate = gate.clone();
        let url = format!("{}/payload/{id}", proxy.data);
        tasks.spawn(async move {
            let _permit = gate.acquire_owned().await.unwrap();
            let response = client
                .request(
                    Request::post(url)
                        .body(Body::from(payload.clone()))
                        .unwrap(),
                )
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
    upstream.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "stress test; run with scripts/run_stress.sh"]
async fn health_churn_never_breaks_the_healthy_backend() {
    let flaky = Arc::new(AtomicBool::new(true));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let state = flaky.clone();
    let flaky_task = tokio::spawn(async move {
        let app = Router::new()
            .route(
                "/health",
                get(|State(state): State<Arc<AtomicBool>>| async move {
                    if state.load(Ordering::Relaxed) {
                        StatusCode::OK
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                }),
            )
            .fallback(|State(state): State<Arc<AtomicBool>>| async move {
                if state.load(Ordering::Relaxed) {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                }
            })
            .with_state(state);
        axum::serve(listener, app).await.unwrap();
    });
    let (healthy_url, healthy_count, healthy_task) = counted_backend().await;
    let proxy = start_proxy(vec![url, healthy_url], 1_000).await;
    let toggler = tokio::spawn(async move {
        for _ in 0..100 {
            flaky.fetch_xor(true, Ordering::Relaxed);
            sleep(Duration::from_millis(10)).await;
        }
    });
    let mut tasks = JoinSet::new();
    let gate = Arc::new(Semaphore::new(client_concurrency()));
    for id in 0..request_count() {
        let client = proxy.client.clone();
        let gate = gate.clone();
        let url = format!("{}/chaos/{id}", proxy.data);
        tasks.spawn(async move {
            let _permit = gate.acquire_owned().await.unwrap();
            execute(&client, Request::get(url).body(Body::empty()).unwrap()).await
        });
    }
    let mut successes = 0;
    while let Some(result) = tasks.join_next().await {
        let status = result.unwrap();
        assert!(matches!(
            status,
            StatusCode::OK | StatusCode::SERVICE_UNAVAILABLE
        ));
        successes += usize::from(status == StatusCode::OK);
    }
    toggler.await.unwrap();
    assert!(successes > request_count() / 2);
    assert!(healthy_count.load(Ordering::Relaxed) > 0);
    proxy.stop().await;
    flaky_task.abort();
    healthy_task.abort();
}
