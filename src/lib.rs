use std::{
    future::Future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri, header::HOST},
    routing::any,
};
use http_body::{Body as HttpBody, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use pin_project_lite::pin_project;
use serde::Deserialize;
use smallvec::SmallVec;
use tokio::{net::TcpListener, sync::Semaphore, time};
use tracing::{info, warn};

pub type ProxyResult<T> = std::result::Result<T, ProxyError>;

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("failed to read configuration {path}: {source}")]
    ConfigRead {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML configuration {path}: {source}")]
    ConfigParse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
    #[error("at least one backend is required")]
    NoBackends,
    #[error("backend weight must be greater than zero: {url}")]
    ZeroBackendWeight { url: String },
    #[error("max_concurrent_requests must be greater than zero")]
    ZeroConcurrency,
    #[error("{field} must be greater than zero")]
    ZeroDuration { field: &'static str },
    #[error("health_check_path must start with '/': {path}")]
    InvalidHealthCheckPath { path: String },
    #[error("sum of backend weights exceeds usize")]
    WeightOverflow,
    #[error("invalid backend URL {url}: {source}")]
    InvalidBackendUrl {
        url: String,
        #[source]
        source: axum::http::uri::InvalidUri,
    },
    #[error("only http backend URLs are supported: {url}")]
    UnsupportedBackendScheme { url: String },
    #[error("backend URL must include a host: {url}")]
    MissingBackendAuthority { url: String },
    #[error("backend URL must not include a path or query: {url}")]
    BackendBaseHasPathOrQuery { url: String },
    #[error("proxy server failed: {0}")]
    Server(#[source] std::io::Error),
}

#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    pub listen: String,
    #[serde(default = "default_admin_listen")]
    pub admin_listen: String,
    pub backends: Vec<BackendConfig>,
    #[serde(default)]
    pub load_balancing: Policy,
    #[serde(default = "default_timeout_ms")]
    pub request_timeout_ms: u64,
    #[serde(default = "default_health_interval_ms")]
    pub health_check_interval_ms: u64,
    #[serde(default = "default_health_path")]
    pub health_check_path: String,
    #[serde(default = "default_failure_threshold")]
    pub passive_failure_threshold: usize,
    #[serde(default = "default_breaker_cooldown_ms")]
    pub circuit_breaker_cooldown_ms: u64,
    #[serde(default = "default_max_concurrency")]
    pub max_concurrent_requests: usize,
    #[serde(default)]
    pub trust_forwarded_headers: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BackendConfig {
    pub url: String,
    #[serde(default = "default_weight")]
    pub weight: usize,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    #[default]
    RoundRobin,
    WeightedRoundRobin,
    LeastConnections,
}

fn default_timeout_ms() -> u64 {
    5_000
}
fn default_admin_listen() -> String {
    "127.0.0.1:9090".into()
}
fn default_breaker_cooldown_ms() -> u64 {
    30_000
}
fn default_health_interval_ms() -> u64 {
    2_000
}
fn default_health_path() -> String {
    "/health".into()
}
fn default_weight() -> usize {
    1
}
fn default_failure_threshold() -> usize {
    3
}
fn default_max_concurrency() -> usize {
    10_000
}

impl Config {
    pub fn from_file(path: &str) -> ProxyResult<Self> {
        let text = std::fs::read_to_string(path).map_err(|source| ProxyError::ConfigRead {
            path: path.into(),
            source,
        })?;
        let config: Self = toml::from_str(&text).map_err(|source| ProxyError::ConfigParse {
            path: path.into(),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> ProxyResult<()> {
        if self.backends.is_empty() {
            return Err(ProxyError::NoBackends);
        }
        if let Some(backend) = self.backends.iter().find(|b| b.weight == 0) {
            return Err(ProxyError::ZeroBackendWeight {
                url: backend.url.clone(),
            });
        }
        if self.max_concurrent_requests == 0 {
            return Err(ProxyError::ZeroConcurrency);
        }
        if self.request_timeout_ms == 0 {
            return Err(ProxyError::ZeroDuration {
                field: "request_timeout_ms",
            });
        }
        if self.health_check_interval_ms == 0 {
            return Err(ProxyError::ZeroDuration {
                field: "health_check_interval_ms",
            });
        }
        if self.circuit_breaker_cooldown_ms == 0 {
            return Err(ProxyError::ZeroDuration {
                field: "circuit_breaker_cooldown_ms",
            });
        }
        if !self.health_check_path.starts_with('/') {
            return Err(ProxyError::InvalidHealthCheckPath {
                path: self.health_check_path.clone(),
            });
        }
        self.backends
            .iter()
            .try_fold(0usize, |total, backend| total.checked_add(backend.weight))
            .ok_or(ProxyError::WeightOverflow)?;
        for backend in &self.backends {
            let uri: Uri = backend
                .url
                .parse()
                .map_err(|source| ProxyError::InvalidBackendUrl {
                    url: backend.url.clone(),
                    source,
                })?;
            if uri.authority().is_none() {
                return Err(ProxyError::MissingBackendAuthority {
                    url: backend.url.clone(),
                });
            }
            if !matches!(uri.scheme_str(), Some("http")) {
                return Err(ProxyError::UnsupportedBackendScheme {
                    url: backend.url.clone(),
                });
            }
            if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
                return Err(ProxyError::BackendBaseHasPathOrQuery {
                    url: backend.url.clone(),
                });
            }
        }
        Ok(())
    }
}

struct Backend {
    url: String,
    active_healthy: AtomicBool,
    breaker_open_until_ms: AtomicU64,
    active: AtomicUsize,
    weight: usize,
    consecutive_failures: AtomicUsize,
    requests: AtomicU64,
    failures: AtomicU64,
}

#[derive(Default)]
struct Metrics {
    requests: AtomicU64,
    successes: AtomicU64,
    failures: AtomicU64,
    no_backend: AtomicU64,
    latency_micros: AtomicU64,
    request_ids: AtomicU64,
    shed: AtomicU64,
}

#[derive(Clone)]
struct AppState {
    backends: Arc<Vec<Arc<Backend>>>,
    next: Arc<AtomicUsize>,
    policy: Policy,
    timeout: Duration,
    client: Client<HttpConnector, Body>,
    metrics: Arc<Metrics>,
    failure_threshold: usize,
    breaker_cooldown: Duration,
    concurrency: Arc<Semaphore>,
    trust_forwarded_headers: bool,
    clock_origin: Instant,
}

pub async fn serve(
    config: Config,
    listener: TcpListener,
    admin_listener: TcpListener,
) -> ProxyResult<()> {
    serve_with_shutdown(config, listener, admin_listener, shutdown_signal()).await
}

pub async fn serve_with_shutdown<F>(
    config: Config,
    listener: TcpListener,
    admin_listener: TcpListener,
    shutdown: F,
) -> ProxyResult<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    config.validate()?;
    let mut connector = HttpConnector::new();
    connector.set_connect_timeout(Some(Duration::from_millis(config.request_timeout_ms)));
    let client = Client::builder(TokioExecutor::new())
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(64)
        .build(connector);
    let state = AppState {
        backends: Arc::new(
            config
                .backends
                .iter()
                .map(|b| {
                    Arc::new(Backend {
                        url: b.url.trim_end_matches('/').to_owned(),
                        active_healthy: AtomicBool::new(true),
                        breaker_open_until_ms: AtomicU64::new(0),
                        active: AtomicUsize::new(0),
                        weight: b.weight,
                        consecutive_failures: AtomicUsize::new(0),
                        requests: AtomicU64::new(0),
                        failures: AtomicU64::new(0),
                    })
                })
                .collect(),
        ),
        next: Arc::new(AtomicUsize::new(0)),
        policy: config.load_balancing,
        timeout: Duration::from_millis(config.request_timeout_ms),
        client,
        metrics: Arc::new(Metrics::default()),
        failure_threshold: config.passive_failure_threshold,
        breaker_cooldown: Duration::from_millis(config.circuit_breaker_cooldown_ms),
        concurrency: Arc::new(Semaphore::new(config.max_concurrent_requests)),
        trust_forwarded_headers: config.trust_forwarded_headers,
        clock_origin: Instant::now(),
    };
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    spawn_health_checks(
        state.clone(),
        config.health_check_path,
        Duration::from_millis(config.health_check_interval_ms),
        shutdown_rx.clone(),
    );
    let data_app = Router::new()
        .route("/{*path}", any(proxy))
        .route("/", any(proxy))
        .with_state(state.clone());
    let admin_app = Router::new()
        .route("/_proxy/metrics", axum::routing::get(admin_metrics))
        .route("/_proxy/live", axum::routing::get(admin_live))
        .route("/_proxy/ready", axum::routing::get(admin_ready))
        .with_state(state);
    let shutdown_task = tokio::spawn(async move {
        shutdown.await;
        let _ = shutdown_tx.send(true);
    });
    let data_server = axum::serve(
        listener,
        data_app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(wait_for_shutdown(shutdown_rx.clone()));
    let admin_server = axum::serve(admin_listener, admin_app)
        .with_graceful_shutdown(wait_for_shutdown(shutdown_rx));
    let result = tokio::try_join!(data_server, admin_server)
        .map(|_| ())
        .map_err(ProxyError::Server);
    shutdown_task.abort();
    result
}

fn monotonic_millis(origin: Instant) -> u64 {
    origin.elapsed().as_millis() as u64
}

fn is_available_at(backend: &Backend, now_ms: u64) -> bool {
    backend.active_healthy.load(Ordering::Relaxed)
        && now_ms >= backend.breaker_open_until_ms.load(Ordering::Relaxed)
}

fn choose_backend(state: &AppState) -> Option<usize> {
    let now_ms = monotonic_millis(state.clock_origin);
    // Keep a consistent health snapshot while avoiding a heap allocation for typical pools.
    let healthy: SmallVec<[usize; 16]> = state
        .backends
        .iter()
        .enumerate()
        .filter(|(_, backend)| is_available_at(backend, now_ms))
        .map(|(index, _)| index)
        .collect();
    if healthy.is_empty() {
        return None;
    }
    match state.policy {
        Policy::RoundRobin => {
            let slot = state.next.fetch_add(1, Ordering::Relaxed) % healthy.len();
            Some(healthy[slot])
        }
        Policy::WeightedRoundRobin => {
            let total: usize = healthy.iter().map(|&i| state.backends[i].weight).sum();
            let mut slot = state.next.fetch_add(1, Ordering::Relaxed) % total;
            healthy.into_iter().find(|&i| {
                if slot < state.backends[i].weight {
                    true
                } else {
                    slot -= state.backends[i].weight;
                    false
                }
            })
        }
        Policy::LeastConnections => healthy
            .into_iter()
            .min_by_key(|&i| state.backends[i].active.load(Ordering::Relaxed)),
    }
}

struct RequestGuard {
    backend: Arc<Backend>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.backend.active.fetch_sub(1, Ordering::Relaxed);
    }
}

pin_project! {
    struct GuardedBody<B> {
        #[pin]
        inner: B,
        _guard: RequestGuard,
    }
}

impl<B: HttpBody> HttpBody for GuardedBody<B> {
    type Data = B::Data;
    type Error = B::Error;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        self.project().inner.poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

async fn proxy(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request<Body>,
) -> Response<Body> {
    state.metrics.requests.fetch_add(1, Ordering::Relaxed);
    let Ok(permit) = state.concurrency.clone().try_acquire_owned() else {
        state.metrics.failures.fetch_add(1, Ordering::Relaxed);
        state.metrics.shed.fetch_add(1, Ordering::Relaxed);
        let mut response = response(StatusCode::SERVICE_UNAVAILABLE, "proxy overloaded\n");
        response
            .headers_mut()
            .insert("retry-after", HeaderValue::from_static("1"));
        return response;
    };
    let request_id = req
        .headers()
        .get("x-request-id")
        .cloned()
        .unwrap_or_else(|| {
            let id = state.metrics.request_ids.fetch_add(1, Ordering::Relaxed);
            HeaderValue::from_str(&format!("rp-{}-{id}", std::process::id())).unwrap()
        });
    let started = Instant::now();
    let Some(index) = choose_backend(&state) else {
        state.metrics.no_backend.fetch_add(1, Ordering::Relaxed);
        state.metrics.failures.fetch_add(1, Ordering::Relaxed);
        return response(StatusCode::SERVICE_UNAVAILABLE, "no healthy upstreams\n");
    };
    let backend = &state.backends[index];
    backend.requests.fetch_add(1, Ordering::Relaxed);
    backend.active.fetch_add(1, Ordering::Relaxed);
    let guard = RequestGuard {
        backend: backend.clone(),
        _permit: permit,
    };
    let path = req
        .uri()
        .path_and_query()
        .map(|v| v.as_str())
        .unwrap_or("/")
        .to_owned();
    let uri: Uri = match format!("{}{path}", backend.url).parse() {
        Ok(uri) => uri,
        Err(_) => return response(StatusCode::BAD_GATEWAY, "invalid upstream URI\n"),
    };
    let upstream_host = uri
        .authority()
        .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok());
    *req.uri_mut() = uri;
    remove_hop_by_hop(req.headers_mut());
    if let Some(host) = upstream_host {
        req.headers_mut().insert(HOST, host);
    }
    req.headers_mut()
        .insert("x-forwarded-proto", "http".parse().unwrap());
    set_forwarded_for(
        req.headers_mut(),
        peer.ip().to_string(),
        state.trust_forwarded_headers,
    );
    req.headers_mut().insert("x-request-id", request_id.clone());
    let method = req.method().clone();
    let path_for_log = path;
    let result = time::timeout(state.timeout, state.client.request(req)).await;
    let elapsed = started.elapsed();
    state
        .metrics
        .latency_micros
        .fetch_add(elapsed.as_micros() as u64, Ordering::Relaxed);
    match result {
        Ok(Ok(upstream)) => {
            let status = upstream.status();
            if status.is_server_error() {
                record_backend_failure(
                    backend,
                    state.failure_threshold,
                    state.breaker_cooldown,
                    monotonic_millis(state.clock_origin),
                );
                backend.failures.fetch_add(1, Ordering::Relaxed);
                state.metrics.failures.fetch_add(1, Ordering::Relaxed);
            } else {
                backend.consecutive_failures.store(0, Ordering::Relaxed);
                backend.breaker_open_until_ms.store(0, Ordering::Relaxed);
                state.metrics.successes.fetch_add(1, Ordering::Relaxed);
            }
            info!(request_id = %request_id.to_str().unwrap_or("invalid"), %method, path = %path_for_log, upstream = %backend.url, %status, latency_ms = elapsed.as_millis(), "request complete");
            let (mut parts, body) = upstream.into_parts();
            remove_hop_by_hop(&mut parts.headers);
            parts.headers.insert("x-request-id", request_id);
            Response::from_parts(
                parts,
                Body::new(GuardedBody {
                    inner: body,
                    _guard: guard,
                }),
            )
        }
        Ok(Err(error)) => {
            record_backend_failure(
                backend,
                state.failure_threshold,
                state.breaker_cooldown,
                monotonic_millis(state.clock_origin),
            );
            backend.failures.fetch_add(1, Ordering::Relaxed);
            state.metrics.failures.fetch_add(1, Ordering::Relaxed);
            warn!(%method, path = %path_for_log, upstream = %backend.url, %error, "upstream request failed");
            response(StatusCode::BAD_GATEWAY, "upstream request failed\n")
        }
        Err(_) => {
            record_backend_failure(
                backend,
                state.failure_threshold,
                state.breaker_cooldown,
                monotonic_millis(state.clock_origin),
            );
            backend.failures.fetch_add(1, Ordering::Relaxed);
            state.metrics.failures.fetch_add(1, Ordering::Relaxed);
            warn!(%method, path = %path_for_log, upstream = %backend.url, "upstream request timed out");
            response(StatusCode::GATEWAY_TIMEOUT, "upstream timeout\n")
        }
    }
}

fn record_backend_failure(backend: &Backend, threshold: usize, cooldown: Duration, now_ms: u64) {
    let failures = backend.consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
    if threshold > 0 && failures >= threshold {
        backend.breaker_open_until_ms.store(
            now_ms.saturating_add(cooldown.as_millis() as u64),
            Ordering::Relaxed,
        );
    }
}

fn set_forwarded_for(headers: &mut HeaderMap, peer: String, trust_existing: bool) {
    let value = match (
        trust_existing,
        headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()),
    ) {
        (true, Some(existing)) => format!("{existing}, {peer}"),
        _ => peer,
    };
    if let Ok(value) = HeaderValue::from_str(&value) {
        headers.insert("x-forwarded-for", value);
    }
}

fn remove_hop_by_hop(headers: &mut HeaderMap) {
    const NAMES: [&str; 8] = [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    for name in NAMES {
        headers.remove(HeaderName::from_static(name));
    }
}

fn response(status: StatusCode, body: &'static str) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(Body::from(body))
        .unwrap()
}

async fn admin_metrics(State(state): State<AppState>) -> Response<Body> {
    metrics_response(&state)
}
async fn admin_live() -> Response<Body> {
    response(StatusCode::OK, "live\n")
}
async fn admin_ready(State(state): State<AppState>) -> Response<Body> {
    let now_ms = monotonic_millis(state.clock_origin);
    if state
        .backends
        .iter()
        .any(|backend| is_available_at(backend, now_ms))
    {
        response(StatusCode::OK, "ready\n")
    } else {
        response(StatusCode::SERVICE_UNAVAILABLE, "no available upstreams\n")
    }
}

fn metrics_response(state: &AppState) -> Response<Body> {
    let m = &state.metrics;
    let requests = m.requests.load(Ordering::Relaxed);
    let mut body = format!(
        "# TYPE proxy_requests_total counter\nproxy_requests_total {}\n# TYPE proxy_successes_total counter\nproxy_successes_total {}\n# TYPE proxy_failures_total counter\nproxy_failures_total {}\n# TYPE proxy_shed_total counter\nproxy_shed_total {}\n# TYPE proxy_no_backend_total counter\nproxy_no_backend_total {}\n# TYPE proxy_latency_microseconds_total counter\nproxy_latency_microseconds_total {}\n# TYPE proxy_available_capacity gauge\nproxy_available_capacity {}\n",
        requests,
        m.successes.load(Ordering::Relaxed),
        m.failures.load(Ordering::Relaxed),
        m.shed.load(Ordering::Relaxed),
        m.no_backend.load(Ordering::Relaxed),
        m.latency_micros.load(Ordering::Relaxed),
        state.concurrency.available_permits()
    );
    let now_ms = monotonic_millis(state.clock_origin);
    body.push_str("# TYPE proxy_backend_available gauge\n");
    for backend in state.backends.iter() {
        push_backend_metric(
            &mut body,
            "proxy_backend_available",
            backend,
            u64::from(is_available_at(backend, now_ms)),
        );
    }
    body.push_str("# TYPE proxy_backend_active_healthy gauge\n");
    for backend in state.backends.iter() {
        push_backend_metric(
            &mut body,
            "proxy_backend_active_healthy",
            backend,
            u64::from(backend.active_healthy.load(Ordering::Relaxed)),
        );
    }
    body.push_str("# TYPE proxy_backend_breaker_open gauge\n");
    for backend in state.backends.iter() {
        push_backend_metric(
            &mut body,
            "proxy_backend_breaker_open",
            backend,
            u64::from(now_ms < backend.breaker_open_until_ms.load(Ordering::Relaxed)),
        );
    }
    body.push_str("# TYPE proxy_backend_active_requests gauge\n");
    for backend in state.backends.iter() {
        push_backend_metric(
            &mut body,
            "proxy_backend_active_requests",
            backend,
            backend.active.load(Ordering::Relaxed) as u64,
        );
    }
    body.push_str("# TYPE proxy_backend_requests_total counter\n");
    for backend in state.backends.iter() {
        push_backend_metric(
            &mut body,
            "proxy_backend_requests_total",
            backend,
            backend.requests.load(Ordering::Relaxed),
        );
    }
    body.push_str("# TYPE proxy_backend_failures_total counter\n");
    for backend in state.backends.iter() {
        push_backend_metric(
            &mut body,
            "proxy_backend_failures_total",
            backend,
            backend.failures.load(Ordering::Relaxed),
        );
    }
    Response::builder()
        .header("content-type", "text/plain; version=0.0.4")
        .body(Body::from(body))
        .unwrap()
}

fn push_backend_metric(output: &mut String, name: &str, backend: &Backend, value: u64) {
    let label = backend.url.replace('\\', "\\\\").replace('"', "\\\"");
    output.push_str(&format!("{name}{{backend=\"{label}\"}} {value}\n"));
}

fn spawn_health_checks(
    state: AppState,
    path: String,
    interval: Duration,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut ticker = time::interval_at(time::Instant::now() + interval, interval);
        loop {
            tokio::select! {
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() { break; }
                    continue;
                }
                _ = ticker.tick() => {}
            }
            for backend in state.backends.iter() {
                let Ok(uri) = format!("{}{}", backend.url, path).parse::<Uri>() else {
                    continue;
                };
                let request = Request::builder()
                    .method("GET")
                    .uri(uri)
                    .body(Body::empty())
                    .unwrap();
                let healthy = matches!(
                    time::timeout(state.timeout, async {
                        match state.client.request(request).await {
                            Ok(response) => {
                                let success = response.status().is_success();
                                success && response.into_body().collect().await.is_ok()
                            }
                            Err(_) => false,
                        }
                    })
                    .await,
                    Ok(true)
                );
                let old = backend.active_healthy.swap(healthy, Ordering::Relaxed);
                if old != healthy {
                    info!(upstream = %backend.url, healthy, "upstream health changed");
                }
            }
        }
    });
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    result = tokio::signal::ctrl_c() => {
                        if let Err(error) = result { warn!(%error, "failed to listen for SIGINT"); }
                        else { info!(signal = "SIGINT", "shutdown signal received; draining active connections"); }
                    }
                    _ = terminate.recv() => {
                        info!(signal = "SIGTERM", "shutdown signal received; draining active connections");
                    }
                }
            }
            Err(error) => {
                warn!(%error, "failed to install SIGTERM handler; waiting for SIGINT");
                wait_for_sigint().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        wait_for_sigint().await;
    }
}

async fn wait_for_sigint() {
    if let Err(error) = tokio::signal::ctrl_c().await {
        warn!(%error, "failed to listen for Ctrl-C");
    } else {
        info!(
            signal = "SIGINT",
            "shutdown signal received; draining active connections"
        );
    }
}

async fn wait_for_shutdown(mut receiver: tokio::sync::watch::Receiver<bool>) {
    if !*receiver.borrow() {
        let _ = receiver.changed().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_state(policy: Policy, weights: &[usize]) -> AppState {
        let client = Client::builder(TokioExecutor::new()).build_http();
        AppState {
            backends: Arc::new(
                weights
                    .iter()
                    .enumerate()
                    .map(|(index, &weight)| {
                        Arc::new(Backend {
                            url: format!("http://backend-{index}"),
                            active_healthy: AtomicBool::new(true),
                            breaker_open_until_ms: AtomicU64::new(0),
                            active: AtomicUsize::new(0),
                            weight,
                            consecutive_failures: AtomicUsize::new(0),
                            requests: AtomicU64::new(0),
                            failures: AtomicU64::new(0),
                        })
                    })
                    .collect(),
            ),
            next: Arc::new(AtomicUsize::new(0)),
            policy,
            timeout: Duration::from_secs(1),
            client,
            metrics: Arc::new(Metrics::default()),
            failure_threshold: 3,
            breaker_cooldown: Duration::from_millis(100),
            concurrency: Arc::new(Semaphore::new(10)),
            trust_forwarded_headers: false,
            clock_origin: Instant::now(),
        }
    }

    fn valid_config() -> Config {
        Config {
            listen: "127.0.0.1:8080".into(),
            admin_listen: "127.0.0.1:9090".into(),
            backends: vec![BackendConfig {
                url: "http://127.0.0.1:9000".into(),
                weight: 1,
            }],
            load_balancing: Policy::RoundRobin,
            request_timeout_ms: 1,
            health_check_interval_ms: 1,
            health_check_path: "/health".into(),
            passive_failure_threshold: 3,
            circuit_breaker_cooldown_ms: 100,
            max_concurrent_requests: 1,
            trust_forwarded_headers: false,
        }
    }

    #[test]
    fn valid_config_is_accepted() {
        valid_config().validate().unwrap();
    }

    #[test]
    fn toml_defaults_are_stable() {
        let config: Config =
            toml::from_str("listen = '127.0.0.1:1'\n[[backends]]\nurl = 'http://localhost:2'")
                .unwrap();
        assert!(matches!(config.load_balancing, Policy::RoundRobin));
        assert_eq!(config.request_timeout_ms, 5_000);
        assert_eq!(config.health_check_interval_ms, 2_000);
        assert_eq!(config.health_check_path, "/health");
        assert_eq!(config.passive_failure_threshold, 3);
        assert_eq!(config.admin_listen, "127.0.0.1:9090");
        assert_eq!(config.circuit_breaker_cooldown_ms, 30_000);
        assert_eq!(config.max_concurrent_requests, 10_000);
        assert_eq!(config.backends[0].weight, 1);
        assert!(!config.trust_forwarded_headers);
    }

    #[test]
    fn round_robin_cycles_and_skips_unhealthy_backends() {
        let state = test_state(Policy::RoundRobin, &[1, 1, 1]);
        state.backends[1]
            .active_healthy
            .store(false, Ordering::Relaxed);
        assert_eq!(
            (0..6)
                .map(|_| choose_backend(&state).unwrap())
                .collect::<Vec<_>>(),
            vec![0, 2, 0, 2, 0, 2]
        );
        state.backends[0]
            .active_healthy
            .store(false, Ordering::Relaxed);
        state.backends[2]
            .active_healthy
            .store(false, Ordering::Relaxed);
        assert_eq!(choose_backend(&state), None);
    }

    #[test]
    fn weighted_round_robin_is_exact_and_skips_unhealthy_backends() {
        let state = test_state(Policy::WeightedRoundRobin, &[3, 1, 2]);
        assert_eq!(
            (0..6)
                .map(|_| choose_backend(&state).unwrap())
                .collect::<Vec<_>>(),
            vec![0, 0, 0, 1, 2, 2]
        );
        state.backends[0]
            .active_healthy
            .store(false, Ordering::Relaxed);
        state.next.store(0, Ordering::Relaxed);
        assert_eq!(
            (0..3)
                .map(|_| choose_backend(&state).unwrap())
                .collect::<Vec<_>>(),
            vec![1, 2, 2]
        );
    }

    #[test]
    fn least_connections_selects_lowest_healthy_backend() {
        let state = test_state(Policy::LeastConnections, &[1, 1, 1]);
        state.backends[0].active.store(5, Ordering::Relaxed);
        state.backends[1].active.store(1, Ordering::Relaxed);
        state.backends[2].active.store(2, Ordering::Relaxed);
        assert_eq!(choose_backend(&state), Some(1));
        state.backends[1]
            .active_healthy
            .store(false, Ordering::Relaxed);
        assert_eq!(choose_backend(&state), Some(2));
    }

    #[test]
    fn config_rejects_every_invalid_invariant() {
        type ConfigMutation = Box<dyn Fn(&mut Config)>;
        type InvalidCase = (&'static str, ConfigMutation, fn(&ProxyError) -> bool);
        let mut cases: Vec<InvalidCase> = vec![
            ("empty backends", Box::new(|c| c.backends.clear()), |e| {
                matches!(e, ProxyError::NoBackends)
            }),
            ("zero weight", Box::new(|c| c.backends[0].weight = 0), |e| {
                matches!(e, ProxyError::ZeroBackendWeight { .. })
            }),
            (
                "zero concurrency",
                Box::new(|c| c.max_concurrent_requests = 0),
                |e| matches!(e, ProxyError::ZeroConcurrency),
            ),
            (
                "zero request timeout",
                Box::new(|c| c.request_timeout_ms = 0),
                |e| {
                    matches!(
                        e,
                        ProxyError::ZeroDuration {
                            field: "request_timeout_ms"
                        }
                    )
                },
            ),
            (
                "zero health interval",
                Box::new(|c| c.health_check_interval_ms = 0),
                |e| {
                    matches!(
                        e,
                        ProxyError::ZeroDuration {
                            field: "health_check_interval_ms"
                        }
                    )
                },
            ),
            (
                "zero breaker cooldown",
                Box::new(|c| c.circuit_breaker_cooldown_ms = 0),
                |e| {
                    matches!(
                        e,
                        ProxyError::ZeroDuration {
                            field: "circuit_breaker_cooldown_ms"
                        }
                    )
                },
            ),
            (
                "relative health path",
                Box::new(|c| c.health_check_path = "health".into()),
                |e| matches!(e, ProxyError::InvalidHealthCheckPath { .. }),
            ),
            (
                "unsupported scheme",
                Box::new(|c| c.backends[0].url = "https://example.com".into()),
                |e| matches!(e, ProxyError::UnsupportedBackendScheme { .. }),
            ),
            (
                "invalid URI syntax",
                Box::new(|c| c.backends[0].url = "http://[::1".into()),
                |e| matches!(e, ProxyError::InvalidBackendUrl { .. }),
            ),
            (
                "missing authority",
                Box::new(|c| c.backends[0].url = "/relative".into()),
                |e| matches!(e, ProxyError::MissingBackendAuthority { .. }),
            ),
            (
                "backend base path",
                Box::new(|c| c.backends[0].url = "http://example.com/api".into()),
                |e| matches!(e, ProxyError::BackendBaseHasPathOrQuery { .. }),
            ),
            (
                "backend query",
                Box::new(|c| c.backends[0].url = "http://example.com/?x=1".into()),
                |e| matches!(e, ProxyError::BackendBaseHasPathOrQuery { .. }),
            ),
        ];
        for (name, mutate, expected) in cases.drain(..) {
            let mut config = valid_config();
            mutate(&mut config);
            let error = config.validate().unwrap_err();
            assert!(expected(&error), "wrong variant for {name}: {error:?}");
        }
    }

    #[test]
    fn config_rejects_weight_sum_overflow() {
        let mut config = valid_config();
        config.backends = vec![
            BackendConfig {
                url: "http://a.example".into(),
                weight: usize::MAX,
            },
            BackendConfig {
                url: "http://b.example".into(),
                weight: 1,
            },
        ];
        assert!(matches!(config.validate(), Err(ProxyError::WeightOverflow)));
    }

    #[test]
    fn from_file_preserves_read_and_parse_error_sources() {
        let missing = format!("/tmp/http-reverse-proxy-missing-{}", std::process::id());
        assert!(matches!(
            Config::from_file(&missing),
            Err(ProxyError::ConfigRead { .. })
        ));

        let malformed = format!("/tmp/http-reverse-proxy-malformed-{}.toml", std::process::id());
        std::fs::write(&malformed, "this is not = valid [toml").unwrap();
        let result = Config::from_file(&malformed);
        std::fs::remove_file(&malformed).unwrap();
        assert!(matches!(result, Err(ProxyError::ConfigParse { .. })));
    }

    #[test]
    fn forwarded_for_replaces_untrusted_and_appends_trusted_values() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("spoofed"));
        set_forwarded_for(&mut headers, "192.0.2.1".into(), false);
        assert_eq!(headers["x-forwarded-for"], "192.0.2.1");
        set_forwarded_for(&mut headers, "192.0.2.2".into(), true);
        assert_eq!(headers["x-forwarded-for"], "192.0.2.1, 192.0.2.2");
    }

    #[test]
    fn hop_by_hop_headers_are_removed_without_touching_end_to_end_headers() {
        let mut headers = HeaderMap::new();
        for name in [
            "connection",
            "keep-alive",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        ] {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static("value"),
            );
        }
        headers.insert("cache-control", HeaderValue::from_static("no-cache"));
        remove_hop_by_hop(&mut headers);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["cache-control"], "no-cache");
    }

    #[test]
    fn failure_threshold_opens_circuit_and_zero_disables_opening() {
        let backend = Backend {
            url: "http://example.com".into(),
            active_healthy: AtomicBool::new(true),
            breaker_open_until_ms: AtomicU64::new(0),
            active: AtomicUsize::new(0),
            weight: 1,
            consecutive_failures: AtomicUsize::new(0),
            requests: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        };
        record_backend_failure(&backend, 2, Duration::from_secs(1), 100);
        assert!(is_available_at(&backend, 100));
        record_backend_failure(&backend, 2, Duration::from_secs(1), 100);
        assert!(!is_available_at(&backend, 100));
        backend
            .breaker_open_until_ms
            .store(1_099, Ordering::Relaxed);
        assert!(is_available_at(&backend, 1_100));
        backend.consecutive_failures.store(0, Ordering::Relaxed);
        record_backend_failure(&backend, 0, Duration::from_secs(1), 1_100);
        assert!(is_available_at(&backend, 1_100));
    }

    #[test]
    fn metric_labels_escape_quotes_and_backslashes() {
        let backend = Backend {
            url: "http://example/\\\"".into(),
            active_healthy: AtomicBool::new(true),
            breaker_open_until_ms: AtomicU64::new(0),
            active: AtomicUsize::new(0),
            weight: 1,
            consecutive_failures: AtomicUsize::new(0),
            requests: AtomicU64::new(0),
            failures: AtomicU64::new(0),
        };
        let mut output = String::new();
        push_backend_metric(&mut output, "metric", &backend, 7);
        assert_eq!(output, "metric{backend=\"http://example/\\\\\\\"\"} 7\n");
    }
}
