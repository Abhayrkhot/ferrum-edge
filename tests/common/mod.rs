//! Shared harness for the integration suites. Everything runs over real TCP sockets.
#![allow(dead_code)]

use std::{
    convert::Infallible,
    future::Future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use http_reverse_proxy::{Config, Proxy, ProxyHandle, ProxyResult};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use tokio::{
    net::TcpListener,
    sync::oneshot,
    task::{JoinHandle, JoinSet},
};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type Body = BoxBody<Bytes, BoxError>;
pub type TestClient = Client<HttpConnector, Body>;

pub fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

pub fn empty() -> Body {
    Empty::new().map_err(|never| match never {}).boxed()
}

pub fn text(status: StatusCode, body: impl Into<Bytes>) -> Response<Body> {
    Response::builder().status(status).body(full(body)).unwrap()
}

pub fn client() -> TestClient {
    Client::builder(TokioExecutor::new()).build_http()
}

/// A test HTTP server (HTTP/1.1 and h2c, with upgrades). Dropping it closes the listener and
/// every open connection, like a crashed process.
pub struct Server {
    pub url: String,
    pub address: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub async fn server<F, Fut>(handler: F) -> Server
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<Body>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    serve_on(listener, handler)
}

pub fn serve_on<F, Fut>(listener: TcpListener, handler: F) -> Server
where
    F: Fn(Request<Incoming>) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<Body>> + Send + 'static,
{
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let handler = handler.clone();
                    connections.spawn(async move {
                        let service = service_fn(move |req| {
                            let handler = handler.clone();
                            async move { Ok::<_, Infallible>(handler(req).await) }
                        });
                        let builder = auto::Builder::new(TokioExecutor::new());
                        let _ = builder
                            .serve_connection_with_upgrades(TokioIo::new(stream), service)
                            .await;
                    });
                }
                Some(_) = connections.join_next(), if !connections.is_empty() => {}
            }
        }
    });
    Server {
        url: format!("http://{address}"),
        address,
        task,
    }
}

/// Answers `/health` with 200 and everything else with `name` after `delay`, counting hits.
pub async fn named_backend(name: &'static str, delay: Duration) -> (Server, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let server = server(move |req: Request<Incoming>| {
        let counter = counter.clone();
        async move {
            if req.uri().path() == "/health" {
                return text(StatusCode::OK, "ok");
            }
            counter.fetch_add(1, Ordering::Relaxed);
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            text(StatusCode::OK, name)
        }
    })
    .await;
    (server, hits)
}

/// A URL nothing listens on.
pub async fn dead_url() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    url
}

pub struct TestProxy {
    pub url: String,
    pub admin: String,
    pub client: TestClient,
    pub handle: ProxyHandle,
    shutdown: Option<oneshot::Sender<()>>,
    pub task: Option<JoinHandle<ProxyResult<()>>>,
}

impl TestProxy {
    /// Starts a proxy from TOML. `listen` and `admin_listen` are filled in with free ports.
    pub async fn start(toml: &str) -> Self {
        Self::try_start(toml).await.expect("proxy starts")
    }

    pub async fn try_start(toml: &str) -> ProxyResult<Self> {
        let config = Config::from_toml_str(&with_listeners(toml))?;
        Self::start_config(config).await
    }

    pub async fn start_config(config: Config) -> ProxyResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let admin_url = format!("http://{}", admin.local_addr().unwrap());
        let proxy = Proxy::new(config).await?;
        let handle = proxy.handle();
        let (shutdown, signal) = oneshot::channel::<()>();
        let task = tokio::spawn(proxy.run(listener, admin, async move {
            let _ = signal.await;
        }));
        Ok(Self {
            url,
            admin: admin_url,
            client: client(),
            handle,
            shutdown: Some(shutdown),
            task: Some(task),
        })
    }

    pub async fn get(&self, path: &str) -> (StatusCode, String) {
        get(&self.client, &format!("{}{path}", self.url)).await
    }

    pub async fn admin_get(&self, path: &str) -> (StatusCode, String) {
        get(&self.client, &format!("{}{path}", self.admin)).await
    }

    pub async fn metrics(&self) -> String {
        self.admin_get("/_proxy/metrics").await.1
    }

    pub async fn reload(&self, toml: &str) -> ProxyResult<u64> {
        let config = Config::from_toml_str(&with_listeners(toml))?;
        self.handle.reload(&config).await
    }

    pub fn begin_shutdown(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }

    /// Signals shutdown and waits for the drain to finish.
    pub async fn stop(mut self) {
        self.begin_shutdown();
        let task = self.task.take().unwrap();
        tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("proxy drains in time")
            .expect("proxy task did not panic")
            .expect("proxy exits cleanly");
    }
}

impl Drop for TestProxy {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

/// Prepends listener keys so each test only writes what it cares about.
pub fn with_listeners(toml: &str) -> String {
    format!("listen = '127.0.0.1:0'\nadmin_listen = '127.0.0.1:0'\naccess_log = false\n{toml}")
}

pub async fn get(client: &TestClient, url: &str) -> (StatusCode, String) {
    let response = client
        .request(Request::get(url).body(empty()).unwrap())
        .await
        .expect("request transport");
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// Extracts a single sample from Prometheus text, e.g. `metric(text, "proxy_requests_total")`
/// or with labels `metric(text, "proxy_rejected_total{reason=\"no_route\"}")`.
pub fn metric(text: &str, series: &str) -> f64 {
    text.lines()
        .find_map(|line| {
            line.strip_prefix(series)
                .and_then(|rest| rest.strip_prefix(' '))
                .map(|value| value.trim().parse::<f64>().unwrap())
        })
        .unwrap_or_else(|| panic!("series {series} not found in:\n{text}"))
}

/// Polls `check` every 10 ms until it is true or `within` elapses.
pub async fn eventually<F, Fut>(within: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + within;
    loop {
        if check().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub fn backends(urls: &[&str]) -> String {
    urls.iter()
        .map(|url| format!("[[backends]]\nurl = '{url}'\n"))
        .collect()
}
