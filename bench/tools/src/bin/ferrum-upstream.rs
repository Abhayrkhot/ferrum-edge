//! Benchmark upstream: a small, fast HTTP server whose behaviour can be shaped and changed at
//! runtime for failure injection.
//!
//! * `GET /health` answers 200 (or 503 after `POST /admin/health/down`).
//! * `POST /echo` echoes the request body.
//! * Anything else returns a payload of `--payload-bytes` (or `?size=N`) after the service time.
//!
//! `--workers N` models a server with N request slots: requests wait in FIFO order for a slot and
//! hold it for the service time, so a slow server builds a queue exactly like a real one.
//! `--error-rate` returns 500 for that fraction of requests. The admin endpoints change health,
//! service time and error rate while the server runs.

use std::{
    convert::Infallible,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use clap::Parser;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use tokio::{net::TcpListener, sync::Semaphore};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:9001")]
    listen: SocketAddr,
    /// Name returned in the `x-upstream` header.
    #[arg(long, default_value = "upstream")]
    name: String,
    #[arg(long, default_value_t = 1024)]
    payload_bytes: usize,
    /// Service time per request, in milliseconds (fractions allowed).
    #[arg(long, default_value_t = 0.0)]
    delay_ms: f64,
    /// Uniform jitter added to the service time, in milliseconds.
    #[arg(long, default_value_t = 0.0)]
    jitter_ms: f64,
    /// Concurrent request slots; 0 means unlimited.
    #[arg(long, default_value_t = 0)]
    workers: usize,
    /// Fraction of requests answered with 500.
    #[arg(long, default_value_t = 0.0)]
    error_rate: f64,
    /// Runtime threads (default: one per available CPU).
    #[arg(long)]
    threads: Option<usize>,
}

struct State {
    name: String,
    payload: Bytes,
    healthy: AtomicBool,
    delay_us: AtomicU64,
    jitter_us: u64,
    /// Error rate in parts per million.
    error_ppm: AtomicU64,
    slots: Option<Semaphore>,
    served: AtomicU64,
    connections: AtomicU64,
}

type Body = http_body_util::combinators::BoxBody<Bytes, Infallible>;

fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into()).boxed()
}

fn reply(state: &State, status: StatusCode, body: impl Into<Bytes>) -> Response<Body> {
    Response::builder()
        .status(status)
        .header("x-upstream", state.name.as_str())
        .header("content-type", "application/octet-stream")
        .body(full(body))
        .unwrap()
}

async fn handle(state: Arc<State>, req: Request<Incoming>) -> Response<Body> {
    let path = req.uri().path();
    match (req.method(), path) {
        (&Method::GET, "/health") => {
            return if state.healthy.load(Ordering::Relaxed) {
                reply(&state, StatusCode::OK, "ok\n")
            } else {
                reply(&state, StatusCode::SERVICE_UNAVAILABLE, "down\n")
            };
        }
        (&Method::POST, "/admin/health/up") => {
            state.healthy.store(true, Ordering::Relaxed);
            return reply(&state, StatusCode::OK, "up\n");
        }
        (&Method::POST, "/admin/health/down") => {
            state.healthy.store(false, Ordering::Relaxed);
            return reply(&state, StatusCode::OK, "down\n");
        }
        (&Method::GET, "/admin/stats") => {
            return reply(
                &state,
                StatusCode::OK,
                format!(
                    "requests={} connections={}\n",
                    state.served.load(Ordering::Relaxed),
                    state.connections.load(Ordering::Relaxed)
                ),
            );
        }
        (&Method::POST, _) if path.starts_with("/admin/") => {
            let mut parts = path.trim_start_matches("/admin/").splitn(2, '/');
            let (key, value) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let Ok(number) = value.parse::<f64>() else {
                return reply(&state, StatusCode::BAD_REQUEST, "bad value\n");
            };
            match key {
                "delay-ms" => state
                    .delay_us
                    .store((number * 1e3) as u64, Ordering::Relaxed),
                "error-rate" => state
                    .error_ppm
                    .store((number * 1e6) as u64, Ordering::Relaxed),
                _ => return reply(&state, StatusCode::NOT_FOUND, "unknown setting\n"),
            }
            return reply(&state, StatusCode::OK, "ok\n");
        }
        _ => {}
    }

    let _slot = match &state.slots {
        Some(slots) => Some(slots.acquire().await.expect("never closed")),
        None => None,
    };
    let delay_us = state.delay_us.load(Ordering::Relaxed)
        + if state.jitter_us > 0 {
            fastrand::u64(0..=state.jitter_us)
        } else {
            0
        };
    if delay_us > 0 {
        tokio::time::sleep(Duration::from_micros(delay_us)).await;
    }
    state.served.fetch_add(1, Ordering::Relaxed);
    let error_ppm = state.error_ppm.load(Ordering::Relaxed);
    if error_ppm > 0 && fastrand::u64(0..1_000_000) < error_ppm {
        return reply(
            &state,
            StatusCode::INTERNAL_SERVER_ERROR,
            "injected error\n",
        );
    }
    if req.method() == Method::POST && path == "/echo" {
        let body = req
            .into_body()
            .collect()
            .await
            .map(|b| b.to_bytes())
            .unwrap_or_default();
        return reply(&state, StatusCode::OK, body);
    }
    let size = req
        .uri()
        .query()
        .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("size=")))
        .and_then(|v| v.parse::<usize>().ok());
    match size {
        Some(size) if size <= state.payload.len() => {
            reply(&state, StatusCode::OK, state.payload.slice(..size))
        }
        Some(size) => reply(&state, StatusCode::OK, Bytes::from(vec![b'x'; size])),
        None => reply(&state, StatusCode::OK, state.payload.clone()),
    }
}

fn main() {
    let args = Args::parse();
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime.enable_all();
    if let Some(threads) = args.threads {
        runtime.worker_threads(threads);
    }
    runtime.build().unwrap().block_on(async move {
        let state = Arc::new(State {
            name: args.name,
            payload: Bytes::from(vec![b'x'; args.payload_bytes.max(1 << 20)])
                .slice(..args.payload_bytes),
            healthy: AtomicBool::new(true),
            delay_us: AtomicU64::new((args.delay_ms * 1e3) as u64),
            jitter_us: (args.jitter_ms * 1e3) as u64,
            error_ppm: AtomicU64::new((args.error_rate * 1e6) as u64),
            slots: (args.workers > 0).then(|| Semaphore::new(args.workers)),
            served: AtomicU64::new(0),
            connections: AtomicU64::new(0),
        });
        let listener = TcpListener::bind(args.listen).await.expect("bind");
        eprintln!("ferrum-upstream listening on {}", args.listen);
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let _ = stream.set_nodelay(true);
            state.connections.fetch_add(1, Ordering::Relaxed);
            let state = state.clone();
            tokio::spawn(async move {
                let service = service_fn(move |req| {
                    let state = state.clone();
                    async move { Ok::<_, Infallible>(handle(state, req).await) }
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
}
