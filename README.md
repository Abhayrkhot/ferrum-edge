# High-Performance HTTP Reverse Proxy in Rust

An asynchronous HTTP reverse proxy in Rust (Tokio, hyper 1, rustls). It routes requests to named
backend pools, balances across healthy backends, opens circuits on failing ones, retries what is
safe to retry within a budget, sheds overload instead of queueing it, and reloads its
configuration atomically without dropping requests.

[![ci](https://github.com/Abhayrkhot/http-reverse-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/Abhayrkhot/http-reverse-proxy/actions/workflows/ci.yml)

## Results

Measured on one machine (i7-12700H, proxy pinned to 4 CPUs) against nginx 1.30.7 configured for
production, medians of 3 to 5 rounds. Method, caveats and every table:
[docs/BENCHMARKS.md](docs/BENCHMARKS.md); raw output: [bench/results/](bench/results).

| scenario | The proxy | comparison |
|---|---|---|
| one backend of three returns 500s for 15 s (health check still passing), 5,000 req/s | **99.996%** success (circuit breaker) | nginx defaults 88.880%; no breaker 88.881% |
| one backend crashes or hangs for 15 s | **0** failed requests of 225,000 | about 25,000 failed without health checks, breaker and retries |
| one backend four times slower, 3,600 req/s | **p99 16.9 ms** (least connections) | 404 ms round robin (nginx round robin 407 ms) |
| offered load 1.5x upstream capacity | **p99 25 ms**, excess shed with 503 + `Retry-After` | p99 20.1 s without admission control (nginx alike) |
| 157 config reloads in 40 s at 10,000 req/s | **0** failed of 400,000, p99 unchanged | |
| 20 min at 10,000 req/s (12M requests) | 100% success, memory flat at 27 MiB | |
| throughput, 1 KiB / 16 KiB / 256 KiB responses | 140k / 112k / 23.4k req/s | nginx 192k / 133k / 11.1k (73% / 85% / 211%) |
| latency at 40,000 req/s, 1 KiB | p50 1.11 ms, p99 2.62 ms | nginx 1.00 / 2.26 ms; direct 0.93 / 2.02 ms |
| resident memory under load, 1 KiB | 30 MiB | nginx 117 MiB |

Throughput is within 3-10% of a bare hyper forwarder with no features, so most of the gap to nginx
is the HTTP stack; profiling and what it changed are in [docs/DESIGN.md](docs/DESIGN.md).

## Features

**Routing and configuration**
* Named pools and ordered routes on host (exact or `*.suffix`), segment-aware path prefix and
  headers; prefix strip/rewrite, per-route timeouts, Host preservation
* Atomic reload on SIGHUP or `POST /_proxy/reload`: validated first, new backends probed before
  use, health/breaker/in-flight state carried over by normalized URL, invalid configs rejected
  while the old one keeps serving
* Unknown keys rejected at every level; `http-reverse-proxy --check` validates a file

**Resilience**
* Round robin, weighted round robin, weighted least connections and power of two choices, all
  lock-free and health-aware
* Active health checks (concurrent, per-probe timeout, rise/fall thresholds)
* Closed/open/half-open circuit breaker with a generation counter (late outcomes from an older
  state are ignored) and exponential cooldown
* Retries on a different backend with full-jitter backoff, limited to safe cases (connect
  failures for any method; resets, timeouts and 502/503/504 for idempotent methods) and capped
  by a retry budget; small bodies buffered for replay, large ones streamed
* Global load shedding with `Retry-After`, per-pool concurrency limits with bounded FIFO queues,
  GCRA rate limits by client IP, API key header or route, connection limits, header-read timeout

**Transport**
* HTTP/1.1 and HTTP/2 downstream (h2c and TLS with ALPN) and upstream (h2c and TLS)
* rustls everywhere: downstream TLS with certificate reload and optional client-cert auth,
  HTTPS upstreams with custom CAs and mutual TLS
* WebSocket-style protocol upgrades, streaming bodies with backpressure, client disconnects
  cancel the upstream request

**Operations**
* Prometheus metrics: route latency histograms and status classes, backend time-to-headers
  histograms and outcomes, breaker state, retries, rejections by reason, queue depth, reloads
* W3C trace context propagation; request ids default to the trace id
* JSON access log written by a dedicated thread, never blocking requests
* Liveness and draining-aware readiness; two-phase graceful shutdown (stop advertising, then
  drain)
* Dockerfile (distroless, non-root), Kubernetes manifest, Prometheus alert rules

## Quick start

```bash
cargo build --release
cp proxy.example.toml proxy.toml        # one pool; see examples/multi-pool.toml for routes
target/release/http-reverse-proxy --check --config proxy.toml
target/release/http-reverse-proxy --config proxy.toml
curl -s localhost:9090/_proxy/status
```

```toml
listen = "0.0.0.0:8080"
admin_listen = "127.0.0.1:9090"
load_balancing = "least_connections"

[[pools]]
name = "api"
max_concurrent_requests = 2000   # bound what one pool can take ...
queue_size = 200                 # ... with a short bounded queue
backends = [{ url = "http://10.0.1.10:8080" }, { url = "http://10.0.1.11:8080" }]

[pools.retry]
on = ["connect_failure", "reset", "gateway_error"]

[[routes]]
host = "api.example.com"
path_prefix = "/v1"
pool = "api"
rate_limit = { requests_per_second = 200.0, key = "header:x-api-key" }
```

## Documentation

* [docs/DESIGN.md](docs/DESIGN.md): request path, snapshots and reload, the breaker state
  machine, retry budgets, admission control, and what profiling changed
* [docs/CONFIGURATION.md](docs/CONFIGURATION.md): every key and default
* [docs/OPERATIONS.md](docs/OPERATIONS.md): signals, admin API, metrics, access log, profiling,
  troubleshooting
* [docs/BENCHMARKS.md](docs/BENCHMARKS.md): methodology and full results
* [ROADMAP.md](ROADMAP.md), [CHANGELOG.md](CHANGELOG.md)

## Testing

```bash
cargo test                          # unit, property and integration tests
scripts/run_stress.sh quick         # ignored stress suite in release mode
scripts/run_stress.sh soak          # 100,000 requests per scenario, ten iterations
cargo clippy --all-targets --all-features -- -D warnings
```

Integration tests run real TCP (and TLS) servers; nothing in the transport is mocked. They cover
forwarding and header sanitation, every balancing policy, health and readiness, timeouts, connect
failures and resets with and without retries, retry budgets, circuit opening and half-open
recovery, rate limits, pool queues, routing and rewrites, reload (including under load and
certificate rotation), graceful shutdown and grace deadlines, client-disconnect cancellation,
slow headers, h2c and TLS with ALPN, mutual TLS both ways, protocol upgrades and SSE streaming.
The stress suite adds thousands of concurrent requests, overload, 256 KiB payload integrity,
health churn, a backend crash under load and continuous reloads under load. CI runs all of it on
Linux and macOS plus an MSRV check, `cargo audit` and a container build.

## Layout

```
src/
  server.rs     listeners, connections, signals, graceful shutdown
  proxy.rs      the request path: admission, routing, retries, response streaming
  runtime.rs    snapshots, reload reconciliation, shared state
  config.rs     configuration model and validation
  balancer.rs   backend selection        breaker.rs    circuit breaker
  health.rs     active health checks     retry.rs      retry policy and budget
  limits.rs     pool queues              ratelimit.rs  GCRA rate limiting
  headers.rs    hop-by-hop and forwarding headers
  trace.rs      W3C trace context        accesslog.rs  access-log writer
  metrics.rs    sharded counters         admin.rs      admin endpoints
  tls.rs, client.rs, upgrade.rs, body.rs
bench/          benchmark scripts, tools and raw results
deploy/         Kubernetes and Prometheus examples
```
