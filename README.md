# High-Performance HTTP Reverse Proxy in Rust

An asynchronous layer-7 reverse proxy built on Tokio, hyper and rustls. It serves HTTP/1.1, HTTP/2
and HTTP/3, balances load across healthy backends, isolates failing ones with circuit breakers,
retries and hedges requests within a budget, sheds overload instead of queueing it, mirrors traffic
to canary pools, and reloads its configuration with zero dropped requests. Every performance and
resilience number below is measured against nginx and reproducible from this repository.

[![ci](https://github.com/Abhayrkhot/http-reverse-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/Abhayrkhot/http-reverse-proxy/actions/workflows/ci.yml)

## Highlights

* **99.996% success** while a backend returned errors but kept passing its health check, versus
  **88.88%** for nginx with default settings (5,000 req/s, one of three backends failing for 15 s).
* **Zero failed requests** (0 of 225,000) through a backend crash or hang under load.
* **96% lower p99 latency** around a slow backend: 16.9 ms with load-aware balancing versus
  404 ms with round robin.
* **p99 of 25 ms instead of 20 s** at 1.5x overload, by shedding excess requests with
  `Retry-After` instead of queueing them.
* **157 configuration reloads in 40 s** at 10,000 req/s with zero failed requests.
* **2.1x nginx's throughput** on 256 KiB responses, using **a quarter of its memory**
  (30 MiB versus 117 MiB).
* **172 tests**, with integration tests over real TCP, TLS and QUIC sockets, plus a release-mode
  stress suite and CI on Linux and macOS with a minimum-Rust-version check, `cargo audit` and a
  container build.

## Project overview (STAR)

### Situation

The proxy began as a compact prototype: an asynchronous forwarder with round robin, weighted and
least-connections balancing, active health checks, passive circuit breaking, load shedding and
Prometheus counters. Production traffic asks for much more: routing across many services,
configuration changes without restarts, safe retries, TLS and modern protocols, protection against
overload and slow backends, and hard evidence of how the proxy behaves under failure compared with
an established one.

### Task

Turn the prototype into a production-grade edge proxy and prove it: build out routing, resilience,
transport, security and observability; make the request path correct under concurrency and partial
failure; and measure throughput, latency and failure behaviour against nginx on reproducible
benchmarks.

### Action

**Designed the core for zero-downtime operation.** The routing table is an immutable snapshot
swapped atomically on SIGHUP or an admin call. Backend health, circuit state, in-flight counts,
counters and warm connection pools carry over by normalized URL; new backends are probed before
they receive traffic; an invalid configuration is rejected while the old one keeps serving.

**Engineered resilience as layered defenses.**
* A closed/open/half-open circuit breaker that packs state and a generation counter into one atomic
  word, so outcomes from an earlier state are ignored, with counted half-open probes and
  exponential cooldown.
* Budgeted retries that repeat only what is safe (connect failures for any method; resets,
  timeouts and 502/503/504 for idempotent methods), always on a different backend, capped at 20%
  extra load, and spent only when a retry target exists.
* Budgeted hedged requests, shadow-traffic canaries that halt themselves on status or latency
  drift, and load balancing by round robin, weighted round robin, least connections, power of two
  choices or Peak-EWMA.
* Layered admission control: global shedding with `Retry-After`, per-pool concurrency limits with
  bounded FIFO queues, GCRA rate limits by client IP, API key or route, connection limits and
  slow-client timeouts.

**Built out protocols and security.** HTTP/1.1, HTTP/2 and HTTP/3 (QUIC) downstream; HTTP/1.1 and
HTTP/2 upstream through a custom sharded connection pool; TLS and mutual TLS in both directions with
certificate hot reload; WebSockets over HTTP/1.1 and HTTP/2 (RFC 8441); DNS A/AAAA/SRV service
discovery; JWT authentication with JWKS key rotation; IP allow/deny lists, CORS, header rules and
PROXY protocol v1/v2; streaming zstd/brotli/gzip compression and a sharded response cache.

**Hardened the request path.** The breaker ignores late responses from before a state change;
least connections rotates ties so idle backends share traffic evenly; hop-by-hop headers are
stripped per RFC 9110, including those named in `Connection`; health probes run concurrently with
per-probe timeouts; upload time is never charged to a backend's timeout or circuit; and the binary
raises its own file-descriptor limit.

**Profiled and optimized the hot path.** With `perf` unavailable on the benchmark host, I added a
SIGPROF-based profiling build that emits flamegraphs. The first profile showed 22% of CPU in atomic
updates shared by every core; cutting per-request `Arc` clones from about ten to one, sharding
metrics per thread on padded cache lines, interning backend authorities and replacing a semaphore
with a single counter removed most of it. Moving JSON access logging to a dedicated writer thread
cut its cost from about a third of throughput to 13%.

**Verified at every level.** 172 unit, property (proptest) and integration tests run against real
sockets, covering every feature above including client disconnects, slow uploads, reloads under
load and certificate rotation. A release-mode stress suite crashes a backend under load and
reloads continuously during traffic. A separate end-to-end code review pass was folded back in as
regression tests.

**Built a reproducible benchmark harness** ([bench/](bench)): a configurable upstream server, an
open-loop load generator that records per-second timelines and measures latency from each
request's scheduled time, and a feature-free hyper forwarder as an HTTP-stack baseline. Proxy,
upstreams and load generator run on separate pinned CPUs; nginx gets the same CPUs and a production
configuration; contenders alternate within every round; each measurement waits for a quiet
machine; and every raw output is kept in [bench/results/](bench/results).

### Result

Intel i7-12700H, proxy pinned to 4 CPUs, loopback, nginx 1.30.7; medians of 3 to 5 rounds. The
benchmarks exercise the core request path; HTTP/3, hedging, shadow mirroring and the sharded
upstream pool are covered by the test suite. Full tables and method:
[docs/BENCHMARKS.md](docs/BENCHMARKS.md).

**One of three backends fails for 15 s under 5,000 req/s** (share of requests that succeeded)

| fault | no health checks, breaker or retries | + active health checks | + circuit breaker | defaults + timeout retries | nginx (defaults) |
|---|---:|---:|---:|---:|---:|
| crash | 88.882% | 98.611% | 99.998% | **100%** (0 of 225,000 failed) | 100% |
| hang | 89.065% | 98.414% | 99.772% | **100%** (0 of 225,000 failed) | 100% |
| errors while the health check passes | 88.881% | 88.880% | 99.995% | **99.996%** | 88.880% |

**One backend four times slower than the other two, 3,600 req/s**

| policy | p50 | p99 | share sent to the slow backend |
|---|---:|---:|---:|
| round robin | 5.49 ms | 403.97 ms | 33.3% |
| weighted round robin | 4.96 ms | 18.32 ms | 9.1% |
| power of two choices | 4.88 ms | 17.09 ms | 4.2% |
| **least connections** | **4.90 ms** | **16.86 ms** | **4.0%** |
| nginx round robin | 5.44 ms | 407.04 ms | 33.3% |

**Overload, hot reload and endurance**

| scenario | result |
|---|---|
| offered load 1.5x what the upstream can serve | admitted requests keep **p99 25.0 ms** and the excess 41.5% gets an immediate 503 with `Retry-After`; without admission control every request waits (p99 20.1 s, nginx alike) at the same goodput of about 5,600-5,700 req/s |
| 157 configuration reloads in 40 s at 10,000 req/s | **0 failed** of 400,000; p99 4.44 ms versus 4.52 ms with no reloads |
| 20 minutes at 10,000 req/s with access logs on | **12,000,000 requests, 100% success**, p99 6.55 ms; memory steady at 27.0 MiB; 0 log lines dropped |
| upstream connection pooling at 1,000 req/s | 5 upstream connections instead of 15,010 |

**Throughput, latency and memory (same 4 CPUs)**

| | this proxy | feature-free hyper forwarder | nginx |
|---|---:|---:|---:|
| req/s, 1 KiB responses | 140,188 | 153,524 | 192,008 |
| req/s, 16 KiB responses | 112,434 | 125,220 | 132,833 |
| req/s, 256 KiB responses | **23,361** | 23,951 | 11,072 |
| p50 / p99 at 40,000 req/s, 1 KiB | 1.11 / 2.62 ms | 1.08 / 2.63 ms | 1.00 / 2.26 ms |
| resident memory, 1 KiB | **29.8 MiB** | 19.4 MiB | 116.9 MiB |

Large responses stream end to end at 2.1x nginx's rate. On small responses nginx's C event loop
leads, while this proxy stays within 3-10% of a hyper forwarder that has no routing, resilience or
observability code at all, so those layers cost little.

## Architecture

```mermaid
flowchart LR
    C[clients] -->|HTTP/1.1, HTTP/2, HTTP/3 / TLS| L[listeners<br/>PROXY protocol, connection limits]
    L --> S[L7 security<br/>ACLs, JWT, CORS]
    S --> A{admission<br/>global limit}
    A -->|full| R1[503 + Retry-After]
    A --> RT{route<br/>host, path, headers}
    RT --> RL{rate limit<br/>GCRA}
    RL -->|over| R2[429 + Retry-After]
    RL --> PQ{pool queue<br/>bounded FIFO}
    PQ --> LB[balancer<br/>healthy + circuit closed]
    LB --> UP[sharded upstream pool<br/>HTTP/1.1, HTTP/2]
    UP -->|safe failure, budget left| LB
    UP --> B[(backends)]
    RT -.->|sampled mirror| SH[shadow canary pool]
    UP --> ST[streamed response<br/>compression, cache, metrics, access log]
```

Configuration lives in an immutable snapshot swapped atomically on reload; health checks, DNS
discovery and JWKS refresh run as background tasks that feed it. Details in
[docs/DESIGN.md](docs/DESIGN.md).

## Features

**Routing and configuration**
* Named pools and ordered routes on host (exact or `*.suffix`), segment-aware path prefix and
  headers; prefix strip/rewrite, per-route timeouts, Host preservation
* Atomic reload on SIGHUP or `POST /_proxy/reload`, preserving backend state; strict validation
  that rejects unknown keys; `http-reverse-proxy --check` validates a file offline
* DNS A/AAAA/SRV service discovery feeding pools

**Resilience**
* Round robin, weighted round robin, weighted least connections, power of two choices and
  Peak-EWMA, all lock-free and health-aware
* Concurrent active health checks with rise/fall thresholds; closed/open/half-open circuit breaker
* Budgeted retries on a different backend with full-jitter backoff; budgeted hedged requests
* Shadow-traffic canaries with automatic halt on status or latency drift
* Global shedding, per-pool bounded queues, GCRA rate limits, connection limits, request body
  limits (`413`)

**Protocols and security**
* HTTP/1.1, HTTP/2 (h2c and ALPN) and HTTP/3 over QUIC downstream; HTTP/1.1 and HTTP/2 upstream
  over a sharded connection pool
* rustls throughout: TLS and mutual TLS both directions, certificate hot reload
* WebSockets over HTTP/1.1 and HTTP/2 (RFC 8441), SSE and streaming bodies with backpressure
* JWT with JWKS rotation, IP/CIDR allow/deny lists, CORS, header rules, PROXY protocol v1/v2
* Streaming zstd, brotli and gzip compression; sharded, size-bounded response cache

**Observability and operations**
* Prometheus metrics: latency histograms, status classes, per-backend outcomes, breaker state,
  retries, hedges, shadow drift, rejections by reason, queue depth, reloads
* W3C trace context propagation and OTLP/HTTP span export; gRPC status awareness
* JSON access log on a dedicated writer thread that never blocks requests
* Admin API for liveness, draining-aware readiness, metrics, status and reload; two-phase graceful
  shutdown
* Dockerfile (distroless, non-root), Kubernetes manifest, Prometheus alert rules

## Quick start

```bash
cargo build --release
cp proxy.example.toml proxy.toml        # one pool; see examples/ for routes, TLS and HTTP/3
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

## Testing and benchmarks

```bash
cargo test                                   # unit, property and integration tests
scripts/run_stress.sh quick                  # release-mode stress suite
cargo clippy --all-targets --all-features -- -D warnings
bench/run_all.sh                             # full benchmark suite against nginx
```

## Documentation

* [docs/DESIGN.md](docs/DESIGN.md): request path, snapshots and reload, the breaker state
  machine, retry budgets, admission control, profiling
* [docs/CONFIGURATION.md](docs/CONFIGURATION.md): every key and default
* [docs/OPERATIONS.md](docs/OPERATIONS.md): signals, admin API, metrics, access log, profiling,
  troubleshooting
* [docs/BENCHMARKS.md](docs/BENCHMARKS.md): methodology and full results
* [ROADMAP.md](ROADMAP.md), [CHANGELOG.md](CHANGELOG.md)

## Layout

```
src/
  main.rs, lib.rs, error.rs   CLI entry point, library exports, typed errors
  server.rs      TCP/TLS listeners, PROXY protocol, signals, graceful shutdown
  h3.rs          HTTP/3 over QUIC listener and Alt-Svc
  proxy.rs       request path: security, cache, admission, routing, retries, hedging, streaming
  runtime.rs     snapshots, reload reconciliation, background health, discovery and JWKS tasks
  config.rs      configuration model, defaults and validation
  client.rs      sharded HTTP/1.1 and multiplexed HTTP/2 upstream pool
  balancer.rs    selection policies           breaker.rs     circuit breaker
  health.rs      active health checks         retry.rs       retry policy and budget
  limits.rs      pool queues                  ratelimit.rs   GCRA rate limiting
  shadow.rs      canary mirroring             discovery.rs   DNS A/AAAA/SRV discovery
  security.rs    ACLs, JWT/JWKS, CORS         proxy_proto.rs PROXY protocol v1/v2
  compress.rs    streaming compression        cache.rs       response cache
  headers.rs     forwarding headers           upgrade.rs     WebSocket bridges
  tls.rs         rustls server and client     body.rs        body tracking and limits
  trace.rs       W3C trace context            otel.rs        OTLP exporter
  metrics.rs     sharded counters             admin.rs       admin endpoints
  accesslog.rs   access-log writer
bench/           benchmark scripts, tools and raw results
deploy/          Kubernetes manifest and Prometheus alert rules
```
