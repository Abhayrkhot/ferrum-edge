# Ferrum Edge: a high-performance HTTP reverse proxy in Rust

An asynchronous HTTP/1.1, HTTP/2 & HTTP/3 reverse proxy in Rust (Tokio, hyper 1, rustls, quinn).
It routes requests to named backend pools over a direct-drive sharded HTTP/1.1 & multiplexed HTTP/2
pool, balances with Peak-EWMA and least connections, cuts tail latency with budgeted hedged
requests, opens circuits on failing backends, mirrors traffic to shadow canary pools with autonomous
drift halting, discovers backends via DNS/SRV, verifies JWTs with dynamic JWKS key rotation,
compresses and caches responses, enforces `max_request_body_bytes` (`413`), and reloads its
configuration atomically without dropping requests.

[![ci](https://github.com/muratwaktas/http-reverse-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/muratwaktas/http-reverse-proxy/actions/workflows/ci.yml)

## Project summary (STAR)

### Situation

The project started as an asynchronous Rust reverse proxy in a single 1,100-line file: round
robin, weighted and least-connections balancing, active health checks, a passive circuit breaker,
load shedding and Prometheus counters, with 23 tests. Its README suggested resume claims such as
"28% lower latency" and "19% higher success rate" that had never been measured, and most of its
roadmap (routing, hot reload, retries, rate limiting, TLS, HTTP/2, WebSockets, performance
evidence) was unchecked. A code review also found real bugs:

* a slow request that succeeded after the circuit opened would close it again, sending full
  traffic back to a failing backend;
* least connections sent all low traffic to the first backend, because every idle backend ties;
* headers named in the `Connection` header were forwarded upstream;
* health probes ran one backend at a time, so one hung backend delayed every other check;
* two of the four stress tests failed on Linux hosts with the common 1,024 open-file limit.

### Task

Turn it into a complete, production-grade proxy: fix the correctness bugs, finish every roadmap
area, and replace unmeasured claims with numbers from reproducible benchmarks against nginx, so
that every result in this README traces back to saved raw output.

### Action

**Rewrote and expanded the core** into focused modules ([docs/DESIGN.md](docs/DESIGN.md); 30 Rust source files in `src/`):

* An immutable routing snapshot swapped atomically (`ArcSwap`) on SIGHUP or an admin call.
  Backend health, circuit state, in-flight counts, counters and warm connection pools carry over
  by normalized URL; new backends are probed before they get traffic; invalid configs are
  rejected while the old one keeps serving.
* A closed/open/half-open circuit breaker whose state shares one atomic word with a generation
  counter, so outcomes from an older state are ignored, with exponential cooldown and counted
  half-open probes.
* Budgeted retries that only repeat what is safe (connect failures for any method; resets,
  timeouts and 502/503/504 for idempotent methods), always on a different backend, capped at 20%
  extra load, and only spent when a retry target exists.
* Layered admission control: global shedding with `Retry-After`, per-pool limits with bounded
  FIFO queues, GCRA rate limits by IP, API key or route, connection limits and slow-header
  timeouts.
* Named pools and routes (host, path prefix, headers, rewrites), TLS and mutual TLS in both
  directions, HTTP/2 both directions, WebSocket upgrades, W3C trace propagation, histograms,
  draining-aware readiness and two-phase graceful shutdown.

**Profiled and optimized the hot path.** `perf` is not permitted on the benchmark machine, so I
added a `profiling` build that samples with SIGPROF and writes a flamegraph. The first profile
showed 22% of CPU in atomic reference-count and counter updates that every core shared. I cut
per-request `Arc` clones from about ten to one, sharded metrics per thread on padded cache lines,
interned backend authorities as `'static` strings, replaced a semaphore with one atomic
counter, and moved the access log (16 us of CPU per line through `tracing`'s JSON layer) to a
dedicated writer thread. An ablation showed the two per-request timers cost about 10% of
throughput; they stay, because they are what bounds slow clients and slow upstreams.

**Tested at every level.** 177 tests (plus 1 doctest): 99 unit and property tests (proptest) for the
breaker, balancer, rate limiter, retry budget, config validation, compression, cache, PROXY
protocol, OTLP encoder and security primitives, and 72 integration tests over real TCP, TLS and
QUIC sockets for every feature above, including HTTP/3, H2 Extended CONNECT WebSockets, DNS/SRV
discovery, gRPC trailer inspection, dynamic JWKS rotation, `413` body limits, client disconnects,
slow uploads, reload under load and certificate rotation. A release-mode stress suite (6 `#[ignore]`d
tests) crashes a backend under load and reloads continuously during traffic. CI runs it all on Linux and macOS with a minimum Rust
version check, `cargo audit` and a container build. An independent review of the finished code
found nine more issues (the worst: slow uploads hit the upstream timeout and counted against a
healthy backend's circuit); all are fixed with regression tests.

**Built a benchmark harness** ([bench/](bench)): an upstream server with configurable service
time, worker slots and error injection; an open-loop load generator that records a per-second
timeline and measures latency from each request's scheduled time; and a bare hyper forwarder as
the "HTTP stack only" baseline. The proxy, upstreams and load generator run on separate pinned
CPUs; nginx gets the same CPUs, forwarding headers and a production configuration; contenders
alternate within every round; and since the machine is shared, each measurement waits until it
is quiet and records how busy it was. Every raw output is in [bench/results/](bench/results).

### Result

Machine: i7-12700H laptop, proxy pinned to 4 CPUs, loopback, nginx 1.30.7. Medians of 3 to 5
rounds. Full tables, method and caveats: [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

**Resilience: one of three backends fails for 15 s under 5,000 req/s** (share of requests that
succeeded)

| fault | no health checks, breaker or retries | + active health checks | + circuit breaker | ferrum defaults + timeout retries | nginx (defaults) |
|---|---:|---:|---:|---:|---:|
| crash | 88.882% | 98.611% | 99.998% | **100%** (0 of 225,000 failed) | 100% |
| hang | 89.065% | 98.414% | 99.772% | **100%** (0 of 225,000 failed) | 100% |
| 500s while its health check passes | 88.881% | 88.880% | 99.995% | **99.996%** | 88.880% |

When a backend returns errors but still passes its health check, the circuit breaker kept
99.996% of requests succeeding where nginx with default settings failed a third of them for the
whole fault (88.880% overall, 66.695% during the fault).

**Load balancing: one backend four times slower than the other two, 3,600 req/s**

| policy | p50 | p99 | share sent to the slow backend |
|---|---:|---:|---:|
| round robin | 5.49 ms | 403.97 ms | 33.3% |
| weighted round robin | 4.96 ms | 18.32 ms | 9.1% |
| power of two choices | 4.88 ms | 17.09 ms | 4.2% |
| **least connections** | **4.90 ms** | **16.86 ms** | **4.0%** |
| nginx round robin | 5.44 ms | 407.04 ms | 33.3% |

Least connections cut p99 latency by 96% compared with round robin.

**Overload, stability and reload**

| scenario | result |
|---|---|
| offered load 1.5x what the upstream can serve | with a pool limit, admitted requests keep **p99 25.0 ms** and the excess 41.5% gets an immediate 503 + `Retry-After`; without it every request waits (p99 **20.1 s** for ferrum unlimited and for nginx); goodput is the same, about 5,600-5,700 req/s |
| 157 configuration reloads in 40 s at 10,000 req/s | **0 failed** out of 400,000; p99 4.44 ms vs 4.52 ms with no reloads |
| 20 minutes at 10,000 req/s with access logs on | **12,000,000 requests, 100% success**, p99 6.55 ms; memory held at 27.0 MiB (+0.05 MiB over the last 5 minutes); 0 log lines dropped |
| connection pooling at 1,000 req/s | 5 upstream connections instead of 15,010 |

**Throughput, latency and memory (same 4 CPUs)**

| | ferrum | bare hyper forwarder | nginx |
|---|---:|---:|---:|
| req/s, 1 KiB responses | 140,188 | 153,524 | 192,008 |
| req/s, 16 KiB responses | 112,434 | 125,220 | 132,833 |
| req/s, 256 KiB responses | **23,361** | 23,951 | 11,072 |
| p50 / p99 at 40,000 req/s, 1 KiB | 1.11 / 2.62 ms | 1.08 / 2.63 ms | 1.00 / 2.26 ms |
| resident memory, 1 KiB | **29.8 MiB** | 19.4 MiB | 116.9 MiB |

ferrum reaches 73% of nginx's throughput at 1 KiB, 85% at 16 KiB and 2.1x at 256 KiB, with about
a quarter of its memory. It stays within 3-10% of a bare hyper forwarder that has none of its
features, so the remaining gap to nginx was mostly the generic client pool—and a custom direct-drive
upstream connection pool (`src/client.rs`) has since been implemented (see [ROADMAP.md](ROADMAP.md)).

**Not measured:** TLS termination cost, HTTP/2 throughput, scaling past 4 CPUs and real-network
latency. nginx's `least_conn` ran without a shared `zone`, so it is not compared above.

## Features

**Routing and configuration**
* Named pools and ordered routes on host (exact or `*.suffix`), segment-aware path prefix and
  headers; prefix strip/rewrite, per-route timeouts, Host preservation
* Atomic reload on SIGHUP or `POST /_proxy/reload`: validated first, new backends probed before
  use, health/breaker/in-flight state carried over by normalized URL, invalid configs rejected
  while the old one keeps serving
* Unknown keys rejected at every level; `ferrum --check` validates a file

**Resilience**
* Round robin, weighted round robin, weighted least connections, power of two choices and
  lock-free Peak-EWMA (`ewma_latency * (inflight + 1) / weight`), all health-aware
* Active health checks (concurrent, per-probe timeout, rise/fall thresholds)
* Closed/open/half-open circuit breaker with a generation counter (late outcomes from an older
  state are ignored) and exponential cooldown
* Retries on a different backend with full-jitter backoff, limited to safe cases (connect
  failures for any method; resets, timeouts and 502/503/504 for idempotent methods) and capped
  by a retry budget; small bodies buffered for replay, large ones streamed
* Budgeted speculative hedged requests (fixed or adaptive quantile delay) racing idempotent
  requests across distinct backends and cancelling slower legs cleanly
* Autonomous canary gatekeeper (`[routes.shadow]`): sampled background traffic mirroring with
  bounded concurrency, live status/latency drift detection and automatic self-halting
* Global load shedding with `Retry-After`, per-pool concurrency limits with bounded FIFO queues,
  GCRA rate limits by client IP, API key header or route, connection limits, header-read timeout

**Transport**
* Custom direct-drive upstream connection pool built on `hyper::client::conn::{http1, http2}`:
  16-way thread-sharded LIFO idle HTTP/1.1 ring, lock-free `ArcSwapOption` HTTP/2 multiplexing,
  and `protocol = "adaptive"` (ALPN `h2`/`http/1.1` negotiation over TLS, automatic HTTP/1.1 for upgrades)
* HTTP/1.1, HTTP/2 (h2c and ALPN TLS) and HTTP/3 over QUIC (`quinn` + `h3`) downstream, with
  WebSocket over HTTP/1.1 and HTTP/2 (`RFC 8441` Extended `CONNECT`) bridging
* Dynamic DNS A/AAAA/SRV service discovery, full gRPC trailer inspection (`grpc_unavailable`
  retries), non-blocking OTLP/HTTP trace span export, streaming `zstd`/`br`/`gzip` compression,
  16-shard byte-bounded HTTP cache, PROXY protocol v1/v2, IP/CIDR ACLs, JWT auth with dynamic
  `jwks_url` key rotation, CORS, header rules, and bounded `max_request_body_bytes` (`413`) enforcement
* rustls everywhere: downstream TLS with certificate reload and optional client-cert auth,
  HTTPS upstreams with custom CAs and mutual TLS (including rotated upstream cert reload)
* WebSocket-style protocol upgrades, streaming bodies with backpressure, client disconnects
  cancel the upstream request

**Operations**
* Prometheus metrics: route latency histograms and status classes, backend time-to-headers
  histograms, Peak-EWMA gauges and outcomes, breaker state, retries, hedges and hedge wins,
  shadow mirror drift and halt gauges, rejections by reason, queue depth, reloads
* Admin API (`/_proxy/live`, `/_proxy/ready`, `/_proxy/metrics`, `/_proxy/status`,
  `/_proxy/reload`, `/_proxy/shadow/reset`)
* W3C trace context propagation; request ids default to the trace id
* JSON access log written by a dedicated thread, never blocking requests
* Liveness and draining-aware readiness; two-phase graceful shutdown (stop advertising, then
  drain)
* Dockerfile (distroless, non-root), Kubernetes manifest, Prometheus alert rules

## Quick start

```bash
cargo build --release
cp proxy.example.toml proxy.toml        # one pool; see examples/multi-pool.toml for routes
target/release/ferrum --check --config proxy.toml
target/release/ferrum --config proxy.toml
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

Integration tests run real TCP, TLS and QUIC sockets; nothing in the transport is mocked. They cover
forwarding and header sanitation, every balancing policy (including Peak-EWMA), health and readiness,
timeouts, connect failures and resets with and without retries, retry budgets, hedged requests,
circuit opening and half-open recovery, rate limits, pool queues, routing and rewrites, shadow canary
mirroring and auto-halt, reload (including under load and certificate rotation), graceful shutdown
and grace deadlines, client-disconnect cancellation, slow headers, `max_request_body_bytes` (`413` on
both `Content-Length` and chunked streams), h2c and TLS with ALPN, HTTP/3 over QUIC, mutual TLS both
ways, HTTP/1.1 & RFC 8441 HTTP/2 WebSocket upgrades, SSE streaming, DNS/SRV service discovery, gRPC
trailer inspection & OTLP export, PROXY protocol v1/v2, IP ACLs, JWT with dynamic JWKS rotation,
CORS, header rules, streaming compression (`zstd`/`br`/`gzip`) and sharded response caching. The
stress suite adds thousands of concurrent requests, overload, 256 KiB payload integrity, health
churn, a backend crash under load and continuous reloads under load. CI runs all of it on Linux
and macOS plus an MSRV check, `cargo audit` and a container build.

## Layout

```
src/
  main.rs, lib.rs, error.rs   CLI entrypoint, library exports, typed error hierarchy
  server.rs     TCP/TLS listeners, PROXY protocol, signals, two-phase graceful shutdown
  proxy.rs      data path: L7 security, cache, admission, routing, retries, hedging, streaming
  runtime.rs    immutable snapshots, reload reconciliation, background health/discovery/JWKS tasks
  config.rs     TOML configuration model, defaults, and strict validation
  client.rs     direct-drive sharded HTTP/1.1 LIFO ring & lock-free H2 upstream pool
  h3.rs         HTTP/3 over QUIC downstream listener (`quinn` + `h3`) & `Alt-Svc`
  balancer.rs   weighted/P2C/least-connections/Peak-EWMA selection  |  breaker.rs  circuit breaker
  health.rs     active health probes   |  retry.rs  retry policy & budget  |  limits.rs  pool queues
  ratelimit.rs  GCRA rate limiting     |  shadow.rs canary mirroring & drift gatekeeper
  discovery.rs  dynamic DNS A/AAAA/SRV discovery  |  tls.rs  rustls server/client & mTLS reload
  headers.rs    hop-by-hop & forwarding headers   |  upgrade.rs  H1 & RFC 8441 H2 WebSocket bridges
  body.rs       replay buffer, upload tracker, and `BoundedBody` (`413` enforcement)
  security.rs   IP/CIDR ACLs, JWT + dynamic JWKS provider, CORS, header rules, admin Bearer auth
  proxy_proto.rs HAProxy PROXY protocol v1/v2 parser
  compress.rs   streaming zstd/brotli/gzip encoder  |  cache.rs  16-shard byte-bounded HTTP cache
  trace.rs      W3C trace context    |  otel.rs  OTLP/HTTP JSON exporter  |  accesslog.rs  JSON logs
  metrics.rs    sharded counters     |  admin.rs `/_proxy/*` endpoints & Prometheus exposition
bench/          benchmark scripts, tools and raw results
deploy/         Kubernetes manifest and Prometheus alert rules
```
