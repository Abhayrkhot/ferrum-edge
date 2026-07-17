# High-Performance HTTP Reverse Proxy

An asynchronous HTTP/1.1 reverse proxy written in Rust. Tokio schedules connections across a
multithreaded runtime, while Hyper maintains reusable per-upstream connection pools.

## Features

- Streaming request and response forwarding (bodies are not fully buffered)
- Round-robin, weighted round-robin, and least-connections load balancing
- Active upstream health checks and health-aware routing
- Passive circuit breaking for transport errors, timeouts, and 5xx responses
- Configurable connect/request timeouts
- Structured JSON request logs via `tracing`
- Request IDs and forwarding-header management
- Graceful SIGINT/SIGTERM shutdown that drains active connections
- Global concurrency protection with immediate load shedding and `Retry-After`
- Prometheus-compatible counters at `/_proxy/metrics`
- Kubernetes-compatible liveness and readiness endpoints at `/_proxy/live` and `/_proxy/ready`
- Removal of hop-by-hop headers
- Integration coverage for weighting, circuit breaking, request IDs, failures, and 100 concurrent clients

## Run

```bash
cp proxy.example.toml proxy.toml
# Start the servers listed under [[backends]], then:
RUST_LOG=rust_proxy=info cargo run --release -- --config proxy.toml
```

Switch `load_balancing` to `least_connections` for latency-sensitive heterogeneous upstreams or
`weighted_round_robin` to distribute traffic using each backend's `weight`. Set
`passive_failure_threshold = 0` to disable passive circuit breaking.
`max_concurrent_requests` bounds in-flight work; excess requests receive HTTP 503 instead of
growing an unbounded queue.

The admin endpoints are served only on the separately configured `admin_listen` address. Keep this
listener on loopback or a protected management network; identical paths on the public data listener
are forwarded normally. Passive circuit breakers use `circuit_breaker_cooldown_ms` and are not
cleared by successful active-health probes.

## Test

```bash
cargo test
cargo clippy --all-targets -- -D warnings
```

The integration suite starts real TCP listeners; it does not mock the proxy transport.
The unit suite covers configuration invariants and defaults, all selection policies, circuit
thresholds, forwarding trust, hop-by-hop headers, and metric encoding. Integration tests cover
request/response forwarding, health loss and recovery, overload shedding, streaming-body permit
lifetimes, timeouts, connection failures, metrics, request IDs, and concurrent clients.

## Stress and soak tests

The ignored stress suite exercises thousands of concurrent requests, overload shedding, repeated
256 KiB payload integrity, and health-state churn while a healthy backend remains available:

```bash
scripts/run_stress.sh quick
scripts/run_stress.sh soak
```

The quick profile defaults to 5,000 requests per scenario. The soak profile defaults to 100,000
requests per scenario for ten iterations. Override either dimension without editing the suite:

```bash
FERRUM_STRESS_REQUESTS=250000 FERRUM_STRESS_CONCURRENCY=512 \
  FERRUM_STRESS_ITERATIONS=20 scripts/run_stress.sh soak
```

Stress tests run in release mode and serially at the test-case level so each scenario receives the
requested machine resources; concurrency inside each scenario remains high.

## Benchmarking

Build in release mode and use a fixed payload from local upstreams to avoid measuring network
variance. Record a direct-to-upstream baseline and then the proxy result:

```bash
cargo build --release
oha -z 30s -c 200 http://127.0.0.1:9001/payload
oha -z 30s -c 200 http://127.0.0.1:8080/payload
```

Run at least five trials and report the median throughput and p50/p95/p99 latency. Claims such as
“28% lower latency” or “19% higher success rate” should only be added to a resume after saving the
hardware, workload, baseline, raw output, and calculation. Failure-success measurements can be
made by stopping one upstream mid-run and comparing health-aware routing with health checks
disabled or a single-upstream baseline.

## Design

Each incoming request selects only from healthy upstreams. Round-robin uses an atomic sequence;
weighted round-robin maps that sequence over configured weights; least-connections reads
per-backend in-flight counters. An RAII guard decrements the selected backend's counter on every
completion path. Transport failures, timeouts, and 5xx responses feed a passive circuit breaker,
while successful active health probes can return a backend to service. The shared Hyper client
pools connections and streams bodies with backpressure. Atomic routing state and metrics keep the
hot path free of mutex contention.

Requests are intentionally not retried. Transparent retries require buffering or replayable bodies
and careful idempotency rules; retaining streaming backpressure is the safer default.
