# Changelog

## Unreleased

### Added

- HTTP/3 downstream listener over QUIC (`quinn` + `h3` + `h3-quinn`) sharing the full data-plane
  pipeline, advertising `Alt-Svc: h3` on TLS TCP responses, with hot-reloadable QUIC certificates.
- WebSocket over HTTP/2 (`RFC 8441` Extended `CONNECT` via `enable_connect_protocol`), bridging H2
  tunnels seamlessly to HTTP/1.1 (`101`) or HTTP/2 (`200`) backends.
- Dynamic DNS service discovery (`hickory-resolver`) for `A`, `AAAA`, and `RFC 2782 SRV` records with
  TTL clamping, static fallback, and state-preserving atomic pool updates.
- Full gRPC status awareness (headers-only & HTTP/2 trailing `grpc-status` inspection,
  `ferrum_grpc_responses_total`, passive breaker feedback, and `RetryOn::GrpcUnavailable`) plus
  a non-blocking batched OTLP/HTTP JSON trace exporter (`[telemetry]`).
- Edge L7 security and transport features: HAProxy PROXY protocol v1/v2 parser, global/route
  IP/CIDR ACLs (`ipnet`), route-level JWT verification (`HS*`/`RS*`/`ES*` + dynamic `jwks_url`
  key rotation & `kid`-miss singleflight refresh) with `claims_to_headers`, CORS preflight &
  response policies, request/response header transforms, `max_request_body_bytes` (`413 Payload Too
  Large`), and constant-time Bearer auth for the admin API.
- Streaming response compression (`zstd`, `br`, `gzip` with `Accept-Encoding` `q=` negotiation) and a
  16-shard byte-bounded canonical HTTP response cache (`Cache-Control`, `Vary`, `ETag` `304`, and
  `POST /_proxy/cache/purge`).
- Custom direct-drive upstream connection pool (`hyper::client::conn::{http1, http2}`) with a
  16-way thread-sharded HTTP/1.1 LIFO idle ring, `ArcSwapOption` HTTP/2 multiplexing and
  `protocol = "adaptive"` (TLS ALPN negotiation with automatic HTTP/1.1 fallback for upgrades).
- Lock-free `peak_ewma` load-balancing policy (`ewma_decay_ms`, instant spike reaction and
  gradual recovery) with `ferrum_backend_ewma_seconds` metric and `/_proxy/status` visibility.
- Budgeted speculative hedged requests (`[hedging]` / `[pools.hedging]`) with fixed or adaptive
  quantile delays, racing idempotent requests across distinct backends and cancelling slower legs.
- Autonomous canary gatekeeper (`[routes.shadow]`): sampled non-blocking traffic mirroring,
  live status/latency drift comparison, automatic self-halting on regression, Prometheus metrics
  and `POST /_proxy/shadow/reset` admin control.

### Fixed

- Upstream TLS certificates and CA bundles (`[pools.upstream_tls]`) are now fingerprinted on
  reload so rotated files on disk trigger client pool reconstruction.
- Conflicting `Content-Length` headers are rejected before replay buffering, and replayable body
  reads are strictly bounded with `http_body_util::Limited`.
- `Breaker::admit` resets `probes_inflight` before publishing `HALF_OPEN` state.
- `config::resolve` now validates `health_check_path` as a URI `PathAndQuery` and bounds
  `requests_per_second` to `[1e-6, 1e9]` to prevent GCRA nanosecond overflow.
- Cross-platform `accept()` resource exhaustion errnos for Linux, macOS/BSD and Windows, plus
  TOML path escaping in TLS integration tests on Windows.

## 0.2.0

Rewrite of the proxy core into modules, renamed crate `ferrum-edge` (binary `ferrum`).

### Fixed

- A success from a request admitted before a circuit opened reset the breaker, letting full
  traffic back onto a failing backend. The breaker is now a generation-tracked state machine.
- Least connections sent all traffic to the first backend whenever backends tied (always, at low
  load).
- Headers named in the `Connection` header were forwarded upstream.
- Health probes ran one backend at a time, so a hung backend delayed every other probe.
- Connect timeout was tied to the request timeout; upstream sockets lacked `TCP_NODELAY`; the
  upstream pool kept at most 64 idle connections.
- Stress tests failed on hosts with a 1024 open-file soft limit; the binary and the stress
  script now raise the limit.

### Added

- Named pools, ordered routes (host, path prefix, headers), prefix strip/rewrite, per-route
  timeouts, Host preservation. Top-level `backends` keeps working as the `default` pool.
- Atomic reload with state preservation by normalized URL; new backends are probed before use.
- Budgeted retries on a different backend with replayable small bodies.
- Per-pool concurrency limits with bounded queues; GCRA rate limits by IP, header or route.
- Closed/open/half-open breaker with exponential cooldown.
- Downstream TLS with ALPN and client-cert auth, HTTPS/mTLS upstreams, HTTP/2 both directions,
  protocol upgrades.
- W3C trace context, histograms and per-reason counters, `/_proxy/status`, `/_proxy/reload`,
  draining-aware readiness and two-phase graceful shutdown.
- Rejection of unknown configuration keys; `ferrum --check`.
- Optional `profiling` (flamegraph) and `mimalloc` features (mimalloc measured no gain, so it is
  off by default); Dockerfile, Kubernetes manifest, Prometheus alerts, CI.
- Benchmark suite: upstream server, open-loop load generator, bare hyper forwarder, scripts for
  throughput, latency, failure injection, balancing, overload, reload, pooling and soak.

### Changed

- Default circuit cooldown is 10 s (was 30 s) with doubling up to 60 s on failed recoveries.
- Requests are retried by default on connect failures and resets (idempotent methods only for
  resets), within a 20% budget.
- Metric names use the `ferrum_` prefix.

## 0.1.0

Initial asynchronous reverse proxy with round-robin, weighted and least-connections balancing,
active health checks, passive circuit breaking, load shedding and Prometheus counters.
