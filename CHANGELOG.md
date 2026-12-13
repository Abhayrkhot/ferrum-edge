# Changelog

## 0.2.0

Rewrite of the proxy core into modules; crate and binary `http-reverse-proxy`.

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
- Rejection of unknown configuration keys; `http-reverse-proxy --check`.
- Optional `profiling` (flamegraph) and `mimalloc` features (mimalloc measured no gain, so it is
  off by default); Dockerfile, Kubernetes manifest, Prometheus alerts, CI.
- Benchmark suite: upstream server, open-loop load generator, bare hyper forwarder, scripts for
  throughput, latency, failure injection, balancing, overload, reload, pooling and soak.

### Changed

- Default circuit cooldown is 10 s (was 30 s) with doubling up to 60 s on failed recoveries.
- Requests are retried by default on connect failures and resets (idempotent methods only for
  resets), within a 20% budget.
- Metric names use the `proxy_` prefix.

## 0.1.0

Initial asynchronous reverse proxy with round-robin, weighted and least-connections balancing,
active health checks, passive circuit breaking, load shedding and Prometheus counters.
