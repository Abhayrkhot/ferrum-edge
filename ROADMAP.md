# Production roadmap

The proxy is kept releasable at every milestone. Each checkbox requires integration tests and a
clean `cargo clippy --all-targets -- -D warnings` run.

## Routing and live configuration

- [ ] Named backend pools ([design gates](docs/stage-2-design-gates.md) locked)
- [ ] Host, path-prefix, and header route matching
- [ ] Per-route policies, rewrites, and timeouts
- [ ] Validated atomic reload on SIGHUP

## Resilience and overload control

- [x] Global concurrency load shedding
- [x] Active health checks and passive circuit breaking
- [ ] Per-pool concurrency and bounded queues
- [ ] Token-bucket limits by route, IP, and API key
- [ ] Closed/open/half-open circuit state with cooldown and probe budgets
- [ ] Idempotent retry budgets with bounded replayable bodies and jittered backoff

## Observability

- [x] Structured request logs and request IDs
- [x] Liveness and health-aware readiness endpoints
- [x] Per-backend Prometheus counters and gauges
- [ ] Labeled status counters and latency histograms
- [ ] OpenTelemetry trace-context propagation and spans

## Transport

- [ ] Rustls downstream TLS with certificate reload
- [ ] HTTPS and optional mTLS upstreams
- [ ] HTTP/2 downstream and upstream
- [ ] WebSocket upgrades, SSE tests, and disconnect cancellation tests

## Performance evidence

- [ ] Reproducible payload servers and workload matrix
- [ ] Failure injection for crash, timeout, and intermittent 5xx scenarios
- [ ] Direct-versus-proxied and pooling ablation baselines
- [ ] Automated median throughput and p50/p95/p99 report
- [ ] CPU, memory, flamegraph, and socket-stat capture
