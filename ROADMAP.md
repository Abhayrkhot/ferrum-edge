# Roadmap

Every checked item ships with integration tests over real sockets and a clean
`cargo clippy --all-targets -- -D warnings`. Unchecked items are not started.

## Routing and live configuration

- [x] Named backend pools ([design gates](docs/stage-2-design-gates.md))
- [x] Host (exact and wildcard), segment-aware path-prefix and header route matching
- [x] Per-route rate limits, prefix strip/rewrite, timeouts and Host preservation
- [x] Validated atomic reload on SIGHUP and `POST /_proxy/reload`, preserving backend state
- [x] Service discovery (DNS A/AAAA and RFC 2782 SRV) feeding pools with TTL-clamped refreshes

## Resilience and overload control

- [x] Global concurrency load shedding
- [x] Active health checks with thresholds; passive circuit breaking
- [x] Per-pool concurrency limits with bounded FIFO queues
- [x] Token-bucket (GCRA) limits by route, client IP and API key
- [x] Closed/open/half-open circuit state with exponential cooldown and probe budgets
- [x] Idempotent retry budgets with bounded replayable bodies and jittered backoff
- [x] Budgeted speculative hedged requests (fixed or adaptive quantile delay)
- [x] Autonomous shadow canary mirroring with live status/latency drift halting
- [x] Lock-free Peak-EWMA load balancing (`ewma_decay_ms`)
- [x] Global and per-route request body byte caps (`max_request_body_bytes` -> `413 Payload Too Large`)
- [ ] Per-route retry policies
- [ ] Outlier ejection by latency, not only by failures

## Security, compression and caching

- [x] HAProxy PROXY protocol v1/v2 downstream header parsing
- [x] Global and per-route IP/CIDR allow/deny ACLs
- [x] Route-level JWT authentication (`HS*`/`RS*`/`ES*`) with dynamic `jwks_url` key rotation and claim-to-header mapping
- [x] Route-level CORS preflight handling, custom request/response header rules, and constant-time Admin Bearer auth
- [x] Streaming response compression (`zstd`, `br`, `gzip`) and 16-shard byte-bounded HTTP response cache (`Vary`, `ETag` `304`, `POST /_proxy/cache/purge`)

## Observability

- [x] Structured access logs off the hot path, request IDs
- [x] Liveness and draining-aware readiness endpoints
- [x] Labeled status counters, latency histograms, retry/queue/rejection counters
- [x] W3C trace-context propagation with per-hop span ids in access logs
- [x] Non-blocking batched OTLP/HTTP trace span export and full gRPC trailer awareness (`grpc_unavailable` retries)

## Transport

- [x] Rustls downstream TLS with ALPN, certificate reload and optional client-cert auth
- [x] HTTPS upstreams with custom CAs and mutual TLS
- [x] HTTP/2 downstream (h2c and TLS) and upstream (h2c and TLS)
- [x] WebSocket-style upgrades, SSE streaming and client-disconnect cancellation tests
- [x] WebSocket over HTTP/2 (RFC 8441 Extended CONNECT bridged to HTTP/1.1 or HTTP/2 backends)
- [x] HTTP/3 over QUIC (`quinn` + `h3`, `Alt-Svc` advertisement, hot-reloadable TLS 1.3 certs)

## Performance evidence

- [x] Reproducible upstream server, load generator and workload matrix ([bench/](bench))
- [x] Failure injection for crash, hang and 5xx scenarios
- [x] Direct, bare-hyper, nginx and pooling-ablation baselines
- [x] Automated median and range report ([bench/summarize.py](bench/summarize.py))
- [x] CPU per request, memory, flamegraph (`profiling` feature) and connection counts
- [x] Custom upstream connection pool driven directly from the request task (`src/client.rs`)
