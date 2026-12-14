# Operations

## Running

```bash
ferrum --config /etc/ferrum/proxy.toml            # serve
ferrum --check --config /etc/ferrum/proxy.toml    # validate and exit (exit code 2 on errors)
ferrum --workers 4 --config proxy.toml            # override the worker-thread count
```

Logs are JSON on stdout; set the level with `RUST_LOG` (default `info`). The binary raises its
open-file limit to the hard limit at startup and logs the value.

The container image (`Dockerfile`) runs as non-root on distroless. An optional `mimalloc`
feature swaps the global allocator; in the benchmarks it gave no throughput or latency gain and
about 40% more resident memory, so it is off by default. A
Kubernetes example with probes, PodDisruptionBudget and shutdown timing is in
[`deploy/kubernetes/ferrum.yaml`](../deploy/kubernetes/ferrum.yaml).

## Signals

| signal | effect |
|---|---|
| `SIGHUP` | re-read the configuration file, validate it, probe new backends, swap atomically |
| `SIGTERM`, `SIGINT` | graceful shutdown (see below) |

Shutdown: readiness turns 503 at once, traffic is still served for `shutdown_delay_ms`, then the
listener closes and in-flight requests get `shutdown_grace_period_ms` to finish. Set
`shutdown_delay_ms` to cover your load balancer's deregistration time (a few seconds behind a
Kubernetes Service) and `terminationGracePeriodSeconds` above delay plus grace.

## Admin API

Served only on `admin_listen`. The same paths on the data listener are proxied like any other
request.

| endpoint | meaning |
|---|---|
| `GET /_proxy/live` | 200 while the process is running |
| `GET /_proxy/ready` | 200 when at least one backend is available and the proxy is not draining |
| `GET /_proxy/metrics` | Prometheus text format |
| `GET /_proxy/status` | JSON: generation, pools, backends (health, circuit, in-flight, counts), routes |
| `POST /_proxy/reload` | same as SIGHUP; 200 with the new generation, 422 with the error |
| `POST /_proxy/shadow/reset` | reset halted shadow canary state across all shadow routes (or `POST /_proxy/shadow/<route>/reset` for one route) |
| `POST /_proxy/cache/purge` | flush all entries from the HTTP response cache |

When `admin_bearer_token` is set, endpoints require `Authorization: Bearer <token>` (compared in
constant time); `/_proxy/live` and `/_proxy/ready` stay unauthenticated when
`admin_public_probes = true` (default).

## Metrics

| metric | type | labels |
|---|---|---|
| `ferrum_requests_total` | counter | |
| `ferrum_inflight_requests`, `ferrum_available_capacity` | gauge | |
| `ferrum_rejected_total` | counter | `reason`: `global_overload`, `pool_queue_full`, `pool_queue_timeout`, `rate_limited`, `no_route`, `no_healthy_backend`, `bad_request`, `forbidden`, `unauthorized`, `payload_too_large` |
| `ferrum_route_responses_total` | counter | `route`, `code` (`1xx`..`5xx`) |
| `ferrum_route_request_duration_seconds` | histogram | `route` (arrival to last body byte) |
| `ferrum_backend_requests_total` | counter | `pool`, `backend`, `outcome`: `success`, `http_5xx`, `connect_error`, `reset`, `timeout` |
| `ferrum_backend_response_seconds` | histogram | `pool`, `backend` (time to response headers) |
| `ferrum_backend_up` | gauge | 1 when passing active health checks |
| `ferrum_backend_available` | gauge | 1 when selectable (healthy and circuit admits) |
| `ferrum_backend_breaker_state` | gauge | 0 closed, 1 open, 2 half-open |
| `ferrum_backend_active_requests`, `ferrum_backend_weight`, `ferrum_backend_ewma_seconds` | gauge | |
| `ferrum_pool_retries_total` | counter | `pool`, `reason` |
| `ferrum_pool_retry_budget_exhausted_total` | counter | `pool` |
| `ferrum_pool_hedges_total`, `ferrum_pool_hedge_wins_total`, `ferrum_pool_hedge_budget_exhausted_total` | counter | `pool` |
| `ferrum_shadow_requests_total` | counter | `route`, `pool`, `result` |
| `ferrum_shadow_drift_total` | counter | `route`, `kind` |
| `ferrum_shadow_halted` | gauge | `route` |
| `ferrum_pool_no_healthy_backend_total`, `ferrum_pool_queue_full_total`, `ferrum_pool_queue_timeout_total` | counter | `pool` |
| `ferrum_pool_queue_depth`, `ferrum_pool_available_slots` | gauge | `pool` |
| `ferrum_connections_active`, `ferrum_connections_total` | gauge, counter | |
| `ferrum_http3_connections_total`, `ferrum_http3_requests_total` | counter | |
| `ferrum_h2_connect_websockets_total`, `ferrum_proxy_protocol_errors_total` | counter | |
| `ferrum_compressed_responses_total` | counter | `encoding`: `zstd`, `br`, `gzip` |
| `ferrum_cache_requests_total`, `ferrum_cache_evictions_total` | counter | `outcome`: `hit`, `miss`, `bypass`, `revalidated` |
| `ferrum_cache_entries`, `ferrum_cache_used_bytes` | gauge | |
| `ferrum_grpc_responses_total` | counter | `code` (`0`..`16`) |
| `ferrum_pool_discovery_refreshes_total` | counter | `pool`, `result` |
| `ferrum_jwks_refreshes_total` | counter | `route`, `result` |
| `ferrum_otel_spans_total`, `ferrum_otel_export_errors_total` | counter | `state`: `queued`, `exported`, `dropped` |
| `ferrum_tls_handshake_failures_total` | counter | |
| `ferrum_upgrades_total`, `ferrum_upgrades_active` | counter, gauge | |
| `ferrum_config_generation`, `ferrum_config_reloads_total` | gauge, counter | `result` |
| `ferrum_access_log_dropped_total`, `ferrum_rate_limit_table_full_total` | counter | |
| `ferrum_draining`, `ferrum_build_info` | gauge | `version` |
| `process_resident_memory_bytes`, `process_open_fds` | gauge | Linux only |

Alerting rules covering error ratio, latency, empty pools, open circuits, budget exhaustion,
shedding, failed reloads and dropped log lines are in
[`deploy/prometheus/alerts.yaml`](../deploy/prometheus/alerts.yaml).

## Access log

One JSON object per request on stdout:

```json
{"ts":"2026-12-13T03:14:15.926Z","type":"access","request_id":"4bf92f3577b34da6a3ce929d0e0e4736",
 "trace_id":"4bf92f3577b34da6a3ce929d0e0e4736","span_id":"00f067aa0ba902b7","client":"10.0.0.7",
 "method":"GET","path":"/v1/users","route":"api","upstream":"http://10.0.1.10:8080","status":200,
 "attempts":1,"duration_ms":1.234,"upstream_ms":1.101,"bytes":512}
```

`status` 499 means the client disconnected before a response existed. `attempts` above 1 means
the request was retried. If stdout cannot keep up, lines are dropped (never blocking requests)
and counted in `ferrum_access_log_dropped_total`. Queued lines are flushed on shutdown.

## Profiling

Build with the `profiling` feature and set `FERRUM_PROFILE` to a path prefix; on shutdown the
process writes `<prefix>.svg` (flamegraph) and `<prefix>.folded` (collapsed stacks). Sampling uses
SIGPROF, so it works where `perf` is not permitted.

```bash
cargo build --release --features profiling
FERRUM_PROFILE=/tmp/ferrum target/release/ferrum --config proxy.toml
```

## Troubleshooting

| symptom | look at |
|---|---|
| 503 `proxy overloaded` | `ferrum_rejected_total{reason="global_overload"}`; raise `max_concurrent_requests` or add instances |
| 503 `upstream pool saturated` | `ferrum_pool_queue_full_total`, `ferrum_pool_queue_timeout_total`; the pool limit is doing its job |
| 503 `no healthy upstream` | `/_proxy/status`; `ferrum_backend_up` and `ferrum_backend_breaker_state` per backend |
| 502 / 504 | `ferrum_backend_requests_total{outcome}`: connect errors, resets or timeouts per backend |
| a backend never gets traffic after a reload | it failed its first probe; check `health_check_path` |
| reload had no effect | `ferrum_config_reloads_total{result="failure"}` and the warning in the log |
