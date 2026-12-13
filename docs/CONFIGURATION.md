# Configuration reference

The configuration file is TOML. Unknown keys are rejected at every level, so a typo fails
validation instead of being ignored. Validate a file without starting the proxy:

```bash
http-reverse-proxy --check --config proxy.toml
```

Examples: [`proxy.example.toml`](../proxy.example.toml) (one pool, the compatibility form) and
[`examples/multi-pool.toml`](../examples/multi-pool.toml) (pools, routes, TLS upstreams, rate
limits).

## Process settings (top level only)

| key | default | reloadable | meaning |
|---|---|---|---|
| `listen` | required | no | data-plane address |
| `admin_listen` | `127.0.0.1:9090` | no | admin plane (metrics, probes, status, reload); keep it private |
| `max_concurrent_requests` | `10000` | yes | in-flight limit; excess gets 503 + `Retry-After: 1` |
| `max_connections` | `65536` | no | open downstream connections; the accept loop pauses at the limit |
| `trust_forwarded_headers` | `false` | yes | append to client `X-Forwarded-*` instead of replacing them |
| `access_log` | `true` | yes | one JSON line per request on stdout |
| `http2` | `true` | no | accept h2c (prior knowledge) and h2 over TLS (ALPN) |
| `http2_max_concurrent_streams` | `256` | no | per HTTP/2 connection |
| `http3` | `false` | no | enable HTTP/3 over QUIC on the UDP port of `listen` (requires `[tls]`) |
| `proxy_protocol` | `false` | no | parse HAProxy PROXY protocol v1/v2 headers before TLS/HTTP |
| `admin_bearer_token` | none | yes | require `Authorization: Bearer <token>` on the admin plane |
| `admin_public_probes` | `true` | yes | keep `/_proxy/live` and `/_proxy/ready` accessible without `admin_bearer_token` |
| `ip_allow` | `[]` | yes | global IP/CIDR allowlist (`10.0.0.0/8`, `127.0.0.1/32`) |
| `ip_deny` | `[]` | yes | global IP/CIDR denylist, evaluated before `ip_allow` |
| `max_request_body_bytes` | unlimited | yes | maximum request body size in bytes (`413 Payload Too Large` on exceed) |
| `header_read_timeout_ms` | `10000` | no | time to receive complete request headers |
| `shutdown_delay_ms` | `0` | no | serve while reporting not-ready after SIGTERM |
| `shutdown_grace_period_ms` | `30000` | no | time allowed for in-flight requests to finish |

### `[tls]` (downstream TLS)

| key | meaning |
|---|---|
| `cert_file` | PEM certificate chain |
| `key_file` | PEM private key (PKCS#8, PKCS#1 or SEC1) |
| `client_ca_file` | optional; when set, clients must present a certificate signed by this CA |

When `[tls]` is present the data listener accepts only TLS. Certificate files are re-read on
reload and apply to new connections.

### `[telemetry]` (OTLP/HTTP trace export)

| key | default | meaning |
|---|---|---|
| `otlp_endpoint` | none | OTLP/HTTP JSON endpoint (`http(s)://host:4318` or full `/v1/traces` path) |
| `service_name` | `http-reverse-proxy` | OpenTelemetry `service.name` resource attribute |
| `sample_rate` | `1.0` | head sampling probability in `[0.0, 1.0]` |
| `batch_size` | `128` | max spans per batch export request |
| `flush_interval_ms` | `1000` | periodic batch flush interval |
| `max_queue_size` | `4096` | bounded in-memory queue (drops cleanly rather than blocking traffic) |

### `[compression]` (global default & `[routes.compression]` override)

| key | default | meaning |
|---|---|---|
| `enabled` | `false` | enable streaming `zstd`, `br`, and `gzip` response compression |
| `min_bytes` | `1024` | skip compression when known `Content-Length` is below threshold |
| `level` | `default` | `fastest`, `default`, or `best` |

### `[cache]` (16-shard bounded response cache)

| key | default | meaning |
|---|---|---|
| `enabled` | `false` | enable canonical response caching for `GET`/`HEAD` |
| `max_bytes` | `67108864` | total memory bound across all 16 shards (64 MiB) |
| `max_entry_bytes` | `1048576` | max cacheable response body size (1 MiB) |
| `default_ttl_secs` | `0` | fallback TTL when response lacks `max-age`/`s-maxage` (`0` skips caching) |

## Pools

Pool settings can be written at the top level, where they are defaults for every pool, or inside
a `[[pools]]` entry, where they override the defaults. The effective value is the pool's, else the
top level's, else the built-in default.

```toml
request_timeout_ms = 2000            # default for every pool

[[pools]]
name = "api"
load_balancing = "least_connections"
request_timeout_ms = 500             # this pool only
backends = [{ url = "http://10.0.1.10:8080", weight = 2 }, { url = "http://10.0.1.11:8080" }]
```

A top-level `backends` list is the compatibility form of a pool named `default`. Defining both
top-level `backends` and an explicit pool named `default` is an error.

### Pool-only keys

| key | default | meaning |
|---|---|---|
| `name` | required | letters, digits, `-`, `_` |
| `backends` | required unless `discovery` set | `[{ url = "...", weight = 1 }]`; `http` or `https`, no path or query |
| `discovery` | none | dynamic DNS `a`, `aaaa`, or `srv` service discovery (`{ kind = "srv", target = "..." }`) |
| `max_concurrent_requests` | unlimited | in-flight limit for this pool |
| `queue_size` | `0` | requests that may wait for a slot when the pool is full |
| `queue_timeout_ms` | `100` | longest wait before a queued request is shed |

### Pool settings (top level or per pool)

| key | default | meaning |
|---|---|---|
| `load_balancing` | `round_robin` | `round_robin`, `weighted_round_robin`, `least_connections`, `power_of_two_choices`, `peak_ewma` |
| `ewma_decay_ms` | `10000` | decay window ($\tau$) for `peak_ewma` latency estimation |
| `protocol` | `http1` | `http1`, `http2` (h2c or ALPN h2), or `adaptive` (ALPN `h2`/`http/1.1` over TLS, `http1` over cleartext) |
| `request_timeout_ms` | `5000` | time for the upstream to return response headers once the request body is sent; while a streamed body uploads it bounds the gap between body chunks instead (a stalled upload gets 408 and is not counted against the backend) |
| `connect_timeout_ms` | `min(1000, request_timeout_ms)` | TCP connect timeout |
| `max_idle_connections_per_backend` | `512` | pooled keep-alive connections per backend; `0` disables pooling |
| `idle_connection_timeout_ms` | `30000` | close pooled connections idle this long |
| `health_checks` | `true` | active probing on/off |
| `health_check_path` | `/health` | `GET`; healthy means 2xx with a complete body |
| `health_check_interval_ms` | `2000` | |
| `health_check_timeout_ms` | `min(1000, interval)` | per probe |
| `healthy_threshold` | `1` | consecutive successes to mark a backend up |
| `unhealthy_threshold` | `2` | consecutive failures to mark it down |
| `passive_failure_threshold` | `3` | consecutive failed requests that open the circuit; `0` disables |
| `circuit_breaker_cooldown_ms` | `10000` | time open before a trial request |
| `circuit_breaker_max_cooldown_ms` | `60000` | cap for the doubling cooldown after failed trials |
| `half_open_requests` | `1` | trial requests admitted while half-open; that many successes close it |

### `[retry]` / `[pools.retry]`

Merged field by field: a pool's `[pools.retry]` overrides only the keys it sets.

| key | default | meaning |
|---|---|---|
| `attempts` | `2` | total attempts including the first (1 to 5); each on a different backend |
| `on` | `["connect_failure", "reset"]` | also `timeout`, `gateway_error` (502, 503, 504), `grpc_unavailable` (headers-only gRPC status 14) |
| `budget_ratio` | `0.2` | retries allowed as a fraction of original requests |
| `budget_min_per_second` | `10` | retries always allowed per second |
| `backoff_base_ms` | `10` | full-jitter exponential backoff base |
| `backoff_max_ms` | `100` | backoff cap |
| `max_replay_body_bytes` | `65536` | larger or chunked bodies are streamed and never retried |

`connect_failure` is retried for any method (the request was never sent). Everything else is
retried only for idempotent methods.

### `[hedging]` / `[pools.hedging]`

Speculative hedged requests for idempotent requests with replayable bodies, sharing the pool's retry budget.

| key | default | meaning |
|---|---|---|
| `enabled` | `false` | enable hedged requests |
| `delay_ms` | adaptive | fixed trigger delay; when omitted, uses the pool's estimated `quantile` latency |
| `max_attempts` | `2` | maximum parallel legs (1 to 4), each on a different backend |
| `min_delay_ms` | `5` | floor for adaptive hedge delay |
| `max_delay_ms` | `1000` | ceiling for adaptive hedge delay |
| `quantile` | `0.95` | latency quantile used when `delay_ms` is omitted (0.5 to 0.999) |

### `[pools.upstream_tls]`

| key | meaning |
|---|---|
| `ca_file` | PEM CA bundle for upstream certificates; default is the Mozilla root set |
| `client_cert_file`, `client_key_file` | client certificate for mutual TLS; set both or neither |

## Routes

Routes are tried in the order they are written; the first match wins. With no `[[routes]]`, every
request goes to the pool named `default` (or the only pool).

| key | default | meaning |
|---|---|---|
| `name` | `route-<index>` | label for metrics and logs; must be unique |
| `pool` | `default` | target pool |
| `host` | any | `api.example.com` or `*.example.com` (one or more labels); no port |
| `path_prefix` | any | segment-aware: `/api` matches `/api` and `/api/x`, not `/apix` |
| `headers` | none | `{ "x-canary" = "1" }`; all must match exactly |
| `strip_prefix` | `false` | remove the matched prefix before forwarding |
| `prefix_rewrite` | none | replace the matched prefix, e.g. `/v2` to `/api` |
| `timeout_ms` | pool's | overrides `request_timeout_ms` |
| `preserve_host` | `false` | forward the client's host (the request target's authority, else the Host header) instead of the backend authority; requires `protocol = "http1"` |
| `rate_limit` | none | `{ requests_per_second = 100.0, burst = 200, key = "client_ip" }` |
| `shadow` | none | asynchronous traffic mirroring with autonomous canary drift halting |
| `ip_allow`, `ip_deny` | `[]` | per-route IP/CIDR allowlist and denylist |
| `jwt` | none | JWT verification (`HS*`/`RS*`/`ES*`, local key or dynamic `jwks_url` with `jwks_refresh_secs`/`jwks_ca_file`) and `claims_to_headers` forwarding |
| `cors` | none | CORS `OPTIONS` preflight handling and response headers |
| `request_headers`, `response_headers` | none | header `set`, `add`, and `remove` mutations |
| `compression` | global's | override `{ enabled, min_bytes, level }` per route |
| `cache` | global's | override `{ enabled, default_ttl_secs }` per route |
| `max_request_body_bytes` | global's | override maximum allowed request body size in bytes (`413`) |

### `[routes.shadow]`

| key | default | meaning |
|---|---|---|
| `pool` | required | target shadow pool (must differ from route's primary pool) |
| `sample_rate` | `0.05` | fraction of matching requests mirrored `(0.0, 1.0]` |
| `methods` | `["GET", "HEAD", "OPTIONS"]` | HTTP methods eligible for mirroring |
| `max_inflight` | `256` | concurrent shadow request bound; excess mirrors are dropped |
| `timeout_ms` | pool's | timeout for mirrored requests |
| `max_body_bytes` | `65536` | maximum replayable body size mirrored |
| `auto_halt_min_samples` | `50` | minimum comparisons before auto-halt can trip (`0` disables) |
| `auto_halt_5xx_delta` | `0.02` | halt when shadow 5xx rate exceeds primary 5xx rate by this delta |
| `auto_halt_latency_ratio` | `3.0` | halt when shadow average latency exceeds `primary_avg * ratio` |

Rate-limit keys: `client_ip` (the right-most entry of the last `X-Forwarded-For` line when
forwarded headers are trusted, else the TCP peer), `route` (one bucket for the route), or `header:<name>` (for example
`header:x-api-key`; requests without the header share one bucket). `burst` defaults to one second
of traffic.

## Headers the proxy sets

| header | upstream request | response |
|---|---|---|
| `Host` | backend authority (or the client's with `preserve_host`) | |
| `X-Forwarded-For` | client address (appended to all existing lines when trusted) | |
| `X-Forwarded-Proto`, `X-Forwarded-Host` | `http`/`https` and the original Host | |
| `X-Request-Id` | the client's if valid, else the trace id | echoed |
| `traceparent` | same trace, the proxy's span as parent | |

Hop-by-hop headers (`Connection` and every header it names, `Keep-Alive`, `Proxy-*`, `TE` except
`trailers` toward HTTP/2, `Trailer`, `Transfer-Encoding`, `Upgrade`) are removed in both
directions, except that `Upgrade` is carried through for protocol upgrades.
