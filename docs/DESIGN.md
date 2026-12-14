# Design

Ferrum Edge is an HTTP reverse proxy built on Tokio, hyper 1 and rustls. This document explains
how a request moves through it, why each mechanism works the way it does, and what was changed
after profiling.

## Request path

```mermaid
flowchart LR
    C[client] -->|TCP / TLS, h1 or h2| A[accept loop<br/>max_connections]
    A --> H[hyper connection task]
    H --> G{global admission<br/>max_concurrent_requests}
    G -->|full| R503[503 + Retry-After]
    G --> RT{route match<br/>host, path prefix, headers}
    RT -->|none| R404[404]
    RT --> RL{rate limit<br/>GCRA}
    RL -->|over| R429[429 + Retry-After]
    RL --> PQ{pool limit<br/>bounded FIFO queue}
    PQ -->|queue full / timed out| R503b[503]
    PQ --> LB[balancer<br/>healthy, circuit admits, untried]
    LB --> UP[pooled upstream client]
    UP -->|failure, retryable, budget left| LB
    UP -->|response| S[streamed back with backpressure]
```

Every stage that can refuse a request does so with a specific status and a counter
(`ferrum_rejected_total{reason}`), so an operator can tell overload, rate limiting, routing and
backend failures apart from the metrics alone.

The upstream timeout bounds the wait for response headers after the request body has been sent.
While a streamed body is still uploading, the client sets the pace: that phase is bounded by the
same value applied as an idle timeout between body chunks, and a slow, stalled or broken upload
is answered 408 or 400 without being counted against the backend's circuit.

Routing, `X-Forwarded-Host` and `preserve_host` all use the request target's authority when
present (absolute-form and HTTP/2 requests) and the Host header otherwise, so the host a route
matched is the host the upstream sees.

The response body is wrapped in an `Exchange` object that owns the request's admission slot,
pool permit and backend in-flight count. They are released when the last byte is written or the
client disconnects, not when headers are sent, so long streaming responses are accounted for
correctly. The `Exchange` records the route's status class and latency and writes the access-log
line when it is dropped; a client that goes away before a response exists is recorded as 499.

## Configuration snapshots and reload

The running configuration is an immutable `Snapshot`: routes, pools, members and settings. It is
published through an `ArcSwap`, and each request loads it once and keeps it for its lifetime, so
a request never sees half of an old configuration and half of a new one.

Configuration and runtime state are separate types. State that must survive a reload lives in
reference-counted objects that a new snapshot adopts:

| state | identity | survives reload |
|---|---|---|
| health, breaker, in-flight count, outcome counters, latency histogram | pool name + normalized backend URL | yes |
| warm upstream connection pool | pool name, if its transport settings are unchanged | yes |
| round-robin position, retry budget, pool counters | pool name | yes |
| route counters and histogram | route name | yes |
| rate-limit buckets | route name, if the limit is unchanged | yes |
| pool concurrency limiter | pool name, if its limits are unchanged | yes |

URLs are normalized before comparison (lowercase scheme and host, default port removed, trailing
slash removed), so `HTTP://Api:80/` and `http://api` are the same backend. The same URL in two
pools has independent state.

A reload (SIGHUP or `POST /_proxy/reload`) validates the whole file first. Newly added backends
are probed once before the snapshot that contains them is published, so a backend that is not up
yet never receives traffic on faith. Settings that cannot change without rebinding sockets
(`listen`, `admin_listen`, enabling or disabling TLS, connection limits, HTTP/2, shutdown
timing) are rejected with a clear error instead of being silently ignored. On any error the old
snapshot keeps serving and `ferrum_config_reloads_total{result="failure"}` increments.
Certificates are re-read on every reload and apply to new connections.

## Circuit breaker

```mermaid
stateDiagram-v2
    [*] --> Closed
    Closed --> Open: failure_threshold consecutive failures
    Open --> HalfOpen: cooldown elapsed (next request)
    HalfOpen --> Closed: half_open_requests probes succeed
    HalfOpen --> Open: any probe fails (cooldown doubles, up to max)
```

Failures are transport errors, timeouts and 5xx responses. The closed state, which carries nearly
all traffic, costs one atomic load per request. Open and half-open transitions take a per-backend
mutex, which is only touched while that backend is failing.

State and a generation counter share one atomic word, and every transition increments the
generation. Each admitted request carries the generation it was admitted under and its outcome
is ignored if the generation has moved on. This closes two races that a plain
"consecutive failures plus deadline" breaker has:

* a slow request admitted before the circuit opened finishes successfully afterwards and closes
  the circuit, letting full traffic back onto a broken backend (the previous implementation had
  this bug: any success reset the open deadline);
* a stale failure arrives after the backend recovered and re-opens the circuit.

Half-open probes are counted, and a probe that is abandoned (the client disconnected) returns its
slot instead of leaking it. Repeated failed recoveries back off exponentially
(`circuit_breaker_cooldown_ms` doubling up to `circuit_breaker_max_cooldown_ms`).

Active health checks are deliberately independent: a backend that answers `/health` but fails
real requests keeps its circuit open until real trial requests succeed.

## Retries

Retries hide individual backend failures from clients, and can also turn a partial outage into a
full one when every client multiplies its load. Three rules keep them on the right side of that
line:

1. **Only safe failures are retried.** A connect failure means the request was never sent, so it
   is retried for any method. Resets, timeouts and 502/503/504 are retried only for idempotent
   methods (RFC 9110: GET, HEAD, OPTIONS, TRACE, PUT, DELETE), and only if enabled in
   `retry.on`.
2. **A retry budget caps the extra load.** Each original request credits `budget_ratio` of a
   retry (20% by default) and the budget also refills at `budget_min_per_second` so low-volume
   pools can retry at all. When the budget is empty the original failure is returned and
   `ferrum_pool_retry_budget_exhausted_total` increments. During a full outage, retries therefore
   add at most 20% load instead of doubling it.
3. **Retries go elsewhere, and only when they can.** The next backend is chosen before the
   failed attempt is given up: only if an untried, available backend exists is a retry taken from
   the budget (and counted), and only then is an upstream 5xx response discarded. With nowhere to
   retry, for example a pool of one, the client gets the upstream's own error response. Retries
   wait a full-jitter exponential backoff.

Bodies are only retried if they can be replayed: a request body with a `Content-Length` up to
`max_replay_body_bytes` (64 KiB by default) is buffered; anything larger or chunked is streamed
with backpressure and gets exactly one attempt.

## Load balancing

| policy | how it picks | cost |
|---|---|---|
| `round_robin` | atomic sequence modulo the eligible members | one atomic add |
| `weighted_round_robin` | the sequence mapped over eligible members' weights; exact over every cycle | one atomic add |
| `least_connections` | lowest in-flight count divided by weight; the scan starts at a rotating offset so ties (every idle backend) spread out | one atomic add + one load per member |
| `power_of_two_choices` | two random eligible members, take the less loaded | two loads |
| `peak_ewma` | two random eligible members, lowest `ewma_latency * (inflight + 1) / weight` | two loads + two EWMA predicts |

Eligible means actively healthy, circuit admits traffic, and not already tried by this request.
The previous least-connections implementation always returned the first member on ties, so at
low load all traffic went to one backend.

## Admission control

* **Global**: `max_concurrent_requests`, one atomic in-flight counter. Excess requests are
  rejected immediately with 503 and `Retry-After: 1`. Nothing queues without bound.
* **Per pool**: `max_concurrent_requests` with `queue_size` waiters for at most
  `queue_timeout_ms`, served first in, first out. Set it to the upstream's real capacity and
  overload is shed at the proxy while admitted requests keep their latency (see
  [BENCHMARKS.md](BENCHMARKS.md), overload).
* **Rate limits**: GCRA (equivalent to a token bucket of `burst` refilled at
  `requests_per_second`) keyed by client IP, a header such as an API key, or the whole route. The
  route-wide limiter is one compare-and-swap; keyed limiters use a 64-way sharded map whose idle
  entries are swept every 10 s and which fails open (counted) rather than growing without bound.
* **Connections**: `max_connections` pauses the accept loop instead of accepting and closing.
* **Slow clients**: `header_read_timeout_ms` closes connections that do not finish their request
  headers.

Protocol upgrades (WebSocket) are requests until the `101` is sent. From then on the tunnel holds
its backend's in-flight count, so least connections sees long-lived sockets, but neither the
global admission slot nor the pool permit: those limits bound requests, not open tunnels.

## Health checks

One task per pool probes every member concurrently on each interval, each probe bounded by
`health_check_timeout_ms`, so a hung backend cannot delay the others. A backend goes down after
`unhealthy_threshold` consecutive failures and comes back after `healthy_threshold` successes.
The first probe sets the state directly; all backends are probed once before the first snapshot
is published. A reload restarts the checkers but keeps each pool's schedule, so frequent reloads
cannot postpone probes. Turning checks off makes every backend eligible again regardless of the
state recorded while they were on.

## Shutdown

On SIGTERM or SIGINT:

1. `/_proxy/ready` returns 503 immediately while traffic is still served for
   `shutdown_delay_ms`, giving load balancers (for example Kubernetes endpoints) time to stop
   sending new requests;
2. the data listener closes and every connection is told to finish its in-flight requests (idle
   keep-alive connections close at once);
3. after `shutdown_grace_period_ms`, anything still open, including upgraded tunnels, is closed.

## Observability

* Prometheus text at `/_proxy/metrics` on the admin listener only. Route latency and backend
  time-to-headers are histograms; requests are counted by route and status class, backend
  attempts by outcome, rejections by reason, retries by failure class.
* W3C trace context: a valid incoming `traceparent` is joined, otherwise a new trace starts. The
  proxy forwards a `traceparent` whose parent is its own span and passes `tracestate` through.
  Generated request ids are the trace id, so a request id found in a log is also a trace id.
* JSON access log with request id, trace and span ids, route, upstream, status, attempts, total
  and upstream latency and bytes. The query string is never logged.

## Performance engineering

The first version of this rewrite reached 60% of nginx's throughput on the same CPUs. A profile
under load (pprof with SIGPROF sampling; `perf` is not permitted on the benchmark machine) showed
about 22% of CPU time in atomic increments and decrements on memory every core shared. The
fixes, in order of effect:

* **One reference count per request.** A request used to clone about ten `Arc`s (snapshot,
  route, pool, three copies of the backend, the shared state, the global semaphore). Every clone
  and drop is an atomic read-modify-write on a cache line all four cores touch. Now the request
  holds its snapshot and borrows everything else from it.
* **Per-thread metric shards.** Counters and histograms are split into 16 cache-line-padded
  shards; a thread always writes its own and scrapes add them up.
* **No refcounts on backend strings.** The upstream authority is cloned into every request's URI
  and Host header. It is now an interned `&'static str`, so those clones are free.
* **An atomic counter for admission** instead of a Tokio semaphore (which cost an `Arc` clone, a
  CAS loop and an `Arc` drop per request).
* **Probabilistic retry-budget deposits**: a whole retry with probability `budget_ratio` rather
  than a fraction on every request, so the shared counter is written on one request in five.
* **Plain connector for plain HTTP**: hyper-util's pool clones the connector for every request,
  and the TLS connector holds three more `Arc`s.
* **Access log off the hot path**: formatting a line through `tracing`'s JSON layer cost 16 us
  of CPU per request. Lines are now formatted by hand and written by a dedicated thread through
  a bounded channel that drops and counts lines rather than blocking requests.

An ablation also measured the two per-request timers (upstream timeout and hyper's header-read
timeout) at about 10% of throughput. Both stay: they are what bounds slow upstreams and slow
clients.

What remains is mostly the HTTP stack: the bare hyper forwarder in the benchmarks (no features at
all) is the floor for any proxy built on hyper-util's pooled client, which hands every request to
a separate connection task over channels. Closing that gap would mean replacing the client
connection pool, which is listed under future work.

## Limitations and future work

* No OTLP exporter: spans are identified in the access log and propagated, not exported.
* No HTTP/3, and no WebSocket over HTTP/2 (RFC 8441); upgrades need an HTTP/1.1 or `adaptive` upstream pool.
* Retries and hedging are configured per pool, not per route, and never cover streamed bodies.
