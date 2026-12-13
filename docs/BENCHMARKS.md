# Benchmarks

Every number on this page was measured with the scripts in [`bench/`](../bench). Raw output of
every run (wrk and wrk2 text, load-generator JSON with per-second timelines) is kept under
[`bench/results/`](../bench/results), and the tables are produced from it by
[`bench/summarize.py`](../bench/summarize.py). Nothing is estimated or hand-copied.

## Setup

| | |
|---|---|
| Machine | laptop, Intel Core i7-12700H (6 P-cores with hyperthreads + 8 E-cores), 61 GB RAM |
| OS | Ubuntu 26.04, Linux 7.0 |
| Network | loopback (`127.0.0.1`) |
| proxy | this repository, release build (`lto = "fat"`, `codegen-units = 1`), glibc allocator unless noted |
| nginx | 1.30.7, built from source |
| bare hyper forwarder | [`bench/tools/src/bin/hyper-forward.rs`](../bench/tools/src/bin/hyper-forward.rs): hyper-util's pooled client and server with no routing, health, retries, limits, metrics or header handling |
| upstream | [`bench-upstream`](../bench/tools/src/bin/bench-upstream.rs): hyper server with configurable payload, service time, worker slots and error injection |
| load generators | wrk 4.2.0 (closed loop), wrk2 (open loop, coordinated-omission corrected), [`bench-load`](../bench/tools/src/bin/bench-load.rs) (open loop with a per-second timeline) |

**Isolation.** The proxy under test is pinned to CPUs 0-3 (two P-cores with their
hyperthreads), upstreams to 4-7, the load generator to 8-11. nginx runs four workers with
`worker_cpu_affinity` on the same four CPUs; the proxy and the bare forwarder use one Tokio worker
per CPU they may run on (four).

**A shared machine.** Other workloads (Kubernetes-in-Docker clusters, other people's
benchmarks) run on this machine. Every measurement first waits until the P-cores have been at
most 20% busy for three consecutive seconds and records how busy they were; contenders are run
back to back within each round so background load hits all of them alike; tables report
medians across rounds with the full range.

**Fairness.**

* nginx is configured the way it would be in production for this workload
  ([`bench/nginx.conf.template`](../bench/nginx.conf.template)): one worker per CPU with
  affinity, `reuseport`, keep-alive to the upstream with a 512-connection idle pool,
  `proxy_max_temp_file_size 0` (otherwise responses larger than its buffers are written to
  temporary files), access log off, and the same forwarding headers the proxy adds
  (`X-Forwarded-For/Proto/Host`, `X-Request-ID`).
* The proxy runs with access logging off for the main comparison; both proxies are also measured
  with a JSON access log on.
* Timeouts match in the failure experiments (1 s for upstream response headers everywhere).
* Each wrk run is preceded by a 2 s warm-up, each wrk2 run by a 5 s warm-up at the same rate.

## Reproducing

```bash
bench/run_all.sh                        # everything (about three hours), then summarize
EXPERIMENTS="failover" bench/run_all.sh # one experiment
ROUNDS=1 PAYLOADS=1024 bench/throughput.sh
python3 bench/summarize.py              # rebuild bench/results/summary.md
```

The scripts assume `wrk` and `wrk2` in `~/tools/bin` and nginx in `~/tools/nginx`; override with
`WRK`, `WRK2` and `NGINX`. CPU sets are `PROXY_CPUS`, `UPSTREAM_CPUS` and `CLIENT_CPUS`.

## Experiments

| script | question |
|---|---|
| `throughput.sh` | requests/s at saturation and latency at a fixed rate, for direct, bare hyper, the proxy and nginx, at 64 B to 256 KiB |
| `failover.sh` | what clients see when one of three backends crashes, hangs or returns 500s for 15 s under 5,000 req/s |
| `balancing.sh` | latency per load-balancing policy when one backend is four times slower than the others |
| `overload.sh` | goodput and latency when offered load is 1.5x the upstream's capacity |
| `reload.sh` | failed requests and latency while the configuration reloads four times a second under 10,000 req/s |
| `pooling.sh` | latency and upstream connection churn with and without connection pooling |
| `soak.sh` | memory and descriptors over 20 minutes at 10,000 req/s |

## Findings

All numbers below are medians of 3 to 5 rounds; the full tables (with ranges) follow.

**Throughput and latency.** On the same four CPUs, the proxy serves 70-85% of nginx's requests per
second for 64 B to 16 KiB responses and 2.1x nginx at 256 KiB (23,361 vs 11,072 req/s; nginx
copies large responses through its proxy buffers, the proxy streams them). It runs within 3-10% of
the bare hyper forwarder, which has none of the proxy's routing, health, breaker, retry, limit or
metrics code, so most of the remaining gap to nginx is the HTTP stack rather than the features.
It uses about a quarter of nginx's memory at small payloads (29.8 MiB vs 116.9 MiB resident).
At a fixed 40,000 req/s the added latency is small: p50 1.11 ms vs 1.00 ms for nginx and
0.93 ms direct, p99 2.62 ms vs 2.26 ms; at 16 KiB the proxy's p99.9 is lower than nginx's
(5.11 vs 5.80 ms).

**Access logging** costs the proxy 13% of throughput at 1 KiB (121,564 vs 140,188 req/s) with its
dedicated writer thread. Before that writer existed, formatting lines through `tracing`'s JSON
layer cost about a third (83k vs 126k req/s in a single-round measurement during development).
nginx's buffered access log had no measurable cost.

**Allocator.** mimalloc made no difference to throughput or latency and used 35-47% more memory,
so it stays an opt-in feature.

**Failure injection** (5,000 req/s; one of three backends fails for 15 s):

| fault | no health checks, no breaker, no retries | + active health checks | + passive circuit breaker | The proxy defaults + timeout retries | nginx (defaults) |
|---|---:|---:|---:|---:|---:|
| crash (SIGKILL) | 88.882% | 98.611% | 99.998% | **100% (0 failed)** | 100% (0 failed) |
| hang (SIGSTOP) | 89.065% | 98.414% | 99.772% | **100% (0 failed)** | 100% (0 failed) |
| 500s, health check still passing | 88.881% | 88.880% | 99.995% | **99.996%** | 88.880% |

Each mechanism's contribution is visible: active health checks alone leave seconds of errors
until a probe notices, and cannot see application errors at all; the passive circuit breaker
catches all three faults within a few requests; retries remove the last failures for crashes
and hangs. When a backend answers 500 while passing its health check, the proxy kept 99.996%
success (99.988% during the fault) where nginx with default settings served a third of requests
as errors for the whole 15 s (66.695% during the fault, 88.880% overall). nginx reaches 100%
there only when configured to retry 500s (`proxy_next_upstream ... http_500`), which the proxy
deliberately does not do: it retries 502/503/504 only, and relies on the breaker for 500s. In
the hang scenario a few requests wait out the 1 s timeout before being retried, which shows in
p99.9 (264 ms for the proxy, 254 ms for nginx).

**Load balancing with one slow backend** (two fast backends, one about four times slower): at 3,600
req/s round robin overloads the slow backend and its p99 reaches 404 ms (nginx round robin:
407 ms). Least connections keeps p99 at 16.9 ms (96% lower) by sending the slow backend 4.0% of
requests instead of a third; power of two choices (17.1 ms) and weighted round robin with weights
matched to capacity (18.3 ms) do nearly as well. nginx `least_conn` reached 18.8 ms while
sending the slow backend 15.9%: it ran without a shared `zone`, so each of its four workers
balanced on its own connection counts, whereas the proxy shares counts across threads. nginx with
`zone` was not measured.

**Overload** (offered 1.5x what the upstream can serve): goodput is the same either way (about
5,600-5,700 req/s, the upstream's real capacity), but without admission control the backlog grows
for the whole run and every request waits: p50 10.1 s and p99 20.1 s, for the proxy without limits
and for nginx alike. With a pool limit matching the upstream's 64 worker slots and a 20 ms queue,
The proxy answers the excess 41.5% immediately with 503 and `Retry-After`, and admitted requests
keep a 25.0 ms p99.

**Reload under load**: 157 configuration reloads (alternating policy, weights and routes) in 40 s
at 10,000 req/s, with 0 failed requests out of 400,000 and the same p99 as without reloads
(4.44 vs 4.52 ms).

**Connection pooling** at 1,000 req/s: with pooling the proxy opened 5 upstream connections for
15,000 requests, without it 15,010. On loopback a new connection costs little (p50 0.87 vs
0.80 ms, p99 1.99 vs 1.74 ms); across a real network, and especially with TLS, the difference
is larger. nginx behaves the same (18 vs 15,001 connections).

**Soak**: 12,000,000 requests over 20 minutes at 10,000 req/s with access logging and a rate
limiter on, 100% success, p99 6.55 ms. Resident memory rose with the number of open connections
early in the run and then held at 27.0 MiB (+0.05 MiB over the last five minutes). After the run
there were 0 requests in flight, 0 connections open and 0 dropped access-log lines.

**Not measured**: TLS termination cost, HTTP/2, many-core scaling beyond four CPUs, and
real-network latency. The machine is shared and runs other workloads; every measurement waited for
it to be quiet, but treat differences under about 5% as noise.

## Full results

### Throughput (wrk, 256 connections, closed loop)

#### 64 B responses

| contender | req/s | range | % of nginx | proxy CPU per request | proxy RSS | rounds |
|---|---:|---:|---:|---:|---:|---:|
| direct | 467,756 | 387,347-492,040 | 216% |  |  | 5 |
| hyper-forward | 164,555 | 102,424-187,261 | 76% | 23.7 us | 19.3 MiB | 5 |
| The proxy | 152,656 | 131,761-160,027 | 70% | 26.0 us | 29.3 MiB | 5 |
| proxy-mimalloc | 153,091 | 132,184-153,688 | 71% | 25.9 us | 42.9 MiB | 5 |
| nginx | 216,917 | 193,706-217,456 |  | 18.3 us | 116.9 MiB | 5 |

#### 1,024 B responses

| contender | req/s | range | % of nginx | proxy CPU per request | proxy RSS | rounds |
|---|---:|---:|---:|---:|---:|---:|
| direct | 432,787 | 338,604-462,438 | 225% |  |  | 5 |
| hyper-forward | 153,524 | 130,896-170,732 | 80% | 25.5 us | 19.4 MiB | 5 |
| The proxy | 140,188 | 103,103-141,984 | 73% | 28.1 us | 29.8 MiB | 5 |
| proxy-mimalloc | 138,155 | 115,226-150,715 | 72% | 28.6 us | 42.1 MiB | 5 |
| nginx | 192,008 | 176,399-210,868 |  | 19.7 us | 116.9 MiB | 5 |
| proxy-access-log | 121,564 | 109,078-124,661 | 63% | 30.1 us | 32.0 MiB | 5 |
| nginx-access-log | 201,925 | 189,654-208,235 | 105% | 19.1 us | 116.6 MiB | 5 |

#### 16,384 B responses

| contender | req/s | range | % of nginx | proxy CPU per request | proxy RSS | rounds |
|---|---:|---:|---:|---:|---:|---:|
| direct | 322,769 | 284,687-374,847 | 243% |  |  | 5 |
| hyper-forward | 125,220 | 118,863-134,486 | 94% | 31.5 us | 29.4 MiB | 5 |
| The proxy | 112,434 | 107,309-120,214 | 85% | 35.2 us | 39.4 MiB | 5 |
| proxy-mimalloc | 108,731 | 70,699-118,632 | 82% | 35.6 us | 53.0 MiB | 5 |
| nginx | 132,833 | 126,853-150,304 |  | 28.9 us | 117.0 MiB | 5 |

#### 262,144 B responses

| contender | req/s | range | % of nginx | proxy CPU per request | proxy RSS | rounds |
|---|---:|---:|---:|---:|---:|---:|
| direct | 53,088 | 44,590-59,353 | 479% |  |  | 5 |
| hyper-forward | 23,951 | 19,734-25,502 | 216% | 165.9 us | 109.2 MiB | 5 |
| The proxy | 23,361 | 22,780-24,371 | 211% | 168.8 us | 123.2 MiB | 5 |
| proxy-mimalloc | 22,916 | 21,739-24,484 | 207% | 173.0 us | 180.8 MiB | 5 |
| nginx | 11,072 | 10,883-12,300 |  | 358.2 us | 120.6 MiB | 5 |

### Latency at a fixed 40,000 req/s (wrk2, coordinated-omission corrected)

#### 1,024 B responses

| contender | p50 | p90 | p99 | p99.9 | p99.99 | rounds |
|---|---:|---:|---:|---:|---:|---:|
| direct | 0.93 ms | 1.54 ms | 2.02 ms | 2.69 ms | 3.78 ms | 5 |
| hyper-forward | 1.08 ms | 1.76 ms | 2.63 ms | 5.75 ms | 7.09 ms | 5 |
| The proxy | 1.11 ms | 1.82 ms | 2.62 ms | 4.51 ms | 6.35 ms | 5 |
| proxy-mimalloc | 1.06 ms | 1.77 ms | 2.47 ms | 4.21 ms | 6.53 ms | 5 |
| nginx | 1.00 ms | 1.67 ms | 2.26 ms | 3.62 ms | 4.97 ms | 5 |

#### 16,384 B responses

| contender | p50 | p90 | p99 | p99.9 | p99.99 | rounds |
|---|---:|---:|---:|---:|---:|---:|
| direct | 0.93 ms | 1.53 ms | 2.02 ms | 3.13 ms | 4.93 ms | 5 |
| hyper-forward | 1.10 ms | 1.84 ms | 3.35 ms | 6.04 ms | 8.68 ms | 5 |
| The proxy | 1.14 ms | 1.91 ms | 2.87 ms | 5.11 ms | 6.51 ms | 5 |
| proxy-mimalloc | 1.15 ms | 1.92 ms | 2.91 ms | 5.99 ms | 8.30 ms | 5 |
| nginx | 1.01 ms | 1.68 ms | 2.53 ms | 5.80 ms | 8.24 ms | 5 |

### Failure injection (5,000 req/s, one of three backends fails from t=15 s to t=30 s)

#### crash

| contender | success (whole run) | success (fault window) | failed requests | seconds below 99% | p99 (ok) | p99.9 (ok) | rounds |
|---|---:|---:|---:|---:|---:|---:|---:|
| naive | 88.882% | 66.667% | 25,015 | 15 | 4.33 ms | 5.80 ms | 3 |
| health | 98.611% | 95.837% | 3,125 | 2 | 4.28 ms | 5.73 ms | 3 |
| health-breaker | 99.998% | 99.996% | 5 | 0 | 4.25 ms | 5.76 ms | 3 |
| full | 100.000% | 100.000% | 0 | 0 | 4.34 ms | 5.81 ms | 3 |
| nginx | 100.000% | 100.000% | 0 | 0 | 4.19 ms | 5.64 ms | 3 |
| nginx-tuned | 100.000% | 100.000% | 0 | 0 | 4.14 ms | 5.64 ms | 3 |

#### hang

| contender | success (whole run) | success (fault window) | failed requests | seconds below 99% | p99 (ok) | p99.9 (ok) | rounds |
|---|---:|---:|---:|---:|---:|---:|---:|
| naive | 89.065% | 67.200% | 24,604 | 15 | 58.11 ms | 153.60 ms | 3 |
| health | 98.414% | 95.245% | 3,568 | 3 | 45.18 ms | 100.73 ms | 3 |
| health-breaker | 99.772% | 99.319% | 512 | 1 | 4.38 ms | 16.54 ms | 3 |
| full | 100.000% | 100.000% | 0 | 0 | 4.54 ms | 264.19 ms | 3 |
| nginx | 100.000% | 100.000% | 0 | 0 | 4.33 ms | 253.82 ms | 3 |
| nginx-tuned | 100.000% | 100.000% | 0 | 0 | 4.38 ms | 253.95 ms | 3 |

#### errors

| contender | success (whole run) | success (fault window) | failed requests | seconds below 99% | p99 (ok) | p99.9 (ok) | rounds |
|---|---:|---:|---:|---:|---:|---:|---:|
| naive | 88.881% | 66.684% | 25,018 | 15 | 4.36 ms | 5.89 ms | 3 |
| health | 88.880% | 66.677% | 25,021 | 15 | 4.21 ms | 5.83 ms | 3 |
| health-breaker | 99.995% | 99.985% | 11 | 0 | 4.28 ms | 5.79 ms | 3 |
| full | 99.996% | 99.988% | 9 | 0 | 4.32 ms | 5.70 ms | 3 |
| nginx | 88.880% | 66.695% | 25,020 | 15 | 4.15 ms | 5.60 ms | 3 |
| nginx-tuned | 100.000% | 100.000% | 0 | 0 | 4.12 ms | 5.53 ms | 3 |

### Load balancing with one slow backend (two ~5,300 req/s backends, one ~1,280 req/s)

#### 2,700 req/s offered

| policy | p50 | p99 | p99.9 | success | share sent to the slow backend | rounds |
|---|---:|---:|---:|---:|---:|---:|
| round_robin | 5.46 ms | 19.26 ms | 20.14 ms | 100.00% | 33.3% | 3 |
| weighted_round_robin | 4.91 ms | 18.37 ms | 19.66 ms | 100.00% | 9.1% | 3 |
| least_connections | 4.92 ms | 17.34 ms | 19.39 ms | 100.00% | 5.0% | 3 |
| power_of_two_choices | 4.91 ms | 17.42 ms | 19.47 ms | 100.00% | 5.1% | 3 |
| nginx | 5.39 ms | 19.20 ms | 20.06 ms | 100.00% | 33.3% | 3 |
| nginx-least-conn | 5.03 ms | 18.77 ms | 19.81 ms | 100.00% | 16.3% | 3 |

#### 3,600 req/s offered

| policy | p50 | p99 | p99.9 | success | share sent to the slow backend | rounds |
|---|---:|---:|---:|---:|---:|---:|
| round_robin | 5.49 ms | 403.97 ms | 414.98 ms | 100.00% | 33.3% | 3 |
| weighted_round_robin | 4.96 ms | 18.32 ms | 19.61 ms | 100.00% | 9.1% | 3 |
| least_connections | 4.90 ms | 16.86 ms | 19.38 ms | 100.00% | 4.0% | 3 |
| power_of_two_choices | 4.88 ms | 17.09 ms | 19.42 ms | 100.00% | 4.2% | 3 |
| nginx | 5.44 ms | 407.04 ms | 417.79 ms | 100.00% | 33.3% | 3 |
| nginx-least-conn | 5.02 ms | 18.77 ms | 19.82 ms | 100.00% | 15.9% | 3 |

### Overload (offered 1.5x the upstream's capacity)

Latency is measured from when each request was scheduled, so time spent waiting in a backlog counts.

| contender | goodput (2xx/s of wall time) | p50 (ok) | p99 (ok) | shed (503) | timeouts | rounds |
|---|---:|---:|---:|---:|---:|---:|
| proxy-unbounded | 5,729 | 10141.69 ms | 20070.40 ms | 0.0% | 0.0% | 3 |
| proxy-shed | 5,611 | 22.50 ms | 25.04 ms | 41.5% | 0.0% | 3 |
| nginx | 5,726 | 10158.08 ms | 20103.17 ms | 0.0% | 0.0% | 3 |

### Reload under load (10,000 req/s, SIGHUP every 250 ms)

| mode | requests | failed | success | p99 | p99.9 | reloads applied | rounds |
|---|---:|---:|---:|---:|---:|---:|---:|
| steady | 400,000 | 0 | 100.000% | 4.52 ms | 5.98 ms | 0 | 3 |
| reloading | 400,000 | 0 | 100.000% | 4.44 ms | 6.18 ms | 157 | 3 |

### Upstream connection pooling (1,000 req/s)

| contender | p50 | p99 | upstream TCP connections opened | rounds |
|---|---:|---:|---:|---:|
| proxy-pooled | 0.80 ms | 1.74 ms | 5 | 3 |
| proxy-no-pool | 0.87 ms | 1.99 ms | 15,010 | 3 |
| nginx-keepalive | 0.76 ms | 1.59 ms | 18 | 3 |
| nginx-no-keepalive | 0.93 ms | 2.02 ms | 15,001 | 3 |

### Soak (20 minutes at 10,000 req/s, access log on, rate limiter on)

* requests: 12,000,000, success 100.0000%, p99 6.55 ms
* proxy RSS: 15.9 MiB at start, 26.1 MiB at half time, 27.0 MiB at three quarters, 27.0 MiB at the end (+0.05 MiB over the last quarter); samples in soak/samples.csv
* open file descriptors: at most 358
* after the run: 0 requests in flight, 0 connections open, 0 access-log lines dropped

