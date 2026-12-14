//! Admin plane: liveness, readiness, Prometheus metrics, status and reload.
//!
//! Served only on `admin_listen`. Identical paths on the data listener are proxied like any other
//! request, so the admin surface is never exposed by accident.

use std::{
    fmt::Write as _,
    sync::{Arc, atomic::Ordering},
};

use http::{
    Method, Request, Response, StatusCode,
    header::{CONTENT_TYPE, WWW_AUTHENTICATE},
};
use hyper::body::Incoming;
use serde_json::json;

use crate::{
    body::{ProxyBody, full},
    compress::Encoding,
    metrics::{self, CacheOutcome, Outcome, Reject, RetryReason, escape_label, family},
    runtime::Shared,
    security,
};

pub(crate) async fn handle(shared: Arc<Shared>, req: Request<Incoming>) -> Response<ProxyBody> {
    let snapshot = shared.snapshot.load();
    let is_probe = matches!(
        (req.method(), req.uri().path()),
        (&Method::GET, "/_proxy/live") | (&Method::GET, "/_proxy/ready")
    );
    if let Some(token) = &snapshot.global.admin_bearer_token
        && !(is_probe && snapshot.global.admin_public_probes)
        && !security::verify_admin_bearer(token, req.headers())
    {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(WWW_AUTHENTICATE, "Bearer realm=\"ferrum-admin\"")
            .body(full("unauthorized\n"))
            .expect("static response parts are valid");
    }

    match (req.method(), req.uri().path()) {
        (&Method::GET, "/_proxy/live") => text(StatusCode::OK, "live\n"),
        (&Method::GET, "/_proxy/ready") => {
            if shared.is_draining() {
                text(StatusCode::SERVICE_UNAVAILABLE, "draining\n")
            } else if snapshot.any_available(shared.clock.now_ms()) {
                text(StatusCode::OK, "ready\n")
            } else {
                text(StatusCode::SERVICE_UNAVAILABLE, "no available upstreams\n")
            }
        }
        (&Method::GET, "/_proxy/metrics") => Response::builder()
            .header(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
            .body(full(render_metrics(&shared)))
            .expect("static response parts are valid"),
        (&Method::GET, "/_proxy/status") => json_response(StatusCode::OK, status(&shared)),
        (&Method::POST, "/_proxy/reload") => match shared.reload_from_file().await {
            Ok(generation) => json_response(StatusCode::OK, json!({ "generation": generation })),
            Err(error) => json_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({ "error": error.to_string(), "generation": shared.generation() }),
            ),
        },
        (&Method::POST, "/_proxy/cache/purge") => match &snapshot.cache {
            Some(cache) => {
                let evicted = cache.entry_count();
                cache.clear();
                json_response(StatusCode::OK, json!({ "purged_entries": evicted }))
            }
            None => json_response(
                StatusCode::OK,
                json!({ "purged_entries": 0, "cache_enabled": false }),
            ),
        },
        (&Method::POST, path)
            if path == "/_proxy/shadow/reset"
                || path.starts_with("/_proxy/shadow/") && path.ends_with("/reset") =>
        {
            let target = path
                .strip_prefix("/_proxy/shadow/")
                .and_then(|rest| rest.strip_suffix("/reset"))
                .filter(|name| !name.is_empty());
            let snapshot = shared.snapshot.load();
            let mut reset_routes = Vec::new();
            for route in &snapshot.routes {
                if let Some(shadow) = &route.shadow
                    && target.is_none_or(|name| name == &*route.name)
                {
                    shadow.state.reset();
                    reset_routes.push(route.name.as_ref());
                }
            }
            if let Some(name) = target
                && reset_routes.is_empty()
            {
                return json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": format!("shadow route {name} not found") }),
                );
            }
            json_response(StatusCode::OK, json!({ "reset": reset_routes }))
        }
        _ => text(StatusCode::NOT_FOUND, "not found\n"),
    }
}

fn text(status: StatusCode, body: &'static str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full(body))
        .expect("static response parts are valid")
}

fn json_response(status: StatusCode, value: serde_json::Value) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(full(value.to_string()))
        .expect("static response parts are valid")
}

fn status(shared: &Shared) -> serde_json::Value {
    let snapshot = shared.snapshot.load();
    let now_ms = shared.clock.now_ms();
    let pools: Vec<_> = snapshot
        .pools
        .iter()
        .map(|pool| {
            let backends: Vec<_> = pool
                .members
                .iter()
                .map(|member| {
                    let backend = &member.backend;
                    json!({
                        "url": backend.url,
                        "weight": member.weight,
                        "healthy": backend.is_healthy(&pool.settings),
                        "available": backend.is_available(now_ms, &pool.settings),
                        "breaker": format!("{:?}", backend.breaker.state(now_ms)).to_lowercase(),
                        "active_requests": backend.active.load(Ordering::Relaxed),
                        "ewma_ms": backend.ewma.predict_us(now_ms, pool.settings.ewma_decay) as f64 / 1e3,
                        "requests": backend.metrics.total(),
                        "failures": backend.metrics.failures(),
                    })
                })
                .collect();
            json!({
                "name": &*pool.name,
                "policy": format!("{:?}", pool.settings.policy),
                "backends": backends,
            })
        })
        .collect();
    let routes: Vec<_> = snapshot
        .routes
        .iter()
        .map(|route| {
            let mut entry = json!({ "name": &*route.name, "pool": &*route.pool.name });
            if let Some(shadow) = &route.shadow {
                entry["shadow"] = json!({
                    "pool": &*shadow.pool.name,
                    "sample_rate": shadow.spec.sample_rate,
                    "halted": shadow.state.is_halted(),
                    "halt_reason": shadow.state.halt_reason(),
                    "comparisons": shadow.state.comparisons.load(Ordering::Relaxed),
                    "status_mismatches": shadow.state.status_mismatches.load(Ordering::Relaxed),
                    "shadow_5xx": shadow.state.shadow_5xx.load(Ordering::Relaxed),
                    "primary_5xx": shadow.state.primary_5xx.load(Ordering::Relaxed),
                    "drift_score": shadow.state.drift_score(),
                });
            }
            entry
        })
        .collect();
    let h3_port = snapshot.h3_port.load(Ordering::Relaxed);
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "generation": snapshot.generation,
        "draining": shared.is_draining(),
        "inflight_requests": shared.metrics.inflight.load(Ordering::Relaxed),
        "http3_port": (h3_port != 0).then_some(h3_port),
        "cache": snapshot.cache.as_ref().map(|c| json!({
            "entries": c.entry_count(),
            "used_bytes": c.used_bytes(),
            "max_bytes": c.spec.max_bytes,
        })),
        "pools": pools,
        "routes": routes,
    })
}

pub(crate) fn render_metrics(shared: &Shared) -> String {
    let snapshot = shared.snapshot.load();
    let m = &shared.metrics;
    let now_ms = shared.clock.now_ms();
    let mut out = String::with_capacity(8 * 1024);

    family(&mut out, "ferrum_build_info", "gauge", "Build information.");
    let _ = writeln!(
        out,
        "ferrum_build_info{{version=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION")
    );
    family(
        &mut out,
        "ferrum_config_generation",
        "gauge",
        "Generation of the active configuration snapshot.",
    );
    let _ = writeln!(out, "ferrum_config_generation {}", snapshot.generation);
    family(
        &mut out,
        "ferrum_config_reloads_total",
        "counter",
        "Configuration reload attempts by result.",
    );
    let _ = writeln!(
        out,
        "ferrum_config_reloads_total{{result=\"success\"}} {}",
        m.reloads_ok.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "ferrum_config_reloads_total{{result=\"failure\"}} {}",
        m.reloads_failed.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_draining",
        "gauge",
        "1 while the proxy is shutting down.",
    );
    let _ = writeln!(out, "ferrum_draining {}", u8::from(shared.is_draining()));

    family(
        &mut out,
        "ferrum_requests_total",
        "counter",
        "Requests received on the data plane.",
    );
    let _ = writeln!(out, "ferrum_requests_total {}", m.requests.get(0));
    family(
        &mut out,
        "ferrum_inflight_requests",
        "gauge",
        "Requests currently being handled, including streaming responses.",
    );
    let _ = writeln!(
        out,
        "ferrum_inflight_requests {}",
        m.inflight.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_available_capacity",
        "gauge",
        "Free slots under max_concurrent_requests.",
    );
    let inflight = usize::try_from(m.inflight.load(Ordering::Relaxed)).unwrap_or(0);
    let _ = writeln!(
        out,
        "ferrum_available_capacity {}",
        snapshot
            .global
            .max_concurrent_requests
            .saturating_sub(inflight)
    );
    family(
        &mut out,
        "ferrum_rejected_total",
        "counter",
        "Requests answered by the proxy without reaching an upstream, by reason.",
    );
    for (reason, name) in Reject::ALL {
        let _ = writeln!(
            out,
            "ferrum_rejected_total{{reason=\"{name}\"}} {}",
            m.rejected.get(reason as usize)
        );
    }
    family(
        &mut out,
        "ferrum_connections_active",
        "gauge",
        "Open downstream connections.",
    );
    let _ = writeln!(
        out,
        "ferrum_connections_active {}",
        m.connections_active.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_connections_total",
        "counter",
        "Downstream connections accepted.",
    );
    let _ = writeln!(
        out,
        "ferrum_connections_total {}",
        m.connections_total.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_tls_handshake_failures_total",
        "counter",
        "Downstream TLS handshakes that failed or timed out.",
    );
    let _ = writeln!(
        out,
        "ferrum_tls_handshake_failures_total {}",
        m.tls_handshake_failures.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_upgrades_total",
        "counter",
        "Protocol upgrades (e.g. WebSocket) tunneled.",
    );
    let _ = writeln!(
        out,
        "ferrum_upgrades_total {}",
        m.upgrades_total.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_upgrades_active",
        "gauge",
        "Open upgraded tunnels.",
    );
    let _ = writeln!(
        out,
        "ferrum_upgrades_active {}",
        m.upgrades_active.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_access_log_dropped_total",
        "counter",
        "Access-log lines dropped because the writer could not keep up.",
    );
    let _ = writeln!(
        out,
        "ferrum_access_log_dropped_total {}",
        crate::accesslog::DROPPED.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_rate_limit_table_full_total",
        "counter",
        "Requests admitted untracked because a rate-limit key table was full.",
    );
    let _ = writeln!(
        out,
        "ferrum_rate_limit_table_full_total {}",
        m.rate_limit_table_full.load(Ordering::Relaxed)
    );

    family(
        &mut out,
        "ferrum_route_responses_total",
        "counter",
        "Responses by route and status class.",
    );
    for route in &snapshot.routes {
        let name = escape_label(&route.name);
        for class in 1..=5 {
            let _ = writeln!(
                out,
                "ferrum_route_responses_total{{route=\"{name}\",code=\"{class}xx\"}} {}",
                route.metrics.responses.get(class)
            );
        }
    }
    family(
        &mut out,
        "ferrum_route_request_duration_seconds",
        "histogram",
        "Time from request arrival to the end of the response body.",
    );
    for route in &snapshot.routes {
        let labels = format!("route=\"{}\"", escape_label(&route.name));
        route
            .metrics
            .duration
            .encode(&mut out, "ferrum_route_request_duration_seconds", &labels);
    }

    family(
        &mut out,
        "ferrum_pool_retries_total",
        "counter",
        "Retries attempted, by pool and failure class.",
    );
    for pool in &snapshot.pools {
        let name = escape_label(&pool.name);
        for (reason, label) in RetryReason::ALL {
            let _ = writeln!(
                out,
                "ferrum_pool_retries_total{{pool=\"{name}\",reason=\"{label}\"}} {}",
                pool.state.metrics.retries[reason as usize].load(Ordering::Relaxed)
            );
        }
    }
    let pool_counter =
        |out: &mut String, metric: &str, help: &str, get: &dyn Fn(&crate::runtime::Pool) -> u64| {
            family(out, metric, "counter", help);
            for pool in &snapshot.pools {
                let _ = writeln!(
                    out,
                    "{metric}{{pool=\"{}\"}} {}",
                    escape_label(&pool.name),
                    get(pool)
                );
            }
        };
    pool_counter(
        &mut out,
        "ferrum_pool_retry_budget_exhausted_total",
        "Retries skipped because the retry budget was spent.",
        &|pool| {
            pool.state
                .metrics
                .retry_budget_exhausted
                .load(Ordering::Relaxed)
        },
    );
    pool_counter(
        &mut out,
        "ferrum_pool_hedges_total",
        "Speculative hedged legs launched.",
        &|pool| pool.state.metrics.hedges.load(Ordering::Relaxed),
    );
    pool_counter(
        &mut out,
        "ferrum_pool_hedge_wins_total",
        "Requests where a hedged leg beat the original attempt.",
        &|pool| pool.state.metrics.hedge_wins.load(Ordering::Relaxed),
    );
    pool_counter(
        &mut out,
        "ferrum_pool_hedge_budget_exhausted_total",
        "Hedged legs skipped because the retry/hedge budget was spent.",
        &|pool| {
            pool.state
                .metrics
                .hedge_budget_exhausted
                .load(Ordering::Relaxed)
        },
    );
    pool_counter(
        &mut out,
        "ferrum_pool_no_healthy_backend_total",
        "Requests that found no available backend.",
        &|pool| {
            pool.state
                .metrics
                .no_healthy_backend
                .load(Ordering::Relaxed)
        },
    );
    pool_counter(
        &mut out,
        "ferrum_pool_queue_full_total",
        "Requests shed because the pool queue was full.",
        &|pool| pool.state.metrics.queue_full.load(Ordering::Relaxed),
    );
    pool_counter(
        &mut out,
        "ferrum_pool_queue_timeout_total",
        "Requests shed after waiting queue_timeout_ms.",
        &|pool| pool.state.metrics.queue_timeout.load(Ordering::Relaxed),
    );
    family(
        &mut out,
        "ferrum_pool_queue_depth",
        "gauge",
        "Requests waiting for a pool slot.",
    );
    for pool in &snapshot.pools {
        if let Some(limiter) = &pool.limiter {
            let _ = writeln!(
                out,
                "ferrum_pool_queue_depth{{pool=\"{}\"}} {}",
                escape_label(&pool.name),
                limiter.waiting()
            );
        }
    }
    family(
        &mut out,
        "ferrum_pool_available_slots",
        "gauge",
        "Free slots under the pool's max_concurrent_requests.",
    );
    for pool in &snapshot.pools {
        if let Some(limiter) = &pool.limiter {
            let _ = writeln!(
                out,
                "ferrum_pool_available_slots{{pool=\"{}\"}} {}",
                escape_label(&pool.name),
                limiter.available()
            );
        }
    }

    let backend_gauge =
        |out: &mut String,
         metric: &str,
         help: &str,
         get: &dyn Fn(&crate::runtime::Pool, &crate::runtime::Member) -> u64| {
            family(out, metric, "gauge", help);
            for pool in &snapshot.pools {
                for member in &pool.members {
                    let _ = writeln!(
                        out,
                        "{metric}{{pool=\"{}\",backend=\"{}\"}} {}",
                        escape_label(&pool.name),
                        escape_label(member.backend.url),
                        get(pool, member)
                    );
                }
            }
        };
    backend_gauge(
        &mut out,
        "ferrum_backend_up",
        "1 when the backend passes active health checks.",
        &|pool, member| u64::from(member.backend.is_healthy(&pool.settings)),
    );
    backend_gauge(
        &mut out,
        "ferrum_backend_available",
        "1 when the backend can be selected (healthy and circuit admits).",
        &|pool, member| u64::from(member.backend.is_available(now_ms, &pool.settings)),
    );
    backend_gauge(
        &mut out,
        "ferrum_backend_breaker_state",
        "Circuit state: 0 closed, 1 open, 2 half-open.",
        &|_, member| member.backend.breaker.state(now_ms).as_gauge(),
    );
    backend_gauge(
        &mut out,
        "ferrum_backend_active_requests",
        "Requests and tunnels in flight to the backend.",
        &|_, member| member.backend.active.load(Ordering::Relaxed) as u64,
    );
    backend_gauge(
        &mut out,
        "ferrum_backend_weight",
        "Configured weight.",
        &|_, member| u64::from(member.weight),
    );
    family(
        &mut out,
        "ferrum_backend_ewma_seconds",
        "gauge",
        "Peak-EWMA latency estimate in seconds.",
    );
    for pool in &snapshot.pools {
        for member in &pool.members {
            let secs = member
                .backend
                .ewma
                .predict_us(now_ms, pool.settings.ewma_decay) as f64
                / 1e6;
            let _ = writeln!(
                out,
                "ferrum_backend_ewma_seconds{{pool=\"{}\",backend=\"{}\"}} {secs:.6}",
                escape_label(&pool.name),
                escape_label(member.backend.url),
            );
        }
    }
    family(
        &mut out,
        "ferrum_shadow_requests_total",
        "counter",
        "Mirrored shadow requests by route, pool and outcome.",
    );
    for route in &snapshot.routes {
        if let Some(shadow) = &route.shadow {
            let rname = escape_label(&route.name);
            let pname = escape_label(&shadow.pool.name);
            for (result, count) in [
                ("ok", shadow.state.sent_ok.load(Ordering::Relaxed)),
                ("error", shadow.state.sent_error.load(Ordering::Relaxed)),
                ("timeout", shadow.state.sent_timeout.load(Ordering::Relaxed)),
                ("dropped", shadow.state.dropped.load(Ordering::Relaxed)),
                (
                    "halted",
                    shadow.state.halted_skipped.load(Ordering::Relaxed),
                ),
            ] {
                let _ = writeln!(
                    out,
                    "ferrum_shadow_requests_total{{route=\"{rname}\",pool=\"{pname}\",result=\"{result}\"}} {count}",
                );
            }
        }
    }
    family(
        &mut out,
        "ferrum_shadow_drift_total",
        "counter",
        "Observed primary vs shadow comparison drifts by route and kind.",
    );
    for route in &snapshot.routes {
        if let Some(shadow) = &route.shadow {
            let rname = escape_label(&route.name);
            for (kind, count) in [
                (
                    "status_code",
                    shadow.state.status_mismatches.load(Ordering::Relaxed),
                ),
                (
                    "status_class",
                    shadow.state.status_class_mismatches.load(Ordering::Relaxed),
                ),
                (
                    "shadow_5xx",
                    shadow.state.shadow_5xx.load(Ordering::Relaxed),
                ),
                (
                    "latency_spike",
                    shadow.state.latency_spikes.load(Ordering::Relaxed),
                ),
            ] {
                let _ = writeln!(
                    out,
                    "ferrum_shadow_drift_total{{route=\"{rname}\",kind=\"{kind}\"}} {count}",
                );
            }
        }
    }
    family(
        &mut out,
        "ferrum_shadow_halted",
        "gauge",
        "1 when the route's autonomous canary gatekeeper has halted shadow mirroring.",
    );
    for route in &snapshot.routes {
        if let Some(shadow) = &route.shadow {
            let _ = writeln!(
                out,
                "ferrum_shadow_halted{{route=\"{}\"}} {}",
                escape_label(&route.name),
                u8::from(shadow.state.is_halted()),
            );
        }
    }
    family(
        &mut out,
        "ferrum_backend_requests_total",
        "counter",
        "Upstream attempts by outcome.",
    );
    for pool in &snapshot.pools {
        for member in &pool.members {
            for (outcome, label) in Outcome::ALL {
                let _ = writeln!(
                    out,
                    "ferrum_backend_requests_total{{pool=\"{}\",backend=\"{}\",outcome=\"{label}\"}} {}",
                    escape_label(&pool.name),
                    escape_label(member.backend.url),
                    member.backend.metrics.outcome(outcome)
                );
            }
        }
    }
    family(
        &mut out,
        "ferrum_backend_response_seconds",
        "histogram",
        "Time from sending a request upstream to receiving response headers.",
    );
    for pool in &snapshot.pools {
        for member in &pool.members {
            let labels = format!(
                "pool=\"{}\",backend=\"{}\"",
                escape_label(&pool.name),
                escape_label(member.backend.url)
            );
            member.backend.metrics.response_time.encode(
                &mut out,
                "ferrum_backend_response_seconds",
                &labels,
            );
        }
    }

    if let Some((rss, fds)) = metrics::process_stats() {
        family(
            &mut out,
            "process_resident_memory_bytes",
            "gauge",
            "Resident memory size in bytes.",
        );
        let _ = writeln!(out, "process_resident_memory_bytes {rss}");
        family(
            &mut out,
            "process_open_fds",
            "gauge",
            "Open file descriptors.",
        );
        let _ = writeln!(out, "process_open_fds {fds}");
    }

    family(
        &mut out,
        "ferrum_http3_connections_total",
        "counter",
        "QUIC / HTTP/3 connections established.",
    );
    let _ = writeln!(
        out,
        "ferrum_http3_connections_total {}",
        m.http3_connections_total.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_http3_requests_total",
        "counter",
        "Requests served over HTTP/3.",
    );
    let _ = writeln!(
        out,
        "ferrum_http3_requests_total {}",
        m.http3_requests_total.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_h2_connect_websockets_total",
        "counter",
        "HTTP/2 Extended CONNECT (RFC 8441) WebSocket upgrades tunneled.",
    );
    let _ = writeln!(
        out,
        "ferrum_h2_connect_websockets_total {}",
        m.h2_connect_ws_total.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_proxy_protocol_errors_total",
        "counter",
        "Downstream connections closed due to invalid or timed-out PROXY protocol headers.",
    );
    let _ = writeln!(
        out,
        "ferrum_proxy_protocol_errors_total {}",
        m.proxy_protocol_errors.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_compressed_responses_total",
        "counter",
        "Responses compressed on the fly by encoding.",
    );
    for (enc, label) in Encoding::ALL {
        let _ = writeln!(
            out,
            "ferrum_compressed_responses_total{{encoding=\"{label}\"}} {}",
            m.compressed_responses.get(enc as usize)
        );
    }
    family(
        &mut out,
        "ferrum_cache_requests_total",
        "counter",
        "Response cache lookup outcomes.",
    );
    for (outcome, label) in CacheOutcome::ALL {
        let _ = writeln!(
            out,
            "ferrum_cache_requests_total{{outcome=\"{label}\"}} {}",
            m.cache_outcomes.get(outcome as usize)
        );
    }
    family(
        &mut out,
        "ferrum_cache_entries",
        "gauge",
        "Currently stored entries in the response cache.",
    );
    let _ = writeln!(
        out,
        "ferrum_cache_entries {}",
        snapshot.cache.as_ref().map_or(0, |c| c.entry_count())
    );
    family(
        &mut out,
        "ferrum_cache_used_bytes",
        "gauge",
        "Bytes occupied by entries in the response cache.",
    );
    let _ = writeln!(
        out,
        "ferrum_cache_used_bytes {}",
        snapshot.cache.as_ref().map_or(0, |c| c.used_bytes())
    );
    family(
        &mut out,
        "ferrum_cache_evictions_total",
        "counter",
        "Cache entries evicted due to byte capacity limits.",
    );
    let _ = writeln!(
        out,
        "ferrum_cache_evictions_total {}",
        m.cache_evictions.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_grpc_responses_total",
        "counter",
        "Observed gRPC responses by numeric grpc-status code.",
    );
    for code in 0u8..=16u8 {
        let count = m.grpc_responses.get(usize::from(code));
        if count > 0 || code == 0 || code == 14 {
            let _ = writeln!(
                out,
                "ferrum_grpc_responses_total{{code=\"{code}\"}} {count}"
            );
        }
    }
    family(
        &mut out,
        "ferrum_pool_discovery_refreshes_total",
        "counter",
        "DNS service discovery refreshes by pool and result.",
    );
    for pool in &snapshot.pools {
        if pool.discovery.is_some() {
            let name = escape_label(&pool.name);
            let _ = writeln!(
                out,
                "ferrum_pool_discovery_refreshes_total{{pool=\"{name}\",result=\"success\"}} {}",
                pool.state
                    .metrics
                    .discovery_refreshes_ok
                    .load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "ferrum_pool_discovery_refreshes_total{{pool=\"{name}\",result=\"failure\"}} {}",
                pool.state
                    .metrics
                    .discovery_refreshes_failed
                    .load(Ordering::Relaxed)
            );
        }
    }
    family(
        &mut out,
        "ferrum_otel_spans_total",
        "counter",
        "OTLP trace spans by pipeline state.",
    );
    let _ = writeln!(
        out,
        "ferrum_otel_spans_total{{state=\"queued\"}} {}",
        m.otel_spans_queued.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "ferrum_otel_spans_total{{state=\"exported\"}} {}",
        m.otel_spans_exported.load(Ordering::Relaxed)
    );
    let _ = writeln!(
        out,
        "ferrum_otel_spans_total{{state=\"dropped\"}} {}",
        m.otel_spans_dropped.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_otel_export_errors_total",
        "counter",
        "Failed OTLP HTTP trace export batch attempts.",
    );
    let _ = writeln!(
        out,
        "ferrum_otel_export_errors_total {}",
        m.otel_export_errors.load(Ordering::Relaxed)
    );
    family(
        &mut out,
        "ferrum_jwks_refreshes_total",
        "counter",
        "Dynamic JWKS refreshes by route and result.",
    );
    for route in &snapshot.routes {
        if route
            .jwt
            .as_ref()
            .is_some_and(|jwt| jwt.jwks_provider().is_some())
        {
            let name = escape_label(&route.name);
            let _ = writeln!(
                out,
                "ferrum_jwks_refreshes_total{{route=\"{name}\",result=\"success\"}} {}",
                route.metrics.jwks_refreshes_ok.load(Ordering::Relaxed)
            );
            let _ = writeln!(
                out,
                "ferrum_jwks_refreshes_total{{route=\"{name}\",result=\"failure\"}} {}",
                route.metrics.jwks_refreshes_failed.load(Ordering::Relaxed)
            );
        }
    }
    out
}
