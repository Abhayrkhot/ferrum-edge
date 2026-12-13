//! The data-plane request path.
//!
//! For each request: global admission, route match, rate limit, pool admission, then up to
//! `retry.attempts` upstream attempts on distinct backends. The response body is streamed back
//! wrapped in an [`Exchange`], which holds the request's admission and in-flight counts until the
//! last byte is sent (or the client goes away) and then records metrics and the access log.
//!
//! A request holds exactly one reference-counted handle, its [`Snapshot`]; routes, pools and
//! backends are borrowed from it. Cloning per-request `Arc`s of shared objects would make every
//! core increment the same reference counts, which showed up as the largest cost in profiles.

use std::{
    future::Future,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
    header::{
        ALT_SVC, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, RETRY_AFTER, UPGRADE,
        WWW_AUTHENTICATE,
    },
    uri::{self, PathAndQuery},
};
use http_body::Frame;
use http_body_util::{BodyExt, Limited};
use hyper::{body::Incoming, upgrade::OnUpgrade};
use pin_project_lite::pin_project;
use smallvec::SmallVec;
use tokio::{sync::OwnedSemaphorePermit, time};
use tracing::warn;

use crate::{
    accesslog,
    balancer::Selection,
    body::{
        BodyObserver, BoundedBody, BoxError, GuardedBody, ProxyBody, TrackedBody, UploadProgress,
        UploadState, empty, full,
    },
    breaker::{Breaker, Ticket},
    cache::{self, CacheKey, RequestCacheMode, ResponseCache, TeeCacheBody},
    client::ResponseFuture,
    compress,
    config::{BreakerSettings, RetryOn, UpstreamProtocol},
    headers::{self, X_REQUEST_ID},
    limits::Shed,
    metrics::{CacheOutcome, Outcome, Reject, RetryReason},
    otel::{self, SpanRecord},
    ratelimit::Decision,
    retry,
    runtime::{Backend, Pool, Snapshot},
    security,
    shadow::{self, MirroredRequest, PrimaryOutcome},
    trace::{TRACEPARENT, TraceContext},
    upgrade,
};

/// Facts about the downstream connection a request arrived on, computed once per connection.
pub(crate) struct ConnInfo {
    pub peer: SocketAddr,
    pub tls: bool,
    /// The peer address as a header value, for `X-Forwarded-For`.
    pub peer_ip: HeaderValue,
}

impl ConnInfo {
    pub fn new(peer: SocketAddr, tls: bool) -> Self {
        Self {
            peer,
            tls,
            peer_ip: HeaderValue::from_str(&peer.ip().to_string())
                .expect("an IP address is a valid header value"),
        }
    }
}

/// Status logged when the client disconnects before a response is produced (nginx's 499).
const CLIENT_CLOSED: u16 = 499;

pub(crate) async fn handle(
    snapshot: Arc<Snapshot>,
    conn: Arc<ConnInfo>,
    mut req: Request<Incoming>,
) -> Response<ProxyBody> {
    let needs_upgrade = (req.version() == Version::HTTP_11
        && headers::wants_upgrade(req.headers()))
        || (req.version() == Version::HTTP_2
            && *req.method() == Method::CONNECT
            && req.extensions().get::<hyper::ext::Protocol>().is_some());
    let downstream_upgrade = needs_upgrade.then(|| hyper::upgrade::on(&mut req));
    handle_inner(snapshot, conn, req, downstream_upgrade).await
}

pub(crate) async fn handle_h3(
    snapshot: Arc<Snapshot>,
    conn: Arc<ConnInfo>,
    req: Request<crate::h3::H3ReqBody>,
) -> Response<ProxyBody> {
    handle_inner(snapshot, conn, req, None).await
}

async fn handle_inner<B>(
    snapshot: Arc<Snapshot>,
    conn: Arc<ConnInfo>,
    mut req: Request<B>,
    mut downstream_upgrade: Option<OnUpgrade>,
) -> Response<ProxyBody>
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError> + Send + Sync,
{
    let mut ex = Exchange::new(snapshot, &conn, &req);
    let snap = &*ex.snapshot;
    let metrics = &*snap.metrics;
    let downstream_version = req.version();
    let downstream_tls = conn.tls;

    if !metrics.try_admit(snap.global.max_concurrent_requests) {
        metrics.reject(Reject::GlobalOverload);
        return ex.local(
            StatusCode::SERVICE_UNAVAILABLE,
            "proxy overloaded\n",
            Some(1),
        );
    }
    ex.admitted = true;

    let client_ip = headers::client_ip(
        req.headers(),
        conn.peer.ip(),
        snap.global.trust_forwarded_headers,
    );
    ex.client = client_ip;

    if !security::ip_allowed(client_ip, &snap.global.ip_allow, &snap.global.ip_deny) {
        metrics.reject(Reject::Forbidden);
        return ex.local(StatusCode::FORBIDDEN, "forbidden\n", None);
    }

    let route_index = snap.route_index(request_host(&req), req.uri().path(), req.headers());
    let Some(route_index) = route_index else {
        metrics.reject(Reject::NoRoute);
        return ex.local(StatusCode::NOT_FOUND, "no route\n", None);
    };
    ex.route = Some(route_index);
    let route = &*snap.routes[route_index];
    let pool: &Pool = &route.pool;

    if !security::ip_allowed(client_ip, &route.ip_allow, &route.ip_deny) {
        metrics.reject(Reject::Forbidden);
        return ex.local(StatusCode::FORBIDDEN, "forbidden\n", None);
    }

    if let Some(cors) = &route.cors
        && let Some(mut preflight) =
            security::handle_cors_preflight(cors, req.method(), req.headers())
    {
        ex.status = preflight.status().as_u16();
        preflight
            .headers_mut()
            .insert(X_REQUEST_ID.clone(), ex.request_id.clone());
        attach_alt_svc(
            preflight.headers_mut(),
            snap,
            downstream_tls,
            downstream_version,
        );
        return preflight.map(|body| GuardedBody::new(body, ex).boxed_unsync());
    }

    if let Some(jwt) = &route.jwt {
        match jwt.authenticate(req.headers()).await {
            Ok(claim_headers) => {
                for (name, val) in claim_headers {
                    req.headers_mut().insert(name, val);
                }
            }
            Err(_) => {
                metrics.reject(Reject::Unauthorized);
                let mut resp = Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .header(WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")
                    .header(X_REQUEST_ID.clone(), ex.request_id.clone())
                    .body(full("unauthorized\n"))
                    .expect("static 401 response is valid");
                if let Some(cors) = &route.cors {
                    let origin = req
                        .headers()
                        .get(http::header::ORIGIN)
                        .and_then(|v| v.to_str().ok());
                    security::apply_cors_response(cors, origin, resp.headers_mut());
                }
                ex.status = StatusCode::UNAUTHORIZED.as_u16();
                return resp.map(|body| GuardedBody::new(body, ex).boxed_unsync());
            }
        }
    }

    if let Some(limiter) = &route.rate_limit {
        match limiter.check(req.headers(), client_ip, snap.clock.now_ns()) {
            Decision::Allow => {}
            Decision::AllowUntracked => {
                metrics
                    .rate_limit_table_full
                    .fetch_add(1, Ordering::Relaxed);
            }
            Decision::Deny(wait) => {
                metrics.reject(Reject::RateLimited);
                let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
                return ex.local(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate limit exceeded\n",
                    Some(seconds.max(1)),
                );
            }
        }
    }

    if let Some(limiter) = &pool.limiter {
        match limiter.acquire().await {
            Ok(permit) => ex.pool_permit = Some(permit),
            Err(shed) => {
                let (reason, counter) = match shed {
                    Shed::QueueFull => (Reject::PoolQueueFull, &pool.state.metrics.queue_full),
                    Shed::QueueTimeout => {
                        (Reject::PoolQueueTimeout, &pool.state.metrics.queue_timeout)
                    }
                };
                counter.fetch_add(1, Ordering::Relaxed);
                metrics.reject(reason);
                return ex.local(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upstream pool saturated\n",
                    Some(1),
                );
            }
        }
    }

    let settings = &pool.settings;
    let h1_upgrade_protocol = (downstream_version == Version::HTTP_11
        && headers::wants_upgrade(req.headers()))
    .then(|| req.headers().get(UPGRADE).cloned())
    .flatten();
    let h2_connect_protocol = (downstream_version == Version::HTTP_2
        && *req.method() == Method::CONNECT)
        .then(|| req.extensions().get::<hyper::ext::Protocol>().cloned())
        .flatten();

    if h1_upgrade_protocol.is_some() && settings.transport.protocol == UpstreamProtocol::Http2 {
        return ex.local(
            StatusCode::NOT_IMPLEMENTED,
            "protocol upgrades need an HTTP/1.1 upstream pool\n",
            None,
        );
    }
    if h1_upgrade_protocol.is_none() && h2_connect_protocol.is_none() {
        downstream_upgrade = None;
    }

    let (mut parts, body) = req.into_parts();
    let mut h2_connect_tunnel = false;
    let mut upstream_h2_protocol: Option<hyper::ext::Protocol> = None;
    let mut upgrade_protocol = h1_upgrade_protocol;
    if let Some(proto) = h2_connect_protocol {
        h2_connect_tunnel = true;
        if settings.transport.protocol == UpstreamProtocol::Http2 {
            upstream_h2_protocol = Some(proto);
        } else {
            // Bridge HTTP/2 Extended CONNECT (RFC 8441) cleanly to an HTTP/1.1 Upgrade backend.
            parts.method = Method::GET;
            let proto_val = HeaderValue::from_str(proto.as_str())
                .unwrap_or_else(|_| HeaderValue::from_static("websocket"));
            upgrade_protocol = Some(proto_val);
            if !parts.headers.contains_key("sec-websocket-key")
                && proto.as_str().eq_ignore_ascii_case("websocket")
            {
                parts.headers.insert(
                    HeaderName::from_static("sec-websocket-key"),
                    HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
                );
                parts
                    .headers
                    .entry(HeaderName::from_static("sec-websocket-version"))
                    .or_insert_with(|| HeaderValue::from_static("13"));
            }
        }
    }

    let path_and_query = match &route.rewrite {
        None => parts
            .uri
            .path_and_query()
            .cloned()
            .unwrap_or_else(|| PathAndQuery::from_static("/")),
        Some(_) => {
            let original = parts
                .uri
                .path_and_query()
                .map(PathAndQuery::as_str)
                .unwrap_or("/");
            match route.rewrite(original).parse::<PathAndQuery>() {
                Ok(rewritten) => rewritten,
                Err(_) => {
                    metrics.reject(Reject::BadRequest);
                    return ex.local(StatusCode::BAD_REQUEST, "invalid request target\n", None);
                }
            }
        }
    };

    let trust = snap.global.trust_forwarded_headers;
    // The request target's authority wins over the Host header (RFC 9112 section 3.2.2), the
    // same precedence routing used, so the upstream sees the host the route matched.
    let original_host = parts
        .uri
        .authority()
        .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
        .or_else(|| parts.headers.get(HOST).cloned());

    let accept_encoding = if route.compression.enabled && downstream_upgrade.is_none() {
        compress::negotiate(&parts.headers)
    } else {
        None
    };
    let request_origin = parts
        .headers
        .get(http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let mut cache_miss: Option<(Arc<ResponseCache>, CacheKey, HeaderMap)> = None;
    let mut bypass_cache_header = false;
    if route.cache.enabled
        && downstream_upgrade.is_none()
        && let Some(resp_cache) = &snap.cache
    {
        let authority_key: Box<str> = original_host
            .as_ref()
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .into();
        let cache_key = CacheKey {
            route: route.name.as_ref().into(),
            method: parts.method.clone(),
            authority: authority_key,
            path_and_query: path_and_query.as_str().into(),
        };
        match cache::request_cache_mode(&parts.method, &parts.headers) {
            RequestCacheMode::Lookup => {
                if let Some(mut hit_resp) = resp_cache.lookup(&cache_key, &parts.headers) {
                    ex.cache_status = hit_resp
                        .headers()
                        .get("x-cache")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| {
                            if s == "REVALIDATED" {
                                "REVALIDATED"
                            } else {
                                "HIT"
                            }
                        });
                    if let Some(rules) = &route.response_headers {
                        security::apply_header_mutations(rules, hit_resp.headers_mut());
                    }
                    if let Some(cors) = &route.cors {
                        security::apply_cors_response(
                            cors,
                            request_origin.as_deref(),
                            hit_resp.headers_mut(),
                        );
                    }
                    hit_resp = compress::maybe_compress(
                        hit_resp,
                        &parts.method,
                        accept_encoding,
                        &route.compression,
                        metrics,
                    );
                    attach_alt_svc(
                        hit_resp.headers_mut(),
                        snap,
                        downstream_tls,
                        downstream_version,
                    );
                    hit_resp
                        .headers_mut()
                        .insert(X_REQUEST_ID.clone(), ex.request_id.clone());
                    ex.status = hit_resp.status().as_u16();
                    return hit_resp.map(|b| GuardedBody::new(b, ex).boxed_unsync());
                }
                metrics.cache(CacheOutcome::Miss);
                ex.cache_status = Some("MISS");
                cache_miss = Some((resp_cache.clone(), cache_key, parts.headers.clone()));
            }
            RequestCacheMode::Revalidate => {
                metrics.cache(CacheOutcome::Miss);
                ex.cache_status = Some("MISS");
                cache_miss = Some((resp_cache.clone(), cache_key, parts.headers.clone()));
            }
            RequestCacheMode::Bypass => {
                metrics.cache(CacheOutcome::Bypass);
                ex.cache_status = Some("BYPASS");
                bypass_cache_header = true;
            }
        }
    }

    let response_post = ResponsePost {
        method: parts.method.clone(),
        downstream_tls,
        downstream_version,
        accept_encoding,
        request_origin,
        cache_miss,
        bypass_cache_header,
        is_grpc: ex.is_grpc,
        h2_connect_tunnel,
    };

    headers::remove_hop_by_hop(
        &mut parts.headers,
        settings.transport.protocol != UpstreamProtocol::Http1 && upgrade_protocol.is_none(),
    );
    headers::set_forwarded_for(&mut parts.headers, &conn.peer_ip, trust);
    headers::set_forwarded_proto_host(&mut parts.headers, conn.tls, original_host.as_ref(), trust);
    parts
        .headers
        .insert(X_REQUEST_ID.clone(), ex.request_id.clone());
    parts.headers.insert(TRACEPARENT, ex.trace.header_value());
    if let Some(protocol) = &upgrade_protocol {
        parts
            .headers
            .insert(CONNECTION, HeaderValue::from_static("upgrade"));
        parts.headers.insert(UPGRADE, protocol.clone());
    }
    if let Some(req_rules) = &route.request_headers {
        security::apply_header_mutations(req_rules, &mut parts.headers);
    }
    match (&original_host, route.preserve_host) {
        (Some(host), true) => {
            parts.headers.insert(HOST, host.clone());
        }
        _ => {
            parts.headers.remove(HOST);
        }
    }
    let version = match settings.transport.protocol {
        UpstreamProtocol::Http1 => Version::HTTP_11,
        UpstreamProtocol::Adaptive if upgrade_protocol.is_some() => Version::HTTP_11,
        UpstreamProtocol::Adaptive => Version::HTTP_11,
        UpstreamProtocol::Http2 => Version::HTTP_2,
    };
    let timeout = route.timeout.unwrap_or(settings.request_timeout);

    if let Some(max_body) = route.max_request_body_bytes
        && content_length(&parts.headers).is_some_and(|len| len > max_body as u64)
    {
        metrics.reject(Reject::PayloadTooLarge);
        return ex.local(
            StatusCode::PAYLOAD_TOO_LARGE,
            "request body too large\n",
            None,
        );
    }

    let mut max_attempts = if downstream_upgrade.is_some() {
        1
    } else {
        settings.retry.attempts
    };
    let mut outbound = if body.is_end_stream() {
        Outbound::Empty
    } else if max_attempts > 1
        && content_length(&parts.headers)
            .is_some_and(|length| length <= settings.retry.max_replay_body_bytes as u64)
    {
        let limited = Limited::new(body, settings.retry.max_replay_body_bytes);
        match time::timeout(timeout, limited.collect()).await {
            Ok(Ok(collected)) => Outbound::Buffered(collected.to_bytes()),
            Ok(Err(_)) => {
                metrics.reject(Reject::BadRequest);
                return ex.local(
                    StatusCode::BAD_REQUEST,
                    "failed to read request body\n",
                    None,
                );
            }
            Err(_) => {
                metrics.reject(Reject::BadRequest);
                return ex.local(StatusCode::REQUEST_TIMEOUT, "request body timeout\n", None);
            }
        }
    } else {
        // An unbounded or large body is streamed with backpressure and cannot be replayed.
        max_attempts = 1;
        let progress = UploadProgress::new();
        let streamed = match route.max_request_body_bytes {
            Some(max_bytes) => BoundedBody::new(body, progress.clone(), max_bytes).boxed_unsync(),
            None => body.map_err(Into::into).boxed_unsync(),
        };
        Outbound::Streaming(Some(streamed), progress)
    };
    let upload = outbound.progress();

    let idempotent = retry::is_idempotent(&parts.method);
    if let Some(shadow_route) = &route.shadow {
        if shadow_route.state.is_halted() {
            shadow_route
                .state
                .halted_skipped
                .fetch_add(1, Ordering::Relaxed);
        } else if shadow_route.matches_method(&parts.method)
            && fastrand::f64() < shadow_route.spec.sample_rate
            && let Some(shadow_body) = outbound.shadow_body(shadow_route.spec.max_body_bytes)
        {
            match shadow_route
                .state
                .try_acquire(shadow_route.spec.max_inflight)
            {
                Some(permit) => {
                    let (tx, rx) = tokio::sync::oneshot::channel();
                    ex.shadow_tx = Some(tx);
                    shadow::spawn_mirror(MirroredRequest {
                        route_name: route.name.clone(),
                        shadow: shadow_route.clone(),
                        permit,
                        clock: snap.clock,
                        method: parts.method.clone(),
                        path_and_query: path_and_query.clone(),
                        headers: parts.headers.clone(),
                        body: shadow_body,
                        primary_rx: rx,
                    });
                }
                None => {
                    shadow_route.state.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    let hedging_active = settings.hedging.enabled
        && settings.hedging.max_attempts > 1
        && idempotent
        && outbound.replayable()
        && downstream_upgrade.is_none();

    if max_attempts > 1 || hedging_active {
        pool.state.retry_budget.deposit(&settings.retry);
    }

    if hedging_active {
        let preserve_host = route.preserve_host;
        return execute_hedged(
            ex,
            route_index,
            &mut parts.headers,
            &parts.method,
            &path_and_query,
            version,
            preserve_host,
            &mut outbound,
            timeout,
            max_attempts,
            response_post,
        )
        .await;
    }

    let mut tried: SmallVec<[usize; 4]> = SmallVec::new();
    let mut failure: Option<(StatusCode, &'static str)> = None;
    let mut next: Option<Selection> = None;

    for attempt in 0..max_attempts {
        let selection = match next.take() {
            Some(selection) => selection,
            None => match pool.select(&tried, snap.clock.now_ms()) {
                Some(selection) => selection,
                None => {
                    pool.state
                        .metrics
                        .no_healthy_backend
                        .fetch_add(1, Ordering::Relaxed);
                    metrics.reject(Reject::NoHealthyBackend);
                    return ex.local(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "no healthy upstream\n",
                        Some(1),
                    );
                }
            },
        };
        let member = selection.index;
        let backend: &Backend = &pool.members[member].backend;
        let ticket = TicketGuard {
            breaker: &backend.breaker,
            ticket: Some(selection.ticket),
        };
        if attempt > 0 {
            let delay = retry::backoff(attempt, &settings.retry);
            if !delay.is_zero() {
                time::sleep(delay).await;
            }
        }
        tried.push(member);
        backend.active.fetch_add(1, Ordering::Relaxed);
        ex.active = Some(member);
        ex.upstream = Some(member);
        ex.attempts = attempt + 1;

        let last = attempt + 1 == max_attempts;
        let request = build_attempt(
            &mut parts.headers,
            &parts.method,
            backend,
            &path_and_query,
            version,
            route.preserve_host,
            outbound.next_body(),
            last,
            upstream_h2_protocol.clone(),
        );
        let sent = Instant::now();
        let mut pending = pool.client.request(request);
        let result = match &upload {
            None => time::timeout(timeout, &mut pending).await.ok(),
            Some(progress) => match await_upload(&mut pending, progress, timeout).await {
                Upload::Responded(output) => Some(output),
                Upload::Sent => time::timeout(timeout, &mut pending).await.ok(),
                Upload::PayloadTooLarge => {
                    drop(ticket);
                    backend.active.fetch_sub(1, Ordering::Relaxed);
                    ex.active = None;
                    metrics.reject(Reject::PayloadTooLarge);
                    return ex.local(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "request body too large\n",
                        None,
                    );
                }
                Upload::Stalled | Upload::ClientFailed => {
                    let stalled = progress.state() == UploadState::Sending;
                    drop(ticket);
                    backend.active.fetch_sub(1, Ordering::Relaxed);
                    ex.active = None;
                    metrics.reject(Reject::BadRequest);
                    return if stalled {
                        ex.local(StatusCode::REQUEST_TIMEOUT, "request body timeout\n", None)
                    } else {
                        ex.local(StatusCode::BAD_REQUEST, "request body interrupted\n", None)
                    };
                }
            },
        };
        let elapsed = sent.elapsed();
        let elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let penalty_us = elapsed_us.max((timeout.as_micros() as u64) / 2);
        backend.metrics.response_time.observe(elapsed);
        ex.upstream_time = Some(elapsed);
        let now_ms = snap.clock.now_ms();

        let (retry_on, reason) = match result {
            Some(Ok(response)) => {
                let status = response.status();
                let grpc_code = response_post
                    .is_grpc
                    .then(|| parse_grpc_status(response.headers()))
                    .flatten();
                if let Some(code) = grpc_code {
                    metrics.grpc_status(code);
                    ex.grpc_status.store(code, Ordering::Relaxed);
                    if code == 14 {
                        // Headers-only gRPC UNAVAILABLE: penalize breaker/EWMA and optionally retry.
                        backend.metrics.record(Outcome::Http5xx);
                        backend
                            .ewma
                            .observe(penalty_us, now_ms, settings.ewma_decay);
                        ticket.failure(&settings.breaker, now_ms);
                        let eligible = !last
                            && settings.retry.on.contains(RetryOn::GrpcUnavailable)
                            && outbound.replayable();
                        match eligible
                            .then(|| {
                                secure_retry(pool, &tried, now_ms, RetryReason::GrpcUnavailable)
                            })
                            .flatten()
                        {
                            Some(selection) => {
                                next = Some(selection);
                                drop(response);
                                backend.active.fetch_sub(1, Ordering::Relaxed);
                                ex.active = None;
                                continue;
                            }
                            None => {
                                return forward(
                                    ex,
                                    response,
                                    downstream_upgrade.take(),
                                    response_post,
                                    member,
                                    elapsed_us,
                                    true,
                                );
                            }
                        }
                    }
                }
                if !status.is_server_error() {
                    backend.metrics.record(Outcome::Success);
                    backend
                        .ewma
                        .observe(elapsed_us, now_ms, settings.ewma_decay);
                    ticket.success(&settings.breaker);
                    return forward(
                        ex,
                        response,
                        downstream_upgrade.take(),
                        response_post,
                        member,
                        elapsed_us,
                        grpc_code.is_some(),
                    );
                }
                backend.metrics.record(Outcome::Http5xx);
                backend
                    .ewma
                    .observe(penalty_us, now_ms, settings.ewma_decay);
                ticket.failure(&settings.breaker, now_ms);
                let eligible = !last
                    && matches!(status.as_u16(), 502..=504)
                    && idempotent
                    && settings.retry.on.contains(RetryOn::GatewayError)
                    && outbound.replayable();
                match eligible
                    .then(|| secure_retry(pool, &tried, now_ms, RetryReason::GatewayError))
                    .flatten()
                {
                    Some(selection) => {
                        next = Some(selection);
                        drop(response);
                        backend.active.fetch_sub(1, Ordering::Relaxed);
                        ex.active = None;
                        continue;
                    }
                    // No retry possible: the client gets the upstream's own error response.
                    None => {
                        return forward(
                            ex,
                            response,
                            downstream_upgrade.take(),
                            response_post,
                            member,
                            elapsed_us,
                            grpc_code.is_some(),
                        );
                    }
                }
            }
            Some(Err(error)) => {
                if let Some(progress) = upload.as_ref() {
                    if progress.state() == UploadState::PayloadTooLarge {
                        drop(ticket);
                        backend.active.fetch_sub(1, Ordering::Relaxed);
                        ex.active = None;
                        metrics.reject(Reject::PayloadTooLarge);
                        return ex.local(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "request body too large\n",
                            None,
                        );
                    }
                    if progress.state() == UploadState::Failed {
                        // The client's body failed, not the backend.
                        drop(ticket);
                        backend.active.fetch_sub(1, Ordering::Relaxed);
                        ex.active = None;
                        metrics.reject(Reject::BadRequest);
                        return ex.local(
                            StatusCode::BAD_REQUEST,
                            "request body interrupted\n",
                            None,
                        );
                    }
                }
                let connect = error.is_connect();
                backend.metrics.record(if connect {
                    Outcome::ConnectError
                } else {
                    Outcome::Reset
                });
                backend
                    .ewma
                    .observe(penalty_us, now_ms, settings.ewma_decay);
                ticket.failure(&settings.breaker, now_ms);
                warn!(upstream = backend.url, attempt = attempt + 1, error = %error_chain(&error), "upstream request failed");
                if connect {
                    failure = Some((StatusCode::BAD_GATEWAY, "upstream connect failed\n"));
                    (RetryOn::ConnectFailure, RetryReason::ConnectFailure)
                } else {
                    failure = Some((StatusCode::BAD_GATEWAY, "upstream request failed\n"));
                    (RetryOn::Reset, RetryReason::Reset)
                }
            }
            None => {
                backend.metrics.record(Outcome::Timeout);
                backend
                    .ewma
                    .observe(penalty_us, now_ms, settings.ewma_decay);
                ticket.failure(&settings.breaker, now_ms);
                warn!(
                    upstream = backend.url,
                    attempt = attempt + 1,
                    timeout_ms = timeout.as_millis() as u64,
                    "upstream request timed out"
                );
                failure = Some((StatusCode::GATEWAY_TIMEOUT, "upstream timeout\n"));
                (RetryOn::Timeout, RetryReason::Timeout)
            }
        };
        backend.active.fetch_sub(1, Ordering::Relaxed);
        ex.active = None;
        let eligible = !last
            && (retry_on == RetryOn::ConnectFailure || idempotent)
            && settings.retry.on.contains(retry_on)
            && outbound.replayable();
        match eligible
            .then(|| secure_retry(pool, &tried, now_ms, reason))
            .flatten()
        {
            Some(selection) => next = Some(selection),
            None => break,
        }
    }

    let (status, message) =
        failure.unwrap_or((StatusCode::SERVICE_UNAVAILABLE, "no healthy upstream\n"));
    ex.local(status, message, None)
}

/// Picks an untried backend for a retry and, only if there is one, takes a retry from the
/// pool's budget. Returns `None` (and spends nothing) when no retry can happen.
fn secure_retry(
    pool: &Pool,
    tried: &[usize],
    now_ms: u64,
    reason: RetryReason,
) -> Option<Selection> {
    let selection = pool.select(tried, now_ms)?;
    if pool
        .state
        .retry_budget
        .try_withdraw(&pool.settings.retry, now_ms)
    {
        pool.state.metrics.retry(reason);
        Some(selection)
    } else {
        pool.state
            .metrics
            .retry_budget_exhausted
            .fetch_add(1, Ordering::Relaxed);
        pool.members[selection.index]
            .backend
            .breaker
            .release(selection.ticket);
        None
    }
}

enum Upload<T> {
    /// The upstream answered (or failed) before the body finished uploading.
    Responded(T),
    /// The whole body was handed to the upstream connection.
    Sent,
    /// No body progress for the idle timeout.
    Stalled,
    /// The client's body ended in an error.
    ClientFailed,
    /// The streamed body exceeded `max_request_body_bytes`.
    PayloadTooLarge,
}

/// Waits for a streamed upload to finish, resetting the idle timeout on every chunk.
async fn await_upload<F>(
    response: &mut F,
    progress: &UploadProgress,
    idle: Duration,
) -> Upload<F::Output>
where
    F: std::future::Future + Unpin,
{
    loop {
        let notified = progress.changed();
        tokio::pin!(notified);
        notified.as_mut().enable();
        match progress.state() {
            UploadState::Sent => return Upload::Sent,
            UploadState::Failed => return Upload::ClientFailed,
            UploadState::PayloadTooLarge => return Upload::PayloadTooLarge,
            UploadState::Sending => {}
        }
        let chunks = progress.chunks();
        tokio::select! {
            output = &mut *response => return Upload::Responded(output),
            _ = &mut notified => {}
            _ = time::sleep(idle) => {
                if progress.chunks() == chunks && progress.state() == UploadState::Sending {
                    return Upload::Stalled;
                }
            }
        }
    }
}

struct ResponsePost {
    method: Method,
    downstream_tls: bool,
    downstream_version: Version,
    accept_encoding: Option<compress::Encoding>,
    request_origin: Option<String>,
    cache_miss: Option<(Arc<ResponseCache>, CacheKey, HeaderMap)>,
    bypass_cache_header: bool,
    is_grpc: bool,
    h2_connect_tunnel: bool,
}

#[allow(clippy::too_many_arguments)]
fn build_attempt(
    headers: &mut HeaderMap,
    method: &Method,
    backend: &Backend,
    path_and_query: &PathAndQuery,
    version: Version,
    preserve_host: bool,
    body: ProxyBody,
    last: bool,
    h2_protocol: Option<hyper::ext::Protocol>,
) -> Request<ProxyBody> {
    let mut uri = uri::Parts::default();
    uri.scheme = Some(backend.scheme.clone());
    uri.authority = Some(backend.authority.clone());
    uri.path_and_query = Some(path_and_query.clone());
    let mut request = Request::new(body);
    *request.method_mut() = method.clone();
    *request.uri_mut() = Uri::from_parts(uri).expect("scheme, authority and path were validated");
    *request.version_mut() = version;
    if let Some(proto) = h2_protocol {
        request.extensions_mut().insert(proto);
    }
    // The last possible attempt takes the headers; earlier ones keep them for a retry.
    *request.headers_mut() = if last {
        std::mem::take(headers)
    } else {
        headers.clone()
    };
    if !preserve_host {
        request
            .headers_mut()
            .insert(HOST, backend.host_header.clone());
    }
    request
}

#[allow(clippy::too_many_arguments)]
fn forward(
    mut ex: Exchange,
    mut response: Response<ProxyBody>,
    downstream_upgrade: Option<OnUpgrade>,
    post: ResponsePost,
    member: usize,
    elapsed_us: u64,
    grpc_header_seen: bool,
) -> Response<ProxyBody> {
    let upstream_status = response.status();
    if upstream_status == StatusCode::SWITCHING_PROTOCOLS
        || (post.h2_connect_tunnel && upstream_status.is_success())
    {
        let Some(downstream) = downstream_upgrade else {
            ex.error = Some("unsolicited upgrade from upstream");
            return ex.local(StatusCode::BAD_GATEWAY, "invalid upstream response\n", None);
        };
        let upstream = hyper::upgrade::on(&mut response);
        let (mut parts, _) = response.into_parts();
        if post.h2_connect_tunnel {
            // RFC 8441 Extended CONNECT replies 200 OK downstream with no Upgrade/Connection headers.
            parts.status = StatusCode::OK;
            headers::remove_hop_by_hop(&mut parts.headers, true);
            ex.snapshot
                .metrics
                .h2_connect_ws_total
                .fetch_add(1, Ordering::Relaxed);
        } else {
            let protocol = parts.headers.get(UPGRADE).cloned();
            headers::remove_hop_by_hop(&mut parts.headers, false);
            parts
                .headers
                .insert(CONNECTION, HeaderValue::from_static("upgrade"));
            if let Some(protocol) = protocol {
                parts.headers.insert(UPGRADE, protocol);
            }
        }
        parts
            .headers
            .insert(X_REQUEST_ID.clone(), ex.request_id.clone());
        ex.status = parts.status.as_u16();
        // The tunnel inherits the backend's in-flight count; the exchange stops tracking it.
        if let (Some(route), Some(active_member)) = (ex.route, ex.active.take()) {
            upgrade::spawn_tunnel(
                upgrade::ActiveSlot::new(ex.snapshot.clone(), route, active_member),
                downstream,
                upstream,
            );
        }
        return Response::from_parts(parts, GuardedBody::new(empty(), ex).boxed_unsync());
    }

    ex.status = upstream_status.as_u16();
    let (mut parts, mut body) = response.into_parts();
    headers::remove_hop_by_hop(&mut parts.headers, false);

    if post.is_grpc && !grpc_header_seen {
        body = ProxyBody::new(GrpcInspectBody {
            inner: body,
            snapshot: ex.snapshot.clone(),
            route_idx: ex.route,
            member,
            elapsed_us,
            grpc_status: ex.grpc_status.clone(),
        });
    }

    if let Some((resp_cache, key, orig_req_headers)) = post.cache_miss {
        let default_ttl = ex
            .route
            .map(|idx| ex.snapshot.routes[idx].cache.default_ttl)
            .unwrap_or(Duration::ZERO);
        if let Some(plan) = cache::plan_store(
            key,
            &orig_req_headers,
            parts.status,
            &parts.headers,
            default_ttl,
            resp_cache.spec.max_entry_bytes,
        ) {
            body = ProxyBody::new(TeeCacheBody::new(body, resp_cache, plan));
        }
        parts
            .headers
            .insert("x-cache", HeaderValue::from_static("MISS"));
    } else if post.bypass_cache_header {
        parts
            .headers
            .insert("x-cache", HeaderValue::from_static("BYPASS"));
    }

    if let Some(route_idx) = ex.route {
        let route = &*ex.snapshot.routes[route_idx];
        if let Some(rules) = &route.response_headers {
            security::apply_header_mutations(rules, &mut parts.headers);
        }
        if let Some(cors) = &route.cors {
            security::apply_cors_response(cors, post.request_origin.as_deref(), &mut parts.headers);
        }
        let resp = Response::from_parts(parts, body);
        let mut compressed = compress::maybe_compress(
            resp,
            &post.method,
            post.accept_encoding,
            &route.compression,
            &ex.snapshot.metrics,
        );
        attach_alt_svc(
            compressed.headers_mut(),
            &ex.snapshot,
            post.downstream_tls,
            post.downstream_version,
        );
        compressed
            .headers_mut()
            .insert(X_REQUEST_ID.clone(), ex.request_id.clone());
        return compressed.map(|b| GuardedBody::new(b, ex).boxed_unsync());
    }

    attach_alt_svc(
        &mut parts.headers,
        &ex.snapshot,
        post.downstream_tls,
        post.downstream_version,
    );
    parts
        .headers
        .insert(X_REQUEST_ID.clone(), ex.request_id.clone());
    Response::from_parts(parts, GuardedBody::new(body, ex).boxed_unsync())
}

fn attach_alt_svc(headers: &mut HeaderMap, snap: &Snapshot, tls: bool, version: Version) {
    if !tls || version == Version::HTTP_3 || headers.contains_key(ALT_SVC) {
        return;
    }
    let port = snap.h3_port.load(Ordering::Relaxed);
    if port != 0
        && let Ok(val) = HeaderValue::from_str(&format!("h3=\":{port}\"; ma=86400"))
    {
        headers.insert(ALT_SVC, val);
    }
}

fn is_grpc_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            ct.trim_start()
                .get(..16)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("application/grpc"))
        })
}

fn parse_grpc_status(headers: &HeaderMap) -> Option<u8> {
    headers
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u8>().ok())
        .filter(|&code| code <= 16)
}

fn is_grpc_server_failure(code: u8) -> bool {
    // UNKNOWN(2), DEADLINE_EXCEEDED(4), INTERNAL(13), UNAVAILABLE(14), DATA_LOSS(15)
    matches!(code, 2 | 4 | 13 | 14 | 15)
}

pin_project! {
    /// Inspects trailing HTTP/2 `grpc-status` headers on streaming gRPC responses.
    struct GrpcInspectBody<B> {
        #[pin]
        inner: B,
        snapshot: Arc<Snapshot>,
        route_idx: Option<usize>,
        member: usize,
        elapsed_us: u64,
        grpc_status: Arc<AtomicU8>,
    }
}

impl<B> http_body::Body for GrpcInspectBody<B>
where
    B: http_body::Body<Data = Bytes, Error = BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let next = ready!(this.inner.poll_frame(cx));
        if let Some(Ok(ref frame)) = next
            && let Some(trailers) = frame.trailers_ref()
            && let Some(code) = parse_grpc_status(trailers)
        {
            this.grpc_status.store(code, Ordering::Relaxed);
            this.snapshot.metrics.grpc_status(code);
            if is_grpc_server_failure(code)
                && let Some(route_idx) = *this.route_idx
                && let Some(route) = this.snapshot.routes.get(route_idx)
                && let Some(member) = route.pool.members.get(*this.member)
            {
                let backend = &member.backend;
                let now_ms = this.snapshot.clock.now_ms();
                backend.metrics.record(Outcome::Http5xx);
                backend
                    .ewma
                    .observe(*this.elapsed_us, now_ms, route.pool.settings.ewma_decay);
                if let Some(ticket) = backend.breaker.admit(now_ms, &route.pool.settings.breaker) {
                    backend
                        .breaker
                        .on_failure(ticket, &route.pool.settings.breaker, now_ms);
                }
            }
        }
        Poll::Ready(next)
    }
}

struct HedgeLeg<'a> {
    leg_index: u32,
    member: usize,
    backend: &'a Backend,
    ticket: Option<Ticket>,
    active: bool,
    sent: Instant,
    future: Pin<Box<time::Timeout<ResponseFuture>>>,
}

impl Drop for HedgeLeg<'_> {
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            self.backend.breaker.release(ticket);
        }
        if self.active {
            self.active = false;
            self.backend.active.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

fn secure_hedge(pool: &Pool, tried: &[usize], now_ms: u64) -> Option<Selection> {
    let selection = pool.select(tried, now_ms)?;
    if pool
        .state
        .retry_budget
        .try_withdraw(&pool.settings.retry, now_ms)
    {
        pool.state.metrics.hedges.fetch_add(1, Ordering::Relaxed);
        Some(selection)
    } else {
        pool.state
            .metrics
            .hedge_budget_exhausted
            .fetch_add(1, Ordering::Relaxed);
        pool.members[selection.index]
            .backend
            .breaker
            .release(selection.ticket);
        None
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_hedged(
    mut ex: Exchange,
    route_index: usize,
    headers: &mut HeaderMap,
    method: &Method,
    path_and_query: &PathAndQuery,
    version: Version,
    preserve_host: bool,
    outbound: &mut Outbound,
    timeout: Duration,
    max_retry_attempts: u32,
    response_post: ResponsePost,
) -> Response<ProxyBody> {
    let snap = ex.snapshot.clone();
    let pool = &snap.routes[route_index].pool;
    let settings = &pool.settings;
    let max_hedge = settings.hedging.max_attempts;
    let hedge_delay = pool.effective_hedge_delay();

    let mut tried: SmallVec<[usize; 4]> = SmallVec::new();
    let Some(first) = pool.select(&tried, snap.clock.now_ms()) else {
        pool.state
            .metrics
            .no_healthy_backend
            .fetch_add(1, Ordering::Relaxed);
        snap.metrics.reject(Reject::NoHealthyBackend);
        return ex.local(
            StatusCode::SERVICE_UNAVAILABLE,
            "no healthy upstream\n",
            Some(1),
        );
    };

    let mut legs: SmallVec<[HedgeLeg<'_>; 4]> = SmallVec::new();
    let spawn_leg = |leg_index: u32,
                     selection: Selection,
                     tried: &mut SmallVec<[usize; 4]>,
                     headers: &mut HeaderMap,
                     outbound: &mut Outbound| {
        let member = selection.index;
        let backend = &pool.members[member].backend;
        tried.push(member);
        backend.active.fetch_add(1, Ordering::Relaxed);
        let req = build_attempt(
            headers,
            method,
            backend,
            path_and_query,
            version,
            preserve_host,
            outbound.next_body(),
            false,
            None,
        );
        HedgeLeg {
            leg_index,
            member,
            backend,
            ticket: Some(selection.ticket),
            active: true,
            sent: Instant::now(),
            future: Box::pin(time::timeout(timeout, pool.client.request(req))),
        }
    };

    legs.push(spawn_leg(0, first, &mut tried, headers, outbound));
    let mut legs_launched: u32 = 1;
    let mut retries_used: u32 = 0;
    let mut next_hedge_at = time::Instant::now() + hedge_delay;
    let mut last_error_response: Option<(usize, Duration, Response<ProxyBody>)> = None;
    let mut failure: Option<(usize, Duration, StatusCode, &'static str)> = None;

    while !legs.is_empty() {
        let can_hedge = legs_launched < max_hedge;
        let poll_legs = std::future::poll_fn(|cx: &mut Context<'_>| {
            for (idx, leg) in legs.iter_mut().enumerate() {
                if let Poll::Ready(result) = leg.future.as_mut().poll(cx) {
                    return Poll::Ready((idx, result));
                }
            }
            Poll::Pending
        });

        let completed = if can_hedge {
            tokio::select! {
                biased;
                res = poll_legs => Some(res),
                _ = time::sleep_until(next_hedge_at) => None,
            }
        } else {
            Some(poll_legs.await)
        };

        let Some((idx, result)) = completed else {
            if let Some(selection) = secure_hedge(pool, &tried, snap.clock.now_ms()) {
                legs.push(spawn_leg(
                    legs_launched,
                    selection,
                    &mut tried,
                    headers,
                    outbound,
                ));
                legs_launched += 1;
            }
            next_hedge_at = time::Instant::now() + hedge_delay;
            continue;
        };

        let mut leg = legs.swap_remove(idx);
        leg.active = false;
        leg.backend.active.fetch_sub(1, Ordering::Relaxed);
        let ticket = leg.ticket.take().expect("leg holds its ticket");
        let elapsed = leg.sent.elapsed();
        let elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        let penalty_us = elapsed_us.max((timeout.as_micros() as u64) / 2);
        leg.backend.metrics.response_time.observe(elapsed);
        let now_ms = snap.clock.now_ms();

        let retry_reason = match result {
            Ok(Ok(response)) => {
                let status = response.status();
                if !status.is_server_error() {
                    leg.backend.metrics.record(Outcome::Success);
                    leg.backend
                        .ewma
                        .observe(elapsed_us, now_ms, settings.ewma_decay);
                    leg.backend.breaker.on_success(ticket, &settings.breaker);
                    if leg.leg_index > 0 {
                        pool.state
                            .metrics
                            .hedge_wins
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    ex.upstream = Some(leg.member);
                    ex.attempts = legs_launched + retries_used;
                    ex.upstream_time = Some(elapsed);
                    let member = leg.member;
                    drop(legs);
                    return forward(ex, response, None, response_post, member, elapsed_us, false);
                }
                leg.backend.metrics.record(Outcome::Http5xx);
                leg.backend
                    .ewma
                    .observe(penalty_us, now_ms, settings.ewma_decay);
                leg.backend
                    .breaker
                    .on_failure(ticket, &settings.breaker, now_ms);
                last_error_response = Some((leg.member, elapsed, response));
                if matches!(status.as_u16(), 502..=504)
                    && settings.retry.on.contains(RetryOn::GatewayError)
                {
                    Some(RetryReason::GatewayError)
                } else {
                    None
                }
            }
            Ok(Err(error)) => {
                let connect = error.is_connect();
                leg.backend.metrics.record(if connect {
                    Outcome::ConnectError
                } else {
                    Outcome::Reset
                });
                leg.backend
                    .ewma
                    .observe(penalty_us, now_ms, settings.ewma_decay);
                leg.backend
                    .breaker
                    .on_failure(ticket, &settings.breaker, now_ms);
                warn!(
                    upstream = leg.backend.url,
                    attempt = leg.leg_index + 1,
                    error = %error_chain(&error),
                    "hedged upstream request failed"
                );
                if connect {
                    failure = Some((
                        leg.member,
                        elapsed,
                        StatusCode::BAD_GATEWAY,
                        "upstream connect failed\n",
                    ));
                    settings
                        .retry
                        .on
                        .contains(RetryOn::ConnectFailure)
                        .then_some(RetryReason::ConnectFailure)
                } else {
                    failure = Some((
                        leg.member,
                        elapsed,
                        StatusCode::BAD_GATEWAY,
                        "upstream request failed\n",
                    ));
                    settings
                        .retry
                        .on
                        .contains(RetryOn::Reset)
                        .then_some(RetryReason::Reset)
                }
            }
            Err(_) => {
                leg.backend.metrics.record(Outcome::Timeout);
                leg.backend
                    .ewma
                    .observe(penalty_us, now_ms, settings.ewma_decay);
                leg.backend
                    .breaker
                    .on_failure(ticket, &settings.breaker, now_ms);
                failure = Some((
                    leg.member,
                    elapsed,
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream timeout\n",
                ));
                settings
                    .retry
                    .on
                    .contains(RetryOn::Timeout)
                    .then_some(RetryReason::Timeout)
            }
        };

        if legs.is_empty()
            && retries_used + 1 < max_retry_attempts
            && let Some(reason) = retry_reason
            && let Some(selection) = secure_retry(pool, &tried, now_ms, reason)
        {
            retries_used += 1;
            legs.push(spawn_leg(
                legs_launched + retries_used - 1,
                selection,
                &mut tried,
                headers,
                outbound,
            ));
        }
    }

    ex.attempts = legs_launched + retries_used;
    if let Some((member, elapsed, response)) = last_error_response {
        ex.upstream = Some(member);
        ex.upstream_time = Some(elapsed);
        let elapsed_us = u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX);
        return forward(ex, response, None, response_post, member, elapsed_us, false);
    }
    let (status, message) = match failure {
        Some((member, elapsed, status, msg)) => {
            ex.upstream = Some(member);
            ex.upstream_time = Some(elapsed);
            (status, msg)
        }
        None => (StatusCode::SERVICE_UNAVAILABLE, "no healthy upstream\n"),
    };
    ex.local(status, message, None)
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    let mut parsed: Option<u64> = None;
    for value in headers.get_all(CONTENT_LENGTH) {
        let len: u64 = value.to_str().ok()?.trim().parse().ok()?;
        match parsed {
            Some(prev) if prev != len => return None,
            None => parsed = Some(len),
            _ => {}
        }
    }
    parsed
}

/// The host a request is addressed to, without a port: the URI authority for HTTP/2 and
/// absolute-form requests, else the Host header.
fn request_host<B>(req: &Request<B>) -> Option<&str> {
    if let Some(host) = req.uri().host() {
        return Some(host);
    }
    let host = req.headers().get(HOST)?.to_str().ok()?;
    Some(match host.rfind(':') {
        Some(index) if !host[index..].contains(']') => &host[..index],
        _ => host,
    })
}

fn error_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}

enum Outbound {
    Empty,
    Buffered(Bytes),
    Streaming(Option<ProxyBody>, Arc<UploadProgress>),
}

impl Outbound {
    fn next_body(&mut self) -> ProxyBody {
        match self {
            Self::Empty => empty(),
            Self::Buffered(bytes) => full(bytes.clone()),
            Self::Streaming(body, progress) => body
                .take()
                .map(|body| TrackedBody::new(body, progress.clone()).boxed_unsync())
                .unwrap_or_else(empty),
        }
    }

    fn progress(&self) -> Option<Arc<UploadProgress>> {
        match self {
            Self::Streaming(_, progress) => Some(progress.clone()),
            _ => None,
        }
    }

    fn replayable(&self) -> bool {
        !matches!(self, Self::Streaming(..))
    }

    fn shadow_body(&self, max_bytes: usize) -> Option<Bytes> {
        match self {
            Self::Empty => Some(Bytes::new()),
            Self::Buffered(bytes) if bytes.len() <= max_bytes => Some(bytes.clone()),
            _ => None,
        }
    }
}

/// Resolves a breaker admission exactly once; if the request is abandoned first, a half-open
/// probe slot is returned instead of leaking.
struct TicketGuard<'a> {
    breaker: &'a Breaker,
    ticket: Option<Ticket>,
}

impl TicketGuard<'_> {
    fn success(mut self, settings: &BreakerSettings) {
        if let Some(ticket) = self.ticket.take() {
            self.breaker.on_success(ticket, settings);
        }
    }

    fn failure(mut self, settings: &BreakerSettings, now_ms: u64) {
        if let Some(ticket) = self.ticket.take() {
            self.breaker.on_failure(ticket, settings, now_ms);
        }
    }
}

impl Drop for TicketGuard<'_> {
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            self.breaker.release(ticket);
        }
    }
}

/// Everything known about one request, held until its response body completes.
struct Exchange {
    snapshot: Arc<Snapshot>,
    started: Instant,
    started_unix_ns: u64,
    method: Method,
    /// Path without the query string; used by access logging and OTLP spans.
    path: Option<Box<str>>,
    otel_target: Option<Box<str>>,
    protocol: &'static str,
    is_grpc: bool,
    cache_status: Option<&'static str>,
    grpc_status: Arc<AtomicU8>,
    client: IpAddr,
    request_id: HeaderValue,
    trace: TraceContext,
    admitted: bool,
    route: Option<usize>,
    /// Pool member that served (or last attempted) the request.
    upstream: Option<usize>,
    /// Pool member whose in-flight count this exchange holds.
    active: Option<usize>,
    attempts: u32,
    upstream_time: Option<Duration>,
    status: u16,
    bytes: u64,
    error: Option<&'static str>,
    pool_permit: Option<OwnedSemaphorePermit>,
    shadow_tx: Option<tokio::sync::oneshot::Sender<PrimaryOutcome>>,
}

impl Exchange {
    fn new<B>(snapshot: Arc<Snapshot>, conn: &ConnInfo, req: &Request<B>) -> Self {
        snapshot.metrics.requests.inc(0);
        let trace = TraceContext::from_headers(req.headers());
        let request_id = req
            .headers()
            .get(&X_REQUEST_ID)
            .filter(|value| headers::valid_request_id(value))
            .cloned()
            .unwrap_or_else(|| trace.request_id());
        let access_log = snapshot.global.access_log;
        let record_otel = snapshot
            .otel
            .as_ref()
            .is_some_and(|handle| handle.should_sample());
        let protocol = match req.version() {
            Version::HTTP_3 => "h3",
            Version::HTTP_2 => "h2",
            _ => "http/1.1",
        };
        Self {
            snapshot,
            started: Instant::now(),
            started_unix_ns: if record_otel { otel::unix_ns_now() } else { 0 },
            method: req.method().clone(),
            path: access_log.then(|| req.uri().path().into()),
            otel_target: record_otel.then(|| req.uri().path().into()),
            protocol,
            is_grpc: is_grpc_content_type(req.headers()),
            cache_status: None,
            grpc_status: Arc::new(AtomicU8::new(255)),
            client: conn.peer.ip(),
            request_id,
            trace,
            admitted: false,
            route: None,
            upstream: None,
            active: None,
            attempts: 0,
            upstream_time: None,
            status: CLIENT_CLOSED,
            bytes: 0,
            error: None,
            pool_permit: None,
            shadow_tx: None,
        }
    }

    /// A response generated by the proxy itself.
    fn local(
        mut self,
        status: StatusCode,
        message: &'static str,
        retry_after: Option<u64>,
    ) -> Response<ProxyBody> {
        self.status = status.as_u16();
        let mut builder = Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .header(X_REQUEST_ID.clone(), self.request_id.clone());
        if let Some(seconds) = retry_after {
            builder = builder.header(RETRY_AFTER, seconds);
        }
        builder
            .body(GuardedBody::new(full(message), self).boxed_unsync())
            .expect("static response parts are valid")
    }
}

impl BodyObserver for Exchange {
    fn on_data(&mut self, bytes: usize) {
        self.bytes += bytes as u64;
    }

    fn on_error(&mut self) {
        self.error.get_or_insert("response body interrupted");
    }
}

impl Drop for Exchange {
    fn drop(&mut self) {
        let elapsed = self.started.elapsed();
        if let Some(tx) = self.shadow_tx.take()
            && self.status != CLIENT_CLOSED
        {
            let _ = tx.send(PrimaryOutcome {
                status: self.status,
                latency_us: u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX),
            });
        }
        let snap = &*self.snapshot;
        if self.admitted {
            snap.metrics.release();
        }
        let route = self.route.map(|index| &*snap.routes[index]);
        if let Some(route) = route {
            if let Some(member) = self.active {
                route.pool.members[member]
                    .backend
                    .active
                    .fetch_sub(1, Ordering::Relaxed);
            }
            route.metrics.responses.record(self.status);
            route.metrics.duration.observe(elapsed);
        }
        let upstream = route
            .zip(self.upstream)
            .map(|(route, member)| route.pool.members[member].backend.url);
        if let Some(otel) = &snap.otel
            && let Some(target) = self.otel_target.take()
        {
            let elapsed_ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
            let grpc_code = self.grpc_status.load(Ordering::Relaxed);
            otel.try_record(SpanRecord {
                trace_id: self.trace.trace_id,
                span_id: self.trace.span_id,
                parent_span_id: self.trace.parent_id,
                name: format!("{} {}", self.method, target),
                start_unix_ns: self.started_unix_ns,
                end_unix_ns: self.started_unix_ns.saturating_add(elapsed_ns),
                http_method: self.method.as_str().to_owned(),
                http_target: target.into_string(),
                http_status: self.status,
                route: route.map_or_else(|| "-".into(), |r| r.name.to_string()),
                upstream,
                protocol: self.protocol,
                cache_status: self.cache_status,
                grpc_status: (grpc_code <= 16).then_some(grpc_code),
                error: self.error,
            });
        }
        if !snap.global.access_log {
            return;
        }
        accesslog::record(&accesslog::Entry {
            request_id: self.request_id.as_bytes(),
            trace_id: self.trace.trace_id,
            span_id: self.trace.span_id,
            client: self.client,
            method: self.method.as_str(),
            path: self.path.as_deref().unwrap_or(""),
            route: route.map_or("-", |route| &route.name),
            upstream: upstream.unwrap_or("-"),
            status: self.status,
            attempts: self.attempts,
            duration: elapsed,
            upstream_time: self.upstream_time,
            bytes: self.bytes,
            error: self.error,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_host_strips_ports_but_not_ipv6_brackets() {
        let request = |host: &str| Request::get("/").header(HOST, host).body(()).unwrap();
        assert_eq!(
            request_host(&request("example.com:8080")),
            Some("example.com")
        );
        assert_eq!(request_host(&request("example.com")), Some("example.com"));
        assert_eq!(request_host(&request("[::1]")), Some("[::1]"));
        assert_eq!(request_host(&request("[::1]:80")), Some("[::1]"));
        let absolute = Request::get("http://abs.example/x").body(()).unwrap();
        assert_eq!(request_host(&absolute), Some("abs.example"));
    }

    #[test]
    fn content_length_parses_only_valid_values() {
        let mut headers = HeaderMap::new();
        assert_eq!(content_length(&headers), None);
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("42"));
        assert_eq!(content_length(&headers), Some(42));
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("42"));
        assert_eq!(content_length(&headers), Some(42));
        headers.append(CONTENT_LENGTH, HeaderValue::from_static("99"));
        assert_eq!(content_length(&headers), None);
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("nope"));
        assert_eq!(content_length(&headers), None);
    }
}
