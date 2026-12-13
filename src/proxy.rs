//! The data-plane request path.
//!
//! For each request: global admission, route match, rate limit, pool admission, then up to
//! `retry.attempts` upstream attempts on distinct backends. The response body is streamed back
//! wrapped in an [`Exchange`], which holds the request's permits and in-flight counts until the
//! last byte is sent (or the client goes away) and then records metrics and the access log.

use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use bytes::Bytes;
use http::{
    HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
    header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, RETRY_AFTER, UPGRADE},
    uri::PathAndQuery,
};
use http_body::Body as _;
use http_body_util::BodyExt;
use hyper::{body::Incoming, upgrade::OnUpgrade};
use smallvec::SmallVec;
use tokio::{sync::OwnedSemaphorePermit, time};
use tracing::{info, warn};

use crate::{
    body::{BodyObserver, BoxError, GuardedBody, ProxyBody, empty, full},
    breaker::Ticket,
    config::{BreakerSettings, RetryOn, UpstreamProtocol},
    headers::{self, X_REQUEST_ID},
    limits::Shed,
    metrics::{Outcome, Reject, RetryReason},
    ratelimit::Decision,
    retry,
    runtime::{Backend, Route, Shared},
    trace::{TRACEPARENT, TraceContext},
    upgrade,
};

/// Facts about the downstream connection a request arrived on.
pub(crate) struct ConnInfo {
    pub peer: SocketAddr,
    pub tls: bool,
}

/// Status logged when the client disconnects before a response is produced (nginx's 499).
const CLIENT_CLOSED: u16 = 499;

pub(crate) async fn handle(
    shared: Arc<Shared>,
    conn: Arc<ConnInfo>,
    mut req: Request<Incoming>,
) -> Response<ProxyBody> {
    let snapshot = shared.snapshot.load_full();
    let mut ex = Exchange::new(shared.clone(), &conn, &req, snapshot.global.access_log);

    let Ok(permit) = snapshot.concurrency.clone().try_acquire_owned() else {
        shared.metrics.reject(Reject::GlobalOverload);
        return ex.local(
            StatusCode::SERVICE_UNAVAILABLE,
            "proxy overloaded\n",
            Some(1),
        );
    };
    ex.global_permit = Some(permit);

    let route = {
        let host = request_host(&req);
        snapshot
            .route_for(host, req.uri().path(), req.headers())
            .cloned()
    };
    let Some(route) = route else {
        shared.metrics.reject(Reject::NoRoute);
        return ex.local(StatusCode::NOT_FOUND, "no route\n", None);
    };
    ex.route = Some(route.clone());

    if let Some(limiter) = &route.rate_limit {
        let client = headers::client_ip(
            req.headers(),
            conn.peer.ip(),
            snapshot.global.trust_forwarded_headers,
        );
        match limiter.check(req.headers(), client, shared.clock.now_ns()) {
            Decision::Allow => {}
            Decision::AllowUntracked => {
                shared
                    .metrics
                    .rate_limit_table_full
                    .fetch_add(1, Ordering::Relaxed);
            }
            Decision::Deny(wait) => {
                shared.metrics.reject(Reject::RateLimited);
                let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
                return ex.local(
                    StatusCode::TOO_MANY_REQUESTS,
                    "rate limit exceeded\n",
                    Some(seconds.max(1)),
                );
            }
        }
    }

    let pool = route.pool.clone();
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
                shared.metrics.reject(reason);
                return ex.local(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "upstream pool saturated\n",
                    Some(1),
                );
            }
        }
    }

    let upgrade = (req.version() == Version::HTTP_11 && headers::wants_upgrade(req.headers()))
        .then(|| {
            let protocol = req.headers().get(UPGRADE).cloned();
            (hyper::upgrade::on(&mut req), protocol)
        });
    if upgrade.is_some() && pool.settings.transport.protocol == UpstreamProtocol::Http2 {
        return ex.local(
            StatusCode::NOT_IMPLEMENTED,
            "protocol upgrades need an HTTP/1.1 upstream pool\n",
            None,
        );
    }

    let (mut parts, body) = req.into_parts();
    let path_and_query = {
        let original = parts
            .uri
            .path_and_query()
            .map(PathAndQuery::as_str)
            .unwrap_or("/");
        match route.rewrite(original).parse::<PathAndQuery>() {
            Ok(rewritten) => rewritten,
            Err(_) => {
                shared.metrics.reject(Reject::BadRequest);
                return ex.local(StatusCode::BAD_REQUEST, "invalid request target\n", None);
            }
        }
    };

    let settings = &pool.settings;
    let trust = snapshot.global.trust_forwarded_headers;
    let original_host = parts.headers.get(HOST).cloned().or_else(|| {
        parts
            .uri
            .authority()
            .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok())
    });
    headers::remove_hop_by_hop(
        &mut parts.headers,
        settings.transport.protocol == UpstreamProtocol::Http2,
    );
    headers::set_forwarded_for(&mut parts.headers, &conn.peer.ip().to_string(), trust);
    headers::set_forwarded_proto_host(&mut parts.headers, conn.tls, original_host.as_ref(), trust);
    parts
        .headers
        .insert(X_REQUEST_ID.clone(), ex.request_id.clone());
    parts.headers.insert(TRACEPARENT, ex.trace.header_value());
    if let Some((_, protocol)) = &upgrade {
        parts
            .headers
            .insert(CONNECTION, HeaderValue::from_static("upgrade"));
        if let Some(protocol) = protocol {
            parts.headers.insert(UPGRADE, protocol.clone());
        }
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
        UpstreamProtocol::Http2 => Version::HTTP_2,
    };
    let timeout = route.timeout.unwrap_or(settings.request_timeout);

    let mut max_attempts = if upgrade.is_some() {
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
        match time::timeout(timeout, body.collect()).await {
            Ok(Ok(collected)) => Outbound::Buffered(collected.to_bytes()),
            Ok(Err(_)) => {
                shared.metrics.reject(Reject::BadRequest);
                return ex.local(
                    StatusCode::BAD_REQUEST,
                    "failed to read request body\n",
                    None,
                );
            }
            Err(_) => {
                return ex.local(StatusCode::REQUEST_TIMEOUT, "request body timeout\n", None);
            }
        }
    } else {
        // An unbounded or large body is streamed with backpressure and cannot be replayed.
        max_attempts = 1;
        Outbound::Streaming(Some(body))
    };

    if max_attempts > 1 {
        pool.state.retry_budget.deposit(&settings.retry);
    }
    let idempotent = retry::is_idempotent(&parts.method);
    let mut tried: SmallVec<[usize; 4]> = SmallVec::new();
    let mut failure: Option<(StatusCode, &'static str)> = None;
    let mut upgrade = upgrade.map(|(on_upgrade, _)| on_upgrade);

    for attempt in 0..max_attempts {
        if attempt > 0 {
            let delay = retry::backoff(attempt, &settings.retry);
            if !delay.is_zero() {
                time::sleep(delay).await;
            }
        }
        let Some(selection) = pool.select(&tried, shared.clock.now_ms()) else {
            if attempt == 0 {
                pool.state
                    .metrics
                    .no_healthy_backend
                    .fetch_add(1, Ordering::Relaxed);
                shared.metrics.reject(Reject::NoHealthyBackend);
                return ex.local(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "no healthy upstream\n",
                    Some(1),
                );
            }
            break;
        };
        tried.push(selection.index);
        let backend = pool.members[selection.index].backend.clone();
        let mut ticket = TicketGuard {
            backend: backend.clone(),
            ticket: Some(selection.ticket),
        };
        let active = ActiveGuard::new(backend.clone());
        ex.upstream = Some(backend.clone());
        ex.attempts = attempt + 1;

        let last = attempt + 1 == max_attempts;
        let request = build_attempt(
            &mut parts.headers,
            &parts.method,
            &backend,
            &path_and_query,
            version,
            route.preserve_host,
            outbound.next_body(),
            last,
        );
        let sent = Instant::now();
        let result = time::timeout(timeout, pool.client.request(request)).await;
        let elapsed = sent.elapsed();
        backend.metrics.response_time.observe(elapsed);
        ex.upstream_time = Some(elapsed);
        let now_ms = shared.clock.now_ms();

        let (retry_on, reason) = match result {
            Ok(Ok(response)) => {
                let status = response.status();
                if !status.is_server_error() {
                    backend.metrics.record(Outcome::Success);
                    ticket.success(&settings.breaker);
                    return forward(ex, response, active, upgrade.take());
                }
                backend.metrics.record(Outcome::Http5xx);
                ticket.failure(&settings.breaker, now_ms);
                let gateway = matches!(status.as_u16(), 502..=504);
                let retry = !last
                    && gateway
                    && idempotent
                    && settings.retry.on.contains(RetryOn::GatewayError)
                    && outbound.replayable()
                    && withdraw(&pool, now_ms, RetryReason::GatewayError);
                if !retry {
                    return forward(ex, response, active, upgrade.take());
                }
                failure = Some((status, "upstream unavailable\n"));
                continue;
            }
            Ok(Err(error)) => {
                let connect = error.is_connect();
                backend.metrics.record(if connect {
                    Outcome::ConnectError
                } else {
                    Outcome::Reset
                });
                ticket.failure(&settings.breaker, now_ms);
                warn!(upstream = %backend.url, attempt = attempt + 1, error = %error_chain(&error), "upstream request failed");
                if connect {
                    failure = Some((StatusCode::BAD_GATEWAY, "upstream connect failed\n"));
                    (RetryOn::ConnectFailure, RetryReason::ConnectFailure)
                } else {
                    failure = Some((StatusCode::BAD_GATEWAY, "upstream request failed\n"));
                    (RetryOn::Reset, RetryReason::Reset)
                }
            }
            Err(_) => {
                backend.metrics.record(Outcome::Timeout);
                ticket.failure(&settings.breaker, now_ms);
                warn!(upstream = %backend.url, attempt = attempt + 1, timeout_ms = timeout.as_millis() as u64, "upstream request timed out");
                failure = Some((StatusCode::GATEWAY_TIMEOUT, "upstream timeout\n"));
                (RetryOn::Timeout, RetryReason::Timeout)
            }
        };
        let safe = retry_on == RetryOn::ConnectFailure || idempotent;
        let retry = !last
            && safe
            && settings.retry.on.contains(retry_on)
            && outbound.replayable()
            && withdraw(&pool, now_ms, reason);
        if !retry {
            break;
        }
    }

    let (status, message) =
        failure.unwrap_or((StatusCode::SERVICE_UNAVAILABLE, "no healthy upstream\n"));
    ex.local(status, message, None)
}

/// Takes a retry from the pool's budget, counting the outcome either way.
fn withdraw(pool: &crate::runtime::Pool, now_ms: u64, reason: RetryReason) -> bool {
    if pool
        .state
        .retry_budget
        .try_withdraw(&pool.settings.retry, now_ms)
    {
        pool.state.metrics.retry(reason);
        true
    } else {
        pool.state
            .metrics
            .retry_budget_exhausted
            .fetch_add(1, Ordering::Relaxed);
        false
    }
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
) -> Request<ProxyBody> {
    let uri = Uri::builder()
        .scheme(backend.scheme.clone())
        .authority(backend.authority.clone())
        .path_and_query(path_and_query.clone())
        .build()
        .expect("scheme, authority and path were validated");
    let mut request = Request::new(body);
    *request.method_mut() = method.clone();
    *request.uri_mut() = uri;
    *request.version_mut() = version;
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

fn forward(
    mut ex: Exchange,
    mut response: Response<Incoming>,
    active: ActiveGuard,
    downstream_upgrade: Option<OnUpgrade>,
) -> Response<ProxyBody> {
    ex.status = response.status().as_u16();
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(downstream) = downstream_upgrade else {
            ex.error = Some("unsolicited 101 from upstream");
            return ex.local(StatusCode::BAD_GATEWAY, "invalid upstream response\n", None);
        };
        let upstream = hyper::upgrade::on(&mut response);
        let (mut parts, _) = response.into_parts();
        let protocol = parts.headers.get(UPGRADE).cloned();
        headers::remove_hop_by_hop(&mut parts.headers, false);
        parts
            .headers
            .insert(CONNECTION, HeaderValue::from_static("upgrade"));
        if let Some(protocol) = protocol {
            parts.headers.insert(UPGRADE, protocol);
        }
        parts
            .headers
            .insert(X_REQUEST_ID.clone(), ex.request_id.clone());
        upgrade::spawn_tunnel(ex.shared.clone(), downstream, upstream, active);
        return Response::from_parts(parts, GuardedBody::new(empty(), ex).boxed_unsync());
    }
    let (mut parts, body) = response.into_parts();
    headers::remove_hop_by_hop(&mut parts.headers, false);
    parts
        .headers
        .insert(X_REQUEST_ID.clone(), ex.request_id.clone());
    ex.active = Some(active);
    let body = body.map_err(BoxError::from);
    Response::from_parts(parts, GuardedBody::new(body, ex).boxed_unsync())
}

fn content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()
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
    Streaming(Option<Incoming>),
}

impl Outbound {
    fn next_body(&mut self) -> ProxyBody {
        match self {
            Self::Empty => empty(),
            Self::Buffered(bytes) => full(bytes.clone()),
            Self::Streaming(body) => body
                .take()
                .map(|body| body.map_err(BoxError::from).boxed_unsync())
                .unwrap_or_else(empty),
        }
    }

    fn replayable(&self) -> bool {
        !matches!(self, Self::Streaming(_))
    }
}

/// Resolves a breaker admission exactly once; if the request is abandoned first, a half-open
/// probe slot is returned instead of leaking.
struct TicketGuard {
    backend: Arc<Backend>,
    ticket: Option<Ticket>,
}

impl TicketGuard {
    fn success(&mut self, settings: &BreakerSettings) {
        if let Some(ticket) = self.ticket.take() {
            self.backend.breaker.on_success(ticket, settings);
        }
    }

    fn failure(&mut self, settings: &BreakerSettings, now_ms: u64) {
        if let Some(ticket) = self.ticket.take() {
            self.backend.breaker.on_failure(ticket, settings, now_ms);
        }
    }
}

impl Drop for TicketGuard {
    fn drop(&mut self) {
        if let Some(ticket) = self.ticket.take() {
            self.backend.breaker.release(ticket);
        }
    }
}

/// Counts a request against its backend for least-connections until dropped.
pub(crate) struct ActiveGuard(Arc<Backend>);

impl ActiveGuard {
    fn new(backend: Arc<Backend>) -> Self {
        backend.active.fetch_add(1, Ordering::Relaxed);
        Self(backend)
    }
}

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Everything known about one request, held until its response body completes.
struct Exchange {
    shared: Arc<Shared>,
    started: Instant,
    method: Method,
    /// Path without the query string; only captured when access logging is on.
    path: Option<Box<str>>,
    client: IpAddr,
    request_id: HeaderValue,
    trace: TraceContext,
    route: Option<Arc<Route>>,
    upstream: Option<Arc<Backend>>,
    attempts: u32,
    upstream_time: Option<Duration>,
    status: u16,
    bytes: u64,
    error: Option<&'static str>,
    access_log: bool,
    global_permit: Option<OwnedSemaphorePermit>,
    pool_permit: Option<OwnedSemaphorePermit>,
    active: Option<ActiveGuard>,
}

impl Exchange {
    fn new(
        shared: Arc<Shared>,
        conn: &ConnInfo,
        req: &Request<Incoming>,
        access_log: bool,
    ) -> Self {
        shared.metrics.requests.fetch_add(1, Ordering::Relaxed);
        shared.metrics.inflight.fetch_add(1, Ordering::Relaxed);
        let trace = TraceContext::from_headers(req.headers());
        let request_id = req
            .headers()
            .get(&X_REQUEST_ID)
            .filter(|value| headers::valid_request_id(value))
            .cloned()
            .unwrap_or_else(|| {
                HeaderValue::from_str(&trace.trace_id_hex()).expect("hex is a valid header value")
            });
        Self {
            shared,
            started: Instant::now(),
            method: req.method().clone(),
            path: access_log.then(|| req.uri().path().into()),
            client: conn.peer.ip(),
            request_id,
            trace,
            route: None,
            upstream: None,
            attempts: 0,
            upstream_time: None,
            status: CLIENT_CLOSED,
            bytes: 0,
            error: None,
            access_log,
            global_permit: None,
            pool_permit: None,
            active: None,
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
        self.shared.metrics.inflight.fetch_sub(1, Ordering::Relaxed);
        if let Some(route) = &self.route {
            route.metrics.responses.record(self.status);
            route.metrics.duration.observe(elapsed);
        }
        if !self.access_log {
            return;
        }
        info!(
            target: "the proxy::access",
            request_id = %String::from_utf8_lossy(self.request_id.as_bytes()),
            trace_id = %self.trace.trace_id_hex(),
            span_id = %self.trace.span_id_hex(),
            client = %self.client,
            method = %self.method,
            path = self.path.as_deref().unwrap_or(""),
            route = self.route.as_ref().map_or("-", |route| &route.name),
            upstream = self.upstream.as_ref().map_or("-", |backend| &backend.url),
            status = self.status,
            attempts = self.attempts,
            duration_ms = elapsed.as_secs_f64() * 1e3,
            upstream_ms = self.upstream_time.map(|t| t.as_secs_f64() * 1e3),
            bytes = self.bytes,
            error = self.error,
            "request"
        );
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
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("nope"));
        assert_eq!(content_length(&headers), None);
    }
}
