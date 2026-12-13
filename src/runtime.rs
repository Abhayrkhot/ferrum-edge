//! Runtime state: the immutable routing snapshot and the long-lived objects it points at.
//!
//! Configuration and runtime state are separate types. A [`Snapshot`] is rebuilt on every reload
//! and swapped atomically; requests already running keep the snapshot they started with. The
//! state that must survive a reload (backend health, breaker state, in-flight counts, counters,
//! warm connection pools, rate-limit buckets) lives in reference-counted objects that a new
//! snapshot adopts when the same pool, backend URL or route name appears in it again.

use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use hickory_resolver::TokioResolver;
use http::{
    HeaderValue,
    uri::{Authority, Scheme},
};
use tokio::{sync::watch, task::JoinHandle};
use tracing::{info, warn};

use crate::{
    balancer::PeakEwma,
    breaker::Breaker,
    cache::ResponseCache,
    client::{UpstreamClient, build_client},
    config::{
        Config, DiscoverySpec, GlobalSettings, HostMatcher, PoolLimits, PoolSettings, Resolved,
        ResolvedBackend, ResolvedRoute, RouteCacheSpec, TelemetrySpec,
    },
    discovery,
    error::{ProxyError, ProxyResult},
    health::{self, HealthState},
    limits::PoolLimiter,
    metrics::{BackendMetrics, GlobalMetrics, PoolMetrics, RouteMetrics},
    otel::OtelHandle,
    ratelimit::RateLimiter,
    retry::RetryBudget,
    security::RouteJwtValidator,
    shadow::{ShadowRoute, ShadowState},
    tls,
};

/// Resolves once the watched flag is true, or its sender is gone.
///
/// Used instead of `watch::Receiver::wait_for`, whose future holds a lock guard and is not
/// `Send`.
pub(crate) async fn stopped(receiver: &mut watch::Receiver<bool>) {
    loop {
        if *receiver.borrow_and_update() {
            return;
        }
        if receiver.changed().await.is_err() {
            return;
        }
    }
}

/// Monotonic milliseconds since the proxy started; cheap to compare and store in atomics.
#[derive(Clone, Copy)]
pub(crate) struct Clock {
    origin: Instant,
}

impl Clock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
    pub fn now_ms(&self) -> u64 {
        self.origin.elapsed().as_millis() as u64
    }
    pub fn now_ns(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

/// Returns a process-lifetime copy of `value`, shared by every caller that interns the same text.
///
/// Backend authorities are cloned into every upstream request (URI and Host header). Interned
/// `'static` strings make those clones free, instead of a reference-count increment on bytes that
/// every core shares. The set only grows with distinct backend addresses ever configured.
fn intern(value: &str) -> &'static str {
    static INTERNED: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
    let mut set = INTERNED
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = set.get(value) {
        return existing;
    }
    let leaked: &'static str = Box::leak(value.to_owned().into_boxed_str());
    set.insert(leaked);
    leaked
}

pub(crate) struct Backend {
    pub url: &'static str,
    pub scheme: Scheme,
    pub authority: Authority,
    pub host_header: HeaderValue,
    pub health: HealthState,
    pub breaker: Breaker,
    pub ewma: PeakEwma,
    pub active: AtomicUsize,
    pub metrics: BackendMetrics,
}

impl Backend {
    pub fn new(resolved: &ResolvedBackend) -> Self {
        let authority = intern(resolved.authority.as_str());
        Self {
            url: intern(&resolved.url),
            scheme: resolved.scheme.clone(),
            authority: Authority::from_static(authority),
            host_header: HeaderValue::from_static(authority),
            health: HealthState::default(),
            breaker: Breaker::default(),
            ewma: PeakEwma::default(),
            active: AtomicUsize::new(0),
            metrics: BackendMetrics::default(),
        }
    }

    /// Healthy by active checks, or checks are off for the pool. State recorded while checks
    /// were on is ignored once they are turned off, so disabling checks by reload never strands
    /// a backend that happened to be down at that moment.
    pub fn is_healthy(&self, pool: &PoolSettings) -> bool {
        !pool.health.enabled || self.health.is_up()
    }

    pub fn is_available(&self, now_ms: u64, pool: &PoolSettings) -> bool {
        self.is_healthy(pool) && self.breaker.is_selectable(now_ms, &pool.breaker)
    }
}

pub(crate) struct Member {
    pub backend: Arc<Backend>,
    pub weight: u32,
}

/// Pool state that survives reloads by pool name.
#[derive(Default)]
pub(crate) struct PoolState {
    pub next: AtomicUsize,
    pub retry_budget: RetryBudget,
    pub metrics: PoolMetrics,
    /// When the pool's last health-check round started (`Clock` ms, 0 = never), so a checker
    /// restarted by a reload keeps the original schedule instead of starting over.
    pub last_probe_ms: AtomicU64,
    /// Cached adaptive hedge delay in microseconds (0 = uninitialized).
    pub hedge_delay_us: AtomicU64,
}

pub(crate) struct Pool {
    pub name: Arc<str>,
    pub members: Vec<Member>,
    pub discovery: Option<DiscoverySpec>,
    pub settings: PoolSettings,
    pub client: UpstreamClient,
    pub tls_fingerprint: tls::UpstreamTlsFingerprint,
    pub state: Arc<PoolState>,
    pub limiter: Option<Arc<PoolLimiter>>,
}

impl Pool {
    /// Returns the delay before launching a speculative hedged request.
    ///
    /// When `hedging.delay` is configured, returns it directly. Otherwise reads the cached
    /// quantile estimate from the pool's latency histograms and refreshes it periodically.
    pub fn effective_hedge_delay(&self) -> Duration {
        let hedging = &self.settings.hedging;
        if let Some(fixed) = hedging.delay {
            return fixed;
        }
        let min_us = u64::try_from(hedging.min_delay.as_micros()).unwrap_or(u64::MAX);
        let max_us = u64::try_from(hedging.max_delay.as_micros()).unwrap_or(u64::MAX);
        let cached = self.state.hedge_delay_us.load(Ordering::Relaxed);
        if cached == 0 || fastrand::u8(..64) == 0 {
            let mut sum = 0u64;
            let mut count = 0u64;
            for member in &self.members {
                if let Some(q_us) = member
                    .backend
                    .metrics
                    .response_time
                    .quantile_us(hedging.quantile)
                {
                    sum = sum.saturating_add(q_us);
                    count += 1;
                }
            }
            if let Some(avg) = sum.checked_div(count) {
                let estimated = avg.clamp(min_us, max_us);
                self.state
                    .hedge_delay_us
                    .store(estimated, Ordering::Relaxed);
                return Duration::from_micros(estimated);
            }
            return hedging.max_delay;
        }
        Duration::from_micros(cached.clamp(min_us, max_us))
    }
}

pub(crate) struct Route {
    pub name: Arc<str>,
    pub host: Option<HostMatcher>,
    pub path_prefix: Option<Box<str>>,
    pub headers: Vec<(http::HeaderName, HeaderValue)>,
    pub rewrite: Option<Box<str>>,
    pub timeout: Option<Duration>,
    pub preserve_host: bool,
    pub rate_limit: Option<Arc<RateLimiter>>,
    pub shadow: Option<ShadowRoute>,
    pub ip_allow: Vec<ipnet::IpNet>,
    pub ip_deny: Vec<ipnet::IpNet>,
    pub jwt: Option<Arc<RouteJwtValidator>>,
    pub cors: Option<crate::config::CorsSpec>,
    pub request_headers: Option<crate::config::HeaderMutationSpec>,
    pub response_headers: Option<crate::config::HeaderMutationSpec>,
    pub compression: crate::config::CompressionSpec,
    pub cache: RouteCacheSpec,
    pub max_request_body_bytes: Option<usize>,
    pub pool: Arc<Pool>,
    pub metrics: Arc<RouteMetrics>,
    spec: ResolvedRoute,
}

impl Route {
    pub fn matches(&self, host: Option<&str>, path: &str, headers: &http::HeaderMap) -> bool {
        if let Some(matcher) = &self.host {
            match host {
                Some(host) if matcher.matches(host) => {}
                _ => return false,
            }
        }
        if let Some(prefix) = &self.path_prefix
            && !prefix_matches(prefix, path)
        {
            return false;
        }
        self.headers
            .iter()
            .all(|(name, value)| headers.get(name) == Some(value))
    }

    /// Applies `strip_prefix` or `prefix_rewrite` to a path-and-query.
    pub fn rewrite<'a>(&self, path_and_query: &'a str) -> std::borrow::Cow<'a, str> {
        let (Some(prefix), Some(replacement)) = (&self.path_prefix, &self.rewrite) else {
            return path_and_query.into();
        };
        rewrite_prefix(prefix, replacement, path_and_query).into()
    }
}

/// Segment-aware prefix match: `/api` matches `/api`, `/api/` and `/api/x`, but not `/apix`.
pub(crate) fn prefix_matches(prefix: &str, path: &str) -> bool {
    prefix == "/"
        || (path.starts_with(prefix)
            && matches!(path.as_bytes().get(prefix.len()), None | Some(b'/')))
}

pub(crate) fn rewrite_prefix(prefix: &str, replacement: &str, path_and_query: &str) -> String {
    let (path, query) = match path_and_query.find('?') {
        Some(index) => path_and_query.split_at(index),
        None => (path_and_query, ""),
    };
    let rest = if prefix == "/" {
        path
    } else {
        &path[prefix.len().min(path.len())..]
    };
    let mut out = String::with_capacity(replacement.len() + rest.len() + query.len() + 1);
    out.push_str(replacement);
    // Keep the result rooted: "/api" stripped to "" becomes "/", but "/v2" + "" stays "/v2".
    if (rest.is_empty() || !rest.starts_with('/')) && (out.is_empty() || !rest.is_empty()) {
        out.push('/');
    }
    out.push_str(rest);
    out.push_str(query);
    out
}

pub(crate) struct Snapshot {
    pub generation: u64,
    pub routes: Vec<Arc<Route>>,
    pub pools: Vec<Arc<Pool>>,
    pub global: GlobalSettings,
    /// Process-wide state reachable from the snapshot, so a request needs one reference count
    /// (its snapshot) for everything it touches.
    pub metrics: Arc<GlobalMetrics>,
    pub clock: Clock,
    pub tunnels: Arc<Tracker>,
    pub hard_stop: watch::Receiver<bool>,
    pub cache: Option<Arc<ResponseCache>>,
    pub otel: Option<OtelHandle>,
    pub h3_port: Arc<AtomicU16>,
}

impl Snapshot {
    /// The first route that matches, in declaration order.
    pub fn route_index(
        &self,
        host: Option<&str>,
        path: &str,
        headers: &http::HeaderMap,
    ) -> Option<usize> {
        self.routes
            .iter()
            .position(|route| route.matches(host, path, headers))
    }

    fn pool(&self, name: &str) -> Option<&Arc<Pool>> {
        self.pools.iter().find(|pool| &*pool.name == name)
    }

    /// Ready when at least one backend anywhere can take traffic.
    pub fn any_available(&self, now_ms: u64) -> bool {
        self.pools.iter().any(|pool| {
            pool.members
                .iter()
                .any(|member| member.backend.is_available(now_ms, &pool.settings))
        })
    }
}

/// Name-keyed state adopted by later snapshots.
#[derive(Default)]
struct Registry {
    pool_states: HashMap<String, Arc<PoolState>>,
    route_metrics: HashMap<String, Arc<RouteMetrics>>,
    shadow_states: HashMap<String, Arc<ShadowState>>,
}

/// Settings fixed for the life of the process; a reload that changes them is refused.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct FixedSettings {
    pub listen: String,
    pub admin_listen: String,
    pub tls: bool,
    pub http2: bool,
    pub http2_max_concurrent_streams: u32,
    pub http3: bool,
    pub proxy_protocol: bool,
    pub max_connections: usize,
    pub header_read_timeout: Duration,
    pub shutdown_grace_period: Duration,
    pub shutdown_delay: Duration,
}

impl FixedSettings {
    fn from_config(config: &Config) -> Self {
        Self {
            listen: config.listen.clone(),
            admin_listen: config.admin_listen.clone(),
            tls: config.tls.is_some(),
            http2: config.http2,
            http2_max_concurrent_streams: config.http2_max_concurrent_streams,
            http3: config.http3,
            proxy_protocol: config.proxy_protocol,
            max_connections: config.max_connections,
            header_read_timeout: Duration::from_millis(config.header_read_timeout_ms),
            shutdown_grace_period: Duration::from_millis(config.shutdown_grace_period_ms),
            shutdown_delay: Duration::from_millis(config.shutdown_delay_ms),
        }
    }

    fn first_difference(&self, other: &Self) -> Option<&'static str> {
        if self.listen != other.listen {
            Some("listen")
        } else if self.admin_listen != other.admin_listen {
            Some("admin_listen")
        } else if self.tls != other.tls {
            Some("tls")
        } else if self.http2 != other.http2 {
            Some("http2")
        } else if self.http2_max_concurrent_streams != other.http2_max_concurrent_streams {
            Some("http2_max_concurrent_streams")
        } else if self.http3 != other.http3 {
            Some("http3")
        } else if self.proxy_protocol != other.proxy_protocol {
            Some("proxy_protocol")
        } else if self.max_connections != other.max_connections {
            Some("max_connections")
        } else if self.header_read_timeout != other.header_read_timeout {
            Some("header_read_timeout_ms")
        } else if self.shutdown_grace_period != other.shutdown_grace_period {
            Some("shutdown_grace_period_ms")
        } else if self.shutdown_delay != other.shutdown_delay {
            Some("shutdown_delay_ms")
        } else {
            None
        }
    }
}

/// Counts live tasks (connections, tunnels) so shutdown can wait for them to drain.
#[derive(Default)]
pub(crate) struct Tracker {
    live: AtomicUsize,
    idle: tokio::sync::Notify,
}

pub(crate) struct TrackerToken(Arc<Tracker>);

impl Tracker {
    pub fn token(self: &Arc<Self>) -> TrackerToken {
        self.live.fetch_add(1, Ordering::AcqRel);
        TrackerToken(self.clone())
    }

    pub fn live(&self) -> usize {
        self.live.load(Ordering::Acquire)
    }

    pub async fn wait_idle(&self) {
        loop {
            let notified = self.idle.notified();
            if self.live() == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for TrackerToken {
    fn drop(&mut self) {
        if self.0.live.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// Everything the data plane, admin plane and reload path share.
pub(crate) struct Shared {
    pub snapshot: ArcSwap<Snapshot>,
    pub metrics: Arc<GlobalMetrics>,
    pub clock: Clock,
    pub draining: AtomicBool,
    pub fixed: FixedSettings,
    pub tls: Option<ArcSwap<rustls::ServerConfig>>,
    pub h3_port: Arc<AtomicU16>,
    pub h3_endpoint: Mutex<Option<quinn::Endpoint>>,
    pub initial_server_tls: Option<crate::config::ServerTlsConfig>,
    pub config_path: Mutex<Option<PathBuf>>,
    pub connections: Arc<Tracker>,
    pub tunnels: Arc<Tracker>,
    registry: Mutex<Registry>,
    reload_lock: tokio::sync::Mutex<()>,
    health_stop: Mutex<Option<watch::Sender<bool>>>,
    discovery_stop: Mutex<Option<watch::Sender<bool>>>,
    jwks_stop: Mutex<Option<watch::Sender<bool>>>,
    discovery_resolver: Mutex<Option<TokioResolver>>,
    current_resolved: Mutex<Resolved>,
    discovered_backends: Mutex<HashMap<String, Vec<ResolvedBackend>>>,
    otel_state: Mutex<Option<(TelemetrySpec, OtelHandle, JoinHandle<()>)>>,
    cache_state: Mutex<Option<Arc<ResponseCache>>>,
    shutdown: watch::Sender<bool>,
    hard_stop: watch::Sender<bool>,
    generation: AtomicU64,
}

impl Shared {
    pub async fn new(config: &Config) -> ProxyResult<Arc<Self>> {
        let mut resolved = config.resolve()?;
        let fixed = FixedSettings::from_config(config);
        let tls = config
            .tls
            .as_ref()
            .map(|server| tls::server_config(server, config.http2))
            .transpose()?
            .map(ArcSwap::new);

        let metrics: Arc<GlobalMetrics> = Arc::default();
        let mut discovered_backends = HashMap::new();
        let has_discovery = resolved.pools.iter().any(|p| p.discovery.is_some());
        let resolver = if has_discovery {
            match discovery::build_system_resolver() {
                Ok(res) => Some(res),
                Err(err) => {
                    warn!(%err, "failed to initialize system DNS resolver");
                    None
                }
            }
        } else {
            None
        };
        if let Some(ref res) = resolver {
            for pool in &mut resolved.pools {
                if let Some(spec) = &pool.discovery {
                    match tokio::time::timeout(
                        Duration::from_secs(2),
                        discovery::resolve_pool_once(res, spec, &pool.static_backends),
                    )
                    .await
                    {
                        Ok(Ok((backends, _))) => {
                            discovered_backends.insert(pool.name.clone(), backends.clone());
                            pool.backends = backends;
                        }
                        Ok(Err(err)) => {
                            warn!(pool = %pool.name, %err, "initial DNS discovery failed; using static backends");
                        }
                        Err(_) => {
                            warn!(pool = %pool.name, "initial DNS discovery timed out; using static backends");
                        }
                    }
                }
            }
        }

        let otel_state = resolved.global.telemetry.as_ref().map(|spec| {
            let (handle, task) = OtelHandle::spawn(spec.clone(), metrics.clone());
            (spec.clone(), handle, task)
        });
        let cache = resolved
            .global
            .cache
            .enabled
            .then(|| Arc::new(ResponseCache::new(resolved.global.cache, metrics.clone())));
        let h3_port = Arc::new(AtomicU16::new(0));

        let mut registry = Registry::default();
        let context = Context {
            metrics: metrics.clone(),
            clock: Clock::new(),
            tunnels: Arc::default(),
            hard_stop: watch::channel(false).0,
            cache: cache.clone(),
            otel: otel_state.as_ref().map(|(_, h, _)| h.clone()),
            h3_port: h3_port.clone(),
        };
        let (snapshot, fresh) = build_snapshot(&resolved, None, &mut registry, &context, 1)?;
        health::probe_fresh(&fresh).await;
        warm_jwks(&snapshot.routes).await;

        let shared = Arc::new(Self {
            snapshot: ArcSwap::from_pointee(snapshot),
            metrics: context.metrics.clone(),
            clock: context.clock,
            draining: AtomicBool::new(false),
            fixed,
            tls,
            h3_port,
            h3_endpoint: Mutex::new(None),
            initial_server_tls: config.tls.clone(),
            config_path: Mutex::new(None),
            connections: Arc::default(),
            tunnels: context.tunnels.clone(),
            registry: Mutex::new(registry),
            reload_lock: tokio::sync::Mutex::new(()),
            health_stop: Mutex::new(None),
            discovery_stop: Mutex::new(None),
            jwks_stop: Mutex::new(None),
            discovery_resolver: Mutex::new(resolver),
            current_resolved: Mutex::new(resolved),
            discovered_backends: Mutex::new(discovered_backends),
            otel_state: Mutex::new(otel_state),
            cache_state: Mutex::new(cache),
            shutdown: watch::channel(false).0,
            hard_stop: context.hard_stop,
            generation: AtomicU64::new(1),
        });
        shared.restart_health_checks();
        shared.restart_discovery();
        shared.restart_jwks();
        Ok(shared)
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::Acquire)
    }

    pub fn shutdown_receiver(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    fn context(&self) -> Context {
        let otel = self
            .otel_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|(_, h, _)| h.clone());
        let cache = self
            .cache_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Context {
            metrics: self.metrics.clone(),
            clock: self.clock,
            tunnels: self.tunnels.clone(),
            hard_stop: self.hard_stop.clone(),
            cache,
            otel,
            h3_port: self.h3_port.clone(),
        }
    }

    pub fn hard_stop_receiver(&self) -> watch::Receiver<bool> {
        self.hard_stop.subscribe()
    }

    /// Closes whatever is still open once the shutdown grace period has expired.
    pub fn trigger_hard_stop(&self) {
        self.hard_stop.send_replace(true);
    }

    /// Tells every connection to finish its in-flight requests and close.
    pub fn signal_shutdown(&self) {
        self.shutdown.send_replace(true);
        if let Some(stop) = self
            .health_stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            stop.send_replace(true);
        }
        if let Some(stop) = self
            .discovery_stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            stop.send_replace(true);
        }
        if let Some(stop) = self
            .jwks_stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            stop.send_replace(true);
        }
    }

    /// Validates `config`, builds a new snapshot that adopts surviving state, probes newly added
    /// backends, and publishes it atomically. On any error the running snapshot is untouched.
    pub async fn reload(self: &Arc<Self>, config: &Config) -> ProxyResult<u64> {
        let result = self.try_reload(config).await;
        match &result {
            Ok(generation) => {
                self.metrics.reloads_ok.fetch_add(1, Ordering::Relaxed);
                info!(generation, "configuration reloaded");
            }
            Err(error) => {
                self.metrics.reloads_failed.fetch_add(1, Ordering::Relaxed);
                warn!(%error, "configuration reload rejected; keeping the running configuration");
            }
        }
        result
    }

    async fn try_reload(self: &Arc<Self>, config: &Config) -> ProxyResult<u64> {
        let _serialized = self.reload_lock.lock().await;
        let mut resolved = config.resolve()?;
        if let Some(field) = self
            .fixed
            .first_difference(&FixedSettings::from_config(config))
        {
            return Err(ProxyError::NotReloadable { field });
        }
        let tls = config
            .tls
            .as_ref()
            .map(|server| tls::server_config(server, config.http2))
            .transpose()?;
        let quic_tls = if self.fixed.http3 {
            config
                .tls
                .as_ref()
                .map(crate::h3::build_quinn_server_config)
                .transpose()?
        } else {
            None
        };

        self.reconcile_cache_and_otel(&resolved.global);
        {
            let discovered = self
                .discovered_backends
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for pool in &mut resolved.pools {
                if pool.discovery.is_some()
                    && let Some(backends) = discovered.get(&pool.name)
                {
                    pool.backends = backends.clone();
                }
            }
        }

        let previous = self.snapshot.load_full();
        let generation = previous.generation + 1;
        let (snapshot, fresh) = {
            let mut registry = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            let context = self.context();
            build_snapshot(
                &resolved,
                Some(&previous),
                &mut registry,
                &context,
                generation,
            )?
        };
        health::probe_fresh(&fresh).await;
        warm_jwks(&snapshot.routes).await;
        if let (Some(current), Some(next)) = (&self.tls, tls) {
            current.store(next);
        }
        if let Some(next_quic) = quic_tls
            && let Some(endpoint) = self
                .h3_endpoint
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
        {
            endpoint.set_server_config(Some(next_quic));
        }
        *self
            .current_resolved
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = resolved;
        self.snapshot.store(Arc::new(snapshot));
        self.generation.store(generation, Ordering::Release);
        self.restart_health_checks();
        self.restart_discovery();
        self.restart_jwks();
        Ok(generation)
    }

    fn restart_jwks(&self) {
        let (stop, receiver) = watch::channel(false);
        let previous = self
            .jwks_stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(stop);
        if let Some(previous) = previous {
            previous.send_replace(true);
        }
        if *self.shutdown.borrow() {
            return;
        }
        let routes = &self.snapshot.load().routes;
        let _ = crate::security::spawn_jwks_workers(routes, receiver);
    }

    fn reconcile_cache_and_otel(&self, global: &GlobalSettings) {
        {
            let mut guard = self.cache_state.lock().unwrap_or_else(|e| e.into_inner());
            match (global.cache.enabled, &*guard) {
                (false, _) => *guard = None,
                (true, Some(existing)) if existing.spec == global.cache => {}
                (true, _) => {
                    *guard = Some(Arc::new(ResponseCache::new(
                        global.cache,
                        self.metrics.clone(),
                    )));
                }
            }
        }
        {
            let mut guard = self.otel_state.lock().unwrap_or_else(|e| e.into_inner());
            let unchanged = match (&global.telemetry, &*guard) {
                (None, None) => true,
                (Some(next), Some((prev, _, _))) => next == prev,
                _ => false,
            };
            if !unchanged {
                if let Some((_, prev_handle, prev_task)) = guard.take() {
                    prev_handle.shutdown();
                    prev_task.abort();
                }
                if let Some(spec) = &global.telemetry {
                    let (handle, task) = OtelHandle::spawn(spec.clone(), self.metrics.clone());
                    *guard = Some((spec.clone(), handle, task));
                }
            }
        }
    }

    /// Replaces backends for a DNS-discovered pool atomically while preserving health/breaker
    /// state for surviving URLs and updating routing snapshots in place.
    pub async fn apply_discovered_backends(
        &self,
        pool_name: &str,
        backends: Vec<ResolvedBackend>,
    ) -> ProxyResult<u64> {
        let _serialized = self.reload_lock.lock().await;
        let mut next_resolved = self
            .current_resolved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(pool_spec) = next_resolved
            .pools
            .iter_mut()
            .find(|p| p.name == pool_name && p.discovery.is_some())
        else {
            return Ok(self.generation());
        };
        let same = pool_spec.backends.len() == backends.len()
            && pool_spec
                .backends
                .iter()
                .zip(backends.iter())
                .all(|(a, b)| a.url == b.url && a.weight == b.weight);
        if same {
            return Ok(self.generation());
        }
        pool_spec.backends = backends.clone();
        self.discovered_backends
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(pool_name.to_owned(), backends);

        let previous = self.snapshot.load_full();
        let generation = previous.generation + 1;
        let (snapshot, fresh) = {
            let mut registry = self.registry.lock().unwrap_or_else(|e| e.into_inner());
            let context = self.context();
            build_snapshot(
                &next_resolved,
                Some(&previous),
                &mut registry,
                &context,
                generation,
            )?
        };
        health::probe_fresh(&fresh).await;
        *self
            .current_resolved
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = next_resolved;
        self.snapshot.store(Arc::new(snapshot));
        self.generation.store(generation, Ordering::Release);
        self.restart_health_checks();
        Ok(generation)
    }

    /// Injects a custom DNS resolver (for deterministic mock-DNS tests) and restarts workers.
    pub fn set_discovery_resolver(&self, resolver: TokioResolver) {
        *self
            .discovery_resolver
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(resolver);
    }

    pub(crate) fn restart_discovery(self: &Arc<Self>) {
        let (stop, receiver) = watch::channel(false);
        let previous = self
            .discovery_stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(stop);
        if let Some(previous) = previous {
            previous.send_replace(true);
        }
        if *self.shutdown.borrow() {
            return;
        }
        let pools = self
            .current_resolved
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pools
            .clone();
        if !pools.iter().any(|p| p.discovery.is_some()) {
            return;
        }
        let resolver = {
            let mut guard = self
                .discovery_resolver
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.is_none() {
                match discovery::build_system_resolver() {
                    Ok(res) => *guard = Some(res),
                    Err(err) => {
                        warn!(%err, "cannot start DNS discovery workers without resolver");
                        return;
                    }
                }
            }
            guard.clone()
        };
        if let Some(resolver) = resolver {
            let _ = discovery::spawn_pool_workers(self, &pools, &resolver, receiver);
        }
    }

    pub async fn reload_from_file(self: &Arc<Self>) -> ProxyResult<u64> {
        let path = self
            .config_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(path) = path else {
            return Err(ProxyError::ConfigRead {
                path: "<none>".into(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "the proxy was started without a configuration file",
                ),
            });
        };
        let config = match Config::from_file(&path.to_string_lossy()) {
            Ok(config) => config,
            Err(error) => {
                self.metrics.reloads_failed.fetch_add(1, Ordering::Relaxed);
                warn!(%error, "configuration reload rejected; keeping the running configuration");
                return Err(error);
            }
        };
        self.reload(&config).await
    }

    fn restart_health_checks(&self) {
        let (stop, receiver) = watch::channel(false);
        let previous = self
            .health_stop
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(stop);
        if let Some(previous) = previous {
            previous.send_replace(true);
        }
        if *self.shutdown.borrow() {
            return;
        }
        for pool in &self.snapshot.load().pools {
            health::spawn_checker(pool.clone(), self.clock, receiver.clone());
        }
    }
}

type Fresh = Vec<(Arc<Pool>, Arc<Backend>)>;

/// Process-wide handles every snapshot carries.
struct Context {
    metrics: Arc<GlobalMetrics>,
    clock: Clock,
    tunnels: Arc<Tracker>,
    hard_stop: watch::Sender<bool>,
    cache: Option<Arc<ResponseCache>>,
    otel: Option<OtelHandle>,
    h3_port: Arc<AtomicU16>,
}

fn build_snapshot(
    resolved: &Resolved,
    previous: Option<&Snapshot>,
    registry: &mut Registry,
    context: &Context,
    generation: u64,
) -> ProxyResult<(Snapshot, Fresh)> {
    let mut pools = Vec::with_capacity(resolved.pools.len());
    let mut fresh = Vec::new();
    for spec in &resolved.pools {
        let old = previous.and_then(|snapshot| snapshot.pool(&spec.name));
        let https = spec.settings.transport.tls.is_some()
            || spec
                .backends
                .iter()
                .any(|backend| backend.scheme == http::uri::Scheme::HTTPS);
        let tls_fingerprint = tls::upstream_tls_fingerprint(spec.settings.transport.tls.as_ref());
        let client = match old {
            Some(old)
                if old.settings.transport == spec.settings.transport
                    && old.tls_fingerprint == tls_fingerprint
                    && old.client.is_https() == https =>
            {
                old.client.clone()
            }
            _ => {
                let authorities: Vec<_> = spec
                    .backends
                    .iter()
                    .map(|backend| backend.authority.clone())
                    .collect();
                build_client(&spec.settings.transport, https, &authorities)?
            }
        };
        let state = registry
            .pool_states
            .entry(spec.name.clone())
            .or_default()
            .clone();
        let limiter = adopt_limiter(spec.limits.as_ref(), old);
        let mut members = Vec::with_capacity(spec.backends.len());
        let mut added = Vec::new();
        for backend in &spec.backends {
            let existing = old.and_then(|pool| {
                pool.members
                    .iter()
                    .find(|member| member.backend.url == backend.url)
            });
            let backend_state = match existing {
                Some(member) => member.backend.clone(),
                None => {
                    let created = Arc::new(Backend::new(backend));
                    added.push(created.clone());
                    created
                }
            };
            members.push(Member {
                backend: backend_state,
                weight: backend.weight,
            });
        }
        let pool = Arc::new(Pool {
            name: spec.name.as_str().into(),
            members,
            discovery: spec.discovery.clone(),
            settings: spec.settings.clone(),
            client,
            tls_fingerprint,
            state,
            limiter,
        });
        fresh.extend(added.into_iter().map(|backend| (pool.clone(), backend)));
        pools.push(pool);
    }

    let mut routes = Vec::with_capacity(resolved.routes.len());
    for spec in &resolved.routes {
        let pool = pools
            .iter()
            .find(|pool| *pool.name == *spec.pool)
            .expect("routes were validated against pools")
            .clone();
        let old = previous.and_then(|snapshot| {
            snapshot
                .routes
                .iter()
                .find(|route| *route.name == *spec.name)
        });
        let rate_limit = match (&spec.rate_limit, old) {
            (Some(limit), Some(old)) if old.spec.rate_limit.as_ref() == Some(limit) => {
                old.rate_limit.clone()
            }
            (Some(limit), _) => Some(Arc::new(RateLimiter::new(limit.clone()))),
            (None, _) => None,
        };
        let metrics = registry
            .route_metrics
            .entry(spec.name.clone())
            .or_default()
            .clone();
        let shadow = match &spec.shadow {
            Some(shadow_spec) => {
                let shadow_pool = pools
                    .iter()
                    .find(|candidate| *candidate.name == *shadow_spec.pool)
                    .expect("shadow pools were validated against pools")
                    .clone();
                let shadow_state = match old.and_then(|o| o.spec.shadow.as_ref()) {
                    Some(prev) if prev.pool == shadow_spec.pool => registry
                        .shadow_states
                        .entry(spec.name.clone())
                        .or_default()
                        .clone(),
                    _ => {
                        let fresh_state = Arc::new(ShadowState::default());
                        registry
                            .shadow_states
                            .insert(spec.name.clone(), fresh_state.clone());
                        fresh_state
                    }
                };
                Some(ShadowRoute {
                    spec: shadow_spec.clone(),
                    pool: shadow_pool,
                    state: shadow_state,
                })
            }
            None => None,
        };
        let jwt = match (&spec.jwt, old) {
            (Some(jwt_spec), Some(prev)) if prev.spec.jwt.as_ref() == Some(jwt_spec) => {
                prev.jwt.clone()
            }
            (Some(jwt_spec), _) => Some(Arc::new(RouteJwtValidator::from_spec(
                &spec.name,
                jwt_spec,
                metrics.clone(),
            )?)),
            (None, _) => None,
        };
        routes.push(Arc::new(Route {
            name: spec.name.as_str().into(),
            host: spec.host.clone(),
            path_prefix: spec.path_prefix.as_deref().map(Into::into),
            headers: spec.headers.clone(),
            rewrite: spec.rewrite.as_deref().map(Into::into),
            timeout: spec.timeout,
            preserve_host: spec.preserve_host,
            rate_limit,
            shadow,
            ip_allow: spec.ip_allow.clone(),
            ip_deny: spec.ip_deny.clone(),
            jwt,
            cors: spec.cors.clone(),
            request_headers: spec.request_headers.clone(),
            response_headers: spec.response_headers.clone(),
            compression: spec.compression,
            cache: spec.cache,
            max_request_body_bytes: spec.max_request_body_bytes,
            pool,
            metrics,
            spec: spec.clone(),
        }));
    }

    registry
        .pool_states
        .retain(|name, _| resolved.pools.iter().any(|pool| pool.name == *name));
    registry
        .route_metrics
        .retain(|name, _| resolved.routes.iter().any(|route| route.name == *name));
    registry.shadow_states.retain(|name, _| {
        resolved
            .routes
            .iter()
            .any(|route| route.name == *name && route.shadow.is_some())
    });

    Ok((
        Snapshot {
            generation,
            routes,
            pools,
            global: resolved.global.clone(),
            metrics: context.metrics.clone(),
            clock: context.clock,
            tunnels: context.tunnels.clone(),
            hard_stop: context.hard_stop.subscribe(),
            cache: context.cache.clone(),
            otel: context.otel.clone(),
            h3_port: context.h3_port.clone(),
        },
        fresh,
    ))
}

fn adopt_limiter(limits: Option<&PoolLimits>, old: Option<&Arc<Pool>>) -> Option<Arc<PoolLimiter>> {
    let limits = limits?;
    match old.and_then(|pool| pool.limiter.as_ref()) {
        Some(existing) if existing.limits() == limits => Some(existing.clone()),
        _ => Some(Arc::new(PoolLimiter::new(limits.clone()))),
    }
}

async fn warm_jwks(routes: &[Arc<Route>]) {
    for route in routes {
        if let Some(jwt) = &route.jwt
            && let Some(provider) = jwt.jwks_provider()
            && let Err(err) = tokio::time::timeout(Duration::from_secs(2), provider.refresh_once())
                .await
                .unwrap_or_else(|_| Err("initial JWKS fetch timed out".into()))
        {
            warn!(route = %route.name, %err, "initial JWKS fetch failed; will retry on request or background interval");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_match_whole_segments() {
        assert!(prefix_matches("/", "/anything"));
        assert!(prefix_matches("/api", "/api"));
        assert!(prefix_matches("/api", "/api/"));
        assert!(prefix_matches("/api", "/api/users"));
        assert!(!prefix_matches("/api", "/apix"));
        assert!(!prefix_matches("/api", "/ap"));
    }

    #[test]
    fn rewrites_strip_and_replace_prefixes() {
        let cases = [
            ("/api", "", "/api/users?x=1", "/users?x=1"),
            ("/api", "", "/api", "/"),
            ("/api", "", "/api/", "/"),
            ("/api", "", "/api?x=1", "/?x=1"),
            ("/api", "/v2", "/api/users", "/v2/users"),
            ("/api", "/v2", "/api", "/v2"),
            ("/api", "/v2", "/api?q", "/v2?q"),
            ("/", "/v2", "/users", "/v2/users"),
            ("/", "", "/users", "/users"),
        ];
        for (prefix, replacement, input, expected) in cases {
            assert_eq!(
                rewrite_prefix(prefix, replacement, input),
                expected,
                "{prefix} -> {replacement:?} on {input}"
            );
        }
    }

    fn test_context() -> Context {
        Context {
            metrics: Arc::default(),
            clock: Clock::new(),
            tunnels: Arc::default(),
            hard_stop: watch::channel(false).0,
            cache: None,
            otel: None,
            h3_port: Arc::new(AtomicU16::new(0)),
        }
    }

    #[test]
    fn interning_returns_one_copy_per_distinct_string() {
        let a = intern("http://interned.example:1");
        let b = intern(&String::from("http://interned.example:1"));
        assert!(std::ptr::eq(a, b));
        assert_ne!(intern("http://other.example:1"), a);
    }

    fn config(text: &str) -> Resolved {
        Config::from_toml_str(text).unwrap().resolve().unwrap()
    }

    #[tokio::test]
    async fn reload_adopts_backend_state_by_normalized_url() {
        let first = config(
            "listen = 'x'\n[[pools]]\nname = 'p'\nbackends = [{ url = 'http://a:1' }, { url = 'http://b:1' }]\n",
        );
        let mut registry = Registry::default();
        let context = test_context();
        let (one, fresh) = build_snapshot(&first, None, &mut registry, &context, 1).unwrap();
        assert_eq!(fresh.len(), 2);
        let a = one.pools[0].members[0].backend.clone();
        a.active.store(7, Ordering::Relaxed);
        one.pools[0].state.next.store(42, Ordering::Relaxed);

        let second = config(
            "listen = 'x'\n[[pools]]\nname = 'p'\nload_balancing = 'least_connections'\nbackends = [{ url = 'HTTP://A:1/', weight = 5 }, { url = 'http://c:1' }]\n",
        );
        let (two, fresh) = build_snapshot(&second, Some(&one), &mut registry, &context, 2).unwrap();
        let members = &two.pools[0].members;
        assert!(
            Arc::ptr_eq(&members[0].backend, &a),
            "a's runtime state is adopted"
        );
        assert_eq!(members[0].weight, 5, "weights come from the new config");
        assert_eq!(members[0].backend.active.load(Ordering::Relaxed), 7);
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].1.url, "http://c:1");
        assert!(Arc::ptr_eq(&one.pools[0].state, &two.pools[0].state));
        assert_eq!(two.pools[0].state.next.load(Ordering::Relaxed), 42);
        assert!(Arc::ptr_eq(&one.metrics, &two.metrics));
    }

    #[tokio::test]
    async fn the_same_url_in_different_pools_has_independent_state() {
        let resolved = config(
            "listen = 'x'\n[[pools]]\nname = 'a'\nbackends = [{ url = 'http://s:1' }]\n[[pools]]\nname = 'b'\nbackends = [{ url = 'http://s:1' }]\n[[routes]]\npool = 'a'\n",
        );
        let (snapshot, fresh) = build_snapshot(
            &resolved,
            None,
            &mut Registry::default(),
            &test_context(),
            1,
        )
        .unwrap();
        assert_eq!(fresh.len(), 2);
        assert!(!Arc::ptr_eq(
            &snapshot.pools[0].members[0].backend,
            &snapshot.pools[1].members[0].backend
        ));
    }

    #[test]
    fn fixed_settings_report_the_first_change() {
        let a = Config::from_toml_str("listen = 'x'\n[[backends]]\nurl = 'http://a'\n").unwrap();
        let b = Config::from_toml_str("listen = 'y'\n[[backends]]\nurl = 'http://a'\n").unwrap();
        let fixed = FixedSettings::from_config(&a);
        assert_eq!(
            fixed.first_difference(&FixedSettings::from_config(&a)),
            None
        );
        assert_eq!(
            fixed.first_difference(&FixedSettings::from_config(&b)),
            Some("listen")
        );
    }

    #[tokio::test]
    async fn tracker_waits_for_every_token() {
        let tracker = Arc::new(Tracker::default());
        let token = tracker.token();
        let waiter = {
            let tracker = tracker.clone();
            tokio::spawn(async move { tracker.wait_idle().await })
        };
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        drop(token);
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .unwrap()
            .unwrap();
    }
}
