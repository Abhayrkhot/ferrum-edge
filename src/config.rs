//! Configuration model, defaults, validation and normalization.
//!
//! The file format is TOML. Pool-level settings may be written at the top level, where they act as
//! defaults inherited by every pool, or inside a `[[pools]]` entry, where they override those
//! defaults. A top-level `backends` list is kept for compatibility and becomes the implicit pool
//! named `default`.
//!
//! [`Config`] is the raw, deserialized file. [`Config::resolve`] validates it and produces the
//! normalized [`Resolved`] form that the runtime is built from, so every invariant is checked in
//! one place before a snapshot is ever published.

use std::{
    collections::{BTreeMap, HashSet},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};

use http::{
    HeaderName, HeaderValue, Uri,
    uri::{Authority, Scheme},
};
use serde::{Deserialize, Deserializer};

use crate::error::{ProxyError, ProxyResult};

/// Raw configuration as read from TOML.
#[derive(Clone, Debug, Deserialize)]
pub struct Config {
    /// Public data-plane listener address.
    pub listen: String,
    /// Admin listener for metrics, health and status. Keep it on loopback or a management network.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: String,
    /// Downstream TLS. When present the data listener only accepts TLS.
    #[serde(default)]
    pub tls: Option<ServerTlsConfig>,
    /// Global bound on in-flight requests; excess requests are shed with 503 and `Retry-After`.
    #[serde(default = "default_max_concurrency")]
    pub max_concurrent_requests: usize,
    /// Bound on open downstream connections; the accept loop pauses when it is reached.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
    /// Append to (instead of replace) client-supplied `X-Forwarded-For` chains.
    #[serde(default)]
    pub trust_forwarded_headers: bool,
    /// Emit one structured JSON access-log line per request.
    #[serde(default = "default_true")]
    pub access_log: bool,
    /// Accept HTTP/2 (h2c prior knowledge in cleartext, ALPN `h2` over TLS).
    #[serde(default = "default_true")]
    pub http2: bool,
    #[serde(default = "default_http2_streams")]
    pub http2_max_concurrent_streams: u32,
    /// Time a client has to send complete request headers (slowloris protection).
    #[serde(default = "default_header_read_timeout_ms")]
    pub header_read_timeout_ms: u64,
    /// After the listeners close, how long in-flight requests may take to finish.
    #[serde(default = "default_grace_ms")]
    pub shutdown_grace_period_ms: u64,
    /// After a shutdown signal, how long to keep serving while readiness reports 503, so load
    /// balancers stop routing here before listeners close.
    #[serde(default)]
    pub shutdown_delay_ms: u64,
    /// Compatibility form of a single pool named `default`.
    #[serde(default)]
    pub backends: Vec<BackendConfig>,
    #[serde(default)]
    pub pools: Vec<PoolConfig>,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    /// Pool settings written at the top level: defaults for every pool.
    #[serde(flatten)]
    pub defaults: PoolSettingsConfig,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackendConfig {
    pub url: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
}

#[derive(Clone, Debug, Deserialize)]
pub struct PoolConfig {
    pub name: String,
    pub backends: Vec<BackendConfig>,
    /// Bound on in-flight requests for this pool. Requests beyond it wait in a bounded FIFO queue.
    #[serde(default)]
    pub max_concurrent_requests: Option<usize>,
    /// Maximum requests waiting for a pool slot; 0 sheds immediately.
    #[serde(default)]
    pub queue_size: usize,
    /// Maximum time a request waits in the pool queue before it is shed.
    #[serde(default = "default_queue_timeout_ms")]
    pub queue_timeout_ms: u64,
    #[serde(flatten)]
    pub settings: PoolSettingsConfig,
    #[serde(flatten)]
    extra: BTreeMap<String, toml::Value>,
}

/// Settings that can be given per pool or as top-level defaults. Every field is optional; the
/// effective value is pool, else top level, else the built-in default.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct PoolSettingsConfig {
    pub load_balancing: Option<Policy>,
    pub protocol: Option<UpstreamProtocol>,
    /// Time allowed for the upstream to return response headers.
    pub request_timeout_ms: Option<u64>,
    pub connect_timeout_ms: Option<u64>,
    pub max_idle_connections_per_backend: Option<usize>,
    pub idle_connection_timeout_ms: Option<u64>,
    pub health_checks: Option<bool>,
    pub health_check_path: Option<String>,
    pub health_check_interval_ms: Option<u64>,
    pub health_check_timeout_ms: Option<u64>,
    pub healthy_threshold: Option<u32>,
    pub unhealthy_threshold: Option<u32>,
    /// Consecutive failures that open a backend's circuit; 0 disables passive circuit breaking.
    pub passive_failure_threshold: Option<u32>,
    pub circuit_breaker_cooldown_ms: Option<u64>,
    pub circuit_breaker_max_cooldown_ms: Option<u64>,
    /// Trial requests admitted while half-open; that many successes close the circuit.
    pub half_open_requests: Option<u32>,
    /// Decay time constant (tau) for Peak-EWMA latency tracking, in milliseconds.
    pub ewma_decay_ms: Option<u64>,
    pub retry: Option<RetryConfig>,
    pub hedging: Option<HedgingConfig>,
    pub upstream_tls: Option<UpstreamTlsConfig>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    #[default]
    RoundRobin,
    WeightedRoundRobin,
    LeastConnections,
    PowerOfTwoChoices,
    PeakEwma,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProtocol {
    #[default]
    Http1,
    Http2,
    Adaptive,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryConfig {
    /// Total attempts including the first; 1 disables retries.
    pub attempts: Option<u32>,
    pub on: Option<Vec<RetryOn>>,
    /// Retries allowed as a fraction of original requests.
    pub budget_ratio: Option<f64>,
    /// Retries always allowed per second regardless of traffic, so low-volume pools can retry.
    pub budget_min_per_second: Option<u32>,
    pub backoff_base_ms: Option<u64>,
    pub backoff_max_ms: Option<u64>,
    /// Request bodies up to this size (by Content-Length) are buffered so they can be replayed.
    pub max_replay_body_bytes: Option<usize>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HedgingConfig {
    /// Enable speculative hedged requests for idempotent requests when latency exceeds threshold.
    pub enabled: Option<bool>,
    /// Fixed delay before launching a hedge. When omitted, uses the pool's adaptive latency quantile.
    pub delay_ms: Option<u64>,
    /// Maximum parallel attempts (initial + hedges), in 1..=4.
    pub max_attempts: Option<u32>,
    /// Floor for adaptive hedge delay, in milliseconds.
    pub min_delay_ms: Option<u64>,
    /// Ceiling for adaptive hedge delay, in milliseconds.
    pub max_delay_ms: Option<u64>,
    /// Adaptive target quantile (e.g. 0.95) when `delay_ms` is omitted.
    pub quantile: Option<f64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowConfig {
    /// Target pool that receives mirrored traffic.
    pub pool: String,
    /// Fraction of matching requests mirrored in (0.0, 1.0].
    pub sample_rate: Option<f64>,
    /// HTTP methods eligible for mirroring; defaults to idempotent methods (GET, HEAD, OPTIONS).
    pub methods: Option<Vec<String>>,
    /// Maximum concurrent in-flight shadow requests; excess are dropped without waiting.
    pub max_inflight: Option<usize>,
    /// Timeout for shadow requests; defaults to the shadow pool's `request_timeout_ms`.
    pub timeout_ms: Option<u64>,
    /// Maximum request body size buffered for shadowing.
    pub max_body_bytes: Option<usize>,
    /// Minimum shadow samples before autonomous canary halting can trip; 0 disables auto-halt.
    pub auto_halt_min_samples: Option<u64>,
    /// Halt mirroring when shadow 5xx rate exceeds primary 5xx rate by more than this delta.
    pub auto_halt_5xx_delta: Option<f64>,
    /// Halt mirroring when shadow average latency exceeds `primary_avg * ratio`.
    pub auto_halt_latency_ratio: Option<f64>,
}

/// Failure classes a retry may be attempted for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetryOn {
    /// The connection could not be established, so the request was never sent. Safe for every
    /// method.
    ConnectFailure,
    /// The connection failed after the request may have been sent. Idempotent methods only.
    Reset,
    /// No response headers within the timeout. Idempotent methods only.
    Timeout,
    /// The upstream answered 502, 503 or 504. Idempotent methods only.
    GatewayError,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTlsConfig {
    /// PEM bundle of CAs trusted for upstream certificates. Defaults to the Mozilla root set.
    pub ca_file: Option<PathBuf>,
    /// Client certificate chain (PEM) presented to upstreams for mutual TLS.
    pub client_cert_file: Option<PathBuf>,
    pub client_key_file: Option<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerTlsConfig {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// When set, clients must present a certificate signed by one of these CAs.
    pub client_ca_file: Option<PathBuf>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub name: Option<String>,
    /// Target pool; defaults to `default`.
    pub pool: Option<String>,
    /// Exact host (`api.example.com`) or wildcard suffix (`*.example.com`).
    pub host: Option<String>,
    /// Segment-aware prefix: `/api` matches `/api` and `/api/x`, not `/apix`.
    pub path_prefix: Option<String>,
    /// Exact header values that must all be present.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Remove the matched prefix before forwarding.
    #[serde(default)]
    pub strip_prefix: bool,
    /// Replace the matched prefix with this path before forwarding.
    pub prefix_rewrite: Option<String>,
    /// Overrides the pool's `request_timeout_ms`.
    pub timeout_ms: Option<u64>,
    /// Forward the client's Host header instead of the upstream authority.
    #[serde(default)]
    pub preserve_host: bool,
    pub rate_limit: Option<RateLimitConfig>,
    pub shadow: Option<ShadowConfig>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitConfig {
    pub requests_per_second: f64,
    /// Requests allowed back to back; defaults to one second of traffic.
    pub burst: Option<u32>,
    #[serde(default)]
    pub key: RateLimitKey,
}

/// What a rate limit is counted against.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum RateLimitKey {
    /// The client address (the right-most `X-Forwarded-For` entry when forwarded headers are
    /// trusted, else the TCP peer).
    #[default]
    ClientIp,
    /// One bucket shared by every request on the route.
    Route,
    /// The value of a request header such as an API key. Requests without it share one bucket.
    Header(HeaderName),
}

impl FromStr for RateLimitKey {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "client_ip" => Ok(Self::ClientIp),
            "route" => Ok(Self::Route),
            other => match other.strip_prefix("header:") {
                Some(name) => HeaderName::from_bytes(name.trim().as_bytes())
                    .map(Self::Header)
                    .map_err(|_| format!("invalid header name in rate limit key {other:?}")),
                None => Err(format!(
                    "rate limit key must be client_ip, route or header:<name>, got {other:?}"
                )),
            },
        }
    }
}

impl<'de> Deserialize<'de> for RateLimitKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

fn default_admin_listen() -> String {
    "127.0.0.1:9090".into()
}
fn default_max_concurrency() -> usize {
    10_000
}
fn default_max_connections() -> usize {
    65_536
}
fn default_true() -> bool {
    true
}
fn default_http2_streams() -> u32 {
    256
}
fn default_header_read_timeout_ms() -> u64 {
    10_000
}
fn default_grace_ms() -> u64 {
    30_000
}
fn default_weight() -> u32 {
    1
}
fn default_queue_timeout_ms() -> u64 {
    100
}

/// Built-in defaults for pool settings, in one place so the docs can point at them.
pub mod defaults {
    pub const REQUEST_TIMEOUT_MS: u64 = 5_000;
    pub const CONNECT_TIMEOUT_MS: u64 = 1_000;
    pub const MAX_IDLE_PER_BACKEND: usize = 512;
    pub const IDLE_CONNECTION_TIMEOUT_MS: u64 = 30_000;
    pub const HEALTH_CHECK_PATH: &str = "/health";
    pub const HEALTH_CHECK_INTERVAL_MS: u64 = 2_000;
    pub const HEALTH_CHECK_TIMEOUT_MS: u64 = 1_000;
    pub const HEALTHY_THRESHOLD: u32 = 1;
    pub const UNHEALTHY_THRESHOLD: u32 = 2;
    pub const PASSIVE_FAILURE_THRESHOLD: u32 = 3;
    pub const BREAKER_COOLDOWN_MS: u64 = 10_000;
    pub const BREAKER_MAX_COOLDOWN_MS: u64 = 60_000;
    pub const HALF_OPEN_REQUESTS: u32 = 1;
    pub const RETRY_ATTEMPTS: u32 = 2;
    pub const RETRY_BUDGET_RATIO: f64 = 0.2;
    pub const RETRY_BUDGET_MIN_PER_SECOND: u32 = 10;
    pub const RETRY_BACKOFF_BASE_MS: u64 = 10;
    pub const RETRY_BACKOFF_MAX_MS: u64 = 100;
    pub const MAX_REPLAY_BODY_BYTES: usize = 64 * 1024;
    pub const EWMA_DECAY_MS: u64 = 10_000;
    pub const HEDGE_MAX_ATTEMPTS: u32 = 2;
    pub const HEDGE_MIN_DELAY_MS: u64 = 5;
    pub const HEDGE_MAX_DELAY_MS: u64 = 1_000;
    pub const HEDGE_QUANTILE: f64 = 0.95;
    pub const SHADOW_SAMPLE_RATE: f64 = 0.05;
    pub const SHADOW_MAX_INFLIGHT: usize = 256;
    pub const SHADOW_MAX_BODY_BYTES: usize = 64 * 1024;
    pub const SHADOW_AUTO_HALT_MIN_SAMPLES: u64 = 50;
    pub const SHADOW_AUTO_HALT_5XX_DELTA: f64 = 0.02;
    pub const SHADOW_AUTO_HALT_LATENCY_RATIO: f64 = 3.0;
}

// ---------------------------------------------------------------------------------------------
// Resolved (validated, normalized) form.
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub(crate) struct Resolved {
    pub pools: Vec<ResolvedPool>,
    pub routes: Vec<ResolvedRoute>,
    pub global: GlobalSettings,
}

/// Process-wide settings that may change on reload.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct GlobalSettings {
    pub max_concurrent_requests: usize,
    pub trust_forwarded_headers: bool,
    pub access_log: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct ResolvedPool {
    pub name: String,
    pub backends: Vec<ResolvedBackend>,
    pub settings: PoolSettings,
    pub limits: Option<PoolLimits>,
}

#[derive(Clone, Debug)]
pub(crate) struct ResolvedBackend {
    /// Normalized identity: lowercase scheme and host, no trailing slash, no default port.
    pub url: String,
    pub scheme: Scheme,
    pub authority: Authority,
    pub weight: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PoolLimits {
    pub max_concurrent_requests: usize,
    pub queue_size: usize,
    pub queue_timeout: Duration,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PoolSettings {
    pub policy: Policy,
    pub ewma_decay: Duration,
    pub request_timeout: Duration,
    pub transport: TransportSettings,
    pub health: HealthSettings,
    pub breaker: BreakerSettings,
    pub retry: RetrySettings,
    pub hedging: HedgingSettings,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct HedgingSettings {
    pub enabled: bool,
    pub delay: Option<Duration>,
    pub max_attempts: u32,
    pub min_delay: Duration,
    pub max_delay: Duration,
    pub quantile: f64,
}

/// Everything that determines how upstream connections are made. Pools whose transport is
/// unchanged across a reload keep their warm connection pool.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct TransportSettings {
    pub protocol: UpstreamProtocol,
    pub connect_timeout: Duration,
    pub max_idle_per_backend: usize,
    pub idle_timeout: Duration,
    pub tls: Option<UpstreamTlsConfig>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct HealthSettings {
    pub enabled: bool,
    pub path: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub healthy_threshold: u32,
    pub unhealthy_threshold: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct BreakerSettings {
    pub failure_threshold: u32,
    pub cooldown: Duration,
    pub max_cooldown: Duration,
    pub half_open_requests: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RetrySettings {
    pub attempts: u32,
    pub on: RetryOnSet,
    pub budget_ratio: f64,
    pub budget_min_per_second: u32,
    pub backoff_base: Duration,
    pub backoff_max: Duration,
    pub max_replay_body_bytes: usize,
}

/// Bit set of [`RetryOn`] values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RetryOnSet(u8);

impl RetryOnSet {
    fn bit(on: RetryOn) -> u8 {
        match on {
            RetryOn::ConnectFailure => 1,
            RetryOn::Reset => 2,
            RetryOn::Timeout => 4,
            RetryOn::GatewayError => 8,
        }
    }
    pub fn contains(self, on: RetryOn) -> bool {
        self.0 & Self::bit(on) != 0
    }
    pub fn from_slice(values: &[RetryOn]) -> Self {
        Self(values.iter().fold(0, |bits, &on| bits | Self::bit(on)))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ResolvedRoute {
    pub name: String,
    pub pool: String,
    pub host: Option<HostMatcher>,
    pub path_prefix: Option<String>,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Replacement for the matched prefix (`""` strips it).
    pub rewrite: Option<String>,
    pub timeout: Option<Duration>,
    pub preserve_host: bool,
    pub rate_limit: Option<RateLimitSpec>,
    pub shadow: Option<ShadowSpec>,
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ShadowSpec {
    pub pool: String,
    pub sample_rate: f64,
    pub methods: Vec<http::Method>,
    pub max_inflight: usize,
    pub timeout: Option<Duration>,
    pub max_body_bytes: usize,
    pub auto_halt_min_samples: u64,
    pub auto_halt_5xx_delta: f64,
    pub auto_halt_latency_ratio: f64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostMatcher {
    Exact(String),
    /// Matches any host ending in this suffix, which starts with `.`.
    Suffix(String),
}

impl HostMatcher {
    pub fn matches(&self, host: &str) -> bool {
        match self {
            Self::Exact(expected) => host.eq_ignore_ascii_case(expected),
            Self::Suffix(suffix) => {
                host.len() > suffix.len()
                    && host.as_bytes()[host.len() - suffix.len()..]
                        .eq_ignore_ascii_case(suffix.as_bytes())
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RateLimitSpec {
    pub requests_per_second: f64,
    pub burst: u32,
    pub key: RateLimitKey,
}

impl Config {
    pub fn from_file(path: &str) -> ProxyResult<Self> {
        let text = std::fs::read_to_string(path).map_err(|source| ProxyError::ConfigRead {
            path: path.into(),
            source,
        })?;
        Self::parse(&text, path)
    }

    /// Parses and validates configuration text, for embedding and tests.
    pub fn from_toml_str(text: &str) -> ProxyResult<Self> {
        Self::parse(text, "<inline>")
    }

    fn parse(text: &str, path: &str) -> ProxyResult<Self> {
        let config: Self = toml::from_str(text).map_err(|source| ProxyError::ConfigParse {
            path: path.into(),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Checks every invariant without building any runtime state.
    pub fn validate(&self) -> ProxyResult<()> {
        self.resolve().map(|_| ())
    }

    pub(crate) fn resolve(&self) -> ProxyResult<Resolved> {
        reject_extra("the top level", &self.extra)?;
        if self.max_concurrent_requests == 0 {
            return Err(ProxyError::ZeroLimit {
                field: "max_concurrent_requests",
            });
        }
        if self.max_connections == 0 {
            return Err(ProxyError::ZeroLimit {
                field: "max_connections",
            });
        }
        if self.http2_max_concurrent_streams == 0 {
            return Err(ProxyError::ZeroLimit {
                field: "http2_max_concurrent_streams",
            });
        }
        nonzero("header_read_timeout_ms", self.header_read_timeout_ms)?;
        nonzero("shutdown_grace_period_ms", self.shutdown_grace_period_ms)?;

        let empty = PoolSettingsConfig::default();
        let mut declared: Vec<(
            &str,
            &[BackendConfig],
            Option<PoolLimits>,
            &PoolSettingsConfig,
        )> = Vec::new();
        if !self.backends.is_empty() {
            if self.pools.iter().any(|pool| pool.name == "default") {
                return Err(ProxyError::AmbiguousDefaultPool);
            }
            declared.push(("default", &self.backends, None, &empty));
        }
        for pool in &self.pools {
            reject_extra(&format!("pool {}", pool.name), &pool.extra)?;
            let limits = match pool.max_concurrent_requests {
                None => None,
                Some(0) => {
                    return Err(ProxyError::ZeroLimit {
                        field: "pools.max_concurrent_requests",
                    });
                }
                Some(max) => {
                    nonzero("pools.queue_timeout_ms", pool.queue_timeout_ms)?;
                    Some(PoolLimits {
                        max_concurrent_requests: max,
                        queue_size: pool.queue_size,
                        queue_timeout: Duration::from_millis(pool.queue_timeout_ms),
                    })
                }
            };
            declared.push((&pool.name, &pool.backends, limits, &pool.settings));
        }
        if declared.is_empty() {
            return Err(ProxyError::NoBackends);
        }

        let mut names = HashSet::new();
        let mut pools = Vec::with_capacity(declared.len());
        for (name, backends, limits, settings) in declared {
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(ProxyError::InvalidPoolName { name: name.into() });
            }
            if !names.insert(name) {
                return Err(ProxyError::DuplicatePool { name: name.into() });
            }
            if backends.is_empty() {
                return Err(ProxyError::EmptyPool { pool: name.into() });
            }
            let settings = resolve_settings(&self.defaults, settings)?;
            let mut seen = HashSet::new();
            let mut total: u64 = 0;
            let mut resolved_backends = Vec::with_capacity(backends.len());
            for backend in backends {
                if backend.weight == 0 {
                    return Err(ProxyError::ZeroBackendWeight {
                        url: backend.url.clone(),
                    });
                }
                total = total
                    .checked_add(u64::from(backend.weight))
                    .filter(|&sum| sum <= u64::from(u32::MAX))
                    .ok_or_else(|| ProxyError::WeightOverflow { pool: name.into() })?;
                let (url, scheme, authority) = normalize_backend_url(&backend.url)?;
                if !seen.insert(url.clone()) {
                    return Err(ProxyError::DuplicateBackend {
                        pool: name.into(),
                        url,
                    });
                }
                resolved_backends.push(ResolvedBackend {
                    url,
                    scheme,
                    authority,
                    weight: backend.weight,
                });
            }
            pools.push(ResolvedPool {
                name: name.into(),
                backends: resolved_backends,
                settings,
                limits,
            });
        }

        let routes = self.resolve_routes(&pools)?;
        Ok(Resolved {
            pools,
            routes,
            global: GlobalSettings {
                max_concurrent_requests: self.max_concurrent_requests,
                trust_forwarded_headers: self.trust_forwarded_headers,
                access_log: self.access_log,
            },
        })
    }

    fn resolve_routes(&self, pools: &[ResolvedPool]) -> ProxyResult<Vec<ResolvedRoute>> {
        let has_pool = |name: &str| pools.iter().any(|pool| pool.name == name);
        if self.routes.is_empty() {
            let pool = if has_pool("default") {
                "default".to_owned()
            } else if pools.len() == 1 {
                pools[0].name.clone()
            } else {
                return Err(ProxyError::NoDefaultRoute);
            };
            return Ok(vec![ResolvedRoute {
                name: "default".into(),
                pool,
                host: None,
                path_prefix: None,
                headers: Vec::new(),
                rewrite: None,
                timeout: None,
                preserve_host: false,
                rate_limit: None,
                shadow: None,
            }]);
        }
        let mut names = HashSet::new();
        let mut routes = Vec::with_capacity(self.routes.len());
        for (index, route) in self.routes.iter().enumerate() {
            let name = route
                .name
                .clone()
                .unwrap_or_else(|| format!("route-{index}"));
            if !names.insert(name.clone()) {
                return Err(ProxyError::DuplicateRoute { name });
            }
            let invalid = |reason: String| ProxyError::InvalidRoute {
                route: name.clone(),
                reason,
            };
            let pool = route.pool.clone().unwrap_or_else(|| "default".into());
            let Some(target) = pools.iter().find(|candidate| candidate.name == pool) else {
                return Err(ProxyError::UnknownPool { route: name, pool });
            };
            if route.preserve_host && target.settings.transport.protocol != UpstreamProtocol::Http1
            {
                // HTTP/2 carries the host in :authority, which must name the connection's target;
                // a different Host header would be invalid (RFC 9113 section 8.3.1).
                return Err(invalid(
                    "preserve_host is only supported for pools with protocol = \"http1\"".into(),
                ));
            }
            let host = route
                .host
                .as_deref()
                .map(|host| parse_host_matcher(host).map_err(&invalid))
                .transpose()?;
            let path_prefix = route
                .path_prefix
                .as_deref()
                .map(|prefix| normalize_prefix(prefix).map_err(&invalid))
                .transpose()?;
            let mut headers = Vec::with_capacity(route.headers.len());
            for (key, value) in &route.headers {
                let key = HeaderName::from_bytes(key.as_bytes())
                    .map_err(|_| invalid(format!("invalid header name {key:?}")))?;
                let value = HeaderValue::from_str(value)
                    .map_err(|_| invalid(format!("invalid value for header {key}")))?;
                headers.push((key, value));
            }
            let rewrite = match (route.strip_prefix, &route.prefix_rewrite) {
                (true, Some(_)) => {
                    return Err(invalid(
                        "strip_prefix and prefix_rewrite are mutually exclusive".into(),
                    ));
                }
                (true, None) => Some(String::new()),
                (false, Some(replacement)) => {
                    if !replacement.starts_with('/') || replacement.contains(['?', '#']) {
                        return Err(invalid(format!(
                            "prefix_rewrite must be a path starting with '/': {replacement:?}"
                        )));
                    }
                    Some(replacement.trim_end_matches('/').to_owned())
                }
                (false, None) => None,
            };
            if rewrite.is_some() && path_prefix.is_none() {
                return Err(invalid(
                    "strip_prefix and prefix_rewrite require path_prefix".into(),
                ));
            }
            let timeout = match route.timeout_ms {
                Some(0) => return Err(invalid("timeout_ms must be greater than zero".into())),
                Some(ms) => Some(Duration::from_millis(ms)),
                None => None,
            };
            let rate_limit = route
                .rate_limit
                .as_ref()
                .map(|limit| resolve_rate_limit(&name, limit))
                .transpose()?;
            let shadow = route
                .shadow
                .as_ref()
                .map(|shadow| resolve_shadow(&name, &pool, shadow, pools))
                .transpose()?;
            routes.push(ResolvedRoute {
                name,
                pool,
                host,
                path_prefix,
                headers,
                rewrite,
                timeout,
                preserve_host: route.preserve_host,
                rate_limit,
                shadow,
            });
        }
        Ok(routes)
    }
}

fn reject_extra(context: &str, extra: &BTreeMap<String, toml::Value>) -> ProxyResult<()> {
    if extra.is_empty() {
        return Ok(());
    }
    Err(ProxyError::UnknownKeys {
        context: context.into(),
        keys: extra.keys().cloned().collect::<Vec<_>>().join(", "),
    })
}

fn nonzero(field: &'static str, value: u64) -> ProxyResult<u64> {
    if value == 0 {
        Err(ProxyError::ZeroDuration { field })
    } else {
        Ok(value)
    }
}

fn resolve_settings(
    top: &PoolSettingsConfig,
    pool: &PoolSettingsConfig,
) -> ProxyResult<PoolSettings> {
    macro_rules! pick {
        ($field:ident) => {
            pool.$field.clone().or_else(|| top.$field.clone())
        };
    }
    let request_timeout_ms = nonzero(
        "request_timeout_ms",
        pick!(request_timeout_ms).unwrap_or(defaults::REQUEST_TIMEOUT_MS),
    )?;
    let connect_timeout_ms = nonzero(
        "connect_timeout_ms",
        pick!(connect_timeout_ms)
            .unwrap_or_else(|| defaults::CONNECT_TIMEOUT_MS.min(request_timeout_ms)),
    )?;
    let idle_timeout_ms = nonzero(
        "idle_connection_timeout_ms",
        pick!(idle_connection_timeout_ms).unwrap_or(defaults::IDLE_CONNECTION_TIMEOUT_MS),
    )?;
    let health_path =
        pick!(health_check_path).unwrap_or_else(|| defaults::HEALTH_CHECK_PATH.into());
    if !health_path.starts_with('/') || health_path.parse::<http::uri::PathAndQuery>().is_err() {
        return Err(ProxyError::InvalidHealthCheckPath { path: health_path });
    }
    let health_interval_ms = nonzero(
        "health_check_interval_ms",
        pick!(health_check_interval_ms).unwrap_or(defaults::HEALTH_CHECK_INTERVAL_MS),
    )?;
    let health_timeout_ms = nonzero(
        "health_check_timeout_ms",
        pick!(health_check_timeout_ms)
            .unwrap_or_else(|| defaults::HEALTH_CHECK_TIMEOUT_MS.min(health_interval_ms)),
    )?;
    let healthy_threshold = pick!(healthy_threshold).unwrap_or(defaults::HEALTHY_THRESHOLD);
    let unhealthy_threshold = pick!(unhealthy_threshold).unwrap_or(defaults::UNHEALTHY_THRESHOLD);
    if healthy_threshold == 0 {
        return Err(ProxyError::ZeroLimit {
            field: "healthy_threshold",
        });
    }
    if unhealthy_threshold == 0 {
        return Err(ProxyError::ZeroLimit {
            field: "unhealthy_threshold",
        });
    }
    let cooldown_ms = nonzero(
        "circuit_breaker_cooldown_ms",
        pick!(circuit_breaker_cooldown_ms).unwrap_or(defaults::BREAKER_COOLDOWN_MS),
    )?;
    let max_cooldown_ms = pick!(circuit_breaker_max_cooldown_ms)
        .unwrap_or(defaults::BREAKER_MAX_COOLDOWN_MS)
        .max(cooldown_ms);
    let half_open_requests = pick!(half_open_requests).unwrap_or(defaults::HALF_OPEN_REQUESTS);
    if half_open_requests == 0 {
        return Err(ProxyError::ZeroLimit {
            field: "half_open_requests",
        });
    }
    let ewma_decay_ms = nonzero(
        "ewma_decay_ms",
        pick!(ewma_decay_ms).unwrap_or(defaults::EWMA_DECAY_MS),
    )?;
    let retry = resolve_retry(top.retry.as_ref(), pool.retry.as_ref())?;
    let hedging = resolve_hedging(top.hedging.as_ref(), pool.hedging.as_ref())?;
    Ok(PoolSettings {
        policy: pick!(load_balancing).unwrap_or_default(),
        ewma_decay: Duration::from_millis(ewma_decay_ms),
        request_timeout: Duration::from_millis(request_timeout_ms),
        transport: TransportSettings {
            protocol: pick!(protocol).unwrap_or_default(),
            connect_timeout: Duration::from_millis(connect_timeout_ms),
            max_idle_per_backend: pick!(max_idle_connections_per_backend)
                .unwrap_or(defaults::MAX_IDLE_PER_BACKEND),
            idle_timeout: Duration::from_millis(idle_timeout_ms),
            tls: pick!(upstream_tls),
        },
        health: HealthSettings {
            enabled: pick!(health_checks).unwrap_or(true),
            path: health_path,
            interval: Duration::from_millis(health_interval_ms),
            timeout: Duration::from_millis(health_timeout_ms),
            healthy_threshold,
            unhealthy_threshold,
        },
        breaker: BreakerSettings {
            failure_threshold: pick!(passive_failure_threshold)
                .unwrap_or(defaults::PASSIVE_FAILURE_THRESHOLD),
            cooldown: Duration::from_millis(cooldown_ms),
            max_cooldown: Duration::from_millis(max_cooldown_ms),
            half_open_requests,
        },
        retry,
        hedging,
    })
}

fn resolve_retry(
    top: Option<&RetryConfig>,
    pool: Option<&RetryConfig>,
) -> ProxyResult<RetrySettings> {
    macro_rules! pick {
        ($field:ident) => {
            pool.and_then(|retry| retry.$field.clone())
                .or_else(|| top.and_then(|retry| retry.$field.clone()))
        };
    }
    let invalid = |reason: &str| ProxyError::InvalidRetry {
        reason: reason.into(),
    };
    let attempts = pick!(attempts).unwrap_or(defaults::RETRY_ATTEMPTS);
    if !(1..=5).contains(&attempts) {
        return Err(invalid("attempts must be between 1 and 5"));
    }
    let ratio = pick!(budget_ratio).unwrap_or(defaults::RETRY_BUDGET_RATIO);
    if !(0.0..=1.0).contains(&ratio) {
        return Err(invalid("budget_ratio must be between 0 and 1"));
    }
    let base = pick!(backoff_base_ms).unwrap_or(defaults::RETRY_BACKOFF_BASE_MS);
    let max = pick!(backoff_max_ms).unwrap_or(defaults::RETRY_BACKOFF_MAX_MS);
    if base > max {
        return Err(invalid("backoff_base_ms must not exceed backoff_max_ms"));
    }
    let on = pick!(on).unwrap_or_else(|| vec![RetryOn::ConnectFailure, RetryOn::Reset]);
    Ok(RetrySettings {
        attempts,
        on: RetryOnSet::from_slice(&on),
        budget_ratio: ratio,
        budget_min_per_second: pick!(budget_min_per_second)
            .unwrap_or(defaults::RETRY_BUDGET_MIN_PER_SECOND),
        backoff_base: Duration::from_millis(base),
        backoff_max: Duration::from_millis(max),
        max_replay_body_bytes: pick!(max_replay_body_bytes)
            .unwrap_or(defaults::MAX_REPLAY_BODY_BYTES),
    })
}

fn resolve_hedging(
    top: Option<&HedgingConfig>,
    pool: Option<&HedgingConfig>,
) -> ProxyResult<HedgingSettings> {
    macro_rules! pick {
        ($field:ident) => {
            pool.and_then(|hedging| hedging.$field)
                .or_else(|| top.and_then(|hedging| hedging.$field))
        };
    }
    let invalid = |reason: &str| ProxyError::InvalidHedging {
        reason: reason.into(),
    };
    let enabled = pick!(enabled).unwrap_or(false);
    let max_attempts = pick!(max_attempts).unwrap_or(defaults::HEDGE_MAX_ATTEMPTS);
    if !(1..=4).contains(&max_attempts) {
        return Err(invalid("max_attempts must be between 1 and 4"));
    }
    let delay = match pick!(delay_ms) {
        Some(0) => return Err(invalid("delay_ms must be greater than zero")),
        Some(ms) => Some(Duration::from_millis(ms)),
        None => None,
    };
    let min_delay_ms = pick!(min_delay_ms).unwrap_or(defaults::HEDGE_MIN_DELAY_MS);
    let max_delay_ms = pick!(max_delay_ms).unwrap_or(defaults::HEDGE_MAX_DELAY_MS);
    if min_delay_ms == 0 {
        return Err(invalid("min_delay_ms must be greater than zero"));
    }
    if min_delay_ms > max_delay_ms {
        return Err(invalid("min_delay_ms must not exceed max_delay_ms"));
    }
    let quantile = pick!(quantile).unwrap_or(defaults::HEDGE_QUANTILE);
    if !quantile.is_finite() || !(0.5..=0.999).contains(&quantile) {
        return Err(invalid("quantile must be in [0.5, 0.999]"));
    }
    Ok(HedgingSettings {
        enabled,
        delay,
        max_attempts,
        min_delay: Duration::from_millis(min_delay_ms),
        max_delay: Duration::from_millis(max_delay_ms),
        quantile,
    })
}

fn resolve_shadow(
    route: &str,
    primary_pool: &str,
    shadow: &ShadowConfig,
    pools: &[ResolvedPool],
) -> ProxyResult<ShadowSpec> {
    let invalid = |reason: String| ProxyError::InvalidShadow {
        route: route.into(),
        reason,
    };
    if shadow.pool == primary_pool {
        return Err(invalid(
            "shadow.pool cannot be the same as the route's primary pool".into(),
        ));
    }
    if !pools.iter().any(|candidate| candidate.name == shadow.pool) {
        return Err(invalid(format!("unknown shadow pool {}", shadow.pool)));
    }
    let sample_rate = shadow.sample_rate.unwrap_or(defaults::SHADOW_SAMPLE_RATE);
    if !sample_rate.is_finite() || sample_rate <= 0.0 || sample_rate > 1.0 {
        return Err(invalid(format!(
            "sample_rate must be in (0.0, 1.0], got {sample_rate}"
        )));
    }
    let max_inflight = shadow.max_inflight.unwrap_or(defaults::SHADOW_MAX_INFLIGHT);
    if max_inflight == 0 {
        return Err(invalid("max_inflight must be greater than zero".into()));
    }
    let timeout = match shadow.timeout_ms {
        Some(0) => return Err(invalid("timeout_ms must be greater than zero".into())),
        Some(ms) => Some(Duration::from_millis(ms)),
        None => None,
    };
    let max_body_bytes = shadow
        .max_body_bytes
        .unwrap_or(defaults::SHADOW_MAX_BODY_BYTES);
    let methods = match &shadow.methods {
        Some(list) => {
            if list.is_empty() {
                return Err(invalid("methods must not be empty".into()));
            }
            let mut parsed = Vec::with_capacity(list.len());
            for raw in list {
                let method = http::Method::from_bytes(raw.trim().as_bytes())
                    .map_err(|_| invalid(format!("invalid HTTP method {raw:?}")))?;
                parsed.push(method);
            }
            parsed
        }
        None => vec![http::Method::GET, http::Method::HEAD, http::Method::OPTIONS],
    };
    let auto_halt_min_samples = shadow
        .auto_halt_min_samples
        .unwrap_or(defaults::SHADOW_AUTO_HALT_MIN_SAMPLES);
    let auto_halt_5xx_delta = shadow
        .auto_halt_5xx_delta
        .unwrap_or(defaults::SHADOW_AUTO_HALT_5XX_DELTA);
    if !auto_halt_5xx_delta.is_finite() || !(0.0..=1.0).contains(&auto_halt_5xx_delta) {
        return Err(invalid(format!(
            "auto_halt_5xx_delta must be in [0.0, 1.0], got {auto_halt_5xx_delta}"
        )));
    }
    let auto_halt_latency_ratio = shadow
        .auto_halt_latency_ratio
        .unwrap_or(defaults::SHADOW_AUTO_HALT_LATENCY_RATIO);
    if !auto_halt_latency_ratio.is_finite() || auto_halt_latency_ratio < 1.0 {
        return Err(invalid(format!(
            "auto_halt_latency_ratio must be >= 1.0, got {auto_halt_latency_ratio}"
        )));
    }
    Ok(ShadowSpec {
        pool: shadow.pool.clone(),
        sample_rate,
        methods,
        max_inflight,
        timeout,
        max_body_bytes,
        auto_halt_min_samples,
        auto_halt_5xx_delta,
        auto_halt_latency_ratio,
    })
}

fn resolve_rate_limit(route: &str, limit: &RateLimitConfig) -> ProxyResult<RateLimitSpec> {
    let rps = limit.requests_per_second;
    if !rps.is_finite() || !(1e-6..=1e9).contains(&rps) {
        return Err(ProxyError::InvalidRateLimit {
            route: route.into(),
            reason: format!("requests_per_second must be in [1e-6, 1e9], got {rps}"),
        });
    }
    let burst = limit.burst.unwrap_or_else(|| rps.ceil().max(1.0) as u32);
    if burst == 0 {
        return Err(ProxyError::InvalidRateLimit {
            route: route.into(),
            reason: "burst must be at least 1".into(),
        });
    }
    Ok(RateLimitSpec {
        requests_per_second: rps,
        burst,
        key: limit.key.clone(),
    })
}

/// Normalizes a backend base URL to its identity form.
///
/// The scheme and host are lowercased, a trailing root slash is removed and an explicit
/// non-default port is preserved, so `HTTP://Example.COM:80/` and `http://example.com` name the
/// same backend.
pub(crate) fn normalize_backend_url(raw: &str) -> ProxyResult<(String, Scheme, Authority)> {
    let uri: Uri = raw
        .parse()
        .map_err(|source| ProxyError::InvalidBackendUrl {
            url: raw.into(),
            source,
        })?;
    let Some(authority) = uri.authority() else {
        return Err(ProxyError::MissingBackendAuthority { url: raw.into() });
    };
    let (scheme, default_port) = match uri.scheme_str().map(str::to_ascii_lowercase).as_deref() {
        Some("http") => (Scheme::HTTP, 80),
        Some("https") => (Scheme::HTTPS, 443),
        _ => return Err(ProxyError::UnsupportedBackendScheme { url: raw.into() }),
    };
    if !matches!(uri.path(), "" | "/") || uri.query().is_some() || authority.as_str().contains('@')
    {
        return Err(ProxyError::BackendBaseHasPathOrQuery { url: raw.into() });
    }
    let host = authority.host().to_ascii_lowercase();
    let normalized = match authority.port_u16() {
        Some(port) if port != default_port => format!("{host}:{port}"),
        _ => host,
    };
    let authority: Authority =
        normalized
            .parse()
            .map_err(|source| ProxyError::InvalidBackendUrl {
                url: raw.into(),
                source,
            })?;
    Ok((format!("{scheme}://{authority}"), scheme, authority))
}

fn parse_host_matcher(raw: &str) -> Result<HostMatcher, String> {
    let host = raw.trim().to_ascii_lowercase();
    let (wildcard, name) = match host.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, host.as_str()),
    };
    let valid = !name.is_empty()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if !valid {
        return Err(format!(
            "host must be a DNS name or *.suffix without a port: {raw:?}"
        ));
    }
    Ok(if wildcard {
        HostMatcher::Suffix(format!(".{name}"))
    } else {
        HostMatcher::Exact(name.to_owned())
    })
}

fn normalize_prefix(raw: &str) -> Result<String, String> {
    if !raw.starts_with('/') || raw.contains(['?', '#']) {
        return Err(format!(
            "path_prefix must be a path starting with '/': {raw:?}"
        ));
    }
    let trimmed = raw.trim_end_matches('/');
    Ok(if trimmed.is_empty() {
        "/".into()
    } else {
        trimmed.into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BACKENDS: &str = "[[backends]]\nurl = 'http://127.0.0.1:9000'\n";

    fn minimal() -> String {
        format!("listen = '127.0.0.1:8080'\n{BACKENDS}")
    }

    fn parse(text: &str) -> ProxyResult<Resolved> {
        let config: Config = toml::from_str(text).expect("syntax");
        config.resolve()
    }

    #[test]
    fn defaults_are_stable() {
        let config = Config::from_toml_str(&minimal()).unwrap();
        assert_eq!(config.admin_listen, "127.0.0.1:9090");
        assert_eq!(config.max_concurrent_requests, 10_000);
        assert!(!config.trust_forwarded_headers);
        assert!(config.access_log);
        let resolved = config.resolve().unwrap();
        let pool = &resolved.pools[0];
        assert_eq!(pool.name, "default");
        assert_eq!(pool.backends[0].weight, 1);
        let s = &pool.settings;
        assert_eq!(s.policy, Policy::RoundRobin);
        assert_eq!(s.request_timeout, Duration::from_secs(5));
        assert_eq!(s.transport.connect_timeout, Duration::from_secs(1));
        assert_eq!(s.transport.protocol, UpstreamProtocol::Http1);
        assert_eq!(s.health.path, "/health");
        assert_eq!(s.health.interval, Duration::from_secs(2));
        assert_eq!(s.health.unhealthy_threshold, 2);
        assert_eq!(s.breaker.failure_threshold, 3);
        assert_eq!(s.breaker.cooldown, Duration::from_secs(10));
        assert_eq!(s.retry.attempts, 2);
        assert!(s.retry.on.contains(RetryOn::ConnectFailure));
        assert!(s.retry.on.contains(RetryOn::Reset));
        assert!(!s.retry.on.contains(RetryOn::GatewayError));
        assert_eq!(resolved.routes.len(), 1);
        assert_eq!(resolved.routes[0].pool, "default");
    }

    #[test]
    fn connect_timeout_defaults_to_at_most_the_request_timeout() {
        let text = "listen = '127.0.0.1:8080'\nrequest_timeout_ms = 200\n[[backends]]\nurl = 'http://127.0.0.1:9000'\n";
        let resolved = parse(text).unwrap();
        assert_eq!(
            resolved.pools[0].settings.transport.connect_timeout,
            Duration::from_millis(200)
        );
    }

    #[test]
    fn pool_settings_override_top_level_defaults_field_by_field() {
        let text = r#"
            listen = "127.0.0.1:8080"
            load_balancing = "least_connections"
            request_timeout_ms = 900
            [retry]
            attempts = 3
            on = ["connect_failure", "gateway_error"]

            [[pools]]
            name = "api"
            request_timeout_ms = 250
            backends = [{ url = "http://10.0.0.1:8080" }]
            [pools.retry]
            budget_ratio = 0.5

            [[pools]]
            name = "web"
            backends = [{ url = "http://10.0.0.2:8080", weight = 3 }]

            [[routes]]
            pool = "api"
            path_prefix = "/api"
            [[routes]]
            pool = "web"
        "#;
        let resolved = parse(text).unwrap();
        let api = &resolved.pools[0].settings;
        let web = &resolved.pools[1].settings;
        assert_eq!(api.policy, Policy::LeastConnections);
        assert_eq!(api.request_timeout, Duration::from_millis(250));
        assert_eq!(web.request_timeout, Duration::from_millis(900));
        assert_eq!(api.retry.attempts, 3);
        assert_eq!(api.retry.budget_ratio, 0.5);
        assert_eq!(web.retry.budget_ratio, defaults::RETRY_BUDGET_RATIO);
        assert!(web.retry.on.contains(RetryOn::GatewayError));
        assert_eq!(resolved.routes[0].name, "route-0");
        assert_eq!(resolved.routes[1].pool, "web");
    }

    #[test]
    fn unknown_keys_are_rejected_at_every_level() {
        let top = parse(&format!("lsiten = 'typo'\n{}", minimal()));
        assert!(
            matches!(top, Err(ProxyError::UnknownKeys { .. })),
            "{top:?}"
        );
        let pool = parse(
            "listen = 'x'\n[[pools]]\nname = 'a'\nbackends = [{ url = 'http://a' }]\nrequest_timeout = 5\n",
        );
        assert!(
            matches!(pool, Err(ProxyError::UnknownKeys { .. })),
            "{pool:?}"
        );
        let route: Result<Config, _> =
            toml::from_str(&format!("{}[[routes]]\npath_prefx = '/a'\n", minimal()));
        assert!(route.is_err());
        let backend: Result<Config, _> =
            toml::from_str("listen = 'x'\n[[backends]]\nurl = 'http://a'\nwieght = 2\n");
        assert!(backend.is_err());
    }

    #[test]
    fn invalid_invariants_are_rejected() {
        let base = "listen = '127.0.0.1:8080'\n";
        type Case = (&'static str, String, fn(&ProxyError) -> bool);
        let cases: Vec<Case> = vec![
            ("no backends", base.into(), |e| {
                matches!(e, ProxyError::NoBackends)
            }),
            (
                "zero weight",
                format!("{base}[[backends]]\nurl = 'http://a'\nweight = 0\n"),
                |e| matches!(e, ProxyError::ZeroBackendWeight { .. }),
            ),
            (
                "zero concurrency",
                format!("{base}max_concurrent_requests = 0\n{}", BACKENDS),
                |e| matches!(e, ProxyError::ZeroLimit { .. }),
            ),
            (
                "zero timeout",
                format!("{base}request_timeout_ms = 0\n{}", BACKENDS),
                |e| {
                    matches!(
                        e,
                        ProxyError::ZeroDuration {
                            field: "request_timeout_ms"
                        }
                    )
                },
            ),
            (
                "zero health interval",
                format!("{base}health_check_interval_ms = 0\n{}", BACKENDS),
                |e| {
                    matches!(
                        e,
                        ProxyError::ZeroDuration {
                            field: "health_check_interval_ms"
                        }
                    )
                },
            ),
            (
                "zero cooldown",
                format!("{base}circuit_breaker_cooldown_ms = 0\n{}", BACKENDS),
                |e| {
                    matches!(
                        e,
                        ProxyError::ZeroDuration {
                            field: "circuit_breaker_cooldown_ms"
                        }
                    )
                },
            ),
            (
                "relative health path",
                format!("{base}health_check_path = 'health'\n{}", BACKENDS),
                |e| matches!(e, ProxyError::InvalidHealthCheckPath { .. }),
            ),
            (
                "invalid uri health path",
                format!("{base}health_check_path = '/health check'\n{}", BACKENDS),
                |e| matches!(e, ProxyError::InvalidHealthCheckPath { .. }),
            ),
            (
                "unsupported scheme",
                format!("{base}[[backends]]\nurl = 'ftp://a'\n"),
                |e| matches!(e, ProxyError::UnsupportedBackendScheme { .. }),
            ),
            (
                "invalid uri",
                format!("{base}[[backends]]\nurl = 'http://[::1'\n"),
                |e| matches!(e, ProxyError::InvalidBackendUrl { .. }),
            ),
            (
                "missing authority",
                format!("{base}[[backends]]\nurl = '/relative'\n"),
                |e| matches!(e, ProxyError::MissingBackendAuthority { .. }),
            ),
            (
                "base path",
                format!("{base}[[backends]]\nurl = 'http://a/api'\n"),
                |e| matches!(e, ProxyError::BackendBaseHasPathOrQuery { .. }),
            ),
            (
                "base query",
                format!("{base}[[backends]]\nurl = 'http://a/?x=1'\n"),
                |e| matches!(e, ProxyError::BackendBaseHasPathOrQuery { .. }),
            ),
            (
                "credentials",
                format!("{base}[[backends]]\nurl = 'http://user:pw@a'\n"),
                |e| matches!(e, ProxyError::BackendBaseHasPathOrQuery { .. }),
            ),
            (
                "duplicate after normalization",
                format!(
                    "{base}[[backends]]\nurl = 'HTTP://A:80/'\n[[backends]]\nurl = 'http://a'\n"
                ),
                |e| matches!(e, ProxyError::DuplicateBackend { .. }),
            ),
            (
                "ambiguous default pool",
                format!(
                    "{}[[pools]]\nname = 'default'\nbackends = [{{ url = 'http://b' }}]\n",
                    minimal()
                ),
                |e| matches!(e, ProxyError::AmbiguousDefaultPool),
            ),
            (
                "duplicate pool",
                format!(
                    "{base}[[pools]]\nname = 'a'\nbackends = [{{ url = 'http://a' }}]\n[[pools]]\nname = 'a'\nbackends = [{{ url = 'http://b' }}]\n"
                ),
                |e| matches!(e, ProxyError::DuplicatePool { .. }),
            ),
            (
                "bad pool name",
                format!("{base}[[pools]]\nname = 'a b'\nbackends = [{{ url = 'http://a' }}]\n"),
                |e| matches!(e, ProxyError::InvalidPoolName { .. }),
            ),
            (
                "empty pool",
                format!("{base}[[pools]]\nname = 'a'\nbackends = []\n"),
                |e| matches!(e, ProxyError::EmptyPool { .. }),
            ),
            (
                "no default route",
                format!(
                    "{base}[[pools]]\nname = 'a'\nbackends = [{{ url = 'http://a' }}]\n[[pools]]\nname = 'b'\nbackends = [{{ url = 'http://b' }}]\n"
                ),
                |e| matches!(e, ProxyError::NoDefaultRoute),
            ),
            (
                "unknown pool",
                format!("{}[[routes]]\npool = 'missing'\n", minimal()),
                |e| matches!(e, ProxyError::UnknownPool { .. }),
            ),
            (
                "duplicate route",
                format!(
                    "{}[[routes]]\nname = 'r'\n[[routes]]\nname = 'r'\n",
                    minimal()
                ),
                |e| matches!(e, ProxyError::DuplicateRoute { .. }),
            ),
            (
                "strip without prefix",
                format!("{}[[routes]]\nstrip_prefix = true\n", minimal()),
                |e| matches!(e, ProxyError::InvalidRoute { .. }),
            ),
            (
                "strip and rewrite",
                format!(
                    "{}[[routes]]\npath_prefix = '/a'\nstrip_prefix = true\nprefix_rewrite = '/b'\n",
                    minimal()
                ),
                |e| matches!(e, ProxyError::InvalidRoute { .. }),
            ),
            (
                "bad host",
                format!("{}[[routes]]\nhost = 'a.com:80'\n", minimal()),
                |e| matches!(e, ProxyError::InvalidRoute { .. }),
            ),
            (
                "relative prefix",
                format!("{}[[routes]]\npath_prefix = 'api'\n", minimal()),
                |e| matches!(e, ProxyError::InvalidRoute { .. }),
            ),
            (
                "zero rate",
                format!(
                    "{}[[routes]]\nrate_limit = {{ requests_per_second = 0.0 }}\n",
                    minimal()
                ),
                |e| matches!(e, ProxyError::InvalidRateLimit { .. }),
            ),
            (
                "sub-micro rate",
                format!(
                    "{}[[routes]]\nrate_limit = {{ requests_per_second = 1e-9 }}\n",
                    minimal()
                ),
                |e| matches!(e, ProxyError::InvalidRateLimit { .. }),
            ),
            (
                "retry attempts",
                format!("{base}[retry]\nattempts = 9\n{}", BACKENDS),
                |e| matches!(e, ProxyError::InvalidRetry { .. }),
            ),
            (
                "preserve_host on an http2 pool",
                format!(
                    "{base}[[pools]]\nname = 'a'\nprotocol = 'http2'\nbackends = [{{ url = 'http://a' }}]\n[[routes]]\npool = 'a'\npreserve_host = true\n"
                ),
                |e| matches!(e, ProxyError::InvalidRoute { .. }),
            ),
            (
                "zero pool limit",
                format!(
                    "{base}[[pools]]\nname = 'a'\nmax_concurrent_requests = 0\nbackends = [{{ url = 'http://a' }}]\n"
                ),
                |e| matches!(e, ProxyError::ZeroLimit { .. }),
            ),
            (
                "zero ewma decay",
                format!("{base}ewma_decay_ms = 0\n{BACKENDS}"),
                |e| {
                    matches!(
                        e,
                        ProxyError::ZeroDuration {
                            field: "ewma_decay_ms"
                        }
                    )
                },
            ),
            (
                "invalid hedging attempts",
                format!("{base}[hedging]\nenabled = true\nmax_attempts = 5\n{BACKENDS}"),
                |e| matches!(e, ProxyError::InvalidHedging { .. }),
            ),
            (
                "invalid hedging quantile",
                format!("{base}[hedging]\nenabled = true\nquantile = 1.5\n{BACKENDS}"),
                |e| matches!(e, ProxyError::InvalidHedging { .. }),
            ),
            (
                "shadow same pool",
                format!(
                    "{base}[[pools]]\nname = 'a'\nbackends = [{{ url = 'http://a' }}]\n[[routes]]\npool = 'a'\nshadow = {{ pool = 'a' }}\n"
                ),
                |e| matches!(e, ProxyError::InvalidShadow { .. }),
            ),
            (
                "shadow unknown pool",
                format!(
                    "{base}[[pools]]\nname = 'a'\nbackends = [{{ url = 'http://a' }}]\n[[routes]]\npool = 'a'\nshadow = {{ pool = 'missing' }}\n"
                ),
                |e| matches!(e, ProxyError::InvalidShadow { .. }),
            ),
            (
                "shadow zero sample rate",
                format!(
                    "{base}[[pools]]\nname = 'a'\nbackends = [{{ url = 'http://a' }}]\n[[pools]]\nname = 'b'\nbackends = [{{ url = 'http://b' }}]\n[[routes]]\npool = 'a'\nshadow = {{ pool = 'b', sample_rate = 0.0 }}\n"
                ),
                |e| matches!(e, ProxyError::InvalidShadow { .. }),
            ),
            (
                "shadow bad latency ratio",
                format!(
                    "{base}[[pools]]\nname = 'a'\nbackends = [{{ url = 'http://a' }}]\n[[pools]]\nname = 'b'\nbackends = [{{ url = 'http://b' }}]\n[[routes]]\npool = 'a'\nshadow = {{ pool = 'b', auto_halt_latency_ratio = 0.5 }}\n"
                ),
                |e| matches!(e, ProxyError::InvalidShadow { .. }),
            ),
        ];
        for (name, text, expected) in cases {
            let error = parse(&text).expect_err(name);
            assert!(expected(&error), "wrong error for {name}: {error:?}");
        }
    }

    #[test]
    fn weight_sum_overflow_is_rejected() {
        let text = format!(
            "listen = 'x'\n[[backends]]\nurl = 'http://a'\nweight = {}\n[[backends]]\nurl = 'http://b'\nweight = 1\n",
            u32::MAX
        );
        assert!(matches!(
            parse(&text),
            Err(ProxyError::WeightOverflow { .. })
        ));
    }

    #[test]
    fn from_file_preserves_read_and_parse_error_sources() {
        let missing = std::env::temp_dir().join(format!("ferrum-missing-{}", std::process::id()));
        assert!(matches!(
            Config::from_file(missing.to_str().unwrap()),
            Err(ProxyError::ConfigRead { .. })
        ));
        let malformed =
            std::env::temp_dir().join(format!("ferrum-malformed-{}.toml", std::process::id()));
        std::fs::write(&malformed, "this is not = valid [toml").unwrap();
        let result = Config::from_file(malformed.to_str().unwrap());
        std::fs::remove_file(&malformed).unwrap();
        assert!(matches!(result, Err(ProxyError::ConfigParse { .. })));
    }

    #[test]
    fn backend_urls_are_normalized_to_one_identity() {
        let cases = [
            ("HTTP://Example.COM:80/", "http://example.com"),
            ("http://example.com", "http://example.com"),
            ("http://example.com:8080", "http://example.com:8080"),
            ("https://example.com:443", "https://example.com"),
            ("https://example.com:80", "https://example.com:80"),
            ("http://[::1]:9000/", "http://[::1]:9000"),
        ];
        for (raw, expected) in cases {
            assert_eq!(normalize_backend_url(raw).unwrap().0, expected, "{raw}");
        }
    }

    #[test]
    fn host_matchers_handle_exact_and_wildcard_hosts() {
        let exact = parse_host_matcher("API.example.com").unwrap();
        assert!(exact.matches("api.example.com"));
        assert!(exact.matches("Api.Example.Com"));
        assert!(!exact.matches("x.api.example.com"));
        let wildcard = parse_host_matcher("*.example.com").unwrap();
        assert!(wildcard.matches("a.example.com"));
        assert!(wildcard.matches("a.b.example.com"));
        assert!(!wildcard.matches("example.com"));
        assert!(!wildcard.matches("badexample.com"));
    }

    #[test]
    fn rate_limit_keys_parse() {
        assert_eq!(
            "client_ip".parse::<RateLimitKey>().unwrap(),
            RateLimitKey::ClientIp
        );
        assert_eq!(
            "route".parse::<RateLimitKey>().unwrap(),
            RateLimitKey::Route
        );
        assert_eq!(
            "header:X-Api-Key".parse::<RateLimitKey>().unwrap(),
            RateLimitKey::Header(HeaderName::from_static("x-api-key"))
        );
        assert!("ip".parse::<RateLimitKey>().is_err());
        assert!("header:bad header".parse::<RateLimitKey>().is_err());
    }

    #[test]
    fn shipped_example_configs_are_valid() {
        for text in [
            include_str!("../proxy.example.toml"),
            include_str!("../examples/multi-pool.toml"),
        ] {
            let config: Config = toml::from_str(text).unwrap();
            // TLS files in the examples are placeholders; everything else must validate.
            let resolved = config.resolve().unwrap();
            assert!(!resolved.routes.is_empty());
        }
    }
}
