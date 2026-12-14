pub type ProxyResult<T> = std::result::Result<T, ProxyError>;

/// Every way loading, validating or running the proxy can fail.
///
/// Validation errors carry the offending value so an operator can fix the file without guessing.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error("failed to read configuration {path}: {source}")]
    ConfigRead {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML configuration {path}: {source}")]
    ConfigParse {
        path: String,
        #[source]
        source: toml::de::Error,
    },
    #[error("unknown configuration key(s) in {context}: {keys}")]
    UnknownKeys { context: String, keys: String },
    #[error("at least one backend is required")]
    NoBackends,
    #[error("pool {pool} must contain at least one backend")]
    EmptyPool { pool: String },
    #[error("backend weight must be greater than zero: {url}")]
    ZeroBackendWeight { url: String },
    #[error("sum of backend weights in pool {pool} overflows")]
    WeightOverflow { pool: String },
    #[error("{field} must be greater than zero")]
    ZeroLimit { field: &'static str },
    #[error("{field} must be greater than zero")]
    ZeroDuration { field: &'static str },
    #[error("health_check_path must start with '/': {path}")]
    InvalidHealthCheckPath { path: String },
    #[error("invalid backend URL {url}: {source}")]
    InvalidBackendUrl {
        url: String,
        #[source]
        source: http::uri::InvalidUri,
    },
    #[error("only http and https backend URLs are supported: {url}")]
    UnsupportedBackendScheme { url: String },
    #[error("backend URL must include a host: {url}")]
    MissingBackendAuthority { url: String },
    #[error("backend URL must not include a path, query or credentials: {url}")]
    BackendBaseHasPathOrQuery { url: String },
    #[error("backend {url} is listed twice in pool {pool}")]
    DuplicateBackend { pool: String, url: String },
    #[error("pool names must be non-empty ASCII letters, digits, '-' or '_': {name:?}")]
    InvalidPoolName { name: String },
    #[error("pool {name} is defined twice")]
    DuplicatePool { name: String },
    #[error(
        "top-level backends define the implicit pool \"default\"; remove them or rename the explicit pool"
    )]
    AmbiguousDefaultPool,
    #[error("no routes are configured and there is no pool named \"default\" to route to")]
    NoDefaultRoute,
    #[error("route {route} targets unknown pool {pool}")]
    UnknownPool { route: String, pool: String },
    #[error("route {name} is defined twice")]
    DuplicateRoute { name: String },
    #[error("route {route}: {reason}")]
    InvalidRoute { route: String, reason: String },
    #[error("invalid retry policy: {reason}")]
    InvalidRetry { reason: String },
    #[error("invalid hedging policy: {reason}")]
    InvalidHedging { reason: String },
    #[error("route {route} has an invalid shadow configuration: {reason}")]
    InvalidShadow { route: String, reason: String },
    #[error("route {route} has an invalid rate limit: {reason}")]
    InvalidRateLimit { route: String, reason: String },
    #[error("pool {pool} has an invalid service discovery configuration: {reason}")]
    InvalidDiscovery { pool: String, reason: String },
    #[error("invalid telemetry configuration: {reason}")]
    InvalidTelemetry { reason: String },
    #[error("invalid security configuration for {context}: {reason}")]
    InvalidSecurity { context: String, reason: String },
    #[error("invalid compression configuration: {reason}")]
    InvalidCompression { reason: String },
    #[error("invalid cache configuration: {reason}")]
    InvalidCache { reason: String },
    #[error("TLS configuration for {context}: {reason}")]
    Tls { context: String, reason: String },
    #[error("setting {field} cannot change on reload; restart the proxy instead")]
    NotReloadable { field: &'static str },
    #[error("proxy server failed: {0}")]
    Server(#[source] std::io::Error),
}
