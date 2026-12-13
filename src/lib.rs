//! An asynchronous HTTP reverse proxy.
//!
//! Requests are matched to routes, admitted through global, rate and per-pool limits, and
//! forwarded to a backend chosen by a health-aware load-balancing policy. Failures feed a passive
//! circuit breaker and, where safe, a budgeted retry on another backend. Bodies stream end to end
//! with backpressure. Configuration reloads swap an immutable snapshot atomically while backend
//! state carries over.
//!
//! ```no_run
//! # async fn run() -> http_reverse_proxy::ProxyResult<()> {
//! let config = http_reverse_proxy::Config::from_file("proxy.toml")?;
//! let listener = tokio::net::TcpListener::bind(&config.listen).await.unwrap();
//! let admin = tokio::net::TcpListener::bind(&config.admin_listen).await.unwrap();
//! http_reverse_proxy::serve(config, listener, admin).await
//! # }
//! ```

mod accesslog;
mod admin;
mod balancer;
mod body;
mod breaker;
mod cache;
mod client;
mod compress;
pub mod config;
mod discovery;
mod error;
mod h3;
mod headers;
mod health;
mod limits;
mod metrics;
mod otel;
mod proxy;
mod proxy_proto;
mod ratelimit;
mod retry;
mod runtime;
mod security;
mod server;
mod shadow;
mod tls;
mod trace;
mod upgrade;

pub use config::{
    BackendConfig, CacheConfig, CompressionConfig, CompressionLevel, Config, CorsConfig,
    DiscoveryConfig, DiscoveryKind, HeaderMutationConfig, HedgingConfig, JwtConfig, Policy,
    PoolConfig, RateLimitKey, RetryOn, RouteCacheConfig, RouteConfig, ShadowConfig,
    TelemetryConfig, UpstreamProtocol,
};
pub use error::{ProxyError, ProxyResult};
pub use server::{Proxy, ProxyHandle, serve, serve_with_shutdown, shutdown_signal};
