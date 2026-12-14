//! Ferrum Edge: an asynchronous HTTP reverse proxy.
//!
//! Requests are matched to routes, admitted through global, rate and per-pool limits, and
//! forwarded to a backend chosen by a health-aware load-balancing policy. Failures feed a passive
//! circuit breaker and, where safe, a budgeted retry on another backend. Bodies stream end to end
//! with backpressure. Configuration reloads swap an immutable snapshot atomically while backend
//! state carries over.
//!
//! ```no_run
//! # async fn run() -> ferrum_edge::ProxyResult<()> {
//! let config = ferrum_edge::Config::from_file("proxy.toml")?;
//! let listener = tokio::net::TcpListener::bind(&config.listen).await.unwrap();
//! let admin = tokio::net::TcpListener::bind(&config.admin_listen).await.unwrap();
//! ferrum_edge::serve(config, listener, admin).await
//! # }
//! ```

mod accesslog;
mod admin;
mod balancer;
mod body;
mod breaker;
mod client;
pub mod config;
mod error;
mod headers;
mod health;
mod limits;
mod metrics;
mod proxy;
mod ratelimit;
mod retry;
mod runtime;
mod server;
mod shadow;
mod tls;
mod trace;
mod upgrade;

pub use config::{
    BackendConfig, Config, HedgingConfig, Policy, PoolConfig, RateLimitKey, RetryOn, RouteConfig,
    ShadowConfig, UpstreamProtocol,
};
pub use error::{ProxyError, ProxyResult};
pub use server::{Proxy, ProxyHandle, serve, serve_with_shutdown, shutdown_signal};
