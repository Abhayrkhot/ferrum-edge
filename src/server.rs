//! Listeners, connection handling, signals and graceful shutdown.

use std::{
    convert::Infallible,
    future::Future,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
    time,
};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::{
    admin,
    config::Config,
    error::ProxyResult,
    h3,
    proxy::{self, ConnInfo},
    proxy_proto,
    runtime::{FixedSettings, Shared, stopped},
};

/// A configured proxy, ready to serve.
pub struct Proxy {
    shared: Arc<Shared>,
}

/// A cheap, cloneable handle for controlling a running proxy.
#[derive(Clone)]
pub struct ProxyHandle {
    shared: Arc<Shared>,
}

impl ProxyHandle {
    /// Validates and atomically applies a new configuration. Returns the new generation; on
    /// error the running configuration is untouched.
    pub async fn reload(&self, config: &Config) -> ProxyResult<u64> {
        self.shared.reload(config).await
    }

    /// Re-reads the configuration file the proxy was started with.
    pub async fn reload_from_file(&self) -> ProxyResult<u64> {
        self.shared.reload_from_file().await
    }

    pub fn generation(&self) -> u64 {
        self.shared.generation()
    }

    pub fn is_draining(&self) -> bool {
        self.shared.is_draining()
    }

    /// Requests currently in flight on the data plane.
    pub fn inflight_requests(&self) -> i64 {
        self.shared.metrics.inflight.load(Ordering::Relaxed)
    }

    /// The Prometheus exposition, as served on `/_proxy/metrics`.
    pub fn metrics(&self) -> String {
        admin::render_metrics(&self.shared)
    }

    /// The bound UDP port of the HTTP/3 listener, if `http3 = true`.
    pub fn h3_port(&self) -> Option<u16> {
        let port = self.shared.h3_port.load(Ordering::Acquire);
        (port != 0).then_some(port)
    }

    #[doc(hidden)]
    pub fn configure_dns_server(&self, nameserver: SocketAddr) -> ProxyResult<()> {
        let resolver = crate::discovery::build_udp_resolver(nameserver).map_err(|reason| {
            crate::error::ProxyError::InvalidDiscovery {
                pool: "<test>".into(),
                reason,
            }
        })?;
        self.shared.set_discovery_resolver(resolver);
        self.shared.restart_discovery();
        Ok(())
    }
}

impl Proxy {
    /// Validates the configuration, builds the first snapshot and probes every backend once.
    pub async fn new(config: Config) -> ProxyResult<Self> {
        Ok(Self {
            shared: Shared::new(&config).await?,
        })
    }

    /// Remembers the file to re-read on SIGHUP and `POST /_proxy/reload`.
    pub fn with_config_path(self, path: impl Into<PathBuf>) -> Self {
        *self
            .shared
            .config_path
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(path.into());
        self
    }

    pub fn handle(&self) -> ProxyHandle {
        ProxyHandle {
            shared: self.shared.clone(),
        }
    }

    /// Serves until `shutdown` resolves, then drains:
    ///
    /// 1. readiness turns 503 while traffic is still served for `shutdown_delay_ms`, so load
    ///    balancers stop sending new requests;
    /// 2. the data listener closes and every connection finishes its in-flight requests;
    /// 3. after `shutdown_grace_period_ms`, whatever remains is closed.
    pub async fn run<F>(
        self,
        listener: TcpListener,
        admin_listener: TcpListener,
        shutdown: F,
    ) -> ProxyResult<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let shared = self.shared;
        let (stop_data, stop_data_rx) = watch::channel(false);
        let (stop_admin, stop_admin_rx) = watch::channel(false);
        let (stop_h3, stop_h3_rx) = watch::channel(false);
        let h3_task = if shared.fixed.http3 {
            let udp_addr = listener
                .local_addr()
                .map_err(crate::error::ProxyError::Server)?;
            let tls_cfg = shared
                .initial_server_tls
                .as_ref()
                .expect("http3 requires TLS configuration");
            let handle = h3::spawn_server(udp_addr, tls_cfg, shared.clone(), stop_h3_rx)?;
            shared
                .h3_port
                .store(handle.local_addr.port(), Ordering::Release);
            *shared.h3_endpoint.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle.endpoint);
            Some(handle.task)
        } else {
            None
        };
        let data = tokio::spawn(accept_loop(
            listener,
            shared.clone(),
            Plane::Data,
            stop_data_rx,
        ));
        let admin = tokio::spawn(accept_loop(
            admin_listener,
            shared.clone(),
            Plane::Admin,
            stop_admin_rx,
        ));
        let background = [
            spawn_reloader(shared.clone()),
            Some(spawn_sweeper(shared.clone())),
        ];

        shutdown.await;
        info!(
            delay_ms = shared.fixed.shutdown_delay.as_millis() as u64,
            "shutdown requested; readiness now reports draining"
        );
        shared.draining.store(true, Ordering::Release);
        time::sleep(shared.fixed.shutdown_delay).await;

        let _ = stop_data.send(true);
        let _ = stop_h3.send(true);
        let _ = data.await;
        if let Some(h3_task) = h3_task {
            let _ = h3_task.await;
        }
        let otel_handle = shared.snapshot.load().otel.clone();
        shared.signal_shutdown();
        let grace = shared.fixed.shutdown_grace_period;
        let drained = time::timeout(grace, async {
            shared.connections.wait_idle().await;
            shared.tunnels.wait_idle().await;
        })
        .await
        .is_ok();
        if drained {
            info!("all connections drained");
        } else {
            warn!(
                connections = shared.connections.live(),
                tunnels = shared.tunnels.live(),
                grace_ms = grace.as_millis() as u64,
                "grace period expired; closing remaining connections"
            );
        }
        shared.trigger_hard_stop();
        let _ = stop_admin.send(true);
        let _ = admin.await;
        for task in background.into_iter().flatten() {
            task.abort();
        }
        if let Some(otel) = otel_handle {
            otel.flush(Duration::from_secs(2)).await;
            otel.shutdown();
        }
        crate::accesslog::drain(Duration::from_secs(2)).await;
        Ok(())
    }
}

/// Serves `config` until SIGINT or SIGTERM.
pub async fn serve(
    config: Config,
    listener: TcpListener,
    admin_listener: TcpListener,
) -> ProxyResult<()> {
    serve_with_shutdown(config, listener, admin_listener, shutdown_signal()).await
}

/// Serves `config` until `shutdown` resolves, then drains gracefully.
pub async fn serve_with_shutdown<F>(
    config: Config,
    listener: TcpListener,
    admin_listener: TcpListener,
    shutdown: F,
) -> ProxyResult<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    Proxy::new(config)
        .await?
        .run(listener, admin_listener, shutdown)
        .await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Plane {
    Data,
    Admin,
}

fn http_builder(fixed: &FixedSettings, plane: Plane) -> auto::Builder<TokioExecutor> {
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(fixed.header_read_timeout)
        .keep_alive(true);
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(fixed.http2_max_concurrent_streams)
        .keep_alive_interval(Some(Duration::from_secs(30)));
    if plane == Plane::Admin || !fixed.http2 {
        builder = builder.http1_only();
    } else {
        builder.http2().enable_connect_protocol();
    }
    builder
}

fn is_resource_exhaustion(error: &std::io::Error) -> bool {
    // EMFILE, ENFILE, ENOBUFS, ENOMEM (and Winsock equivalents on Windows): back off instead of
    // spinning on accept.
    #[cfg(target_os = "linux")]
    {
        matches!(error.raw_os_error(), Some(24 | 23 | 105 | 12))
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        matches!(error.raw_os_error(), Some(24 | 23 | 55 | 12))
    }
    #[cfg(windows)]
    {
        matches!(error.raw_os_error(), Some(10024 | 10055 | 8))
    }
}

async fn accept_loop(
    listener: TcpListener,
    shared: Arc<Shared>,
    plane: Plane,
    mut stop: watch::Receiver<bool>,
) {
    let limit = Arc::new(Semaphore::new(shared.fixed.max_connections));
    let builder = Arc::new(http_builder(&shared.fixed, plane));
    let tls = plane == Plane::Data && shared.tls.is_some();
    loop {
        let permit = tokio::select! {
            biased;
            _ = stopped(&mut stop) => break,
            permit = limit.clone().acquire_owned() => permit.expect("the semaphore is never closed"),
        };
        let (stream, peer) = tokio::select! {
            biased;
            _ = stopped(&mut stop) => break,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    if is_resource_exhaustion(&error) {
                        warn!(%error, "accept failed; backing off");
                        time::sleep(Duration::from_millis(50)).await;
                    } else {
                        debug!(%error, "accept failed");
                    }
                    continue;
                }
            },
        };
        let _ = stream.set_nodelay(true);
        // Taken before spawning so shutdown cannot miss a connection accepted just before it.
        let token = (plane == Plane::Data).then(|| shared.connections.token());
        let shared = shared.clone();
        let builder = builder.clone();
        let proxy_proto = plane == Plane::Data && shared.fixed.proxy_protocol;
        let header_timeout = shared.fixed.header_read_timeout;
        tokio::spawn(async move {
            let _permit = permit;
            let _token = token;
            let _gauge = ConnectionGauge::new(&shared, plane);
            if proxy_proto {
                match proxy_proto::accept(stream, peer, header_timeout).await {
                    Ok((real_peer, prefixed)) => {
                        if tls {
                            serve_tls(prefixed, real_peer, shared, builder).await;
                        } else {
                            serve_connection(
                                TokioIo::new(prefixed),
                                real_peer,
                                false,
                                shared,
                                builder,
                                plane,
                            )
                            .await;
                        }
                    }
                    Err(reason) => {
                        shared
                            .metrics
                            .proxy_protocol_errors
                            .fetch_add(1, Ordering::Relaxed);
                        debug!(%peer, reason, "PROXY protocol header rejected");
                    }
                }
            } else if tls {
                serve_tls(stream, peer, shared, builder).await;
            } else {
                let io = TokioIo::new(stream);
                serve_connection(io, peer, false, shared, builder, plane).await;
            }
        });
    }
}

async fn serve_tls<S>(
    stream: S,
    peer: SocketAddr,
    shared: Arc<Shared>,
    builder: Arc<auto::Builder<TokioExecutor>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = shared
        .tls
        .as_ref()
        .expect("TLS listener has a TLS config")
        .load_full();
    let handshake = TlsAcceptor::from(config).accept(stream);
    match time::timeout(shared.fixed.header_read_timeout, handshake).await {
        Ok(Ok(stream)) => {
            serve_connection(
                TokioIo::new(stream),
                peer,
                true,
                shared,
                builder,
                Plane::Data,
            )
            .await;
        }
        Ok(Err(error)) => {
            shared
                .metrics
                .tls_handshake_failures
                .fetch_add(1, Ordering::Relaxed);
            debug!(%peer, %error, "TLS handshake failed");
        }
        Err(_) => {
            shared
                .metrics
                .tls_handshake_failures
                .fetch_add(1, Ordering::Relaxed);
            debug!(%peer, "TLS handshake timed out");
        }
    }
}

async fn serve_connection<I>(
    io: I,
    peer: SocketAddr,
    tls: bool,
    shared: Arc<Shared>,
    builder: Arc<auto::Builder<TokioExecutor>>,
    plane: Plane,
) where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let info = Arc::new(ConnInfo::new(peer, tls));
    let service_shared = shared.clone();
    let service = service_fn(move |req: hyper::Request<Incoming>| {
        // Data-plane requests carry only their snapshot; admin requests need the whole state.
        let (snapshot, admin_shared) = match plane {
            Plane::Data => (Some(service_shared.snapshot.load_full()), None),
            Plane::Admin => (None, Some(service_shared.clone())),
        };
        let info = info.clone();
        async move {
            Ok::<_, Infallible>(match (snapshot, admin_shared) {
                (Some(snapshot), _) => proxy::handle(snapshot, info, req).await,
                (_, Some(shared)) => admin::handle(shared, req).await,
                (None, None) => unreachable!("every plane provides one of the two"),
            })
        }
    });
    let mut shutdown = shared.shutdown_receiver();
    let mut hard_stop = shared.hard_stop_receiver();
    let connection = builder.serve_connection_with_upgrades(io, service);
    tokio::pin!(connection);
    tokio::select! {
        result = connection.as_mut() => {
            if let Err(error) = result {
                debug!(%peer, %error, "connection closed with error");
            }
            return;
        }
        _ = stopped(&mut shutdown) => {}
    }
    connection.as_mut().graceful_shutdown();
    tokio::select! {
        _ = connection.as_mut() => {}
        _ = stopped(&mut hard_stop) => {}
    }
}

struct ConnectionGauge {
    shared: Arc<Shared>,
    counted: bool,
}

impl ConnectionGauge {
    fn new(shared: &Arc<Shared>, plane: Plane) -> Self {
        let counted = plane == Plane::Data;
        if counted {
            shared
                .metrics
                .connections_total
                .fetch_add(1, Ordering::Relaxed);
            shared
                .metrics
                .connections_active
                .fetch_add(1, Ordering::Relaxed);
        }
        Self {
            shared: shared.clone(),
            counted,
        }
    }
}

impl Drop for ConnectionGauge {
    fn drop(&mut self) {
        if self.counted {
            self.shared
                .metrics
                .connections_active
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Re-reads the configuration file on SIGHUP, when the proxy was started from a file.
fn spawn_reloader(shared: Arc<Shared>) -> Option<JoinHandle<()>> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let has_path = shared
            .config_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        if !has_path {
            return None;
        }
        let mut hangup = match signal(SignalKind::hangup()) {
            Ok(hangup) => hangup,
            Err(error) => {
                warn!(%error, "failed to install SIGHUP handler; reload via the admin API only");
                return None;
            }
        };
        Some(tokio::spawn(async move {
            while hangup.recv().await.is_some() {
                info!(signal = "SIGHUP", "reloading configuration");
                let _ = shared.reload_from_file().await;
            }
        }))
    }
    #[cfg(not(unix))]
    {
        let _ = shared;
        None
    }
}

/// Periodically forgets rate-limit buckets that have fully refilled.
fn spawn_sweeper(shared: Arc<Shared>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = time::interval(Duration::from_secs(10));
        loop {
            ticker.tick().await;
            let now = shared.clock.now_ns();
            for route in &shared.snapshot.load().routes {
                if let Some(limiter) = &route.rate_limit {
                    limiter.sweep(now);
                }
            }
        }
    })
}

/// Resolves on SIGINT or SIGTERM.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    result = tokio::signal::ctrl_c() => {
                        if let Err(error) = result {
                            warn!(%error, "failed to listen for SIGINT");
                        } else {
                            info!(signal = "SIGINT", "shutdown signal received");
                        }
                    }
                    _ = terminate.recv() => info!(signal = "SIGTERM", "shutdown signal received"),
                }
            }
            Err(error) => {
                warn!(%error, "failed to install SIGTERM handler; waiting for SIGINT");
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        info!(signal = "SIGINT", "shutdown signal received");
    }
}
