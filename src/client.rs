//! Direct-drive upstream HTTP client and sharded connection pool.
//!
//! Instead of dispatching every request through a shared pool-manager task and channel, each
//! request task drives `hyper::client::conn::{http1, http2}` `SendRequest` handles directly:
//! * HTTP/1.1 idle connections live in a 16-way thread-sharded LIFO ring per backend so cores do
//!   not contend on one pool lock, and completed responses return the handle immediately when the
//!   body stream reaches EOF.
//! * HTTP/2 multiplexes concurrently over a shared `SendRequest` stored in an `ArcSwapOption`.
//! * `Adaptive` negotiates ALPN (`h2` / `http/1.1`) over TLS and locks onto the negotiated
//!   protocol, while falling back to HTTP/1.1 for `Upgrade` requests.

use std::{
    collections::HashMap,
    fmt,
    future::Future,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use arc_swap::ArcSwapOption;
use bytes::Bytes;
use http::{
    Request, Response, StatusCode, Uri,
    header::UPGRADE,
    uri::{Authority, PathAndQuery},
};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::{
    body::Incoming,
    client::conn::{http1, http2},
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use pin_project_lite::pin_project;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::{net::TcpStream, sync::Mutex as AsyncMutex, time};
use tokio_rustls::TlsConnector;

use crate::{
    body::{BoxError, ProxyBody},
    config::{TransportSettings, UpstreamProtocol},
    error::ProxyResult,
    metrics, tls,
};

const SHARDS: usize = 16;

const PROTO_UNKNOWN: u8 = 0;
const PROTO_H1: u8 = 1;
const PROTO_H2: u8 = 2;

#[derive(Debug)]
pub(crate) enum UpstreamError {
    Connect(BoxError),
    Transport(BoxError),
}

impl UpstreamError {
    pub fn is_connect(&self) -> bool {
        matches!(self, Self::Connect(_))
    }
}

impl fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect(err) => write!(f, "connect error: {err}"),
            Self::Transport(err) => write!(f, "transport error: {err}"),
        }
    }
}

impl std::error::Error for UpstreamError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Connect(err) | Self::Transport(err) => Some(&**err),
        }
    }
}

pub(crate) type ResponseFuture =
    Pin<Box<dyn Future<Output = Result<Response<ProxyBody>, UpstreamError>> + Send>>;

struct IdleH1 {
    sender: http1::SendRequest<ProxyBody>,
    last_used: Instant,
}

struct HostPool {
    connect_addr: Box<str>,
    server_name: Option<ServerName<'static>>,
    h1_shards: [Mutex<Vec<IdleH1>>; SHARDS],
    h1_idle_count: AtomicUsize,
    h2: ArcSwapOption<http2::SendRequest<ProxyBody>>,
    h2_connect_lock: AsyncMutex<()>,
    adaptive_proto: AtomicU8,
}

impl HostPool {
    fn new(authority: &Authority, https: bool) -> Self {
        let host = authority.host();
        let connect_addr: Box<str> = match authority.port_u16() {
            Some(_) => authority.as_str().into(),
            None => {
                let port = if https { 443 } else { 80 };
                format!("{host}:{port}").into()
            }
        };
        let server_name = if https {
            let clean = host.trim_start_matches('[').trim_end_matches(']');
            ServerName::try_from(clean.to_owned()).ok()
        } else {
            None
        };
        Self {
            connect_addr,
            server_name,
            h1_shards: std::array::from_fn(|_| Mutex::new(Vec::new())),
            h1_idle_count: AtomicUsize::new(0),
            h2: ArcSwapOption::empty(),
            h2_connect_lock: AsyncMutex::new(()),
            adaptive_proto: AtomicU8::new(PROTO_UNKNOWN),
        }
    }

    fn pop_h1(&self, idle_timeout: Duration) -> Option<http1::SendRequest<ProxyBody>> {
        let start = metrics::shard();
        let now = Instant::now();
        for offset in 0..SHARDS {
            let idx = (start + offset) % SHARDS;
            let mut shard = self.h1_shards[idx]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            while let Some(entry) = shard.pop() {
                self.h1_idle_count.fetch_sub(1, Ordering::Relaxed);
                if now.saturating_duration_since(entry.last_used) <= idle_timeout
                    && !entry.sender.is_closed()
                {
                    return Some(entry.sender);
                }
            }
        }
        None
    }

    fn push_h1(&self, sender: http1::SendRequest<ProxyBody>, max_idle: usize) {
        if max_idle == 0 || sender.is_closed() {
            return;
        }
        let current = self.h1_idle_count.load(Ordering::Relaxed);
        if current >= max_idle {
            return;
        }
        let idx = metrics::shard();
        let mut shard = self.h1_shards[idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.h1_idle_count.load(Ordering::Relaxed) >= max_idle {
            return;
        }
        shard.push(IdleH1 {
            sender,
            last_used: Instant::now(),
        });
        self.h1_idle_count.fetch_add(1, Ordering::Relaxed);
    }
}

struct ClientInner {
    transport: TransportSettings,
    https: bool,
    tls: Option<Arc<ClientConfig>>,
    tls_h1: Option<Arc<ClientConfig>>,
    hosts: HashMap<Box<str>, Arc<HostPool>>,
    extra_hosts: Mutex<HashMap<Box<str>, Arc<HostPool>>>,
}

impl ClientInner {
    fn host_pool(&self, authority: &Authority) -> Arc<HostPool> {
        if let Some(pool) = self.hosts.get(authority.as_str()) {
            return pool.clone();
        }
        let mut extra = self.extra_hosts.lock().unwrap_or_else(|e| e.into_inner());
        extra
            .entry(authority.as_str().into())
            .or_insert_with(|| Arc::new(HostPool::new(authority, self.https)))
            .clone()
    }
}

#[derive(Clone)]
pub(crate) struct UpstreamClient {
    inner: Arc<ClientInner>,
}

impl UpstreamClient {
    pub fn request(&self, request: Request<ProxyBody>) -> ResponseFuture {
        let inner = self.inner.clone();
        Box::pin(async move { dispatch(inner, request).await })
    }

    pub fn is_https(&self) -> bool {
        self.inner.https
    }
}

pub(crate) fn build_client(
    transport: &TransportSettings,
    https: bool,
    authorities: &[Authority],
) -> ProxyResult<UpstreamClient> {
    let (tls, tls_h1) = if https {
        let base = tls::client_config(transport.tls.as_ref())?;
        let mut primary = base.clone();
        primary.alpn_protocols = match transport.protocol {
            UpstreamProtocol::Http1 => vec![b"http/1.1".to_vec()],
            UpstreamProtocol::Http2 => vec![b"h2".to_vec()],
            UpstreamProtocol::Adaptive => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        };
        let h1 = if transport.protocol == UpstreamProtocol::Adaptive {
            let mut cfg = base;
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            Some(Arc::new(cfg))
        } else {
            None
        };
        (Some(Arc::new(primary)), h1)
    } else {
        (None, None)
    };

    let mut hosts = HashMap::with_capacity(authorities.len());
    for authority in authorities {
        hosts
            .entry(authority.as_str().into())
            .or_insert_with(|| Arc::new(HostPool::new(authority, https)));
    }

    Ok(UpstreamClient {
        inner: Arc::new(ClientInner {
            transport: transport.clone(),
            https,
            tls,
            tls_h1,
            hosts,
            extra_hosts: Mutex::new(HashMap::new()),
        }),
    })
}

async fn dispatch(
    inner: Arc<ClientInner>,
    req: Request<ProxyBody>,
) -> Result<Response<ProxyBody>, UpstreamError> {
    let Some(authority) = req.uri().authority().cloned() else {
        return Err(UpstreamError::Connect("missing upstream authority".into()));
    };
    let host = inner.host_pool(&authority);
    let wants_upgrade = req.headers().contains_key(UPGRADE);
    match inner.transport.protocol {
        UpstreamProtocol::Http1 => send_h1(&inner, &host, req).await,
        UpstreamProtocol::Http2 => send_h2(&inner, &host, req).await,
        UpstreamProtocol::Adaptive => {
            if !inner.https || wants_upgrade {
                return send_h1(&inner, &host, req).await;
            }
            match host.adaptive_proto.load(Ordering::Acquire) {
                PROTO_H1 => send_h1(&inner, &host, req).await,
                PROTO_H2 => send_h2(&inner, &host, req).await,
                _ => send_adaptive_https(&inner, &host, req).await,
            }
        }
    }
}

async fn connect_tcp(
    connect_addr: &str,
    connect_timeout: Duration,
) -> Result<TcpStream, UpstreamError> {
    let stream = time::timeout(connect_timeout, TcpStream::connect(connect_addr))
        .await
        .map_err(|_| UpstreamError::Connect("TCP connect timed out".into()))?
        .map_err(|err| UpstreamError::Connect(Box::new(err)))?;
    let _ = stream.set_nodelay(true);
    let keepalive = socket2::TcpKeepalive::new().with_time(Duration::from_secs(60));
    let _ = socket2::SockRef::from(&stream).set_tcp_keepalive(&keepalive);
    Ok(stream)
}

enum ConnectedStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

async fn connect_transport(
    inner: &ClientInner,
    host: &HostPool,
    tls_override: Option<&Arc<ClientConfig>>,
) -> Result<(ConnectedStream, bool), UpstreamError> {
    let tcp = connect_tcp(&host.connect_addr, inner.transport.connect_timeout).await?;
    let Some(tls_cfg) = tls_override.or(inner.tls.as_ref()) else {
        return Ok((ConnectedStream::Plain(tcp), false));
    };
    let server_name = host
        .server_name
        .clone()
        .ok_or_else(|| UpstreamError::Connect("invalid upstream TLS server name".into()))?;
    let connector = TlsConnector::from(tls_cfg.clone());
    let tls_stream = time::timeout(
        inner.transport.connect_timeout,
        connector.connect(server_name, tcp),
    )
    .await
    .map_err(|_| UpstreamError::Connect("TLS handshake timed out".into()))?
    .map_err(|err| UpstreamError::Connect(Box::new(err)))?;
    let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
    Ok((ConnectedStream::Tls(Box::new(tls_stream)), negotiated_h2))
}

async fn handshake_h1<I>(
    io: I,
    connect_timeout: Duration,
) -> Result<http1::SendRequest<ProxyBody>, UpstreamError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (sender, conn) = time::timeout(connect_timeout, http1::handshake(TokioIo::new(io)))
        .await
        .map_err(|_| UpstreamError::Connect("HTTP/1.1 handshake timed out".into()))?
        .map_err(|err| UpstreamError::Connect(Box::new(err)))?;
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });
    Ok(sender)
}

async fn handshake_h2<I>(
    io: I,
    connect_timeout: Duration,
) -> Result<http2::SendRequest<ProxyBody>, UpstreamError>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .timer(TokioTimer::new())
        .adaptive_window(true)
        .keep_alive_interval(Some(Duration::from_secs(20)))
        .keep_alive_timeout(Duration::from_secs(10));
    let (sender, conn) = time::timeout(connect_timeout, builder.handshake(TokioIo::new(io)))
        .await
        .map_err(|_| UpstreamError::Connect("HTTP/2 handshake timed out".into()))?
        .map_err(|err| UpstreamError::Connect(Box::new(err)))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(sender)
}

fn to_origin_form(req: &mut Request<ProxyBody>) {
    let pq = req
        .uri()
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| PathAndQuery::from_static("/"));
    *req.uri_mut() = Uri::from(pq);
}

async fn acquire_h1_sender(
    inner: &ClientInner,
    host: &HostPool,
) -> Result<http1::SendRequest<ProxyBody>, UpstreamError> {
    while let Some(mut sender) = host.pop_h1(inner.transport.idle_timeout) {
        if sender.ready().await.is_ok() {
            return Ok(sender);
        }
    }
    let tls_override = if inner.transport.protocol == UpstreamProtocol::Adaptive {
        inner.tls_h1.as_ref()
    } else {
        None
    };
    let (stream, _) = connect_transport(inner, host, tls_override).await?;
    let mut sender = match stream {
        ConnectedStream::Plain(tcp) => handshake_h1(tcp, inner.transport.connect_timeout).await?,
        ConnectedStream::Tls(tls) => handshake_h1(tls, inner.transport.connect_timeout).await?,
    };
    sender
        .ready()
        .await
        .map_err(|err| UpstreamError::Connect(Box::new(err)))?;
    Ok(sender)
}

async fn send_h1(
    inner: &ClientInner,
    host: &Arc<HostPool>,
    mut req: Request<ProxyBody>,
) -> Result<Response<ProxyBody>, UpstreamError> {
    *req.version_mut() = http::Version::HTTP_11;
    to_origin_form(&mut req);
    let mut sender = acquire_h1_sender(inner, host).await?;
    let response = sender
        .send_request(req)
        .await
        .map_err(|err| UpstreamError::Transport(Box::new(err)))?;
    Ok(wrap_h1_response(
        response,
        sender,
        host.clone(),
        inner.transport.max_idle_per_backend,
    ))
}

fn wrap_h1_response(
    response: Response<Incoming>,
    sender: http1::SendRequest<ProxyBody>,
    host: Arc<HostPool>,
    max_idle: usize,
) -> Response<ProxyBody> {
    if response.status() == StatusCode::SWITCHING_PROTOCOLS || max_idle == 0 {
        return response.map(|body| body.map_err(BoxError::from).boxed_unsync());
    }
    let (parts, body) = response.into_parts();
    let wrapped = PoolReturnBody {
        inner: body,
        returner: Some(H1Return {
            sender,
            host,
            max_idle,
        }),
        completed: false,
    };
    Response::from_parts(parts, wrapped.map_err(BoxError::from).boxed_unsync())
}

async fn acquire_h2_sender(
    inner: &ClientInner,
    host: &HostPool,
) -> Result<http2::SendRequest<ProxyBody>, UpstreamError> {
    if let Some(sender) = &*host.h2.load() {
        let mut s = (**sender).clone();
        if !s.is_closed() && s.ready().await.is_ok() {
            return Ok(s);
        }
    }
    let _guard = host.h2_connect_lock.lock().await;
    if let Some(sender) = &*host.h2.load() {
        let mut s = (**sender).clone();
        if !s.is_closed() && s.ready().await.is_ok() {
            return Ok(s);
        }
    }
    let (stream, _) = connect_transport(inner, host, None).await?;
    let mut sender = match stream {
        ConnectedStream::Plain(tcp) => handshake_h2(tcp, inner.transport.connect_timeout).await?,
        ConnectedStream::Tls(tls) => handshake_h2(tls, inner.transport.connect_timeout).await?,
    };
    sender
        .ready()
        .await
        .map_err(|err| UpstreamError::Connect(Box::new(err)))?;
    host.h2.store(Some(Arc::new(sender.clone())));
    Ok(sender)
}

async fn send_h2(
    inner: &ClientInner,
    host: &HostPool,
    mut req: Request<ProxyBody>,
) -> Result<Response<ProxyBody>, UpstreamError> {
    *req.version_mut() = http::Version::HTTP_2;
    let mut sender = acquire_h2_sender(inner, host).await?;
    let response = sender
        .send_request(req)
        .await
        .map_err(|err| UpstreamError::Transport(Box::new(err)))?;
    Ok(response.map(|body| body.map_err(BoxError::from).boxed_unsync()))
}

async fn send_adaptive_https(
    inner: &ClientInner,
    host: &Arc<HostPool>,
    mut req: Request<ProxyBody>,
) -> Result<Response<ProxyBody>, UpstreamError> {
    let _guard = host.h2_connect_lock.lock().await;
    match host.adaptive_proto.load(Ordering::Acquire) {
        PROTO_H1 => {
            drop(_guard);
            return send_h1(inner, host, req).await;
        }
        PROTO_H2 => {
            drop(_guard);
            return send_h2(inner, host, req).await;
        }
        _ => {}
    }
    let (stream, is_h2) = connect_transport(inner, host, None).await?;
    if is_h2 {
        let mut sender = match stream {
            ConnectedStream::Plain(tcp) => {
                handshake_h2(tcp, inner.transport.connect_timeout).await?
            }
            ConnectedStream::Tls(tls) => handshake_h2(tls, inner.transport.connect_timeout).await?,
        };
        sender
            .ready()
            .await
            .map_err(|err| UpstreamError::Connect(Box::new(err)))?;
        host.h2.store(Some(Arc::new(sender.clone())));
        host.adaptive_proto.store(PROTO_H2, Ordering::Release);
        drop(_guard);
        *req.version_mut() = http::Version::HTTP_2;
        let response = sender
            .send_request(req)
            .await
            .map_err(|err| UpstreamError::Transport(Box::new(err)))?;
        Ok(response.map(|body| body.map_err(BoxError::from).boxed_unsync()))
    } else {
        let mut sender = match stream {
            ConnectedStream::Plain(tcp) => {
                handshake_h1(tcp, inner.transport.connect_timeout).await?
            }
            ConnectedStream::Tls(tls) => handshake_h1(tls, inner.transport.connect_timeout).await?,
        };
        sender
            .ready()
            .await
            .map_err(|err| UpstreamError::Connect(Box::new(err)))?;
        host.adaptive_proto.store(PROTO_H1, Ordering::Release);
        drop(_guard);
        *req.version_mut() = http::Version::HTTP_11;
        to_origin_form(&mut req);
        let response = sender
            .send_request(req)
            .await
            .map_err(|err| UpstreamError::Transport(Box::new(err)))?;
        Ok(wrap_h1_response(
            response,
            sender,
            host.clone(),
            inner.transport.max_idle_per_backend,
        ))
    }
}

struct H1Return {
    sender: http1::SendRequest<ProxyBody>,
    host: Arc<HostPool>,
    max_idle: usize,
}

pin_project! {
    struct PoolReturnBody {
        #[pin]
        inner: Incoming,
        returner: Option<H1Return>,
        completed: bool,
    }

    impl PinnedDrop for PoolReturnBody {
        fn drop(this: Pin<&mut Self>) {
            let end = this.completed || this.inner.is_end_stream();
            let this = this.project();
            if end && let Some(ret) = this.returner.take() {
                ret.host.push_h1(ret.sender, ret.max_idle);
            }
        }
    }
}

impl Body for PoolReturnBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let frame = ready!(this.inner.poll_frame(cx));
        match &frame {
            None => {
                *this.completed = true;
                if let Some(ret) = this.returner.take() {
                    ret.host.push_h1(ret.sender, ret.max_idle);
                }
            }
            Some(Err(_)) => {
                *this.returner = None;
            }
            Some(Ok(_)) => {}
        }
        Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
