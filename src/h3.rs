//! Downstream HTTP/3 over QUIC listener powered by `quinn` + `h3` + `h3-quinn`.
//!
//! Shares the exact same [`crate::proxy::handle_h3`] data-plane pipeline (routing, ACLs, JWT,
//! CORS, rate limiting, response cache, streaming compression, retries, hedging, passive breaker,
//! shadow mirroring, access logs, metrics, and OTLP traces) as the TCP HTTP/1.1 & HTTP/2 listener.

use std::{
    future::Future,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::Duration,
};

use bytes::{Buf, Bytes};
use http::{HeaderMap, Request, Version};
use http_body::{Body, Frame};
use http_body_util::BodyExt as _;
use quinn::crypto::rustls::QuicServerConfig;
use tokio::{
    sync::{mpsc, watch},
    task::JoinHandle,
    time,
};
use tracing::{debug, info};

use crate::{
    body::BoxError,
    config::ServerTlsConfig,
    error::{ProxyError, ProxyResult},
    proxy::{self, ConnInfo},
    runtime::{Shared, stopped},
    tls,
};

pub(crate) struct H3Handle {
    pub local_addr: SocketAddr,
    pub endpoint: quinn::Endpoint,
    pub task: JoinHandle<()>,
}

pub(crate) fn build_quinn_server_config(
    tls_cfg: &ServerTlsConfig,
) -> ProxyResult<quinn::ServerConfig> {
    let rustls_cfg = tls::quic_server_config(tls_cfg)?;
    let quic_crypto = QuicServerConfig::try_from(rustls_cfg).map_err(|e| ProxyError::Tls {
        context: "http3".into(),
        reason: format!("failed to build QUIC TLS config: {e}"),
    })?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(256u32.into());
    transport.max_idle_timeout(Some(
        Duration::from_secs(60)
            .try_into()
            .expect("valid idle timeout"),
    ));
    server_config.transport_config(Arc::new(transport));
    Ok(server_config)
}

/// Binds a QUIC UDP endpoint on `udp_addr` and spawns the HTTP/3 accept loop.
pub(crate) fn spawn_server(
    udp_addr: SocketAddr,
    tls_cfg: &ServerTlsConfig,
    shared: Arc<Shared>,
    stop: watch::Receiver<bool>,
) -> ProxyResult<H3Handle> {
    let server_config = build_quinn_server_config(tls_cfg)?;
    let endpoint = quinn::Endpoint::server(server_config, udp_addr).map_err(ProxyError::Server)?;
    let local_addr = endpoint.local_addr().map_err(ProxyError::Server)?;
    let ep_clone = endpoint.clone();
    let task = tokio::spawn(accept_loop(ep_clone, shared, stop));
    info!(%local_addr, "HTTP/3 QUIC listener bound");
    Ok(H3Handle {
        local_addr,
        endpoint,
        task,
    })
}

async fn accept_loop(
    endpoint: quinn::Endpoint,
    shared: Arc<Shared>,
    mut stop: watch::Receiver<bool>,
) {
    let limit = Arc::new(tokio::sync::Semaphore::new(shared.fixed.max_connections));
    loop {
        let permit = tokio::select! {
            biased;
            _ = stopped(&mut stop) => break,
            permit = limit.clone().acquire_owned() => permit.expect("semaphore never closed"),
        };

        let incoming = tokio::select! {
            biased;
            _ = stopped(&mut stop) => break,
            inc = endpoint.accept() => match inc {
                Some(inc) => inc,
                None => break,
            }
        };

        let shared = shared.clone();
        let token = shared.connections.token();
        tokio::spawn(async move {
            let _permit = permit;
            let _token = token;
            match incoming.await {
                Ok(conn) => {
                    shared
                        .metrics
                        .http3_connections_total
                        .fetch_add(1, Ordering::Relaxed);
                    shared
                        .metrics
                        .connections_total
                        .fetch_add(1, Ordering::Relaxed);
                    shared
                        .metrics
                        .connections_active
                        .fetch_add(1, Ordering::Relaxed);
                    serve_quic_connection(conn, shared.clone()).await;
                    shared
                        .metrics
                        .connections_active
                        .fetch_sub(1, Ordering::Relaxed);
                }
                Err(err) => {
                    shared
                        .metrics
                        .tls_handshake_failures
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(%err, "QUIC handshake failed");
                }
            }
        });
    }

    endpoint.close(0u32.into(), b"proxy shutting down");
}

async fn serve_quic_connection(conn: quinn::Connection, shared: Arc<Shared>) {
    let peer = conn.remote_address();
    let mut h3_conn = match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await {
        Ok(c) => c,
        Err(err) => {
            debug!(%peer, %err, "HTTP/3 connection setup failed");
            return;
        }
    };

    let mut shutdown = shared.shutdown_receiver();
    loop {
        tokio::select! {
            biased;
            _ = stopped(&mut shutdown) => {
                let _ = h3_conn.shutdown(0).await;
                break;
            }
            accepted = h3_conn.accept() => {
                match accepted {
                    Ok(Some(resolver)) => {
                        let shared = shared.clone();
                        tokio::spawn(async move {
                            handle_h3_stream(resolver, peer, shared).await;
                        });
                    }
                    Ok(None) => break,
                    Err(err) => {
                        debug!(%peer, %err, "HTTP/3 connection accept error");
                        break;
                    }
                }
            }
        }
    }
}

async fn handle_h3_stream(
    resolver: h3::server::RequestResolver<h3_quinn::Connection, Bytes>,
    peer: SocketAddr,
    shared: Arc<Shared>,
) {
    let header_timeout = shared.fixed.header_read_timeout;
    let resolved = match time::timeout(header_timeout, resolver.resolve_request()).await {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            debug!(%peer, %err, "HTTP/3 request resolve failed");
            return;
        }
        Err(_) => {
            debug!(%peer, "HTTP/3 request header read timed out");
            return;
        }
    };
    let (mut req, stream) = resolved;
    *req.version_mut() = Version::HTTP_3;

    shared
        .metrics
        .http3_requests_total
        .fetch_add(1, Ordering::Relaxed);

    let (mut send_stream, mut recv_stream) = stream.split();

    // Peek non-blockingly so empty GET/HEAD H3 requests get `empty()` (`is_end_stream() == true`)
    // immediately, enabling retries and hedging without extra latency.
    let first_chunk = {
        let peek = recv_stream.recv_data();
        tokio::pin!(peek);
        std::future::poll_fn(|cx| Poll::Ready(peek.as_mut().poll(cx))).await
    };
    let first_chunk = match first_chunk {
        Poll::Ready(Ok(None)) => {
            let body = H3ReqBody::Empty;
            let full_req = req.map(|_| body);
            dispatch_and_respond(full_req, &mut send_stream, peer, shared).await;
            return;
        }
        Poll::Ready(Ok(Some(mut buf))) => Some(buf.copy_to_bytes(buf.remaining())),
        Poll::Ready(Err(err)) => {
            debug!(%peer, %err, "HTTP/3 early body error");
            return;
        }
        Poll::Pending => None,
    };

    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(16);
    tokio::spawn(async move {
        if let Some(chunk) = first_chunk
            && tx.send(Ok(Frame::data(chunk))).await.is_err()
        {
            return;
        }
        loop {
            match recv_stream.recv_data().await {
                Ok(Some(mut buf)) => {
                    let bytes = buf.copy_to_bytes(buf.remaining());
                    if tx.send(Ok(Frame::data(bytes))).await.is_err() {
                        return;
                    }
                }
                Ok(None) => {
                    if let Ok(Some(trailers)) = recv_stream.recv_trailers().await {
                        let _ = tx.send(Ok(Frame::trailers(trailers))).await;
                    }
                    return;
                }
                Err(err) => {
                    let _ = tx.send(Err(Box::new(err))).await;
                    return;
                }
            }
        }
    });

    let body = H3ReqBody::Stream(rx);
    let full_req = req.map(|_| body);
    dispatch_and_respond(full_req, &mut send_stream, peer, shared).await;
}

async fn dispatch_and_respond(
    req: Request<H3ReqBody>,
    send_stream: &mut h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    peer: SocketAddr,
    shared: Arc<Shared>,
) {
    let snapshot = shared.snapshot.load_full();
    let conn = Arc::new(ConnInfo::new(peer, true));
    let response = proxy::handle_h3(snapshot, conn, req).await;

    let (parts, mut body) = response.into_parts();
    let mut head = http::Response::new(());
    *head.status_mut() = parts.status;
    *head.version_mut() = Version::HTTP_3;
    *head.headers_mut() = parts.headers;

    if let Err(err) = send_stream.send_response(head).await {
        debug!(%peer, %err, "failed to send HTTP/3 response headers");
        return;
    }

    let mut pending_trailers: Option<HeaderMap> = None;
    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    if !data.is_empty()
                        && let Err(err) = send_stream.send_data(data.clone()).await
                    {
                        debug!(%peer, %err, "failed to send HTTP/3 body frame");
                        return;
                    }
                } else if let Ok(trailers) = frame.into_trailers() {
                    pending_trailers = Some(trailers);
                }
            }
            Err(err) => {
                debug!(%peer, %err, "HTTP/3 upstream response body error");
                return;
            }
        }
    }
    if let Some(trailers) = pending_trailers
        && let Err(err) = send_stream.send_trailers(trailers).await
    {
        debug!(%peer, %err, "failed to send HTTP/3 trailers");
        return;
    }
    if let Err(err) = send_stream.finish().await {
        debug!(%peer, %err, "failed to finish HTTP/3 response stream");
    }
}

pub(crate) enum H3ReqBody {
    Empty,
    Stream(mpsc::Receiver<Result<Frame<Bytes>, BoxError>>),
}

impl Body for H3ReqBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            Self::Empty => Poll::Ready(None),
            Self::Stream(rx) => rx.poll_recv(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self, Self::Empty)
    }
}
