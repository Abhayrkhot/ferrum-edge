//! End-to-end integration tests over real TCP, TLS, QUIC UDP, UDP DNS, HTTP/2, gRPC, and OTLP
//! sockets covering all five enterprise proxy subsystems.

use std::{
    collections::HashMap,
    io::Read as _,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::{Buf, Bytes};
use http::{
    HeaderMap, HeaderValue, Method, Request, Response, StatusCode,
    header::{
        AUTHORIZATION, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_TYPE, ETAG, IF_NONE_MATCH, VARY,
    },
};
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use http_reverse_proxy::{Config, Proxy, ProxyHandle};
use hyper::{
    body::{Frame, Incoming},
    service::service_fn,
};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::{CertificateDer, pem::PemObject};
use serde::Serialize;
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::oneshot,
    task::JoinHandle,
    time,
};
use tokio_rustls::TlsConnector;

struct TestUpstream {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl TestUpstream {
    async fn start<F, Fut>(handler: F) -> Self
    where
        F: Fn(Request<Incoming>, usize) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<
                Output = Response<
                    http_body_util::combinators::UnsyncBoxBody<Bytes, std::convert::Infallible>,
                >,
            > + Send
            + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = oneshot::channel();
        let handler = Arc::new(handler);
        let hits_clone = hits.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut stop_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let _ = stream.set_nodelay(true);
                        let handler = handler.clone();
                        let hits = hits_clone.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let handler = handler.clone();
                                let n = hits.fetch_add(1, Ordering::Relaxed) + 1;
                                async move {
                                    Ok::<_, std::convert::Infallible>(handler(req, n).await)
                                }
                            });
                            let _ = auto::Builder::new(TokioExecutor::new())
                                .serve_connection_with_upgrades(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });
        Self {
            addr,
            hits,
            stop: Some(stop_tx),
            task,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::Relaxed)
    }
}

impl Drop for TestUpstream {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "proxy-enterprise-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct RunningProxy {
    data_addr: SocketAddr,
    admin_addr: SocketAddr,
    handle: ProxyHandle,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
    _dir: Option<TempDir>,
}

impl RunningProxy {
    async fn start_from_toml(
        toml_fn: impl FnOnce(SocketAddr, SocketAddr) -> String,
        dir: Option<TempDir>,
    ) -> Self {
        let data_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let admin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let data_addr = data_listener.local_addr().unwrap();
        let admin_addr = admin_listener.local_addr().unwrap();

        let text = toml_fn(data_addr, admin_addr);
        let config = Config::from_toml_str(&text).expect("valid enterprise config");
        let proxy = Proxy::new(config).await.expect("proxy initializes");
        let handle = proxy.handle();
        let (stop_tx, stop_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = proxy
                .run(data_listener, admin_listener, async move {
                    let _ = stop_rx.await;
                })
                .await;
        });
        Self {
            data_addr,
            admin_addr,
            handle,
            stop: Some(stop_tx),
            task,
            _dir: dir,
        }
    }

    async fn admin_get(&self, path: &str, token: Option<&str>) -> (StatusCode, String) {
        let stream = TcpStream::connect(self.admin_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut builder = Request::builder().uri(path).header("host", "localhost");
        if let Some(t) = token {
            builder = builder.header(AUTHORIZATION, format!("Bearer {t}"));
        }
        let req = builder.body(Empty::<Bytes>::new()).unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    async fn admin_post(&self, path: &str, token: Option<&str>) -> (StatusCode, String) {
        let stream = TcpStream::connect(self.admin_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(path)
            .header("host", "localhost");
        if let Some(t) = token {
            builder = builder.header(AUTHORIZATION, format!("Bearer {t}"));
        }
        let req = builder.body(Empty::<Bytes>::new()).unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

fn toml_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn box_full(
    data: impl Into<Bytes>,
) -> http_body_util::combinators::UnsyncBoxBody<Bytes, std::convert::Infallible> {
    Full::new(data.into()).boxed_unsync()
}

fn generate_ca_and_leaf(dir: &Path) -> (String, String, CertificateDer<'static>) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mut leaf_params =
        rcgen::CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    leaf_params.is_ca = rcgen::IsCa::NoCa;
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server.key");
    std::fs::write(&cert_path, leaf_cert.pem()).unwrap();
    std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();

    let ca_der = CertificateDer::from_pem_slice(ca_cert.pem().as_bytes()).unwrap();
    (toml_path(&cert_path), toml_path(&key_path), ca_der)
}

#[tokio::test]
async fn http3_over_quic_proxies_get_and_post_and_advertises_alt_svc() {
    let upstream = TestUpstream::start(|req, _| async move {
        let path = req.uri().path().to_owned();
        let method = req.method().as_str().to_owned();
        let body = req.into_body().collect().await.unwrap().to_bytes();
        Response::new(box_full(format!(
            "{method}:{path}:{}",
            String::from_utf8_lossy(&body)
        )))
    })
    .await;

    let dir = TempDir::new();
    let (cert_file, key_file, ca_der) = generate_ca_and_leaf(dir.path());
    let upstream_url = upstream.url();

    let proxy = RunningProxy::start_from_toml(
        |data_addr, admin_addr| {
            format!(
                r#"
listen = "{data_addr}"
admin_listen = "{admin_addr}"
http2 = true
http3 = true
access_log = false

[tls]
cert_file = "{cert_file}"
key_file = "{key_file}"

[[backends]]
url = "{upstream_url}"
"#
            )
        },
        Some(dir),
    )
    .await;

    // Wait briefly until QUIC endpoint stores bound port.
    let h3_port = loop {
        if let Some(p) = proxy.handle.h3_port() {
            break p;
        }
        time::sleep(Duration::from_millis(10)).await;
    };

    // 1. TCP TLS HTTP/1.1 request must advertise Alt-Svc with the HTTP/3 port.
    let mut roots = RootCertStore::empty();
    roots.add(ca_der).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls_cfg = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(proxy.data_addr).await.unwrap();
    let tls_stream = TlsConnector::from(Arc::new(tls_cfg))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let (mut h1_sender, h1_conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = h1_conn.await;
    });
    let h1_resp = h1_sender
        .send_request(
            Request::builder()
                .uri("/via-tls")
                .header("host", "localhost")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(h1_resp.status(), StatusCode::OK);
    let alt_svc = h1_resp
        .headers()
        .get("alt-svc")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        alt_svc.contains(&format!("h3=\":{h3_port}\"")),
        "unexpected Alt-Svc: {alt_svc}"
    );

    // 2. Real QUIC + HTTP/3 client requests over UDP.
    let mut quic_tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    quic_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_client =
        quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(quic_tls).unwrap()));
    let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quic_client);

    let quic_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), h3_port);
    let quic_conn = endpoint
        .connect(quic_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(quic_conn))
        .await
        .unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    // GET over H3.
    let mut get_stream = send_request
        .send_request(Request::get("https://localhost/h3-get").body(()).unwrap())
        .await
        .unwrap();
    get_stream.finish().await.unwrap();
    let get_resp = get_stream.recv_response().await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::OK);
    let mut get_bytes = Vec::new();
    while let Some(mut chunk) = get_stream.recv_data().await.unwrap() {
        get_bytes.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(String::from_utf8_lossy(&get_bytes), "GET:/h3-get:");

    // POST over H3 with body.
    let mut post_stream = send_request
        .send_request(Request::post("https://localhost/h3-post").body(()).unwrap())
        .await
        .unwrap();
    post_stream
        .send_data(Bytes::from_static(b"quic-payload"))
        .await
        .unwrap();
    post_stream.finish().await.unwrap();
    let post_resp = post_stream.recv_response().await.unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    let mut post_bytes = Vec::new();
    while let Some(mut chunk) = post_stream.recv_data().await.unwrap() {
        post_bytes.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(
        String::from_utf8_lossy(&post_bytes),
        "POST:/h3-post:quic-payload"
    );

    let (_, metrics) = proxy.admin_get("/_proxy/metrics", None).await;
    assert!(
        metrics.contains("proxy_http3_requests_total 2"),
        "expected HTTP/3 counter == 2 in metrics"
    );
    driver_task.abort();
}

#[tokio::test]
async fn websocket_over_http2_rfc8441_bridges_to_http1_backend() {
    let ws_backend = TestUpstream::start(|mut req, _| async move {
        assert_eq!(req.method(), Method::GET);
        assert_eq!(
            req.headers().get("upgrade").and_then(|v| v.to_str().ok()),
            Some("websocket")
        );
        let upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            let upgraded = upgrade.await.unwrap();
            let mut io = TokioIo::new(upgraded);
            let mut buf = [0u8; 64];
            let n = io.read(&mut buf).await.unwrap();
            let upper: Vec<u8> = buf[..n].iter().map(u8::to_ascii_uppercase).collect();
            io.write_all(&upper).await.unwrap();
            let _ = io.shutdown().await;
        });
        Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .body(box_full(""))
            .unwrap()
    })
    .await;

    let url = ws_backend.url();
    let proxy = RunningProxy::start_from_toml(
        |data_addr, admin_addr| {
            format!(
                r#"
listen = "{data_addr}"
admin_listen = "{admin_addr}"
http2 = true
access_log = false

[[pools]]
name = "ws"
protocol = "http1"
health_checks = false
backends = [{{ url = "{url}" }}]
"#
            )
        },
        None,
    )
    .await;

    let stream = TcpStream::connect(proxy.data_addr).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Wait briefly so HTTP/2 server SETTINGS frame (advertising ENABLE_CONNECT_PROTOCOL) is applied.
    time::sleep(Duration::from_millis(25)).await;

    let mut req = Request::builder()
        .method(Method::CONNECT)
        .uri("http://localhost/chat")
        .body(Empty::<Bytes>::new())
        .unwrap();
    req.extensions_mut()
        .insert(hyper::ext::Protocol::from_static("websocket"));

    let mut resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let upgraded = hyper::upgrade::on(&mut resp).await.unwrap();
    let mut tunnel = TokioIo::new(upgraded);
    tunnel.write_all(b"hello-rfc8441").await.unwrap();
    let mut reply = [0u8; 32];
    let n = tunnel.read(&mut reply).await.unwrap();
    assert_eq!(&reply[..n], b"HELLO-RFC8441");

    let (_, metrics) = proxy.admin_get("/_proxy/metrics", None).await;
    assert!(metrics.contains("proxy_h2_connect_websockets_total 1"));
}

#[tokio::test]
async fn dynamic_dns_srv_discovery_adds_and_swaps_backends() {
    let b1 = TestUpstream::start(|_, _| async { Response::new(box_full("backend-1")) }).await;
    let b2 = TestUpstream::start(|_, _| async { Response::new(box_full("backend-2")) }).await;

    // In-process UDP DNS mock serving RFC 2782 SRV records for `_http._tcp.svc.test`.
    let dns_socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let dns_addr = dns_socket.local_addr().unwrap();
    let phase_b2 = Arc::new(AtomicBool::new(false));
    let phase_flag = phase_b2.clone();
    let port1 = b1.addr.port();
    let port2 = b2.addr.port();
    let dns_sock_srv = dns_socket.clone();
    let dns_task = tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        loop {
            let (len, peer) = match dns_sock_srv.recv_from(&mut buf).await {
                Ok(pair) => pair,
                Err(_) => continue,
            };
            if len < 12 {
                continue;
            }
            let target_port = if phase_flag.load(Ordering::Acquire) {
                port2
            } else {
                port1
            };
            let resp = build_mock_srv_response(&buf[..len], target_port, 1);
            let _ = dns_sock_srv.send_to(&resp, peer).await;
        }
    });

    let proxy = RunningProxy::start_from_toml(
        |data_addr, admin_addr| {
            format!(
                r#"
listen = "{data_addr}"
admin_listen = "{admin_addr}"
access_log = false

[[pools]]
name = "discovered"
health_checks = false
backends = [{{ url = "http://{}" }}]
discovery = {{ kind = "srv", target = "_http._tcp.svc.test.", scheme = "http", min_ttl_secs = 1, max_ttl_secs = 1 }}
"#,
                b1.addr
            )
        },
        None,
    )
    .await;

    proxy.handle.configure_dns_server(dns_addr).unwrap();

    // Wait for first UDP discovery refresh hitting mock DNS (phase 0 -> port1).
    for _ in 0..30 {
        let (_, status) = proxy.admin_get("/_proxy/status", None).await;
        if status.contains(&format!("127.0.0.1:{port1}")) {
            break;
        }
        time::sleep(Duration::from_millis(100)).await;
    }

    // Flip SRV record to port2 and wait for TTL-triggered refresh.
    phase_b2.store(true, Ordering::Release);
    let mut switched = false;
    for _ in 0..40 {
        time::sleep(Duration::from_millis(150)).await;
        let stream = TcpStream::connect(proxy.data_addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let resp = sender
            .send_request(
                Request::get("/ping")
                    .header("host", "localhost")
                    .body(Empty::<Bytes>::new())
                    .unwrap(),
            )
            .await
            .unwrap();
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        if body.as_ref() == b"backend-2" {
            switched = true;
            break;
        }
    }
    assert!(
        switched,
        "traffic should seamlessly shift to DNS-discovered backend-2"
    );
    let (_, metrics) = proxy.admin_get("/_proxy/metrics", None).await;
    assert!(
        metrics.contains(
            "proxy_pool_discovery_refreshes_total{pool=\"discovered\",result=\"success\"}"
        )
    );
    dns_task.abort();
}

#[tokio::test]
async fn grpc_awareness_retries_unavailable_and_exports_otlp_spans() {
    // 1. OTLP HTTP JSON collector.
    let collected_spans: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = collected_spans.clone();
    let collector = TestUpstream::start(move |req, _| {
        let sink = sink.clone();
        async move {
            assert_eq!(req.uri().path(), "/v1/traces");
            let body = req.into_body().collect().await.unwrap().to_bytes();
            let json: Value = serde_json::from_slice(&body).unwrap();
            sink.lock().unwrap().push(json);
            Response::builder()
                .status(StatusCode::OK)
                .body(box_full("{}"))
                .unwrap()
        }
    })
    .await;

    // 2. gRPC backend 1 returns trailers-only UNAVAILABLE (14); backend 2 returns OK (0) in trailer.
    let grpc_unavail = TestUpstream::start(|_, _| async {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/grpc")
            .header("grpc-status", "14")
            .header("grpc-message", "temporarily unavailable")
            .body(box_full(""))
            .unwrap()
    })
    .await;

    let grpc_ok = TestUpstream::start(|_, _| async {
        let frames = vec![
            Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(
                b"\x00\x00\x00\x00\x02hi",
            ))),
            Ok(Frame::trailers({
                let mut t = HeaderMap::new();
                t.insert("grpc-status", HeaderValue::from_static("0"));
                t
            })),
        ];
        let stream = futures_util_or_vec_stream(frames);
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/grpc")
            .body(StreamBody::new(stream).boxed_unsync())
            .unwrap()
    })
    .await;

    let proxy = RunningProxy::start_from_toml(
        |data_addr, admin_addr| {
            format!(
                r#"
listen = "{data_addr}"
admin_listen = "{admin_addr}"
http2 = true
access_log = false

[telemetry]
otlp_endpoint = "{collector_url}"
service_name = "proxy-test"
sample_rate = 1.0
batch_size = 1
flush_interval_ms = 50

[[pools]]
name = "grpc"
protocol = "http2"
health_checks = false
backends = [{{ url = "{b1}" }}, {{ url = "{b2}" }}]

[pools.retry]
attempts = 2
on = ["grpc_unavailable"]
"#,
                collector_url = collector.url(),
                b1 = grpc_unavail.url(),
                b2 = grpc_ok.url(),
            )
        },
        None,
    )
    .await;

    let tcp = TcpStream::connect(proxy.data_addr).await.unwrap();
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // RoundRobin starts with b1 (returns grpc-status: 14) -> the proxy retries onto b2 -> returns grpc-status: 0.
    let resp = sender
        .send_request(
            Request::builder()
                .method(Method::POST)
                .uri("http://localhost/pkg.Echo/Say")
                .header(CONTENT_TYPE, "application/grpc")
                .body(Full::new(Bytes::from_static(b"\x00\x00\x00\x00\x02hi")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let collected = resp.into_body().collect().await.unwrap();
    let trailers = collected
        .trailers()
        .cloned()
        .expect("gRPC trailers present");
    assert_eq!(collected.to_bytes().as_ref(), b"\x00\x00\x00\x00\x02hi");
    assert_eq!(trailers.get("grpc-status").unwrap(), "0");

    assert_eq!(grpc_unavail.hits(), 1);
    assert_eq!(grpc_ok.hits(), 1);

    let (_, metrics) = proxy.admin_get("/_proxy/metrics", None).await;
    assert!(metrics.contains("proxy_grpc_responses_total{code=\"14\"} 1"));
    assert!(metrics.contains("proxy_grpc_responses_total{code=\"0\"} 1"));
    assert!(
        metrics.contains("proxy_pool_retries_total{pool=\"grpc\",reason=\"grpc_unavailable\"} 1")
    );

    // Wait up to 2s for async OTLP exporter batch to hit collector.
    for _ in 0..40 {
        if !collected_spans.lock().unwrap().is_empty() {
            break;
        }
        time::sleep(Duration::from_millis(50)).await;
    }
    let spans = collected_spans.lock().unwrap();
    assert!(
        !spans.is_empty(),
        "OTLP collector received zero span batches"
    );
    let serialized = spans[0].to_string();
    assert!(serialized.contains("\"proxy-test\""));
    assert!(serialized.contains("\"rpc.grpc.status_code\""));
}

#[derive(Serialize)]
struct JwtClaims {
    sub: String,
    iss: String,
    aud: String,
    role: String,
    exp: usize,
}

#[tokio::test]
async fn l7_security_proxy_protocol_jwt_cors_headers_and_admin_auth() {
    let backend = TestUpstream::start(|req, _| async move {
        let xff = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let uid = req
            .headers()
            .get("x-user-id")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let role = req
            .headers()
            .get("x-user-role")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let injected = req
            .headers()
            .get("x-edge")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let dropped_present = req.headers().contains_key("x-drop-me");
        Response::new(box_full(format!(
            "{xff}|{uid}|{role}|{injected}|{dropped_present}"
        )))
    })
    .await;

    let url = backend.url();
    let proxy = RunningProxy::start_from_toml(
        |data_addr, admin_addr| {
            format!(
                r#"
listen = "{data_addr}"
admin_listen = "{admin_addr}"
proxy_protocol = true
admin_bearer_token = "adm1n-tok3n"
admin_public_probes = true
access_log = false

[[pools]]
name = "api"
health_checks = false
backends = [{{ url = "{url}" }}]

[[routes]]
name = "secure"
path_prefix = "/sec"
pool = "api"
ip_allow = ["203.0.113.0/24"]
ip_deny = ["203.0.113.99/32"]

[routes.cors]
allow_origins = ["https://app.example.com"]
allow_methods = ["GET", "OPTIONS"]
allow_credentials = true

[routes.jwt]
algorithm = "HS256"
secret = "my-32-char-jwt-signing-secret-xx"
issuers = ["https://idp.example"]
audiences = ["api-svc"]
claims_to_headers = {{ sub = "x-user-id", role = "x-user-role" }}

[routes.request_headers]
set = {{ "x-edge" = "http-reverse-proxy" }}
remove = ["x-drop-me"]

[routes.response_headers]
set = {{ "x-frame-options" = "DENY" }}
"#
            )
        },
        None,
    )
    .await;

    // Admin auth: probes remain public; metrics/status require bearer token.
    assert_eq!(
        proxy.admin_get("/_proxy/live", None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        proxy.admin_get("/_proxy/metrics", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        proxy
            .admin_get("/_proxy/metrics", Some("adm1n-tok3n"))
            .await
            .0,
        StatusCode::OK
    );

    // Helper for PROXY protocol v1 + HTTP/1.1 request.
    let send_via_proxy_v1 = |src_ip: &str, raw_req: Vec<u8>| {
        let addr = proxy.data_addr;
        let header = format!("PROXY TCP4 {src_ip} 127.0.0.1 44444 8080\r\n");
        async move {
            let mut tcp = TcpStream::connect(addr).await.unwrap();
            tcp.write_all(header.as_bytes()).await.unwrap();
            tcp.write_all(&raw_req).await.unwrap();
            let mut out = Vec::new();
            let _ = tcp.read_to_end(&mut out).await;
            String::from_utf8_lossy(&out).into_owned()
        }
    };

    // 1. Denied IP (even matching CIDR allowlist) -> 403 Forbidden.
    let res = send_via_proxy_v1(
        "203.0.113.99",
        b"GET /sec/data HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_vec(),
    )
    .await;
    assert!(res.starts_with("HTTP/1.1 403"), "{res}");

    // 2. Allowed IP without JWT -> 401 Unauthorized.
    let res = send_via_proxy_v1(
        "203.0.113.10",
        b"GET /sec/data HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_vec(),
    )
    .await;
    assert!(res.starts_with("HTTP/1.1 401"), "{res}");

    // 3. CORS preflight OPTIONS without JWT -> 204 No Content.
    let res = send_via_proxy_v1(
        "203.0.113.10",
        b"OPTIONS /sec/data HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nAccess-Control-Request-Method: GET\r\nConnection: close\r\n\r\n".to_vec(),
    )
    .await;
    assert!(res.starts_with("HTTP/1.1 204"), "{res}");
    assert!(
        res.to_ascii_lowercase()
            .contains("access-control-allow-origin: https://app.example.com")
    );

    // 4. Allowed IP + valid HS256 JWT -> 200 OK + claims forwarded + header transforms applied.
    let token = encode(
        &Header::new(Algorithm::HS256),
        &JwtClaims {
            sub: "u-900".into(),
            iss: "https://idp.example".into(),
            aud: "api-svc".into(),
            role: "operator".into(),
            exp: (jsonwebtoken::get_current_timestamp() + 300) as usize,
        },
        &EncodingKey::from_secret(b"my-32-char-jwt-signing-secret-xx").unwrap(),
    )
    .unwrap();
    let req_bytes = format!(
        "GET /sec/data HTTP/1.1\r\nHost: localhost\r\nOrigin: https://app.example.com\r\nAuthorization: Bearer {token}\r\nx-drop-me: secret\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    let res = send_via_proxy_v1("203.0.113.10", req_bytes).await;
    assert!(res.starts_with("HTTP/1.1 200"), "{res}");
    assert!(
        res.to_ascii_lowercase().contains("x-frame-options: deny"),
        "{res}"
    );
    assert!(
        res.contains("203.0.113.10|u-900|operator|http-reverse-proxy|false"),
        "{res}"
    );
}

#[tokio::test]
async fn streaming_compression_and_sharded_cache_with_purge() {
    let payload = serde_json::json!({ "message": "hello-proxy-".repeat(80) }).to_string();
    let payload_for_srv = payload.clone();
    let upstream = TestUpstream::start(move |req, _| {
        let lang = req
            .headers()
            .get("accept-language")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("en")
            .to_owned();
        let body = format!("{lang}:{payload_for_srv}");
        async move {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .header(CACHE_CONTROL, "public, max-age=60")
                .header(ETAG, "\"doc-v1\"")
                .header(VARY, "Accept-Language")
                .body(box_full(body))
                .unwrap()
        }
    })
    .await;

    let url = upstream.url();
    let proxy = RunningProxy::start_from_toml(
        |data_addr, admin_addr| {
            format!(
                r#"
listen = "{data_addr}"
admin_listen = "{admin_addr}"
access_log = false
health_checks = false

[compression]
enabled = true
min_bytes = 64

[cache]
enabled = true
max_bytes = 1048576
max_entry_bytes = 65536

[[backends]]
url = "{url}"
"#
            )
        },
        None,
    )
    .await;

    let stream = TcpStream::connect(proxy.data_addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    // Request 1: zstd, cache MISS -> upstream hit #1.
    let r1 = sender
        .send_request(
            Request::get("/doc")
                .header("host", "localhost")
                .header("accept-encoding", "zstd")
                .header("accept-language", "tr")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r1.headers().get("x-cache").unwrap(), "MISS");
    assert_eq!(r1.headers().get(CONTENT_ENCODING).unwrap(), "zstd");
    let wire1 = r1.into_body().collect().await.unwrap().to_bytes();
    let mut dec1 = String::new();
    zstd::stream::read::Decoder::new(&wire1[..])
        .unwrap()
        .read_to_string(&mut dec1)
        .unwrap();
    assert_eq!(dec1, format!("tr:{payload}"));
    assert_eq!(upstream.hits(), 1);

    // Request 2: gzip, cache HIT (canonical entry recompressed on the fly!), still 1 upstream hit.
    let r2 = sender
        .send_request(
            Request::get("/doc")
                .header("host", "localhost")
                .header("accept-encoding", "gzip")
                .header("accept-language", "tr")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(r2.headers().get("x-cache").unwrap(), "HIT");
    assert_eq!(r2.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    let wire2 = r2.into_body().collect().await.unwrap().to_bytes();
    let mut dec2 = String::new();
    flate2::read::GzDecoder::new(&wire2[..])
        .read_to_string(&mut dec2)
        .unwrap();
    assert_eq!(dec2, format!("tr:{payload}"));
    assert_eq!(upstream.hits(), 1);

    // Request 3: If-None-Match -> 304 Not Modified, REVALIDATED.
    let r3 = sender
        .send_request(
            Request::get("/doc")
                .header("host", "localhost")
                .header("accept-language", "tr")
                .header(IF_NONE_MATCH, "\"doc-v1\"")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(r3.headers().get("x-cache").unwrap(), "REVALIDATED");
    assert_eq!(upstream.hits(), 1);

    // Purge via Admin API -> next GET fetches from upstream again (hit #2).
    let (purge_status, purge_body) = proxy.admin_post("/_proxy/cache/purge", None).await;
    assert_eq!(purge_status, StatusCode::OK);
    assert!(purge_body.contains("\"purged_entries\":1"), "{purge_body}");

    let r4 = sender
        .send_request(
            Request::get("/doc")
                .header("host", "localhost")
                .header("accept-language", "tr")
                .body(Empty::<Bytes>::new())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r4.status(), StatusCode::OK);
    assert_eq!(r4.headers().get("x-cache").unwrap(), "MISS");
    assert_eq!(upstream.hits(), 2);
}

fn futures_util_or_vec_stream(
    items: Vec<Result<Frame<Bytes>, std::convert::Infallible>>,
) -> tokio_stream::Iter<std::vec::IntoIter<Result<Frame<Bytes>, std::convert::Infallible>>> {
    tokio_stream::iter(items)
}

#[tokio::test]
async fn request_body_limit_enforces_413_on_content_length_and_streamed_chunks() {
    let post_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let post_hits_srv = post_hits.clone();
    let upstream = TestUpstream::start(move |req, _n| {
        let post_hits_srv = post_hits_srv.clone();
        async move {
            if req.method() == hyper::Method::POST {
                post_hits_srv.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let collected = BodyExt::collect(req.into_body()).await.unwrap().to_bytes();
            Response::new(box_full(collected))
        }
    })
    .await;

    let upstream_url = upstream.url();
    let proxy = RunningProxy::start_from_toml(
        |data, admin| {
            format!(
                r#"
listen = "{data}"
admin_listen = "{admin}"
max_request_body_bytes = 128

[[pools]]
name = "app"
backends = [{{ url = "{upstream_url}" }}]

[[routes]]
pool = "app"
max_request_body_bytes = 64
"#
            )
        },
        None,
    )
    .await;

    // 1) Content-Length over route limit (64) is fast-rejected with 413 without hitting upstream.
    let stream1 = tokio::net::TcpStream::connect(proxy.data_addr)
        .await
        .unwrap();
    let (mut sender1, conn1) = hyper::client::conn::http1::handshake(TokioIo::new(stream1))
        .await
        .unwrap();
    tokio::spawn(conn1);

    let r1 = sender1
        .send_request(
            Request::post("/upload")
                .header("host", "localhost")
                .body(box_full(vec![b'a'; 65]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        post_hits.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "Content-Length > limit must reject before touching upstream"
    );

    // 2) Chunked streaming body without Content-Length exceeding 64 bytes yields 413 mid-stream.
    let stream2 = tokio::net::TcpStream::connect(proxy.data_addr)
        .await
        .unwrap();
    let (mut sender2, conn2) = hyper::client::conn::http1::handshake(TokioIo::new(stream2))
        .await
        .unwrap();
    tokio::spawn(conn2);

    let chunked_body = StreamBody::new(futures_util_or_vec_stream(vec![
        Ok(Frame::data(Bytes::from(vec![b'b'; 30]))),
        Ok(Frame::data(Bytes::from(vec![b'c'; 30]))),
        Ok(Frame::data(Bytes::from(vec![b'd'; 30]))),
    ]))
    .boxed();
    let r2 = sender2
        .send_request(
            Request::post("/stream-upload")
                .header("host", "localhost")
                .body(chunked_body)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 3) Request exactly at the 64-byte route limit succeeds and circuit stays closed.
    let stream3 = tokio::net::TcpStream::connect(proxy.data_addr)
        .await
        .unwrap();
    let (mut sender3, conn3) = hyper::client::conn::http1::handshake(TokioIo::new(stream3))
        .await
        .unwrap();
    tokio::spawn(conn3);

    let r3 = sender3
        .send_request(
            Request::post("/ok")
                .header("host", "localhost")
                .body(box_full(vec![b'z'; 64]))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
    let r3_bytes = BodyExt::collect(r3.into_body()).await.unwrap().to_bytes();
    assert_eq!(r3_bytes.len(), 64);

    let (_, metrics) = proxy.admin_get("/_proxy/metrics", None).await;
    assert!(
        metrics.contains("proxy_rejected_total{reason=\"payload_too_large\"} 2"),
        "expected 2 payload_too_large rejections in metrics:\n{metrics}"
    );
    let (_, status) = proxy.admin_get("/_proxy/status", None).await;
    assert!(
        status.contains("\"breaker\":\"closed\""),
        "payload_too_large must not open backend circuit breaker:\n{status}"
    );
}

#[tokio::test]
async fn dynamic_jwks_verifies_rotates_keys_and_tracks_metrics() {
    use jsonwebtoken::jwk::{Jwk, JwkSet, PublicKeyUse};
    use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header};

    fn make_ec_jwk(kid: &str) -> (EncodingKey, Jwk) {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let enc = EncodingKey::from_ec_pem(kp.serialize_pem().as_bytes()).unwrap();
        let dec = DecodingKey::from_ec_pem(kp.public_key_pem().as_bytes()).unwrap();
        let mut jwk = Jwk::from_decoding_key(&dec, Some(Algorithm::ES256)).unwrap();
        jwk.common.key_id = Some(kid.to_string());
        jwk.common.public_key_use = Some(PublicKeyUse::Signature);
        (enc, jwk)
    }

    fn sign_token(enc: &EncodingKey, kid: &str, sub: &str) -> String {
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(kid.to_string());
        let claims = serde_json::json!({
            "sub": sub,
            "iss": "https://auth.example",
            "aud": "api",
            "exp": 4_000_000_000_u64,
        });
        jsonwebtoken::encode(&header, &claims, enc).unwrap()
    }

    let (enc1, jwk1) = make_ec_jwk("k1");
    let (enc2, jwk2) = make_ec_jwk("k2");
    let (enc3, _) = make_ec_jwk("k3");

    let jwks_body = std::sync::Arc::new(std::sync::RwLock::new(
        serde_json::to_string(&JwkSet { keys: vec![jwk1] }).unwrap(),
    ));
    let jwks_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let jwks_body_srv = jwks_body.clone();
    let jwks_hits_srv = jwks_hits.clone();
    let jwks_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let jwks_addr = jwks_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = jwks_listener.accept().await else {
                break;
            };
            let body_ref = jwks_body_srv.clone();
            let hits_ref = jwks_hits_srv.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |_req| {
                    let body_ref = body_ref.clone();
                    let hits_ref = hits_ref.clone();
                    async move {
                        hits_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let payload = body_ref.read().unwrap().clone();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(box_full(payload))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let upstream = TestUpstream::start(|req, _n| async move {
        let user = req
            .headers()
            .get("x-user")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("missing")
            .to_string();
        Response::new(box_full(user))
    })
    .await;

    let upstream_url = upstream.url();
    let jwks_url = format!("http://{jwks_addr}/.well-known/jwks.json");
    let proxy = RunningProxy::start_from_toml(
        |data, admin| {
            format!(
                r#"
listen = "{data}"
admin_listen = "{admin}"

[[pools]]
name = "api"
backends = [{{ url = "{upstream_url}" }}]

[[routes]]
pool = "api"

[routes.jwt]
algorithm = "ES256"
jwks_url = "{jwks_url}"
jwks_refresh_secs = 300
issuers = ["https://auth.example"]
audiences = ["api"]
claims_to_headers = {{ sub = "x-user" }}
"#
            )
        },
        None,
    )
    .await;

    // 1) Initial key k1 warmed at startup passes verification and injects claim header.
    let tok1 = sign_token(&enc1, "k1", "alice");
    let stream1 = tokio::net::TcpStream::connect(proxy.data_addr)
        .await
        .unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream1))
        .await
        .unwrap();
    tokio::spawn(conn);

    let r1 = sender
        .send_request(
            Request::get("/me")
                .header("host", "localhost")
                .header("authorization", format!("Bearer {tok1}"))
                .body(box_full(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(
        BodyExt::collect(r1.into_body()).await.unwrap().to_bytes(),
        Bytes::from_static(b"alice")
    );
    let hits_after_k1 = jwks_hits.load(std::sync::atomic::Ordering::Relaxed);
    assert!(hits_after_k1 >= 1, "expected JWKS startup warm fetch");

    // 2) Rotate JWKS endpoint to serve k2; request with kid="k2" triggers refresh_on_miss seamlessly.
    *jwks_body.write().unwrap() = serde_json::to_string(&JwkSet { keys: vec![jwk2] }).unwrap();
    let tok2 = sign_token(&enc2, "k2", "bob");
    let r2 = sender
        .send_request(
            Request::get("/me")
                .header("host", "localhost")
                .header("authorization", format!("Bearer {tok2}"))
                .body(box_full(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(
        BodyExt::collect(r2.into_body()).await.unwrap().to_bytes(),
        Bytes::from_static(b"bob")
    );
    let hits_after_k2 = jwks_hits.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        hits_after_k2 > hits_after_k1,
        "expected refresh_on_miss fetch"
    );

    // 3) Repeated unknown kid="k3" returns 401 and hits the 5s DoS cooldown (no extra upstream JWKS fetches).
    let tok3 = sign_token(&enc3, "k3", "eve");
    for _ in 0..2 {
        let r3 = sender
            .send_request(
                Request::get("/me")
                    .header("host", "localhost")
                    .header("authorization", format!("Bearer {tok3}"))
                    .body(box_full(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        jwks_hits.load(std::sync::atomic::Ordering::Relaxed),
        hits_after_k2,
        "unknown kid must honor 5s refresh_on_miss cooldown"
    );

    let (_, metrics) = proxy.admin_get("/_proxy/metrics", None).await;
    assert!(
        metrics.contains("proxy_jwks_refreshes_total{route=\"route-0\",result=\"success\"} 2"),
        "expected 2 successful JWKS refreshes (startup + k2 rotation):\n{metrics}"
    );
}

/// Builds a minimal RFC 1035 / RFC 2782 DNS response containing one SRV answer (`target: "localhost"`,
/// `port`, `weight`) plus an A additional record for `localhost` -> `127.0.0.1` with TTL=1s.
fn build_mock_srv_response(query: &[u8], port: u16, ttl_secs: u32) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(256);
    pkt.extend_from_slice(&query[0..2]); // Transaction ID
    pkt.extend_from_slice(&[0x81, 0x80]); // Standard response, recursion available, no error
    pkt.extend_from_slice(&query[4..6]); // QDCOUNT
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT = 1 (glue A record)

    // Copy Question section.
    let mut qend = 12;
    while qend < query.len() && query[qend] != 0 {
        qend += usize::from(query[qend]) + 1;
    }
    qend = (qend + 5).min(query.len());
    pkt.extend_from_slice(&query[12..qend]);

    // Answer SRV RR pointing to offset 12 (the queried QNAME).
    pkt.extend_from_slice(&[0xC0, 0x0C]); // Name pointer
    pkt.extend_from_slice(&33u16.to_be_bytes()); // TYPE = SRV (33)
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
    pkt.extend_from_slice(&ttl_secs.to_be_bytes());
    let target_wire = b"\x09localhost\x00";
    let rdata_len = 6 + target_wire.len();
    pkt.extend_from_slice(&(rdata_len as u16).to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes()); // priority 0
    pkt.extend_from_slice(&10u16.to_be_bytes()); // weight 10
    pkt.extend_from_slice(&port.to_be_bytes());
    pkt.extend_from_slice(target_wire);

    // Additional A glue RR: localhost -> 127.0.0.1
    pkt.extend_from_slice(target_wire);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // TYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
    pkt.extend_from_slice(&ttl_secs.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&[127, 0, 0, 1]);

    // Suppress unused helper warning cleanly if any map helper added later.
    let _: HashMap<String, String> = HashMap::new();
    pkt
}
