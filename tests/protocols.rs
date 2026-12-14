//! TLS, mutual TLS, HTTP/2, protocol upgrades and streaming.

mod common;

use std::{
    convert::Infallible,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use common::*;
use http::{Request, StatusCode, Version};
use http_body_util::BodyExt;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    client::legacy::Client,
    rt::{TokioExecutor, TokioIo},
    server::conn::auto,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

/// A throwaway CA with one leaf certificate valid for 127.0.0.1 and localhost, usable as both a
/// server and a client certificate. Files live in a unique temp directory.
struct Pki {
    dir: PathBuf,
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

impl Pki {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "ferrum-pki-{name}-{}-{}",
            std::process::id(),
            fastrand::u64(..)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "ferrum test CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params =
            CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "ferrum test leaf");
        leaf_params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let pki = Self {
            ca: dir.join("ca.pem"),
            cert: dir.join("cert.pem"),
            key: dir.join("key.pem"),
            dir,
        };
        std::fs::write(&pki.ca, ca_cert.pem()).unwrap();
        std::fs::write(&pki.cert, leaf_cert.pem()).unwrap();
        std::fs::write(&pki.key, leaf_key.serialize_pem()).unwrap();
        pki
    }

    fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&self.ca).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        roots
    }

    fn certs(&self) -> Vec<CertificateDer<'static>> {
        CertificateDer::pem_file_iter(&self.cert)
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::from_pem_file(&self.key).unwrap()
    }

    fn client_config(&self, alpn: &[&[u8]], with_client_cert: bool) -> rustls::ClientConfig {
        let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(self.roots());
        let mut config = if with_client_cert {
            builder
                .with_client_auth_cert(self.certs(), self.private_key())
                .unwrap()
        } else {
            builder.with_no_client_auth()
        };
        config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        config
    }

    /// Serves `version|client-cert-presented` over TLS, optionally requiring a client cert.
    async fn tls_backend(
        &self,
        require_client_cert: bool,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap();
        let builder = if require_client_cert {
            builder.with_client_cert_verifier(
                WebPkiClientVerifier::builder_with_provider(Arc::new(self.roots()), provider)
                    .build()
                    .unwrap(),
            )
        } else {
            builder.with_no_client_auth()
        };
        let mut config = builder
            .with_single_cert(self.certs(), self.private_key())
            .unwrap();
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let presented = stream.get_ref().1.peer_certificates().is_some();
                    let service = service_fn(move |req: Request<Incoming>| async move {
                        Ok::<_, Infallible>(text(
                            StatusCode::OK,
                            format!("{:?}|{presented}", req.version()),
                        ))
                    });
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (url, task)
    }
}

impl Drop for Pki {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn toml_path(p: &Path) -> String {
    toml::Value::String(p.display().to_string()).to_string()
}

/// Echoes the HTTP version the upstream saw.
async fn version_backend() -> Server {
    server(|req: Request<Incoming>| async move {
        text(StatusCode::OK, format!("{:?}", req.version()))
    })
    .await
}

#[tokio::test]
async fn h2c_clients_are_served_and_h2_upstreams_are_used_when_configured() {
    let upstream = version_backend().await;
    let proxy = TestProxy::start(&format!(
        "health_checks = false\n[[pools]]\nname = 'h1'\nbackends = [{{ url = '{u}' }}]\n[[pools]]\nname = 'h2'\nprotocol = 'http2'\nbackends = [{{ url = '{u}' }}]\n[[routes]]\npath_prefix = '/h2'\npool = 'h2'\n[[routes]]\npool = 'h1'\n",
        u = upstream.url
    ))
    .await;
    let h2_client: TestClient = Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build_http();
    let response = h2_client
        .request(
            Request::get(format!("{}/h1", proxy.url))
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.version(), Version::HTTP_2, "downstream h2c");
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "HTTP/1.1", "h1 pool speaks HTTP/1.1 upstream");
    assert_eq!(
        proxy.get("/h2/x").await.1,
        "HTTP/2.0",
        "h2 pool speaks h2c upstream"
    );
}

#[tokio::test]
async fn tls_listener_negotiates_h2_and_http1_with_alpn() {
    let pki = Pki::new("server");
    let upstream = version_backend().await;
    let proxy = TestProxy::start(&format!(
        "health_checks = false\n[tls]\ncert_file = {cert}\nkey_file = {key}\n{}",
        backends(&[&upstream.url]),
        cert = toml_path(&pki.cert),
        key = toml_path(&pki.key),
    ))
    .await;
    let https_url = proxy.url.replace("http://", "https://");
    for want_h2 in [true, false] {
        let builder = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(pki.client_config(&[], false))
            .https_only();
        // The connector builder sets ALPN: h2 only, or http/1.1 only.
        let connector = if want_h2 {
            builder.enable_http2().build()
        } else {
            builder.enable_http1().build()
        };
        let expected = if want_h2 {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        let client: Client<_, Body> = Client::builder(TokioExecutor::new()).build(connector);
        let response = client
            .request(
                Request::get(format!("{https_url}/v"))
                    .body(empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.version(), expected);
        assert_eq!(response.status(), StatusCode::OK);
    }
    // Plain HTTP to the TLS port fails the handshake and is counted.
    let _ = get_raw(
        proxy.url.trim_start_matches("http://"),
        b"GET / HTTP/1.1\r\nhost: x\r\n\r\n",
    )
    .await;
    assert!(
        eventually(Duration::from_secs(1), || async {
            metric(
                &proxy.metrics().await,
                "ferrum_tls_handshake_failures_total",
            ) >= 1.0
        })
        .await
    );
}

#[tokio::test]
async fn reload_rotates_the_server_certificate_for_new_connections() {
    let (first, second) = (Pki::new("rotate-a"), Pki::new("rotate-b"));
    let (upstream, _) = named_backend("ok", Duration::ZERO).await;
    let config = |pki: &Pki| {
        format!(
            "[tls]\ncert_file = {cert}\nkey_file = {key}\n{}",
            backends(&[&upstream.url]),
            cert = toml_path(&pki.cert),
            key = toml_path(&pki.key),
        )
    };
    let proxy = TestProxy::start(&config(&first)).await;
    let https_url = format!("{}/x", proxy.url.replace("http://", "https://"));
    let trusting = |pki: &Pki| {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(pki.client_config(&[], false))
            .https_only()
            .enable_http1()
            .build();
        let client: Client<_, Body> = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .build(connector);
        client
    };
    let request = || Request::get(&https_url).body(empty()).unwrap();
    assert!(trusting(&first).request(request()).await.is_ok());
    assert!(trusting(&second).request(request()).await.is_err());

    assert_eq!(proxy.reload(&config(&second)).await.unwrap(), 2);
    assert!(
        trusting(&second).request(request()).await.is_ok(),
        "new certificate served"
    );
    assert!(
        trusting(&first).request(request()).await.is_err(),
        "old certificate retired"
    );
}

#[tokio::test]
async fn tls_listener_can_require_client_certificates() {
    let pki = Pki::new("mtls-down");
    let (upstream, _) = named_backend("ok", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "[tls]\ncert_file = {cert}\nkey_file = {key}\nclient_ca_file = {ca}\n{}",
        backends(&[&upstream.url]),
        cert = toml_path(&pki.cert),
        key = toml_path(&pki.key),
        ca = toml_path(&pki.ca),
    ))
    .await;
    let https_url = proxy.url.replace("http://", "https://");
    for (with_cert, should_work) in [(true, true), (false, false)] {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(pki.client_config(&[], with_cert))
            .https_only()
            .enable_http1()
            .build();
        let client: Client<_, Body> = Client::builder(TokioExecutor::new()).build(connector);
        let result = client
            .request(
                Request::get(format!("{https_url}/x"))
                    .body(empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(
            result.is_ok(),
            should_work,
            "client cert presented: {with_cert}"
        );
    }
}

#[tokio::test]
async fn https_upstreams_use_the_configured_ca_and_client_certificate() {
    let pki = Pki::new("mtls-up");
    let (strict_url, _strict) = pki.tls_backend(true).await;
    let (plain_tls_url, _plain) = pki.tls_backend(false).await;
    let proxy = TestProxy::start(&format!(
        r#"
health_checks = false
passive_failure_threshold = 0
[retry]
attempts = 1
[[pools]]
name = "mtls"
backends = [{{ url = "{strict_url}" }}]
[pools.upstream_tls]
ca_file = {ca}
client_cert_file = {cert}
client_key_file = {key}
[[pools]]
name = "h2tls"
protocol = "http2"
backends = [{{ url = "{plain_tls_url}" }}]
[pools.upstream_tls]
ca_file = {ca}
[[pools]]
name = "nocert"
backends = [{{ url = "{strict_url}" }}]
[pools.upstream_tls]
ca_file = {ca}
[[pools]]
name = "untrusted"
backends = [{{ url = "{plain_tls_url}" }}]
[[routes]]
path_prefix = "/mtls"
pool = "mtls"
[[routes]]
path_prefix = "/h2tls"
pool = "h2tls"
[[routes]]
path_prefix = "/nocert"
pool = "nocert"
[[routes]]
pool = "untrusted"
"#,
        ca = toml_path(&pki.ca),
        cert = toml_path(&pki.cert),
        key = toml_path(&pki.key),
    ))
    .await;
    assert_eq!(
        proxy.get("/mtls").await,
        (StatusCode::OK, "HTTP/1.1|true".into())
    );
    assert_eq!(
        proxy.get("/h2tls").await,
        (StatusCode::OK, "HTTP/2.0|false".into())
    );
    assert_eq!(
        proxy.get("/nocert").await.0,
        StatusCode::BAD_GATEWAY,
        "mTLS upstream rejects us"
    );
    assert_eq!(
        proxy.get("/anything").await.0,
        StatusCode::BAD_GATEWAY,
        "a certificate from an untrusted CA is refused"
    );
}

#[tokio::test]
async fn reload_picks_up_rotated_upstream_tls_certificates() {
    let first = Pki::new("up-rotate-a");
    let second = Pki::new("up-rotate-b");
    let (backend_url, _task) = second.tls_backend(true).await;

    // Start with `first`'s CA/client cert, which `second`'s backend does not trust.
    let dir = std::env::temp_dir().join(format!(
        "ferrum-up-rotate-{}-{}",
        std::process::id(),
        fastrand::u64(..)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_path = dir.join("ca.pem");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::copy(&first.ca, &ca_path).unwrap();
    std::fs::copy(&first.cert, &cert_path).unwrap();
    std::fs::copy(&first.key, &key_path).unwrap();

    let cfg = format!(
        r#"
health_checks = false
passive_failure_threshold = 0
[retry]
attempts = 1
[[pools]]
name = "up"
backends = [{{ url = "{backend_url}" }}]
[pools.upstream_tls]
ca_file = {ca}
client_cert_file = {cert}
client_key_file = {key}
[[routes]]
pool = "up"
"#,
        ca = toml_path(&ca_path),
        cert = toml_path(&cert_path),
        key = toml_path(&key_path),
    );
    let proxy = TestProxy::start(&cfg).await;
    assert_eq!(proxy.get("/before").await.0, StatusCode::BAD_GATEWAY);

    // Overwrite the same paths with `second`'s CA/client cert and reload.
    std::fs::copy(&second.ca, &ca_path).unwrap();
    std::fs::copy(&second.cert, &cert_path).unwrap();
    std::fs::copy(&second.key, &key_path).unwrap();
    assert_eq!(proxy.reload(&cfg).await.unwrap(), 2);
    assert_eq!(
        proxy.get("/after").await,
        (StatusCode::OK, "HTTP/1.1|true".into())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn tls_files_that_do_not_exist_fail_validation_at_startup() {
    let result = TestProxy::try_start(
        "[tls]\ncert_file = '/nonexistent/cert.pem'\nkey_file = '/nonexistent/key.pem'\n[[backends]]\nurl = 'http://127.0.0.1:9'\n",
    )
    .await;
    assert!(matches!(result, Err(ferrum_edge::ProxyError::Tls { .. })));
}

async fn get_raw(address: &str, request: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut buffer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_millis(500), stream.read_to_end(&mut buffer)).await;
    buffer
}

#[tokio::test]
async fn websocket_style_upgrades_are_tunneled() {
    let upstream = server(|mut req: Request<Incoming>| async move {
        if req.uri().path() == "/health" {
            return text(StatusCode::OK, "ok");
        }
        assert_eq!(req.headers()["upgrade"], "echo");
        let upgrade = hyper::upgrade::on(&mut req);
        tokio::spawn(async move {
            let upgraded = upgrade.await.unwrap();
            let mut io = TokioIo::new(upgraded);
            let mut buffer = [0u8; 1024];
            loop {
                let n = io.read(&mut buffer).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                io.write_all(&buffer[..n]).await.unwrap();
            }
        });
        http::Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("connection", "upgrade")
            .header("upgrade", "echo")
            .body(empty())
            .unwrap()
    })
    .await;
    let proxy = TestProxy::start(&backends(&[&upstream.url])).await;
    let mut stream = TcpStream::connect(proxy.url.trim_start_matches("http://"))
        .await
        .unwrap();
    stream
        .write_all(b"GET /ws HTTP/1.1\r\nhost: x\r\nconnection: Upgrade\r\nupgrade: echo\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap().to_lowercase();
    assert!(head.starts_with("http/1.1 101"), "{head}");
    assert!(head.contains("upgrade: echo"), "{head}");
    for message in [&b"hello"[..], b"through the tunnel"] {
        stream.write_all(message).await.unwrap();
        let mut echoed = vec![0u8; message.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, message);
    }
    let metrics = proxy.metrics().await;
    assert_eq!(metric(&metrics, "ferrum_upgrades_total"), 1.0);
    assert_eq!(metric(&metrics, "ferrum_upgrades_active"), 1.0);
    drop(stream);
    assert!(
        eventually(Duration::from_secs(2), || async {
            metric(&proxy.metrics().await, "ferrum_upgrades_active") == 0.0
        })
        .await
    );
}

#[tokio::test]
async fn server_sent_events_stream_without_buffering() {
    let upstream = server(|req: Request<Incoming>| async move {
        if req.uri().path() == "/health" {
            return text(StatusCode::OK, "ok");
        }
        let (sender, receiver) =
            tokio::sync::mpsc::channel::<Result<http_body::Frame<Bytes>, BoxError>>(4);
        tokio::spawn(async move {
            for i in 0..5 {
                let event = Bytes::from(format!("data: event {i}\n\n"));
                if sender
                    .send(Ok(http_body::Frame::data(event)))
                    .await
                    .is_err()
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        http::Response::builder()
            .header("content-type", "text/event-stream")
            .body(BodyExt::boxed(http_body_util::StreamBody::new(
                tokio_stream::wrappers::ReceiverStream::new(receiver),
            )))
            .unwrap()
    })
    .await;
    let proxy = TestProxy::start(&backends(&[&upstream.url])).await;
    let started = Instant::now();
    let response = proxy
        .client
        .request(
            Request::get(format!("{}/events", proxy.url))
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    let mut body = response.into_body();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    let first_at = started.elapsed();
    assert_eq!(first, "data: event 0\n\n");
    let mut events = 1;
    while let Some(frame) = body.frame().await {
        if frame.unwrap().is_data() {
            events += 1;
        }
    }
    let total = started.elapsed();
    assert_eq!(events, 5);
    assert!(
        first_at < Duration::from_millis(200),
        "first event after {first_at:?}"
    );
    assert!(total >= Duration::from_millis(400), "stream took {total:?}");
}

#[tokio::test]
async fn adaptive_protocol_negotiates_h2_over_tls_and_h1_over_cleartext() {
    let pki = Pki::new("adaptive");
    let (tls_url, _tls_task) = pki.tls_backend(false).await;
    let plain = version_backend().await;
    let proxy = TestProxy::start(&format!(
        r#"
health_checks = false
[[pools]]
name = "tls_adaptive"
protocol = "adaptive"
backends = [{{ url = "{tls_url}" }}]
[pools.upstream_tls]
ca_file = {ca}
[[pools]]
name = "plain_adaptive"
protocol = "adaptive"
backends = [{{ url = "{plain_url}" }}]
[[routes]]
path_prefix = "/tls"
pool = "tls_adaptive"
[[routes]]
pool = "plain_adaptive"
"#,
        ca = toml_path(&pki.ca),
        plain_url = plain.url,
    ))
    .await;

    assert_eq!(
        proxy.get("/tls/x").await,
        (StatusCode::OK, "HTTP/2.0|false".into())
    );
    assert_eq!(
        proxy.get("/plain/x").await,
        (StatusCode::OK, "HTTP/1.1".into())
    );
}

#[tokio::test]
async fn direct_pool_reuses_h1_idle_connections_across_requests() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let connections = Arc::new(AtomicUsize::new(0));
    let conn_counter = connections.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            conn_counter.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let service = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(text(StatusCode::OK, "ok"))
                });
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let proxy = TestProxy::start(&format!(
        "health_checks = false\n[[backends]]\nurl = 'http://{addr}'\n"
    ))
    .await;
    for _ in 0..10 {
        assert_eq!(proxy.get("/reuse").await, (StatusCode::OK, "ok".into()));
    }
    assert_eq!(
        connections.load(Ordering::Relaxed),
        1,
        "sequential requests should reuse one pooled HTTP/1.1 connection"
    );
    server_task.abort();
}
