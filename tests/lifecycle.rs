//! Graceful shutdown, drain deadlines and client disconnects.

mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use common::*;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

#[tokio::test]
async fn shutdown_finishes_in_flight_requests_and_reports_draining() {
    let (slow, _) = named_backend("finished", Duration::from_millis(300)).await;
    let mut proxy = TestProxy::start(&format!(
        "shutdown_delay_ms = 150\n{}",
        backends(&[&slow.url])
    ))
    .await;
    let in_flight = {
        let (client, url) = (proxy.client.clone(), format!("{}/slow", proxy.url));
        tokio::spawn(async move { get(&client, &url).await })
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    proxy.begin_shutdown();
    assert!(
        eventually(Duration::from_secs(1), || async {
            proxy.admin_get("/_proxy/ready").await
                == (StatusCode::SERVICE_UNAVAILABLE, "draining\n".into())
        })
        .await
    );
    assert!(proxy.handle.is_draining());
    // During shutdown_delay new requests are still served.
    let (status, _) = get(&client(), &format!("{}/during-delay", proxy.url)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        in_flight.await.unwrap(),
        (StatusCode::OK, "finished".into())
    );
    let task = proxy.task.take().unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        TcpStream::connect(proxy.url.trim_start_matches("http://"))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn grace_period_bounds_how_long_shutdown_waits() {
    let upstream = server(|req: Request<Incoming>| async move {
        if req.uri().path() == "/health" {
            return text(StatusCode::OK, "ok");
        }
        let (sender, receiver) =
            tokio::sync::mpsc::channel::<Result<http_body::Frame<Bytes>, BoxError>>(1);
        sender
            .send(Ok(http_body::Frame::data(Bytes::from_static(
                b"never ends",
            ))))
            .await
            .unwrap();
        std::mem::forget(sender);
        http::Response::new(BodyExt::boxed(http_body_util::StreamBody::new(
            tokio_stream::wrappers::ReceiverStream::new(receiver),
        )))
    })
    .await;
    let mut proxy = TestProxy::start(&format!(
        "shutdown_grace_period_ms = 200\n{}",
        backends(&[&upstream.url])
    ))
    .await;
    let stuck = proxy
        .client
        .request(
            Request::get(format!("{}/stream", proxy.url))
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let started = Instant::now();
    proxy.begin_shutdown();
    let task = proxy.task.take().unwrap();
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let waited = started.elapsed();
    assert!(waited >= Duration::from_millis(190), "{waited:?}");
    assert!(waited < Duration::from_secs(2), "{waited:?}");
    // The stuck stream is cut off rather than completing.
    assert!(stuck.into_body().collect().await.is_err());
}

#[tokio::test]
async fn idle_keep_alive_connections_do_not_delay_shutdown() {
    let (upstream, _) = named_backend("ok", Duration::ZERO).await;
    let proxy = TestProxy::start(&backends(&[&upstream.url])).await;
    // Leaves a pooled keep-alive connection open to the proxy.
    assert_eq!(proxy.get("/x").await.0, StatusCode::OK);
    let started = Instant::now();
    proxy.stop().await;
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn client_disconnect_cancels_the_upstream_request() {
    let cancelled = Arc::new(AtomicBool::new(false));
    let flag = cancelled.clone();
    let upstream = server(move |req: Request<Incoming>| {
        let flag = flag.clone();
        async move {
            if req.uri().path() == "/health" {
                return text(StatusCode::OK, "ok");
            }
            struct OnDrop(Arc<AtomicBool>);
            impl Drop for OnDrop {
                fn drop(&mut self) {
                    self.0.store(true, Ordering::Relaxed);
                }
            }
            let guard = OnDrop(flag);
            tokio::time::sleep(Duration::from_secs(5)).await;
            std::mem::forget(guard);
            text(StatusCode::OK, "too late")
        }
    })
    .await;
    let proxy = TestProxy::start(&backends(&[&upstream.url])).await;
    let mut stream = TcpStream::connect(proxy.url.trim_start_matches("http://"))
        .await
        .unwrap();
    stream
        .write_all(b"GET /slow HTTP/1.1\r\nhost: test\r\n\r\n")
        .await
        .unwrap();
    assert!(
        eventually(Duration::from_secs(1), || async {
            proxy.handle.inflight_requests() == 1
        })
        .await
    );
    drop(stream);
    assert!(
        eventually(Duration::from_secs(2), || async {
            cancelled.load(Ordering::Relaxed)
        })
        .await,
        "the upstream handler should be dropped when the client goes away"
    );
    assert!(
        eventually(Duration::from_secs(1), || async {
            proxy.handle.inflight_requests() == 0
        })
        .await
    );
    let metrics = proxy.metrics().await;
    assert_eq!(
        metric(
            &metrics,
            "ferrum_route_responses_total{route=\"default\",code=\"4xx\"}"
        ),
        1.0,
        "recorded as 499 client closed request"
    );
}

#[tokio::test]
async fn slow_request_headers_are_timed_out() {
    let (upstream, _) = named_backend("ok", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        "header_read_timeout_ms = 100\n{}",
        backends(&[&upstream.url])
    ))
    .await;
    let mut stream = TcpStream::connect(proxy.url.trim_start_matches("http://"))
        .await
        .unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nhost: slow")
        .await
        .unwrap();
    let mut buffer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buffer)).await;
    assert!(
        read.is_ok(),
        "the proxy closes a connection that never finishes its headers"
    );
}
