//! Named pools, host/path/header routes, rewrites and Host handling.

mod common;

use std::time::Duration;

use common::*;
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use hyper::body::Incoming;

/// Echoes `name|path-and-query|host`.
async fn echo(name: &'static str) -> Server {
    server(move |req: Request<Incoming>| async move {
        let host = req
            .headers()
            .get("host")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        text(
            StatusCode::OK,
            format!("{name}|{}|{host}", req.uri().path_and_query().unwrap()),
        )
    })
    .await
}

async fn send(
    proxy: &TestProxy,
    host: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, String) {
    let mut request = Request::get(format!("{}{path}", proxy.url)).header("host", host);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = proxy
        .client
        .request(request.body(empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[tokio::test]
async fn routes_match_host_path_and_headers_in_order() {
    let (api, web, canary, admin) = (
        echo("api").await,
        echo("web").await,
        echo("canary").await,
        echo("admin").await,
    );
    let proxy = TestProxy::start(&format!(
        r#"
health_checks = false
[[pools]]
name = "api"
backends = [{{ url = "{api}" }}]
[[pools]]
name = "web"
backends = [{{ url = "{web}" }}]
[[pools]]
name = "canary"
backends = [{{ url = "{canary}" }}]
[[pools]]
name = "admin"
backends = [{{ url = "{admin}" }}]

[[routes]]
name = "canary"
host = "*.example.com"
headers = {{ "x-canary" = "1" }}
pool = "canary"
[[routes]]
name = "api"
host = "api.example.com"
path_prefix = "/v1"
pool = "api"
[[routes]]
name = "admin"
path_prefix = "/admin"
pool = "admin"
[[routes]]
name = "web"
host = "*.example.com"
pool = "web"
"#,
        api = api.url,
        web = web.url,
        canary = canary.url,
        admin = admin.url,
    ))
    .await;

    let backend = |reply: &(StatusCode, String)| reply.1.split('|').next().unwrap().to_owned();
    assert_eq!(
        backend(&send(&proxy, "api.example.com", "/v1/users", &[]).await),
        "api"
    );
    assert_eq!(
        backend(&send(&proxy, "API.EXAMPLE.COM:8080", "/v1", &[]).await),
        "api"
    );
    assert_eq!(
        backend(&send(&proxy, "api.example.com", "/v1x", &[]).await),
        "web",
        "prefixes match whole path segments"
    );
    assert_eq!(
        backend(&send(&proxy, "www.example.com", "/v1/users", &[]).await),
        "web"
    );
    assert_eq!(
        backend(&send(&proxy, "api.example.com", "/v1", &[("x-canary", "1")]).await),
        "canary",
        "first matching route wins"
    );
    assert_eq!(
        backend(&send(&proxy, "other.test", "/admin/panel", &[]).await),
        "admin"
    );
    let (status, body) = send(&proxy, "other.test", "/nothing", &[]).await;
    assert_eq!(
        (status, body.as_str()),
        (StatusCode::NOT_FOUND, "no route\n")
    );
    let metrics = proxy.metrics().await;
    assert_eq!(
        metric(&metrics, "ferrum_rejected_total{reason=\"no_route\"}"),
        1.0
    );
    assert_eq!(
        metric(
            &metrics,
            "ferrum_route_responses_total{route=\"api\",code=\"2xx\"}"
        ),
        2.0
    );
}

#[tokio::test]
async fn prefixes_can_be_stripped_or_rewritten() {
    let upstream = echo("u").await;
    let proxy = TestProxy::start(&format!(
        r#"
health_checks = false
[[pools]]
name = "p"
backends = [{{ url = "{}" }}]
[[routes]]
path_prefix = "/strip"
strip_prefix = true
pool = "p"
[[routes]]
path_prefix = "/old/"
prefix_rewrite = "/new"
pool = "p"
[[routes]]
pool = "p"
"#,
        upstream.url
    ))
    .await;
    let path = |reply: (StatusCode, String)| reply.1.split('|').nth(1).unwrap().to_owned();
    assert_eq!(path(proxy.get("/strip/a/b?q=1").await), "/a/b?q=1");
    assert_eq!(path(proxy.get("/strip").await), "/");
    assert_eq!(path(proxy.get("/strip?q=1").await), "/?q=1");
    assert_eq!(path(proxy.get("/old/item/7").await), "/new/item/7");
    assert_eq!(path(proxy.get("/old").await), "/new");
    assert_eq!(path(proxy.get("/other").await), "/other");
}

#[tokio::test]
async fn host_is_rewritten_unless_preserved() {
    let upstream = echo("u").await;
    let proxy = TestProxy::start(&format!(
        r#"
health_checks = false
[[pools]]
name = "p"
backends = [{{ url = "{}" }}]
[[routes]]
path_prefix = "/keep"
preserve_host = true
pool = "p"
[[routes]]
pool = "p"
"#,
        upstream.url
    ))
    .await;
    let host = |reply: (StatusCode, String)| reply.1.split('|').nth(2).unwrap().to_owned();
    assert_eq!(
        host(send(&proxy, "shop.example.com", "/keep", &[]).await),
        "shop.example.com"
    );
    assert_eq!(
        host(send(&proxy, "shop.example.com", "/other", &[]).await),
        upstream.address.to_string()
    );
}

#[tokio::test]
async fn route_timeouts_override_the_pool_timeout() {
    let (slow, _) = named_backend("slow", Duration::from_millis(200)).await;
    let proxy = TestProxy::start(&format!(
        r#"
request_timeout_ms = 5000
health_checks = false
[[pools]]
name = "p"
backends = [{{ url = "{}" }}]
[[routes]]
path_prefix = "/fast"
timeout_ms = 50
pool = "p"
[[routes]]
pool = "p"
"#,
        slow.url
    ))
    .await;
    assert_eq!(proxy.get("/fast/x").await.0, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(proxy.get("/slow/x").await.0, StatusCode::OK);
}

#[tokio::test]
async fn each_pool_has_its_own_policy_and_state() {
    let (a, _) = named_backend("a", Duration::ZERO).await;
    let (b, _) = named_backend("b", Duration::ZERO).await;
    let proxy = TestProxy::start(&format!(
        r#"
[[pools]]
name = "rr"
backends = [{{ url = "{a}" }}, {{ url = "{b}" }}]
[[pools]]
name = "weighted"
load_balancing = "weighted_round_robin"
backends = [{{ url = "{a}", weight = 3 }}, {{ url = "{b}", weight = 1 }}]
[[routes]]
path_prefix = "/rr"
pool = "rr"
[[routes]]
pool = "weighted"
"#,
        a = a.url,
        b = b.url,
    ))
    .await;
    let mut rr = Vec::new();
    let mut weighted = Vec::new();
    for _ in 0..4 {
        rr.push(proxy.get("/rr").await.1);
        weighted.push(proxy.get("/w").await.1);
    }
    assert_eq!(rr, ["a", "b", "a", "b"]);
    assert_eq!(weighted, ["a", "a", "a", "b"]);
}

#[tokio::test]
async fn shadow_mirrors_traffic_and_auto_halts_on_canary_drift() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let (primary, _) = named_backend("primary", Duration::ZERO).await;
    let shadow_hits = Arc::new(AtomicUsize::new(0));
    let shadow_headers_seen = Arc::new(AtomicUsize::new(0));
    let hits_ref = shadow_hits.clone();
    let hdr_ref = shadow_headers_seen.clone();
    let canary = server(move |req: Request<Incoming>| {
        let hits_ref = hits_ref.clone();
        let hdr_ref = hdr_ref.clone();
        async move {
            if req.uri().path() == "/health" {
                return text(StatusCode::OK, "ok");
            }
            hits_ref.fetch_add(1, Ordering::Relaxed);
            if req
                .headers()
                .get("x-ferrum-shadow")
                .and_then(|v| v.to_str().ok())
                == Some("true")
            {
                hdr_ref.fetch_add(1, Ordering::Relaxed);
            }
            text(StatusCode::INTERNAL_SERVER_ERROR, "canary regression")
        }
    })
    .await;

    let proxy = TestProxy::start(&format!(
        r#"
health_checks = false
passive_failure_threshold = 0
[[pools]]
name = "prod"
backends = [{{ url = "{prod}" }}]
[[pools]]
name = "canary"
backends = [{{ url = "{canary}" }}]
[[routes]]
name = "api"
pool = "prod"
[routes.shadow]
pool = "canary"
sample_rate = 1.0
auto_halt_min_samples = 4
auto_halt_5xx_delta = 0.25
"#,
        prod = primary.url,
        canary = canary.url,
    ))
    .await;

    // POST is not mirrored by default (safe against write side effects).
    let post = proxy
        .client
        .request(
            Request::post(format!("{}/write", proxy.url))
                .body(full("x"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(post.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(shadow_hits.load(Ordering::Relaxed), 0);

    // Send enough GETs to trip the autonomous canary gatekeeper.
    for _ in 0..8 {
        assert_eq!(proxy.get("/read").await, (StatusCode::OK, "primary".into()));
    }
    assert!(
        eventually(Duration::from_secs(2), || async {
            metric(
                &proxy.metrics().await,
                "ferrum_shadow_halted{route=\"api\"}",
            ) == 1.0
        })
        .await
    );
    assert!(shadow_headers_seen.load(Ordering::Relaxed) >= 4);

    let hits_at_halt = shadow_hits.load(Ordering::Relaxed);
    for _ in 0..5 {
        assert_eq!(
            proxy.get("/after-halt").await,
            (StatusCode::OK, "primary".into())
        );
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        shadow_hits.load(Ordering::Relaxed),
        hits_at_halt,
        "halted gatekeeper stops sending shadow traffic"
    );

    let (_, status_json) = proxy.admin_get("/_proxy/status").await;
    let status: serde_json::Value = serde_json::from_str(&status_json).unwrap();
    assert_eq!(status["routes"][0]["shadow"]["halted"], true);

    // Reset via admin endpoint re-enables mirroring.
    let reset_resp = proxy
        .client
        .request(
            Request::post(format!("{}/_proxy/shadow/api/reset", proxy.admin))
                .body(empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reset_resp.status(), StatusCode::OK);
    assert_eq!(
        metric(
            &proxy.metrics().await,
            "ferrum_shadow_halted{route=\"api\"}"
        ),
        0.0
    );
}
