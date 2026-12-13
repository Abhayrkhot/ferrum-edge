//! Upstream HTTP client: one pooled client per pool transport configuration.

use std::time::Duration;

use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};

use crate::{
    body::ProxyBody,
    config::{TransportSettings, UpstreamProtocol},
    error::ProxyResult,
    tls,
};

pub(crate) type UpstreamClient = Client<HttpsConnector<HttpConnector>, ProxyBody>;

pub(crate) fn build_client(transport: &TransportSettings) -> ProxyResult<UpstreamClient> {
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(transport.connect_timeout));
    http.set_keepalive(Some(Duration::from_secs(60)));

    let tls = tls::client_config(transport.tls.as_ref())?;
    let builder = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http();
    let connector = match transport.protocol {
        UpstreamProtocol::Http1 => builder.enable_http1().wrap_connector(http),
        UpstreamProtocol::Http2 => builder.enable_http2().wrap_connector(http),
    };

    let mut client = Client::builder(TokioExecutor::new());
    client
        .pool_idle_timeout(transport.idle_timeout)
        .pool_max_idle_per_host(transport.max_idle_per_backend)
        .pool_timer(TokioTimer::new())
        .timer(TokioTimer::new());
    if transport.protocol == UpstreamProtocol::Http2 {
        client
            .http2_only(true)
            .http2_adaptive_window(true)
            .http2_keep_alive_interval(Duration::from_secs(20))
            .http2_keep_alive_timeout(Duration::from_secs(10));
    }
    Ok(client.build(connector))
}
