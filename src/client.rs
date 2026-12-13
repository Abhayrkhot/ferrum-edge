//! Upstream HTTP client: one pooled client per pool transport configuration.

use std::time::Duration;

use http::Request;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Builder, Client, ResponseFuture, connect::HttpConnector},
    rt::{TokioExecutor, TokioTimer},
};

use crate::{
    body::ProxyBody,
    config::{TransportSettings, UpstreamProtocol},
    error::ProxyResult,
    tls,
};

/// A pooled upstream client. Pools that only reach `http://` backends use the plain connector;
/// the TLS connector is only built when a pool needs it, since the pooled client clones its
/// connector on every request.
#[derive(Clone)]
pub(crate) enum UpstreamClient {
    Http(Client<HttpConnector, ProxyBody>),
    Https(Client<HttpsConnector<HttpConnector>, ProxyBody>),
}

impl UpstreamClient {
    pub fn request(&self, request: Request<ProxyBody>) -> ResponseFuture {
        match self {
            Self::Http(client) => client.request(request),
            Self::Https(client) => client.request(request),
        }
    }
}

pub(crate) fn build_client(
    transport: &TransportSettings,
    https: bool,
) -> ProxyResult<UpstreamClient> {
    let mut http = HttpConnector::new();
    http.enforce_http(!https);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(transport.connect_timeout));
    http.set_keepalive(Some(Duration::from_secs(60)));

    let mut builder = Client::builder(TokioExecutor::new());
    configure(&mut builder, transport);
    if !https {
        return Ok(UpstreamClient::Http(builder.build(http)));
    }
    let tls = tls::client_config(transport.tls.as_ref())?;
    let connector = HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http();
    let connector = match transport.protocol {
        UpstreamProtocol::Http1 => connector.enable_http1().wrap_connector(http),
        UpstreamProtocol::Http2 => connector.enable_http2().wrap_connector(http),
    };
    Ok(UpstreamClient::Https(builder.build(connector)))
}

fn configure(builder: &mut Builder, transport: &TransportSettings) {
    builder
        .pool_idle_timeout(transport.idle_timeout)
        .pool_max_idle_per_host(transport.max_idle_per_backend)
        .pool_timer(TokioTimer::new())
        .timer(TokioTimer::new());
    if transport.protocol == UpstreamProtocol::Http2 {
        builder
            .http2_only(true)
            .http2_adaptive_window(true)
            .http2_keep_alive_interval(Duration::from_secs(20))
            .http2_keep_alive_timeout(Duration::from_secs(10));
    }
}
