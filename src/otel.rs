//! Non-blocking OpenTelemetry OTLP/HTTP JSON trace exporter.
//!
//! Each completed request on the data plane constructs a lightweight [`SpanRecord`] when tracing is
//! enabled and pushes it into a bounded lock-free/async queue via `try_send`. If the collector
//! slows down or stalls, excess spans are dropped and counted rather than blocking traffic.

use std::{
    sync::{Arc, atomic::Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use http::{
    Method, Request, Uri,
    header::{CONTENT_TYPE, HOST},
    uri::Scheme,
};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde_json::{Map, Value, json};
use tokio::{
    net::TcpStream,
    sync::{mpsc, oneshot, watch},
    task::JoinHandle,
    time,
};
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};

use crate::{config::TelemetrySpec, metrics::GlobalMetrics, tls};

#[derive(Clone, Debug)]
pub(crate) struct SpanRecord {
    pub trace_id: u128,
    pub span_id: u64,
    pub parent_span_id: Option<u64>,
    pub name: String,
    pub start_unix_ns: u64,
    pub end_unix_ns: u64,
    pub http_method: String,
    pub http_target: String,
    pub http_status: u16,
    pub route: String,
    pub upstream: Option<&'static str>,
    pub protocol: &'static str,
    pub cache_status: Option<&'static str>,
    pub grpc_status: Option<u8>,
    pub error: Option<&'static str>,
}

pub(crate) fn unix_ns_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

#[derive(Clone)]
pub(crate) struct OtelHandle {
    pub spec: TelemetrySpec,
    tx: mpsc::Sender<SpanRecord>,
    metrics: Arc<GlobalMetrics>,
    flush_tx: mpsc::Sender<oneshot::Sender<()>>,
    stop: watch::Sender<bool>,
}

impl OtelHandle {
    pub fn spawn(spec: TelemetrySpec, metrics: Arc<GlobalMetrics>) -> (Self, JoinHandle<()>) {
        let (tx, rx) = mpsc::channel(spec.max_queue_size);
        let (flush_tx, flush_rx) = mpsc::channel(4);
        let (stop, stop_rx) = watch::channel(false);
        let handle = Self {
            spec: spec.clone(),
            tx,
            metrics: metrics.clone(),
            flush_tx,
            stop,
        };
        let task = tokio::spawn(exporter_loop(spec, rx, flush_rx, stop_rx, metrics));
        (handle, task)
    }

    pub fn should_sample(&self) -> bool {
        if self.spec.sample_rate >= 1.0 {
            true
        } else if self.spec.sample_rate <= 0.0 {
            false
        } else {
            fastrand::f64() < self.spec.sample_rate
        }
    }

    pub fn try_record(&self, span: SpanRecord) {
        match self.tx.try_send(span) {
            Ok(()) => {
                self.metrics
                    .otel_spans_queued
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.metrics
                    .otel_spans_dropped
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub async fn flush(&self, timeout: Duration) {
        let (done_tx, done_rx) = oneshot::channel();
        if self.flush_tx.send(done_tx).await.is_ok() {
            let _ = time::timeout(timeout, done_rx).await;
        }
    }

    pub fn shutdown(&self) {
        self.stop.send_replace(true);
    }
}

async fn exporter_loop(
    spec: TelemetrySpec,
    mut rx: mpsc::Receiver<SpanRecord>,
    mut flush_rx: mpsc::Receiver<oneshot::Sender<()>>,
    mut stop: watch::Receiver<bool>,
    metrics: Arc<GlobalMetrics>,
) {
    let tls_connector = tls::client_config(None)
        .ok()
        .map(|cfg| TlsConnector::from(Arc::new(cfg)));
    let mut batch = Vec::with_capacity(spec.batch_size);
    let mut tick = time::interval(spec.flush_interval);
    tick.set_missed_tick_behavior(time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            maybe_span = rx.recv() => {
                match maybe_span {
                    Some(span) => {
                        batch.push(span);
                        while batch.len() < spec.batch_size {
                            match rx.try_recv() {
                                Ok(more) => batch.push(more),
                                Err(_) => break,
                            }
                        }
                        if batch.len() >= spec.batch_size {
                            flush_batch(&spec, tls_connector.as_ref(), &mut batch, &metrics).await;
                        }
                    }
                    None => break,
                }
            }
            maybe_waiter = flush_rx.recv() => {
                if let Some(waiter) = maybe_waiter {
                    while let Ok(more) = rx.try_recv() {
                        batch.push(more);
                        if batch.len() >= spec.batch_size {
                            flush_batch(&spec, tls_connector.as_ref(), &mut batch, &metrics).await;
                        }
                    }
                    flush_batch(&spec, tls_connector.as_ref(), &mut batch, &metrics).await;
                    let _ = waiter.send(());
                }
            }
            _ = tick.tick() => {
                if !batch.is_empty() {
                    flush_batch(&spec, tls_connector.as_ref(), &mut batch, &metrics).await;
                }
            }
            _ = crate::runtime::stopped(&mut stop) => {
                while let Ok(more) = rx.try_recv() {
                    batch.push(more);
                    if batch.len() >= spec.batch_size {
                        flush_batch(&spec, tls_connector.as_ref(), &mut batch, &metrics).await;
                    }
                }
                flush_batch(&spec, tls_connector.as_ref(), &mut batch, &metrics).await;
                return;
            }
        }
    }
    flush_batch(&spec, tls_connector.as_ref(), &mut batch, &metrics).await;
}

async fn flush_batch(
    spec: &TelemetrySpec,
    tls: Option<&TlsConnector>,
    batch: &mut Vec<SpanRecord>,
    metrics: &GlobalMetrics,
) {
    if batch.is_empty() {
        return;
    }
    let count = batch.len() as u64;
    let payload = encode_otlp_json(&spec.service_name, batch);
    batch.clear();

    match post_otlp_json(&spec.endpoint, tls, payload).await {
        Ok(()) => {
            metrics
                .otel_spans_exported
                .fetch_add(count, Ordering::Relaxed);
        }
        Err(error) => {
            metrics.otel_export_errors.fetch_add(1, Ordering::Relaxed);
            warn!(%error, count, endpoint = %spec.endpoint, "failed to export OTLP span batch");
        }
    }
}

pub(crate) fn encode_otlp_json(service_name: &str, spans: &[SpanRecord]) -> Bytes {
    let encoded_spans: Vec<Value> = spans
        .iter()
        .map(|s| {
            let mut attrs = vec![
                attr_str("http.request.method", &s.http_method),
                attr_str("url.path", &s.http_target),
                attr_int("http.response.status_code", i64::from(s.http_status)),
                attr_str("proxy.route", &s.route),
                attr_str("network.protocol.name", s.protocol),
            ];
            if let Some(upstream) = s.upstream {
                attrs.push(attr_str("proxy.upstream", upstream));
            }
            if let Some(cache) = s.cache_status {
                attrs.push(attr_str("proxy.cache_status", cache));
            }
            if let Some(code) = s.grpc_status {
                attrs.push(attr_int("rpc.grpc.status_code", i64::from(code)));
            }
            if let Some(err) = s.error {
                attrs.push(attr_str("error.type", err));
            }

            let is_err = s.http_status >= 500
                || s.error.is_some()
                || s.grpc_status.is_some_and(|code| code != 0);
            let mut status_obj = Map::new();
            status_obj.insert("code".into(), json!(if is_err { 2 } else { 1 }));
            if let Some(err) = s.error {
                status_obj.insert("message".into(), json!(err));
            }

            let mut obj = Map::new();
            obj.insert("traceId".into(), json!(format!("{:032x}", s.trace_id)));
            obj.insert("spanId".into(), json!(format!("{:016x}", s.span_id)));
            if let Some(parent) = s.parent_span_id.filter(|&id| id != 0) {
                obj.insert("parentSpanId".into(), json!(format!("{parent:016x}")));
            }
            obj.insert("name".into(), json!(s.name));
            // 2 == SPAN_KIND_SERVER
            obj.insert("kind".into(), json!(2));
            obj.insert(
                "startTimeUnixNano".into(),
                json!(s.start_unix_ns.to_string()),
            );
            obj.insert("endTimeUnixNano".into(), json!(s.end_unix_ns.to_string()));
            obj.insert("attributes".into(), Value::Array(attrs));
            obj.insert("status".into(), Value::Object(status_obj));
            Value::Object(obj)
        })
        .collect();

    let body = json!({
        "resourceSpans": [{
            "resource": {
                "attributes": [
                    attr_str("service.name", service_name),
                    attr_str("service.version", env!("CARGO_PKG_VERSION")),
                ]
            },
            "scopeSpans": [{
                "scope": {
                    "name": "http-reverse-proxy",
                    "version": env!("CARGO_PKG_VERSION"),
                },
                "spans": encoded_spans,
            }]
        }]
    });
    Bytes::from(body.to_string())
}

fn attr_str(key: &str, val: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": val } })
}

fn attr_int(key: &str, val: i64) -> Value {
    json!({ "key": key, "value": { "intValue": val.to_string() } })
}

async fn post_otlp_json(
    endpoint: &str,
    tls: Option<&TlsConnector>,
    payload: Bytes,
) -> Result<(), String> {
    let uri: Uri = endpoint.parse().map_err(|e| format!("invalid uri: {e}"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| "missing authority".to_owned())?;
    let host = authority.host().to_owned();
    let is_https = uri.scheme() == Some(&Scheme::HTTPS);
    let port = authority
        .port_u16()
        .unwrap_or(if is_https { 443 } else { 80 });
    let addr = format!("{host}:{port}");
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/v1/traces")
        .to_owned();

    let stream = time::timeout(Duration::from_secs(5), TcpStream::connect(&addr))
        .await
        .map_err(|_| "connect timeout".to_owned())?
        .map_err(|e| format!("connect error: {e}"))?;
    let _ = stream.set_nodelay(true);

    let req = Request::builder()
        .method(Method::POST)
        .uri(path_and_query)
        .header(HOST, authority.as_str())
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(payload))
        .map_err(|e| format!("request build error: {e}"))?;

    if is_https {
        let connector = tls.ok_or_else(|| "TLS client unavailable".to_owned())?;
        let server_name = rustls_pki_types::ServerName::try_from(host)
            .map_err(|_| "invalid TLS server name".to_owned())?;
        let tls_stream = time::timeout(
            Duration::from_secs(5),
            connector.connect(server_name, stream),
        )
        .await
        .map_err(|_| "TLS handshake timeout".to_owned())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
        send_http1(TokioIo::new(tls_stream), req).await
    } else {
        send_http1(TokioIo::new(stream), req).await
    }
}

async fn send_http1<I>(io: I, req: Request<Full<Bytes>>) -> Result<(), String>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(io)
        .await
        .map_err(|e| format!("HTTP handshake failed: {e}"))?;
    tokio::spawn(async move {
        if let Err(err) = conn.await {
            debug!(error = %err, "OTLP HTTP connection closed");
        }
    });
    let resp = time::timeout(Duration::from_secs(5), sender.send_request(req))
        .await
        .map_err(|_| "OTLP response timeout".to_owned())?
        .map_err(|e| format!("OTLP request failed: {e}"))?;
    let status = resp.status();
    let _ = resp.into_body().collect().await;
    if !status.is_success() {
        return Err(format!("collector returned HTTP {status}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_otlp_json_payload() {
        let span = SpanRecord {
            trace_id: 0x0123456789abcdef0123456789abcdef,
            span_id: 0x1122334455667788,
            parent_span_id: Some(0x8877665544332211),
            name: "POST /pkg.Service/Call".into(),
            start_unix_ns: 1_000_000_000,
            end_unix_ns: 1_005_000_000,
            http_method: "POST".into(),
            http_target: "/pkg.Service/Call".into(),
            http_status: 200,
            route: "grpc".into(),
            upstream: Some("http://127.0.0.1:50051"),
            protocol: "h2",
            cache_status: None,
            grpc_status: Some(14),
            error: None,
        };
        let bytes = encode_otlp_json("http-reverse-proxy", &[span]);
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        let otlp_span = &parsed["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
        assert_eq!(otlp_span["traceId"], "0123456789abcdef0123456789abcdef");
        assert_eq!(otlp_span["spanId"], "1122334455667788");
        assert_eq!(otlp_span["parentSpanId"], "8877665544332211");
        assert_eq!(otlp_span["startTimeUnixNano"], "1000000000");
        // Non-zero grpc_status marks span error status (code = 2)
        assert_eq!(otlp_span["status"]["code"], 2);
    }
}
