//! Frame-by-frame streaming HTTP response compression (`gzip`, `br`, `zstd`).
//!
//! Negotiates encoding from `Accept-Encoding` quality weights (`q=`), skips already-encoded,
//! partial (`Content-Range`), streaming event (`text/event-stream`), gRPC, HEAD/204/304, binary
//! media, and small (`< min_bytes`) payloads, adjusts strong `ETag`s to weak per RFC 9110, and
//! appends `Vary: accept-encoding`.

use std::{
    io::Write,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};

use bytes::Bytes;
use http::{
    HeaderMap, HeaderValue, Method, Response, StatusCode,
    header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG},
};
use http_body::{Body, Frame};
use pin_project_lite::pin_project;

use crate::{
    body::{BoxError, ProxyBody},
    config::{CompressionLevel, CompressionSpec},
    metrics::GlobalMetrics,
    security::append_vary,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encoding {
    Zstd = 0,
    Br = 1,
    Gzip = 2,
}

impl Encoding {
    pub const ALL: [(Self, &'static str); 3] =
        [(Self::Zstd, "zstd"), (Self::Br, "br"), (Self::Gzip, "gzip")];

    pub fn header_value(self) -> HeaderValue {
        match self {
            Self::Zstd => HeaderValue::from_static("zstd"),
            Self::Br => HeaderValue::from_static("br"),
            Self::Gzip => HeaderValue::from_static("gzip"),
        }
    }
}

/// Selects the best supported encoding from `Accept-Encoding` quality values.
pub(crate) fn negotiate(headers: &HeaderMap) -> Option<Encoding> {
    let mut zstd_q: Option<f32> = None;
    let mut br_q: Option<f32> = None;
    let mut gzip_q: Option<f32> = None;
    let mut star_q: Option<f32> = None;

    for raw in headers.get_all(http::header::ACCEPT_ENCODING) {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        for item in text.split(',') {
            let mut parts = item.trim().split(';');
            let token = parts.next().unwrap_or("").trim().to_ascii_lowercase();
            if token.is_empty() {
                continue;
            }
            let mut q = 1.0f32;
            for param in parts {
                let param = param.trim();
                if let Some(val) = param
                    .strip_prefix("q=")
                    .or_else(|| param.strip_prefix("Q="))
                {
                    q = val.trim().parse::<f32>().unwrap_or(0.0).clamp(0.0, 1.0);
                }
            }
            match token.as_str() {
                "zstd" => zstd_q = Some(q),
                "br" => br_q = Some(q),
                "gzip" | "x-gzip" => {
                    gzip_q = Some(gzip_q.map_or(q, |prev| prev.max(q)));
                }
                "*" => star_q = Some(q),
                _ => {}
            }
        }
    }

    let wildcard = star_q.unwrap_or(0.0);
    // `max_by` returns the last equal maximum, so list preferred encodings last: zstd > br > gzip.
    let candidates = [
        (Encoding::Gzip, gzip_q.unwrap_or(wildcard)),
        (Encoding::Br, br_q.unwrap_or(wildcard)),
        (Encoding::Zstd, zstd_q.unwrap_or(wildcard)),
    ];
    candidates
        .into_iter()
        .filter(|&(_, q)| q > 0.0)
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(enc, _)| enc)
}

pub(crate) fn should_compress(
    method: &Method,
    status: StatusCode,
    headers: &HeaderMap,
    spec: &CompressionSpec,
) -> bool {
    if !spec.enabled
        || method == Method::HEAD
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
        || status == StatusCode::SWITCHING_PROTOCOLS
    {
        return false;
    }
    if headers.contains_key(CONTENT_RANGE) {
        return false;
    }
    if let Some(ce) = headers.get(CONTENT_ENCODING).and_then(|v| v.to_str().ok())
        && !ce.trim().eq_ignore_ascii_case("identity")
    {
        return false;
    }
    if let Some(len) = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && len < spec.min_bytes
    {
        return false;
    }
    let Some(ct) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let mime = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if mime == "text/event-stream" || mime.starts_with("application/grpc") {
        return false;
    }
    if mime == "image/svg+xml" {
        return true;
    }
    if mime.starts_with("image/")
        || mime.starts_with("video/")
        || mime.starts_with("audio/")
        || matches!(
            mime.as_str(),
            "font/woff"
                | "font/woff2"
                | "application/zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/zstd"
                | "application/x-xz"
                | "application/x-bzip2"
                | "application/pdf"
        )
    {
        return false;
    }
    true
}

/// Wraps `response` in a streaming compressor when eligible and accepted by the client.
pub(crate) fn maybe_compress(
    response: Response<ProxyBody>,
    method: &Method,
    accept_encoding: Option<Encoding>,
    spec: &CompressionSpec,
    metrics: &GlobalMetrics,
) -> Response<ProxyBody> {
    let Some(encoding) = accept_encoding else {
        return response;
    };
    if !should_compress(method, response.status(), response.headers(), spec) {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    parts.headers.remove(CONTENT_LENGTH);
    parts
        .headers
        .insert(CONTENT_ENCODING, encoding.header_value());
    append_vary(&mut parts.headers, "Accept-Encoding");
    if let Some(etag) = parts.headers.get(ETAG).and_then(|v| v.to_str().ok())
        && !etag.starts_with("W/")
        && let Ok(weak) = HeaderValue::from_str(&format!("W/{etag}"))
    {
        parts.headers.insert(ETAG, weak);
    }
    metrics.compressed_responses.inc(encoding as usize);
    let compressed = CompressedBody::new(body, encoding, spec.level);
    Response::from_parts(parts, ProxyBody::new(compressed))
}

#[derive(Clone, Default)]
struct SharedSink(Arc<Mutex<Vec<u8>>>);

impl SharedSink {
    fn take_bytes(&self) -> Bytes {
        let mut guard = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            Bytes::new()
        } else {
            Bytes::from(std::mem::take(&mut *guard))
        }
    }
}

impl Write for SharedSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

enum EncoderKind {
    Gzip(flate2::write::GzEncoder<SharedSink>),
    Brotli(Box<brotli::CompressorWriter<SharedSink>>),
    Zstd(zstd::stream::write::Encoder<'static, SharedSink>),
}

impl EncoderKind {
    fn new(encoding: Encoding, level: CompressionLevel, sink: SharedSink) -> std::io::Result<Self> {
        match encoding {
            Encoding::Gzip => {
                let lvl = match level {
                    CompressionLevel::Fastest => flate2::Compression::fast(),
                    CompressionLevel::Default => flate2::Compression::default(),
                    CompressionLevel::Best => flate2::Compression::best(),
                };
                Ok(Self::Gzip(flate2::write::GzEncoder::new(sink, lvl)))
            }
            Encoding::Br => {
                let quality = match level {
                    CompressionLevel::Fastest => 1,
                    CompressionLevel::Default => 4,
                    CompressionLevel::Best => 6,
                };
                Ok(Self::Brotli(Box::new(brotli::CompressorWriter::new(
                    sink, 4096, quality, 22,
                ))))
            }
            Encoding::Zstd => {
                let lvl = match level {
                    CompressionLevel::Fastest => 1,
                    CompressionLevel::Default => 3,
                    CompressionLevel::Best => 6,
                };
                Ok(Self::Zstd(zstd::stream::write::Encoder::new(sink, lvl)?))
            }
        }
    }

    fn write_and_flush(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Self::Gzip(enc) => {
                enc.write_all(data)?;
                enc.flush()
            }
            Self::Brotli(enc) => {
                enc.write_all(data)?;
                enc.flush()
            }
            Self::Zstd(enc) => {
                enc.write_all(data)?;
                enc.flush()
            }
        }
    }

    fn finish(self) -> std::io::Result<()> {
        match self {
            Self::Gzip(enc) => {
                enc.finish()?;
                Ok(())
            }
            Self::Brotli(mut enc) => {
                enc.flush()?;
                Ok(())
            }
            Self::Zstd(enc) => {
                enc.finish()?;
                Ok(())
            }
        }
    }
}

pin_project! {
    /// Compresses each incoming `Frame::data` frame incrementally while forwarding trailers.
    pub(crate) struct CompressedBody<B> {
        #[pin]
        inner: B,
        sink: SharedSink,
        encoder: Option<EncoderKind>,
        pending_trailers: Option<HeaderMap>,
        finished: bool,
    }
}

impl<B> CompressedBody<B> {
    fn new(inner: B, encoding: Encoding, level: CompressionLevel) -> Self {
        let sink = SharedSink::default();
        let encoder = EncoderKind::new(encoding, level, sink.clone()).ok();
        Self {
            inner,
            sink,
            encoder,
            pending_trailers: None,
            finished: false,
        }
    }
}

impl<B> Body for CompressedBody<B>
where
    B: Body<Data = Bytes, Error = BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let mut this = self.as_mut().project();
        if *this.finished {
            if let Some(trailers) = this.pending_trailers.take() {
                return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
            }
            return Poll::Ready(None);
        }

        loop {
            let buffered = this.sink.take_bytes();
            if !buffered.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(buffered))));
            }

            match ready!(this.inner.as_mut().poll_frame(cx)) {
                Some(Ok(frame)) => {
                    if frame.is_data() {
                        let data = frame.into_data().unwrap_or_default();
                        if let Some(enc) = this.encoder.as_mut()
                            && let Err(err) = enc.write_and_flush(&data)
                        {
                            return Poll::Ready(Some(Err(Box::new(err))));
                        }
                        let out = this.sink.take_bytes();
                        if !out.is_empty() {
                            return Poll::Ready(Some(Ok(Frame::data(out))));
                        }
                        // Encoder buffered this small chunk internally; keep polling inner body.
                    } else if let Ok(trailers) = frame.into_trailers() {
                        *this.pending_trailers = Some(trailers);
                        *this.finished = true;
                        if let Some(enc) = this.encoder.take()
                            && let Err(err) = enc.finish()
                        {
                            return Poll::Ready(Some(Err(Box::new(err))));
                        }
                        let out = this.sink.take_bytes();
                        if !out.is_empty() {
                            return Poll::Ready(Some(Ok(Frame::data(out))));
                        }
                        if let Some(tr) = this.pending_trailers.take() {
                            return Poll::Ready(Some(Ok(Frame::trailers(tr))));
                        }
                        return Poll::Ready(None);
                    }
                }
                Some(Err(err)) => return Poll::Ready(Some(Err(err))),
                None => {
                    *this.finished = true;
                    if let Some(enc) = this.encoder.take()
                        && let Err(err) = enc.finish()
                    {
                        return Poll::Ready(Some(Err(Box::new(err))));
                    }
                    let out = this.sink.take_bytes();
                    if !out.is_empty() {
                        return Poll::Ready(Some(Ok(Frame::data(out))));
                    }
                    if let Some(tr) = this.pending_trailers.take() {
                        return Poll::Ready(Some(Ok(Frame::trailers(tr))));
                    }
                    return Poll::Ready(None);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::body::full;
    use http_body_util::BodyExt;
    use std::io::Read;

    #[test]
    fn negotiates_accept_encoding_q_weights() {
        let mut h = HeaderMap::new();
        h.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0.8, br;q=0.9, zstd;q=0"),
        );
        assert_eq!(negotiate(&h), Some(Encoding::Br));

        h.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, br, zstd"),
        );
        assert_eq!(negotiate(&h), Some(Encoding::Zstd));

        h.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("*;q=0.5, zstd;q=0, br;q=0"),
        );
        assert_eq!(negotiate(&h), Some(Encoding::Gzip));
    }

    #[tokio::test]
    async fn streams_and_decompresses_gzip_br_and_zstd() {
        let payload = "ferrum-edge-compression-payload-".repeat(64);
        let spec = CompressionSpec {
            enabled: true,
            min_bytes: 64,
            level: CompressionLevel::Default,
        };
        let metrics = GlobalMetrics::default();

        for encoding in [Encoding::Gzip, Encoding::Br, Encoding::Zstd] {
            let mut resp = Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/plain")
                .header(ETAG, "\"v1\"")
                .body(full(payload.clone()))
                .unwrap();
            resp = maybe_compress(resp, &Method::GET, Some(encoding), &spec, &metrics);
            assert_eq!(resp.headers().get(ETAG).unwrap(), "W/\"v1\"");
            let wire = resp.into_body().collect().await.unwrap().to_bytes();

            let mut decoded = String::new();
            match encoding {
                Encoding::Gzip => {
                    flate2::read::GzDecoder::new(&wire[..])
                        .read_to_string(&mut decoded)
                        .unwrap();
                }
                Encoding::Br => {
                    brotli::Decompressor::new(&wire[..], 4096)
                        .read_to_string(&mut decoded)
                        .unwrap();
                }
                Encoding::Zstd => {
                    zstd::stream::read::Decoder::new(&wire[..])
                        .unwrap()
                        .read_to_string(&mut decoded)
                        .unwrap();
                }
            }
            assert_eq!(decoded, payload);
        }
    }
}
