//! 16-shard byte-bounded HTTP response cache (`GET` / `HEAD`).
//!
//! Operates between the upstream response and downstream compression:
//! - Sits upstream of [`crate::compress`], caching canonical representations so a single entry
//!   can satisfy `zstd`, `br`, `gzip`, and uncompressed clients while still honoring custom `Vary`
//!   headers on lookup.
//! - Parses `Cache-Control` (`no-store`, `private`, `no-cache`, `max-age`, `s-maxage`), `Vary`,
//!   `Set-Cookie`, `ETag`, and `If-None-Match` (`304 Not Modified`).
//! - Uses [`TeeCacheBody`] so `MISS` responses stream straight to the client with zero extra TTFB
//!   latency and commit to the cache once EOF completes within `max_entry_bytes`.

use std::{
    collections::HashMap,
    hash::{Hash, Hasher},
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, ready},
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode,
    header::{
        AGE, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, ETAG, IF_NONE_MATCH, PRAGMA, RANGE,
        SET_COOKIE, VARY,
    },
};
use http_body::{Body, Frame};
use pin_project_lite::pin_project;

use crate::{
    body::{BoxError, ProxyBody, empty, full},
    config::CacheSpec,
    metrics::{CacheOutcome, GlobalMetrics},
};

const SHARDS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct CacheKey {
    pub route: Box<str>,
    pub method: Method,
    pub authority: Box<str>,
    pub path_and_query: Box<str>,
}

impl CacheKey {
    fn shard_index(&self) -> usize {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.hash(&mut h);
        (h.finish() as usize) % SHARDS
    }
}

#[derive(Clone)]
struct CachedVariant {
    vary: Vec<(HeaderName, Option<HeaderValue>)>,
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
    etag: Option<HeaderValue>,
    stored_at: Instant,
    expires_at: Instant,
    size_bytes: usize,
    last_used: u64,
}

#[derive(Default)]
struct Shard {
    entries: HashMap<CacheKey, Vec<CachedVariant>>,
    used_bytes: usize,
}

impl Shard {
    fn purge_expired(&mut self, now: Instant) {
        self.entries.retain(|_, variants| {
            let mut kept_bytes = 0usize;
            let mut removed_bytes = 0usize;
            variants.retain(|v| {
                if v.expires_at > now {
                    kept_bytes += v.size_bytes;
                    true
                } else {
                    removed_bytes += v.size_bytes;
                    false
                }
            });
            self.used_bytes = self.used_bytes.saturating_sub(removed_bytes);
            !variants.is_empty()
        });
    }

    fn evict_lru_one(&mut self, metrics: &GlobalMetrics) -> bool {
        let mut oldest_key: Option<CacheKey> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_seq = u64::MAX;

        for (key, variants) in &self.entries {
            for (idx, variant) in variants.iter().enumerate() {
                if variant.last_used < oldest_seq {
                    oldest_seq = variant.last_used;
                    oldest_key = Some(key.clone());
                    oldest_idx = idx;
                }
            }
        }
        let Some(key) = oldest_key else {
            return false;
        };
        if let Some(variants) = self.entries.get_mut(&key) {
            let evicted = variants.swap_remove(oldest_idx);
            self.used_bytes = self.used_bytes.saturating_sub(evicted.size_bytes);
            metrics.cache_evictions.fetch_add(1, Ordering::Relaxed);
            if variants.is_empty() {
                self.entries.remove(&key);
            }
            true
        } else {
            false
        }
    }

    fn insert(
        &mut self,
        key: CacheKey,
        variant: CachedVariant,
        shard_budget: usize,
        metrics: &GlobalMetrics,
    ) {
        if variant.size_bytes > shard_budget {
            return;
        }
        if let Some(variants) = self.entries.get_mut(&key)
            && let Some(pos) = variants.iter().position(|v| v.vary == variant.vary)
        {
            let prev = variants.swap_remove(pos);
            self.used_bytes = self.used_bytes.saturating_sub(prev.size_bytes);
        }
        while self.used_bytes.saturating_add(variant.size_bytes) > shard_budget {
            if !self.evict_lru_one(metrics) {
                break;
            }
        }
        self.used_bytes = self.used_bytes.saturating_add(variant.size_bytes);
        self.entries.entry(key).or_default().push(variant);
    }
}

pub(crate) struct ResponseCache {
    pub spec: CacheSpec,
    shards: [Mutex<Shard>; SHARDS],
    shard_budget: usize,
    seq: AtomicU64,
    metrics: Arc<GlobalMetrics>,
}

impl ResponseCache {
    pub fn new(spec: CacheSpec, metrics: Arc<GlobalMetrics>) -> Self {
        let shard_budget = (spec.max_bytes / SHARDS).max(spec.max_entry_bytes);
        Self {
            spec,
            shards: std::array::from_fn(|_| Mutex::new(Shard::default())),
            shard_budget,
            seq: AtomicU64::new(1),
            metrics,
        }
    }

    pub fn entry_count(&self) -> usize {
        self.shards
            .iter()
            .map(|s| {
                s.lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .entries
                    .values()
                    .map(Vec::len)
                    .sum::<usize>()
            })
            .sum()
    }

    pub fn used_bytes(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).used_bytes)
            .sum()
    }

    pub fn lookup(&self, key: &CacheKey, req_headers: &HeaderMap) -> Option<Response<ProxyBody>> {
        let now = Instant::now();
        let idx = key.shard_index();
        let mut shard = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        shard.purge_expired(now);

        let variants = shard.entries.get_mut(key)?;
        let matched = variants.iter_mut().find(|v| {
            v.expires_at > now
                && v.vary
                    .iter()
                    .all(|(name, expected)| req_headers.get(name) == expected.as_ref())
        })?;
        matched.last_used = self.seq.fetch_add(1, Ordering::Relaxed);
        let age_secs = now.saturating_duration_since(matched.stored_at).as_secs();

        if let (Some(etag), Some(inm)) = (&matched.etag, req_headers.get(IF_NONE_MATCH))
            && etag_matches(inm, etag)
        {
            self.metrics.cache(CacheOutcome::Revalidated);
            let mut builder = Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(ETAG, etag.clone())
                .header("x-cache", "REVALIDATED");
            if let Ok(age_val) = HeaderValue::from_str(&age_secs.to_string()) {
                builder = builder.header(AGE, age_val);
            }
            if let Some(cc) = matched.headers.get(CACHE_CONTROL) {
                builder = builder.header(CACHE_CONTROL, cc.clone());
            }
            return Some(builder.body(empty()).expect("static 304 response is valid"));
        }

        self.metrics.cache(CacheOutcome::Hit);
        let mut headers = matched.headers.clone();
        if let Ok(age_val) = HeaderValue::from_str(&age_secs.to_string()) {
            headers.insert(AGE, age_val);
        }
        headers.insert("x-cache", HeaderValue::from_static("HIT"));
        let body = if key.method == Method::HEAD {
            empty()
        } else {
            full(matched.body.clone())
        };
        let mut resp = Response::new(body);
        *resp.status_mut() = matched.status;
        *resp.headers_mut() = headers;
        Some(resp)
    }

    pub fn store_bytes(
        &self,
        key: CacheKey,
        status: StatusCode,
        headers: HeaderMap,
        vary: Vec<(HeaderName, Option<HeaderValue>)>,
        ttl: Duration,
        body: Bytes,
    ) {
        if ttl.is_zero() || body.len() > self.spec.max_entry_bytes {
            return;
        }
        let now = Instant::now();
        let etag = headers.get(ETAG).cloned();
        let size_bytes = body.len().saturating_add(256);
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let variant = CachedVariant {
            vary,
            status,
            headers,
            body,
            etag,
            stored_at: now,
            expires_at: now + ttl,
            size_bytes,
            last_used: seq,
        };
        let idx = key.shard_index();
        let mut shard = self.shards[idx].lock().unwrap_or_else(|e| e.into_inner());
        shard.purge_expired(now);
        shard.insert(key, variant, self.shard_budget, &self.metrics);
    }

    pub fn clear(&self) {
        for shard in &self.shards {
            let mut s = shard.lock().unwrap_or_else(|e| e.into_inner());
            s.entries.clear();
            s.used_bytes = 0;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RequestCacheMode {
    Bypass,
    Revalidate,
    Lookup,
}

pub(crate) fn request_cache_mode(method: &Method, headers: &HeaderMap) -> RequestCacheMode {
    if *method != Method::GET && *method != Method::HEAD {
        return RequestCacheMode::Bypass;
    }
    if headers.contains_key(AUTHORIZATION) || headers.contains_key(RANGE) {
        return RequestCacheMode::Bypass;
    }
    let cc = parse_cache_control(headers);
    if cc.no_store {
        return RequestCacheMode::Bypass;
    }
    if cc.no_cache
        || headers
            .get(PRAGMA)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("no-cache"))
    {
        return RequestCacheMode::Revalidate;
    }
    RequestCacheMode::Lookup
}

#[derive(Default, Debug)]
struct CacheControlDirectives {
    no_store: bool,
    no_cache: bool,
    private: bool,
    max_age: Option<u64>,
    s_maxage: Option<u64>,
}

fn parse_cache_control(headers: &HeaderMap) -> CacheControlDirectives {
    let mut out = CacheControlDirectives::default();
    for val in headers.get_all(CACHE_CONTROL) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for part in raw.split(',') {
            let trimmed = part.trim();
            let lower = trimmed.to_ascii_lowercase();
            if lower == "no-store" {
                out.no_store = true;
            } else if lower == "no-cache" {
                out.no_cache = true;
            } else if lower == "private" {
                out.private = true;
            } else if let Some(secs) = lower
                .strip_prefix("max-age=")
                .and_then(|s| s.trim_matches('"').parse::<u64>().ok())
            {
                out.max_age = Some(secs);
            } else if let Some(secs) = lower
                .strip_prefix("s-maxage=")
                .and_then(|s| s.trim_matches('"').parse::<u64>().ok())
            {
                out.s_maxage = Some(secs);
            }
        }
    }
    out
}

pub(crate) struct StorePlan {
    pub key: CacheKey,
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub vary: Vec<(HeaderName, Option<HeaderValue>)>,
    pub ttl: Duration,
}

/// Evaluates whether an upstream response may be stored in cache and prepares its metadata.
pub(crate) fn plan_store(
    key: CacheKey,
    req_headers: &HeaderMap,
    status: StatusCode,
    resp_headers: &HeaderMap,
    default_ttl: Duration,
    max_entry_bytes: usize,
) -> Option<StorePlan> {
    if resp_headers.contains_key(SET_COOKIE) {
        return None;
    }
    if let Some(len) = resp_headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        && len > max_entry_bytes
    {
        return None;
    }
    let cc = parse_cache_control(resp_headers);
    if cc.no_store || cc.private || cc.no_cache {
        return None;
    }
    let explicit_ttl = cc.s_maxage.or(cc.max_age).map(Duration::from_secs);
    let ttl = match explicit_ttl {
        Some(d) if d.is_zero() => return None,
        Some(d) => d,
        None => {
            if !is_cacheable_status(status) || default_ttl.is_zero() {
                return None;
            }
            default_ttl
        }
    };
    if !is_cacheable_status(status) && explicit_ttl.is_none() {
        return None;
    }

    let mut vary = Vec::new();
    for val in resp_headers.get_all(VARY) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let trimmed = item.trim();
            if trimmed == "*" {
                return None;
            }
            if !trimmed.is_empty()
                && let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes())
            {
                let captured = req_headers.get(&name).cloned();
                vary.push((name, captured));
            }
        }
    }

    Some(StorePlan {
        key,
        status,
        headers: resp_headers.clone(),
        vary,
        ttl,
    })
}

fn is_cacheable_status(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        200 | 203 | 204 | 206 | 300 | 301 | 404 | 410
    )
}

fn etag_matches(if_none_match: &HeaderValue, cached_etag: &HeaderValue) -> bool {
    let Ok(inm) = if_none_match.to_str() else {
        return false;
    };
    let Ok(etag) = cached_etag.to_str() else {
        return false;
    };
    let normalized_cached = etag.trim().strip_prefix("W/").unwrap_or(etag.trim());
    inm.split(',').any(|candidate| {
        let c = candidate.trim();
        c == "*" || c.strip_prefix("W/").unwrap_or(c) == normalized_cached
    })
}

pin_project! {
    /// Streams response body frames immediately while teeing up to `max_entry_bytes` into cache.
    pub(crate) struct TeeCacheBody<B> {
        #[pin]
        inner: B,
        cache: Arc<ResponseCache>,
        plan: Option<StorePlan>,
        buf: Option<BytesMut>,
        max_entry_bytes: usize,
        saw_error: bool,
    }
}

impl<B> TeeCacheBody<B> {
    pub fn new(inner: B, cache: Arc<ResponseCache>, plan: StorePlan) -> Self {
        let max_entry_bytes = cache.spec.max_entry_bytes;
        Self {
            inner,
            cache,
            plan: Some(plan),
            buf: Some(BytesMut::new()),
            max_entry_bytes,
            saw_error: false,
        }
    }
}

impl<B> Body for TeeCacheBody<B>
where
    B: Body<Data = Bytes, Error = BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let next = ready!(this.inner.poll_frame(cx));
        match next {
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref()
                    && let Some(buf) = this.buf.as_mut()
                {
                    if buf.len().saturating_add(data.len()) <= *this.max_entry_bytes {
                        buf.extend_from_slice(data);
                    } else {
                        // Too large to cache: release buffer immediately while continuing stream.
                        *this.buf = None;
                        *this.plan = None;
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Some(Err(err)) => {
                *this.saw_error = true;
                *this.buf = None;
                *this.plan = None;
                Poll::Ready(Some(Err(err)))
            }
            None => {
                if !*this.saw_error
                    && let (Some(plan), Some(buf)) = (this.plan.take(), this.buf.take())
                {
                    this.cache.store_bytes(
                        plan.key,
                        plan.status,
                        plan.headers,
                        plan.vary,
                        plan.ttl,
                        buf.freeze(),
                    );
                }
                Poll::Ready(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cache() -> Arc<ResponseCache> {
        Arc::new(ResponseCache::new(
            CacheSpec {
                enabled: true,
                max_bytes: 1024 * 64,
                max_entry_bytes: 4096,
                default_ttl: Duration::from_secs(30),
            },
            Arc::default(),
        ))
    }

    #[test]
    fn caches_respects_cache_control_vary_and_etag() {
        let cache = test_cache();
        let key = CacheKey {
            route: "api".into(),
            method: Method::GET,
            authority: "example.com".into(),
            path_and_query: "/items?p=1".into(),
        };

        let mut req_headers = HeaderMap::new();
        req_headers.insert("accept-language", HeaderValue::from_static("tr"));
        assert!(cache.lookup(&key, &req_headers).is_none());

        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=60"),
        );
        resp_headers.insert(VARY, HeaderValue::from_static("Accept-Language"));
        resp_headers.insert(ETAG, HeaderValue::from_static("\"etag-1\""));

        let plan = plan_store(
            key.clone(),
            &req_headers,
            StatusCode::OK,
            &resp_headers,
            Duration::from_secs(30),
            4096,
        )
        .unwrap();
        cache.store_bytes(
            plan.key,
            plan.status,
            plan.headers,
            plan.vary,
            plan.ttl,
            Bytes::from_static(b"hello cached"),
        );

        // Hit for matching Vary header.
        let hit = cache.lookup(&key, &req_headers).unwrap();
        assert_eq!(hit.status(), StatusCode::OK);
        assert_eq!(hit.headers().get("x-cache").unwrap(), "HIT");

        // Miss for mismatched Vary header.
        let mut other_lang = HeaderMap::new();
        other_lang.insert("accept-language", HeaderValue::from_static("en"));
        assert!(cache.lookup(&key, &other_lang).is_none());

        // Conditional If-None-Match -> 304 Not Modified.
        req_headers.insert(IF_NONE_MATCH, HeaderValue::from_static("\"etag-1\""));
        let reval = cache.lookup(&key, &req_headers).unwrap();
        assert_eq!(reval.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(reval.headers().get("x-cache").unwrap(), "REVALIDATED");

        // Set-Cookie or private prevents caching.
        resp_headers.insert(SET_COOKIE, HeaderValue::from_static("a=b"));
        assert!(
            plan_store(
                key,
                &HeaderMap::new(),
                StatusCode::OK,
                &resp_headers,
                Duration::from_secs(30),
                4096,
            )
            .is_none()
        );
    }
}
