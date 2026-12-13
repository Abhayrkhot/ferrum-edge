//! L7 edge security & header policy primitives:
//! - IP/CIDR allowlist and denylist evaluation (`ipnet`),
//! - Pre-compiled JWT verification (`HS*`/`RS*`/`ES*` via `jsonwebtoken` + `aws-lc-rs`) with
//!   static secrets/PEMs AND dynamic JWKS fetching (`kid`-based rotation, lock-free `ArcSwap`
//!   lookups, singleflight refresh on `kid` miss with 5 s DoS cooldown),
//! - CORS preflight handling and response headers,
//! - Request/response header mutation rules (`remove`, `set`, `add`),
//! - Constant-time Bearer token verification for the admin API.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode, Uri,
    header::{
        ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS,
        ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS,
        ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD,
        AUTHORIZATION, HOST, ORIGIN, VARY,
    },
    uri::Scheme,
};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use ipnet::IpNet;
use jsonwebtoken::{
    Algorithm, DecodingKey, Validation, decode, decode_header,
    jwk::{JwkSet, PublicKeyUse},
};
use serde_json::{Map, Value};
use tokio::{net::TcpStream, sync::watch, task::JoinHandle, time};
use tokio_rustls::TlsConnector;
use tracing::{debug, info, warn};

use crate::{
    body::{ProxyBody, empty},
    config::{CorsSpec, HeaderMutationSpec, JwtAlgorithm, JwtKeySpec, JwtSpec, UpstreamTlsConfig},
    error::{ProxyError, ProxyResult},
    metrics::RouteMetrics,
    runtime::{Route, stopped},
    tls,
};

const JWKS_MISS_COOLDOWN: Duration = Duration::from_secs(5);
const JWKS_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Evaluates deny-first, allow-second IP/CIDR access control.
pub(crate) fn ip_allowed(ip: IpAddr, allow: &[IpNet], deny: &[IpNet]) -> bool {
    if deny.iter().any(|net| net.contains(&ip)) {
        return false;
    }
    if allow.is_empty() {
        return true;
    }
    allow.iter().any(|net| net.contains(&ip))
}

#[derive(Default)]
struct JwksRing {
    by_kid: HashMap<String, DecodingKey>,
    fallback: Option<DecodingKey>,
}

pub(crate) struct JwksProvider {
    pub refresh_interval: Duration,
    url: String,
    tls: Option<Arc<rustls::ClientConfig>>,
    route_metrics: Arc<RouteMetrics>,
    ring: ArcSwap<JwksRing>,
    refresh_lock: tokio::sync::Mutex<()>,
    last_miss_refresh: Mutex<Option<Instant>>,
}

impl JwksProvider {
    fn new(
        url: String,
        refresh_interval: Duration,
        ca_file: Option<&std::path::Path>,
        route_metrics: Arc<RouteMetrics>,
    ) -> ProxyResult<Self> {
        let tls_cfg = ca_file.map(|path| UpstreamTlsConfig {
            ca_file: Some(path.to_path_buf()),
            client_cert_file: None,
            client_key_file: None,
        });
        let client_cfg = if url.to_ascii_lowercase().starts_with("https://") || tls_cfg.is_some() {
            Some(Arc::new(tls::client_config(tls_cfg.as_ref())?))
        } else {
            None
        };
        Ok(Self {
            url,
            refresh_interval,
            tls: client_cfg,
            route_metrics,
            ring: ArcSwap::from_pointee(JwksRing::default()),
            refresh_lock: tokio::sync::Mutex::new(()),
            last_miss_refresh: Mutex::new(None),
        })
    }

    /// Fetches the remote JWKS and swaps the active key ring atomically.
    pub async fn refresh_once(&self) -> Result<usize, String> {
        let _guard = self.refresh_lock.lock().await;
        self.refresh_locked().await
    }

    async fn refresh_locked(&self) -> Result<usize, String> {
        let result = fetch_jwks(&self.url, self.tls.as_ref()).await;
        match result {
            Ok(set) => {
                let mut by_kid = HashMap::new();
                let mut fallback = None;
                for jwk in &set.keys {
                    if jwk.common.public_key_use == Some(PublicKeyUse::Encryption) {
                        continue;
                    }
                    let Ok(key) = DecodingKey::from_jwk(jwk) else {
                        continue;
                    };
                    if fallback.is_none() {
                        fallback = Some(key.clone());
                    }
                    if let Some(kid) = &jwk.common.key_id {
                        by_kid.insert(kid.clone(), key);
                    }
                }
                let count = by_kid.len().max(usize::from(fallback.is_some()));
                if count == 0 {
                    self.route_metrics
                        .jwks_refreshes_failed
                        .fetch_add(1, Ordering::Relaxed);
                    return Err("JWKS response contained no usable verification keys".into());
                }
                self.ring.store(Arc::new(JwksRing { by_kid, fallback }));
                self.route_metrics
                    .jwks_refreshes_ok
                    .fetch_add(1, Ordering::Relaxed);
                Ok(count)
            }
            Err(err) => {
                self.route_metrics
                    .jwks_refreshes_failed
                    .fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
        }
    }

    async fn refresh_on_miss(&self, missing_kid: Option<&str>) -> bool {
        let _guard = self.refresh_lock.lock().await;
        let current = self.ring.load();
        let already_loaded = match missing_kid {
            Some(kid) => current.by_kid.contains_key(kid),
            None => current.fallback.is_some(),
        };
        if already_loaded {
            return true;
        }
        let recent = self
            .last_miss_refresh
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| t.elapsed() < JWKS_MISS_COOLDOWN);
        if recent {
            return false;
        }
        *self
            .last_miss_refresh
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        self.refresh_locked().await.is_ok()
    }
}

enum JwtKeyBackend {
    Static(DecodingKey),
    Jwks(Arc<JwksProvider>),
}

/// Pre-compiled JWT verifier bound to one route.
pub(crate) struct RouteJwtValidator {
    backend: JwtKeyBackend,
    validation: Validation,
    claims_to_headers: Vec<(String, HeaderName)>,
}

impl RouteJwtValidator {
    pub fn from_spec(
        route: &str,
        spec: &JwtSpec,
        route_metrics: Arc<RouteMetrics>,
    ) -> ProxyResult<Self> {
        let alg = match spec.algorithm {
            JwtAlgorithm::Hs256 => Algorithm::HS256,
            JwtAlgorithm::Hs384 => Algorithm::HS384,
            JwtAlgorithm::Hs512 => Algorithm::HS512,
            JwtAlgorithm::Rs256 => Algorithm::RS256,
            JwtAlgorithm::Rs384 => Algorithm::RS384,
            JwtAlgorithm::Rs512 => Algorithm::RS512,
            JwtAlgorithm::Es256 => Algorithm::ES256,
            JwtAlgorithm::Es384 => Algorithm::ES384,
        };
        let invalid = |e: jsonwebtoken::errors::Error| ProxyError::InvalidSecurity {
            context: format!("route {route}.jwt"),
            reason: format!("invalid JWT verification key: {e}"),
        };
        let backend = match (&spec.algorithm, &spec.key) {
            (_, JwtKeySpec::Hmac(secret)) => {
                JwtKeyBackend::Static(DecodingKey::from_secret(secret.as_bytes()).map_err(invalid)?)
            }
            (
                JwtAlgorithm::Rs256 | JwtAlgorithm::Rs384 | JwtAlgorithm::Rs512,
                JwtKeySpec::Pem(pem),
            ) => JwtKeyBackend::Static(DecodingKey::from_rsa_pem(pem).map_err(invalid)?),
            (JwtAlgorithm::Es256 | JwtAlgorithm::Es384, JwtKeySpec::Pem(pem)) => {
                JwtKeyBackend::Static(DecodingKey::from_ec_pem(pem).map_err(invalid)?)
            }
            (
                _,
                JwtKeySpec::Jwks {
                    url,
                    refresh_interval,
                    ca_file,
                },
            ) => JwtKeyBackend::Jwks(Arc::new(JwksProvider::new(
                url.clone(),
                *refresh_interval,
                ca_file.as_deref(),
                route_metrics,
            )?)),
            _ => {
                return Err(ProxyError::InvalidSecurity {
                    context: format!("route {route}.jwt"),
                    reason: "mismatched JWT algorithm and key type".into(),
                });
            }
        };
        let mut validation = Validation::new(alg);
        validation.leeway = spec.leeway_secs;
        validation.validate_exp = true;
        validation.validate_nbf = true;
        if !spec.issuers.is_empty() {
            validation.set_issuer(&spec.issuers);
        }
        if !spec.audiences.is_empty() {
            validation.set_audience(&spec.audiences);
        } else {
            validation.validate_aud = false;
        }
        Ok(Self {
            backend,
            validation,
            claims_to_headers: spec.claims_to_headers.clone(),
        })
    }

    pub fn jwks_provider(&self) -> Option<&Arc<JwksProvider>> {
        match &self.backend {
            JwtKeyBackend::Jwks(provider) => Some(provider),
            JwtKeyBackend::Static(_) => None,
        }
    }

    /// Verifies `Authorization: Bearer <jwt>` and returns mapped request headers on success.
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> Result<Vec<(HeaderName, HeaderValue)>, &'static str> {
        let auth = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or("missing authorization header")?;
        let token = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or("missing bearer token")?;

        let decoded = match &self.backend {
            JwtKeyBackend::Static(key) => {
                decode::<Map<String, Value>>(token, key, &self.validation)
                    .map_err(|_| "invalid or expired JWT")?
            }
            JwtKeyBackend::Jwks(provider) => {
                let header = decode_header(token).map_err(|_| "malformed JWT header")?;
                let kid = header.kid.as_deref();
                let ring = provider.ring.load();
                let key = match kid {
                    Some(k) => ring.by_kid.get(k),
                    None => ring.fallback.as_ref(),
                };
                if let Some(key) = key {
                    decode::<Map<String, Value>>(token, key, &self.validation)
                        .map_err(|_| "invalid or expired JWT")?
                } else {
                    if !provider.refresh_on_miss(kid).await {
                        return Err("unknown JWT signing key");
                    }
                    let refreshed = provider.ring.load();
                    let next_key = match kid {
                        Some(k) => refreshed.by_kid.get(k),
                        None => refreshed.fallback.as_ref(),
                    }
                    .ok_or("unknown JWT signing key")?;
                    decode::<Map<String, Value>>(token, next_key, &self.validation)
                        .map_err(|_| "invalid or expired JWT")?
                }
            }
        };

        let mut injected = Vec::new();
        for (claim, header_name) in &self.claims_to_headers {
            if let Some(value) = decoded.claims.get(claim)
                && let Some(rendered) = claim_to_header_value(value)
            {
                injected.push((header_name.clone(), rendered));
            }
        }
        Ok(injected)
    }
}

pub(crate) fn spawn_jwks_workers(
    routes: &[Arc<Route>],
    stop: watch::Receiver<bool>,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::new();
    for route in routes {
        let Some(provider) = route.jwt.as_ref().and_then(|v| v.jwks_provider()).cloned() else {
            continue;
        };
        let route_name = route.name.clone();
        let mut stop_rx = stop.clone();
        handles.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stopped(&mut stop_rx) => return,
                    _ = time::sleep(provider.refresh_interval) => {}
                }
                if *stop_rx.borrow() {
                    return;
                }
                match provider.refresh_once().await {
                    Ok(keys) => debug!(route = %route_name, keys, "JWKS refreshed"),
                    Err(err) => {
                        warn!(route = %route_name, %err, "JWKS background refresh failed; retaining existing keys")
                    }
                }
            }
        }));
    }
    if !handles.is_empty() {
        info!(
            workers = handles.len(),
            "started background JWKS refreshers"
        );
    }
    handles
}

async fn fetch_jwks(url: &str, tls: Option<&Arc<rustls::ClientConfig>>) -> Result<JwkSet, String> {
    let uri: Uri = url.parse().map_err(|e| format!("invalid jwks_url: {e}"))?;
    let authority = uri
        .authority()
        .ok_or_else(|| "missing authority in jwks_url".to_owned())?;
    let host = authority.host().to_owned();
    let is_https = uri.scheme() == Some(&Scheme::HTTPS);
    let port = authority
        .port_u16()
        .unwrap_or(if is_https { 443 } else { 80 });
    let addr = format!("{host}:{port}");
    let path_and_query = uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/")
        .to_owned();

    let stream = time::timeout(Duration::from_secs(5), TcpStream::connect(&addr))
        .await
        .map_err(|_| "JWKS connect timeout".to_owned())?
        .map_err(|e| format!("JWKS connect error: {e}"))?;
    let _ = stream.set_nodelay(true);

    let req = http::Request::builder()
        .method(Method::GET)
        .uri(path_and_query)
        .header(HOST, authority.as_str())
        .body(Empty::<Bytes>::new())
        .map_err(|e| format!("JWKS request error: {e}"))?;

    let resp = if is_https {
        let tls_cfg = tls.ok_or_else(|| "TLS client config missing".to_owned())?;
        let connector = TlsConnector::from(tls_cfg.clone());
        let server_name = rustls_pki_types::ServerName::try_from(host)
            .map_err(|_| "invalid TLS server name in jwks_url".to_owned())?;
        let tls_stream = time::timeout(
            Duration::from_secs(5),
            connector.connect(server_name, stream),
        )
        .await
        .map_err(|_| "JWKS TLS handshake timeout".to_owned())?
        .map_err(|e| format!("JWKS TLS handshake failed: {e}"))?;
        send_jwks_http1(TokioIo::new(tls_stream), req).await?
    } else {
        send_jwks_http1(TokioIo::new(stream), req).await?
    };
    serde_json::from_slice(&resp).map_err(|e| format!("invalid JWKS JSON payload: {e}"))
}

async fn send_jwks_http1<I>(io: I, req: http::Request<Empty<Bytes>>) -> Result<Bytes, String>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = http1::handshake(io)
        .await
        .map_err(|e| format!("JWKS HTTP handshake failed: {e}"))?;
    tokio::spawn(async move {
        if let Err(err) = conn.await {
            debug!(error = %err, "JWKS HTTP connection closed");
        }
    });
    let resp = time::timeout(Duration::from_secs(5), sender.send_request(req))
        .await
        .map_err(|_| "JWKS HTTP response timeout".to_owned())?
        .map_err(|e| format!("JWKS HTTP request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("JWKS endpoint returned HTTP {}", resp.status()));
    }
    let collected = time::timeout(
        Duration::from_secs(5),
        Limited::new(resp.into_body(), JWKS_MAX_BODY_BYTES).collect(),
    )
    .await
    .map_err(|_| "JWKS body timeout".to_owned())?
    .map_err(|e| format!("JWKS body error or exceeds limit: {e}"))?;
    Ok(collected.to_bytes())
}

fn claim_to_header_value(value: &Value) -> Option<HeaderValue> {
    match value {
        Value::String(s) => HeaderValue::from_str(s).ok(),
        Value::Number(n) => HeaderValue::from_str(&n.to_string()).ok(),
        Value::Bool(b) => Some(HeaderValue::from_static(if *b { "true" } else { "false" })),
        Value::Array(items) => {
            let parts: Vec<String> = items
                .iter()
                .filter_map(|item| match item {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                })
                .collect();
            if parts.is_empty() {
                None
            } else {
                HeaderValue::from_str(&parts.join(",")).ok()
            }
        }
        _ => None,
    }
}

fn origin_matches(spec: &CorsSpec, origin: &str) -> bool {
    spec.allow_any_origin || spec.allow_origins.iter().any(|allowed| allowed == origin)
}

/// Returns `Some(preflight_response)` when the incoming request is a CORS preflight request.
pub(crate) fn handle_cors_preflight(
    spec: &CorsSpec,
    method: &Method,
    req_headers: &HeaderMap,
) -> Option<Response<ProxyBody>> {
    if method != Method::OPTIONS {
        return None;
    }
    let origin = req_headers.get(ORIGIN).and_then(|v| v.to_str().ok())?;
    let _req_method = req_headers.get(ACCESS_CONTROL_REQUEST_METHOD)?;

    let mut resp = Response::builder().status(StatusCode::NO_CONTENT);
    if !origin_matches(spec, origin) {
        return Some(
            Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header(VARY, HeaderValue::from_static("Origin"))
                .body(empty())
                .expect("static CORS response is valid"),
        );
    }

    let allow_origin = if spec.allow_any_origin {
        HeaderValue::from_static("*")
    } else {
        HeaderValue::from_str(origin).unwrap_or_else(|_| HeaderValue::from_static("*"))
    };
    resp = resp
        .header(ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin)
        .header(VARY, HeaderValue::from_static("Origin"));

    let methods_str: Vec<&str> = spec.allow_methods.iter().map(Method::as_str).collect();
    if let Ok(val) = HeaderValue::from_str(&methods_str.join(", ")) {
        resp = resp.header(ACCESS_CONTROL_ALLOW_METHODS, val);
    }

    if !spec.allow_headers.is_empty() {
        let joined: Vec<&str> = spec.allow_headers.iter().map(HeaderName::as_str).collect();
        if let Ok(val) = HeaderValue::from_str(&joined.join(", ")) {
            resp = resp.header(ACCESS_CONTROL_ALLOW_HEADERS, val);
        }
    } else if let Some(requested_headers) = req_headers.get(ACCESS_CONTROL_REQUEST_HEADERS) {
        resp = resp.header(ACCESS_CONTROL_ALLOW_HEADERS, requested_headers.clone());
    }

    if spec.allow_credentials {
        resp = resp.header(
            ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }
    if let Some(max_age) = spec.max_age
        && let Ok(val) = HeaderValue::from_str(&max_age.as_secs().to_string())
    {
        resp = resp.header(ACCESS_CONTROL_MAX_AGE, val);
    }

    Some(resp.body(empty()).expect("static CORS preflight is valid"))
}

/// Applies CORS headers to actual responses when `Origin` matches the route policy.
pub(crate) fn apply_cors_response(
    spec: &CorsSpec,
    request_origin: Option<&str>,
    resp_headers: &mut HeaderMap,
) {
    append_vary(resp_headers, "Origin");
    let Some(origin) = request_origin else {
        return;
    };
    if !origin_matches(spec, origin) {
        return;
    }
    let allow_origin = if spec.allow_any_origin {
        HeaderValue::from_static("*")
    } else if let Ok(val) = HeaderValue::from_str(origin) {
        val
    } else {
        return;
    };
    resp_headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, allow_origin);
    if spec.allow_credentials {
        resp_headers.insert(
            ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }
    if !spec.expose_headers.is_empty() {
        let joined: Vec<&str> = spec.expose_headers.iter().map(HeaderName::as_str).collect();
        if let Ok(val) = HeaderValue::from_str(&joined.join(", ")) {
            resp_headers.insert(ACCESS_CONTROL_EXPOSE_HEADERS, val);
        }
    }
}

pub(crate) fn apply_header_mutations(spec: &HeaderMutationSpec, headers: &mut HeaderMap) {
    for name in &spec.remove {
        headers.remove(name);
    }
    for (name, val) in &spec.set {
        headers.insert(name, val.clone());
    }
    for (name, val) in &spec.add {
        headers.append(name, val.clone());
    }
}

pub(crate) fn append_vary(headers: &mut HeaderMap, token: &str) {
    let already_present = headers.get_all(VARY).iter().any(|existing| {
        existing.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token) || part.trim() == "*")
        })
    });
    if !already_present && let Ok(val) = HeaderValue::from_str(token) {
        headers.append(VARY, val);
    }
}

/// Constant-time slice equality to prevent timing leaks on admin tokens.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn verify_admin_bearer(expected_token: &str, headers: &HeaderMap) -> bool {
    let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(provided) = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .map(str::trim)
    else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected_token.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use serde::Serialize;

    #[test]
    fn ip_acl_denies_before_allow() {
        let allow: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let deny: Vec<IpNet> = vec!["10.0.1.5/32".parse().unwrap()];
        assert!(ip_allowed("10.0.0.42".parse().unwrap(), &allow, &deny));
        assert!(!ip_allowed("10.0.1.5".parse().unwrap(), &allow, &deny));
        assert!(!ip_allowed("192.168.1.1".parse().unwrap(), &allow, &deny));
        assert!(ip_allowed("192.168.1.1".parse().unwrap(), &[], &deny));
    }

    #[derive(Serialize)]
    struct TestClaims {
        sub: String,
        iss: String,
        aud: String,
        role: String,
        exp: usize,
    }

    #[tokio::test]
    async fn jwt_hs256_validates_and_extracts_claims() {
        let spec = JwtSpec {
            algorithm: JwtAlgorithm::Hs256,
            key: JwtKeySpec::Hmac("super-secret-signing-key-12345".into()),
            issuers: vec!["auth.example".into()],
            audiences: vec!["api.example".into()],
            leeway_secs: 60,
            claims_to_headers: vec![
                ("sub".into(), HeaderName::from_static("x-user-id")),
                ("role".into(), HeaderName::from_static("x-user-role")),
            ],
        };
        let validator = RouteJwtValidator::from_spec("api", &spec, Arc::default()).unwrap();
        let token = encode(
            &Header::new(Algorithm::HS256),
            &TestClaims {
                sub: "user-42".into(),
                iss: "auth.example".into(),
                aud: "api.example".into(),
                role: "admin".into(),
                exp: (jsonwebtoken::get_current_timestamp() + 300) as usize,
            },
            &EncodingKey::from_secret(b"super-secret-signing-key-12345").unwrap(),
        )
        .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        let mapped = validator.authenticate(&headers).await.unwrap();
        assert_eq!(mapped.len(), 2);
        assert_eq!(mapped[0].1, "user-42");
        assert_eq!(mapped[1].1, "admin");

        // Expired / tampered token fails.
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer invalid.jwt.token"),
        );
        assert!(validator.authenticate(&headers).await.is_err());
    }

    #[test]
    fn admin_bearer_check_uses_exact_match() {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret123"));
        assert!(verify_admin_bearer("secret123", &h));
        assert!(!verify_admin_bearer("secret124", &h));
        assert!(!verify_admin_bearer("secret12", &h));
    }
}
