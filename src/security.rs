//! L7 edge security & header policy primitives:
//! - IP/CIDR allowlist and denylist evaluation (`ipnet`),
//! - Pre-compiled JWT verification (HS*/RS*/ES* via `jsonwebtoken` + `aws-lc-rs`) and
//!   claim-to-header propagation,
//! - CORS preflight handling and response headers,
//! - Request/response header mutation rules (`remove`, `set`, `add`),
//! - Constant-time Bearer token verification for the admin API.

use std::net::IpAddr;

use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Response, StatusCode,
    header::{
        ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS,
        ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS,
        ACCESS_CONTROL_MAX_AGE, ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD,
        AUTHORIZATION, ORIGIN, VARY,
    },
};
use ipnet::IpNet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde_json::{Map, Value};

use crate::{
    body::{ProxyBody, empty},
    config::{CorsSpec, HeaderMutationSpec, JwtAlgorithm, JwtKeySpec, JwtSpec},
    error::{ProxyError, ProxyResult},
};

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

/// Pre-compiled JWT verifier bound to one route.
pub(crate) struct RouteJwtValidator {
    key: DecodingKey,
    validation: Validation,
    claims_to_headers: Vec<(String, HeaderName)>,
}

impl RouteJwtValidator {
    pub fn from_spec(route: &str, spec: &JwtSpec) -> ProxyResult<Self> {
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
        let key = match (&spec.algorithm, &spec.key) {
            (_, JwtKeySpec::Hmac(secret)) => {
                DecodingKey::from_secret(secret.as_bytes()).map_err(invalid)?
            }
            (
                JwtAlgorithm::Rs256 | JwtAlgorithm::Rs384 | JwtAlgorithm::Rs512,
                JwtKeySpec::Pem(pem),
            ) => DecodingKey::from_rsa_pem(pem).map_err(invalid)?,
            (JwtAlgorithm::Es256 | JwtAlgorithm::Es384, JwtKeySpec::Pem(pem)) => {
                DecodingKey::from_ec_pem(pem).map_err(invalid)?
            }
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
            key,
            validation,
            claims_to_headers: spec.claims_to_headers.clone(),
        })
    }

    /// Verifies `Authorization: Bearer <jwt>` and returns mapped request headers on success.
    pub fn authenticate(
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

        let decoded = decode::<Map<String, Value>>(token, &self.key, &self.validation)
            .map_err(|_| "invalid or expired JWT")?;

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

    #[test]
    fn jwt_hs256_validates_and_extracts_claims() {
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
        let validator = RouteJwtValidator::from_spec("api", &spec).unwrap();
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
        let mapped = validator.authenticate(&headers).unwrap();
        assert_eq!(mapped.len(), 2);
        assert_eq!(mapped[0].1, "user-42");
        assert_eq!(mapped[1].1, "admin");

        // Expired / tampered token fails.
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer invalid.jwt.token"),
        );
        assert!(validator.authenticate(&headers).is_err());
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
