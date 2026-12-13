//! Hop-by-hop header removal and forwarding headers.

use http::{
    HeaderMap, HeaderName, HeaderValue,
    header::{CONNECTION, TE, UPGRADE},
};
use smallvec::SmallVec;

pub(crate) static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
pub(crate) static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
pub(crate) static X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
pub(crate) static X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

/// Headers that describe a single connection and must not be forwarded (RFC 9110 section 7.6.1).
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Removes hop-by-hop headers, including every header the `Connection` header nominates.
///
/// `keep_te_trailers` preserves `TE: trailers`, which HTTP/2 allows end to end and gRPC requires.
pub(crate) fn remove_hop_by_hop(headers: &mut HeaderMap, keep_te_trailers: bool) {
    // One pass over the (usually short) header list finds what to drop, instead of a hash lookup
    // per hop-by-hop name on every request and response.
    let mut found: SmallVec<[HeaderName; 4]> = headers
        .keys()
        .filter(|name| HOP_BY_HOP.contains(&name.as_str()))
        .cloned()
        .collect();
    if found.is_empty() {
        return;
    }
    if found.contains(&CONNECTION) {
        found.extend(
            headers
                .get_all(CONNECTION)
                .iter()
                .filter_map(|value| value.to_str().ok())
                .flat_map(|value| value.split(','))
                .filter_map(|token| HeaderName::from_bytes(token.trim().as_bytes()).ok()),
        );
    }
    let te_trailers = keep_te_trailers
        && headers
            .get(TE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("trailers"));
    for name in found {
        headers.remove(name);
    }
    if te_trailers {
        headers.insert(TE, HeaderValue::from_static("trailers"));
    }
}

/// True when the client asked to switch protocols (for example to WebSocket).
pub(crate) fn wants_upgrade(headers: &HeaderMap) -> bool {
    headers.contains_key(UPGRADE)
        && headers
            .get_all(CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
}

/// The `X-Forwarded-For` chain across every header line, joined in order. Front proxies may
/// add their own line rather than appending to the client's.
fn forwarded_chain(headers: &HeaderMap) -> Option<String> {
    let mut chain = String::new();
    for value in headers.get_all(&X_FORWARDED_FOR) {
        let value = value.to_str().ok()?.trim();
        if value.is_empty() {
            continue;
        }
        if !chain.is_empty() {
            chain.push_str(", ");
        }
        chain.push_str(value);
    }
    (!chain.is_empty()).then_some(chain)
}

/// Sets `X-Forwarded-For`. Client-supplied chains are replaced unless the operator trusts the
/// hop in front of this proxy, in which case every line is kept and the peer appended.
pub(crate) fn set_forwarded_for(headers: &mut HeaderMap, peer: &HeaderValue, trust_existing: bool) {
    if trust_existing
        && let Some(chain) = forwarded_chain(headers)
        && let Ok(peer) = peer.to_str()
        && let Ok(value) = HeaderValue::from_str(&format!("{chain}, {peer}"))
    {
        headers.insert(X_FORWARDED_FOR.clone(), value);
        return;
    }
    headers.insert(X_FORWARDED_FOR.clone(), peer.clone());
}

/// Sets `X-Forwarded-Proto` and `X-Forwarded-Host`, keeping trusted values from a front proxy.
pub(crate) fn set_forwarded_proto_host(
    headers: &mut HeaderMap,
    tls: bool,
    original_host: Option<&HeaderValue>,
    trust_existing: bool,
) {
    if !(trust_existing && headers.contains_key(&X_FORWARDED_PROTO)) {
        headers.insert(
            X_FORWARDED_PROTO.clone(),
            HeaderValue::from_static(if tls { "https" } else { "http" }),
        );
    }
    if !(trust_existing && headers.contains_key(&X_FORWARDED_HOST)) {
        match original_host {
            Some(host) => {
                headers.insert(X_FORWARDED_HOST.clone(), host.clone());
            }
            None => {
                headers.remove(&X_FORWARDED_HOST);
            }
        }
    }
}

/// The client address used for rate limiting: the right-most `X-Forwarded-For` entry of the last
/// header line (the one the trusted front proxy wrote) when forwarded headers are trusted, else
/// the TCP peer.
pub(crate) fn client_ip(
    headers: &HeaderMap,
    peer: std::net::IpAddr,
    trust: bool,
) -> std::net::IpAddr {
    if trust
        && let Some(ip) = headers
            .get_all(&X_FORWARDED_FOR)
            .iter()
            .next_back()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.rsplit(',').next())
            .and_then(|last| last.trim().parse().ok())
    {
        return ip;
    }
    peer
}

/// Accepts caller-supplied request ids only when they are short printable tokens.
pub(crate) fn valid_request_id(value: &HeaderValue) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty() && bytes.len() <= 128 && bytes.iter().all(|b| b.is_ascii_graphic())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_by_hop_and_nominated_headers_are_removed() {
        let mut headers = HeaderMap::new();
        for name in HOP_BY_HOP {
            headers.insert(HeaderName::from_static(name), HeaderValue::from_static("v"));
        }
        headers.insert(CONNECTION, HeaderValue::from_static("close, X-Secret-Hop"));
        headers.insert("x-secret-hop", HeaderValue::from_static("drop me"));
        headers.insert("cache-control", HeaderValue::from_static("no-cache"));
        remove_hop_by_hop(&mut headers, false);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["cache-control"], "no-cache");
    }

    #[test]
    fn nominated_headers_are_removed_even_with_only_a_connection_header() {
        let mut headers = HeaderMap::new();
        headers.insert(CONNECTION, HeaderValue::from_static("x-a"));
        headers.insert("x-a", HeaderValue::from_static("1"));
        headers.insert("x-b", HeaderValue::from_static("2"));
        remove_hop_by_hop(&mut headers, false);
        assert_eq!(headers.len(), 1);
        assert!(headers.contains_key("x-b"));
    }

    #[test]
    fn te_trailers_survives_only_when_requested() {
        let mut headers = HeaderMap::new();
        headers.insert(TE, HeaderValue::from_static("trailers"));
        remove_hop_by_hop(&mut headers, true);
        assert_eq!(headers[TE], "trailers");
        remove_hop_by_hop(&mut headers, false);
        assert!(!headers.contains_key(TE));
        headers.insert(TE, HeaderValue::from_static("gzip"));
        remove_hop_by_hop(&mut headers, true);
        assert!(!headers.contains_key(TE));
    }

    #[test]
    fn upgrade_detection_requires_both_headers() {
        let mut headers = HeaderMap::new();
        headers.insert(UPGRADE, HeaderValue::from_static("websocket"));
        assert!(!wants_upgrade(&headers));
        headers.insert(CONNECTION, HeaderValue::from_static("keep-alive, Upgrade"));
        assert!(wants_upgrade(&headers));
    }

    #[test]
    fn forwarded_for_replaces_untrusted_and_appends_trusted_values() {
        let mut headers = HeaderMap::new();
        headers.insert(&X_FORWARDED_FOR, HeaderValue::from_static("spoofed"));
        set_forwarded_for(&mut headers, &HeaderValue::from_static("192.0.2.1"), false);
        assert_eq!(headers[&X_FORWARDED_FOR], "192.0.2.1");
        set_forwarded_for(&mut headers, &HeaderValue::from_static("192.0.2.2"), true);
        assert_eq!(headers[&X_FORWARDED_FOR], "192.0.2.1, 192.0.2.2");
    }

    #[test]
    fn forwarded_proto_and_host_respect_trust() {
        let host = HeaderValue::from_static("shop.example.com");
        let mut headers = HeaderMap::new();
        headers.insert(&X_FORWARDED_PROTO, HeaderValue::from_static("https"));
        headers.insert(&X_FORWARDED_HOST, HeaderValue::from_static("evil"));
        set_forwarded_proto_host(&mut headers, false, Some(&host), false);
        assert_eq!(headers[&X_FORWARDED_PROTO], "http");
        assert_eq!(headers[&X_FORWARDED_HOST], "shop.example.com");
        headers.insert(&X_FORWARDED_PROTO, HeaderValue::from_static("https"));
        set_forwarded_proto_host(&mut headers, false, Some(&host), true);
        assert_eq!(headers[&X_FORWARDED_PROTO], "https");
    }

    #[test]
    fn every_forwarded_for_line_is_kept_when_trusted() {
        let mut headers = HeaderMap::new();
        headers.append(&X_FORWARDED_FOR, HeaderValue::from_static("6.6.6.6"));
        headers.append(&X_FORWARDED_FOR, HeaderValue::from_static("203.0.113.7"));
        let peer = HeaderValue::from_static("10.0.0.9");
        let mut trusted = headers.clone();
        set_forwarded_for(&mut trusted, &peer, true);
        assert_eq!(trusted[&X_FORWARDED_FOR], "6.6.6.6, 203.0.113.7, 10.0.0.9");
        assert_eq!(trusted.get_all(&X_FORWARDED_FOR).iter().count(), 1);
        let ip = client_ip(&headers, "10.0.0.9".parse().unwrap(), true);
        assert_eq!(ip, "203.0.113.7".parse::<std::net::IpAddr>().unwrap());
        set_forwarded_for(&mut headers, &peer, false);
        assert_eq!(headers[&X_FORWARDED_FOR], "10.0.0.9");
    }

    #[test]
    fn client_ip_uses_the_rightmost_trusted_hop() {
        let peer: std::net::IpAddr = "10.0.0.9".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            &X_FORWARDED_FOR,
            HeaderValue::from_static("1.1.1.1, 203.0.113.7"),
        );
        assert_eq!(client_ip(&headers, peer, false), peer);
        assert_eq!(
            client_ip(&headers, peer, true),
            "203.0.113.7".parse::<std::net::IpAddr>().unwrap()
        );
        headers.insert(&X_FORWARDED_FOR, HeaderValue::from_static("garbage"));
        assert_eq!(client_ip(&headers, peer, true), peer);
    }

    #[test]
    fn request_ids_must_be_short_and_printable() {
        assert!(valid_request_id(&HeaderValue::from_static("abc-123")));
        assert!(!valid_request_id(&HeaderValue::from_static("")));
        assert!(!valid_request_id(&HeaderValue::from_static("has space")));
        let long = "x".repeat(129);
        assert!(!valid_request_id(&HeaderValue::from_str(&long).unwrap()));
    }
}
