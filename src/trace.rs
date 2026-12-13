//! W3C Trace Context (`traceparent`) propagation.
//!
//! The proxy joins an incoming trace when the caller sent a valid `traceparent`, otherwise it
//! starts a new one. Either way it forwards a `traceparent` whose parent is the proxy's own span,
//! so upstream spans nest under the proxy hop. `tracestate` is forwarded untouched. The trace and
//! span ids are written to the access log, which makes every request findable from a trace.

use http::{HeaderMap, HeaderValue};

pub(crate) const TRACEPARENT: &str = "traceparent";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TraceContext {
    pub trace_id: u128,
    /// The caller's span, if the request arrived with a valid `traceparent`.
    pub parent_id: Option<u64>,
    /// The proxy's span for this hop.
    pub span_id: u64,
    pub flags: u8,
}

impl TraceContext {
    pub fn from_headers(headers: &HeaderMap) -> Self {
        let incoming = headers
            .get(TRACEPARENT)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_traceparent);
        match incoming {
            Some((trace_id, parent_id, flags)) => Self {
                trace_id,
                parent_id: Some(parent_id),
                span_id: nonzero_u64(),
                flags,
            },
            None => Self {
                trace_id: nonzero_u128(),
                parent_id: None,
                span_id: nonzero_u64(),
                flags: 0x01,
            },
        }
    }

    #[cfg(test)]
    pub fn trace_id_hex(&self) -> String {
        format!("{:032x}", self.trace_id)
    }

    #[cfg(test)]
    pub fn span_id_hex(&self) -> String {
        format!("{:016x}", self.span_id)
    }

    /// The `traceparent` to send upstream: same trace, the proxy's span as parent.
    pub fn header_value(&self) -> HeaderValue {
        let mut value = *b"00-00000000000000000000000000000000-0000000000000000-00";
        write_hex(&mut value[3..35], self.trace_id);
        write_hex(&mut value[36..52], u128::from(self.span_id));
        write_hex(&mut value[53..55], u128::from(self.flags));
        HeaderValue::from_bytes(&value).expect("hex digits and dashes are valid header bytes")
    }

    /// The trace id as a request id, for requests that arrive without one.
    pub fn request_id(&self) -> HeaderValue {
        let mut value = [0u8; 32];
        write_hex(&mut value, self.trace_id);
        HeaderValue::from_bytes(&value).expect("hex digits are valid header bytes")
    }
}

/// Writes the low `4 * out.len()` bits of `value` as lowercase hex, most significant first.
fn write_hex(out: &mut [u8], mut value: u128) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for byte in out.iter_mut().rev() {
        *byte = DIGITS[(value & 0xf) as usize];
        value >>= 4;
    }
}

fn nonzero_u128() -> u128 {
    loop {
        let id = fastrand::u128(..);
        if id != 0 {
            return id;
        }
    }
}

fn nonzero_u64() -> u64 {
    loop {
        let id = fastrand::u64(..);
        if id != 0 {
            return id;
        }
    }
}

/// Parses a `traceparent` per the W3C spec, including the forward-compatibility rule that a
/// higher version may append fields after the flags.
pub(crate) fn parse_traceparent(value: &str) -> Option<(u128, u64, u8)> {
    let value = value.trim();
    let bytes = value.as_bytes();
    if bytes.len() < 55 {
        return None;
    }
    let version = u8::from_str_radix(value.get(0..2)?, 16).ok()?;
    if version == 0xff || !is_lower_hex(&bytes[0..2]) {
        return None;
    }
    if version == 0 && bytes.len() != 55 {
        return None;
    }
    if bytes.len() > 55 && bytes[55] != b'-' {
        return None;
    }
    if bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
        return None;
    }
    let (trace, parent, flags) = (&bytes[3..35], &bytes[36..52], &bytes[53..55]);
    if !is_lower_hex(trace) || !is_lower_hex(parent) || !is_lower_hex(flags) {
        return None;
    }
    let trace_id = u128::from_str_radix(&value[3..35], 16).ok()?;
    let parent_id = u64::from_str_radix(&value[36..52], 16).ok()?;
    let flags = u8::from_str_radix(&value[53..55], 16).ok()?;
    if trace_id == 0 || parent_id == 0 {
        return None;
    }
    Some((trace_id, parent_id, flags))
}

fn is_lower_hex(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";

    #[test]
    fn parses_the_spec_example() {
        let (trace, parent, flags) = parse_traceparent(VALID).unwrap();
        assert_eq!(trace, 0x4bf92f3577b34da6a3ce929d0e0e4736);
        assert_eq!(parent, 0x00f067aa0ba902b7);
        assert_eq!(flags, 1);
    }

    #[test]
    fn rejects_malformed_values() {
        for bad in [
            "",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            "00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01",
        ] {
            assert!(parse_traceparent(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn accepts_future_versions_with_extra_fields() {
        let future = "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-whatever";
        assert!(parse_traceparent(future).is_some());
    }

    #[test]
    fn joins_an_incoming_trace_with_a_new_span() {
        let mut headers = HeaderMap::new();
        headers.insert(TRACEPARENT, HeaderValue::from_static(VALID));
        let ctx = TraceContext::from_headers(&headers);
        assert_eq!(ctx.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(ctx.parent_id, Some(0x00f067aa0ba902b7));
        assert_ne!(ctx.span_id, 0x00f067aa0ba902b7);
        let forwarded = ctx.header_value();
        let (trace, parent, flags) = parse_traceparent(forwarded.to_str().unwrap()).unwrap();
        assert_eq!(trace, ctx.trace_id);
        assert_eq!(parent, ctx.span_id);
        assert_eq!(flags, 1);
    }

    #[test]
    fn starts_a_sampled_trace_when_none_arrives() {
        let ctx = TraceContext::from_headers(&HeaderMap::new());
        assert!(ctx.parent_id.is_none());
        assert_ne!(ctx.trace_id, 0);
        assert_eq!(ctx.flags, 1);
        assert_eq!(ctx.trace_id_hex().len(), 32);
        assert_eq!(ctx.span_id_hex().len(), 16);
        assert_eq!(ctx.request_id().to_str().unwrap(), ctx.trace_id_hex());
    }

    #[test]
    fn hex_encoding_matches_the_formatter() {
        for _ in 0..1_000 {
            let ctx = TraceContext::from_headers(&HeaderMap::new());
            let expected = format!(
                "00-{:032x}-{:016x}-{:02x}",
                ctx.trace_id, ctx.span_id, ctx.flags
            );
            assert_eq!(ctx.header_value().to_str().unwrap(), expected);
        }
    }
}
