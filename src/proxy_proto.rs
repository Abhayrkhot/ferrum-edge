//! HAProxy PROXY protocol v1 (text) and v2 (binary) parser and stream adapter.
//!
//! Runs immediately after `TcpListener::accept()` and before TLS handshake or HTTP parsing when
//! `proxy_protocol = true`, extracting the true downstream client `SocketAddr` while leaving any
//! leftover bytes after the header buffered for the inner protocol parser via [`PrefixedIo`].

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    net::TcpStream,
    time,
};

const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
const MAX_V1_LEN: usize = 107;
const MAX_V2_PAYLOAD: usize = 4096;

/// `AsyncRead + AsyncWrite` stream wrapper yielding buffered prefix bytes before delegating to `S`.
pub(crate) struct PrefixedIo<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedIo<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            if self.pos >= self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Reads and validates a PROXY protocol v1 or v2 header from `stream`.
///
/// For `LOCAL` / `UNKNOWN` headers, keeps `fallback_peer`. Returns the effective peer `SocketAddr`
/// and a [`PrefixedIo`] preserving any pipelined application bytes.
pub(crate) async fn accept(
    mut stream: TcpStream,
    fallback_peer: SocketAddr,
    timeout: Duration,
) -> Result<(SocketAddr, PrefixedIo<TcpStream>), &'static str> {
    time::timeout(timeout, read_header(&mut stream, fallback_peer))
        .await
        .map_err(|_| "proxy protocol read timeout")?
        .map(|(peer, leftover)| (peer, PrefixedIo::new(leftover, stream)))
}

async fn read_header(
    stream: &mut TcpStream,
    fallback_peer: SocketAddr,
) -> Result<(SocketAddr, Vec<u8>), &'static str> {
    let mut buf = Vec::with_capacity(128);
    let mut tmp = [0u8; 256];

    loop {
        if let Some((consumed, peer)) = try_parse_prefix(&buf, fallback_peer)? {
            let leftover = buf[consumed..].to_vec();
            return Ok((peer, leftover));
        }
        if buf.len() >= 16 && !buf.starts_with(&V2_SIGNATURE) && buf.len() > MAX_V1_LEN {
            return Err("proxy protocol v1 header exceeds maximum length");
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|_| "proxy protocol socket read error")?;
        if n == 0 {
            return Err("unexpected EOF while reading proxy protocol header");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 16 + MAX_V2_PAYLOAD {
            return Err("proxy protocol header exceeds buffer bound");
        }
    }
}

/// Attempts to parse either PROXY v2 or PROXY v1 from `buf`.
/// Returns `Ok(None)` when more bytes are needed.
pub(crate) fn try_parse_prefix(
    buf: &[u8],
    fallback_peer: SocketAddr,
) -> Result<Option<(usize, SocketAddr)>, &'static str> {
    if buf.is_empty() {
        return Ok(None);
    }
    if V2_SIGNATURE.starts_with(buf) && buf.len() < V2_SIGNATURE.len() {
        return Ok(None);
    }
    if buf.starts_with(&V2_SIGNATURE) {
        return parse_v2(buf, fallback_peer);
    }
    if buf.len() >= 6 && !buf.starts_with(b"PROXY ") {
        return Err("invalid proxy protocol signature");
    }
    if buf.len() < 6 && !b"PROXY ".starts_with(buf) {
        return Err("invalid proxy protocol signature");
    }
    parse_v1(buf, fallback_peer)
}

fn parse_v1(
    buf: &[u8],
    fallback_peer: SocketAddr,
) -> Result<Option<(usize, SocketAddr)>, &'static str> {
    let search_limit = buf.len().min(MAX_V1_LEN);
    let Some(pos) = buf[..search_limit].windows(2).position(|w| w == b"\r\n") else {
        if buf.len() >= MAX_V1_LEN {
            return Err("proxy protocol v1 header exceeds 107 bytes without CRLF");
        }
        return Ok(None);
    };
    let line = std::str::from_utf8(&buf[..pos])
        .map_err(|_| "proxy protocol v1 header is not valid UTF-8")?;
    let consumed = pos + 2;
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() == 2 && parts[0] == "PROXY" && parts[1] == "UNKNOWN" {
        return Ok(Some((consumed, fallback_peer)));
    }
    if parts.len() != 6 || parts[0] != "PROXY" {
        return Err("malformed proxy protocol v1 line");
    }
    let src_port: u16 = parts[4]
        .parse()
        .map_err(|_| "invalid proxy protocol v1 source port")?;
    let _dst_port: u16 = parts[5]
        .parse()
        .map_err(|_| "invalid proxy protocol v1 destination port")?;
    let peer = match parts[1] {
        "TCP4" => {
            let src: Ipv4Addr = parts[2]
                .parse()
                .map_err(|_| "invalid proxy protocol v1 IPv4 source")?;
            let _dst: Ipv4Addr = parts[3]
                .parse()
                .map_err(|_| "invalid proxy protocol v1 IPv4 destination")?;
            SocketAddr::new(IpAddr::V4(src), src_port)
        }
        "TCP6" => {
            let src: Ipv6Addr = parts[2]
                .parse()
                .map_err(|_| "invalid proxy protocol v1 IPv6 source")?;
            let _dst: Ipv6Addr = parts[3]
                .parse()
                .map_err(|_| "invalid proxy protocol v1 IPv6 destination")?;
            SocketAddr::new(IpAddr::V6(src), src_port)
        }
        _ => return Err("unsupported proxy protocol v1 protocol"),
    };
    Ok(Some((consumed, peer)))
}

fn parse_v2(
    buf: &[u8],
    fallback_peer: SocketAddr,
) -> Result<Option<(usize, SocketAddr)>, &'static str> {
    if buf.len() < 16 {
        return Ok(None);
    }
    let ver_cmd = buf[12];
    let version = ver_cmd >> 4;
    if version != 2 {
        return Err("unsupported proxy protocol v2 version");
    }
    let cmd = ver_cmd & 0x0F;
    let fam_proto = buf[13];
    let family = fam_proto >> 4;
    let len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    if len > MAX_V2_PAYLOAD {
        return Err("proxy protocol v2 payload too large");
    }
    let total = 16 + len;
    if buf.len() < total {
        return Ok(None);
    }
    let payload = &buf[16..total];
    match cmd {
        // LOCAL (health check or proxy-originated): preserve fallback socket address.
        0x0 => Ok(Some((total, fallback_peer))),
        // PROXY: extract proxied client address.
        0x1 => match family {
            // AF_UNSPEC
            0x0 => Ok(Some((total, fallback_peer))),
            // AF_INET (4+4+2+2 = 12 bytes, optional TLVs follow)
            0x1 => {
                if payload.len() < 12 {
                    return Err("truncated proxy protocol v2 IPv4 payload");
                }
                let src = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
                let src_port = u16::from_be_bytes([payload[8], payload[9]]);
                Ok(Some((total, SocketAddr::new(IpAddr::V4(src), src_port))))
            }
            // AF_INET6 (16+16+2+2 = 36 bytes, optional TLVs follow)
            0x2 => {
                if payload.len() < 36 {
                    return Err("truncated proxy protocol v2 IPv6 payload");
                }
                let mut src_bytes = [0u8; 16];
                src_bytes.copy_from_slice(&payload[..16]);
                let src = Ipv6Addr::from(src_bytes);
                let src_port = u16::from_be_bytes([payload[32], payload[33]]);
                Ok(Some((total, SocketAddr::new(IpAddr::V6(src), src_port))))
            }
            // AF_UNIX or unknown: ignore proxied addr and keep fallback
            0x3 => Ok(Some((total, fallback_peer))),
            _ => Err("unsupported proxy protocol v2 address family"),
        },
        _ => Err("unsupported proxy protocol v2 command"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fallback() -> SocketAddr {
        "127.0.0.1:9999".parse().unwrap()
    }

    #[test]
    fn parses_v1_tcp4_and_preserves_leftover_bytes() {
        let data = b"PROXY TCP4 203.0.113.5 10.0.0.2 54321 443\r\nGET / HTTP/1.1\r\n";
        let (consumed, peer) = try_parse_prefix(data, fallback()).unwrap().unwrap();
        assert_eq!(peer, "203.0.113.5:54321".parse().unwrap());
        assert_eq!(&data[consumed..], b"GET / HTTP/1.1\r\n");
    }

    #[test]
    fn parses_v1_tcp6_and_unknown() {
        let v6 = b"PROXY TCP6 2001:db8::1 2001:db8::2 1000 8443\r\n";
        let (_, peer) = try_parse_prefix(v6, fallback()).unwrap().unwrap();
        assert_eq!(peer, "[2001:db8::1]:1000".parse().unwrap());

        let unk = b"PROXY UNKNOWN\r\n";
        let (_, peer) = try_parse_prefix(unk, fallback()).unwrap().unwrap();
        assert_eq!(peer, fallback());
    }

    #[test]
    fn parses_v2_ipv4_and_local_with_tlvs() {
        let mut pkt = Vec::from(V2_SIGNATURE);
        pkt.push(0x21); // v2 + PROXY
        pkt.push(0x11); // AF_INET + STREAM
        pkt.extend_from_slice(&15u16.to_be_bytes()); // 12 addr bytes + 3 byte TLV
        pkt.extend_from_slice(&[198, 51, 100, 42]); // src
        pkt.extend_from_slice(&[10, 0, 0, 1]); // dst
        pkt.extend_from_slice(&4444u16.to_be_bytes()); // src port
        pkt.extend_from_slice(&443u16.to_be_bytes()); // dst port
        pkt.extend_from_slice(&[0x01, 0x00, 0x00]); // trailing TLV
        pkt.extend_from_slice(b"HELLO");

        let (consumed, peer) = try_parse_prefix(&pkt, fallback()).unwrap().unwrap();
        assert_eq!(peer, "198.51.100.42:4444".parse().unwrap());
        assert_eq!(&pkt[consumed..], b"HELLO");

        let mut local = Vec::from(V2_SIGNATURE);
        local.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        let (consumed, peer) = try_parse_prefix(&local, fallback()).unwrap().unwrap();
        assert_eq!(consumed, 16);
        assert_eq!(peer, fallback());
    }

    #[test]
    fn rejects_invalid_headers() {
        assert!(try_parse_prefix(b"GET / HTTP/1.1\r\n", fallback()).is_err());
        assert!(try_parse_prefix(b"PROXY TCP4 bad 1.2.3.4 1 2\r\n", fallback()).is_err());
    }
}
