//! HTTP proxy inbound (mixed-port companion to SOCKS5).
//!
//! Handles `CONNECT host:port` (tunnel, then bidirectional relay) and
//! absolute-form requests (`GET http://host/path ...`) — the head is
//! forwarded verbatim upstream and the rest of the exchange streams
//! through untouched.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use bytes::BytesMut;
use log::{debug, warn};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

use crate::{
    connector::Connector,
    io_util::{ct_eq, starts_with_ignore_ascii_case},
    proxy::{Proxy, RelayRole},
    socks5::proto::Addr,
};

const MAX_HEAD: usize = 16 * 1024;

/// Serve one HTTP-proxy connection to completion. `users`: when
/// non-empty, Proxy-Authorization (Basic) is required.
pub async fn handle<C>(
    stream: TcpStream,
    connector: C,
    users: Arc<[(String, String)]>,
    bandwidth: usize,
) -> io::Result<()>
where
    C: Connector + 'static,
{
    handle_with_timeout(
        stream,
        connector,
        users,
        bandwidth,
        crate::config::RelayTuning::default().half_close_duration(),
    )
    .await
}

pub async fn handle_with_timeout<C>(
    mut stream: TcpStream,
    connector: C,
    users: Arc<[(String, String)]>,
    bandwidth: usize,
    half_close_timeout: Option<std::time::Duration>,
) -> io::Result<()>
where
    C: Connector + 'static,
{
    let mut buf = BytesMut::with_capacity(2048);
    let mut scan_from = 0usize;
    let head_end = loop {
        let n = stream.read_buf(&mut buf).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "client closed",
            ));
        }
        if let Some(pos) = buf[scan_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            break scan_from + pos + 4;
        }
        if buf.len() > MAX_HEAD {
            break buf.len();
        }
        scan_from = buf.len().saturating_sub(3);
    };
    let head = buf.split_to(head_end).freeze();
    let trailing = buf;
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.is_empty() || target.is_empty() {
        write_simple(&mut stream, 400, "Bad Request").await?;
        return Ok(());
    }

    // RFC 7235 Basic auth (base64 user:pass) when users are configured.
    if !users.is_empty() {
        let ok = text
            .lines()
            .find(|l| starts_with_ignore_ascii_case(l, "proxy-authorization:"))
            .and_then(|l| l.split_once(' '))
            .map(|(_, v)| {
                let mut it = v.trim().splitn(2, ' ');
                let (scheme, b64) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
                if !scheme.eq_ignore_ascii_case("basic") {
                    return false;
                }
                use base64::Engine as _;
                let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
                else {
                    return false;
                };
                let Some(colon) = decoded.iter().position(|&b| b == b':') else {
                    return false;
                };
                let (u, p) = (&decoded[..colon], &decoded[colon + 1..]);
                users
                    .iter()
                    .any(|(uu, pp)| ct_eq(u, uu.as_bytes()) && ct_eq(p, pp.as_bytes()))
            })
            .unwrap_or(false);
        if !ok {
            stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"magicalane\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            stream.flush().await?;
            return Ok(());
        }
    }

    if method == "CONNECT" {
        let addr = match parse_host_port(target, 443) {
            Some((host, port)) => host_to_addr(host, port),
            None => {
                write_simple(&mut stream, 400, "Bad Request").await?;
                return Ok(());
            }
        };
        debug!("httpin: CONNECT {addr:?}");
        let mut remote = match connector.connect(addr.clone()).await {
            Ok(r) => r,
            Err(e) => {
                debug!("httpin: connect {addr:?} failed: {e}");
                write_simple(&mut stream, 502, "Bad Gateway").await?;
                return Ok(());
            }
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        stream.flush().await?;
        if !trailing.is_empty() {
            remote.write_all(&trailing).await?;
            remote.flush().await?;
        }
        let proxy = Proxy::new(stream, remote, bandwidth)
            .with_half_close_timeout(half_close_timeout)
            .with_role(RelayRole::HttpIn);
        let _ = std::pin::pin!(proxy).await;
        return Ok(());
    }

    // Absolute-form: http://host[:port]/path
    let (host, port) = match target.split_once("://") {
        Some((_, rest)) => {
            let authority = rest.split('/').next().unwrap_or("");
            let default = if target.starts_with("https://") {
                443
            } else {
                80
            };
            match parse_host_port(authority, default) {
                Some((h, p)) => (h, p),
                None => {
                    write_simple(&mut stream, 400, "Bad Request").await?;
                    return Ok(());
                }
            }
        }
        None => {
            let host_header = text
                .lines()
                .find(|l| starts_with_ignore_ascii_case(l, "host:"))
                .and_then(|l| l.split_once(':'))
                .map(|(_, v)| v.trim().to_string());
            match host_header.as_deref().and_then(|h| parse_host_port(h, 80)) {
                Some((h, p)) => (h, p),
                None => {
                    write_simple(&mut stream, 400, "Bad Request").await?;
                    return Ok(());
                }
            }
        }
    };
    let addr = host_to_addr(host, port);
    debug!("httpin: {method} -> {addr:?}");
    let mut remote = match connector.connect(addr).await {
        Ok(r) => r,
        Err(e) => {
            warn!("httpin: upstream connect failed: {e}");
            write_simple(&mut stream, 502, "Bad Gateway").await?;
            return Ok(());
        }
    };
    let path = match target.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        },
        None => target,
    };
    let version = parts.next().unwrap_or("HTTP/1.1");
    let mut out = Vec::with_capacity(head.len() + trailing.len() + 16);
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(path.as_bytes());
    out.push(b' ');
    out.extend_from_slice(version.as_bytes());
    out.extend_from_slice(b"\r\n");
    if let Some(pos) = head.iter().position(|&b| b == b'\n') {
        out.extend_from_slice(&head[pos + 1..]);
    }
    if !trailing.is_empty() {
        out.extend_from_slice(&trailing);
    }
    remote.write_all(&out).await?;
    remote.flush().await?;
    let proxy = Proxy::new(stream, remote, bandwidth)
        .with_half_close_timeout(half_close_timeout)
        .with_role(RelayRole::HttpIn);
    let _ = std::pin::pin!(proxy).await;
    Ok(())
}

fn host_to_addr(host: String, port: u16) -> Addr {
    if let Ok(ip) = host.parse::<IpAddr>() {
        Addr::SocketAddr(SocketAddr::new(ip, port))
    } else {
        Addr::DomainName(host.into_bytes(), port)
    }
}

fn parse_host_port(s: &str, default_port: u16) -> Option<(String, u16)> {
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let (host, port) = rest.split_once(']')?;
        let port = match port.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None => default_port,
        };
        return Some((host.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && !p.is_empty() => {
            let port = p.parse().ok()?;
            Some((h.to_string(), port))
        }
        _ => Some((s.to_string(), default_port)),
    }
}

async fn write_simple(stream: &mut TcpStream, code: u16, reason: &str) -> io::Result<()> {
    let body = format!("{code} {reason}\n");
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_host_port_forms() {
        assert_eq!(
            parse_host_port("example.com:8080", 80),
            Some(("example.com".into(), 8080))
        );
        assert_eq!(
            parse_host_port("example.com", 80),
            Some(("example.com".into(), 80))
        );
        assert_eq!(
            parse_host_port("[2001:db8::1]:443", 80),
            Some(("2001:db8::1".into(), 443))
        );
        assert_eq!(
            parse_host_port("[2001:db8::2]", 80),
            Some(("2001:db8::2".into(), 80))
        );
        assert_eq!(parse_host_port("", 80), None);
        assert_eq!(parse_host_port("host:notaport", 80), None);
    }

    #[test]
    fn host_to_addr_distinguishes_ip_literals_from_domains() {
        assert!(matches!(
            host_to_addr("192.168.1.5".into(), 443),
            Addr::SocketAddr(sa) if sa.to_string() == "192.168.1.5:443"
        ));
        assert!(matches!(
            host_to_addr("2001:db8::1".into(), 8443),
            Addr::SocketAddr(sa) if sa.to_string() == "[2001:db8::1]:8443"
        ));
        assert!(matches!(
            host_to_addr("polymarket.com".into(), 443),
            Addr::DomainName(ref d, 443) if d == b"polymarket.com"
        ));
    }
}
