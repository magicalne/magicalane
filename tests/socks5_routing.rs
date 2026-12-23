//! End-to-end routing tests for the mixed-port SOCKS5 + HTTP proxy inbound.
//!
//! Spins up real `tcp::listener::Server` tunnel endpoints ("default" and "hk"),
//! a real `ProxyPool` with a fallback group ("auto"), a real `TproxyRouter`
//! (`RoutingEngine` + `FakeIpMap` + `DirectConnector`), and a real
//! `socks5::server::Server` wired with `RoutedConnector`. Verifies that both
//! SOCKS5 TCP `CONNECT` and HTTP proxy (`CONNECT` + absolute-form `GET`) honor
//! `routing.rule` (`direct`, default/group, named server target, IP CIDR,
//! fake-IP unwrapping, and hot reload), and that single-server configs with no
//! `[routing]` section preserve default behavior.

use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use futures::future::BoxFuture;
use lib::{
    config::{GroupSpec, RoutingRule, RoutingSpec},
    connector::{Connector, DirectConnector},
    dns::FakeIpMap,
    routing::RoutingEngine,
    socks5::{proto::Addr, server::Server as SocksServer},
    tcp,
    tproxy::TproxyRouter,
    tunnel::{ProxyPool, RoutedConnector, TunnelConnector},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::{TcpListener, TcpStream},
};

/// Server-side test connector that does not dial the network: returns an
/// in-memory stream whose response identifies which tunnel server handled
/// the connection and what `Addr` it received.
#[derive(Clone)]
struct TagConnector {
    tag: &'static str,
}

fn format_addr(a: &Addr) -> String {
    match a {
        Addr::SocketAddr(sa) => sa.to_string(),
        Addr::DomainName(raw, port) => format!("{}:{port}", String::from_utf8_lossy(raw)),
    }
}

impl Connector for TagConnector {
    type Connection = DuplexStream;

    fn connect(&mut self, a: Addr) -> BoxFuture<'static, io::Result<Self::Connection>> {
        let tag = self.tag;
        let dst = format_addr(&a);
        Box::pin(async move {
            let (client, mut server) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let mut req = [0u8; 256];
                let n = match tokio::time::timeout(Duration::from_secs(5), server.read(&mut req))
                    .await
                {
                    Ok(Ok(n)) => n,
                    _ => return,
                };
                let body = format!("via:{tag}:{dst}");
                let resp = if req[..n].starts_with(b"GET ") {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    body
                };
                let _ = server.write_all(resp.as_bytes()).await;
                let _ = server.shutdown().await;
            });
            Ok(client)
        })
    }
}

/// Spawn a plaintext TCP tunnel server backed by `TagConnector` and return a
/// `TunnelConnector` pointing at it.
async fn spawn_tagged_server(tag: &'static str) -> anyhow::Result<TunnelConnector> {
    let probe = TcpListener::bind(("127.0.0.1", 0)).await?;
    let port = probe.local_addr()?.port();
    drop(probe);

    let srv = tcp::listener::Server::new(
        TagConnector { tag },
        (PathBuf::new(), PathBuf::new()),
        port,
        "pw".into(),
        65536,
        false,
    )?;
    tokio::spawn(srv.run());

    for _ in 0..50 {
        if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let c = tcp::connector::TcpConnector::new("127.0.0.1", port, None, b"pw".to_vec(), false)?;
    Ok(TunnelConnector::Tcp(c))
}

/// Direct loopback responder (bypasses all tunnel servers).
async fn spawn_direct_origin() -> anyhow::Result<SocketAddr> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut req = [0u8; 256];
                let n = match s.read(&mut req).await {
                    Ok(n) => n,
                    Err(_) => return,
                };
                let body = "via:direct";
                let resp = if req[..n].starts_with(b"GET ") {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    body.to_string()
                };
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    Ok(addr)
}

/// Perform a SOCKS5 CONNECT (no auth) and exchange a probe payload.
async fn socks5_probe(socks_addr: SocketAddr, target: &Addr) -> anyhow::Result<String> {
    let mut s = TcpStream::connect(socks_addr).await?;
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await?;
    anyhow::ensure!(method == [0x05, 0x00], "socks5 method failed: {:?}", method);

    let mut req = vec![0x05, 0x01, 0x00];
    target.encode(&mut req);
    s.write_all(&req).await?;

    // Reply header: VER REP RSV ATYP ...
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    anyhow::ensure!(
        hdr[0] == 0x05 && hdr[1] == 0x00,
        "CONNECT failed: {:?}",
        hdr
    );
    match hdr[3] {
        1 => {
            let mut rest = [0u8; 6];
            s.read_exact(&mut rest).await?;
        }
        4 => {
            let mut rest = [0u8; 18];
            s.read_exact(&mut rest).await?;
        }
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            s.read_exact(&mut rest).await?;
        }
        other => anyhow::bail!("unexpected reply atyp {}", other),
    }

    s.write_all(b"probe").await?;
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await?;
    Ok(String::from_utf8_lossy(&resp).into_owned())
}

/// Perform an HTTP CONNECT through the mixed-port listener and exchange a probe.
async fn http_connect_probe(proxy_addr: SocketAddr, authority: &str) -> anyhow::Result<String> {
    let mut s = TcpStream::connect(proxy_addr).await?;
    let head = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    s.write_all(head.as_bytes()).await?;

    let mut resp_head = Vec::new();
    let mut byte = [0u8; 1];
    while !resp_head.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut byte).await?;
        resp_head.push(byte[0]);
    }
    let status = String::from_utf8_lossy(&resp_head);
    anyhow::ensure!(
        status.starts_with("HTTP/1.1 200"),
        "CONNECT rejected: {}",
        status
    );

    s.write_all(b"probe").await?;
    let mut body = Vec::new();
    s.read_to_end(&mut body).await?;
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Perform an absolute-form HTTP GET through the mixed-port listener.
async fn http_get_probe(proxy_addr: SocketAddr, url: &str, host: &str) -> anyhow::Result<String> {
    let mut s = TcpStream::connect(proxy_addr).await?;
    let req = format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await?;
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await?;
    let text = String::from_utf8_lossy(&resp).into_owned();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or(text);
    Ok(body)
}

#[tokio::test]
async fn socks5_and_http_honor_routing_rules() -> anyhow::Result<()> {
    let default_srv = spawn_tagged_server("default").await?;
    let hk_srv = spawn_tagged_server("hk").await?;
    let direct_addr = spawn_direct_origin().await?;

    let groups = vec![GroupSpec {
        name: "auto".into(),
        gtype: "fallback".into(),
        servers: vec!["default".into(), "hk".into()],
        url: None,
        interval: Some(300),
        tolerance: None,
        strategy: None,
    }];
    let pool = ProxyPool::build(
        vec![
            (Arc::from("default"), default_srv),
            (Arc::from("hk"), hk_srv),
        ],
        groups,
        Some("auto"),
        &["hk".into(), "auto".into()],
    )?;

    let routing_spec = RoutingSpec {
        default: Some("auto".into()),
        rule: vec![
            RoutingRule {
                domain_suffix: Some(vec!["polymarket.com".into()]),
                action: Some("hk".into()),
                ..Default::default()
            },
            RoutingRule {
                domain_suffix: Some(vec!["localhost".into()]),
                action: Some("direct".into()),
                ..Default::default()
            },
            RoutingRule {
                ip_cidr: Some(vec!["127.0.0.1/32".into()]),
                action: Some("direct".into()),
                ..Default::default()
            },
            RoutingRule {
                ip_cidr: Some(vec!["203.0.113.0/24".into()]),
                action: Some("hk".into()),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let engine = Arc::new(RoutingEngine::from_config(&routing_spec)?);
    let fake_map = Arc::new(FakeIpMap::new());
    let fake_poly = fake_map.assign_v4("clob.polymarket.com");
    let router = TproxyRouter {
        fake_map,
        routing: engine.clone(),
        direct: DirectConnector::new(None),
    };

    let connector = RoutedConnector::new(pool.clone(), router);
    let mut socks = SocksServer::new(Some(0), None, false, vec![], connector, 65536).await?;
    let socks_addr = socks.local_addr()?;
    tokio::spawn(async move {
        let _ = socks.run().await;
    });

    // 1. SOCKS5 domain matching named server rule ("hk").
    let got = socks5_probe(
        socks_addr,
        &Addr::DomainName(b"api.polymarket.com".to_vec(), 443),
    )
    .await?;
    assert_eq!(got, "via:hk:api.polymarket.com:443");

    // 2. SOCKS5 domain falling through to default group ("auto" -> "default").
    let got = socks5_probe(socks_addr, &Addr::DomainName(b"example.org".to_vec(), 443)).await?;
    assert_eq!(got, "via:default:example.org:443");

    // 3. SOCKS5 IP matching ip_cidr -> named server ("hk").
    let got = socks5_probe(
        socks_addr,
        &Addr::SocketAddr("203.0.113.9:443".parse().unwrap()),
    )
    .await?;
    assert_eq!(got, "via:hk:203.0.113.9:443");

    // 4. SOCKS5 IP matching ip_cidr -> direct (bypasses both tunnels).
    let got = socks5_probe(socks_addr, &Addr::SocketAddr(direct_addr)).await?;
    assert_eq!(got, "via:direct");

    // 5. SOCKS5 domain matching direct rule ("localhost" -> direct).
    let got = socks5_probe(
        socks_addr,
        &Addr::DomainName(b"localhost".to_vec(), direct_addr.port()),
    )
    .await?;
    assert_eq!(got, "via:direct");

    // 6. SOCKS5 fake-IP -> unwrapped to domain, matched against "hk" rule.
    let got = socks5_probe(
        socks_addr,
        &Addr::SocketAddr(SocketAddr::new(IpAddr::V4(fake_poly), 443)),
    )
    .await?;
    assert_eq!(got, "via:hk:clob.polymarket.com:443");

    // 7. HTTP CONNECT: named server ("hk"), default group ("auto"), and direct IP.
    let got = http_connect_probe(socks_addr, "api.polymarket.com:443").await?;
    assert_eq!(got, "via:hk:api.polymarket.com:443");

    let got = http_connect_probe(socks_addr, "example.org:443").await?;
    assert_eq!(got, "via:default:example.org:443");

    let got = http_connect_probe(socks_addr, &direct_addr.to_string()).await?;
    assert_eq!(got, "via:direct");

    // 8. HTTP absolute-form GET: named server ("hk") and direct IP.
    let got = http_get_probe(
        socks_addr,
        "http://api.polymarket.com/status",
        "api.polymarket.com",
    )
    .await?;
    assert_eq!(got, "via:hk:api.polymarket.com:80");

    let got = http_get_probe(
        socks_addr,
        &format!("http://{direct_addr}/status"),
        &direct_addr.to_string(),
    )
    .await?;
    assert_eq!(got, "via:direct");

    // 8b. HTTP origin-form GET with Host:port header (named server + direct IP).
    let got = http_get_probe(socks_addr, "/status", "api.polymarket.com:8080").await?;
    assert_eq!(got, "via:hk:api.polymarket.com:8080");

    let got = http_get_probe(socks_addr, "/status", &direct_addr.to_string()).await?;
    assert_eq!(got, "via:direct");

    // 9. Hot-reload (SIGHUP path): adding a rule takes effect immediately.
    let reloaded = RoutingSpec {
        default: Some("auto".into()),
        rule: vec![RoutingRule {
            domain_suffix: Some(vec!["example.org".into()]),
            action: Some("hk".into()),
            ..Default::default()
        }],
        ..Default::default()
    };
    engine.reload(&reloaded)?;
    let got = socks5_probe(socks_addr, &Addr::DomainName(b"example.org".to_vec(), 443)).await?;
    assert_eq!(got, "via:hk:example.org:443");

    Ok(())
}

#[tokio::test]
async fn socks5_single_server_without_routing_section_stays_compatible() -> anyhow::Result<()> {
    let default_srv = spawn_tagged_server("default").await?;
    let pool = ProxyPool::single(default_srv);
    let router = TproxyRouter {
        fake_map: Arc::new(FakeIpMap::new()),
        routing: Arc::new(RoutingEngine::from_config(&RoutingSpec::default())?),
        direct: DirectConnector::new(None),
    };

    let connector = RoutedConnector::new(pool, router);
    let mut socks = SocksServer::new(Some(0), None, false, vec![], connector, 65536).await?;
    let socks_addr = socks.local_addr()?;
    tokio::spawn(async move {
        let _ = socks.run().await;
    });

    let got = socks5_probe(socks_addr, &Addr::DomainName(b"anything.test".to_vec(), 80)).await?;
    assert_eq!(got, "via:default:anything.test:80");

    let got = http_connect_probe(socks_addr, "198.51.100.7:443").await?;
    assert_eq!(got, "via:default:198.51.100.7:443");

    Ok(())
}
