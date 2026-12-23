//! Transparent TCP interception (tproxy mode).
//!
//! Listens with `IP_TRANSPARENT` on `tcp_port`; packets redirected by the
//! rule manager arrive with their ORIGINAL destination, recoverable via
//! `getsockname()` on the accepted socket. Each accepted connection is
//! relayed through the configured transport connector, exactly like a
//! socks5 CONNECT would be.

pub mod rules;

use std::os::unix::io::FromRawFd;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
};

use log::{info, warn};
use tokio::{net::TcpListener, spawn};

use crate::{
    connector::{Connector, DirectConnector},
    dns::FakeIpMap,
    proxy::Proxy,
    routing::{Action, Decision, RoutingEngine, Target},
    socks5::proto::Addr,
};

/// Everything the transparent TCP path needs to route a connection.
#[derive(Clone)]
pub struct TproxyRouter {
    /// Fake-token map shared with the DNS interceptor.
    pub fake_map: Arc<FakeIpMap>,
    /// Split-routing rules.
    pub routing: Arc<RoutingEngine>,
    /// Direct-path connector (local resolution, SO_MARK'd sockets).
    pub direct: DirectConnector,
}

impl TproxyRouter {
    fn route_ip_labeled(&self, dst: SocketAddr, label: &str) -> (Addr, Decision) {
        if let Some(domain) = self.fake_map.lookup(dst.ip()) {
            info!("{label}: fake {} -> {domain}", dst.ip());
            let decision = self.routing.decide(Target::Domain(&domain));
            let addr = Addr::DomainName(domain.into_bytes(), dst.port());
            (addr, decision)
        } else {
            let decision = self.routing.decide(Target::Ip(dst.ip()));
            (Addr::SocketAddr(dst), decision)
        }
    }

    /// Resolve an intercepted destination to (final Addr, decision).
    /// Fake tokens map back to their domain before rule evaluation.
    pub fn route(&self, dst: SocketAddr) -> (Addr, Decision) {
        self.route_ip_labeled(dst, "tproxy")
    }

    /// Resolve an inbound `Addr` (SOCKS5 or HTTP proxy) to
    /// `(final Addr, decision)`.
    ///
    /// - `Addr::SocketAddr(dst)` unwraps fake-IP tokens when present,
    ///   otherwise matches IP/CIDR/GeoIP rules.
    /// - `Addr::DomainName(raw, port)` checks whether `raw` is an IP
    ///   literal (e.g. HTTP `CONNECT 192.168.1.1:443` or SOCKS5 ATYP=3
    ///   carrying an IP string) and routes it via the IP path so
    ///   IP/CIDR/GeoIP and fake-IP rules apply; otherwise matches
    ///   domain rules (trimming any trailing FQDN dot for evaluation).
    pub fn route_addr(&self, addr: Addr) -> (Addr, Decision) {
        self.route_addr_labeled(addr, "socks/http")
    }

    pub(crate) fn route_addr_labeled(&self, addr: Addr, label: &str) -> (Addr, Decision) {
        match addr {
            Addr::SocketAddr(dst) => self.route_ip_labeled(dst, label),
            Addr::DomainName(raw, port) => {
                let host = String::from_utf8_lossy(&raw);
                let trimmed = host.trim_end_matches('.');
                let unbracketed = trimmed
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .unwrap_or(trimmed);
                if let Ok(ip) = unbracketed.parse::<IpAddr>() {
                    return self.route_ip_labeled(SocketAddr::new(ip, port), label);
                }
                let decision = self.routing.decide(Target::Domain(trimmed));
                (Addr::DomainName(raw, port), decision)
            }
        }
    }
}

/// Bind the transparent TCP listener using raw libc syscalls (identical
/// to the proven isolation test; avoids socket2 abstraction differences).
/// The socket must exist before the firewall rules are installed.
pub fn bind(port: u16) -> io::Result<TcpListener> {
    const IP_TRANSPARENT: libc::c_int = 19;
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let on: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &on as *const _ as *const libc::c_void,
            4,
        );
        if libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            IP_TRANSPARENT,
            &on as *const _ as *const libc::c_void,
            4,
        ) != 0
        {
            warn!("IP_TRANSPARENT failed: {}", io::Error::last_os_error());
        }
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        addr.sin_family = libc::AF_INET as _;
        addr.sin_port = port.to_be();
        addr.sin_addr = libc::in_addr { s_addr: 0 }; // 0.0.0.0
        if libc::bind(fd, &addr as *const _ as *const libc::sockaddr, 16) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::listen(fd, 1024) != 0 {
            return Err(io::Error::last_os_error());
        }
        libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK);
        let std_listener = std::net::TcpListener::from_raw_fd(fd);
        let listener = TcpListener::from_std(std_listener)?;
        info!("tproxy TCP listener on 0.0.0.0:{port}");
        Ok(listener)
    }
}

/// Serve accepted transparent connections until the listener errors out.
pub async fn serve(
    listener: TcpListener,
    pool: crate::tunnel::ProxyPool,
    router: TproxyRouter,
    bandwidth: usize,
) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                // getsockname on a TPROXY accepted socket = original dst;
                // for REDIRECT'd connections it returns the listener addr,
                // so fall back to SO_ORIGINAL_DST in that case.
                let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
                let dst = match stream.local_addr() {
                    Ok(a) if a.port() != port => a, // TPROXY: getsockname is orig dst
                    Ok(_) => match original_dst(&stream) {
                        Ok(a) => a, // REDIRECT: SO_ORIGINAL_DST
                        Err(err) => {
                            warn!("tproxy accept without dst: {err}");
                            continue;
                        }
                    },
                    Err(err) => {
                        warn!("tproxy accept without local addr: {err}");
                        continue;
                    }
                };
                // Self-destination guard (TCP twin of the UDP drop): a
                // conn whose original dst is THIS listener must never be
                // relayed — the relay would reconnect into the listener.
                // Previously only the port-collision heuristic + the
                // SO_ORIGINAL_DST ENOENT path closed these implicitly;
                // now explicit, and independent of rule ordering
                // (review round 5).
                if dst.port() == port && crate::udp::is_self_destined(&dst, port) {
                    warn!("tproxy: dropped self-destined conn to {dst}");
                    continue;
                }
                configure_accepted_socket(&stream, &router.direct.relay_tuning());
                let pool = pool.clone();
                let router = router.clone();
                log::info!("tproxy accepted conn, original dst {dst}");
                spawn(async move {
                    match relay(stream, dst, pool, router, bandwidth).await {
                        Ok(()) => log::info!("tproxy relay {dst} done"),
                        Err(err) => log::warn!("tproxy relay {dst} error: {err}"),
                    }
                });
            }
            Err(err) => {
                warn!("tproxy accept error: {err}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

/// Uniform remote for the proxy relay: tunnel stream or direct socket.
/// (Unpin when IO is — Proxy requires it.)
pub enum Remote<IO> {
    Tunnel(IO),
    Direct(tokio::net::TcpStream),
}

impl<IO> tokio::io::AsyncRead for Remote<IO>
where
    IO: tokio::io::AsyncRead + Unpin,
{
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            Remote::Tunnel(inner) => std::pin::Pin::new(inner).poll_read(cx, buf),
            Remote::Direct(inner) => std::pin::Pin::new(inner).poll_read(cx, buf),
        }
    }
}

impl<IO> tokio::io::AsyncWrite for Remote<IO>
where
    IO: tokio::io::AsyncWrite + Unpin,
{
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::result::Result<usize, std::io::Error>> {
        match self.get_mut() {
            Remote::Tunnel(inner) => std::pin::Pin::new(inner).poll_write(cx, buf),
            Remote::Direct(inner) => std::pin::Pin::new(inner).poll_write(cx, buf),
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), std::io::Error>> {
        match self.get_mut() {
            Remote::Tunnel(inner) => std::pin::Pin::new(inner).poll_flush(cx),
            Remote::Direct(inner) => std::pin::Pin::new(inner).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::result::Result<(), std::io::Error>> {
        match self.get_mut() {
            Remote::Tunnel(inner) => std::pin::Pin::new(inner).poll_shutdown(cx),
            Remote::Direct(inner) => std::pin::Pin::new(inner).poll_shutdown(cx),
        }
    }
}

pub(crate) fn configure_accepted_socket(
    stream: &tokio::net::TcpStream,
    relay: &crate::config::RelayTuning,
) {
    if let Err(e) = crate::connector::apply_tcp_keepalive(stream, relay) {
        warn!("tproxy: set tcp keepalive failed: {e}");
    }
}

async fn relay(
    client: tokio::net::TcpStream,
    dst: SocketAddr,
    pool: crate::tunnel::ProxyPool,
    router: TproxyRouter,
    bandwidth: usize,
) -> io::Result<()> {
    let relay_tuning = router.direct.relay_tuning();
    let half_close = relay_tuning.half_close_duration();
    let (addr, decision) = router.route(dst);
    let proxy = match decision.action {
        Action::Proxy => {
            log::info!(
                "tproxy relay {dst}: tunnel via {addr:?} ({})",
                decision.server.as_deref().unwrap_or("default")
            );
            let tunnel = pool
                .connect(decision.server.as_deref(), addr, None)
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            Proxy::new(client, Remote::Tunnel(tunnel), bandwidth)
                .with_half_close_timeout(half_close)
                .with_label("tproxy")
        }
        Action::Direct => {
            log::info!("tproxy relay {dst}: direct via {addr:?}");
            let mut direct = router.direct.clone();
            let out = direct
                .connect(addr)
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            let _ = crate::connector::apply_tcp_keepalive(&out, &relay_tuning);
            Proxy::new(client, Remote::Direct(out), bandwidth)
                .with_half_close_timeout(half_close)
                .with_label("tproxy")
        }
    };
    let _ = std::pin::pin!(proxy).await;
    Ok(())
}

// ---------------------------------------------------------------- v6 plane

/// Bind the transparent v6 TCP listener (IPV6_TRANSPARENT; harmless for
/// the REDIRECT path, required if the mangle TPROXY path ever routes
/// here). Returns None on hosts without usable IPv6.
pub fn bind6(port: u16) -> io::Result<TcpListener> {
    const IPV6_TRANSPARENT: libc::c_int = 72;
    unsafe {
        let fd = libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let on: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &on as *const _ as *const libc::c_void,
            4,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            IPV6_TRANSPARENT,
            &on as *const _ as *const libc::c_void,
            4,
        );
        // v6only=0 would also accept v4-mapped conns (already handled by
        // the v4 listener) — keep it v6-only for clean separation.
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            &on as *const _ as *const libc::c_void,
            4,
        );
        let mut addr: libc::sockaddr_in6 = std::mem::zeroed();
        addr.sin6_family = libc::AF_INET6 as _;
        addr.sin6_port = port.to_be();
        if libc::bind(fd, &addr as *const _ as *const libc::sockaddr, 28) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::listen(fd, 1024) != 0 {
            return Err(io::Error::last_os_error());
        }
        let std_listener = std::net::TcpListener::from_raw_fd(fd);
        std_listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(std_listener)?;
        info!("tproxy TCP v6 listener on [::]:{port}");
        Ok(listener)
    }
}

/// Serve v6 transparent connections (REDIRECT path: recover the
/// original destination via IP6T_SO_ORIGINAL_DST).
pub async fn serve6(
    listener: TcpListener,
    pool: crate::tunnel::ProxyPool,
    router: TproxyRouter,
    bandwidth: usize,
) {
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
                let dst = match original_dst6(&stream, port) {
                    Ok(a) => a,
                    Err(err) => {
                        warn!("tproxy6 accept without dst: {err}");
                        continue;
                    }
                };
                // Self-destination guard, v6 twin (see serve()).
                if dst.port() == port && crate::udp::is_self_destined(&dst, port) {
                    warn!("tproxy6: dropped self-destined conn to {dst}");
                    continue;
                }
                configure_accepted_socket(&stream, &router.direct.relay_tuning());
                let pool = pool.clone();
                let router = router.clone();
                log::info!("tproxy6 accepted conn, original dst {dst}");
                spawn(async move {
                    match relay(stream, dst, pool, router, bandwidth).await {
                        Ok(()) => log::info!("tproxy6 relay {dst} done"),
                        Err(err) => log::warn!("tproxy6 relay {dst} error: {err}"),
                    }
                });
            }
            Err(err) => {
                warn!("tproxy6 accept error: {err}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    }
}

/// Original destination of a v6 REDIRECT'd connection
/// (IP6T_SO_ORIGINAL_DST = 80, data = sockaddr_in6).
pub fn original_dst6(stream: &tokio::net::TcpStream, listen_port: u16) -> io::Result<SocketAddr> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    const IP6T_SO_ORIGINAL_DST: libc::c_int = 80;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_IPV6,
            IP6T_SO_ORIGINAL_DST,
            &mut addr as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let ip = std::net::Ipv6Addr::from(addr.sin6_addr.s6_addr);
    let port = u16::from_be(addr.sin6_port);
    // Defensive: REDIRECT makes getsockname ::1; anything sane is fine.
    let _ = listen_port;
    Ok(SocketAddr::new(std::net::IpAddr::V6(ip), port))
}

/// Get the original destination of a REDIRECT'd connection via
/// SO_ORIGINAL_DST (the conntrack entry created by nat REDIRECT).
pub fn original_dst(stream: &tokio::net::TcpStream) -> io::Result<SocketAddr> {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SO_ORIGINAL_DST is Linux-only in libc; the wire value is stable.
    const SO_ORIGINAL_DST: libc::c_int = 80;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_IP,
            SO_ORIGINAL_DST,
            &mut addr as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr))),
        u16::from_be(addr.sin_port),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RelayTuning;
    use crate::connector::read_tcp_keepalive;

    #[tokio::test]
    async fn tproxy_accepted_and_direct_sockets_set_explicit_keepalive() {
        let tuning = RelayTuning {
            half_close_timeout: 45,
            keepalive_idle: 20,
            keepalive_interval: 5,
            keepalive_retries: 4,
        };
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();

        let client_fut = tokio::net::TcpStream::connect(addr);
        let (accepted_res, client_res) = tokio::join!(listener.accept(), client_fut);
        let (accepted, _) = accepted_res.unwrap();
        let _client = client_res.unwrap();

        configure_accepted_socket(&accepted, &tuning);
        assert_eq!(read_tcp_keepalive(&accepted).unwrap(), (true, 20, 5, 4));

        // Remote::Direct socket produced by DirectConnector carries the same options.
        let mut direct = DirectConnector::new(None).with_relay_tuning(tuning);
        let accept_bg = tokio::spawn(async move { listener.accept().await.unwrap() });
        let out = direct.connect(Addr::SocketAddr(addr)).await.unwrap();
        let _srv = accept_bg.await.unwrap();
        assert_eq!(read_tcp_keepalive(&out).unwrap(), (true, 20, 5, 4));
    }

    #[test]
    fn route_addr_handles_domains_ips_ip_literals_and_fakeip() {
        use crate::config::{RoutingRule, RoutingSpec};

        let spec = RoutingSpec {
            default: Some("auto".into()),
            rule: vec![
                RoutingRule {
                    domain_suffix: Some(vec!["polymarket.com".into()]),
                    action: Some("hk".into()),
                    ..Default::default()
                },
                RoutingRule {
                    ip_cidr: Some(vec!["192.168.0.0/16".into(), "fc00::/7".into()]),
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
        let fake_map = Arc::new(FakeIpMap::new());
        let fake_ip = fake_map.assign_v4("api.polymarket.com");
        let router = TproxyRouter {
            fake_map,
            routing: Arc::new(RoutingEngine::from_config(&spec).unwrap()),
            direct: DirectConnector::new(None),
        };

        // Domain suffix -> named target ("hk"), including trailing FQDN dot.
        let (addr, dec) =
            router.route_addr(Addr::DomainName(b"clob.polymarket.com.".to_vec(), 443));
        assert_eq!(dec.action, Action::Proxy);
        assert_eq!(dec.server.as_deref(), Some("hk"));
        assert!(matches!(addr, Addr::DomainName(_, 443)));

        // Unmatched domain -> default group ("auto").
        let (_, dec) = router.route_addr(Addr::DomainName(b"example.org".to_vec(), 443));
        assert_eq!(dec.action, Action::Proxy);
        assert_eq!(dec.server.as_deref(), Some("auto"));

        // IPv4 SocketAddr -> direct via ip_cidr.
        let (_, dec) = router.route_addr(Addr::SocketAddr("192.168.2.10:80".parse().unwrap()));
        assert_eq!(dec, Decision::direct());

        // IPv4 literal carried inside DomainName (e.g. HTTP CONNECT / SOCKS5 ATYP=3) -> IP rule.
        let (addr, dec) = router.route_addr(Addr::DomainName(b"203.0.113.42".to_vec(), 443));
        assert_eq!(dec.action, Action::Proxy);
        assert_eq!(dec.server.as_deref(), Some("hk"));
        assert!(matches!(addr, Addr::SocketAddr(sa) if sa.to_string() == "203.0.113.42:443"));

        // Bracketed IPv6 literal inside DomainName -> IPv6 ip_cidr direct.
        let (addr, dec) = router.route_addr(Addr::DomainName(b"[fd12::1]".to_vec(), 8080));
        assert_eq!(dec, Decision::direct());
        assert!(matches!(addr, Addr::SocketAddr(sa) if sa.port() == 8080));

        // Fake-IP SocketAddr -> unwrapped to domain and matched against domain rule.
        let (addr, dec) =
            router.route_addr(Addr::SocketAddr(SocketAddr::new(IpAddr::V4(fake_ip), 443)));
        assert_eq!(dec.action, Action::Proxy);
        assert_eq!(dec.server.as_deref(), Some("hk"));
        match addr {
            Addr::DomainName(raw, 443) => assert_eq!(raw, b"api.polymarket.com"),
            other => panic!("expected unwrapped domain, got {other:?}"),
        }

        // Fake-IP literal inside DomainName -> also unwrapped and matched.
        let (addr, dec) =
            router.route_addr(Addr::DomainName(fake_ip.to_string().into_bytes(), 8443));
        assert_eq!(dec.action, Action::Proxy);
        assert_eq!(dec.server.as_deref(), Some("hk"));
        match addr {
            Addr::DomainName(raw, 8443) => assert_eq!(raw, b"api.polymarket.com"),
            other => panic!("expected unwrapped domain, got {other:?}"),
        }
    }
}
