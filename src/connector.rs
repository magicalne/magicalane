use std::io;

use futures::future::BoxFuture;
use log::debug;
#[cfg(target_os = "linux")]
use log::warn;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};

use crate::{
    config::RelayTuning,
    quic::{self, stream::QuicStream},
    socks5::proto::Addr,
};

/// SO_MARK value stamped on direct-connector sockets so the mangle
/// chains can exclude our own outbound traffic from re-interception.
pub const SO_MARK_DIRECT: libc::c_int = 0x2A2;

#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
))]
const TCP_KEEPALIVE_IDLE: libc::c_int = libc::TCP_KEEPALIVE;
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos"
)))]
const TCP_KEEPALIVE_IDLE: libc::c_int = libc::TCP_KEEPIDLE;

fn setsockopt_int(
    fd: libc::c_int,
    level: libc::c_int,
    opt: libc::c_int,
    val: libc::c_int,
) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Apply `SO_KEEPALIVE` with explicit idle / interval / probe-count
/// parameters from `[tuning.relay]` (`keepalive_idle == 0` disables it).
///
/// Uses raw `setsockopt` for the same reason as `set_socket_mark`:
/// `socket2` gates `TcpKeepalive::with_retries` behind its `"all"` feature.
pub fn apply_tcp_keepalive<S: std::os::unix::io::AsRawFd>(
    sock: &S,
    relay: &RelayTuning,
) -> io::Result<()> {
    let fd = sock.as_raw_fd();
    if relay.keepalive_idle == 0 {
        return setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 0);
    }
    setsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1)?;
    let idle = relay.keepalive_idle.clamp(1, 32767) as libc::c_int;
    let intvl = relay.keepalive_interval.clamp(1, 32767) as libc::c_int;
    let cnt = relay.keepalive_retries.clamp(1, 127) as libc::c_int;
    setsockopt_int(fd, libc::IPPROTO_TCP, TCP_KEEPALIVE_IDLE, idle)?;
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, intvl)?;
    setsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, cnt)?;
    Ok(())
}

/// Read `(so_keepalive, idle_secs, interval_secs, retries)` back from the kernel.
pub fn read_tcp_keepalive<S: std::os::unix::io::AsRawFd>(
    sock: &S,
) -> io::Result<(bool, u64, u64, u32)> {
    fn getsockopt_int(fd: libc::c_int, level: libc::c_int, opt: libc::c_int) -> io::Result<i32> {
        let mut val: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                level,
                opt,
                &mut val as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(val)
        }
    }
    let fd = sock.as_raw_fd();
    let on = getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE)? != 0;
    let idle = getsockopt_int(fd, libc::IPPROTO_TCP, TCP_KEEPALIVE_IDLE)? as u64;
    let intvl = getsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL)? as u64;
    let cnt = getsockopt_int(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT)? as u32;
    Ok((on, idle, intvl, cnt))
}

pub trait Connector: Clone {
    type Connection: AsyncRead + AsyncWrite + Unpin;

    fn connect(&mut self, a: Addr) -> BoxFuture<'static, io::Result<Self::Connection>>;
}

/// Server-side connector to real destinations. With a resolver, domain
/// destinations resolve through the layered engine (cache -> hosts ->
/// racing `[dns] upstream`); without one, the system resolver is used.
#[derive(Clone, Default)]
pub struct LocalConnector {
    resolver: Option<std::sync::Arc<crate::dns::resolve::Resolver>>,
    relay: RelayTuning,
}

impl LocalConnector {
    pub fn new(resolver: std::sync::Arc<crate::dns::resolve::Resolver>) -> Self {
        Self {
            resolver: Some(resolver),
            relay: RelayTuning::default(),
        }
    }

    pub fn with_relay_tuning(mut self, relay: RelayTuning) -> Self {
        self.relay = relay;
        self
    }
}

/// Bound on the server's connect to a destination, as ONE deadline
/// covering name resolution and every address tried. The kernel's own
/// SYN retry budget is ~2 minutes; a blackholed destination held the
/// relay open — and the client's relay-open handshake with it — for that
/// long, which on the production gateway meant hundreds of minute-long
/// waits an hour. Per-address bounds multiply: a two-address name that
/// blackholes both took 2 x 10 s = the client's whole 20 s window. Ten
/// seconds covers any real connect.
const REMOTE_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "remote connect timeout")
}

/// Resolve `host` (or look it up via the system resolver) before `deadline`.
async fn resolve_before(
    resolver: &Option<std::sync::Arc<crate::dns::resolve::Resolver>>,
    host: &str,
    port: u16,
    deadline: tokio::time::Instant,
) -> io::Result<Vec<std::net::SocketAddr>> {
    let fut = async {
        match resolver {
            Some(r) => r.resolve(host, port).await,
            None => Ok(tokio::net::lookup_host((host, port))
                .await?
                .collect::<Vec<_>>()),
        }
    };
    match tokio::time::timeout_at(deadline, fut).await {
        Ok(r) => r,
        Err(_) => Err(timed_out()),
    }
}

/// Connect to `addr` if `deadline` has not passed yet.
async fn connect_before(
    addr: std::net::SocketAddr,
    deadline: tokio::time::Instant,
) -> io::Result<TcpStream> {
    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
    if left.is_zero() {
        return Err(timed_out());
    }
    match tokio::time::timeout(left, TcpStream::connect(addr)).await {
        Ok(r) => r,
        Err(_) => Err(timed_out()),
    }
}

impl Connector for LocalConnector {
    type Connection = TcpStream;

    fn connect(&mut self, a: Addr) -> BoxFuture<'static, io::Result<Self::Connection>> {
        let resolver = self.resolver.clone();
        let relay = self.relay;
        Box::pin(async move {
            let deadline = tokio::time::Instant::now() + REMOTE_CONNECT_TIMEOUT;
            let stream = match a {
                Addr::SocketAddr(addr) => connect_before(addr, deadline).await?,
                Addr::DomainName(host, port) => {
                    let host = String::from_utf8_lossy(&host).into_owned();
                    let addrs = resolve_before(&resolver, &host, port, deadline).await?;
                    connect_first(&addrs, deadline).await?
                }
            };
            if let Err(e) = apply_tcp_keepalive(&stream, &relay) {
                debug!("local: set tcp keepalive failed: {e}");
            }
            Ok(stream)
        })
    }
}

/// Try addresses in order; first success wins. Shares one deadline, so
/// several dead addresses cannot stack their timeouts.
async fn connect_first(
    addrs: &[std::net::SocketAddr],
    deadline: tokio::time::Instant,
) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses");
    for a in addrs {
        match connect_before(*a, deadline).await {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
        if deadline <= tokio::time::Instant::now() {
            break;
        }
    }
    Err(last)
}

/// Direct-route connector for the split-routing client: resolves the
/// domain LOCALLY (optional explicit resolver; system resolver by
/// default) and connects with a dual-stack socket stamped with
/// SO_MARK_DIRECT so the interception rules let it pass. The local
/// resolution is what gives direct-routed domains their correct
/// in-country CDN affinity.
#[derive(Clone)]
pub struct DirectConnector {
    /// Layered resolver: cache -> /etc/hosts -> racing upstream probes.
    /// Upstream sockets are SO_MARK'd so interception rules pass them.
    resolver: std::sync::Arc<crate::dns::resolve::Resolver>,
    relay: RelayTuning,
}

impl DirectConnector {
    /// `resolver`: configured list (single value or racing list); None
    /// uses every nameserver in /etc/resolv.conf.
    pub fn new(resolver: Option<Vec<std::net::SocketAddr>>) -> Self {
        let list = match resolver {
            Some(l) if !l.is_empty() => l,
            _ => crate::dns::resolve::nameservers(),
        };
        Self {
            resolver: std::sync::Arc::new(crate::dns::resolve::Resolver::new(list, None)),
            relay: RelayTuning::default(),
        }
    }

    pub fn with_relay_tuning(mut self, relay: RelayTuning) -> Self {
        self.relay = relay;
        self
    }

    pub fn relay_tuning(&self) -> RelayTuning {
        self.relay
    }

    pub async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<std::net::SocketAddr>> {
        self.resolver.resolve(host, port).await
    }

    /// Shared layered resolver (used by the fake-IP filter path).
    pub fn resolver(&self) -> std::sync::Arc<crate::dns::resolve::Resolver> {
        self.resolver.clone()
    }
}

/// SO_MARK via raw setsockopt (avoids socket2's "all" feature).
/// Linux-only: the mark exists to bypass our own iptables interception.
#[cfg(target_os = "linux")]
fn set_socket_mark(socket: &socket2::Socket, mark: libc::c_int) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

impl Connector for DirectConnector {
    type Connection = TcpStream;

    fn connect(&mut self, a: Addr) -> BoxFuture<'static, io::Result<Self::Connection>> {
        let resolver = self.resolver.clone();
        let relay = self.relay;
        Box::pin(async move {
            match a {
                Addr::SocketAddr(addr) => connect_marked(&[addr], &relay).await,
                Addr::DomainName(host, port) => {
                    let host = String::from_utf8_lossy(&host).into_owned();
                    let this = DirectConnector { resolver, relay };
                    let addrs = this.resolve(&host, port).await?;
                    if addrs.is_empty() {
                        return Err(io::Error::new(io::ErrorKind::NotFound, "no addresses"));
                    }
                    // Probe results carry port 0; stamp the real target port.
                    let addrs: Vec<_> = addrs
                        .into_iter()
                        .map(|a| std::net::SocketAddr::new(a.ip(), port))
                        .collect();
                    debug!("direct: {host}:{port} -> {addrs:?}");
                    connect_marked(&addrs, &relay).await
                }
            }
        })
    }
}

/// Connect to the first reachable address; socket carries SO_MARK_DIRECT.
async fn connect_marked(
    addrs: &[std::net::SocketAddr],
    relay: &RelayTuning,
) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses to try");
    for addr in addrs {
        match tcp_stream_marked(*addr, relay).await {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// TcpStream::connect equivalent with SO_MARK set before connect(2).
/// Handles the EINPROGRESS dance for non-blocking connects.
async fn tcp_stream_marked(
    addr: std::net::SocketAddr,
    relay: &RelayTuning,
) -> io::Result<TcpStream> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::time::Duration;
    let domain = match addr {
        std::net::SocketAddr::V4(_) => Domain::IPV4,
        std::net::SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(target_os = "linux")]
    if let Err(e) = set_socket_mark(&socket, SO_MARK_DIRECT) {
        warn!("direct: SO_MARK failed (routing may loop): {e}");
    }
    socket.set_nonblocking(true)?;
    apply_tcp_keepalive(&socket, relay)?;
    match socket.connect(&addr.into()) {
        Ok(()) => Ok(TcpStream::from_std(socket.into())?),
        Err(e)
            if e.raw_os_error() == Some(libc::EINPROGRESS)
                || e.kind() == io::ErrorKind::WouldBlock =>
        {
            // EINPROGRESS: wait for the socket to become writable.
            let stream = TcpStream::from_std(socket.into())?;
            let stream = stream;
            tokio::time::timeout(Duration::from_secs(10), stream.writable())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct connect timeout"))??;
            if let Some(err) = stream.take_error()? {
                return Err(err);
            }
            Ok(stream)
        }
        Err(e) => Err(e),
    }
}

/// Marked UDP socket (SO_MARK_DIRECT) for direct-path DNS probes.
pub async fn udp_socket_marked(bind: std::net::SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = match bind {
        std::net::SocketAddr::V4(_) => Domain::IPV4,
        std::net::SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(target_os = "linux")]
    let _ = set_socket_mark(&socket, SO_MARK_DIRECT);
    socket.set_nonblocking(true)?;
    socket.bind(&bind.into())?;
    tokio::net::UdpSocket::from_std(socket.into())
}

#[derive(Clone)]
pub struct QuicConnector {
    quic_client: quic::client::ClientActorHndler,
}

impl QuicConnector {
    pub fn new(quic_client: quic::client::ClientActorHndler) -> Self {
        Self { quic_client }
    }

    pub async fn reset_connection(&self) {
        self.quic_client.reset_connection().await;
    }
}

impl Connector for QuicConnector {
    type Connection = QuicStream;

    fn connect(&mut self, a: Addr) -> BoxFuture<'static, io::Result<Self::Connection>> {
        let client = self.quic_client.clone();
        let stream = client.open_bi(a);
        Box::pin(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn local_and_direct_connectors_set_explicit_keepalive() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                held.push(s);
            }
        });

        // Default tuning on LocalConnector: 60s / 15s / 5.
        let mut local_def = LocalConnector::default();
        let s = local_def.connect(Addr::SocketAddr(addr)).await.unwrap();
        assert_eq!(read_tcp_keepalive(&s).unwrap(), (true, 60, 15, 5));

        // Custom tuning on LocalConnector.
        let custom = RelayTuning {
            half_close_timeout: 30,
            keepalive_idle: 25,
            keepalive_interval: 7,
            keepalive_retries: 3,
        };
        let mut local_custom = LocalConnector::default().with_relay_tuning(custom);
        let s = local_custom.connect(Addr::SocketAddr(addr)).await.unwrap();
        assert_eq!(read_tcp_keepalive(&s).unwrap(), (true, 25, 7, 3));

        // Custom tuning on DirectConnector (Remote::Direct path).
        let mut direct = DirectConnector::new(None).with_relay_tuning(custom);
        let s = direct.connect(Addr::SocketAddr(addr)).await.unwrap();
        assert_eq!(read_tcp_keepalive(&s).unwrap(), (true, 25, 7, 3));

        // Disabled keepalive (keepalive_idle = 0).
        let off = RelayTuning {
            keepalive_idle: 0,
            ..RelayTuning::default()
        };
        let mut local_off = LocalConnector::default().with_relay_tuning(off);
        let s = local_off.connect(Addr::SocketAddr(addr)).await.unwrap();
        assert!(!read_tcp_keepalive(&s).unwrap().0);
    }
}
