//! DNS module: interception + relay through the tunnel.
//!
//! Client side: a transparent UDP listener on `dns_port`; udp/53 packets
//! redirected by the rule manager land here. Each query is carried to the
//! server over a short-lived tunnel stream, resolved server-side against
//! the server's configured upstream, and the raw response is returned to
//! the original querier. No DNS leak: resolution happens at the server.
//!
//! Wire format on the tunnel stream (both directions):
//!   [u16 BE length][raw DNS message]

use std::os::unix::io::AsRawFd;
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use bytes::{Buf, BufMut, BytesMut};
use log::{debug, info, warn};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream, UdpSocket},
    spawn,
    sync::Semaphore,
};

use crate::{connector::Connector, socks5::proto::Addr};

pub mod fakeip;
pub mod proto;
pub mod resolve;

pub use fakeip::FakeIpMap;

/// AAAA-answer strategy for fakeip mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AaaaMode {
    /// Fake AAAA iff IPv6 interception is active (detected at startup).
    Auto,
    /// Always answer AAAA with fake v6 tokens.
    Fake,
    /// Always answer AAAA with NODATA (apps use the v4 token).
    Empty,
}

impl AaaaMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Self::Auto),
            "fake" => Some(Self::Fake),
            "empty" => Some(Self::Empty),
            _ => None,
        }
    }
}

/// Magic address the dispatch connector recognizes on the server side.
pub const DNS_MAGIC_HOST: &[u8] = b"magicalane-dns";
pub const DNS_MAGIC_PORT: u16 = 53;

pub fn magic_addr() -> Addr {
    Addr::DomainName(DNS_MAGIC_HOST.to_vec(), DNS_MAGIC_PORT)
}

/// Max DNS message size on framed (TCP / tunnel) paths. RFC 7766: the
/// u16 length prefix allows up to 65535 bytes — TCP fallback exists
/// precisely to carry answers larger than UDP/EDNS0 can (512+). The
/// old 4096 cap broke the fallback: a client retrying a truncated
/// answer over TCP got an error instead of the full response.
const MAX_DNS: usize = 65535;
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound concurrent in-flight queries.
static INFLIGHT: Semaphore = Semaphore::const_new(256);

/// Bind the transparent DNS listener. `gateway` picks a wildcard bind:
/// in gateway mode the nat PREROUTING REDIRECT (forwarded DNS)
/// rewrites the destination to the incoming interface's address, not
/// 127.0.0.1 — the socket must cover it.
pub fn bind_client(port: u16, gateway: bool) -> io::Result<std::sync::Arc<UdpSocket>> {
    const IP_TRANSPARENT: libc::c_int = 19;
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    let fd = socket.as_raw_fd();
    let on: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            IP_TRANSPARENT,
            &on as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        warn!("dns: IP_TRANSPARENT failed: {}", io::Error::last_os_error());
    }
    // Workstation mode: bind loopback (nat OUTPUT REDIRECT changes the
    // destination to 127.0.0.1:port, and the response must originate
    // from 127.0.0.1 for conntrack to reverse-NAT it back to the
    // original nameserver). Gateway mode: wildcard, because the nat
    // PREROUTING REDIRECT for FORWARDED DNS targets the interface
    // address instead.
    let addr = SocketAddr::new(
        if gateway {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        },
        port,
    );
    socket.bind(&addr.into())?;
    let sock = std::sync::Arc::new(UdpSocket::from_std(socket.into())?);
    info!("dns interceptor listening on {addr}");
    Ok(sock)
}

/// v6 sibling: binds [::1] (ip6tables nat REDIRECT rewrites udp/53 dst
/// to ::1; the response must originate from ::1 for conntrack to
/// reverse-NAT it back to the original nameserver). Gateway mode binds
/// wildcard for the same reason as the v4 sibling.
pub fn bind_client_v6(port: u16, gateway: bool) -> io::Result<Arc<UdpSocket>> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    let addr = SocketAddr::new(
        if gateway {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        },
        port,
    );
    socket.bind(&addr.into())?;
    let sock = Arc::new(UdpSocket::from_std(socket.into())?);
    info!("dns6 interceptor listening on {addr}");
    Ok(sock)
}

// ------------------------------------------------------------ TCP (RFC 7766)
// DNS-over-TCP: resolvers retry truncated UDP answers over TCP, and
// tcp-first stub resolvers exist; without a TCP listener these clients
// get connection-reset on the redirected tcp/53. Same framing as the
// tunnel wire: [u16 BE len][message]. Addressing mirrors the UDP
// siblings (loopback workstation / wildcard gateway) because the same
// nat REDIRECT rules deliver both.

/// Bind the DNS module's TCP listener (see section above).
pub fn bind_client_tcp(port: u16, gateway: bool) -> io::Result<TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    let addr = SocketAddr::new(
        if gateway {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        },
        port,
    );
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    let listener = TcpListener::from_std(socket.into())?;
    info!("dns TCP interceptor listening on {addr}");
    Ok(listener)
}

/// v6 sibling of the TCP listener ([::] gateway / [::1] workstation;
/// v6only so it cannot clash with the v4 wildcard bind).
pub fn bind_client_tcp_v6(port: u16, gateway: bool) -> io::Result<TcpListener> {
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_only_v6(true)?;
    socket.set_nonblocking(true)?;
    let addr = SocketAddr::new(
        if gateway {
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
        },
        port,
    );
    socket.bind(&addr.into())?;
    socket.listen(128)?;
    let listener = TcpListener::from_std(socket.into())?;
    info!("dns6 TCP interceptor listening on {addr}");
    Ok(listener)
}

/// Read one [u16 len][message] frame from a DNS-over-TCP connection.
async fn read_dns_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 2];
    tokio::time::timeout(QUERY_TIMEOUT, stream.read_exact(&mut hdr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns tcp header timeout"))??;
    let len = u16::from_be_bytes(hdr) as usize;
    if len > MAX_DNS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dns tcp frame too large",
        ));
    }
    let mut msg = vec![0u8; len];
    tokio::time::timeout(QUERY_TIMEOUT, stream.read_exact(&mut msg))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns tcp query timeout"))??;
    Ok(msg)
}

/// Write one [u16 len][message] frame.
async fn write_dns_frame(stream: &mut TcpStream, resp: &[u8]) -> io::Result<()> {
    let mut out = Vec::with_capacity(2 + resp.len());
    out.put_u16(resp.len() as u16);
    out.extend_from_slice(resp);
    tokio::time::timeout(QUERY_TIMEOUT, stream.write_all(&out)).await??;
    tokio::time::timeout(QUERY_TIMEOUT, stream.flush()).await??;
    Ok(())
}

/// Serve DNS queries through the tunnel.
pub async fn serve_client<C, IO>(sock: std::sync::Arc<UdpSocket>, connector: C)
where
    C: Connector<Connection = IO> + Send + 'static + Clone,
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = vec![0u8; 65536];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((n, from)) => {
                let query = buf[..n].to_vec();
                let connector = connector.clone();
                let sock = sock.clone();
                spawn(async move {
                    let _permit = INFLIGHT.acquire().await;
                    match query_once(connector, &query).await {
                        Ok(resp) => {
                            let _ = sock.send_to(&resp, from).await;
                        }
                        Err(err) => {
                            debug!("dns query from {from} failed: {err}");
                        }
                    }
                });
            }
            Err(err) => {
                warn!("dns recv error: {err}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

pub(crate) async fn query_once<C, IO>(mut connector: C, query: &[u8]) -> io::Result<Vec<u8>>
where
    C: Connector<Connection = IO> + Send + 'static + Clone,
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut stream = tokio::time::timeout(QUERY_TIMEOUT, {
        let addr = magic_addr();
        async move { connector.connect(addr).await }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "dns connect timeout"))?
    .map_err(|e| io::Error::other(e.to_string()))?;

    let mut out = Vec::with_capacity(2 + query.len());
    out.put_u16(query.len() as u16);
    out.extend_from_slice(query);
    tokio::time::timeout(QUERY_TIMEOUT, stream.write_all(&out)).await??;
    tokio::time::timeout(QUERY_TIMEOUT, stream.flush()).await??;

    let mut hdr = [0u8; 2];
    tokio::time::timeout(QUERY_TIMEOUT, stream.read_exact(&mut hdr)).await??;
    let len = u16::from_be_bytes(hdr) as usize;
    if len > MAX_DNS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dns response too large",
        ));
    }
    let mut resp = vec![0u8; len];
    tokio::time::timeout(QUERY_TIMEOUT, stream.read_exact(&mut resp)).await??;
    Ok(resp)
}

/// Serve DNS-over-TCP in tunnel mode: one frame per query, multiple
/// queries per connection allowed (sequential), answered through the
/// tunnel exactly like UDP queries.
pub async fn serve_client_tcp<C, IO>(listener: TcpListener, connector: C)
where
    C: Connector<Connection = IO> + Send + 'static + Clone,
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    loop {
        match listener.accept().await {
            Ok((mut stream, peer)) => {
                let connector = connector.clone();
                spawn(async move {
                    loop {
                        let query = match read_dns_frame(&mut stream).await {
                            Ok(q) => q,
                            Err(_) => break, // EOF / malformed / timeout
                        };
                        // Permit per decoded QUERY, not per connection:
                        // RFC 7766 keep-alive connections may stay open
                        // idle for a long time; holding the global
                        // INFLIGHT semaphore for the connection lifetime
                        // let 256 idle TCP sessions starve every DNS
                        // path (UDP included) — acquire only while a
                        // query is actually being served.
                        let _permit = INFLIGHT.acquire().await;
                        match query_once(connector.clone(), &query).await {
                            Ok(resp) => {
                                if write_dns_frame(&mut stream, &resp).await.is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                debug!("dns tcp query from {peer} failed: {err}");
                                break;
                            }
                        }
                    }
                });
            }
            Err(err) => {
                warn!("dns tcp accept error: {err}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

/// Label-aligned suffix match for fakeip_filter entries.
fn suffix_matches(domain: &str, entry: &str) -> bool {
    let entry = entry
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if entry.is_empty() {
        return false;
    }
    let d = domain.to_ascii_lowercase();
    if d == entry {
        return true;
    }
    d.ends_with(&format!(".{entry}"))
}

// ---------------------------------------------------------------- fakeip mode

/// Serve DNS in fakeip mode: every A query is answered LOCALLY with a
/// token from 198.18.0.0/15 (AAAA from fc00::/18 when enabled) — no DNS
/// query ever crosses the network for faked families. Queries we cannot
/// fake (MX/TXT/SRV/...) fall back to the tunnel relay so real answers
/// still arrive server-side.
pub async fn serve_client_fakeip<C, IO>(
    sock: Arc<UdpSocket>,
    map: Arc<FakeIpMap>,
    aaaa: AaaaMode,
    v6_intercept_active: bool,
    filter: Arc<std::sync::RwLock<Vec<String>>>,
    resolver: std::sync::Arc<resolve::Resolver>,
    connector: C,
) where
    C: Connector<Connection = IO> + Send + 'static + Clone,
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = vec![0u8; 65536];
    loop {
        match sock.recv_from(&mut buf).await {
            Ok((n, from)) => {
                let query = buf[..n].to_vec();
                let map = map.clone();
                let filter = filter.clone();
                let resolver = resolver.clone();
                let connector = connector.clone();
                let sock = sock.clone();
                spawn(async move {
                    let _permit = INFLIGHT.acquire().await;
                    let resp = answer_fakeip(
                        map,
                        aaaa,
                        v6_intercept_active,
                        filter,
                        resolver,
                        connector,
                        query,
                    )
                    .await;
                    if let Ok(resp) = resp {
                        let _ = sock.send_to(&resp, from).await;
                    } else if let Err(err) = resp {
                        debug!("fakeip query from {from} failed: {err}");
                    }
                });
            }
            Err(err) => {
                warn!("dns recv error: {err}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

/// DNS-over-TCP sibling of `serve_client_fakeip`: same local fake-token
/// answers, framed per RFC 7766.
pub async fn serve_client_fakeip_tcp<C, IO>(
    listener: TcpListener,
    map: Arc<FakeIpMap>,
    aaaa: AaaaMode,
    v6_intercept_active: bool,
    filter: Arc<std::sync::RwLock<Vec<String>>>,
    resolver: std::sync::Arc<resolve::Resolver>,
    connector: C,
) where
    C: Connector<Connection = IO> + Send + 'static + Clone,
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    loop {
        match listener.accept().await {
            Ok((mut stream, peer)) => {
                let map = map.clone();
                let filter = filter.clone();
                let resolver = resolver.clone();
                let connector = connector.clone();
                spawn(async move {
                    loop {
                        let query = match read_dns_frame(&mut stream).await {
                            Ok(q) => q,
                            Err(_) => break,
                        };
                        // Permit per decoded query, not per connection
                        // (see serve_client_tcp for the rationale).
                        let _permit = INFLIGHT.acquire().await;
                        match answer_fakeip(
                            map.clone(),
                            aaaa,
                            v6_intercept_active,
                            filter.clone(),
                            resolver.clone(),
                            connector.clone(),
                            query,
                        )
                        .await
                        {
                            Ok(resp) => {
                                if write_dns_frame(&mut stream, &resp).await.is_err() {
                                    break;
                                }
                            }
                            Err(err) => {
                                debug!("fakeip tcp query from {peer} failed: {err}");
                                break;
                            }
                        }
                    }
                });
            }
            Err(err) => {
                warn!("dns tcp accept error: {err}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    }
}

/// Answer one query from the fake map; non-fakeable qtypes tunnel.
pub(crate) async fn answer_fakeip<C, IO>(
    map: Arc<FakeIpMap>,
    aaaa: AaaaMode,
    v6_intercept_active: bool,
    filter: Arc<std::sync::RwLock<Vec<String>>>,
    resolver: std::sync::Arc<resolve::Resolver>,
    connector: C,
    query: Vec<u8>,
) -> io::Result<Vec<u8>>
where
    C: Connector<Connection = IO> + Send + 'static + Clone,
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Some(q) = proto::parse_query(&query) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unparseable dns query",
        ));
    };
    // Filtered domains (STUN/NTP/games...) get REAL answers: tokens
    // would break endpoints that validate addresses.
    if filter
        .read()
        .unwrap()
        .iter()
        .any(|f| suffix_matches(&q.domain, f))
    {
        debug!("fakeip filter hit: {} (real answer)", q.domain);
        let addrs = resolver.resolve(&q.domain, 0).await.unwrap_or_default();
        let ttl = 30;
        match q.qtype {
            proto::QTYPE_A => {
                for a in &addrs {
                    if let IpAddr::V4(v4) = a.ip() {
                        return Ok(proto::build_a_response_ttl(&q, v4, ttl));
                    }
                }
                return Ok(proto::build_empty_response(&q));
            }
            proto::QTYPE_AAAA => {
                for a in &addrs {
                    if let IpAddr::V6(v6) = a.ip() {
                        return Ok(proto::build_aaaa_response_ttl(&q, v6, ttl));
                    }
                }
                return Ok(proto::build_empty_response(&q));
            }
            _ => {}
        }
    }
    match q.qtype {
        proto::QTYPE_A => {
            let ip = map.assign_v4(&q.domain);
            debug!("fakeip A {} -> {ip}", q.domain);
            Ok(proto::build_a_response(&q, ip))
        }
        proto::QTYPE_AAAA => {
            let fake_v6 = match aaaa {
                AaaaMode::Fake => true,
                AaaaMode::Empty => false,
                AaaaMode::Auto => v6_intercept_active,
            };
            if fake_v6 {
                let ip = map.assign_v6(&q.domain);
                debug!("fakeip AAAA {} -> {ip}", q.domain);
                Ok(proto::build_aaaa_response(&q, ip))
            } else {
                // NODATA: app falls back to the A token.
                Ok(proto::build_empty_response(&q))
            }
        }
        proto::QTYPE_PTR => Ok(proto::build_nxdomain(&q)),
        _ => {
            // MX/TXT/SRV/… need real answers: relay through the tunnel.
            debug!("fakeip passthrough qtype {} {}", q.qtype, q.domain);
            query_once(connector, &query).await
        }
    }
}

// ---------------------------------------------------------------- server side

/// Whether a DNS response carries the truncation (TC) flag: the answer
/// did not fit the UDP path and must be re-asked over TCP (RFC 7766).
pub fn dns_truncated(resp: &[u8]) -> bool {
    resp.len() >= 4 && resp[2] & 0x02 != 0
}

/// One framed query/response exchange with an upstream over TCP
/// (DNS-over-TCP, [u16 len][message]). Answers up to 65535 bytes are
/// legal — the reason the TCP path exists.
async fn upstream_tcp_exchange(upstream: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let mut sock = TcpStream::connect(upstream).await?;
    sock.set_nodelay(true).ok();
    let mut out = Vec::with_capacity(2 + query.len());
    out.put_u16(query.len() as u16);
    out.extend_from_slice(query);
    tokio::time::timeout(Duration::from_secs(5), sock.write_all(&out)).await??;
    tokio::time::timeout(Duration::from_secs(5), sock.flush()).await??;
    let mut hdr = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), sock.read_exact(&mut hdr)).await??;
    let len = u16::from_be_bytes(hdr) as usize;
    let mut resp = vec![0u8; len];
    tokio::time::timeout(Duration::from_secs(5), sock.read_exact(&mut resp)).await??;
    Ok(resp)
}

/// First nameserver in /etc/resolv.conf (fallback: 127.0.0.1).
fn upstream() -> SocketAddr {
    let default = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53);
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return default;
    };
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("nameserver") {
            let ip = rest.trim();
            if let Ok(addr) = ip.parse::<IpAddr>() {
                return SocketAddr::new(addr, 53);
            }
        }
    }
    default
}

/// Server-side DNS relay: a "connection" the dispatch connector hands to
/// the relay machinery. Reads u16-framed queries from the tunnel, resolves
/// them against the local upstream, and makes responses readable.
pub struct DnsRelayStream {
    /// Framed query bytes accumulated from the tunnel (write side).
    wbuf: BytesMut,
    /// Response bytes ready for the relay to read.
    rbuf: BytesMut,
    /// In-flight upstream exchange (query sent, awaiting response).
    pending: Option<tokio::task::JoinHandle<io::Result<Vec<u8>>>>,
    /// Failover list (sequential, short timeout each).
    upstreams: Vec<SocketAddr>,
    /// Shutdown signaled by the relay: after buffered bytes drain,
    /// poll_read reports EOF instead of parking forever.
    shutdown: bool,
}

impl DnsRelayStream {
    pub fn new(upstreams: Vec<SocketAddr>) -> Self {
        Self {
            wbuf: BytesMut::new(),
            rbuf: BytesMut::new(),
            pending: None,
            upstreams: if upstreams.is_empty() {
                vec![upstream()]
            } else {
                upstreams
            },
            shutdown: false,
        }
    }

    fn start_exchange(&mut self, query: &[u8]) {
        let upstreams = self.upstreams.clone();
        let query = query.to_vec();
        self.pending = Some(spawn(async move {
            let mut last_err = io::Error::other("no upstreams");
            // Sequential failover with a short per-upstream timeout; this
            // path only carries rare non-fakeable qtypes (MX/TXT/SRV).
            for upstream in upstreams {
                let sock = match UdpSocket::bind(("0.0.0.0", 0)).await {
                    Ok(s) => s,
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                };
                if let Err(e) = sock.connect(upstream).await {
                    last_err = e;
                    continue;
                }
                if let Err(e) = sock.send(&query).await {
                    last_err = e;
                    continue;
                }
                let mut buf = vec![0u8; 65536];
                match tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await {
                    Ok(Ok(n)) => {
                        buf.truncate(n);
                        // Truncated answer (TC bit): the upstream could
                        // not fit the response into the UDP path. Retry
                        // the exchange over TCP to the same upstream —
                        // DNS-over-TCP exists exactly for this (RFC
                        // 7766), and answers up to 65535 bytes are legal
                        // there. Clients that saw the UDP truncation
                        // re-ask over TCP; without the retry they would
                        // receive the same truncated answer forever.
                        if dns_truncated(&buf) {
                            match tokio::time::timeout(
                                Duration::from_secs(2),
                                upstream_tcp_exchange(upstream, &query),
                            )
                            .await
                            {
                                Ok(Ok(full)) => return Ok(full),
                                Ok(Err(e)) => {
                                    debug!("dns upstream TCP retry failed: {e}");
                                }
                                Err(_) => {
                                    debug!("dns upstream TCP retry timed out");
                                }
                            }
                            // keep the truncated UDP answer as fallback
                        }
                        return Ok(buf);
                    }
                    Ok(Err(e)) => {
                        last_err = e;
                    }
                    Err(_) => {
                        last_err = io::Error::new(io::ErrorKind::TimedOut, "dns upstream timeout");
                    }
                }
            }
            Err(last_err)
        }));
    }
}

impl Default for DnsRelayStream {
    fn default() -> Self {
        Self::new(Vec::new())
    }
}

impl Drop for DnsRelayStream {
    fn drop(&mut self) {
        // Same teardown discipline as UdpFramedStream: an in-flight
        // upstream exchange (up to 2s per failover upstream) must not
        // outlive the relay that owned it (issue #29).
        if let Some(handle) = self.pending.take() {
            handle.abort();
        }
    }
}

impl tokio::io::AsyncRead for DnsRelayStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if self.rbuf.has_remaining() {
                let n = self.rbuf.remaining().min(buf.remaining());
                let data = self.rbuf.split_to(n);
                buf.put_slice(&data);
                return Poll::Ready(Ok(()));
            }
            match self.pending.as_mut() {
                Some(handle) => {
                    // JoinHandle is Unpin; poll in place so it stays stored.
                    let ready = std::future::Future::poll(std::pin::Pin::new(handle), cx);
                    match ready {
                        std::task::Poll::Ready(Ok(Ok(resp))) => {
                            self.pending = None;
                            self.rbuf.put_u16(resp.len() as u16);
                            self.rbuf.extend_from_slice(&resp);
                        }
                        std::task::Poll::Ready(Ok(Err(err))) => {
                            self.pending = None;
                            return Poll::Ready(Err(err));
                        }
                        std::task::Poll::Ready(Err(err)) => {
                            self.pending = None;
                            return Poll::Ready(Err(io::Error::other(err)));
                        }
                        std::task::Poll::Pending => return Poll::Pending,
                    }
                }
                None => {
                    if self.shutdown {
                        // Shutdown + everything delivered: EOF lets the
                        // relay complete (issue #29).
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl tokio::io::AsyncWrite for DnsRelayStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.wbuf.extend_from_slice(buf);
        // complete frames -> upstream exchanges
        while this.wbuf.len() >= 2 {
            let len = u16::from_be_bytes([this.wbuf[0], this.wbuf[1]]) as usize;
            if this.wbuf.len() < 2 + len {
                break;
            }
            let mut frame = this.wbuf.split_to(2 + len);
            frame.advance(2);
            if this.pending.is_none() {
                this.start_exchange(&frame);
            } else {
                // queries are one-per-stream in practice; drop extras
                log::debug!("dns: extra query on stream ignored");
            }
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // The tunnel side is done (client gone / relay closing). Abort the
        // in-flight upstream exchange so the relay future can complete now
        // instead of waiting out the per-upstream timeouts holding an fd
        // (issue #29). Remaining buffered response bytes still drain via
        // poll_read before it reports EOF.
        this.shutdown = true;
        if let Some(handle) = this.pending.take() {
            handle.abort();
        }
        Poll::Ready(Ok(()))
    }
}
