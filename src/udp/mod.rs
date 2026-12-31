//! Transparent UDP interception (tproxy mode) and server-side framed UDP relay.
//!
//! Wire format:
//!   client -> server: [u16 len]["ip:port" or "domain:port"][u16 len][datagram]...
//!   server -> client: [u16 len][datagram]...

use std::os::unix::io::AsRawFd;
use std::{
    collections::{HashMap, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex as StdMutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use log::{debug, info, warn};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::UdpSocket,
    sync::mpsc,
    time::{Instant as TokioInstant, Sleep},
};

use crate::{
    connector::DirectConnector,
    dns::FakeIpMap,
    routing::{Action, RoutingEngine, Target},
    socks5::proto::Addr,
};

pub const UDP_MAGIC_HOST: &[u8] = b"magicalane-udp";
pub const UDP_MAGIC_PORT: u16 = 1;

pub fn magic_addr() -> Addr {
    Addr::DomainName(UDP_MAGIC_HOST.to_vec(), UDP_MAGIC_PORT)
}

const FLOW_IDLE: Duration = Duration::from_secs(60);
const MAX_DGRAM: usize = 65507;
const MAX_FLOWS: usize = 4096;
const UDP_BUF_POOL_MAX: usize = 64;

static UDP_BUF_POOL: StdMutex<Vec<Vec<u8>>> = StdMutex::new(Vec::new());

fn take_udp_buf() -> Vec<u8> {
    if let Ok(mut pool) = UDP_BUF_POOL.lock()
        && let Some(mut b) = pool.pop()
    {
        b.resize(65536, 0);
        return b;
    }
    vec![0u8; 65536]
}

fn return_udp_buf(mut b: Vec<u8>) {
    if b.capacity() < 65536 {
        return;
    }
    b.resize(65536, 0);
    if let Ok(mut pool) = UDP_BUF_POOL.lock()
        && pool.len() < UDP_BUF_POOL_MAX
    {
        pool.push(b);
    }
}

// ---------------------------------------------------------------- local nets

fn broadcast_for(
    addr: Ipv4Addr,
    mask: u32,
    flags: u32,
    broadaddr: Option<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    const IFF_BROADCAST: u32 = libc::IFF_BROADCAST as u32;
    let prefix_hosts = !mask;
    if prefix_hosts <= 1 {
        return None;
    }
    if flags & IFF_BROADCAST != 0
        && let Some(b) = broadaddr
    {
        return Some(b);
    }
    let computed = Ipv4Addr::from(u32::from(addr) | !mask);
    (computed != addr).then_some(computed)
}

pub fn local_nets() -> io::Result<(Vec<IpAddr>, Vec<Ipv4Addr>)> {
    let mut ips = Vec::new();
    let mut broadcasts = Vec::new();
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() {
                match (*ifa.ifa_addr).sa_family as i32 {
                    libc::AF_INET => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                        ips.push(IpAddr::V4(ip));
                        let mask = if !ifa.ifa_netmask.is_null() {
                            let nm = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                            u32::from_be(nm.sin_addr.s_addr)
                        } else {
                            0
                        };
                        #[cfg(any(target_os = "linux", target_os = "android"))]
                        let broad_or_dst: *mut libc::sockaddr = ifa.ifa_ifu;
                        #[cfg(not(any(target_os = "linux", target_os = "android")))]
                        let broad_or_dst: *mut libc::sockaddr = ifa.ifa_dstaddr;
                        let broad = if !broad_or_dst.is_null()
                            && ifa.ifa_flags as u32 & (libc::IFF_BROADCAST as u32) != 0
                            && (*broad_or_dst).sa_family as i32 == libc::AF_INET
                        {
                            let ba = &*(broad_or_dst as *const libc::sockaddr_in);
                            Some(Ipv4Addr::from(u32::from_be(ba.sin_addr.s_addr)))
                        } else {
                            None
                        };
                        if let Some(b) = broadcast_for(ip, mask, ifa.ifa_flags as u32, broad) {
                            broadcasts.push(b);
                        }
                    }
                    libc::AF_INET6 => {
                        let sa = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        ips.push(IpAddr::V6(std::net::Ipv6Addr::from(sa.sin6_addr.s6_addr)));
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    Ok((ips, broadcasts))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DropReason {
    SelfDestined,
    NonUnicast,
    FlowCap,
}

impl DropReason {
    fn as_str(self) -> &'static str {
        match self {
            DropReason::SelfDestined => "self-destined",
            DropReason::NonUnicast => "non-unicast",
            DropReason::FlowCap => "flow-cap",
        }
    }
}

fn drop_reason(
    dst: &SocketAddr,
    listen_port: u16,
    local_ips: &[IpAddr],
    broadcasts: &[Ipv4Addr],
) -> Option<DropReason> {
    let ip = dst.ip();
    if dst.port() == listen_port && local_ips.contains(&ip) {
        return Some(DropReason::SelfDestined);
    }
    if ip.is_multicast()
        || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
        || matches!(ip, IpAddr::V4(v4) if broadcasts.contains(&v4))
    {
        return Some(DropReason::NonUnicast);
    }
    None
}

pub fn is_self_destined(dst: &SocketAddr, listen_port: u16) -> bool {
    let Ok((ips, _)) = local_nets() else {
        return true;
    };
    matches!(
        drop_reason(dst, listen_port, &ips, &[]),
        Some(DropReason::SelfDestined)
    )
}

// ---------------------------------------------------------------- raw recvmsg

fn recvmsg_origdst(
    fd: std::os::unix::io::RawFd,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    let mut cmsg_space = [0u8; 128];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut name: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = &mut name as *mut _ as *mut libc::c_void;
    hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as _;
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1;
    hdr.msg_control = cmsg_space.as_mut_ptr() as *mut libc::c_void;
    hdr.msg_controllen = cmsg_space.len() as _;
    let n = unsafe { libc::recvmsg(fd, &mut hdr, libc::MSG_DONTWAIT) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let src = match name.ss_family as i32 {
        libc::AF_INET => {
            let sin = unsafe { *(&name as *const _ as *const libc::sockaddr_in) };
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))),
                u16::from_be(sin.sin_port),
            )
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { *(&name as *const _ as *const libc::sockaddr_in6) };
            SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr)),
                u16::from_be(sin6.sin6_port),
            )
        }
        _ => return Err(io::Error::new(io::ErrorKind::Unsupported, "non-ip udp")),
    };
    const IP_RECVORIGDSTADDR: libc::c_int = 20;
    const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
    let mut dst = None;
    unsafe {
        let mut ptr = libc::CMSG_FIRSTHDR(&hdr);
        while !ptr.is_null() {
            let cmsg = &*ptr;
            if cmsg.cmsg_level == libc::IPPROTO_IP && cmsg.cmsg_type == IP_RECVORIGDSTADDR {
                let data = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in;
                let sin = &*data;
                dst = Some(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr))),
                    u16::from_be(sin.sin_port),
                ));
            }
            if cmsg.cmsg_level == libc::IPPROTO_IPV6 && cmsg.cmsg_type == IPV6_RECVORIGDSTADDR {
                let data = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in6;
                let sin6 = &*data;
                dst = Some(SocketAddr::new(
                    IpAddr::V6(std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr)),
                    u16::from_be(sin6.sin6_port),
                ));
            }
            ptr = libc::CMSG_NXTHDR(&hdr, ptr);
        }
    }
    let dst = dst.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no orig dst cmsg"))?;
    Ok((n as usize, src, dst))
}

// ---------------------------------------------------------------- client side

type FlowKey = (SocketAddr, SocketAddr);

pub struct UdpInterceptor {
    sock: Arc<UdpSocket>,
    /// Merged flow table + last-used timestamp (single lock, single hash).
    flows: StdMutex<HashMap<FlowKey, (mpsc::Sender<Bytes>, Instant)>>,
    listen_port: u16,
    v6: bool,
    local_ips: StdMutex<Vec<IpAddr>>,
    broadcasts: StdMutex<Vec<Ipv4Addr>>,
    flow_tasks: Arc<tokio::sync::Semaphore>,
    dropped: StdMutex<[u64; 3]>,
}

impl UdpInterceptor {
    fn refresh_local_nets(&self) -> io::Result<()> {
        let (ips, broadcasts) = match local_nets() {
            Ok(v) => v,
            Err(err) => {
                warn!("udp: local interface refresh failed, keeping snapshot: {err}");
                return Err(err);
            }
        };
        if self.v6 {
            *self.local_ips.lock().unwrap() = ips.into_iter().filter(|ip| ip.is_ipv6()).collect();
        } else {
            *self.local_ips.lock().unwrap() = ips;
            *self.broadcasts.lock().unwrap() = broadcasts;
        }
        Ok(())
    }

    fn note_drop(&self, reason: DropReason, dst: &SocketAddr) {
        let idx = match reason {
            DropReason::SelfDestined => 0,
            DropReason::NonUnicast => 1,
            DropReason::FlowCap => 2,
        };
        let mut dropped = self.dropped.lock().unwrap();
        dropped[idx] += 1;
        if dropped[idx] == 1 || dropped[idx].is_multiple_of(1000) {
            warn!(
                "udp: dropped {} datagram to {dst} (total {})",
                reason.as_str(),
                dropped[idx]
            );
        }
    }

    fn consider(&self, dst: &SocketAddr) -> Option<DropReason> {
        let local_ips = self.local_ips.lock().unwrap();
        let broadcasts = self.broadcasts.lock().unwrap();
        let reason = drop_reason(dst, self.listen_port, &local_ips, &broadcasts)?;
        drop(local_ips);
        drop(broadcasts);
        self.note_drop(reason, dst);
        Some(reason)
    }

    fn try_flow_slot(
        self: &Arc<Self>,
        dst: &SocketAddr,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        match Arc::clone(&self.flow_tasks).try_acquire_owned() {
            Ok(p) => Some(p),
            Err(_) => {
                self.note_drop(DropReason::FlowCap, dst);
                None
            }
        }
    }
}

pub fn bind_client(port: u16) -> io::Result<Arc<UdpInterceptor>> {
    const IP_TRANSPARENT: libc::c_int = 19;
    const IP_RECVORIGDSTADDR: libc::c_int = 20;
    let socket = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    let fd = socket.as_raw_fd();
    let on: libc::c_int = 1;
    unsafe {
        for opt in [IP_TRANSPARENT, IP_RECVORIGDSTADDR] {
            let rc = libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                opt,
                &on as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if rc != 0 {
                warn!(
                    "udp: setsockopt {opt} failed: {}",
                    io::Error::last_os_error()
                );
            }
        }
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    socket.bind(&addr.into())?;
    let sock = Arc::new(UdpSocket::from_std(socket.into())?);
    info!("udp interceptor listening on {addr}");
    let int = UdpInterceptor {
        sock,
        flows: StdMutex::new(HashMap::new()),
        listen_port: port,
        v6: false,
        local_ips: StdMutex::new(Vec::new()),
        broadcasts: StdMutex::new(Vec::new()),
        flow_tasks: Arc::new(tokio::sync::Semaphore::new(MAX_FLOWS)),
        dropped: StdMutex::new([0; 3]),
    };
    int.refresh_local_nets()?;
    if int.local_ips.lock().unwrap().is_empty() {
        return Err(io::Error::other(
            "local interface enumeration returned no addresses",
        ));
    }
    Ok(Arc::new(int))
}

pub fn bind_client_v6(port: u16) -> io::Result<Arc<UdpInterceptor>> {
    let port = port + 1;
    const IPV6_TRANSPARENT: libc::c_int = 72;
    const IPV6_RECVORIGDSTADDR: libc::c_int = 74;
    let socket = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    let fd = socket.as_raw_fd();
    let on: libc::c_int = 1;
    unsafe {
        for opt in [IPV6_TRANSPARENT, IPV6_RECVORIGDSTADDR, libc::IPV6_V6ONLY] {
            let rc = libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                opt,
                &on as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if rc != 0 {
                warn!(
                    "udp6: setsockopt {opt} failed: {}",
                    io::Error::last_os_error()
                );
            }
        }
    }
    let addr = SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port);
    socket.bind(&addr.into())?;
    let sock = Arc::new(UdpSocket::from_std(socket.into())?);
    info!("udp6 interceptor listening on {addr}");
    let int = UdpInterceptor {
        sock,
        flows: StdMutex::new(HashMap::new()),
        listen_port: port,
        v6: true,
        local_ips: StdMutex::new(Vec::new()),
        broadcasts: StdMutex::new(Vec::new()),
        flow_tasks: Arc::new(tokio::sync::Semaphore::new(MAX_FLOWS)),
        dropped: StdMutex::new([0; 3]),
    };
    int.refresh_local_nets()?;
    Ok(Arc::new(int))
}

impl UdpInterceptor {
    async fn recv_one(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, SocketAddr)> {
        use tokio::io::Interest;
        loop {
            self.sock.readable().await?;
            let fd = self.sock.as_raw_fd();
            let sock = &*self.sock;
            match sock.try_io(Interest::READABLE, || recvmsg_origdst(fd, buf)) {
                Ok(v) => return Ok(v),
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendStall {
    Delivered,
    KeepFlow,
    DropFlow,
}

fn send_stall_action(r: Result<(), mpsc::error::TrySendError<Bytes>>) -> SendStall {
    match r {
        Ok(()) => SendStall::Delivered,
        Err(mpsc::error::TrySendError::Full(_)) => SendStall::KeepFlow,
        Err(mpsc::error::TrySendError::Closed(_)) => SendStall::DropFlow,
    }
}

#[derive(Clone)]
pub struct UdpRouter {
    pub fake_map: Arc<FakeIpMap>,
    pub routing: Arc<RoutingEngine>,
    pub direct: DirectConnector,
}

pub async fn serve_client(
    interceptor: Arc<UdpInterceptor>,
    pool: crate::tunnel::ProxyPool,
    router: UdpRouter,
) {
    let sock = interceptor.sock.clone();
    let reaper = Arc::downgrade(&interceptor);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(FLOW_IDLE / 2).await;
            let Some(int) = reaper.upgrade() else { break };
            let now = Instant::now();
            int.flows
                .lock()
                .unwrap()
                .retain(|_, (_, ts)| now.duration_since(*ts) < FLOW_IDLE);
            let _ = int.refresh_local_nets();
        }
    });

    let mut buf = vec![0u8; 65536];
    loop {
        let (n, src, dst) = match interceptor.recv_one(&mut buf).await {
            Ok(v) => v,
            Err(err) => {
                warn!("udp recv error: {err}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let key = (src, dst);
        let now = Instant::now();
        let sender = {
            let mut flows = interceptor.flows.lock().unwrap();
            match flows.get_mut(&key) {
                Some((tx, ts)) => {
                    *ts = now;
                    tx.clone()
                }
                None => {
                    drop(flows);
                    if interceptor.consider(&dst).is_some() {
                        continue;
                    }
                    let Some(permit) = interceptor.try_flow_slot(&dst) else {
                        continue;
                    };
                    let mut flows = interceptor.flows.lock().unwrap();
                    if let Some((tx, ts)) = flows.get_mut(&key) {
                        *ts = now;
                        tx.clone()
                    } else {
                        let (tx, rx) = mpsc::channel::<Bytes>(256);
                        let pool = pool.clone();
                        let sock = sock.clone();
                        let router = router.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            flow_task(key, rx, pool, sock, router).await
                        });
                        flows.insert(key, (tx.clone(), now));
                        tx
                    }
                }
            }
        };
        let payload = Bytes::copy_from_slice(&buf[..n]);
        match send_stall_action(sender.try_send(payload)) {
            SendStall::Delivered | SendStall::KeepFlow => {}
            SendStall::DropFlow => {
                interceptor.flows.lock().unwrap().remove(&key);
            }
        }
    }
}

async fn flow_task(
    key: (SocketAddr, SocketAddr),
    rx: mpsc::Receiver<Bytes>,
    pool: crate::tunnel::ProxyPool,
    sock: Arc<UdpSocket>,
    router: UdpRouter,
) {
    let (src, dst) = key;
    let (target, decision) = if let Some(domain) = router.fake_map.lookup_arc(dst.ip()) {
        debug!("udp: fake {} -> {domain}", dst.ip());
        let decision = router.routing.decide(Target::Domain(&domain));
        (
            Addr::DomainName(domain.as_bytes().to_vec(), dst.port()),
            decision,
        )
    } else {
        let decision = router.routing.decide(Target::Ip(dst.ip()));
        (Addr::SocketAddr(dst), decision)
    };

    match decision.action {
        Action::Direct => {
            udp_direct_flow(src, dst, target, rx, sock, router.direct).await;
        }
        Action::Proxy => {
            udp_tunnel_flow(src, dst, target, rx, pool, decision.server, sock).await;
        }
    }
}

async fn udp_direct_flow(
    src: SocketAddr,
    dst: SocketAddr,
    target: Addr,
    mut rx: mpsc::Receiver<Bytes>,
    sock: Arc<UdpSocket>,
    direct: DirectConnector,
) {
    let first = match &target {
        Addr::SocketAddr(a) => *a,
        Addr::DomainName(host, port) => {
            let host = String::from_utf8_lossy(host);
            match direct.resolve(&host, *port).await {
                Ok(addrs) => match addrs.first() {
                    Some(a) => SocketAddr::new(a.ip(), *port),
                    None => return,
                },
                Err(err) => {
                    debug!("udp direct {host} resolve failed: {err}");
                    return;
                }
            }
        }
    };
    let bind: SocketAddr = if first.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let out = match crate::connector::udp_socket_marked(bind).await {
        Ok(s) => s,
        Err(err) => {
            debug!("udp direct bind failed: {err}");
            return;
        }
    };
    if let Err(err) = out.connect(first).await {
        debug!("udp direct connect {first} failed: {err}");
        return;
    }
    debug!("udp flow {dst}: direct via {first}");

    let mut recv_buf = take_udp_buf();
    loop {
        tokio::select! {
            maybe = rx.recv() => {
                let Some(dg) = maybe else { break };
                if out.send(&dg).await.is_err() {
                    break;
                }
            }
            read = out.recv(&mut recv_buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let _ = sock.send_to(&recv_buf[..n], src).await;
                    }
                }
            }
        }
    }
    return_udp_buf(recv_buf);
    debug!("udp direct flow {src} -> {dst} ended");
}

async fn udp_tunnel_flow(
    src: SocketAddr,
    dst: SocketAddr,
    target: Addr,
    mut rx: mpsc::Receiver<Bytes>,
    pool: crate::tunnel::ProxyPool,
    server: Option<Arc<str>>,
    sock: Arc<UdpSocket>,
) {
    let mut stream = match tokio::time::timeout(
        Duration::from_secs(30),
        pool.connect(server.as_deref(), magic_addr(), None),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            debug!("udp flow to {dst} connect failed: {err}");
            return;
        }
        Err(_) => {
            debug!("udp flow to {dst} connect timed out");
            return;
        }
    };
    let dst_ascii = match &target {
        Addr::SocketAddr(a) => format!("{a}"),
        Addr::DomainName(host, port) => format!("{}:{port}", String::from_utf8_lossy(host)),
    };
    let mut tx_buf = BytesMut::with_capacity(2 + dst_ascii.len().max(1500));
    tx_buf.put_u16(dst_ascii.len() as u16);
    tx_buf.extend_from_slice(dst_ascii.as_bytes());
    if stream.write_all(&tx_buf).await.is_err() {
        return;
    }
    let _ = stream.flush().await;

    let mut rx_buf = BytesMut::with_capacity(4096);
    loop {
        tokio::select! {
            maybe = rx.recv() => {
                let Some(dg) = maybe else { break };
                if dg.len() > u16::MAX as usize {
                    continue;
                }
                tx_buf.clear();
                tx_buf.put_u16(dg.len() as u16);
                tx_buf.extend_from_slice(&dg);
                if stream.write_all(&tx_buf).await.is_err() {
                    break;
                }
            }
            read = stream.read_buf(&mut rx_buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        // Retain partial trailing frames across reads.
                        while rx_buf.len() >= 2 {
                            let len = u16::from_be_bytes([rx_buf[0], rx_buf[1]]) as usize;
                            if rx_buf.len() < 2 + len {
                                break;
                            }
                            let _ = sock.send_to(&rx_buf[2..2 + len], src).await;
                            rx_buf.advance(2 + len);
                        }
                        if rx_buf.is_empty() && rx_buf.capacity() > 65536 {
                            rx_buf = BytesMut::with_capacity(4096);
                        }
                    }
                }
            }
        }
    }
    debug!("udp flow {src} -> {dst} ended");
}

// ---------------------------------------------------------------- server side

/// Server-side UDP relay "connection": polls the UDP socket directly with
/// a pooled reusable buffer and inline idle timer (zero task spawns per packet).
pub struct UdpFramedStream {
    wbuf: BytesMut,
    rbuf: BytesMut,
    dst: Option<SocketAddr>,
    sock: Option<UdpSocket>,
    outq: VecDeque<Bytes>,
    recv_buf: Option<Vec<u8>>,
    idle: Pin<Box<Sleep>>,
    pending_resolve: Option<tokio::task::JoinHandle<io::Result<SocketAddr>>>,
    shutdown: bool,
}

impl UdpFramedStream {
    pub fn new() -> Self {
        Self {
            wbuf: BytesMut::new(),
            rbuf: BytesMut::new(),
            dst: None,
            sock: None,
            outq: VecDeque::new(),
            recv_buf: None,
            idle: Box::pin(tokio::time::sleep(FLOW_IDLE)),
            pending_resolve: None,
            shutdown: false,
        }
    }

    fn drain_wbuf(&mut self) {
        while self.wbuf.len() >= 2 {
            let len = u16::from_be_bytes([self.wbuf[0], self.wbuf[1]]) as usize;
            if self.wbuf.len() < 2 + len {
                break;
            }
            let mut frame = self.wbuf.split_to(2 + len);
            frame.advance(2);
            if self.dst.is_none() && self.pending_resolve.is_none() {
                let text = String::from_utf8_lossy(&frame).into_owned();
                match text.parse::<SocketAddr>() {
                    Ok(a) => {
                        self.dst = Some(a);
                        info!("udp relay flow to {a}");
                    }
                    Err(_) => {
                        info!("udp relay flow to {text} (resolving)");
                        self.pending_resolve = Some(tokio::spawn(async move {
                            let addr = tokio::net::lookup_host(&text)
                                .await
                                .map_err(|e| io::Error::other(e.to_string()))?
                                .next()
                                .ok_or_else(|| {
                                    io::Error::new(io::ErrorKind::NotFound, "no addr")
                                })?;
                            Ok(addr)
                        }));
                    }
                }
            } else if frame.len() <= MAX_DGRAM {
                self.outq.push_back(frame.freeze());
            }
        }
    }

    fn poll_resolve(&mut self, cx: &mut Context<'_>) {
        if let Some(handle) = self.pending_resolve.as_mut()
            && let Poll::Ready(res) = std::future::Future::poll(Pin::new(handle), cx)
        {
            self.pending_resolve = None;
            match res {
                Ok(Ok(a)) => {
                    info!("udp relay domain resolved: {a}");
                    self.dst = Some(a);
                }
                Ok(Err(e)) => warn!("udp relay domain resolve failed: {e}"),
                Err(e) => warn!("udp relay resolve task: {e}"),
            }
        }
    }

    fn flush_outq(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        let Some(dst) = self.dst else {
            return Ok(true);
        };
        let Some(sock) = self.sock.as_ref() else {
            return Ok(true);
        };
        while let Some(dg) = self.outq.front() {
            match sock.poll_send_to(cx, dg, dst) {
                Poll::Ready(Ok(_)) => {
                    self.outq.pop_front();
                    self.idle.as_mut().reset(TokioInstant::now() + FLOW_IDLE);
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => return Ok(false),
            }
        }
        Ok(true)
    }

    fn ensure_socket(&mut self) -> io::Result<()> {
        if self.sock.is_some() {
            return Ok(());
        }
        let std_sock = std::net::UdpSocket::bind(("0.0.0.0", 0))?;
        std_sock.set_nonblocking(true)?;
        self.sock = Some(UdpSocket::from_std(std_sock)?);
        if self.recv_buf.is_none() {
            self.recv_buf = Some(take_udp_buf());
        }
        Ok(())
    }
}

impl Default for UdpFramedStream {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for UdpFramedStream {
    fn drop(&mut self) {
        if let Some(handle) = self.pending_resolve.take() {
            handle.abort();
        }
        if let Some(buf) = self.recv_buf.take() {
            return_udp_buf(buf);
        }
    }
}

impl AsyncRead for UdpFramedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.drain_wbuf();
        self.poll_resolve(cx);
        if let Err(e) = self.flush_outq(cx) {
            return Poll::Ready(Err(e));
        }

        loop {
            if self.rbuf.has_remaining() {
                let n = self.rbuf.remaining().min(buf.remaining());
                buf.put_slice(&self.rbuf[..n]);
                self.rbuf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if self.shutdown {
                return Poll::Ready(Ok(()));
            }
            if self.dst.is_none() {
                return Poll::Pending;
            }
            if let Err(e) = self.ensure_socket() {
                return Poll::Ready(Err(e));
            }
            if let Err(e) = self.flush_outq(cx) {
                return Poll::Ready(Err(e));
            }

            let this = &mut *self;
            let sock = this.sock.as_ref().unwrap();
            let scratch = this.recv_buf.as_mut().unwrap();
            let mut rb = ReadBuf::new(&mut scratch[..]);
            match sock.poll_recv_from(cx, &mut rb) {
                Poll::Ready(Ok(_peer)) => {
                    let filled = rb.filled();
                    this.rbuf.clear();
                    this.rbuf.reserve(2 + filled.len());
                    this.rbuf.put_u16(filled.len() as u16);
                    this.rbuf.extend_from_slice(filled);
                    this.idle.as_mut().reset(TokioInstant::now() + FLOW_IDLE);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    if this.idle.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "udp idle",
                        )));
                    }
                    return Poll::Pending;
                }
            }
        }
    }
}

impl AsyncWrite for UdpFramedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.wbuf.extend_from_slice(buf);
        this.drain_wbuf();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.drain_wbuf();
        this.poll_resolve(cx);
        match this.flush_outq(cx) {
            Ok(true) => Poll::Ready(Ok(())),
            Ok(false) => Poll::Pending,
            Err(e) => Poll::Ready(Err(e)),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.shutdown = true;
        if let Some(handle) = this.pending_resolve.take() {
            handle.abort();
        }
        if let Some(buf) = this.recv_buf.take() {
            return_udp_buf(buf);
        }
        this.sock = None;
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_ips() -> Vec<IpAddr> {
        vec![
            IpAddr::V4(Ipv4Addr::new(10, 89, 0, 5)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            IpAddr::V6("fd00::1".parse().unwrap()),
        ]
    }

    fn broadcasts() -> Vec<Ipv4Addr> {
        vec![
            Ipv4Addr::new(10, 89, 0, 255),
            Ipv4Addr::new(192, 168, 0, 255),
        ]
    }

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn self_destined_datagram_is_dropped() {
        let ips = local_ips();
        let bcasts = broadcasts();
        assert_eq!(
            drop_reason(&sa("10.89.0.5:7896"), 7896, &ips, &bcasts),
            Some(DropReason::SelfDestined)
        );
        assert_eq!(
            drop_reason(&sa("[fd00::1]:7896"), 7896, &ips, &bcasts),
            Some(DropReason::SelfDestined)
        );
        assert_eq!(drop_reason(&sa("10.89.0.5:80"), 7896, &ips, &bcasts), None);
        assert_eq!(drop_reason(&sa("8.8.8.8:7896"), 7896, &ips, &bcasts), None);
    }

    #[test]
    fn broadcast_and_multicast_are_dropped() {
        let ips = local_ips();
        let bcasts = broadcasts();
        for dst in [
            "224.0.0.251:5353",
            "239.255.255.250:1900",
            "255.255.255.255:58866",
            "192.168.0.255:5353",
            "10.89.0.255:5353",
            "[ff02::fb]:5353",
        ] {
            assert_eq!(
                drop_reason(&sa(dst), 7896, &ips, &bcasts),
                Some(DropReason::NonUnicast),
                "{dst} must be dropped as non-unicast"
            );
        }
        assert_eq!(drop_reason(&sa("1.1.1.1:53"), 7896, &ips, &bcasts), None);
    }

    #[tokio::test]
    async fn flow_task_slots_hard_cap_live_tasks() {
        let int = bind_client(0).expect("bind succeeds on a healthy host");
        let mut held = Vec::new();
        let dst: SocketAddr = "1.2.3.4:53".parse().unwrap();
        for _ in 0..MAX_FLOWS {
            held.push(
                int.try_flow_slot(&dst)
                    .expect("permits available below the cap"),
            );
        }
        assert!(int.try_flow_slot(&dst).is_none());
        drop(held);
        assert!(int.try_flow_slot(&dst).is_some());
    }

    #[test]
    fn broadcast_for_handles_rfc3021_and_host_routes() {
        use std::net::Ipv4Addr as I4;
        assert_eq!(
            broadcast_for(
                I4::new(192, 168, 0, 1),
                u32::from(I4::new(255, 255, 255, 0)),
                0,
                None
            ),
            Some(I4::new(192, 168, 0, 255))
        );
        assert_eq!(
            broadcast_for(
                I4::new(10, 0, 0, 0),
                u32::from(I4::new(255, 255, 255, 254)),
                0,
                None
            ),
            None
        );
        assert_eq!(
            broadcast_for(
                I4::new(10, 0, 0, 0),
                u32::from(I4::new(255, 255, 255, 254)),
                libc::IFF_BROADCAST as u32,
                Some(I4::new(10, 0, 0, 1))
            ),
            None
        );
        assert_eq!(
            broadcast_for(
                I4::new(10, 0, 0, 5),
                u32::from(I4::new(255, 255, 255, 255)),
                0,
                None
            ),
            None
        );
        assert_eq!(
            broadcast_for(
                I4::new(10, 1, 0, 1),
                u32::from(I4::new(255, 255, 255, 0)),
                libc::IFF_BROADCAST as u32,
                Some(I4::new(10, 9, 9, 9))
            ),
            Some(I4::new(10, 9, 9, 9))
        );
    }

    #[test]
    fn local_nets_contains_loopback() {
        let (ips, _) = local_nets().expect("getifaddrs must work on this host");
        assert!(ips.iter().any(|ip| ip.is_loopback()));
    }

    #[tokio::test]
    async fn snapshot_refresh_recovers_after_addresses_change() {
        let int = bind_client(0).expect("bind succeeds on a healthy host");
        int.local_ips.lock().unwrap().clear();
        let _ = int.refresh_local_nets();
        let ips = int.local_ips.lock().unwrap();
        assert!(ips.iter().any(|ip| ip.is_loopback()));
    }

    #[tokio::test]
    async fn bind_fails_closed_without_local_addresses() {
        let int = bind_client(0).expect("bind succeeds on a healthy host");
        assert!(!int.local_ips.lock().unwrap().is_empty());
    }

    #[test]
    fn is_self_destined_classifies_correctly() {
        assert!(is_self_destined(&sa("127.0.0.1:7895"), 7895));
        assert!(!is_self_destined(&sa("8.8.8.8:7895"), 7895));
        assert!(!is_self_destined(&sa("127.0.0.1:80"), 7895));
    }

    #[tokio::test]
    async fn backed_up_flow_keeps_its_entry() {
        let (tx, rx) = mpsc::channel::<Bytes>(1);
        tx.try_send(Bytes::from_static(&[1])).unwrap();
        assert_eq!(
            send_stall_action(tx.try_send(Bytes::from_static(&[2]))),
            SendStall::KeepFlow
        );
        drop(rx);
        assert_eq!(
            send_stall_action(tx.try_send(Bytes::from_static(&[3]))),
            SendStall::DropFlow
        );
        let (tx2, rx2) = mpsc::channel::<Bytes>(1);
        assert_eq!(
            send_stall_action(tx2.try_send(Bytes::from_static(&[4]))),
            SendStall::Delivered
        );
        drop(rx2);
    }
}
