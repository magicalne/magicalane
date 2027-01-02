//! TUN mode: full transparent interception without iptables.
//!
//! A TUN device (`mgl0` on Linux, `utunN` on macOS, or an Android
//! `VpnService` fd passed directly to `serve_fd`) receives raw IP packets
//! terminated by an embedded TCP/IP stack (`smoltcp`):
//!
//! - TCP: each SYN creates a listening socket on the original destination;
//!   the handshake completes in the stack and the established stream is
//!   relayed through Tailscale `tsnet` (for tailnet destinations),
//!   DNS-over-TCP (port 53), or the routing engine (`fake-IP` domains ->
//!   rules -> tunnel or direct).
//! - UDP dst:53 (any destination IP): routed first to Tailscale MagicDNS
//!   when active and matching `100.100.100.100` / `*.ts.net` / peer host,
//!   otherwise answered according to `dns_mode` (`fakeip` with `fakeip_filter`
//!   and `aaaa`, or `tunnel`).
//! - other UDP: per-flow sockets relayed through Tailscale `tsnet`, the
//!   tunnel pool, or a local direct UDP socket.
//!
//! Clean-exit: routes are removed on desktop shutdown; `serve_fd` exits
//! cleanly when its `shutdown` watch fires (without calling `process::exit`).

pub mod routes;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::io::RawFd,
    sync::{Arc, RwLock},
    task::{Context, Poll as TaskPoll, Waker},
    time::{Duration, Instant},
};

use bytes::{Buf, BufMut, BytesMut};
use log::{debug, info, warn};
use smoltcp::{
    iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::{
        tcp::{Socket as TcpSocket, SocketBuffer as TcpBuffer},
        udp::{PacketBuffer, PacketMetadata, Socket as UdpSocket},
    },
    wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpStream, UdpSocket as TokioUdpSocket},
    sync::{Notify, mpsc, watch},
};
use tokio_util::sync::PollSender;

use crate::{
    config::DnsMode,
    connector::Connector,
    dns,
    proxy::{Proxy, RelayRole},
    routing::{Action, IpRanges, Target},
    tproxy::TproxyRouter,
};

pub const TUN_NAME: &str = "mgl0";
pub const TUN_ADDR: &str = "198.18.255.254";
pub const TUN_ADDR6: &str = "fc00:ffff:ffff:fffe::1";
pub const TAILSCALE_DNS_IP: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

type FlowKey = (SocketAddr, SocketAddr); // (app src, original dst)

// --------------------------------------------------------- runtime options

/// Global routing mode override controlled by mobile UI quick chips.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RoutingModeOverride {
    #[default]
    Rules,
    Global,
    Direct,
}

/// Parse Tailscale/Headscale advertised subnet CIDRs while ignoring default
/// exit-node routes (`0.0.0.0/0` and `::/0`) so they cannot hijack all
/// internet egress away from Magicalane's proxy routing rules.
pub fn parse_tailscale_subnets(cidrs: &[String]) -> IpRanges {
    let mut parsed = Vec::new();
    for c in cidrs {
        if let Some((ip_s, len_s)) = c.split_once('/')
            && let (Ok(ip), Ok(len)) = (ip_s.trim().parse::<IpAddr>(), len_s.trim().parse::<u8>())
        {
            if len == 0 {
                continue;
            }
            let max_len = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if len <= max_len {
                parsed.push((ip, len));
            }
        }
    }
    IpRanges::from_cidrs(&parsed)
}

/// Live Tailscale `tsnet` bridge configuration shared with `serve_fd`.
/// Updated hot without restarting the Android `VpnService`.
#[derive(Debug, Default)]
pub struct TailscaleBridgeState {
    pub socks_port: u16,
    pub udp_port: u16,
    pub dns_port: u16,
    /// Per-session random token authenticating loopback SOCKS5/UDP calls to `tsnet`.
    pub bridge_token: Option<String>,
    pub extra_subnets: IpRanges,
    pub magic_dns_suffix: Option<String>,
    pub peer_hosts: HashSet<String>,
    /// When built-in `tsnet` is disabled, route `100.64.0.0/10`,
    /// `fd7a:115c:a1e0::/48`, and `*.ts.net` through the proxy pool.
    pub route_via_proxy_fallback: bool,
}

impl TailscaleBridgeState {
    pub fn is_bridge_active(&self) -> bool {
        self.socks_port != 0
    }

    pub fn is_tailnet_ip(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                if o[0] == 100 && (64..=127).contains(&o[1]) {
                    return true;
                }
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                // fd7a:115c:a1e0::/48
                if s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0 {
                    return true;
                }
            }
        }
        self.extra_subnets.contains(ip)
    }

    pub fn is_tailnet_domain(&self, domain: &str) -> bool {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            return false;
        }
        if d.ends_with(".ts.net") {
            return true;
        }
        if let Some(suf) = &self.magic_dns_suffix {
            let s = suf
                .trim_end_matches('.')
                .trim_start_matches('.')
                .to_ascii_lowercase();
            if !s.is_empty() && d.ends_with(&format!(".{s}")) {
                return true;
            }
        }
        self.peer_hosts.contains(&d)
    }
}

/// Options controlling `serve_fd`.
pub struct TunServeOptions {
    pub tun_v4: Ipv4Addr,
    pub tun_v6: Ipv6Addr,
    pub mtu: usize,
    pub dns_mode: DnsMode,
    pub aaaa: dns::AaaaMode,
    pub v6_intercept: bool,
    pub fakeip_filter: Arc<RwLock<Vec<String>>>,
    pub drop_dot_853: bool,
    pub tailscale: Arc<RwLock<TailscaleBridgeState>>,
    pub routing_override: Arc<RwLock<RoutingModeOverride>>,
    pub shutdown: Option<watch::Receiver<bool>>,
}

impl Default for TunServeOptions {
    fn default() -> Self {
        Self {
            tun_v4: TUN_ADDR.parse().unwrap(),
            tun_v6: TUN_ADDR6.parse().unwrap(),
            mtu: 65535,
            dns_mode: DnsMode::FakeIp,
            aaaa: dns::AaaaMode::Auto,
            v6_intercept: true,
            fakeip_filter: Arc::new(RwLock::new(Vec::new())),
            drop_dot_853: false,
            tailscale: Arc::new(RwLock::new(TailscaleBridgeState::default())),
            routing_override: Arc::new(RwLock::new(RoutingModeOverride::Rules)),
            shutdown: None,
        }
    }
}

// ---------------------------------------------------------------- device

#[cfg(target_os = "linux")]
fn open_tun(name: &str) -> io::Result<(std::mem::ManuallyDrop<std::fs::File>, String)> {
    const TUNSETIFF: libc::c_ulong = 0x400454ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    let fd = unsafe {
        libc::open(
            c"/dev/net/tun".as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    const IFNAMSIZ: usize = 16;
    let mut ifr = [0u8; IFNAMSIZ + 2 + std::mem::size_of::<libc::c_short>()];
    for (i, b) in name.bytes().take(IFNAMSIZ - 1).enumerate() {
        ifr[i] = b;
    }
    let flags: i16 = IFF_TUN | IFF_NO_PI;
    ifr[IFNAMSIZ..IFNAMSIZ + 2].copy_from_slice(&flags.to_ne_bytes());
    let rc = unsafe { libc::ioctl(fd, TUNSETIFF, ifr.as_mut_ptr()) };
    if rc != 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    Ok((
        std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) }),
        name.to_string(),
    ))
}

#[cfg(target_os = "macos")]
fn open_tun(_name: &str) -> io::Result<(std::mem::ManuallyDrop<std::fs::File>, String)> {
    let fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if fd < 0 {
        let e = io::Error::last_os_error();
        log::warn!("utun: socket(PF_SYSTEM) failed: {e}");
        return Err(e);
    }
    #[repr(C)]
    struct CtlInfo {
        ctl_id: u32,
        ctl_name: [u8; 96],
    }
    const CTLIOCGINFO: libc::c_ulong = 0xC0644E03;
    let mut info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0u8; 96],
    };
    let name_bytes = b"com.apple.net.utun_control";
    info.ctl_name[..name_bytes.len()].copy_from_slice(name_bytes);
    let rc = unsafe {
        libc::ioctl(
            fd,
            CTLIOCGINFO,
            &mut info as *mut CtlInfo as *mut libc::c_void,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    #[repr(C)]
    struct SockaddrCtl {
        sc_len: u8,
        sc_family: u8,
        ss_sysaddr: u16,
        sc_id: u32,
        sc_unit: u32,
        spare: [u32; 5],
    }
    let sc = SockaddrCtl {
        sc_len: std::mem::size_of::<SockaddrCtl>() as u8,
        sc_family: libc::AF_SYSTEM as u8,
        ss_sysaddr: libc::AF_SYS_CONTROL as u16,
        sc_id: info.ctl_id,
        sc_unit: 0,
        spare: [0; 5],
    };
    let rc = unsafe {
        libc::connect(
            fd,
            &sc as *const SockaddrCtl as *const libc::sockaddr,
            std::mem::size_of::<SockaddrCtl>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    const SYSPROTO_CONTROL: libc::c_int = 2;
    const UTUN_OPT_IFNAME: libc::c_int = 2;
    let mut namebuf = [0u8; libc::IFNAMSIZ];
    let mut optlen = namebuf.len() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            namebuf.as_mut_ptr() as *mut libc::c_void,
            &mut optlen,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(e);
    }
    let nul = namebuf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(namebuf.len());
    let dev = std::str::from_utf8(&namebuf[..nul])
        .map_err(|_| io::Error::other("utun: non-utf8 interface name"))?
        .to_string();
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
    }
    log::info!("utun: device {dev} up (nonblocking)");
    Ok((
        std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) }),
        dev,
    ))
}

#[cfg(target_os = "macos")]
fn utun_strip(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 24 {
        return None;
    }
    let af = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    let af = if af == libc::AF_INET as u32 || af == libc::AF_INET6 as u32 {
        af
    } else {
        u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]])
    };
    if af != libc::AF_INET as u32 && af != libc::AF_INET6 as u32 {
        return None;
    }
    let pkt = &frame[4..];
    matches!(pkt.first().map(|b| b >> 4), Some(4) | Some(6)).then_some(pkt)
}

#[cfg(all(test, target_os = "macos"))]
fn utun_prepend(pkt: &[u8]) -> Vec<u8> {
    let af: u32 = if pkt.first().map(|b| b >> 4) == Some(6) {
        libc::AF_INET6 as u32
    } else {
        libc::AF_INET as u32
    };
    let mut frame = Vec::with_capacity(4 + pkt.len());
    frame.extend_from_slice(&af.to_be_bytes());
    frame.extend_from_slice(pkt);
    frame
}

#[cfg(all(test, target_os = "macos"))]
mod mac_tests {
    use super::*;

    #[test]
    fn utun_framing_roundtrip() {
        let pkt = [0x45u8, 0x00, 0x00, 0x28];
        let frame = utun_prepend(&pkt);
        assert_eq!(&frame[..4], &[0, 0, 0, libc::AF_INET as u8]);
        assert_eq!(utun_strip(&frame), Some(&pkt[..]));
        let pkt6 = [0x60u8, 0x00, 0x00, 0x00];
        let frame6 = utun_prepend(&pkt6);
        assert_eq!(&frame6[..4], &[0, 0, 0, libc::AF_INET6 as u8]);
        assert_eq!(utun_strip(&frame6), Some(&pkt6[..]));
    }

    #[test]
    fn utun_strip_rejects_garbage() {
        assert!(utun_strip(&[0u8; 32]).is_none());
        assert!(utun_strip(&[0, 0, 0, 2, 0x45]).is_none());
    }
}

fn write_all_tun_fd(fd: RawFd, buf: &[u8]) {
    let mut off = 0;
    while off < buf.len() {
        let n = unsafe {
            libc::write(
                fd,
                buf[off..].as_ptr() as *const libc::c_void,
                buf.len() - off,
            )
        };
        if n <= 0 {
            break; // WouldBlock: drop (TCP retransmits)
        }
        off += n as usize;
    }
}

fn internet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut pending: Option<u8> = None;
    for part in parts {
        let mut idx = 0usize;
        if let Some(prev) = pending.take() {
            if let Some(&first) = part.first() {
                sum += u16::from_be_bytes([prev, first]) as u32;
                idx = 1;
            } else {
                pending = Some(prev);
                continue;
            }
        }
        let slice = &part[idx..];
        let (chunks, remainder) = slice.as_chunks::<2>();
        for &c in chunks {
            sum += u16::from_be_bytes(c) as u32;
        }
        if let Some(&rem) = remainder.first() {
            pending = Some(rem);
        }
    }
    if let Some(last) = pending {
        sum += u16::from_be_bytes([last, 0]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a complete IPv4/IPv6 + UDP reply packet directly into `out`
/// (with the 4-byte AF prefix on macOS utun), avoiding allocating a 256 KiB
/// smoltcp `UdpSocket` per DNS flow.
fn write_udp_reply_packet(
    out: &mut [u8],
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) -> Option<usize> {
    #[cfg(target_os = "macos")]
    let hdr_off = 4usize;
    #[cfg(not(target_os = "macos"))]
    let hdr_off = 0usize;

    let udp_len = 8usize.checked_add(payload.len())?;
    if udp_len > u16::MAX as usize {
        return None;
    }
    match (src, dst) {
        (SocketAddr::V4(s4), SocketAddr::V4(d4)) => {
            let total = 20usize.checked_add(udp_len)?;
            if total > u16::MAX as usize || hdr_off + total > out.len() {
                return None;
            }
            #[cfg(target_os = "macos")]
            out[..4].copy_from_slice(&(libc::AF_INET as u32).to_be_bytes());
            let pkt = &mut out[hdr_off..hdr_off + total];
            pkt[..20].fill(0);
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&s4.ip().octets());
            pkt[16..20].copy_from_slice(&d4.ip().octets());
            let ip_csum = internet_checksum(&[&pkt[..20]]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            pkt[20..22].copy_from_slice(&s4.port().to_be_bytes());
            pkt[22..24].copy_from_slice(&d4.port().to_be_bytes());
            pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[26..28].fill(0);
            pkt[28..].copy_from_slice(payload);

            let mut pseudo = [0u8; 12];
            pseudo[0..4].copy_from_slice(&s4.ip().octets());
            pseudo[4..8].copy_from_slice(&d4.ip().octets());
            pseudo[9] = 17;
            pseudo[10..12].copy_from_slice(&(udp_len as u16).to_be_bytes());
            let mut udp_csum = internet_checksum(&[&pseudo, &pkt[20..]]);
            if udp_csum == 0 {
                udp_csum = 0xFFFF;
            }
            pkt[26..28].copy_from_slice(&udp_csum.to_be_bytes());
            Some(hdr_off + total)
        }
        (SocketAddr::V6(s6), SocketAddr::V6(d6)) => {
            let total = 40usize.checked_add(udp_len)?;
            if hdr_off + total > out.len() {
                return None;
            }
            #[cfg(target_os = "macos")]
            out[..4].copy_from_slice(&(libc::AF_INET6 as u32).to_be_bytes());
            let pkt = &mut out[hdr_off..hdr_off + total];
            pkt[..40].fill(0);
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s6.ip().octets());
            pkt[24..40].copy_from_slice(&d6.ip().octets());

            pkt[40..42].copy_from_slice(&s6.port().to_be_bytes());
            pkt[42..44].copy_from_slice(&d6.port().to_be_bytes());
            pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[46..48].fill(0);
            pkt[48..].copy_from_slice(payload);

            let mut pseudo = [0u8; 40];
            pseudo[0..16].copy_from_slice(&s6.ip().octets());
            pseudo[16..32].copy_from_slice(&d6.ip().octets());
            pseudo[32..36].copy_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo[39] = 17;
            let mut udp_csum = internet_checksum(&[&pseudo, &pkt[40..]]);
            if udp_csum == 0 {
                udp_csum = 0xFFFF;
            }
            pkt[46..48].copy_from_slice(&udp_csum.to_be_bytes());
            Some(hdr_off + total)
        }
        _ => None,
    }
}

fn send_dns_reply(
    fd: RawFd,
    scratch: &mut Vec<u8>,
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
) {
    let need = 48 + payload.len();
    if scratch.len() < need {
        scratch.resize(need, 0);
    }
    if let Some(len) = write_udp_reply_packet(scratch, src, dst, payload) {
        write_all_tun_fd(fd, &scratch[..len]);
    }
}

struct TunPhy {
    fd: RawFd,
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_buf: Vec<u8>,
}

struct PhyRx {
    buf: Vec<u8>,
}
impl RxToken for PhyRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buf)
    }
}
struct PhyTx<'a> {
    fd: RawFd,
    buf: &'a mut Vec<u8>,
}
impl TxToken for PhyTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        #[cfg(target_os = "macos")]
        let hdr_off = 4usize;
        #[cfg(not(target_os = "macos"))]
        let hdr_off = 0usize;

        let need = hdr_off + len;
        if self.buf.len() < need {
            self.buf.resize(need, 0);
        }
        let r = f(&mut self.buf[hdr_off..need]);
        #[cfg(target_os = "macos")]
        {
            let af: u32 = if self.buf[hdr_off..need].first().map(|b| b >> 4) == Some(6) {
                libc::AF_INET6 as u32
            } else {
                libc::AF_INET as u32
            };
            self.buf[..4].copy_from_slice(&af.to_be_bytes());
        }
        write_all_tun_fd(self.fd, &self.buf[..need]);
        r
    }
}

impl Device for TunPhy {
    type RxToken<'a> = PhyRx;
    type TxToken<'a> = PhyTx<'a>;

    fn receive(
        &mut self,
        _t: smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buf = self.rx_queue.pop_front()?;
        Some((
            PhyRx { buf },
            PhyTx {
                fd: self.fd,
                buf: &mut self.tx_buf,
            },
        ))
    }
    fn transmit(&mut self, _t: smoltcp::time::Instant) -> Option<Self::TxToken<'_>> {
        Some(PhyTx {
            fd: self.fd,
            buf: &mut self.tx_buf,
        })
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut c = DeviceCapabilities::default();
        c.medium = Medium::Ip;
        c.max_transmission_unit = self.mtu.max(576);
        c
    }
}

// ------------------------------------------------------------ byte queue

/// Contiguous byte queue with waker for the app-facing read side of TCP flows.
#[derive(Default)]
pub struct ByteQueue {
    q: BytesMut,
    closed: bool,
    waker: Option<Waker>,
}

impl ByteQueue {
    fn push(&mut self, data: &[u8]) {
        self.q.extend_from_slice(data);
        if let Some(w) = self.waker.take() {
            w.wake();
        }
    }
    fn close(&mut self) {
        self.closed = true;
        if let Some(w) = self.waker.take() {
            w.wake();
        }
    }
}

/// Async stream bridging an established smoltcp TCP socket to a relay.
pub struct TunStream {
    from_stack: Arc<std::sync::Mutex<ByteQueue>>,
    to_stack: PollSender<Vec<u8>>,
    tx_wake: Arc<Notify>,
}

impl AsyncRead for TunStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> TaskPoll<io::Result<()>> {
        let mut q = self.from_stack.lock().unwrap();
        if q.q.is_empty() {
            if q.closed {
                return TaskPoll::Ready(Ok(()));
            }
            q.waker = Some(cx.waker().clone());
            return TaskPoll::Pending;
        }
        let n = q.q.len().min(buf.remaining());
        buf.put_slice(&q.q[..n]);
        q.q.advance(n);
        if q.q.is_empty() && q.q.capacity() > 64 * 1024 {
            q.q = BytesMut::new();
        }
        TaskPoll::Ready(Ok(()))
    }
}

impl AsyncWrite for TunStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> TaskPoll<io::Result<usize>> {
        if buf.is_empty() {
            return TaskPoll::Ready(Ok(0));
        }
        match self.to_stack.poll_reserve(cx) {
            TaskPoll::Ready(Ok(())) => {
                if self.to_stack.send_item(buf.to_vec()).is_err() {
                    return TaskPoll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "tun stack gone",
                    )));
                }
                self.tx_wake.notify_one();
                TaskPoll::Ready(Ok(buf.len()))
            }
            TaskPoll::Ready(Err(_)) => TaskPoll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tun stack gone",
            ))),
            TaskPoll::Pending => TaskPoll::Pending,
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> TaskPoll<io::Result<()>> {
        self.tx_wake.notify_one();
        TaskPoll::Ready(Ok(()))
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> TaskPoll<io::Result<()>> {
        self.to_stack.close();
        self.tx_wake.notify_one();
        TaskPoll::Ready(Ok(()))
    }
}

struct TcpFlow {
    handle: SocketHandle,
    dst: SocketAddr,
    from_stack: Arc<std::sync::Mutex<ByteQueue>>,
    to_stack: mpsc::Receiver<Vec<u8>>,
    pending_tx: VecDeque<Vec<u8>>,
    write_closed: bool,
    fin_sent: bool,
}

struct UdpFlow {
    handle: SocketHandle,
    to_relay: mpsc::Sender<Vec<u8>>,
    from_relay: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    last_seen: Instant,
}

// ---------------------------------------------------------------- serve

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub async fn serve(
    pool: crate::tunnel::ProxyPool,
    router: TproxyRouter,
    bandwidth: usize,
    server_ips: Vec<Ipv4Addr>,
) -> anyhow::Result<()> {
    let (_file, dev) = open_tun(TUN_NAME)?;
    let fd = _file.as_raw_fd();
    *TUN_DEV.lock().unwrap() = Some(dev.clone());
    routes::tun_apply(&dev, TUN_ADDR, TUN_ADDR6, &server_ips)?;
    info!("tun: {dev} up ({TUN_ADDR}/{TUN_ADDR6}); default route via {dev}");
    serve_fd(fd, TunServeOptions::default(), pool, router, bandwidth).await
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub async fn serve(
    _pool: crate::tunnel::ProxyPool,
    _router: TproxyRouter,
    _bandwidth: usize,
    _server_ips: Vec<Ipv4Addr>,
) -> anyhow::Result<()> {
    anyhow::bail!("tun::serve() is desktop-only; pass an existing fd to tun::serve_fd()")
}

/// Run the embedded smoltcp TCP/IP stack over an already-open TUN fd
/// (Android `VpnService.establish().detachFd()`, desktop `open_tun`, or a
/// socketpair in unit tests). Does NOT close `fd` on return unless the
/// caller owns and closes it.
pub async fn serve_fd(
    fd: RawFd,
    mut opts: TunServeOptions,
    pool: crate::tunnel::ProxyPool,
    router: TproxyRouter,
    bandwidth: usize,
) -> anyhow::Result<()> {
    // Ensure non-blocking mode on the fd (Android detached VPN fds may be blocking).
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 && (flags & libc::O_NONBLOCK) == 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    let dup_fd = unsafe { libc::dup(fd) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: `dup_fd` is a freshly duplicated valid owned fd, and `OwnedFd`
    // keeps it open for the entire lifetime of `async_fd`.
    let async_fd = unsafe {
        let owned = <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(dup_fd);
        tokio::io::unix::AsyncFd::<std::os::fd::OwnedFd>::register(owned)
            .map_err(|e| e.into_parts().1)?
    };

    let mut phy = TunPhy {
        fd,
        mtu: opts.mtu,
        rx_queue: VecDeque::new(),
        tx_buf: vec![0u8; opts.mtu.max(2048) + 4],
    };
    let start = Instant::now();
    let now_smol = || smoltcp::time::Instant::from_millis(start.elapsed().as_millis() as i64);

    let cfg = IfaceConfig::new(HardwareAddress::Ip);
    let mut iface = Interface::new(cfg, &mut phy, now_smol());
    iface.update_ip_addrs(|a| {
        a.push(IpCidr::new(IpAddress::Ipv4(opts.tun_v4), 32)).ok();
        a.push(IpCidr::new(IpAddress::Ipv6(opts.tun_v6), 128)).ok();
    });
    iface.set_any_ip(true);

    let mut sockets = SocketSet::new(Vec::new());
    let mut tcp_flows: HashMap<FlowKey, TcpFlow> = HashMap::new();
    let mut udp_flows: HashMap<FlowKey, UdpFlow> = HashMap::new();
    let (dns_reply_tx, mut dns_reply_rx) = mpsc::channel::<(SocketAddr, SocketAddr, Vec<u8>)>(256);
    let tx_wake = Arc::new(Notify::new());
    let mut last_maintenance = Instant::now();
    let mut last_udp_reap = Instant::now();
    let mut read_buf = vec![0u8; 65535];
    let mut closed_tcp: Vec<FlowKey> = Vec::new();
    let mut expired_udp: Vec<FlowKey> = Vec::new();

    let mut shutdown_rx = opts.shutdown.take();
    let mut pending_packets: Vec<Vec<u8>> = Vec::new();

    loop {
        if let Some(rx) = &shutdown_rx
            && *rx.borrow()
        {
            info!("tun: shutdown requested");
            break;
        }

        // Only wake for active smoltcp timers; sleep indefinitely when idle with no flows.
        let poll_wait = iface.poll_delay(now_smol(), &sockets).map(|d| {
            Duration::from_micros(d.total_micros())
                .clamp(Duration::from_millis(1), Duration::from_secs(1))
        });

        pending_packets.clear();
        tokio::select! {
            ready = async_fd.readable() => {
                let mut guard = match ready {
                    Ok(g) => g,
                    Err(e) => return Err(anyhow::anyhow!("tun fd: {}", e)),
                };
                let mut hit_would_block = false;
                loop {
                    let n = unsafe {
                        libc::read(fd, read_buf.as_mut_ptr() as *mut libc::c_void, read_buf.len())
                    };
                    if n == 0 {
                        info!("tun: fd reached EOF");
                        return Ok(());
                    }
                    if n < 0 {
                        let err = io::Error::last_os_error();
                        match err.kind() {
                            io::ErrorKind::WouldBlock => {
                                hit_would_block = true;
                                break;
                            }
                            io::ErrorKind::Interrupted => continue,
                            _ => return Err(anyhow::anyhow!("tun read failed: {err}")),
                        }
                    }
                    let slice = &read_buf[..n as usize];
                    #[cfg(target_os = "macos")]
                    let Some(pkt) = utun_strip(slice) else {
                        continue;
                    };
                    #[cfg(not(target_os = "macos"))]
                    let pkt = slice;
                    pending_packets.push(pkt.to_vec());
                    if pending_packets.len() >= 128 {
                        break;
                    }
                }
                if hit_would_block {
                    guard.clear_ready();
                } else {
                    guard.retain_ready();
                }
            }
            _ = tx_wake.notified() => {}
            _ = async {
                match poll_wait {
                    Some(d) => tokio::time::sleep(d).await,
                    None if tcp_flows.is_empty() && udp_flows.is_empty() => {
                        std::future::pending::<()>().await
                    }
                    None => tokio::time::sleep(Duration::from_secs(1)).await,
                }
            } => {}
            _ = wait_shutdown(&mut shutdown_rx) => {
                info!("tun: shutdown signal received");
                break;
            }
        }

        // Write any completed async DNS replies straight onto the TUN fd.
        while let Ok((dns_src, client_dst, resp)) = dns_reply_rx.try_recv() {
            send_dns_reply(phy.fd, &mut phy.tx_buf, dns_src, client_dst, &resp);
        }

        for pkt in pending_packets.drain(..) {
            dispatch_ingress(
                pkt,
                &mut phy,
                &mut sockets,
                &mut tcp_flows,
                &mut udp_flows,
                &dns_reply_tx,
                &router,
                &pool,
                bandwidth,
                &opts,
                &tx_wake,
            );
        }

        // ---- pump app->stack channel data into TCP sockets in strict FIFO order
        for flow in tcp_flows.values_mut() {
            let sock = sockets.get_mut::<TcpSocket>(flow.handle);
            while let Some(front) = flow.pending_tx.front() {
                if !sock.can_send() {
                    break;
                }
                match sock.send_slice(front) {
                    Ok(sent) if sent == front.len() => {
                        flow.pending_tx.pop_front();
                    }
                    Ok(sent) if sent > 0 => {
                        flow.pending_tx[0].drain(..sent);
                        break;
                    }
                    _ => break,
                }
            }
            if flow.pending_tx.is_empty() && !flow.write_closed {
                loop {
                    match flow.to_stack.try_recv() {
                        Ok(data) => {
                            if sock.can_send() {
                                match sock.send_slice(&data) {
                                    Ok(sent) if sent == data.len() => {}
                                    Ok(sent) if sent > 0 => {
                                        flow.pending_tx.push_back(data[sent..].to_vec());
                                        break;
                                    }
                                    _ => {
                                        flow.pending_tx.push_back(data);
                                        break;
                                    }
                                }
                            } else {
                                flow.pending_tx.push_back(data);
                                break;
                            }
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            flow.write_closed = true;
                            break;
                        }
                    }
                }
            }
            if flow.write_closed && flow.pending_tx.is_empty() && !flow.fin_sent {
                sock.close();
                flow.fin_sent = true;
            }
        }

        // ---- run the stack with real monotonic time
        let now = now_smol();
        iface.poll(now, &mut phy, &mut sockets);
        if last_maintenance.elapsed() >= Duration::from_millis(500) {
            iface.poll_maintenance(now);
            last_maintenance = Instant::now();
        }

        // ---- TCP sockets -> app channels (zero-copy recv closure); close detection
        closed_tcp.clear();
        for (&k, flow) in tcp_flows.iter_mut() {
            {
                let sock = sockets.get_mut::<TcpSocket>(flow.handle);
                let mut q = flow.from_stack.lock().unwrap();
                while sock.can_recv() && q.q.len() <= (1 << 20) {
                    let mut got = 0usize;
                    let res = sock.recv(|slice| {
                        if !slice.is_empty() {
                            q.push(slice);
                            got = slice.len();
                        }
                        (got, ())
                    });
                    if res.is_err() || got == 0 {
                        break;
                    }
                }
            }
            let sock = sockets.get_mut::<TcpSocket>(flow.handle);
            let state = sock.state();
            let closed = state == smoltcp::socket::tcp::State::Closed
                || (!sock.is_active()
                    && state != smoltcp::socket::tcp::State::Listen
                    && flow.from_stack.lock().unwrap().q.is_empty());
            if closed {
                closed_tcp.push(k);
            }
        }
        for k in closed_tcp.drain(..) {
            if let Some(flow) = tcp_flows.remove(&k) {
                flow.from_stack.lock().unwrap().close();
                sockets.remove(flow.handle);
                debug!("tun: tcp {} -> {} closed", k.0, flow.dst);
            }
        }

        // ---- UDP: relay channels both ways (exact-sized slice copy)
        let mut sent_udp = false;
        for flow in udp_flows.values_mut() {
            let sock = sockets.get_mut::<UdpSocket>(flow.handle);
            while let Ok((back_src, data)) = flow.from_relay.try_recv() {
                if sock.send_slice(&data, to_smoltcp_ep(back_src)).is_err() {
                    warn!("tun: udp send_slice failed (buffer full)");
                } else {
                    flow.last_seen = Instant::now();
                    sent_udp = true;
                }
            }
            while sock.can_recv() {
                match sock.recv() {
                    Ok((slice, _meta)) => {
                        flow.last_seen = Instant::now();
                        if flow.to_relay.try_send(slice.to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        if sent_udp {
            iface.poll(now_smol(), &mut phy, &mut sockets);
        }

        // Reap expired UDP flows at ~1 Hz instead of every packet batch.
        if last_udp_reap.elapsed() >= Duration::from_secs(1) {
            last_udp_reap = Instant::now();
            expired_udp.clear();
            for (&k, f) in &udp_flows {
                if f.last_seen.elapsed() >= Duration::from_secs(30) {
                    expired_udp.push(k);
                }
            }
            for k in expired_udp.drain(..) {
                if let Some(f) = udp_flows.remove(&k) {
                    sockets.remove(f.handle);
                    debug!("tun: udp {k:?} reaped");
                }
            }
        }
    }

    // Clean teardown of all flows.
    for (_, flow) in tcp_flows.drain() {
        flow.from_stack.lock().unwrap().close();
        sockets.remove(flow.handle);
    }
    for (_, flow) in udp_flows.drain() {
        sockets.remove(flow.handle);
    }
    Ok(())
}

async fn wait_shutdown(rx: &mut Option<watch::Receiver<bool>>) {
    match rx {
        Some(r) => {
            while !*r.borrow() {
                if r.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        }
        None => std::future::pending::<()>().await,
    }
}

fn to_smoltcp_ep(a: SocketAddr) -> IpEndpoint {
    IpEndpoint::new(
        match a.ip() {
            IpAddr::V4(v4) => IpAddress::Ipv4(v4),
            IpAddr::V6(v6) => IpAddress::Ipv6(v6),
        },
        a.port(),
    )
}

/// Snoop one inbound packet (moved by value): feed smoltcp or handle DNS directly.
#[allow(clippy::too_many_arguments)]
fn dispatch_ingress(
    pkt: Vec<u8>,
    phy: &mut TunPhy,
    sockets: &mut SocketSet,
    tcp_flows: &mut HashMap<FlowKey, TcpFlow>,
    udp_flows: &mut HashMap<FlowKey, UdpFlow>,
    dns_reply_tx: &mpsc::Sender<(SocketAddr, SocketAddr, Vec<u8>)>,
    router: &TproxyRouter,
    pool: &crate::tunnel::ProxyPool,
    bandwidth: usize,
    opts: &TunServeOptions,
    tx_wake: &Arc<Notify>,
) {
    let Some((src_ip, dst_ip, proto, off)) = parse_ip(&pkt) else {
        return;
    };
    match proto {
        6 => {
            if pkt.len() < off + 20 {
                phy.rx_queue.push_back(pkt);
                return;
            }
            let sport = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
            let dport = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
            let flags = pkt[off + 13];
            let key = (
                SocketAddr::new(src_ip, sport),
                SocketAddr::new(dst_ip, dport),
            );
            if opts.drop_dot_853 && dport == 853 && opts.dns_mode == DnsMode::FakeIp {
                phy.rx_queue.push_back(pkt);
                return;
            }
            if flags & 0x12 == 0x02 && !tcp_flows.contains_key(&key) {
                let buf_sz = if opts.mtu <= 2000 {
                    64 * 1024
                } else {
                    128 * 1024
                };
                let rx = TcpBuffer::new(vec![0u8; buf_sz]);
                let tx = TcpBuffer::new(vec![0u8; buf_sz]);
                let mut sock = TcpSocket::new(rx, tx);
                if sock.listen(to_smoltcp_ep(key.1)).is_err() {
                    warn!("tun: listen {} failed", key.1);
                    return;
                }
                let handle = sockets.add(sock);
                let (tx_ch, rx_ch) = mpsc::channel::<Vec<u8>>(64);
                let from_stack = Arc::new(std::sync::Mutex::new(ByteQueue::default()));
                let stream = TunStream {
                    from_stack: from_stack.clone(),
                    to_stack: PollSender::new(tx_ch),
                    tx_wake: tx_wake.clone(),
                };
                debug!("tun: tcp flow {} -> {}", key.0, key.1);
                if dport == 53 && opts.dns_mode != DnsMode::Off {
                    spawn_dns_tcp_relay(
                        stream,
                        dst_ip,
                        router.clone(),
                        pool.clone(),
                        opts.dns_mode,
                        opts.aaaa,
                        opts.v6_intercept,
                        opts.fakeip_filter.clone(),
                        opts.tailscale.clone(),
                    );
                } else {
                    spawn_tcp_relay(
                        key,
                        stream,
                        router.clone(),
                        pool.clone(),
                        bandwidth,
                        opts.tailscale.clone(),
                        opts.routing_override.clone(),
                    );
                }
                tcp_flows.insert(
                    key,
                    TcpFlow {
                        handle,
                        dst: key.1,
                        from_stack,
                        to_stack: rx_ch,
                        pending_tx: VecDeque::new(),
                        write_closed: false,
                        fin_sent: false,
                    },
                );
            }
            phy.rx_queue.push_back(pkt);
        }
        17 => {
            if pkt.len() < off + 8 {
                return;
            }
            let sport = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
            let dport = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
            let src = SocketAddr::new(src_ip, sport);
            let dst = SocketAddr::new(dst_ip, dport);
            let key = (src, dst);
            let ulen = u16::from_be_bytes([pkt[off + 4], pkt[off + 5]]) as usize;
            let payload = pkt
                .get(off + 8..off + ulen.min(pkt.len() - off))
                .unwrap_or(&[]);

            if dport == 53 && opts.dns_mode != DnsMode::Off {
                handle_dns_udp(
                    phy,
                    dns_reply_tx,
                    src,
                    dst,
                    payload,
                    router,
                    pool,
                    opts,
                    tx_wake,
                );
                return;
            }

            if !udp_flows.contains_key(&key) {
                let (to_relay_tx, to_relay_rx) = mpsc::channel::<Vec<u8>>(64);
                let (from_relay_tx, from_relay_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(64);
                spawn_udp_relay(
                    key,
                    to_relay_rx,
                    from_relay_tx,
                    router.clone(),
                    pool.clone(),
                    opts.tailscale.clone(),
                    opts.routing_override.clone(),
                    tx_wake.clone(),
                );
                ensure_udp_flow(
                    sockets,
                    udp_flows,
                    &key,
                    dst,
                    opts.mtu,
                    to_relay_tx,
                    from_relay_rx,
                );
            }
            if let Some(f) = udp_flows.get_mut(&key) {
                f.last_seen = Instant::now();
            }
            phy.rx_queue.push_back(pkt);
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_dns_udp(
    phy: &mut TunPhy,
    dns_reply_tx: &mpsc::Sender<(SocketAddr, SocketAddr, Vec<u8>)>,
    src: SocketAddr,
    dst: SocketAddr,
    payload: &[u8],
    router: &TproxyRouter,
    pool: &crate::tunnel::ProxyPool,
    opts: &TunServeOptions,
    tx_wake: &Arc<Notify>,
) {
    let Some(q) = dns::proto::parse_query(payload) else {
        return;
    };
    let (ts_dns_port, is_ts, ts_proxy_fb) = {
        let ts = opts.tailscale.read().unwrap();
        let hit = dst.ip() == IpAddr::V4(TAILSCALE_DNS_IP) || ts.is_tailnet_domain(&q.domain);
        (ts.dns_port, hit, ts.route_via_proxy_fallback)
    };
    let is_filtered = opts
        .fakeip_filter
        .read()
        .unwrap()
        .iter()
        .any(|f| suffix_matches(&q.domain, f));

    let sync_reply = if is_ts && (ts_dns_port != 0 || ts_proxy_fb) {
        None
    } else if opts.dns_mode == DnsMode::FakeIp && !is_filtered {
        match q.qtype {
            dns::proto::QTYPE_A => Some(dns::proto::build_a_response(
                &q,
                router.fake_map.assign_v4(&q.domain),
            )),
            dns::proto::QTYPE_AAAA => {
                let fake_v6 = match opts.aaaa {
                    dns::AaaaMode::Fake => true,
                    dns::AaaaMode::Empty => false,
                    dns::AaaaMode::Auto => opts.v6_intercept,
                };
                if fake_v6 {
                    Some(dns::proto::build_aaaa_response(
                        &q,
                        router.fake_map.assign_v6(&q.domain),
                    ))
                } else {
                    Some(dns::proto::build_empty_response(&q))
                }
            }
            dns::proto::QTYPE_PTR => Some(dns::proto::build_nxdomain(&q)),
            _ => None,
        }
    } else {
        None
    };

    if let Some(resp) = sync_reply {
        send_dns_reply(phy.fd, &mut phy.tx_buf, dst, src, &resp);
        return;
    }

    let query = payload.to_vec();
    let dst_ip = dst.ip();
    let router = router.clone();
    let pool = pool.clone();
    let dns_mode = opts.dns_mode;
    let aaaa = opts.aaaa;
    let v6_intercept = opts.v6_intercept;
    let fakeip_filter = opts.fakeip_filter.clone();
    let tailscale = opts.tailscale.clone();
    let wake = tx_wake.clone();
    let reply_tx = dns_reply_tx.clone();
    tokio::spawn(async move {
        if let Ok(resp) = resolve_dns_async(
            query,
            dst_ip,
            &router,
            &pool,
            dns_mode,
            aaaa,
            v6_intercept,
            &fakeip_filter,
            &tailscale,
        )
        .await
        {
            let _ = reply_tx.send((dst, src, resp)).await;
            wake.notify_one();
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn resolve_dns_async(
    query: Vec<u8>,
    dst_ip: IpAddr,
    router: &TproxyRouter,
    pool: &crate::tunnel::ProxyPool,
    dns_mode: DnsMode,
    aaaa: dns::AaaaMode,
    v6_intercept: bool,
    fakeip_filter: &Arc<RwLock<Vec<String>>>,
    tailscale: &Arc<RwLock<TailscaleBridgeState>>,
) -> io::Result<Vec<u8>> {
    let q_domain = dns::proto::parse_query(&query).map(|q| q.domain);
    let (ts_dns_port, is_ts, ts_proxy_fb) = {
        let ts = tailscale.read().unwrap();
        let hit = dst_ip == IpAddr::V4(TAILSCALE_DNS_IP)
            || q_domain
                .as_deref()
                .map(|d| ts.is_tailnet_domain(d))
                .unwrap_or(false);
        (ts.dns_port, hit, ts.route_via_proxy_fallback)
    };
    if is_ts && ts_dns_port != 0 {
        return query_udp_local(ts_dns_port, &query).await;
    }
    if is_ts && ts_proxy_fb {
        return dns::query_once(pool.clone(), &query).await;
    }
    if dns_mode == DnsMode::FakeIp {
        dns::answer_fakeip(
            router.fake_map.clone(),
            aaaa,
            v6_intercept,
            fakeip_filter.clone(),
            router.direct.resolver(),
            pool.clone(),
            query,
        )
        .await
    } else {
        dns::query_once(pool.clone(), &query).await
    }
}

async fn query_udp_local(port: u16, query: &[u8]) -> io::Result<Vec<u8>> {
    let sock = TokioUdpSocket::bind("127.0.0.1:0").await?;
    sock.send_to(query, SocketAddr::from(([127, 0, 0, 1], port)))
        .await?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(4), sock.recv_from(&mut buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "tailscale dns timeout"))??;
    buf.truncate(n);
    Ok(buf)
}

#[allow(clippy::too_many_arguments)]
fn spawn_dns_tcp_relay(
    mut stream: TunStream,
    dst_ip: IpAddr,
    router: TproxyRouter,
    pool: crate::tunnel::ProxyPool,
    dns_mode: DnsMode,
    aaaa: dns::AaaaMode,
    v6_intercept: bool,
    fakeip_filter: Arc<RwLock<Vec<String>>>,
    tailscale: Arc<RwLock<TailscaleBridgeState>>,
) {
    tokio::spawn(async move {
        loop {
            let mut hdr = [0u8; 2];
            if !tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut hdr))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false)
            {
                break;
            }
            let len = u16::from_be_bytes(hdr) as usize;
            if len == 0 {
                break;
            }
            let mut q = vec![0u8; len];
            if stream.read_exact(&mut q).await.is_err() {
                break;
            }
            let Ok(resp) = resolve_dns_async(
                q,
                dst_ip,
                &router,
                &pool,
                dns_mode,
                aaaa,
                v6_intercept,
                &fakeip_filter,
                &tailscale,
            )
            .await
            else {
                break;
            };
            let mut frame = Vec::with_capacity(2 + resp.len());
            frame.put_u16(resp.len() as u16);
            frame.extend_from_slice(&resp);
            if stream.write_all(&frame).await.is_err() {
                break;
            }
            let _ = stream.flush().await;
        }
    });
}

fn ensure_udp_flow(
    sockets: &mut SocketSet,
    udp_flows: &mut HashMap<FlowKey, UdpFlow>,
    key: &FlowKey,
    bind_dst: SocketAddr,
    mtu: usize,
    to_relay: mpsc::Sender<Vec<u8>>,
    from_relay: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
) {
    if udp_flows.contains_key(key) {
        return;
    }
    let buf_sz = (mtu.saturating_mul(16)).clamp(16 * 1024, 32 * 1024);
    let mut sock = UdpSocket::new(
        PacketBuffer::new(vec![PacketMetadata::EMPTY; 16], vec![0u8; buf_sz]),
        PacketBuffer::new(vec![PacketMetadata::EMPTY; 16], vec![0u8; buf_sz]),
    );
    if sock.bind(to_smoltcp_ep(bind_dst)).is_err() {
        warn!("tun: udp bind {bind_dst} failed");
    }
    let handle = sockets.add(sock);
    udp_flows.insert(
        *key,
        UdpFlow {
            handle,
            to_relay,
            from_relay,
            last_seen: Instant::now(),
        },
    );
}

#[derive(Debug, Clone)]
enum RouteTarget {
    TailscaleBridge {
        socks_port: u16,
        udp_port: u16,
        bridge_token: Option<String>,
    },
    Tunnel,
    Direct,
}

fn classify_dst(
    router: &TproxyRouter,
    dst: SocketAddr,
    tailscale: &Arc<RwLock<TailscaleBridgeState>>,
    routing_override: &Arc<RwLock<RoutingModeOverride>>,
) -> (
    crate::socks5::proto::Addr,
    crate::routing::Decision,
    RouteTarget,
) {
    let maybe_domain = router.fake_map.lookup(dst.ip());
    let (socks_port, udp_port, bridge_token, is_ts, ts_proxy_fb) = {
        let ts = tailscale.read().unwrap();
        let hit = ts.is_tailnet_ip(dst.ip())
            || maybe_domain
                .as_deref()
                .map(|d| ts.is_tailnet_domain(d))
                .unwrap_or(false);
        (
            ts.socks_port,
            ts.udp_port,
            ts.bridge_token.clone(),
            hit,
            ts.route_via_proxy_fallback,
        )
    };
    let addr = match &maybe_domain {
        Some(domain) => {
            crate::socks5::proto::Addr::DomainName(domain.as_bytes().to_vec(), dst.port())
        }
        None => crate::socks5::proto::Addr::SocketAddr(dst),
    };
    if is_ts {
        if socks_port != 0 {
            return (
                addr,
                crate::routing::Decision::proxy(),
                RouteTarget::TailscaleBridge {
                    socks_port,
                    udp_port,
                    bridge_token,
                },
            );
        }
        if ts_proxy_fb {
            return (addr, crate::routing::Decision::proxy(), RouteTarget::Tunnel);
        }
    }
    let ov = *routing_override.read().unwrap();
    let decision = match ov {
        RoutingModeOverride::Global => crate::routing::Decision::proxy(),
        RoutingModeOverride::Direct => crate::routing::Decision::direct(),
        RoutingModeOverride::Rules => match &maybe_domain {
            Some(domain) => router.routing.decide(Target::Domain(domain)),
            None => router.routing.decide(Target::Ip(dst.ip())),
        },
    };
    let target = match decision.action {
        Action::Proxy => RouteTarget::Tunnel,
        Action::Direct => RouteTarget::Direct,
    };
    (addr, decision, target)
}

pub async fn dial_local_socks5(
    socks_port: u16,
    addr: &crate::socks5::proto::Addr,
    bridge_token: Option<&str>,
) -> io::Result<TcpStream> {
    let mut s = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], socks_port))).await?;
    let _ = s.set_nodelay(true);
    if let Some(tok) = bridge_token.filter(|t| !t.is_empty()) {
        if tok.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tailscale bridge token exceeds 255 bytes",
            ));
        }
        s.write_all(&[0x05, 0x01, 0x02]).await?;
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).await?;
        if greet != [0x05, 0x02] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "tailscale socks5 auth method rejected",
            ));
        }
        let user = b"mgl";
        let mut auth = Vec::with_capacity(3 + user.len() + tok.len());
        auth.push(0x01);
        auth.push(user.len() as u8);
        auth.extend_from_slice(user);
        auth.push(tok.len() as u8);
        auth.extend_from_slice(tok.as_bytes());
        s.write_all(&auth).await?;
        let mut aresp = [0u8; 2];
        s.read_exact(&mut aresp).await?;
        if aresp != [0x01, 0x00] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "tailscale socks5 auth rejected",
            ));
        }
    } else {
        s.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut greet = [0u8; 2];
        s.read_exact(&mut greet).await?;
        if greet != [0x05, 0x00] {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "tailscale socks5 auth rejected",
            ));
        }
    }
    let mut req = vec![0x05, 0x01, 0x00];
    match addr {
        crate::socks5::proto::Addr::SocketAddr(sa) => {
            match sa.ip() {
                IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
            }
            req.extend_from_slice(&sa.port().to_be_bytes());
        }
        crate::socks5::proto::Addr::DomainName(host, port) => {
            if host.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "domain name exceeds 255 bytes",
                ));
            }
            req.push(0x03);
            req.push(host.len() as u8);
            req.extend_from_slice(host);
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    s.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("tailscale socks5 connect failed: rep={}", hdr[1]),
        ));
    }
    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            s.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            s.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            let mut rest = vec![0u8; len[0] as usize + 2];
            s.read_exact(&mut rest).await?;
        }
        _ => {}
    }
    Ok(s)
}

fn spawn_tcp_relay(
    key: FlowKey,
    stream: TunStream,
    router: TproxyRouter,
    pool: crate::tunnel::ProxyPool,
    bandwidth: usize,
    tailscale: Arc<RwLock<TailscaleBridgeState>>,
    routing_override: Arc<RwLock<RoutingModeOverride>>,
) {
    tokio::spawn(async move {
        let dst = key.1;
        let half_close = router.direct.relay_tuning().half_close_duration();
        let (addr, decision, target) = classify_dst(&router, dst, &tailscale, &routing_override);
        match target {
            RouteTarget::TailscaleBridge {
                socks_port,
                bridge_token,
                ..
            } => match dial_local_socks5(socks_port, &addr, bridge_token.as_deref()).await {
                Ok(remote) => {
                    debug!("tun: relay {dst} via tailscale tsnet");
                    let proxy = Proxy::new(stream, remote, bandwidth)
                        .with_half_close_timeout(half_close)
                        .with_role(RelayRole::Tsnet);
                    let _ = std::pin::pin!(proxy).await;
                }
                Err(e) => debug!("tun: relay {dst} tailscale failed: {e}"),
            },
            RouteTarget::Tunnel => match pool.connect(decision.server.as_deref(), addr, None).await
            {
                Ok(remote) => {
                    debug!("tun: relay {dst} tunneled");
                    let proxy = Proxy::new(stream, remote, bandwidth)
                        .with_half_close_timeout(half_close)
                        .with_role(RelayRole::Tun);
                    let _ = std::pin::pin!(proxy).await;
                }
                Err(e) => debug!("tun: relay {dst} tunnel failed: {e}"),
            },
            RouteTarget::Direct => match router.direct.connect(addr).await {
                Ok(remote) => {
                    debug!("tun: relay {dst} direct");
                    let proxy = Proxy::new(stream, remote, bandwidth)
                        .with_half_close_timeout(half_close)
                        .with_role(RelayRole::Tun);
                    let _ = std::pin::pin!(proxy).await;
                }
                Err(e) => debug!("tun: relay {dst} direct failed: {e}"),
            },
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_udp_relay(
    key: FlowKey,
    mut to_relay: mpsc::Receiver<Vec<u8>>,
    from_relay: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    router: TproxyRouter,
    pool: crate::tunnel::ProxyPool,
    tailscale: Arc<RwLock<TailscaleBridgeState>>,
    routing_override: Arc<RwLock<RoutingModeOverride>>,
    tx_wake: Arc<Notify>,
) {
    tokio::spawn(async move {
        let dst = key.1;
        let src = key.0;
        let (addr, decision, target) = classify_dst(&router, dst, &tailscale, &routing_override);
        let target_text = match &addr {
            crate::socks5::proto::Addr::SocketAddr(a) => format!("{a}"),
            crate::socks5::proto::Addr::DomainName(h, p) => {
                format!("{}:{p}", String::from_utf8_lossy(h))
            }
        };

        match target {
            RouteTarget::Direct => {
                let real_dst = match &addr {
                    crate::socks5::proto::Addr::SocketAddr(sa) => *sa,
                    crate::socks5::proto::Addr::DomainName(h, p) => {
                        let host = String::from_utf8_lossy(h);
                        match router.direct.resolve(&host, *p).await {
                            Ok(addrs) if !addrs.is_empty() => addrs[0],
                            _ => return,
                        }
                    }
                };
                let bind: SocketAddr = match real_dst {
                    SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
                    SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
                };
                let Ok(sock) = crate::connector::udp_socket_marked(bind).await else {
                    return;
                };
                let _ = sock.connect(real_dst).await;
                let mut rbuf = vec![0u8; 65535];
                loop {
                    tokio::select! {
                        maybe = to_relay.recv() => {
                            let Some(dg) = maybe else { break };
                            if sock.send(&dg).await.is_err() {
                                break;
                            }
                        }
                        res = sock.recv(&mut rbuf) => {
                            match res {
                                Ok(n) => {
                                    if from_relay.try_send((src, rbuf[..n].to_vec())).is_err() {
                                        break;
                                    }
                                    tx_wake.notify_one();
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
            }
            RouteTarget::TailscaleBridge {
                udp_port,
                bridge_token,
                ..
            } if udp_port != 0 => {
                let Ok(mut stream) =
                    TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], udp_port))).await
                else {
                    return;
                };
                let tok = bridge_token.unwrap_or_default();
                let mut hello = Vec::with_capacity(4 + tok.len() + target_text.len());
                hello.put_u16(tok.len() as u16);
                hello.extend_from_slice(tok.as_bytes());
                hello.put_u16(target_text.len() as u16);
                hello.extend_from_slice(target_text.as_bytes());
                if stream.write_all(&hello).await.is_err() {
                    return;
                }
                relay_framed_udp(stream, src, to_relay, from_relay, tx_wake).await;
            }
            RouteTarget::Tunnel | RouteTarget::TailscaleBridge { .. } => {
                let mut stream = match pool
                    .connect(decision.server.as_deref(), crate::udp::magic_addr(), None)
                    .await
                {
                    Ok(s) => s,
                    Err(e) => {
                        debug!("tun udp {dst}: tunnel connect failed: {e}");
                        return;
                    }
                };
                let mut hello = Vec::with_capacity(2 + target_text.len());
                hello.put_u16(target_text.len() as u16);
                hello.extend_from_slice(target_text.as_bytes());
                if stream.write_all(&hello).await.is_err() {
                    return;
                }
                relay_framed_udp(stream, src, to_relay, from_relay, tx_wake).await;
            }
        }
    });
}

async fn relay_framed_udp<S>(
    mut stream: S,
    src: SocketAddr,
    mut to_relay: mpsc::Receiver<Vec<u8>>,
    from_relay: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    tx_wake: Arc<Notify>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut read_buf = vec![0u8; 65536];
    let mut acc = Vec::new();
    loop {
        tokio::select! {
            maybe = to_relay.recv() => {
                let Some(dg) = maybe else { break };
                if dg.len() > u16::MAX as usize {
                    continue;
                }
                let mut frame = Vec::with_capacity(2 + dg.len());
                frame.put_u16(dg.len() as u16);
                frame.extend_from_slice(&dg);
                if stream.write_all(&frame).await.is_err() {
                    break;
                }
            }
            read = stream.read(&mut read_buf) => {
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        acc.extend_from_slice(&read_buf[..n]);
                        let mut off = 0usize;
                        while acc.len() - off >= 2 {
                            let len = u16::from_be_bytes([acc[off], acc[off + 1]]) as usize;
                            if acc.len() - off < 2 + len {
                                break;
                            }
                            let dg = acc[off + 2..off + 2 + len].to_vec();
                            off += 2 + len;
                            if from_relay.try_send((src, dg)).is_err() {
                                return;
                            }
                            tx_wake.notify_one();
                        }
                        if off > 0 {
                            acc.drain(..off);
                        }
                    }
                }
            }
        }
    }
}

fn suffix_matches(domain: &str, entry: &str) -> bool {
    crate::io_util::domain_suffix_match(domain, entry)
}

// ---------------------------------------------------------------- parsing

fn parse_ip(pkt: &[u8]) -> Option<(IpAddr, IpAddr, u8, usize)> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = (pkt[0] & 0x0f) as usize * 4;
            if pkt.len() < ihl + 8 {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            Some((src, dst, pkt[9], ihl))
        }
        6 => {
            if pkt.len() < 48 {
                return None;
            }
            let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).ok()?));
            let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).ok()?));
            Some((src, dst, pkt[6], 40))
        }
        _ => None,
    }
}

/// Device name assigned by the kernel (Linux: as requested; macOS:
/// `utunN`), recorded so `stop()` can tear down routes by name.
#[cfg(any(target_os = "linux", target_os = "macos"))]
static TUN_DEV: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Remove routes (the device dies with the fd / process).
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub fn stop(server_ips: &[Ipv4Addr]) {
    let dev = TUN_DEV
        .lock()
        .unwrap()
        .clone()
        .unwrap_or_else(|| TUN_NAME.to_string());
    routes::tun_teardown(&dev, server_ips);
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn stop(_server_ips: &[Ipv4Addr]) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailscale_bridge_state_matches_ips_and_domains() {
        let mut ts = TailscaleBridgeState {
            magic_dns_suffix: Some("mytailnet.ts.net".into()),
            ..Default::default()
        };
        ts.peer_hosts.insert("nas".into());
        ts.extra_subnets = IpRanges::from_cidrs(&[("10.42.0.0".parse().unwrap(), 16)]);

        assert!(ts.is_tailnet_ip("100.64.0.1".parse().unwrap()));
        assert!(ts.is_tailnet_ip("100.127.255.254".parse().unwrap()));
        assert!(!ts.is_tailnet_ip("100.128.0.1".parse().unwrap()));
        assert!(ts.is_tailnet_ip("fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(ts.is_tailnet_ip("10.42.5.9".parse().unwrap()));
        assert!(!ts.is_tailnet_ip("1.1.1.1".parse().unwrap()));

        assert!(ts.is_tailnet_domain("box.ts.net"));
        assert!(!ts.is_tailnet_domain("ts.net"));
        assert!(ts.is_tailnet_domain("nas.mytailnet.ts.net."));
        assert!(ts.is_tailnet_domain("NAS"));
        assert!(!ts.is_tailnet_domain("example.com"));

        let same_host_suffix = TailscaleBridgeState {
            magic_dns_suffix: Some("magicalane.duckdns.org".into()),
            ..Default::default()
        };
        assert!(!same_host_suffix.is_tailnet_domain("magicalane.duckdns.org"));
        assert!(same_host_suffix.is_tailnet_domain("nas.magicalane.duckdns.org"));
    }

    #[test]
    fn parse_tailscale_subnets_skips_default_exit_routes() {
        let cidrs = vec![
            "0.0.0.0/0".to_string(),
            "::/0".to_string(),
            "192.168.2.0/24".to_string(),
            "fd00:1234::/64".to_string(),
            "10.0.0.0/99".to_string(),
            "not-a-cidr".to_string(),
        ];
        let ranges = parse_tailscale_subnets(&cidrs);
        assert!(ranges.contains("192.168.2.50".parse().unwrap()));
        assert!(ranges.contains("fd00:1234::1".parse().unwrap()));
        assert!(!ranges.contains("1.1.1.1".parse().unwrap()));
        assert!(!ranges.contains("8.8.8.8".parse().unwrap()));
        assert!(!ranges.contains("2001:4860:4860::8888".parse().unwrap()));
    }

    fn build_ipv4_udp(
        src: Ipv4Addr,
        sport: u16,
        dst: Ipv4Addr,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = (8 + payload.len()) as u16;
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        pkt[28..].copy_from_slice(payload);
        // IPv4 header checksum
        let mut sum: u32 = 0;
        for chunk in pkt[..20].chunks(2) {
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        pkt[10..12].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    #[tokio::test]
    async fn serve_fd_answers_fakeip_and_tailscale_dns_and_shuts_down_cleanly() {
        let mut fds = [0i32; 2];
        assert_eq!(
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) },
            0
        );
        let (peer_fd, tun_fd) = (fds[0], fds[1]);
        unsafe {
            libc::fcntl(peer_fd, libc::F_SETFL, libc::O_NONBLOCK);
            libc::fcntl(tun_fd, libc::F_SETFL, libc::O_NONBLOCK);
        }

        // Mock Tailscale MagicDNS responder on loopback.
        let ts_dns = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ts_dns_port = ts_dns.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            if let Ok((n, from)) = ts_dns.recv_from(&mut buf).await
                && let Some(q) = dns::proto::parse_query(&buf[..n])
            {
                let resp = dns::proto::build_a_response(&q, Ipv4Addr::new(100, 64, 0, 42));
                let _ = ts_dns.send_to(&resp, from).await;
            }
        });

        let ts_state = Arc::new(RwLock::new(TailscaleBridgeState {
            dns_port: ts_dns_port,
            magic_dns_suffix: Some("lab.ts.net".into()),
            ..Default::default()
        }));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let opts = TunServeOptions {
            mtu: 1500,
            tailscale: ts_state,
            shutdown: Some(shutdown_rx),
            ..Default::default()
        };
        let pool = crate::tunnel::ProxyPool::single(crate::tunnel::TunnelConnector::Kcp(
            crate::kcp::connector::KcpConnector::new(
                "127.0.0.1".into(),
                1,
                None,
                vec![],
                false,
                None,
            )
            .unwrap(),
        ));
        let router = TproxyRouter {
            fake_map: Arc::new(dns::FakeIpMap::new()),
            routing: Arc::new(
                crate::routing::RoutingEngine::from_config(&crate::config::RoutingSpec::default())
                    .unwrap(),
            ),
            direct: crate::connector::DirectConnector::new(None),
        };
        let fake_map = router.fake_map.clone();
        let task = tokio::spawn(serve_fd(tun_fd, opts, pool, router, 65536));

        // 1. Send A query for example.com -> expect FakeIP (198.18.x.x).
        let q1 = dns::resolve::build_probe_query("example.com", dns::proto::QTYPE_A);
        let pkt1 = build_ipv4_udp(
            Ipv4Addr::new(198, 18, 255, 254),
            40001,
            Ipv4Addr::new(198, 18, 255, 253),
            53,
            &q1,
        );
        assert!(unsafe { libc::write(peer_fd, pkt1.as_ptr() as *const _, pkt1.len()) } > 0);

        let mut rbuf = vec![0u8; 4096];
        let mut got_fake = false;
        let mut got_ts = false;
        // 2. Send A query for box.lab.ts.net -> expect REAL Tailscale IP (100.64.0.42).
        let q2 = dns::resolve::build_probe_query("box.lab.ts.net", dns::proto::QTYPE_A);
        let pkt2 = build_ipv4_udp(
            Ipv4Addr::new(198, 18, 255, 254),
            40002,
            Ipv4Addr::new(198, 18, 255, 253),
            53,
            &q2,
        );
        assert!(unsafe { libc::write(peer_fd, pkt2.as_ptr() as *const _, pkt2.len()) } > 0);

        for _ in 0..100 {
            let n = unsafe { libc::read(peer_fd, rbuf.as_mut_ptr() as *mut _, rbuf.len()) };
            if n > 28 {
                let (recs, _) = dns::resolve::collect_answers(&rbuf[28..n as usize]);
                for r in recs {
                    if r.addr.ip() == IpAddr::V4(Ipv4Addr::new(100, 64, 0, 42)) {
                        got_ts = true;
                    } else if dns::FakeIpMap::is_fake_v4(r.addr.ip()) {
                        got_fake = true;
                        assert_eq!(fake_map.lookup(r.addr.ip()).as_deref(), Some("example.com"));
                    }
                }
                if got_fake && got_ts {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(got_fake, "expected FakeIP answer for example.com");
        assert!(got_ts, "expected real Tailscale DNS answer 100.64.0.42");

        // Graceful shutdown without killing the process.
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        unsafe {
            libc::close(peer_fd);
            libc::close(tun_fd);
        }
    }

    #[tokio::test]
    async fn dial_local_socks5_uses_auth_and_domain_atyp() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x02]);
            s.write_all(&[0x05, 0x02]).await.unwrap();
            let mut ahdr = [0u8; 2];
            s.read_exact(&mut ahdr).await.unwrap();
            assert_eq!(ahdr[0], 0x01);
            let mut user = vec![0u8; ahdr[1] as usize];
            s.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            s.read_exact(&mut pass).await.unwrap();
            assert_eq!(pass, b"secret-token");
            s.write_all(&[0x01, 0x00]).await.unwrap();
            let mut req = [0u8; 4];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(req[3], 0x03, "expected domain ATYP 0x03");
            let mut dlen = [0u8; 1];
            s.read_exact(&mut dlen).await.unwrap();
            let mut dom = vec![0u8; dlen[0] as usize + 2];
            s.read_exact(&mut dom).await.unwrap();
            assert_eq!(&dom[..dlen[0] as usize], b"box.lab.ts.net");
            assert_eq!(
                u16::from_be_bytes([dom[dlen[0] as usize], dom[dlen[0] as usize + 1]]),
                8080
            );
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let addr = crate::socks5::proto::Addr::DomainName(b"box.lab.ts.net".to_vec(), 8080);
        let _stream = dial_local_socks5(port, &addr, Some("secret-token"))
            .await
            .unwrap();
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn udp_dns_shared_channel_preserves_concurrent_replies() {
        let (tx, mut rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(8);
        let src: SocketAddr = "198.18.255.254:55555".parse().unwrap();
        let tx2 = tx.clone();
        let h1 = tokio::spawn(async move { tx.send((src, vec![1])).await.unwrap() });
        let h2 = tokio::spawn(async move { tx2.send((src, vec![2])).await.unwrap() });
        h1.await.unwrap();
        h2.await.unwrap();
        let mut got = vec![rx.recv().await.unwrap().1[0], rx.recv().await.unwrap().1[0]];
        got.sort();
        assert_eq!(got, vec![1, 2]);
    }

    #[test]
    fn write_udp_reply_packet_builds_valid_v4_and_v6_headers() {
        let mut out = [0u8; 256];
        let src4: SocketAddr = "198.18.255.253:53".parse().unwrap();
        let dst4: SocketAddr = "198.18.255.254:40001".parse().unwrap();
        let n4 = write_udp_reply_packet(&mut out, src4, dst4, b"hello").unwrap();
        #[cfg(target_os = "macos")]
        let off = 4;
        #[cfg(not(target_os = "macos"))]
        let off = 0;
        assert_eq!(n4, off + 20 + 8 + 5);
        assert_eq!(out[off] >> 4, 4);
        assert_eq!(out[off + 9], 17);
        assert_eq!(internet_checksum(&[&out[off..off + 20]]), 0);
        assert_eq!(&out[off + 28..n4], b"hello");

        let src6: SocketAddr = "[fc00::53]:53".parse().unwrap();
        let dst6: SocketAddr = "[fc00::1]:50001".parse().unwrap();
        let n6 = write_udp_reply_packet(&mut out, src6, dst6, b"dns6!").unwrap();
        assert_eq!(n6, off + 40 + 8 + 5);
        assert_eq!(out[off] >> 4, 6);
        assert_eq!(out[off + 6], 17);
        assert_ne!(
            &out[off + 46..off + 48],
            &[0, 0],
            "IPv6 UDP checksum required"
        );
        assert_eq!(&out[off + 48..n6], b"dns6!");
    }
}
